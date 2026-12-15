package quasarha

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

const (
	etcdProbeTimeout   = 700 * time.Millisecond
	etcdProbeThreshold = 2
)

// etcdRange is a gRPC-framed etcdserverpb.RangeRequest{key: "health", limit: 1}.
// It is a linearizable read, so a backend that accepts connections and answers
// the HTTP/2 handshake but cannot serve a read still fails the probe.
var etcdRange = []byte{0, 0, 0, 0, 10, 0x0a, 0x06, 'h', 'e', 'a', 'l', 't', 'h', 0x18, 0x01}

func init() { etcdRange[4] = byte(len(etcdRange) - 5) }

var etcdClient = &http.Client{Transport: &http2.Transport{
	AllowHTTP: true,
	DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	},
}}

// ProbeEtcd serves one etcd v3 Range against addr over h2c within timeout.
func ProbeEtcd(addr string, timeout time.Duration) bool {
	addr = strings.TrimPrefix(strings.TrimSpace(addr), "http://")
	if addr == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+addr+"/etcdserverpb.KV/Range", bytes.NewReader(etcdRange))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	resp, err := etcdClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20)); err != nil {
		return false
	}
	status := resp.Trailer.Get("Grpc-Status")
	if status == "" {
		status = resp.Header.Get("Grpc-Status")
	}
	return status == "0"
}

// etcdProbe marks a member down only after etcdProbeThreshold consecutive
// failures, so one slow read does not evict a healthy member; any success
// restores it at once.
func etcdProbe() func(string) bool {
	var mu sync.Mutex
	fails := make(map[string]int)
	return func(addr string) bool {
		ok := ProbeEtcd(addr, etcdProbeTimeout)
		mu.Lock()
		defer mu.Unlock()
		if ok {
			delete(fails, addr)
			return true
		}
		fails[addr]++
		return fails[addr] < etcdProbeThreshold
	}
}
