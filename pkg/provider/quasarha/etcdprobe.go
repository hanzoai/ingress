package quasarha

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
	zaptransport "zap-proto.io/go/transport"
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

// plainEtcd speaks h2c; a TLS probe builds its own client from the listener's
// certificates.
var plainEtcd = &http.Client{Transport: &http2.Transport{
	AllowHTTP: true,
	DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	},
}}

// ProbeEtcd serves one etcd v3 Range against addr over h2c within timeout.
func ProbeEtcd(addr string, timeout time.Duration) bool {
	return probeEtcd(plainEtcd, "http", addr, timeout)
}

// EtcdTLS builds the client side of the probe for a quorum port that requires
// mutual TLS. The certificate it presents should carry the read-only role.
// TLS is strictly pinned to TLS 1.3 + MLKEM1024 / X25519MLKEM768 with
// post-handshake curve verification.
func EtcdTLS(caFile, certFile, keyFile string) (*http.Client, error) {
	return etcdTLSWith(caFile, certFile, keyFile, false)
}

// EtcdPurePQTLS builds the client side of the probe enforcing 100% Pure-PQ
// TLS 1.3 (MLKEM1024 + FIPS 204 ML-DSA certificates only).
func EtcdPurePQTLS(caFile, certFile, keyFile string) (*http.Client, error) {
	return etcdTLSWith(caFile, certFile, keyFile, true)
}

func etcdTLSWith(caFile, certFile, keyFile string, purePQ bool) (*http.Client, error) {
	ca, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("quasarha: no CA certificate in %s", caFile)
	}
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	base := &tls.Config{
		RootCAs:      roots,
		Certificates: []tls.Certificate{pair},
	}
	if purePQ {
		if err := validatePurePQTLSConfigCerts(base); err != nil {
			return nil, err
		}
		return &http.Client{Transport: &http2.Transport{TLSClientConfig: zaptransport.PurePQTLSConfig(base)}}, nil
	}
	return &http.Client{Transport: &http2.Transport{TLSClientConfig: zaptransport.PQTLSConfig(base)}}, nil
}

func probeEtcd(client *http.Client, scheme, addr string, timeout time.Duration) bool {
	addr = strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(addr), "http://"), "https://")
	if addr == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, scheme+"://"+addr+"/etcdserverpb.KV/Range", bytes.NewReader(etcdRange))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	resp, err := client.Do(req)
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
func etcdProbe(client *http.Client, scheme string) func(string) bool {
	var mu sync.Mutex
	fails := make(map[string]int)
	return func(addr string) bool {
		ok := probeEtcd(client, scheme, addr, etcdProbeTimeout)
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
