// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	ptypes "github.com/hanzoai/ingress-parser/types"
	"hanzo.ai/ingress/pkg/config/dynamic"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	"hanzo.ai/ingress/pkg/middlewares/retry"
	"hanzo.ai/ingress/pkg/proxy/httputil"
	zaplib "lux.network/zap"
	zaptransport "zap-proto.io/go/transport"
)

// Simulate a Service endpoint change. Existing connections still reach the
// terminating pod. Only new fabric dials can reach its healthy peer.
// Use elapsed time here so that a missing, sliding or incorrectly configured
// lifetime fails even if the pool's internal representation changes.
func TestZapCloudRollout(t *testing.T) {
	if testing.Short() {
		t.Skip("exercises the real fabric connection rollout lifetime")
	}
	if got := currentZapFabricReuseTTL(); got != 5*time.Minute {
		t.Fatalf("default fabric reuse TTL = %v, want 5m", got)
	}
	const rolloutTTL = 2 * time.Second
	zapFabricReuseTTL.Store(int64(rolloutTTL))
	t.Cleanup(func() { zapFabricReuseTTL.Store(0) })
	ca, cert, key, roots, pair := genZapMLDSA65PKI(t, t.TempDir())
	t.Setenv(zapTLSCAEnv, ca)
	t.Setenv(zapTLSCertEnv, cert)
	t.Setenv(zapTLSKeyEnv, key)
	t.Setenv(zapTLSServerNameEnv, "127.0.0.1")
	t.Setenv(zapTLSInsecureEnv, "false")
	t.Setenv(zapBackendEnv, "zap+purepq://cloud.zt:9653")
	t.Setenv(forwardZapAddrEnv, "")
	cfg := &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientCAs:    roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	var draining, unfit atomic.Bool
	type route struct {
		protocol           string
		old, next          string
		handler            http.Handler
		retries            *retryCounter
		oldPosts, newPosts atomic.Int32
	}
	r := &route{protocol: "zap-native-pq", retries: &retryCounter{}}
	r.old = startCloudRolloutPod(t, cfg, &draining, "draining", &r.oldPosts)
	r.next = startCloudRolloutPod(t, cfg, &unfit, "unfit", &r.newPosts)
	// Match cloud-zap on api.hanzo.ai (host forwarding, immediate flush and api-retry).
	tm := NewTransportManager(nil)
	tm.Update(map[string]*dynamic.ServersTransport{"default@internal": {}})
	rt, err := tm.GetRoundTripper("")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup((&http.Client{Transport: rt}).CloseIdleConnections)
	target := &url.URL{Scheme: "zap+pq", Host: "cloud.zt:9653"}
	proxy, err := httputil.NewProxyBuilder(tm, nil).Build("", target, true, false, -1)
	if err != nil {
		t.Fatal(err)
	}
	r.handler, err = retry.New(t.Context(), retry.WrapHandler(proxy), dynamic.Retry{
		Attempts:        2,
		InitialInterval: ptypes.Duration(100 * time.Millisecond),
	}, r.retries, "api-retry")
	if err != nil {
		t.Fatal(err)
	}

	request := func(endpoint, method, path string, status int, body string) {
		t.Helper()
		defer ingressfabric.SetDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
			if service != "cloud" {
				return nil, fmt.Errorf("unexpected fabric service %q", service)
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", endpoint)
		})()
		var payload io.Reader
		if method == http.MethodPost {
			payload = strings.NewReader("submit-once")
		}
		req := httptest.NewRequest(method, "https://api.hanzo.ai"+path, payload)
		rec := httptest.NewRecorder()
		r.handler.ServeHTTP(rec, req)
		if rec.Code != status || rec.Body.String() != body {
			t.Errorf("%s %s %s: got %d %q, want %d %q", r.protocol, method, path, rec.Code, rec.Body, status, body)
		}
	}
	request(r.old, "GET", "/readyz", 200, "ready")
	// Halfway through the reuse window, the pooled connection must still be
	// reused without sliding its admission deadline.
	time.Sleep(rolloutTTL / 2)
	request(r.next, "GET", "/v1/health", 200, "ready")
	time.Sleep(rolloutTTL/2 + 100*time.Millisecond)
	draining.Store(true)
	request(r.next, "GET", "/readyz", 200, "ready")
	request(r.next, "POST", "/v1/submit", 200, "ready")
	// A genuine error from the selected replica must reach the caller.
	unfit.Store(true)
	request(r.next, "GET", "/readyz", 503, "unfit")
	request(r.next, "POST", "/v1/submit", 503, "unfit")
	if r.oldPosts.Load() != 0 || r.newPosts.Load() != 2 || r.retries.n.Load() != 0 {
		t.Errorf("%s: old POSTs=%d new POSTs=%d retries=%d", r.protocol, r.oldPosts.Load(), r.newPosts.Load(), r.retries.n.Load())
	}
}

func startCloudRolloutPod(t *testing.T, cfg *tls.Config, unavailable *atomic.Bool, reason string, posts *atomic.Int32) string {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := zaptransport.WrapPurePQListener(raw, cfg.Clone())
	var (
		mu     sync.Mutex
		conns  = make(map[net.Conn]struct{})
		closed bool
		wg     sync.WaitGroup
	)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if closed {
				mu.Unlock()
				_ = c.Close()
				return
			}
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, conn)
					mu.Unlock()
					_ = conn.Close()
				}()
				br := bufio.NewReaderSize(conn, zapConnReadBufSize)
				var rbuf, wbuf []byte
				for {
					var err error
					rbuf, err = readZapFrameInto(br, rbuf)
					if err != nil {
						return
					}
					msg, err := zaplib.Parse(rbuf)
					if err != nil {
						return
					}
					op, err := gwedge.ReadOpRequest(msg)
					if err != nil {
						return
					}
					status := http.StatusOK
					body := []byte("ready")
					if opHeaderValue(op, "Host") != "api.hanzo.ai" {
						status = http.StatusBadRequest
						body = nil
					} else if strings.HasPrefix(op.OpID, "POST ") {
						posts.Add(1)
						if string(op.Payload) != "submit-once" {
							status = http.StatusBadRequest
							body = nil
						} else if unavailable.Load() {
							status = http.StatusServiceUnavailable
							body = []byte(reason)
						}
					} else if unavailable.Load() {
						status = http.StatusServiceUnavailable
						body = []byte(reason)
					}
					respMsg, err := gwedge.BuildOpResponse(gwedge.OpResponse{
						Status:  uint32(status),
						Payload: body,
					})
					if err != nil {
						return
					}
					rawResp := respMsg.Bytes()
					wbuf = wbuf[:0]
					wbuf = binary.BigEndian.AppendUint32(wbuf, uint32(len(rawResp)))
					wbuf = append(wbuf, rawResp...)
					if _, err := conn.Write(wbuf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		mu.Lock()
		closed = true
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		_ = ln.Close()
		wg.Wait()
	})
	return raw.Addr().String()
}
