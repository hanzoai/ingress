// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	ptypes "github.com/hanzoai/ingress-parser/types"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/middlewares/retry"
	zaplib "lux.network/zap"
	zaptransport "zap-proto.io/go/transport"
)

type retryCounter struct{ n atomic.Int32 }

func (r *retryCounter) Retried(*http.Request, int) { r.n.Add(1) }

func newRetryProxy(t *testing.T, targetURL string, rt http.RoundTripper, l retry.Listener) http.Handler {
	t.Helper()
	u, err := url.Parse(targetURL)
	if err != nil {
		t.Fatalf("parse target %q: %v", targetURL, err)
	}
	rp := httputil.NewSingleHostReverseProxy(u)
	rp.Transport = rt
	cfg := dynamic.Retry{
		Attempts:        50,
		InitialInterval: ptypes.Duration(10 * time.Millisecond),
		Timeout:         ptypes.Duration(5 * time.Second),
	}
	h, err := retry.New(t.Context(), retry.WrapHandler(rp), cfg, l, "api-retry")
	if err != nil {
		t.Fatalf("retry.New: %v", err)
	}
	return h
}

func loadClientTLSConfig(t *testing.T, caFile, certFile, keyFile string) *tls.Config {
	t.Helper()
	t.Setenv(zapTLSCAEnv, caFile)
	t.Setenv(zapTLSCertEnv, certFile)
	t.Setenv(zapTLSKeyEnv, keyFile)
	cfg, err := loadZapTLSConfigFromEnv()
	if err != nil {
		t.Fatalf("loadZapTLSConfigFromEnv: %v", err)
	}
	return cfg
}

// TestPQNativeZapTransport_PostRetrySafety ensures Pure Native Binary PQ ZAP
// honors both halves of the api-retry + httptrace contract:
//  1. Once request bytes are written on the wire, WroteHeaders and WroteRequest
//     fire so retry middleware NEVER replays a POST even if the backend crashes
//     before replying.
//  2. If dialing/handshaking fails before connecting, req.Body is not drained
//     and trace callbacks do not fire, so retry middleware retries cleanly once
//     the backend comes up with the full body and Host header intact.
func TestPQNativeZapTransport_PostRetrySafety(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)
	cliTLS := loadClientTLSConfig(t, pqCAFile, pqCliCert, pqCliKey)
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	const payload = `{"op":"native-once"}`

	t.Run("non_retry_after_write", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		pureLn := zaptransport.WrapPurePQListener(rawLn, srvTLS.Clone())
		defer pureLn.Close()

		var received atomic.Int32
		var gotHostMu sync.Mutex
		var gotHost string
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				conn, err := pureLn.Accept()
				if err != nil {
					return
				}
				if frame, err := readZapFrameInto(bufio.NewReader(conn), nil); err == nil {
					if msg, perr := zaplib.Parse(frame); perr == nil {
						if op, oerr := gwedge.ReadOpRequest(msg); oerr == nil && string(op.Payload) == payload {
							for _, kv := range op.Headers {
								if kv.Key == "Host" {
									gotHostMu.Lock()
									gotHost = kv.Value
									gotHostMu.Unlock()
								}
							}
							received.Add(1)
						}
					}
				}
				_ = conn.Close()
			}
		}()

		addr := rawLn.Addr().String()
		rt := &zapBackendRoundTripper{
			next:      http.DefaultTransport,
			tlsConfig: cliTLS,
			maxBody:   defaultMaxZapBodyBytes,
		}
		t.Cleanup(rt.CloseIdleConnections)

		var wroteHeaders, wroteRequest atomic.Int32
		l := &retryCounter{}
		h := newRetryProxy(t, "zap+pq://"+addr, rt, l)
		req := httptest.NewRequest(http.MethodPost, "http://api.hanzo.ai/native", strings.NewReader(payload))
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			WroteHeaders: func() { wroteHeaders.Add(1) },
			WroteRequest: func(httptrace.WroteRequestInfo) { wroteRequest.Add(1) },
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		time.Sleep(100 * time.Millisecond)
		_ = pureLn.Close()
		wg.Wait()

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", rec.Code)
		}
		if got := l.n.Load(); got != 0 {
			t.Fatalf("retries = %d, want 0", got)
		}
		if got := received.Load(); got != 1 {
			t.Fatalf("received = %d, want 1", got)
		}
		if wroteHeaders.Load() != 1 || wroteRequest.Load() != 1 {
			t.Fatalf("trace callbacks wroteHeaders=%d wroteRequest=%d, want 1/1", wroteHeaders.Load(), wroteRequest.Load())
		}
		gotHostMu.Lock()
		defer gotHostMu.Unlock()
		if gotHost != "api.hanzo.ai" {
			t.Fatalf("backend saw Host=%q, want api.hanzo.ai", gotHost)
		}
	})

	t.Run("safe_retry_before_connect", func(t *testing.T) {
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("probe: %v", err)
		}
		addr := probe.Addr().String()
		_ = probe.Close()

		var received atomic.Int32
		stopSrv := make(chan struct{})
		t.Cleanup(func() { close(stopSrv) })

		go func() {
			time.Sleep(120 * time.Millisecond)
			rawLn, err := net.Listen("tcp", addr)
			if err != nil {
				return
			}
			pureLn := zaptransport.WrapPurePQListener(rawLn, srvTLS.Clone())
			go func() {
				<-stopSrv
				_ = pureLn.Close()
			}()
			for {
				conn, err := pureLn.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					br := bufio.NewReader(c)
					frame, err := readZapFrameInto(br, nil)
					if err != nil {
						return
					}
					msg, err := zaplib.Parse(frame)
					if err != nil {
						return
					}
					opReq, err := gwedge.ReadOpRequest(msg)
					if err != nil {
						return
					}
					received.Add(1)
					respMsg, err := gwedge.BuildOpResponse(gwedge.OpResponse{
						Status:  http.StatusOK,
						Payload: append([]byte(nil), opReq.Payload...),
					})
					if err != nil {
						return
					}
					wire := respMsg.Bytes()
					var hdr [4]byte
					binary.BigEndian.PutUint32(hdr[:], uint32(len(wire)))
					_, _ = c.Write(hdr[:])
					_, _ = c.Write(wire)
				}(conn)
			}
		}()

		rt := &zapBackendRoundTripper{
			next:      http.DefaultTransport,
			tlsConfig: cliTLS,
			maxBody:   defaultMaxZapBodyBytes,
		}
		t.Cleanup(rt.CloseIdleConnections)

		l := &retryCounter{}
		h := newRetryProxy(t, "zap+pq://"+addr, rt, l)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://api.hanzo.ai/native", strings.NewReader(payload)))

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if !bytes.Equal(rec.Body.Bytes(), []byte(payload)) {
			t.Fatalf("body = %q, want %q", rec.Body.String(), payload)
		}
		if got := received.Load(); got != 1 {
			t.Fatalf("received = %d, want 1", got)
		}
		if got := l.n.Load(); got <= 0 {
			t.Fatalf("retries = %d, want > 0", got)
		}
	})

	t.Run("concurrent_race_healthy_and_drop", func(t *testing.T) {
		okAddr, _, stopOK := startNativeBinaryZapTestServer(t, zaptransport.PurePQTLSConfig(srvTLS.Clone()), func(op gwedge.OpRequest) gwedge.OpResponse {
			return gwedge.OpResponse{Status: http.StatusOK, Payload: append([]byte(nil), op.Payload...)}
		})
		defer stopOK()

		dropRawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen drop: %v", err)
		}
		dropLn := zaptransport.WrapPurePQListener(dropRawLn, srvTLS.Clone())
		defer dropLn.Close()
		var dropCount atomic.Int32
		go func() {
			for {
				conn, err := dropLn.Accept()
				if err != nil {
					return
				}
				go func(c net.Conn) {
					defer c.Close()
					if _, err := readZapFrameInto(bufio.NewReader(c), nil); err == nil {
						dropCount.Add(1)
					}
				}(conn)
			}
		}()
		dropAddr := dropRawLn.Addr().String()

		rt := &zapBackendRoundTripper{
			next:      http.DefaultTransport,
			tlsConfig: cliTLS,
			maxBody:   defaultMaxZapBodyBytes,
		}
		t.Cleanup(rt.CloseIdleConnections)

		okL, dropL := &retryCounter{}, &retryCounter{}
		okH := newRetryProxy(t, "zap+pq://"+okAddr, rt, okL)
		dropH := newRetryProxy(t, "zap+pq://"+dropAddr, rt, dropL)

		const n = 8
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(2)
			go func() {
				defer wg.Done()
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "http://api.hanzo.ai/echo", strings.NewReader(payload))
				okH.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK || rec.Body.String() != payload {
					t.Errorf("healthy POST: code=%d body=%q", rec.Code, rec.Body.String())
				}
			}()
			go func() {
				defer wg.Done()
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "http://api.hanzo.ai/drop", strings.NewReader(payload))
				dropH.ServeHTTP(rec, req)
				if rec.Code != http.StatusBadGateway {
					t.Errorf("drop POST: code=%d, want 502", rec.Code)
				}
			}()
		}
		wg.Wait()
		if got := dropL.n.Load(); got != 0 {
			t.Fatalf("drop retries = %d, want 0", got)
		}
		if got := dropCount.Load(); got != n {
			t.Fatalf("drop backend saw %d POSTs, want %d", got, n)
		}
	})
}
