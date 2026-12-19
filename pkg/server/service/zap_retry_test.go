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
	"github.com/valyala/fasthttp"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/middlewares/retry"
	zaplib "lux.network/zap"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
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
	cfg, _, err := loadZapTLSConfigFromEnv(true)
	if err != nil {
		t.Fatalf("loadZapTLSConfigFromEnv: %v", err)
	}
	return cfg
}

// TestPQZapTransport_PostRetrySafety verifies both halves of the api-retry +
// httptrace contract for pqZapTransport.DoStream over Pure-PQ mTLS:
//  1. Once request headers/body are written on the wire, WroteHeaders and
//     WroteRequest fire so retry middleware NEVER replays a drained POST body
//     even if the backend crashes before replying.
//  2. If dialing/handshaking fails before the backend accepts the connection,
//     req.Body is not drained and trace callbacks do not fire, so retry
//     middleware safely retries until the backend comes up with the full body.
func TestPQZapTransport_PostRetrySafety(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)
	cliTLS := loadClientTLSConfig(t, pqCAFile, pqCliCert, pqCliKey)
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	const payload = `{"model":"zen","messages":[{"role":"user","content":"charge-once"}]}`

	t.Run("non_retry_after_write", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		pureLn := zaptransport.WrapPurePQListener(rawLn, srvTLS.Clone())
		defer pureLn.Close()

		var received atomic.Int32
		var gotBodyMu sync.Mutex
		var gotBody string
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				conn, err := pureLn.Accept()
				if err != nil {
					return
				}
				br := bufio.NewReader(conn)
				frame, err := readZapFrameInto(br, nil)
				if err == nil {
					freq := fasthttp.AcquireRequest()
					if uerr := zaphttp.UnmarshalRequest(frame, freq); uerr == nil {
						gotBodyMu.Lock()
						gotBody = string(freq.Body())
						gotBodyMu.Unlock()
						received.Add(1)
					}
					fasthttp.ReleaseRequest(freq)
				}
				// Drop connection without replying (backend killed mid-request).
				_ = conn.Close()
			}
		}()

		addr := rawLn.Addr().String()
		rt := &zapBackendRoundTripper{
			next:        http.DefaultTransport,
			allowlist:   map[string]struct{}{addr: {}},
			pqAllow:     map[string]struct{}{addr: {}},
			purePQAllow: map[string]struct{}{addr: {}},
			purePQ:      true,
			requirePQ:   true,
			tlsConfig:   cliTLS,
			maxBody:     defaultMaxZapBodyBytes,
		}
		t.Cleanup(rt.CloseIdleConnections)

		var wroteHeaders, wroteRequest atomic.Int32
		var wroteErr atomic.Value
		l := &retryCounter{}
		h := newRetryProxy(t, "http://"+addr, rt, l)

		req := httptest.NewRequest(http.MethodPost, "http://api.example/v1/chat/completions", strings.NewReader(payload))
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			WroteHeaders: func() { wroteHeaders.Add(1) },
			WroteRequest: func(info httptrace.WroteRequestInfo) {
				wroteRequest.Add(1)
				if info.Err != nil {
					wroteErr.Store(info.Err)
				}
			},
		}))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		time.Sleep(150 * time.Millisecond)
		_ = pureLn.Close()
		wg.Wait()

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", rec.Code)
		}
		if got := received.Load(); got != 1 {
			t.Fatalf("backend received %d POSTs, want exactly 1", got)
		}
		if got := l.n.Load(); got != 0 {
			t.Fatalf("retries = %d, want 0 after request bytes were written", got)
		}
		if got := wroteHeaders.Load(); got != 1 {
			t.Fatalf("WroteHeaders count = %d, want 1", got)
		}
		if got := wroteRequest.Load(); got != 1 {
			t.Fatalf("WroteRequest count = %d, want 1", got)
		}
		if v := wroteErr.Load(); v != nil {
			t.Fatalf("WroteRequest.Err = %v, want nil", v)
		}
		gotBodyMu.Lock()
		defer gotBodyMu.Unlock()
		if gotBody != payload {
			t.Fatalf("backend saw body %q, want %q", gotBody, payload)
		}
	})

	t.Run("safe_retry_before_connect", func(t *testing.T) {
		probe, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("probe listen: %v", err)
		}
		addr := probe.Addr().String()
		_ = probe.Close() // Port refuses until the backend binds it.

		var received atomic.Int32
		srv := &zaphttp.Server{
			Handler: func(ctx *fasthttp.RequestCtx) {
				received.Add(1)
				ctx.SetStatusCode(fasthttp.StatusOK)
				ctx.Write(ctx.PostBody()) //nolint:errcheck
			},
			ReadTimeout: 5 * time.Second,
		}
		t.Cleanup(func() { _ = srv.Close() })

		go func() {
			time.Sleep(120 * time.Millisecond)
			rawLn, err := net.Listen("tcp", addr)
			if err != nil {
				return
			}
			pureLn := zaptransport.WrapPurePQListener(rawLn, srvTLS.Clone())
			_ = srv.Serve(pureLn)
		}()

		rt := &zapBackendRoundTripper{
			next:        http.DefaultTransport,
			allowlist:   map[string]struct{}{addr: {}},
			pqAllow:     map[string]struct{}{addr: {}},
			purePQAllow: map[string]struct{}{addr: {}},
			purePQ:      true,
			requirePQ:   true,
			tlsConfig:   cliTLS,
			maxBody:     defaultMaxZapBodyBytes,
		}
		t.Cleanup(rt.CloseIdleConnections)

		l := &retryCounter{}
		h := newRetryProxy(t, "http://"+addr, rt, l)

		req := httptest.NewRequest(http.MethodPost, "http://api.example/v1/chat/completions", strings.NewReader(payload))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
		}
		if got := rec.Body.String(); got != payload {
			t.Fatalf("echoed body = %q, want intact %q", got, payload)
		}
		if got := received.Load(); got != 1 {
			t.Fatalf("backend received %d POSTs, want 1", got)
		}
		if got := l.n.Load(); got <= 0 {
			t.Fatalf("retries = %d, want > 0 while port refused connection", got)
		}
	})

	t.Run("concurrent_race_healthy_and_drop", func(t *testing.T) {
		okRawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen ok: %v", err)
		}
		okLn := zaptransport.WrapPurePQListener(okRawLn, srvTLS.Clone())
		okSrv := &zaphttp.Server{
			Handler: func(ctx *fasthttp.RequestCtx) {
				ctx.SetStatusCode(fasthttp.StatusOK)
				ctx.Write(ctx.PostBody()) //nolint:errcheck
			},
			ReadTimeout: 5 * time.Second,
		}
		go func() { _ = okSrv.Serve(okLn) }()
		t.Cleanup(func() { _ = okSrv.Close() })
		okAddr := okRawLn.Addr().String()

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
			next:        http.DefaultTransport,
			allowlist:   map[string]struct{}{okAddr: {}, dropAddr: {}},
			pqAllow:     map[string]struct{}{okAddr: {}, dropAddr: {}},
			purePQAllow: map[string]struct{}{okAddr: {}, dropAddr: {}},
			purePQ:      true,
			requirePQ:   true,
			tlsConfig:   cliTLS,
			maxBody:     defaultMaxZapBodyBytes,
		}
		t.Cleanup(rt.CloseIdleConnections)

		okL, dropL := &retryCounter{}, &retryCounter{}
		okH := newRetryProxy(t, "http://"+okAddr, rt, okL)
		dropH := newRetryProxy(t, "http://"+dropAddr, rt, dropL)

		const n = 8
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(2)
			go func() {
				defer wg.Done()
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "http://api.example/echo", strings.NewReader(payload))
				okH.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK || rec.Body.String() != payload {
					t.Errorf("healthy POST: code=%d body=%q", rec.Code, rec.Body.String())
				}
			}()
			go func() {
				defer wg.Done()
				rec := httptest.NewRecorder()
				req := httptest.NewRequest(http.MethodPost, "http://api.example/drop", strings.NewReader(payload))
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

// TestPQNativeZapTransport_PostRetrySafety ensures the zero-JSON native Pure-PQ
// transport honors the same httptrace POST retry safety invariants.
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
		go func() {
			for {
				conn, err := pureLn.Accept()
				if err != nil {
					return
				}
				if frame, err := readZapFrameInto(bufio.NewReader(conn), nil); err == nil {
					if msg, perr := zaplib.Parse(frame); perr == nil {
						if op, oerr := gwedge.ReadOpRequest(msg); oerr == nil && string(op.Payload) == payload {
							received.Add(1)
						}
					}
				}
				_ = conn.Close()
			}
		}()

		addr := rawLn.Addr().String()
		rt := &zapBackendRoundTripper{
			next:        http.DefaultTransport,
			allowlist:   map[string]struct{}{addr: {}},
			pqAllow:     map[string]struct{}{addr: {}},
			purePQAllow: map[string]struct{}{addr: {}},
			nativeAllow: map[string]struct{}{addr: {}},
			purePQ:      true,
			requirePQ:   true,
			tlsConfig:   cliTLS,
			maxBody:     defaultMaxZapBodyBytes,
		}
		t.Cleanup(rt.CloseIdleConnections)

		l := &retryCounter{}
		h := newRetryProxy(t, "http://"+addr, rt, l)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://api.example/native", strings.NewReader(payload)))

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", rec.Code)
		}
		if got := l.n.Load(); got != 0 {
			t.Fatalf("retries = %d, want 0", got)
		}
		if got := received.Load(); got != 1 {
			t.Fatalf("received = %d, want 1", got)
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
			next:        http.DefaultTransport,
			allowlist:   map[string]struct{}{addr: {}},
			pqAllow:     map[string]struct{}{addr: {}},
			purePQAllow: map[string]struct{}{addr: {}},
			nativeAllow: map[string]struct{}{addr: {}},
			purePQ:      true,
			requirePQ:   true,
			tlsConfig:   cliTLS,
			maxBody:     defaultMaxZapBodyBytes,
		}
		t.Cleanup(rt.CloseIdleConnections)

		l := &retryCounter{}
		h := newRetryProxy(t, "http://"+addr, rt, l)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://api.example/native", strings.NewReader(payload)))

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
}
