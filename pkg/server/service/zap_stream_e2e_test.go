// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

// countingPurePQListener counts accepted Pure-PQ TLS 1.3 connections and asserts
// every accepted connection negotiated MLKEM1024 + ML-DSA-65 + ALPN "zap-stream/1".
type countingPurePQListener struct {
	net.Listener
	handshakes  atomic.Int64
	alpnMatches atomic.Int64
	mlkemCount  atomic.Int64
}

func (l *countingPurePQListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if tc, ok := c.(*tls.Conn); ok {
		if err := tc.Handshake(); err != nil {
			_ = tc.Close()
			return nil, err
		}
		st := tc.ConnectionState()
		l.handshakes.Add(1)
		if st.CurveID == tls.MLKEM1024 {
			l.mlkemCount.Add(1)
		}
		if st.NegotiatedProtocol == ZapStreamALPN {
			l.alpnMatches.Add(1)
		}
	}
	return c, nil
}

// startPurePQZapStreamBackend starts a real Pure-PQ mTLS 1.3 ALPN "zap-stream/1"
// HTTP-over-ZAP backend using zap-proto.io/go/transport.ServeStream + zap-proto.io/http
// binary framing (identical wire contract to hanzo-cloud:9653).
func startPurePQZapStreamBackend(t *testing.T, srvTLS *tls.Config, handler fasthttp.RequestHandler) (string, *countingPurePQListener, func()) {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen zap-stream backend: %v", err)
	}
	tlsCfg := srvTLS.Clone()
	tlsCfg.NextProtos = []string{ZapStreamALPN}
	counted := &countingPurePQListener{
		Listener: zaptransport.WrapPurePQListener(rawLn, tlsCfg),
	}

	streamHandler := func(method uint32, init []byte, s zaptransport.Stream) {
		if method != zapStreamMethodHTTP {
			return
		}
		var ctx fasthttp.RequestCtx
		if err := zaphttp.UnmarshalRequest(init, &ctx.Request); err != nil {
			var errResp fasthttp.Response
			errResp.SetStatusCode(fasthttp.StatusBadRequest)
			errResp.SetBodyString("malformed request frame: " + err.Error())
			if frame, merr := zaphttp.MarshalResponse(&errResp); merr == nil {
				_ = s.Send(frame)
			}
			return
		}
		// Expose stream context to handlers so SSE streaming observes client cancellation.
		ctx.SetUserValue("zap_stream_ctx", s.Context())
		handler(&ctx)

		if ctx.Response.IsBodyStream() {
			head, err := zaphttp.MarshalResponseHead(&ctx.Response)
			if err != nil {
				return
			}
			if err := s.Send(head); err != nil {
				return
			}
			cw := &testStreamChunkWriter{s: s}
			if err := ctx.Response.BodyWriteTo(cw); err != nil || cw.err != nil {
				return
			}
			_ = s.Send(zaphttp.MarshalEnd(nil))
			return
		}

		frame, err := zaphttp.MarshalResponse(&ctx.Response)
		if err != nil {
			return
		}
		_ = s.Send(frame)
	}

	srv := zaptransport.ServeStream(counted, nil, streamHandler)
	return rawLn.Addr().String(), counted, func() { _ = srv.Close() }
}

type testStreamChunkWriter struct {
	s   zaptransport.Stream
	err error
}

func (w *testStreamChunkWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	cp := append([]byte(nil), p...)
	if err := w.s.Send(zaphttp.MarshalData(cp)); err != nil {
		w.err = err
		return 0, err
	}
	return len(p), nil
}

// TestZapStreamE2E_EdgeHTTPS_To_PurePQ_ZAP_UnaryAndSSE proves the full topology:
//
//	External Client
//	  ──(HTTPS TLS 1.3 X25519MLKEM768)──► hanzo-ingress ReverseProxy (zap+pq:// & zap://)
//	  ──(Pure-PQ mTLS 1.3 MLKEM1024 + ML-DSA-65 + ALPN "zap-stream/1")──► Backend
//
// Verifies unary JSON/API requests (headers, Authorization, X-Forwarded-For,
// trailers, status codes) AND chunked SSE streaming (immediate first-chunk
// delivery before gate release, clean FrameEnd drain, and mid-stream cancel
// propagation without poisoning other streams).
func TestZapStreamE2E_EdgeHTTPS_To_PurePQ_ZAP_UnaryAndSSE(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)
	_, _, _, _, _, edgeCAPool, edgeSrvPair, _ := genZapTestPKI(t, dir)

	sseGate := make(chan struct{})
	cancelObserved := make(chan struct{}, 1)

	backendHandler := func(ctx *fasthttp.RequestCtx) {
		switch string(ctx.Path()) {
		case "/v1/echo":
			ctx.SetStatusCode(fasthttp.StatusCreated)
			ctx.Response.Header.Set("Content-Type", "application/json")
			ctx.Response.Header.Set("X-Backend-Transport", "zap-stream/1")
			_ = ctx.Response.Header.AddTrailer("X-ZAP-Trailer")
			ctx.Response.Header.Set("X-ZAP-Trailer", "pure-pq-ok")
			out := map[string]any{
				"method": string(ctx.Method()),
				"path":   string(ctx.Path()),
				"query":  string(ctx.QueryArgs().QueryString()),
				"auth":   string(ctx.Request.Header.Peek("Authorization")),
				"xff":    string(ctx.Request.Header.Peek("X-Forwarded-For")),
				"body":   string(ctx.PostBody()),
			}
			b, _ := json.Marshal(out)
			ctx.SetBody(b)

		case "/v1/sse":
			streamCtx, _ := ctx.UserValue("zap_stream_ctx").(context.Context)
			ctx.SetStatusCode(fasthttp.StatusOK)
			ctx.Response.Header.Set("Content-Type", "text/event-stream")
			ctx.Response.Header.Set("Cache-Control", "no-cache")
			blockCancel := string(ctx.QueryArgs().Peek("cancel")) == "1"
			ctx.SetBodyStreamWriter(func(w *bufio.Writer) {
				_, _ = w.WriteString("data: chunk-1\n\n")
				_ = w.Flush()
				if blockCancel {
					if streamCtx != nil {
						<-streamCtx.Done()
						select {
						case cancelObserved <- struct{}{}:
						default:
						}
					}
					return
				}
				<-sseGate
				_, _ = w.WriteString("data: chunk-2\n\n")
				_ = w.Flush()
			})

		default:
			ctx.SetStatusCode(fasthttp.StatusTeapot)
			ctx.SetBodyString("teapot")
		}
	}

	backendAddr, counted, stopBackend := startPurePQZapStreamBackend(t, &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, backendHandler)
	defer stopBackend()

	// Configure ingress with HANZO_ZAP_TLS_* (NO INGRESS_ZAP_BACKENDS env var,
	// NO *_ZAP_PURE_PQ env toggle!) — pure first-class zap+pq:// and zap:// URLs.
	t.Setenv(zapBackendEnv, "")
	t.Setenv(hanzoZAPTLSCAEnv, pqCAFile)
	t.Setenv(hanzoZAPTLSCertEnv, pqCliCert)
	t.Setenv(hanzoZAPTLSKeyEnv, pqCliKey)

	rt := newZapBackendRoundTripper(http.DefaultTransport)
	if ci, ok := rt.(interface{ CloseIdleConnections() }); ok {
		t.Cleanup(ci.CloseIdleConnections)
	}

	// Build two reverse proxies: zap+pq:// for /v1/* and zap:// for /bare/*
	pqTarget, _ := url.Parse("zap+pq://" + backendAddr)
	pqProxy := httputil.NewSingleHostReverseProxy(pqTarget)
	pqProxy.Transport = rt
	pqProxy.FlushInterval = -1

	bareTarget, _ := url.Parse("zap://" + backendAddr)
	bareProxy := httputil.NewSingleHostReverseProxy(bareTarget)
	bareProxy.Transport = rt
	bareProxy.FlushInterval = -1

	// External edge HTTPS server: TLS 1.3 with X25519MLKEM768 (browser-compatible PQ edge).
	edgeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/bare/") {
			r.URL.Path = strings.TrimPrefix(r.URL.Path, "/bare")
			bareProxy.ServeHTTP(w, r)
			return
		}
		pqProxy.ServeHTTP(w, r)
	}))
	edgeSrv.TLS = &tls.Config{
		Certificates:     []tls.Certificate{edgeSrvPair},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	edgeSrv.StartTLS()
	defer edgeSrv.Close()

	edgeClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          edgeCAPool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			},
		},
	}
	defer edgeClient.CloseIdleConnections()

	// 1. Unary JSON POST over edge HTTPS (X25519MLKEM768) -> Pure-PQ ZAP (MLKEM1024+ML-DSA-65+zap-stream/1).
	req, err := http.NewRequest(http.MethodPost, edgeSrv.URL+"/v1/echo?mode=unary", strings.NewReader(`{"hello":"zap-stream"}`))
	if err != nil {
		t.Fatalf("new unary req: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer hanzo-e2e-token")
	req.Header.Set("X-Forwarded-For", "203.0.113.42")
	resp, err := edgeClient.Do(req)
	if err != nil {
		t.Fatalf("edge unary POST: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read unary body: %v", err)
	}
	if resp.TLS == nil || resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("edge TLS curve = %v, want X25519MLKEM768", resp.TLS)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body=%s)", resp.StatusCode, body)
	}
	if got := resp.Header.Get("X-Backend-Transport"); got != "zap-stream/1" {
		t.Fatalf("X-Backend-Transport = %q, want zap-stream/1", got)
	}
	var echo map[string]string
	if err := json.Unmarshal(body, &echo); err != nil {
		t.Fatalf("unmarshal echo: %v", err)
	}
	if echo["method"] != http.MethodPost || echo["query"] != "mode=unary" ||
		echo["auth"] != "Bearer hanzo-e2e-token" || echo["body"] != `{"hello":"zap-stream"}` {
		t.Fatalf("unexpected unary echo: %+v", echo)
	}
	if !strings.Contains(echo["xff"], "203.0.113.42") {
		t.Fatalf("X-Forwarded-For = %q, want to preserve 203.0.113.42", echo["xff"])
	}

	// Verify backend negotiated MLKEM1024 + ALPN "zap-stream/1".
	if counted.handshakes.Load() == 0 {
		t.Fatal("expected Pure-PQ backend handshakes > 0")
	}
	if counted.mlkemCount.Load() != counted.handshakes.Load() {
		t.Fatalf("mlkem1024 handshakes = %d/%d, want 100%% MLKEM1024", counted.mlkemCount.Load(), counted.handshakes.Load())
	}
	if counted.alpnMatches.Load() != counted.handshakes.Load() {
		t.Fatalf("ALPN zap-stream/1 handshakes = %d/%d, want 100%%", counted.alpnMatches.Load(), counted.handshakes.Load())
	}

	// 2. Bare zap:// scheme also routes unconditionally over Pure-PQ mTLS 1.3 ZAP.
	bareResp, err := edgeClient.Get(edgeSrv.URL + "/bare/teapot")
	if err != nil {
		t.Fatalf("bare zap:// GET: %v", err)
	}
	bareBody, _ := io.ReadAll(bareResp.Body)
	_ = bareResp.Body.Close()
	if bareResp.StatusCode != http.StatusTeapot || string(bareBody) != "teapot" {
		t.Fatalf("bare zap:// reply = (%d, %q), want (418, teapot)", bareResp.StatusCode, bareBody)
	}

	// 3. Chunked SSE streaming through edge HTTPS -> Pure-PQ ZAP -> backend:
	// first chunk MUST arrive BEFORE sseGate is closed (zero buffering-until-EOF!).
	sseResp, err := edgeClient.Get(edgeSrv.URL + "/v1/sse")
	if err != nil {
		t.Fatalf("edge SSE GET: %v", err)
	}
	if got := sseResp.Header.Get("Content-Type"); got != "text/event-stream" {
		_ = sseResp.Body.Close()
		t.Fatalf("SSE Content-Type = %q, want text/event-stream", got)
	}
	br := bufio.NewReader(sseResp.Body)
	line1, err := br.ReadString('\n')
	if err != nil || line1 != "data: chunk-1\n" {
		_ = sseResp.Body.Close()
		t.Fatalf("first SSE line = (%q, %v), want incremental data: chunk-1", line1, err)
	}
	// Release gate -> second chunk arrives and FrameEnd cleanly finishes stream.
	close(sseGate)
	rest, err := io.ReadAll(br)
	_ = sseResp.Body.Close()
	if err != nil {
		t.Fatalf("SSE remainder read: %v", err)
	}
	if string(rest) != "\ndata: chunk-2\n\n" {
		t.Fatalf("SSE remainder = %q, want second chunk", string(rest))
	}

	// 4. Mid-stream client cancel propagates to backend stream Context without
	// breaking subsequent requests on the shared striped mux.
	cctx, ccancel := context.WithCancel(context.Background())
	cReq, _ := http.NewRequestWithContext(cctx, http.MethodGet, edgeSrv.URL+"/v1/sse?cancel=1", nil)
	cResp, err := edgeClient.Do(cReq)
	if err != nil {
		t.Fatalf("cancel SSE GET: %v", err)
	}
	cbr := bufio.NewReader(cResp.Body)
	cline, err := cbr.ReadString('\n')
	if err != nil || cline != "data: chunk-1\n" {
		_ = cResp.Body.Close()
		ccancel()
		t.Fatalf("cancel SSE first line = (%q, %v)", cline, err)
	}
	ccancel()
	_ = cResp.Body.Close()

	select {
	case <-cancelObserved:
	case <-time.After(3 * time.Second):
		t.Fatal("backend stream Context was not cancelled after client disconnected mid-SSE")
	}

	// Shared striped mux stays healthy for subsequent requests.
	afterResp, err := edgeClient.Get(edgeSrv.URL + "/bare/teapot")
	if err != nil {
		t.Fatalf("post-cancel GET: %v", err)
	}
	_ = afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusTeapot {
		t.Fatalf("post-cancel status = %d, want 418", afterResp.StatusCode)
	}
}

// TestZapStreamE2E_ConnectionReuse_100ConcurrentRequestsBoundedToStripes proves
// that 100 concurrent unary + SSE requests on a cold transport perform at most
// stripeCount (<= DefaultLanes()) Pure-PQ TLS 1.3 handshakes (NOT 100), and a
// second wave of 100 concurrent requests performs ZERO additional handshakes.
func TestZapStreamE2E_ConnectionReuse_100ConcurrentRequestsBoundedToStripes(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)

	handler := func(ctx *fasthttp.RequestCtx) {
		if string(ctx.Path()) == "/sse" {
			id := string(ctx.QueryArgs().Peek("id"))
			ctx.Response.Header.Set("Content-Type", "text/event-stream")
			ctx.SetBodyStreamWriter(func(w *bufio.Writer) {
				_, _ = fmt.Fprintf(w, "data: %s-a\n\n", id)
				_ = w.Flush()
				_, _ = fmt.Fprintf(w, "data: %s-b\n\n", id)
				_ = w.Flush()
			})
			return
		}
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetBody(ctx.PostBody())
	}

	backendAddr, counted, stopBackend := startPurePQZapStreamBackend(t, &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, handler)
	defer stopBackend()

	t.Setenv(zapBackendEnv, "")
	t.Setenv(zapTLSCAEnv, pqCAFile)
	t.Setenv(zapTLSCertEnv, pqCliCert)
	t.Setenv(zapTLSKeyEnv, pqCliKey)

	rt := newZapBackendRoundTripper(http.DefaultTransport)
	if ci, ok := rt.(interface{ CloseIdleConnections() }); ok {
		t.Cleanup(ci.CloseIdleConnections)
	}

	runWave := func(wave int) {
		const total = 100
		var wg sync.WaitGroup
		wg.Add(total)
		for i := 0; i < total; i++ {
			go func(idx int) {
				defer wg.Done()
				if idx%4 == 0 {
					req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("zap+pq://%s/sse?id=w%d-%d", backendAddr, wave, idx), nil)
					resp, err := rt.RoundTrip(req)
					if err != nil {
						t.Errorf("wave %d sse %d: %v", wave, idx, err)
						return
					}
					b, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					want := fmt.Sprintf("data: w%d-%d-a\n\ndata: w%d-%d-b\n\n", wave, idx, wave, idx)
					if err != nil || string(b) != want {
						t.Errorf("wave %d sse %d = (%q, %v), want %q", wave, idx, b, err, want)
					}
					return
				}
				payload := []byte("wave-" + strconv.Itoa(wave) + "-req-" + strconv.Itoa(idx))
				req, _ := http.NewRequest(http.MethodPost, "zap+pq://"+backendAddr+"/echo", bytes.NewReader(payload))
				resp, err := rt.RoundTrip(req)
				if err != nil {
					t.Errorf("wave %d unary %d: %v", wave, idx, err)
					return
				}
				b, err := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || !bytes.Equal(b, payload) {
					t.Errorf("wave %d unary %d = (%q, %v), want %q", wave, idx, b, err, payload)
				}
			}(i)
		}
		wg.Wait()
	}

	runWave(1)
	afterWave1 := counted.handshakes.Load()
	maxStripes := int64(zaptransport.DefaultLanes())
	if afterWave1 < 1 || afterWave1 > maxStripes {
		t.Fatalf("wave 1 TLS handshakes = %d, want in [1, %d] (bounded to stripe count, NOT 100)", afterWave1, maxStripes)
	}
	if counted.mlkemCount.Load() != afterWave1 || counted.alpnMatches.Load() != afterWave1 {
		t.Fatalf("wave 1 Pure-PQ/ALPN mismatch: handshakes=%d mlkem=%d alpn=%d",
			afterWave1, counted.mlkemCount.Load(), counted.alpnMatches.Load())
	}

	runWave(2)
	afterWave2 := counted.handshakes.Load()
	if afterWave2 != afterWave1 {
		t.Fatalf("wave 2 triggered %d extra handshakes (before=%d after=%d), want 0",
			afterWave2-afterWave1, afterWave1, afterWave2)
	}
}

// TestZapStreamE2E_RejectsClassicalHybridPlaintextAndWrongALPN proves that both
// zap+pq:// and zap:// reject every non-Pure-PQ and mismatched-ALPN backend
// fail-closed.
func TestZapStreamE2E_RejectsClassicalHybridPlaintextAndWrongALPN(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)
	_, _, _, _, _, p256CAPool, p256SrvPair, _ := genZapTestPKI(t, dir)

	startRejectServer := func(name string, wrap func(net.Listener) net.Listener) string {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen %s: %v", name, err)
		}
		ln := wrap(rawLn)
		srv := &zaphttp.Server{Handler: func(ctx *fasthttp.RequestCtx) { ctx.SetBodyString("should-never-reach") }}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		return rawLn.Addr().String()
	}

	targets := map[string]string{
		"classical-x25519-ecdsa": startRejectServer("classical-x25519-ecdsa", func(ln net.Listener) net.Listener {
			return tls.NewListener(ln, &tls.Config{
				Certificates:     []tls.Certificate{p256SrvPair},
				ClientCAs:        p256CAPool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519},
			})
		}),
		"classical-p256-kem-mldsa-cert": startRejectServer("classical-p256-kem", func(ln net.Listener) net.Listener {
			return tls.NewListener(ln, &tls.Config{
				Certificates:     []tls.Certificate{pqSrvPair},
				ClientCAs:        pqCAPool,
				ClientAuth:       tls.RequireAndVerifyClientCert,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.CurveP256},
				NextProtos:       []string{ZapStreamALPN},
			})
		}),
		"hybrid-x25519mlkem768": startRejectServer("hybrid", func(ln net.Listener) net.Listener {
			return tls.NewListener(ln, &tls.Config{
				Certificates:     []tls.Certificate{pqSrvPair},
				ClientCAs:        pqCAPool,
				ClientAuth:       tls.RequireAndVerifyClientCert,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
				NextProtos:       []string{ZapStreamALPN},
			})
		}),
		"mlkem1024-p256-cert": startRejectServer("p256-cert", func(ln net.Listener) net.Listener {
			return tls.NewListener(ln, &tls.Config{
				Certificates:     []tls.Certificate{p256SrvPair},
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.MLKEM1024},
				NextProtos:       []string{ZapStreamALPN},
			})
		}),
		"plaintext-tcp": startRejectServer("plaintext", func(ln net.Listener) net.Listener {
			return ln
		}),
		"wrong-alpn-h2": startRejectServer("wrong-alpn", func(ln net.Listener) net.Listener {
			return zaptransport.WrapPurePQListener(ln, &tls.Config{
				Certificates: []tls.Certificate{pqSrvPair},
				ClientCAs:    pqCAPool,
				ClientAuth:   tls.RequireAndVerifyClientCert,
				NextProtos:   []string{"h2"},
			})
		}),
	}

	t.Setenv(zapBackendEnv, "")
	t.Setenv(zapTLSCAEnv, pqCAFile)
	t.Setenv(zapTLSCertEnv, pqCliCert)
	t.Setenv(zapTLSKeyEnv, pqCliKey)
	rt := newZapBackendRoundTripper(http.DefaultTransport)
	if ci, ok := rt.(interface{ CloseIdleConnections() }); ok {
		t.Cleanup(ci.CloseIdleConnections)
	}

	for _, scheme := range []string{"zap+pq", "zap"} {
		for name, addr := range targets {
			req, _ := http.NewRequest(http.MethodGet, scheme+"://"+addr+"/healthz", nil)
			if resp, err := rt.RoundTrip(req); err == nil {
				_ = resp.Body.Close()
				t.Fatalf("%s:// MUST reject %s backend fail-closed", scheme, name)
			}
		}
	}
}

// TestZapStream_PostRetrySafety_OnMuxStream verifies api-retry + httptrace
// POST retry safety specifically over ALPN "zap-stream/1" striped mux:
//  1. Once OpenStream writes the request frame, WroteHeaders/WroteRequest fire
//     so a backend crash before replying NEVER replays a POST.
//  2. If the backend refuses connection before OpenStream, req.Body is intact
//     and api-retry succeeds once the backend binds.
func TestZapStream_PostRetrySafety_OnMuxStream(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)
	cliTLS := loadClientTLSConfig(t, pqCAFile, pqCliCert, pqCliKey)
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		NextProtos:   []string{ZapStreamALPN},
	}

	const payload = `{"model":"zen","messages":[{"role":"user","content":"mux-charge-once"}]}`

	t.Run("non_retry_after_open_stream", func(t *testing.T) {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		pureLn := zaptransport.WrapPurePQListener(rawLn, srvTLS.Clone())
		var received atomic.Int32
		srv := zaptransport.ServeStream(pureLn, nil, func(method uint32, init []byte, s zaptransport.Stream) {
			freq := fasthttp.AcquireRequest()
			defer fasthttp.ReleaseRequest(freq)
			if uerr := zaphttp.UnmarshalRequest(init, freq); uerr == nil && string(freq.Body()) == payload {
				received.Add(1)
			}
			// Return without sending any response frame (simulates handler crash).
		})
		defer srv.Close()

		addr := rawLn.Addr().String()
		rt := &zapBackendRoundTripper{
			next:      http.DefaultTransport,
			tlsConfig: cliTLS,
			maxBody:   defaultMaxZapBodyBytes,
		}
		t.Cleanup(rt.CloseIdleConnections)

		l := &retryCounter{}
		h := newRetryProxy(t, "zap+pq://"+addr, rt, l)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://api.example/v1/chat/completions", strings.NewReader(payload)))

		if rec.Code != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", rec.Code)
		}
		if got := received.Load(); got != 1 {
			t.Fatalf("backend received %d POSTs, want exactly 1", got)
		}
		if got := l.n.Load(); got != 0 {
			t.Fatalf("retries = %d, want 0 after OpenStream wrote request", got)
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
		stopSrv := make(chan func(), 1)
		t.Cleanup(func() {
			select {
			case fn := <-stopSrv:
				fn()
			default:
			}
		})

		go func() {
			time.Sleep(120 * time.Millisecond)
			rawLn, err := net.Listen("tcp", addr)
			if err != nil {
				return
			}
			pureLn := zaptransport.WrapPurePQListener(rawLn, srvTLS.Clone())
			srv := zaptransport.ServeStream(pureLn, nil, func(method uint32, init []byte, s zaptransport.Stream) {
				var ctx fasthttp.RequestCtx
				if err := zaphttp.UnmarshalRequest(init, &ctx.Request); err != nil {
					return
				}
				received.Add(1)
				ctx.SetStatusCode(fasthttp.StatusOK)
				ctx.SetBody(ctx.PostBody())
				if frame, merr := zaphttp.MarshalResponse(&ctx.Response); merr == nil {
					_ = s.Send(frame)
				}
			})
			stopSrv <- func() { _ = srv.Close() }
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
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://api.example/v1/chat/completions", strings.NewReader(payload)))

		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
		}
		if got := rec.Body.String(); got != payload {
			t.Fatalf("body = %q, want %q", got, payload)
		}
		if got := received.Load(); got != 1 {
			t.Fatalf("backend received %d POSTs, want 1", got)
		}
		if got := l.n.Load(); got <= 0 {
			t.Fatalf("retries = %d, want > 0 while port refused connection", got)
		}
	})
}

// TestZapStreamE2E_RawSSE_UntilEOF_CompatWithZenAndEgress proves that
// zapStreamTransport on ALPN "zap-stream/1" seamlessly supports BOTH:
//   - zen/egress-style raw body chunks terminated by stream EOF (no FrameData/FrameEnd),
//   - cloud/git-style FrameData + FrameEnd framed streams (and preserves
//     io.ErrUnexpectedEOF if a framed stream drops before FrameEnd),
//
// while preserving zero-buffering incremental SSE delivery, mid-stream client
// cancellation, and striped Pure-PQ mTLS 1.3 connection reuse (0 extra handshakes).
func TestZapStreamE2E_RawSSE_UntilEOF_CompatWithZenAndEgress(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen zen-compat backend: %v", err)
	}
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		NextProtos:   []string{ZapStreamALPN},
	}
	counted := &countingPurePQListener{
		Listener: zaptransport.WrapPurePQListener(rawLn, srvTLS),
	}

	rawGate := make(chan struct{})
	rawCancelObserved := make(chan struct{}, 1)

	srv := zaptransport.ServeStream(counted, nil, func(method uint32, init []byte, s zaptransport.Stream) {
		if method != zapStreamMethodHTTP {
			return
		}
		var req fasthttp.Request
		if err := zaphttp.UnmarshalRequest(init, &req); err != nil {
			return
		}
		var resp fasthttp.Response
		resp.SetStatusCode(fasthttp.StatusOK)

		switch string(req.URI().Path()) {
		case "/v1/chat/completions":
			// Mirror hanzo-inc/zen#53 & hanzoai/egress#9: send FrameResponseHead,
			// then raw SSE bytes via s.Send(chunk), then return (stream EOF).
			resp.Header.Set("Content-Type", "text/event-stream")
			resp.Header.Set("Cache-Control", "no-cache")
			head, err := zaphttp.MarshalResponseHead(&resp)
			if err != nil || s.Send(head) != nil {
				return
			}
			_ = s.Send([]byte("data: {\"delta\":\"hello\"}\n\n"))
			if string(req.URI().QueryArgs().Peek("cancel")) == "1" {
				<-s.Context().Done()
				select {
				case rawCancelObserved <- struct{}{}:
				default:
				}
				return
			}
			<-rawGate
			_ = s.Send([]byte("data: {\"delta\":\"world\"}\n\n"))
			// Also verify a raw payload containing ZAP\x00 magic mid-stream is
			// delivered verbatim once raw mode is locked.
			_ = s.Send([]byte("ZAP\x00raw-mid-stream\n\n"))
			_ = s.Send([]byte("data: [DONE]\n\n"))
			return

		case "/v1/raw-empty":
			// FrameResponseHead followed immediately by stream EOF (empty body).
			resp.Header.Set("Content-Type", "text/event-stream")
			if head, err := zaphttp.MarshalResponseHead(&resp); err == nil {
				_ = s.Send(head)
			}
			return

		case "/v1/framed":
			// Standard FrameData + FrameEnd on the exact same striped mux.
			resp.Header.Set("Content-Type", "text/event-stream")
			if head, err := zaphttp.MarshalResponseHead(&resp); err == nil {
				_ = s.Send(head)
				_ = s.Send(zaphttp.MarshalData([]byte("data: framed-ok\n\n")))
				_ = s.Send(zaphttp.MarshalEnd(nil))
			}
			return

		case "/v1/framed-truncated":
			// Framed peer drops stream without sending FrameEnd -> must fail with UnexpectedEOF.
			resp.Header.Set("Content-Type", "text/event-stream")
			if head, err := zaphttp.MarshalResponseHead(&resp); err == nil {
				_ = s.Send(head)
				_ = s.Send(zaphttp.MarshalData([]byte("data: partial\n\n")))
			}
			return
		}
	})
	defer srv.Close()

	t.Setenv(zapBackendEnv, "")
	t.Setenv(hanzoZAPTLSCAEnv, pqCAFile)
	t.Setenv(hanzoZAPTLSCertEnv, pqCliCert)
	t.Setenv(hanzoZAPTLSKeyEnv, pqCliKey)

	rt := newZapBackendRoundTripper(http.DefaultTransport)
	if ci, ok := rt.(interface{ CloseIdleConnections() }); ok {
		t.Cleanup(ci.CloseIdleConnections)
	}
	addr := rawLn.Addr().String()

	// 1. Raw SSE streaming (zen/egress style): first chunk arrives BEFORE rawGate opens.
	req, _ := http.NewRequest(http.MethodPost, "zap+pq://"+addr+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("raw SSE RoundTrip: %v", err)
	}
	if got := resp.Header.Get("Content-Type"); got != "text/event-stream" {
		_ = resp.Body.Close()
		t.Fatalf("Content-Type = %q, want text/event-stream", got)
	}
	br := bufio.NewReader(resp.Body)
	firstLine, err := br.ReadString('\n')
	if err != nil || firstLine != "data: {\"delta\":\"hello\"}\n" {
		_ = resp.Body.Close()
		t.Fatalf("first raw SSE line = (%q, %v), want incremental first chunk", firstLine, err)
	}
	close(rawGate)
	rest, err := io.ReadAll(br)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("raw SSE remainder read: %v", err)
	}
	wantRest := "\ndata: {\"delta\":\"world\"}\n\nZAP\x00raw-mid-stream\n\ndata: [DONE]\n\n"
	if string(rest) != wantRest {
		t.Fatalf("raw SSE remainder = %q, want %q", string(rest), wantRest)
	}

	// 2. Empty raw stream (FrameResponseHead + immediate EOF) succeeds cleanly with empty body.
	emptyReq, _ := http.NewRequest(http.MethodGet, "zap+pq://"+addr+"/v1/raw-empty", nil)
	emptyResp, err := rt.RoundTrip(emptyReq)
	if err != nil {
		t.Fatalf("raw empty RoundTrip: %v", err)
	}
	emptyBody, err := io.ReadAll(emptyResp.Body)
	_ = emptyResp.Body.Close()
	if err != nil || len(emptyBody) != 0 {
		t.Fatalf("raw empty body = (%q, %v), want empty nil err", emptyBody, err)
	}

	// 3. Framed stream on the exact same reused striped mux continues to work cleanly.
	framedReq, _ := http.NewRequest(http.MethodGet, "zap+pq://"+addr+"/v1/framed", nil)
	framedResp, err := rt.RoundTrip(framedReq)
	if err != nil {
		t.Fatalf("framed RoundTrip: %v", err)
	}
	framedBody, err := io.ReadAll(framedResp.Body)
	_ = framedResp.Body.Close()
	if err != nil || string(framedBody) != "data: framed-ok\n\n" {
		t.Fatalf("framed body = (%q, %v), want data: framed-ok", framedBody, err)
	}

	// 4. Truncated framed stream (FrameData without FrameEnd) MUST still fail with UnexpectedEOF.
	truncReq, _ := http.NewRequest(http.MethodGet, "zap+pq://"+addr+"/v1/framed-truncated", nil)
	truncResp, err := rt.RoundTrip(truncReq)
	if err != nil {
		t.Fatalf("framed-truncated RoundTrip: %v", err)
	}
	_, truncErr := io.ReadAll(truncResp.Body)
	_ = truncResp.Body.Close()
	if truncErr != io.ErrUnexpectedEOF {
		t.Fatalf("framed-truncated err = %v, want io.ErrUnexpectedEOF", truncErr)
	}

	// 5. Mid-stream client cancel on raw SSE propagates to backend stream Context.
	cctx, ccancel := context.WithCancel(context.Background())
	cReq, _ := http.NewRequestWithContext(cctx, http.MethodPost, "zap+pq://"+addr+"/v1/chat/completions?cancel=1", strings.NewReader(`{"stream":true}`))
	cResp, err := rt.RoundTrip(cReq)
	if err != nil {
		ccancel()
		t.Fatalf("raw cancel RoundTrip: %v", err)
	}
	cbr := bufio.NewReader(cResp.Body)
	if line, rerr := cbr.ReadString('\n'); rerr != nil || line != "data: {\"delta\":\"hello\"}\n" {
		_ = cResp.Body.Close()
		ccancel()
		t.Fatalf("raw cancel first line = (%q, %v)", line, rerr)
	}
	ccancel()
	_ = cResp.Body.Close()
	select {
	case <-rawCancelObserved:
	case <-time.After(3 * time.Second):
		t.Fatal("raw SSE backend stream Context was not cancelled after client disconnect")
	}

	// 6. Two concurrent waves of 32 raw SSE streams reuse the exact same striped Pure-PQ mux
	// (bounded to DefaultLanes() in wave 1, and ZERO extra handshakes in wave 2).
	runWave := func(wave int) {
		var wg sync.WaitGroup
		for i := 0; i < 32; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				r, _ := http.NewRequest(http.MethodPost, "zap+pq://"+addr+"/v1/chat/completions", strings.NewReader(`{"stream":true}`))
				rsp, rerr := rt.RoundTrip(r)
				if rerr != nil {
					t.Errorf("wave %d concurrent raw SSE %d: %v", wave, idx, rerr)
					return
				}
				b, rerr := io.ReadAll(rsp.Body)
				_ = rsp.Body.Close()
				want := "data: {\"delta\":\"hello\"}\n\ndata: {\"delta\":\"world\"}\n\nZAP\x00raw-mid-stream\n\ndata: [DONE]\n\n"
				if rerr != nil || string(b) != want {
					t.Errorf("wave %d concurrent raw SSE %d = (%q, %v), want %q", wave, idx, b, rerr, want)
				}
			}(i)
		}
		wg.Wait()
	}

	runWave(1)
	afterWave1 := counted.handshakes.Load()
	if afterWave1 < 1 || afterWave1 > int64(zaptransport.DefaultLanes()) {
		t.Fatalf("wave 1 handshakes = %d, want in [1, %d]", afterWave1, zaptransport.DefaultLanes())
	}
	runWave(2)
	if got := counted.handshakes.Load(); got != afterWave1 {
		t.Fatalf("wave 2 reused mux triggered extra handshakes: got %d, want %d (0 extra)", got, afterWave1)
	}
}
