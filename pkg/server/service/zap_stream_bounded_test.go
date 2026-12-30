package service

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

func TestZapStalledGeneration(t *testing.T) {
	testZapGenerationDrain(t, false)
}

func TestZapFabricGenerationExpiry(t *testing.T) {
	testZapGenerationDrain(t, true)
}

func testZapGenerationDrain(t *testing.T, expire bool) {
	t.Helper()
	_, cert, key, roots, serverCert := genZapMLDSA65PKI(t, t.TempDir())
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	server := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		NextProtos: []string{ZapStreamALPN}, SessionTicketsDisabled: true,
	})
	tr := newZapStreamTransport("cloud.zt:9653", &tls.Config{ServerName: "127.0.0.1", RootCAs: roots, Certificates: []tls.Certificate{pair}}, 0)
	tr.lanes = 1
	tr.probeTimeout = 150 * time.Millisecond
	if expire {
		tr.lanes = 2
		tr.probeTimeout = 2 * time.Second
	}
	tr.readTimeout = 3 * time.Second
	var dials, posts atomic.Int32
	started := make(chan struct{})
	resume := make(chan struct{})
	finish := make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	defer ingressfabric.SetDialerForTest(func(_ context.Context, _ string) (net.Conn, error) {
		id := dials.Add(1)
		a, b := net.Pipe()
		t.Cleanup(func() { a.Close(); b.Close() })
		go func() {
			tc := tls.Server(b, server)
			if tc.HandshakeContext(ctx) != nil {
				b.Close()
				return
			}
			zaptransport.NewStreamConn(tc, nil, func(_ uint32, init []byte, s zaptransport.Stream) {
				var req fasthttp.Request
				if zaphttp.UnmarshalRequest(init, &req) != nil {
					return
				}
				var resp fasthttp.Response
				if req.Header.IsPost() {
					if posts.Add(1) != 1 {
						return
					}
					close(started)
					select {
					case <-resume:
					case <-ctx.Done():
						return
					}
					head, _ := zaphttp.MarshalResponseHead(&resp)
					if s.Send(head) != nil {
						return
					}
					select {
					case <-finish:
					case <-ctx.Done():
						return
					}
					_ = s.Send(zaphttp.MarshalData([]byte("token")))
					_ = s.Send(zaphttp.MarshalEnd(nil))
					return
				}
				if id <= int32(tr.lanes) {
					// No response, even after the client half-closes.
					<-ctx.Done()
					return
				}
				resp.SetBodyString("ok")
				frame, _ := zaphttp.MarshalResponse(&resp)
				_ = s.Send(frame)
			})
		}()
		return a, nil
	})()
	defer tr.CloseIdle()
	type result struct {
		resp *http.Response
		err  error
	}
	done := make(chan result, 1)
	post, _ := http.NewRequestWithContext(ctx, "POST", "https://cloud.zt/v1/chat/completions", strings.NewReader("request"))
	go func() { resp, err := tr.RoundTrip(post); done <- result{resp, err} }()
	select {
	case <-started:
	case r := <-done:
		t.Fatalf("unexpected early inference result: %v", r.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	tr.mu.Lock()
	old := tr.mux
	if expire {
		if left := time.Until(old.reuseUntil); left <= 0 || left > 10*time.Second {
			tr.mu.Unlock()
			t.Fatalf("unexpected fabric lifetime %v", left)
		}
		old.reuseUntil = time.Now().Add(-time.Second)
	}
	tr.mu.Unlock()
	probe, _ := http.NewRequestWithContext(ctx, "GET", "https://cloud.zt/readyz", nil)
	if !expire {
		before := time.Now()
		if _, err := tr.RoundTrip(probe); !errors.Is(err, context.DeadlineExceeded) || time.Since(before) > time.Second {
			t.Fatalf("probe not bounded: %v (%s)", err, time.Since(before))
		}
	}
	if old.IsClosed() {
		t.Fatal("dropped concurrent inference")
	}
	close(resume)
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer r.resp.Body.Close()
	health, err := tr.RoundTrip(probe)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(health.Body)
	health.Body.Close()
	if err != nil || string(data) != "ok" || old.IsClosed() {
		t.Fatalf("failed recovery while streaming: %q, %v, retired closed=%v", data, err, old.IsClosed())
	}
	close(finish)
	data, err = io.ReadAll(r.resp.Body)
	if err != nil || string(data) != "token" {
		t.Fatalf("lost token: %q, %v", data, err)
	}
	if !old.IsClosed() || posts.Load() != 1 || dials.Load() != 2*int32(tr.lanes) {
		t.Fatalf("retired closed=%v posts=%d dials=%d", old.IsClosed(), posts.Load(), dials.Load())
	}
}

func TestZapStalledLaneWrite(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	defer a.Close()
	socket := zapLaneSocket{Conn: a, timeout: 25 * time.Millisecond}
	start := time.Now()
	if _, err := socket.Write([]byte("blocked")); err == nil || time.Since(start) > time.Second {
		t.Fatalf("unbounded write: %v", err)
	}
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("lane left open: %v", err)
	}
}

func TestZapStalledBodyDrain(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	gate := make(chan struct{})
	defer close(gate)
	srv := zaptransport.NewStreamConn(b, nil, func(_ uint32, _ []byte, s zaptransport.Stream) {
		head, _ := zaphttp.MarshalResponseHead(&fasthttp.Response{})
		_ = s.Send(head)
		<-gate
	})
	defer srv.Close()
	old := &zapMuxGeneration{Conn: zaptransport.NewConn(a, nil)}
	tr := &zapStreamTransport{mux: old, readTimeout: 100 * time.Millisecond, probeTimeout: 50 * time.Millisecond, maxBody: 1024}
	defer tr.CloseIdle()
	req, _ := http.NewRequest("GET", "https://cloud.zt/health", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	body := resp.Body.(*zapMuxStreamBody)
	if body.ctx.Err() != nil {
		t.Fatal("header budget canceled response body")
	}
	_ = body.Close()
	_ = body.Close()
	select {
	case <-body.pump.ch:
	case <-time.After(time.Second):
		t.Fatal("stalled pump did not exit")
	}
	if !old.IsClosed() {
		t.Fatal("unacknowledged half-close retained idle mux")
	}
}

type expireOnUpload struct {
	io.ReadCloser
	until *time.Time
}

func (b expireOnUpload) Close() error {
	*b.until = time.Now().Add(-time.Second)
	return b.ReadCloser.Close()
}

func TestZapFabricPostExpiry(t *testing.T) {
	t.Run("legacy", func(t *testing.T) { testZapFabricPostExpiry(t, false) })
	t.Run("striped", func(t *testing.T) { testZapFabricPostExpiry(t, true) })
}

func testZapFabricPostExpiry(t *testing.T, mux bool) {
	if !zapReuseUntil("127.0.0.1:9653").IsZero() {
		t.Fatal("direct backend given a fabric lifetime")
	}
	_, cert, key, roots, serverCert := genZapMLDSA65PKI(t, t.TempDir())
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{serverCert}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
	}
	var posts, dials atomic.Int32
	handler := func(ctx *fasthttp.RequestCtx) {
		if ctx.IsPost() {
			posts.Add(1)
		}
		ctx.SetBody(ctx.PostBody())
	}
	var addr string
	if mux {
		var stop func()
		addr, _, stop = startPurePQZapStreamBackend(t, cfg, handler)
		defer stop()
	} else {
		raw, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer raw.Close()
		addr = raw.Addr().String()
		srv := &zaphttp.Server{Handler: handler}
		go func() { _ = srv.Serve(zaptransport.WrapPurePQListener(raw, cfg)) }()
		defer srv.Close()
	}
	defer ingressfabric.SetDialerForTest(func(ctx context.Context, svc string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	})()
	tr := newZapStreamTransport("cloud.zt:9653", &tls.Config{ServerName: "127.0.0.1", RootCAs: roots, Certificates: []tls.Certificate{pair}}, 0)
	tr.lanes = 1
	defer tr.CloseIdle()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var until *time.Time
	for i, want := range []int32{1, 1, 2, 3, 4} {
		req, _ := http.NewRequestWithContext(ctx, "POST", "zap+pq://cloud.zt:9653/submit", strings.NewReader("payload"))
		if i == 4 {
			req.Body = expireOnUpload{req.Body, until}
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(data) != "payload" || posts.Load() != int32(i+1) || dials.Load() != want {
			t.Fatalf("step %d: response %q err=%v posts=%d dials=%d", i, data, err, posts.Load(), dials.Load())
		}
		if mux {
			until = &tr.mux.reuseUntil
		} else {
			if tr.legacy == nil || len(tr.legacy.idle) != 1 {
				t.Fatal("expected one empty-ALPN pooled connection")
			}
			until = &tr.legacy.idle[0].reuseUntil
		}
		if left := time.Until(*until); left <= 0 || left > 10*time.Second {
			t.Fatalf("unexpected pooled lifetime %v", left)
		}
		if i == 1 || i == 2 {
			*until = time.Now().Add(-time.Second)
		}
	}
}
