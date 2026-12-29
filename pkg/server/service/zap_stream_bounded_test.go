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
				if id == 1 {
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
	tr.mu.Unlock()
	probe, _ := http.NewRequestWithContext(ctx, "GET", "https://cloud.zt/readyz", nil)
	before := time.Now()
	if _, err := tr.RoundTrip(probe); !errors.Is(err, context.DeadlineExceeded) || time.Since(before) > time.Second {
		t.Fatalf("probe not bounded: %v (%s)", err, time.Since(before))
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
	if !old.IsClosed() || posts.Load() != 1 || dials.Load() != 2 {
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
