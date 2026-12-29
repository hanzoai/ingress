// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

// A legacy peer completes strict mTLS without ALPN, consumes the entire
// request, then stops reading AND writing, including TLS close_notify.
func TestZapProbeBudgetLegacyBlackhole(t *testing.T) {
	_, cert, key, roots, serverCert := genZapMLDSA65PKI(t, t.TempDir())
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := zaptransport.PurePQTLSConfig(&tls.Config{Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true})
	tr := newZapStreamTransport("cloud.zt:9653", &tls.Config{ServerName: "127.0.0.1", RootCAs: roots, Certificates: []tls.Certificate{pair}}, 0)
	tr.probeTimeout = 200 * time.Millisecond
	tr.readTimeout = 3 * time.Second
	defer tr.CloseIdle()
	client, peer := net.Pipe()
	defer peer.Close()
	defer client.Close()
	watchdog := time.AfterFunc(2*time.Second, func() { peer.Close() })
	defer watchdog.Stop()
	dials := 0
	defer ingressfabric.SetDialerForTest(func(context.Context, string) (net.Conn, error) { dials++; return client, nil })()
	read := make(chan error, 1)
	go func() {
		s := tls.Server(peer, cfg)
		_, err := readZapFrameInto(bufio.NewReader(s), nil)
		read <- err
	}()
	req, _ := http.NewRequest("GET", "https://cloud.zt/v1/iam/.well-known/jwks", nil)
	start := time.Now()
	_, err = tr.RoundTrip(req)
	if elapsed := time.Since(start); err == nil || elapsed > time.Second || dials != 1 {
		t.Fatalf("probe err=%v elapsed=%s dials=%d", err, elapsed, dials)
	}
	if e := <-read; e != nil {
		t.Fatal(e)
	}
	if tr.legacy == nil || len(tr.legacy.idle) != 0 {
		t.Fatal("stalled legacy connection retained")
	}
}

func TestZapProbeBudgetAfterHead(t *testing.T) {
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
	tr := &zapStreamTransport{mux: old, readTimeout: 2 * time.Second, probeTimeout: 100 * time.Millisecond, maxBody: 1024}
	defer tr.CloseIdle()
	req, _ := http.NewRequest("GET", "https://cloud.zt/readyz", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	start := time.Now()
	if _, err = io.ReadAll(resp.Body); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("stalled probe body: %v", err)
	}
	if !old.IsClosed() {
		t.Fatal("expired body retained old mux")
	}
	select {
	case <-resp.Body.(*zapMuxStreamBody).pump.ch:
	case <-time.After(time.Second):
		t.Fatal("stalled read pump")
	}
}

func TestZapPoolHandshakeBudget(t *testing.T) {
	for _, mode := range []string{"legacy", "native"} {
		t.Run(mode, func(t *testing.T) {
			client, peer := net.Pipe()
			defer client.Close()
			defer peer.Close()
			watchdog := time.AfterFunc(2*time.Second, func() { peer.Close() })
			defer watchdog.Stop()
			defer ingressfabric.SetDialerForTest(func(context.Context, string) (net.Conn, error) { return client, nil })()
			cfg := &tls.Config{ServerName: "cloud.zt"}
			var err error
			start := time.Now()
			if mode == "legacy" {
				tr := newPQZapTransport("cloud.zt:9653", cfg, 0)
				tr.dialTimeout = 80 * time.Millisecond
				_, err = tr.acquireConn(context.Background())
			} else {
				tr := newPQNativeZapTransport("cloud.zt:9653", cfg, 0)
				tr.dialTimeout = 80 * time.Millisecond
				_, err = tr.acquireConn(context.Background())
			}
			if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
				t.Fatalf("handshake: %v after %s", err, time.Since(start))
			}
		})
	}
}

// The production stripe width can reach four. All four peers finish strict
// mTLS and then disappear without consuming TLS close_notify.
func TestZapDrainedStripeRetirement(t *testing.T) {
	_, cert, key, roots, serverCert := genZapMLDSA65PKI(t, t.TempDir())
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := zaptransport.PurePQTLSConfig(&tls.Config{Certificates: []tls.Certificate{serverCert}, NextProtos: []string{ZapStreamALPN}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots, SessionTicketsDisabled: true})
	tr := newZapStreamTransport("cloud.zt:9653", &tls.Config{ServerName: "127.0.0.1", RootCAs: roots, Certificates: []tls.Certificate{pair}}, 0)
	tr.lanes = 4
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 4)
	defer ingressfabric.SetDialerForTest(func(context.Context, string) (net.Conn, error) {
		client, peer := net.Pipe()
		t.Cleanup(func() { peer.Close(); client.Close() })
		go func() { done <- tls.Server(peer, cfg).HandshakeContext(ctx) }()
		return client, nil
	})()
	old, _, err := tr.acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for range tr.lanes {
		if e := <-done; e != nil {
			t.Fatal(e)
		}
	}
	if err := zaptransport.VerifyPurePQTLSState(old.TLS()); err != nil {
		t.Fatal(err)
	}
	tr.releaseMux(old)
	start := time.Now()
	tr.CloseIdle()
	if d := time.Since(start); d > time.Second || !old.IsClosed() {
		t.Fatalf("drained stripe retained after %s", d)
	}
}
