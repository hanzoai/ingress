// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zaptransport "zap-proto.io/go/transport"
)

// A peer completes strict Pure-PQ mTLS, consumes the entire native binary ZAP
// OpRequest, then stops reading AND writing, including TLS close_notify.
func TestZapProbeBudgetNativeBlackhole(t *testing.T) {
	_, cert, key, roots, serverCert := genZapMLDSA65PKI(t, t.TempDir())
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates:           []tls.Certificate{serverCert},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              roots,
		SessionTicketsDisabled: true,
	})
	tr := newPQNativeZapTransport("cloud.zt:9653", &tls.Config{
		ServerName:   "127.0.0.1",
		RootCAs:      roots,
		Certificates: []tls.Certificate{pair},
	}, 0)
	tr.probeTimeout = 600 * time.Millisecond
	tr.readTimeout = 5 * time.Second
	defer tr.CloseIdle()

	client, peer := net.Pipe()
	defer peer.Close()
	defer client.Close()
	watchdog := time.AfterFunc(4*time.Second, func() { peer.Close() })
	defer watchdog.Stop()

	dials := 0
	defer ingressfabric.SetDialerForTest(func(context.Context, string) (net.Conn, error) { dials++; return client, nil })()

	read := make(chan error, 1)
	go func() {
		s := tls.Server(peer, cfg)
		_, err := readZapFrameInto(bufio.NewReader(s), nil)
		read <- err
	}()

	req, _ := http.NewRequest("GET", "zap+pq://cloud.zt:9653/v1/iam/.well-known/jwks", nil)
	start := time.Now()
	_, err = tr.RoundTrip(req)
	if elapsed := time.Since(start); err == nil || elapsed > 3*time.Second || dials != 1 {
		t.Fatalf("probe err=%v elapsed=%s dials=%d", err, elapsed, dials)
	}
	if e := <-read; e != nil {
		t.Fatal(e)
	}
	if tr.LiveConns() != 0 {
		t.Fatalf("stalled native connection retained: live=%d", tr.LiveConns())
	}
}

// A peer completes strict Pure-PQ mTLS, sends a streaming OpResponse head with
// EdgeFlagStreaming, then stalls before sending StreamFrame end.
func TestZapProbeBudgetNativeAfterHead(t *testing.T) {
	_, cert, key, roots, serverCert := genZapMLDSA65PKI(t, t.TempDir())
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates:           []tls.Certificate{serverCert},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              roots,
		SessionTicketsDisabled: true,
	})
	tr := newPQNativeZapTransport("cloud.zt:9653", &tls.Config{
		ServerName:   "127.0.0.1",
		RootCAs:      roots,
		Certificates: []tls.Certificate{pair},
	}, 0)
	tr.probeTimeout = 1200 * time.Millisecond
	tr.readTimeout = 5 * time.Second
	defer tr.CloseIdle()

	client, peer := net.Pipe()
	defer peer.Close()
	defer client.Close()
	watchdog := time.AfterFunc(4*time.Second, func() { peer.Close() })
	defer watchdog.Stop()
	defer ingressfabric.SetDialerForTest(func(context.Context, string) (net.Conn, error) { return client, nil })()

	go func() {
		s := tls.Server(peer, cfg)
		if _, err := readZapFrameInto(bufio.NewReader(s), nil); err != nil {
			return
		}
		head, err := gwedge.BuildOpResponse(gwedge.OpResponse{
			Status:    http.StatusOK,
			EdgeFlags: gwedge.EdgeFlagStreaming,
		})
		if err != nil {
			return
		}
		wire := head.Bytes()
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(wire)))
		_, _ = s.Write(hdr[:])
		_, _ = s.Write(wire)
	}()

	req, _ := http.NewRequest("GET", "zap+pq://cloud.zt:9653/readyz", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	start := time.Now()
	if _, err = io.ReadAll(resp.Body); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 3*time.Second {
		t.Fatalf("stalled probe body: err=%v elapsed=%s", err, time.Since(start))
	}
	if tr.LiveConns() != 0 {
		t.Fatalf("stalled streaming probe connection retained: live=%d", tr.LiveConns())
	}
}

func TestZapPoolHandshakeBudget(t *testing.T) {
	client, peer := net.Pipe()
	defer client.Close()
	defer peer.Close()
	watchdog := time.AfterFunc(2*time.Second, func() { peer.Close() })
	defer watchdog.Stop()
	defer ingressfabric.SetDialerForTest(func(context.Context, string) (net.Conn, error) { return client, nil })()

	tr := newPQNativeZapTransport("cloud.zt:9653", &tls.Config{ServerName: "cloud.zt"}, 0)
	tr.dialTimeout = 80 * time.Millisecond
	start := time.Now()
	_, err := tr.acquireConn(context.Background())
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatalf("handshake: %v after %s", err, time.Since(start))
	}
}
