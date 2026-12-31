// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	ptypes "github.com/hanzoai/ingress-parser/types"
	"hanzo.ai/ingress/pkg/config/dynamic"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zaplib "lux.network/zap"
	zaptransport "zap-proto.io/go/transport"
)

type failoverTestPeer struct {
	addr     string
	ln       net.Listener
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	closed   bool
	requests atomic.Int32
	posts    atomic.Int32
	wg       sync.WaitGroup
}

func startFailoverPurePQPeer(t *testing.T, srvTLS *tls.Config, mode func(reqNum int32, op gwedge.OpRequest, conn net.Conn) (respond bool, status uint32, body []byte)) *failoverTestPeer {
	t.Helper()
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := zaptransport.WrapPurePQListener(raw, srvTLS.Clone())
	p := &failoverTestPeer{
		addr:  raw.Addr().String(),
		ln:    ln,
		conns: make(map[net.Conn]struct{}),
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			p.mu.Lock()
			if p.closed {
				p.mu.Unlock()
				_ = c.Close()
				return
			}
			p.conns[c] = struct{}{}
			p.mu.Unlock()
			p.wg.Add(1)
			go func(conn net.Conn) {
				defer p.wg.Done()
				defer func() {
					p.mu.Lock()
					delete(p.conns, conn)
					p.mu.Unlock()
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
					n := p.requests.Add(1)
					if strings.HasPrefix(op.OpID, "POST ") {
						p.posts.Add(1)
					}
					respond, status, body := mode(n, op, conn)
					if !respond {
						return
					}
					respMsg, err := gwedge.BuildOpResponse(gwedge.OpResponse{
						Status:  status,
						Payload: body,
					})
					if err != nil {
						return
					}
					wire := respMsg.Bytes()
					wbuf = wbuf[:0]
					wbuf = binary.BigEndian.AppendUint32(wbuf, uint32(len(wire)))
					wbuf = append(wbuf, wire...)
					if _, err := conn.Write(wbuf); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	t.Cleanup(func() {
		p.Kill()
		p.wg.Wait()
	})
	return p
}

func (p *failoverTestPeer) Kill() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	conns := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.mu.Unlock()
	_ = p.ln.Close()
	for _, c := range conns {
		_ = c.Close()
	}
}

func newTestPurePQPair(t *testing.T) (srvTLS, cliTLS *tls.Config) {
	t.Helper()
	_, cert, key, roots, srvCert := genZapMLDSA65PKI(t, t.TempDir())
	cliPair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	srvTLS = &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		ClientCAs:    roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	cliTLS = &tls.Config{
		ServerName:   "127.0.0.1",
		RootCAs:      roots,
		Certificates: []tls.Certificate{cliPair},
	}
	return srvTLS, cliTLS
}

func TestPQNativeZapTransport_ReusedDeadPeerFastEvictAndRetry(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
		t.Run(method, func(t *testing.T) {
			srvTLS, cliTLS := newTestPurePQPair(t)
			peerA := startFailoverPurePQPeer(t, srvTLS, func(_ int32, _ gwedge.OpRequest, _ net.Conn) (bool, uint32, []byte) {
				return true, http.StatusOK, []byte("peer-a")
			})
			peerB := startFailoverPurePQPeer(t, srvTLS, func(_ int32, _ gwedge.OpRequest, _ net.Conn) (bool, uint32, []byte) {
				return true, http.StatusOK, []byte("peer-b")
			})

			var currentTarget atomic.Value
			currentTarget.Store(peerA.addr)
			var dials atomic.Int32
			defer ingressfabric.SetDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
				dials.Add(1)
				return (&net.Dialer{}).DialContext(ctx, "tcp", currentTarget.Load().(string))
			})()

			tr := newPQNativeZapTransport("s3-zap.zt:18902", cliTLS, 0)
			defer tr.CloseIdle()

			// Warm the connection pool against peer A.
			warmReq, err := http.NewRequest(http.MethodGet, "zap+native+pq://s3-zap.zt:18902/index.html", nil)
			if err != nil {
				t.Fatal(err)
			}
			warmResp, err := tr.RoundTrip(warmReq)
			if err != nil {
				t.Fatalf("warm request failed: %v", err)
			}
			warmBody, _ := io.ReadAll(warmResp.Body)
			_ = warmResp.Body.Close()
			if warmResp.StatusCode != http.StatusOK || string(warmBody) != "peer-a" {
				t.Fatalf("warm got %d %q, want 200 peer-a", warmResp.StatusCode, warmBody)
			}
			if tr.LiveConns() != 1 || dials.Load() != 1 {
				t.Fatalf("expected 1 pooled conn and 1 dial, got live=%d dials=%d", tr.LiveConns(), dials.Load())
			}

			// Simulate pod IP rotation: peer A terminates and service resolves to peer B.
			currentTarget.Store(peerB.addr)
			peerA.Kill()

			req, err := http.NewRequest(method, "zap+native+pq://s3-zap.zt:18902/index.html", nil)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			resp, err := tr.RoundTrip(req)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("%s failover failed after %s: %v", method, elapsed, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s got status %d, want 200", method, resp.StatusCode)
			}
			if method != http.MethodHead && string(body) != "peer-b" {
				t.Fatalf("%s got body %q, want peer-b", method, body)
			}
			if elapsed > 500*time.Millisecond {
				t.Fatalf("%s failover stalled for %s (>500ms)", method, elapsed)
			}
			if dials.Load() != 2 {
				t.Fatalf("expected 2 total dials (warm + fresh failover), got %d", dials.Load())
			}
			if tr.LiveConns() != 1 {
				t.Fatalf("dead socket leaked: liveConns=%d, want 1", tr.LiveConns())
			}
		})
	}
}

func TestPQNativeZapTransport_ReusedBlackholedPeerEvictsAndRetries(t *testing.T) {
	t.Run("short_probe_splits_budget", func(t *testing.T) {
		srvTLS, cliTLS := newTestPurePQPair(t)
		unblockBlackhole := make(chan struct{})

		peerA := startFailoverPurePQPeer(t, srvTLS, func(reqNum int32, _ gwedge.OpRequest, _ net.Conn) (bool, uint32, []byte) {
			if reqNum == 1 {
				return true, http.StatusOK, []byte("peer-a")
			}
			// Silently blackhole the second request (simulates departed pod dropping packets).
			<-unblockBlackhole
			return false, 0, nil
		})
		t.Cleanup(func() { close(unblockBlackhole) })
		peerB := startFailoverPurePQPeer(t, srvTLS, func(_ int32, _ gwedge.OpRequest, _ net.Conn) (bool, uint32, []byte) {
			return true, http.StatusOK, []byte("peer-b")
		})

		var currentTarget atomic.Value
		currentTarget.Store(peerA.addr)
		defer ingressfabric.SetDialerForTest(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", currentTarget.Load().(string))
		})()

		tr := newPQNativeZapTransport("dds.zt:9653", cliTLS, 0)
		tr.probeTimeout = 800 * time.Millisecond
		defer tr.CloseIdle()

		// Warm pool against peer A.
		req1, _ := http.NewRequest(http.MethodGet, "zap+native+pq://dds.zt:9653/v1/health", nil)
		resp1, err := tr.RoundTrip(req1)
		if err != nil {
			t.Fatalf("warm failed: %v", err)
		}
		_, _ = io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()

		// Switch routing to peer B; peer A now blackholes the reused socket.
		currentTarget.Store(peerB.addr)

		req2, _ := http.NewRequest(http.MethodGet, "zap+native+pq://dds.zt:9653/v1/health", nil)
		start := time.Now()
		resp2, err := tr.RoundTrip(req2)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("probe failover failed after %s: %v", elapsed, err)
		}
		body, _ := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK || string(body) != "peer-b" {
			t.Fatalf("got %d %q, want 200 peer-b", resp2.StatusCode, body)
		}
		if elapsed >= 800*time.Millisecond {
			t.Fatalf("blackholed probe exceeded probe budget: %s", elapsed)
		}
		if tr.LiveConns() != 1 {
			t.Fatalf("blackholed socket leaked: liveConns=%d, want 1", tr.LiveConns())
		}
	})

	t.Run("non_probe_with_reused_read_timeout", func(t *testing.T) {
		srvTLS, cliTLS := newTestPurePQPair(t)
		unblockBlackhole := make(chan struct{})

		peerA := startFailoverPurePQPeer(t, srvTLS, func(reqNum int32, _ gwedge.OpRequest, _ net.Conn) (bool, uint32, []byte) {
			if reqNum == 1 {
				return true, http.StatusOK, []byte("peer-a")
			}
			<-unblockBlackhole
			return false, 0, nil
		})
		t.Cleanup(func() { close(unblockBlackhole) })
		peerB := startFailoverPurePQPeer(t, srvTLS, func(_ int32, _ gwedge.OpRequest, _ net.Conn) (bool, uint32, []byte) {
			return true, http.StatusOK, []byte("peer-b")
		})

		var currentTarget atomic.Value
		currentTarget.Store(peerA.addr)
		defer ingressfabric.SetDialerForTest(func(ctx context.Context, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", currentTarget.Load().(string))
		})()

		tr := newPQNativeZapTransport("s3-zap.zt:18902", cliTLS, 0)
		tr.reusedReadTimeout = 150 * time.Millisecond
		defer tr.CloseIdle()

		req1, _ := http.NewRequest(http.MethodGet, "zap+native+pq://s3-zap.zt:18902/app.js", nil)
		resp1, err := tr.RoundTrip(req1)
		if err != nil {
			t.Fatalf("warm failed: %v", err)
		}
		_, _ = io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()

		currentTarget.Store(peerB.addr)

		req2, _ := http.NewRequest(http.MethodGet, "zap+native+pq://s3-zap.zt:18902/app.js", nil)
		start := time.Now()
		resp2, err := tr.RoundTrip(req2)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("blackholed GET failover failed after %s: %v", elapsed, err)
		}
		body, _ := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK || string(body) != "peer-b" {
			t.Fatalf("got %d %q, want 200 peer-b", resp2.StatusCode, body)
		}
		if elapsed > 500*time.Millisecond {
			t.Fatalf("blackholed GET stalled for %s (>500ms)", elapsed)
		}
	})
}

func TestPQNativeZapTransport_PostNeverReplayedOnDeadReusedSocket(t *testing.T) {
	srvTLS, cliTLS := newTestPurePQPair(t)
	peerA := startFailoverPurePQPeer(t, srvTLS, func(reqNum int32, op gwedge.OpRequest, _ net.Conn) (bool, uint32, []byte) {
		if reqNum == 1 {
			return true, http.StatusOK, []byte("warm")
		}
		// Peer A received the POST on the reused socket and crashes before replying.
		return false, 0, nil
	})
	peerB := startFailoverPurePQPeer(t, srvTLS, func(_ int32, _ gwedge.OpRequest, _ net.Conn) (bool, uint32, []byte) {
		return true, http.StatusOK, []byte("peer-b-should-never-receive-post")
	})

	var currentTarget atomic.Value
	currentTarget.Store(peerA.addr)
	defer ingressfabric.SetDialerForTest(func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", currentTarget.Load().(string))
	})()

	tr := newPQNativeZapTransport("cloud.zt:9653", cliTLS, 0)
	defer tr.CloseIdle()

	// Warm the pool so POST reuses an idle pooled socket.
	warmReq, _ := http.NewRequest(http.MethodGet, "zap+pq://cloud.zt:9653/v1/health", nil)
	warmResp, err := tr.RoundTrip(warmReq)
	if err != nil {
		t.Fatalf("warm failed: %v", err)
	}
	_, _ = io.ReadAll(warmResp.Body)
	_ = warmResp.Body.Close()

	// Point fresh dials at peer B.
	currentTarget.Store(peerB.addr)

	postReq, _ := http.NewRequest(http.MethodPost, "zap+pq://cloud.zt:9653/v1/orders", strings.NewReader(`{"amount":100}`))
	resp, err := tr.RoundTrip(postReq)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatalf("POST unexpectedly succeeded with status %d (must not replay after wire write)", resp.StatusCode)
	}
	if peerA.posts.Load() != 1 {
		t.Fatalf("peerA posts = %d, want 1", peerA.posts.Load())
	}
	if peerB.posts.Load() != 0 {
		t.Fatalf("peerB posts = %d, want 0 (POST was replayed!)", peerB.posts.Load())
	}
	if tr.LiveConns() != 0 {
		t.Fatalf("dead socket not evicted after POST EOF: liveConns=%d", tr.LiveConns())
	}
}

func TestZapServersTransportDialAndProbeTimeoutHonored(t *testing.T) {
	t.Setenv(forwardZapAddrEnv, "")
	manager := NewTransportManager(nil)

	for _, tc := range []struct {
		name                  string
		dialTimeout           time.Duration
		responseHeaderTimeout time.Duration
		wantDial              time.Duration
		wantProbe             time.Duration
		wantRead              time.Duration
	}{
		{
			name:        "unset_uses_safe_defaults",
			dialTimeout: 0,
			wantDial:    defaultZapDialTimeout,
			wantProbe:   defaultZapProbeTimeout,
			wantRead:    defaultZapReadTimeout,
		},
		{
			name:        "explicit_5s_dds_fabric",
			dialTimeout: 5 * time.Second,
			wantDial:    5 * time.Second,
			wantProbe:   5 * time.Second,
			wantRead:    defaultZapReadTimeout,
		},
		{
			name:        "explicit_8s_raises_probe_budget",
			dialTimeout: 8 * time.Second,
			wantDial:    8 * time.Second,
			wantProbe:   8 * time.Second,
			wantRead:    defaultZapReadTimeout,
		},
		{
			name:                  "response_header_timeout_wired",
			dialTimeout:           5 * time.Second,
			responseHeaderTimeout: 7 * time.Second,
			wantDial:              5 * time.Second,
			wantProbe:             5 * time.Second,
			wantRead:              7 * time.Second,
		},
		{
			name:        "huge_timeout_capped_at_native_bound",
			dialTimeout: time.Minute,
			wantDial:    defaultZapDialTimeout,
			wantProbe:   defaultZapDialTimeout,
			wantRead:    defaultZapReadTimeout,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, disableHTTP2 := range []bool{false, true} {
				cfg := &dynamic.ServersTransport{
					DisableHTTP2: disableHTTP2,
					ForwardingTimeouts: &dynamic.ForwardingTimeouts{
						DialTimeout:           ptypes.Duration(tc.dialTimeout),
						ResponseHeaderTimeout: ptypes.Duration(tc.responseHeaderTimeout),
					},
				}
				rt, err := manager.createRoundTripper(cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				backend := rt.(*zapBackendRoundTripper)
				nt := backend.nativeTransportFor("dds.zt:9653")
				if nt.dialTimeout != tc.wantDial {
					t.Fatalf("disableHTTP2=%t: dialTimeout=%s, want %s", disableHTTP2, nt.dialTimeout, tc.wantDial)
				}
				if nt.probeTimeout != tc.wantProbe {
					t.Fatalf("disableHTTP2=%t: probeTimeout=%s, want %s", disableHTTP2, nt.probeTimeout, tc.wantProbe)
				}
				if nt.readTimeout != tc.wantRead {
					t.Fatalf("disableHTTP2=%t: readTimeout=%s, want %s", disableHTTP2, nt.readTimeout, tc.wantRead)
				}
			}
		})
	}

	// End-to-end verification that a slow dial succeeds when under configured
	// DialTimeout and fails cleanly with context.DeadlineExceeded when over it.
	t.Run("enforced_on_live_dial", func(t *testing.T) {
		ca, cert, key, roots, srvCert := genZapMLDSA65PKI(t, t.TempDir())
		t.Setenv(zapTLSCAEnv, ca)
		t.Setenv(zapTLSCertEnv, cert)
		t.Setenv(zapTLSKeyEnv, key)
		t.Setenv(zapTLSServerNameEnv, "127.0.0.1")
		t.Setenv(zapTLSInsecureEnv, "false")

		srvTLS := &tls.Config{
			Certificates: []tls.Certificate{srvCert},
			ClientCAs:    roots,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}
		peer := startFailoverPurePQPeer(t, srvTLS, func(_ int32, _ gwedge.OpRequest, _ net.Conn) (bool, uint32, []byte) {
			return true, http.StatusOK, []byte("ok")
		})

		const dialDelay = 250 * time.Millisecond
		defer ingressfabric.SetDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
			if service != "dds" {
				return nil, fmt.Errorf("unexpected service %q", service)
			}
			timer := time.NewTimer(dialDelay)
			defer timer.Stop()
			select {
			case <-timer.C:
				return (&net.Dialer{}).DialContext(ctx, "tcp", peer.addr)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		})()

		// Generous DialTimeout (800ms > 250ms delay): must succeed.
		rtOK, err := manager.createRoundTripper(&dynamic.ServersTransport{
			ForwardingTimeouts: &dynamic.ForwardingTimeouts{
				DialTimeout: ptypes.Duration(800 * time.Millisecond),
			},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup((&http.Client{Transport: rtOK}).CloseIdleConnections)
		reqOK, _ := http.NewRequest(http.MethodGet, "zap+native+pq://dds.zt:9653/v1/health", nil)
		resp, err := rtOK.RoundTrip(reqOK)
		if err != nil {
			t.Fatalf("expected success with 800ms dialTimeout: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("got status %d, want 200", resp.StatusCode)
		}

		// Tight DialTimeout (100ms < 250ms delay): must fail cleanly with DeadlineExceeded.
		rtFail, err := manager.createRoundTripper(&dynamic.ServersTransport{
			ForwardingTimeouts: &dynamic.ForwardingTimeouts{
				DialTimeout: ptypes.Duration(100 * time.Millisecond),
			},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup((&http.Client{Transport: rtFail}).CloseIdleConnections)
		reqFail, _ := http.NewRequest(http.MethodGet, "zap+native+pq://dds.zt:9653/v1/health", nil)
		_, err = rtFail.RoundTrip(reqFail)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded with 100ms dialTimeout, got %v", err)
		}
	})
}
