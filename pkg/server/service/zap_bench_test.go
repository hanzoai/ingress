// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzoai/authz"
	gwedge "github.com/hanzoai/gateway/v2/edge"
	"github.com/valyala/fasthttp"
	"hanzo.ai/ingress/pkg/config/dynamic"
	gwmiddleware "hanzo.ai/ingress/pkg/middlewares/gateway"
	zaplib "lux.network/zap"
	"lux.network/zap/forward"
	"lux.network/zap/handshake"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

type benchVerifier struct{}

func (benchVerifier) VerifyRaw(raw string) (*authz.Claims, error) {
	if raw == "bench-jwt" {
		return &authz.Claims{
			Subject: "alice",
			Owner:   "hanzo",
			IsAdmin: true,
			Orgs:    []authz.Membership{{Org: "hanzo", Role: authz.Owner}},
		}, nil
	}
	return nil, errors.New("invalid jwt")
}

// startNativeZeroJSONZapServer starts a zero-JSON typed binary ZAP server over
// either Pure-PQ TLS 1.3 (MLKEM1024 + ML-DSA-65) or lux.network/zap v1.2.14 WrapPQ.
func startNativeZeroJSONZapServer(
	t testing.TB,
	pureTLS *tls.Config,
	pqID *handshake.Identity,
	streamGate <-chan struct{},
	streamChunks int,
	chunkDelay time.Duration,
) (addr string, activeConns *atomic.Int64, cleanup func()) {
	t.Helper()

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen native zap: %v", err)
	}
	var ln net.Listener = rawLn
	if pureTLS != nil {
		ln = zaptransport.WrapPurePQListener(rawLn, pureTLS)
	}

	conns := &atomic.Int64{}
	var wg sync.WaitGroup

	serveConn := func(raw net.Conn) {
		defer wg.Done()
		c := raw
		if pqID != nil {
			sess, err := (&handshake.Responder{
				Local:       pqID,
				Profile:     handshake.ProfileStrictPQ,
				ReplayCache: handshake.NewReplayCache(),
			}).Run(raw)
			if err != nil {
				_ = raw.Close()
				return
			}
			c = gwedge.WrapPQConn(raw, sess)
		}
		conns.Add(1)
		defer func() {
			_ = c.Close()
			conns.Add(-1)
		}()

		br := bufio.NewReaderSize(c, zapConnReadBufSize)
		var rbuf, wbuf []byte
		healthReplyPayload := (&gwedge.HealthResponse{
			Status:      "ok",
			AuthEnabled: true,
			Issuer:      "https://hanzo.id",
		}).EncodeZAP()
		zapHdrs := []gwedge.HeaderPair{{Key: "Content-Type", Value: gwedge.ContentTypeZAP}}
		sseHdrs := []gwedge.HeaderPair{{Key: "Content-Type", Value: "text/event-stream"}}

		writeFrame := func(rawMsg []byte) error {
			wbuf = wbuf[:0]
			wbuf = binary.BigEndian.AppendUint32(wbuf, uint32(len(rawMsg)))
			wbuf = append(wbuf, rawMsg...)
			_, err := c.Write(wbuf)
			return err
		}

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
			opReq, err := gwedge.ReadOpRequest(msg)
			if err != nil {
				return
			}

			if opReq.EdgeFlags&gwedge.EdgeFlagStreaming != 0 {
				headMsg, err := gwedge.BuildOpResponse(gwedge.OpResponse{
					Status:    http.StatusOK,
					EdgeFlags: opReq.EdgeFlags | gwedge.EdgeFlagStreaming,
					Headers:   sseHdrs,
				})
				if err != nil || writeFrame(headMsg.Bytes()) != nil {
					return
				}
				nChunks := streamChunks
				if nChunks <= 0 {
					nChunks = 2
				}
				for i := 1; i <= nChunks; i++ {
					if i == 2 && streamGate != nil {
						<-streamGate
					} else if i > 1 && chunkDelay > 0 {
						time.Sleep(chunkDelay)
					}
					flags := gwedge.StreamFlagData | gwedge.StreamFlagSSE
					if i == nChunks {
						flags |= gwedge.StreamFlagEnd
					}
					sfMsg, err := gwedge.BuildStreamFrame(gwedge.StreamFrame{
						StreamID: opReq.StreamID,
						Seq:      uint64(i),
						Flags:    flags,
						Data:     []byte("data: token-" + strconv.Itoa(i) + "\n\n"),
					})
					if err != nil || writeFrame(sfMsg.Bytes()) != nil {
						return
					}
				}
				continue
			}

			// Unary zero-JSON typed binary ZAP reply.
			replyMsg, err := gwedge.BuildOpResponse(gwedge.OpResponse{
				Status:    http.StatusOK,
				EdgeFlags: opReq.EdgeFlags,
				Headers:   zapHdrs,
				Payload:   healthReplyPayload,
			})
			if err != nil || writeFrame(replyMsg.Bytes()) != nil {
				return
			}
		}
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go serveConn(c)
		}
	}()

	return rawLn.Addr().String(), conns, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestZapBackendRoundTripper_IncrementalStreamingTTFTAndCancel(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)

	gate := make(chan struct{})
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	pureLn := zaptransport.WrapPurePQListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})

	// Minimal Pure-PQ zap-http streaming server that emits FrameResponseHead +
	// FrameData("data: first\n\n"), then blocks on gate before emitting the
	// second chunk and FrameEnd.
	var srvWg sync.WaitGroup
	go func() {
		for {
			c, err := pureLn.Accept()
			if err != nil {
				return
			}
			srvWg.Add(1)
			go func(conn net.Conn) {
				defer srvWg.Done()
				defer conn.Close()
				br := bufio.NewReaderSize(conn, zapConnReadBufSize)
				var rbuf, wbuf []byte
				for {
					var err error
					rbuf, err = readZapFrameInto(br, rbuf)
					if err != nil {
						return
					}
					var freq fasthttp.Request
					if err := zaphttp.UnmarshalRequest(rbuf, &freq); err != nil {
						return
					}
					var fresp fasthttp.Response
					fresp.SetStatusCode(http.StatusOK)
					fresp.Header.Set("Content-Type", "text/event-stream")

					writeF := func(frame []byte, fErr error) error {
						if fErr != nil {
							return fErr
						}
						wbuf = wbuf[:0]
						wbuf = binary.BigEndian.AppendUint32(wbuf, uint32(len(frame)))
						wbuf = append(wbuf, frame...)
						_, err = conn.Write(wbuf)
						return err
					}

					headFrame, headErr := zaphttp.MarshalResponseHead(&fresp)
					if err := writeF(headFrame, headErr); err != nil {
						return
					}
					if err := writeF(zaphttp.MarshalData([]byte("data: first\n\n")), nil); err != nil {
						return
					}
					if strings.Contains(string(freq.RequestURI()), "block=1") {
						<-gate
					}
					if err := writeF(zaphttp.MarshalData([]byte("data: second\n\n")), nil); err != nil {
						return
					}
					if err := writeF(zaphttp.MarshalEnd(nil), nil); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	defer func() {
		_ = pureLn.Close()
		srvWg.Wait()
	}()

	addr := rawLn.Addr().String()
	t.Setenv(zapBackendEnv, "zap+purepq://"+addr)
	t.Setenv(zapTLSCAEnv, pqCAFile)
	t.Setenv(zapTLSCertEnv, pqCliCert)
	t.Setenv(zapTLSKeyEnv, pqCliKey)
	rt := newZapBackendRoundTripper(http.DefaultTransport)
	defer func() {
		if ci, ok := rt.(interface{ CloseIdleConnections() }); ok {
			ci.CloseIdleConnections()
		}
	}()

	// 1. First chunk MUST arrive BEFORE gate is closed (zero buffering-until-EOF).
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/v1/chat?block=1", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip stream: %v", err)
	}
	if resp.ContentLength != -1 {
		t.Fatalf("streaming ContentLength = %d, want -1", resp.ContentLength)
	}
	buf := make([]byte, 64)
	n, err := resp.Body.Read(buf)
	if err != nil {
		t.Fatalf("first Read: %v", err)
	}
	if got := string(buf[:n]); got != "data: first\n\n" {
		t.Fatalf("first chunk = %q, want incremental data: first", got)
	}

	// Release gate -> receive second chunk and clean EOF (recycles conn to pool).
	close(gate)
	rest, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read remainder: %v", err)
	}
	if string(rest) != "data: second\n\n" {
		t.Fatalf("second chunk = %q, want data: second", string(rest))
	}

	// 2. Context cancellation mid-stream unblocks Read cleanly and never poisons
	//    the idle pool for subsequent requests.
	gate2 := make(chan struct{})
	_ = gate2
	ctx, cancel := context.WithCancel(context.Background())
	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+addr+"/v1/chat", nil)
	resp2, err := rt.RoundTrip(req2)
	if err != nil {
		t.Fatalf("RoundTrip 2: %v", err)
	}
	n, err = resp2.Body.Read(buf)
	if err != nil || string(buf[:n]) != "data: first\n\n" {
		t.Fatalf("req2 chunk1 = (%q, %v)", string(buf[:n]), err)
	}
	cancel()
	_ = resp2.Body.Close()

	// Next request succeeds cleanly on fresh/healthy connection.
	req3, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/v1/chat", nil)
	resp3, err := rt.RoundTrip(req3)
	if err != nil {
		t.Fatalf("RoundTrip 3 after cancel: %v", err)
	}
	all3, err := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if err != nil || string(all3) != "data: first\n\ndata: second\n\n" {
		t.Fatalf("req3 body = (%q, %v)", string(all3), err)
	}
}

func TestZapBackendRoundTripper_WebSocketUpgradePassthrough(t *testing.T) {
	var nextCalled atomic.Bool
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		nextCalled.Store(true)
		return &http.Response{
			StatusCode: http.StatusSwitchingProtocols,
			Header:     http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}},
			Body:       io.NopCloser(bytes.NewReader(nil)),
		}, nil
	})
	rt := &zapBackendRoundTripper{
		next:      next,
		allowlist: map[string]struct{}{"cloud.hanzo.svc:9653": {}},
	}

	req, _ := http.NewRequest(http.MethodGet, "http://cloud.hanzo.svc:9653/zap", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("ws RoundTrip: %v", err)
	}
	_ = resp.Body.Close()
	if !nextCalled.Load() || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("websocket upgrade must bypass ZAP frame codec via next transport (called=%v status=%d)", nextCalled.Load(), resp.StatusCode)
	}
}

func TestZapBackendRoundTripper_PurePQ_AutoDetectsMLDSAAndRejectsP256CA(t *testing.T) {
	dir := t.TempDir()
	_, pqCliCert, pqCliKey, _, _ := genZapMLDSA65PKI(t, dir)
	p256CAFile, _, _, _, _, _, _, _ := genZapTestPKI(t, dir)

	// Mounting an ML-DSA client cert (Secret/hanzo-pq-zap-tls) enforces
	// Pure-PQ fail-closed unconditionally and MUST reject a P-256 CA bundle!
	t.Setenv(zapBackendEnv, "127.0.0.1:9653")
	t.Setenv(zapTLSCAEnv, p256CAFile)
	t.Setenv(zapTLSCertEnv, pqCliCert)
	t.Setenv(zapTLSKeyEnv, pqCliKey)

	rt := newZapBackendRoundTripper(http.DefaultTransport)
	req, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:9653/healthz", nil)
	if resp, err := rt.RoundTrip(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected fail-closed ErrPurePQRequired when ML-DSA client cert is paired with P-256 CA")
	} else if !errors.Is(err, zaptransport.ErrPurePQRequired) {
		t.Fatalf("expected ErrPurePQRequired, got %v", err)
	}
}

func TestZapBackendRoundTripper_NativeZeroJSON_PurePQ_UnaryAndStreaming(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)

	gate := make(chan struct{})
	addr, _, stopSrv := startNativeZeroJSONZapServer(t, &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil, gate, 2, 0)
	defer stopSrv()

	t.Setenv(zapBackendEnv, "zap+native+pq://"+addr)
	t.Setenv(zapTLSCAEnv, pqCAFile)
	t.Setenv(zapTLSCertEnv, pqCliCert)
	t.Setenv(zapTLSKeyEnv, pqCliKey)
	rt := newZapBackendRoundTripper(http.DefaultTransport)
	defer func() {
		if ci, ok := rt.(interface{ CloseIdleConnections() }); ok {
			ci.CloseIdleConnections()
		}
	}()

	// 1. Unary zero-JSON typed binary ZAP call.
	reqBody := (&gwedge.HealthRequest{}).EncodeZAP()
	req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/gateway/health", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", gwedge.ContentTypeZAP)
	req.Header.Set(HeaderZAPOp, "gateway.v1.Health.Check")
	req.Header.Set(gwedge.HeaderEdgeRateLimitCharged, "1")
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("native unary RoundTrip: %v", err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	health, err := gwedge.DecodeHealthResponse(raw)
	if err != nil {
		t.Fatalf("DecodeHealthResponse: %v", err)
	}
	if health.Status != "ok" || !health.AuthEnabled {
		t.Fatalf("unexpected health reply: %+v", health)
	}

	// 2. Incremental SSE streaming over zero-JSON native Pure-PQ ZAP.
	sReq, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/v1/ai/chat?stream=true", nil)
	sReq.Header.Set("Accept", "text/event-stream")
	sResp, err := rt.RoundTrip(sReq)
	if err != nil {
		t.Fatalf("native stream RoundTrip: %v", err)
	}
	buf := make([]byte, 64)
	n, err := sResp.Body.Read(buf)
	if err != nil || string(buf[:n]) != "data: token-1\n\n" {
		t.Fatalf("token-1 before gate = (%q, %v)", string(buf[:n]), err)
	}
	close(gate)
	rest, err := io.ReadAll(sResp.Body)
	_ = sResp.Body.Close()
	if err != nil || string(rest) != "data: token-2\n\n" {
		t.Fatalf("token-2 after gate = (%q, %v)", string(rest), err)
	}
}

func TestForwardBackendRoundTripper_PurePQ_mTLS(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)

	bePort := pickFreePort(t)
	srvTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	backend := zaplib.NewNode(zaplib.NodeConfig{
		NodeID:      "cloud-pq",
		Port:        bePort,
		NoDiscovery: true,
		TLS:         srvTLS,
	})
	if err := backend.Start(); err != nil {
		t.Fatalf("backend.Start: %v", err)
	}
	t.Cleanup(backend.Stop)

	forward.Serve(backend, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-PQ-Forward", "ok")
		_, _ = io.WriteString(w, "pure-pq-forward")
	}))

	t.Setenv(forwardZapAddrEnv, "zap+purepq://127.0.0.1:"+strconv.Itoa(bePort))
	t.Setenv(forwardRoutesEnv, "/v1/ai")
	t.Setenv(zapTLSCAEnv, pqCAFile)
	t.Setenv(zapTLSCertEnv, pqCliCert)
	t.Setenv(zapTLSKeyEnv, pqCliKey)
	rt := newForwardBackendRoundTripper(http.DefaultTransport)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://edge/v1/ai/models", nil)
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("Pure-PQ forward RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "pure-pq-forward" || resp.Header.Get("X-PQ-Forward") != "ok" {
		t.Fatalf("unexpected forward reply: body=%q hdr=%q", string(body), resp.Header.Get("X-PQ-Forward"))
	}
}

// -----------------------------------------------------------------------------
// Apples-to-Apples Benchmarks:
//   Before: 3-tier Ingress -> Standalone Gateway (HTTP/1.1+JSON) -> Cloud (HTTP/1.1+JSON)
//   After:  2-tier Composable Ingress[GatewayEdge] -> Cloud (Zero-JSON Pure-PQ ZAP)
// -----------------------------------------------------------------------------

type benchTopology struct {
	handler   http.Handler
	cleanup   func()
	liveConns func() int64
}

func setupBeforeHTTP11JSON3Tier(b testing.TB) benchTopology {
	b.Helper()

	// Cloud HTTP/1.1 + JSON server
	cloudSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req gwedge.HealthRequest
		raw, _ := io.ReadAll(r.Body)
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &req)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(gwedge.HealthResponse{
			Status:      "ok",
			AuthEnabled: true,
			Issuer:      "https://hanzo.id",
		})
	}))
	cloudClient := &http.Client{
		Transport: &http.Transport{MaxIdleConnsPerHost: 64, MaxIdleConns: 64},
	}

	// Standalone Gateway HTTP/1.1 + JSON hop (separate TCP + HTTP hop + JSON re-encode)
	gwBoundary, err := gwedge.NewBoundary(gwedge.BoundaryConfig{
		Auth: gwedge.AuthConfig{Enabled: true, RequireAuth: true, Verifier: benchVerifier{}},
	})
	if err != nil {
		b.Fatal(err)
	}
	gwSrv := httptest.NewServer(gwBoundary.Wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		upReq, _ := http.NewRequestWithContext(r.Context(), r.Method, cloudSrv.URL+r.URL.RequestURI(), bytes.NewReader(body))
		upReq.Header = r.Header.Clone()
		resp, err := cloudClient.Do(upReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})))

	ingressClient := &http.Client{
		Transport: &http.Transport{MaxIdleConnsPerHost: 64, MaxIdleConns: 64},
	}
	ingressHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		upReq, _ := http.NewRequestWithContext(r.Context(), r.Method, gwSrv.URL+r.URL.RequestURI(), bytes.NewReader(body))
		upReq.Header = r.Header.Clone()
		resp, err := ingressClient.Do(upReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})

	return benchTopology{
		handler: ingressHandler,
		cleanup: func() {
			ingressClient.CloseIdleConnections()
			cloudClient.CloseIdleConnections()
			gwSrv.Close()
			cloudSrv.Close()
		},
		liveConns: func() int64 { return 2 }, // ingress->gw + gw->cloud
	}
}

func setupAfterComposableNativePurePQ(b testing.TB, useWrapPQ bool) benchTopology {
	b.Helper()

	var addr string
	var srvConns *atomic.Int64
	var stopSrv func()
	var nativeRT *pqNativeZapTransport

	if useWrapPQ {
		idInit, err := handshake.GenerateIdentity()
		if err != nil {
			b.Fatal(err)
		}
		idResp, err := handshake.GenerateIdentity()
		if err != nil {
			b.Fatal(err)
		}
		addr, srvConns, stopSrv = startNativeZeroJSONZapServer(b, nil, idResp, nil, 0, 0)
		nativeRT = newWrapPQNativeZapTransport(addr, idInit, &handshake.Identity{PublicKey: idResp.PublicKey}, defaultMaxZapBodyBytes)
	} else {
		dir := b.TempDir()
		_, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKIHelper(b, dir)
		cliPair, err := tls.LoadX509KeyPair(pqCliCert, pqCliKey)
		if err != nil {
			b.Fatal(err)
		}
		addr, srvConns, stopSrv = startNativeZeroJSONZapServer(b, &tls.Config{
			Certificates: []tls.Certificate{pqSrvPair},
			ClientCAs:    pqCAPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}, nil, nil, 0, 0)
		nativeRT = newPQNativeZapTransport(addr, &tls.Config{
			RootCAs:      pqCAPool,
			Certificates: []tls.Certificate{cliPair},
		}, defaultMaxZapBodyBytes)
	}

	ops := gwedge.NewOpRegistry()
	ops.Register(http.MethodPost, "/v1/gateway/health", gwedge.HealthCheckAdapter{})

	enabled := true
	ingressHandler, err := gwmiddleware.NewWithOptions(context.Background(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upReq := r.Clone(r.Context())
		upReq.URL.Scheme = "zap+native+pq"
		upReq.URL.Host = addr
		resp, err := nativeRT.RoundTrip(upReq)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vs := range resp.Header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}), dynamic.GatewayEdge{
		AuthEnabled: &enabled,
		RequireAuth: true,
	}, "gateway-edge", gwmiddleware.Options{
		Verifier: benchVerifier{},
		Ops:      ops,
	})
	if err != nil {
		stopSrv()
		b.Fatal(err)
	}

	return benchTopology{
		handler: ingressHandler,
		cleanup: func() {
			nativeRT.CloseIdle()
			stopSrv()
		},
		liveConns: func() int64 { return srvConns.Load() },
	}
}

func genZapMLDSA65PKIHelper(tb testing.TB, dir string) (string, string, string, *x509.CertPool, tls.Certificate) {
	tb.Helper()
	if t, ok := tb.(*testing.T); ok {
		return genZapMLDSA65PKI(t, dir)
	}
	var fakeT testing.T
	ca, cc, ck, pool, srv := genZapMLDSA65PKI(&fakeT, dir)
	if fakeT.Failed() {
		tb.Fatal("genZapMLDSA65PKI failed")
	}
	return ca, cc, ck, pool, srv
}

func BenchmarkBackend_Before_HTTP11_JSON_3Tier(b *testing.B) {
	top := setupBeforeHTTP11JSON3Tier(b)
	defer top.cleanup()

	bodyBytes := []byte(`{}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://api.hanzo.ai/v1/gateway/health", bytes.NewReader(bodyBytes))
		req.Header.Set("Authorization", "Bearer bench-jwt")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()
		top.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d", rec.Code)
		}
	}
}

func BenchmarkBackend_After_ZeroJSON_NativeZAP_PurePQ_TLS13_2Tier(b *testing.B) {
	top := setupAfterComposableNativePurePQ(b, false)
	defer top.cleanup()

	zapReqBytes := (&gwedge.HealthRequest{}).EncodeZAP()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://api.hanzo.ai/v1/gateway/health", bytes.NewReader(zapReqBytes))
		req.Header.Set("Authorization", "Bearer bench-jwt")
		req.Header.Set("Content-Type", gwedge.ContentTypeZAP)
		req.Header.Set("Accept", gwedge.ContentTypeZAP)
		rec := httptest.NewRecorder()
		top.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkBackend_After_ZeroJSON_NativeZAP_WrapPQ_2Tier(b *testing.B) {
	top := setupAfterComposableNativePurePQ(b, true)
	defer top.cleanup()

	zapReqBytes := (&gwedge.HealthRequest{}).EncodeZAP()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://api.hanzo.ai/v1/gateway/health", bytes.NewReader(zapReqBytes))
		req.Header.Set("Authorization", "Bearer bench-jwt")
		req.Header.Set("Content-Type", gwedge.ContentTypeZAP)
		req.Header.Set("Accept", gwedge.ContentTypeZAP)
		rec := httptest.NewRecorder()
		top.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func BenchmarkBackend_After_BrowserJSON_To_ZeroJSON_PurePQ_TLS13_2Tier(b *testing.B) {
	top := setupAfterComposableNativePurePQ(b, false)
	defer top.cleanup()

	bodyBytes := []byte(`{}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req := httptest.NewRequest(http.MethodPost, "https://api.hanzo.ai/v1/gateway/health", bytes.NewReader(bodyBytes))
		req.Header.Set("Authorization", "Bearer bench-jwt")
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		rec := httptest.NewRecorder()
		top.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
	}
}

func TestBenchmarkReport_BeforeVsAfter_ZeroJSON_PurePQ(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping combined memory/latency report in -short mode")
	}

	const N = 1000
	type metrics struct {
		name        string
		reqPerSec   float64
		p50         time.Duration
		p99         time.Duration
		bytesPerOp  uint64
		allocsPerOp uint64
		heapLiveKiB float64
		gcCycles    uint32
		gcPauseUs   float64
		goroutines  int
		liveConns   int64
	}

	measure := func(name string, top benchTopology, ct, accept string, payload []byte) metrics {
		defer top.cleanup()

		// Warmup connection pool & caches.
		for i := 0; i < 20; i++ {
			req := httptest.NewRequest(http.MethodPost, "https://api.hanzo.ai/v1/gateway/health", bytes.NewReader(payload))
			req.Header.Set("Authorization", "Bearer bench-jwt")
			req.Header.Set("Content-Type", ct)
			req.Header.Set("Accept", accept)
			rec := httptest.NewRecorder()
			top.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s warmup status=%d", name, rec.Code)
			}
		}

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		baseG := runtime.NumGoroutine()

		lats := make([]time.Duration, N)
		start := time.Now()
		for i := 0; i < N; i++ {
			t0 := time.Now()
			req := httptest.NewRequest(http.MethodPost, "https://api.hanzo.ai/v1/gateway/health", bytes.NewReader(payload))
			req.Header.Set("Authorization", "Bearer bench-jwt")
			req.Header.Set("Content-Type", ct)
			req.Header.Set("Accept", accept)
			rec := httptest.NewRecorder()
			top.handler.ServeHTTP(rec, req)
			lats[i] = time.Since(t0)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s req %d status=%d", name, i, rec.Code)
			}
		}
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		peakG := runtime.NumGoroutine()
		conns := top.liveConns()

		// Measure true retained live working set after GC while topology is still up.
		runtime.GC()
		var retained runtime.MemStats
		runtime.ReadMemStats(&retained)

		slices.Sort(lats)
		return metrics{
			name:        name,
			reqPerSec:   float64(N) / elapsed.Seconds(),
			p50:         lats[N/2],
			p99:         lats[(N*99)/100],
			bytesPerOp:  (after.TotalAlloc - before.TotalAlloc) / N,
			allocsPerOp: (after.Mallocs - before.Mallocs) / N,
			heapLiveKiB: float64(retained.HeapAlloc) / 1024.0,
			gcCycles:    after.NumGC - before.NumGC,
			gcPauseUs:   float64(after.PauseTotalNs-before.PauseTotalNs) / 1000.0,
			goroutines:  max(peakG-baseG, 0) + baseG,
			liveConns:   conns,
		}
	}

	zapPayload := (&gwedge.HealthRequest{}).EncodeZAP()
	jsonPayload := []byte(`{}`)

	mBefore := measure("Before: 3-tier HTTP/1.1 + JSON", setupBeforeHTTP11JSON3Tier(t), "application/json", "application/json", jsonPayload)
	mAfterTLS := measure("After: 2-tier Zero-JSON Native Pure-PQ TLS 1.3", setupAfterComposableNativePurePQ(t, false), gwedge.ContentTypeZAP, gwedge.ContentTypeZAP, zapPayload)
	mAfterWrap := measure("After: 2-tier Zero-JSON Native WrapPQ (v1.2.14)", setupAfterComposableNativePurePQ(t, true), gwedge.ContentTypeZAP, gwedge.ContentTypeZAP, zapPayload)
	mAfterBrowser := measure("After: 2-tier Browser-JSON -> Zero-JSON Pure-PQ TLS 1.3", setupAfterComposableNativePurePQ(t, false), "application/json", "application/json", jsonPayload)

	t.Logf("\n| Topology | req/s | p50 | p99 | B/op | allocs/op | HeapLive (KiB) | GC cycles | GC pause (us) | Goroutines | Conns |\n" +
		"|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
	for _, m := range []metrics{mBefore, mAfterTLS, mAfterWrap, mAfterBrowser} {
		t.Logf("| %s | %.0f | %s | %s | %d | %d | %.1f | %d | %.1f | %d | %d |",
			m.name, m.reqPerSec, m.p50.Round(time.Microsecond), m.p99.Round(time.Microsecond),
			m.bytesPerOp, m.allocsPerOp, m.heapLiveKiB, m.gcCycles, m.gcPauseUs, m.goroutines, m.liveConns)
	}
}

// TestNativeZAPFirstBodyBytePaired measures the cost of buffering at the
// response boundary. Both arms use the very same warmed native transport and
// producer. This is a synthetic control, not a comparison to an older binary.
func TestNativeZAPFirstBodyBytePaired(t *testing.T) {
	dir := t.TempDir()
	_, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)
	cliPair, err := tls.LoadX509KeyPair(pqCliCert, pqCliKey)
	if err != nil {
		t.Fatal(err)
	}
	sAddr, _, stopSSESrv := startNativeZeroJSONZapServer(t, &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil, nil, 10, 5*time.Millisecond)
	defer stopSSESrv()

	nativeRT := newPQNativeZapTransport(sAddr, &tls.Config{
		RootCAs:      pqCAPool,
		Certificates: []tls.Certificate{cliPair},
	}, defaultMaxZapBodyBytes)
	defer nativeRT.CloseIdle()

	const pairs = 12
	var expected strings.Builder
	for i := 1; i <= 10; i++ {
		fmt.Fprintf(&expected, "data: token-%d\n\n", i)
	}

	measure := func(buffered bool) (first, total time.Duration) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+sAddr+"/v1/ai/chat?stream=true", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", "text/event-stream")
		start := time.Now()
		resp, err := nativeRT.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
			t.Fatalf("unexpected stream response: %s, %v", resp.Status, resp.Header)
		}
		var source io.Reader = resp.Body
		if buffered {
			data, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			source = bytes.NewReader(data)
		}
		var one [1]byte
		if _, err := io.ReadFull(source, one[:]); err != nil {
			t.Fatal(err)
		}
		first = time.Since(start)
		rest, err := io.ReadAll(source)
		total = time.Since(start)
		if err != nil {
			t.Fatal(err)
		}
		if body := string(one[:]) + string(rest); body != expected.String() {
			t.Fatalf("buffered=%t: unexpected SSE body %q", buffered, body)
		}
		return first, total
	}
	// Exclude both initial connection setup and the first use of each arm.
	measure(false)
	measure(true)
	var first, total [2][]time.Duration
	for pair := 0; pair < pairs; pair++ {
		for j := 0; j < 2; j++ {
			arm := (pair + j) % 2
			f, d := measure(arm == 1)
			first[arm] = append(first[arm], f)
			total[arm] = append(total[arm], d)
		}
	}
	for arm, label := range []string{"incremental", "buffered-until-EOF"} {
		slices.Sort(first[arm])
		slices.Sort(total[arm])
		t.Logf("native ZAP SSE %s n=%d bytes=%d (10 chunks, 9 x 5ms gaps) first-body-byte p50=%s p90=%s completion p50=%s p90=%s", label, pairs, expected.Len(), first[arm][(pairs-1)/2], first[arm][(9*pairs+9)/10-1], total[arm][(pairs-1)/2], total[arm][(9*pairs+9)/10-1])
	}
}
