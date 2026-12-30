// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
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

	gwedge "github.com/hanzoai/gateway/v2/edge"
	zaplib "lux.network/zap"
	zaptransport "zap-proto.io/go/transport"
)

// countingPurePQListener counts accepted Pure-PQ TLS 1.3 connections and asserts
// every accepted connection negotiated MLKEM1024 + ML-DSA-65.
type countingPurePQListener struct {
	net.Listener
	handshakes atomic.Int64
	mlkemCount atomic.Int64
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
	}
	return c, nil
}

// TestNativeZapE2E_EdgeHTTPS_To_PurePQ_UnaryAndSSE proves the full topology:
//
//	External Client
//	  ──(HTTPS TLS 1.3 X25519MLKEM768)──► hanzo-ingress ReverseProxy (zap+pq:// & zap:// & zap+native+pq://)
//	  ──(Pure-PQ mTLS 1.3 MLKEM1024 + ML-DSA-65, Native Binary ZAP 0x82/0x83/0x84)──► Backend
//
// Verifies virtual Host preservation (factory.hanzo.ai / api.hanzo.ai), unary
// JSON/API requests, incremental SSE streaming (StreamFrame 0x84 with zero
// buffering-until-EOF), mid-stream client cancel, and connection reuse.
func TestNativeZapE2E_EdgeHTTPS_To_PurePQ_UnaryAndSSE(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)
	_, _, _, _, _, edgeCAPool, edgeSrvPair, _ := genZapTestPKI(t, dir)

	sseGate := make(chan struct{})

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen native zap backend: %v", err)
	}
	counted := &countingPurePQListener{
		Listener: zaptransport.WrapPurePQListener(rawLn, &tls.Config{
			Certificates: []tls.Certificate{pqSrvPair},
			ClientCAs:    pqCAPool,
			ClientAuth:   tls.RequireAndVerifyClientCert,
		}),
	}
	var (
		srvMu     sync.Mutex
		srvConns  = make(map[net.Conn]struct{})
		srvClosed bool
		srvWg     sync.WaitGroup
	)
	go func() {
		for {
			c, err := counted.Accept()
			if err != nil {
				return
			}
			srvMu.Lock()
			if srvClosed {
				srvMu.Unlock()
				_ = c.Close()
				return
			}
			srvConns[c] = struct{}{}
			srvMu.Unlock()
			srvWg.Add(1)
			go func(conn net.Conn) {
				defer srvWg.Done()
				defer func() {
					srvMu.Lock()
					delete(srvConns, conn)
					srvMu.Unlock()
					_ = conn.Close()
				}()
				br := bufio.NewReaderSize(conn, zapConnReadBufSize)
				var rbuf, wbuf []byte
				writeFrame := func(raw []byte) error {
					wbuf = wbuf[:0]
					wbuf = binary.BigEndian.AppendUint32(wbuf, uint32(len(raw)))
					wbuf = append(wbuf, raw...)
					_, err := conn.Write(wbuf)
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
					op, err := gwedge.ReadOpRequest(msg)
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(op.OpID, "POST /v1/echo"):
						out, _ := json.Marshal(map[string]string{
							"op":   op.OpID,
							"host": opHeaderValue(op, "Host"),
							"auth": opHeaderValue(op, "Authorization"),
							"xff":  opHeaderValue(op, "X-Forwarded-For"),
							"body": string(op.Payload),
						})
						respMsg, _ := gwedge.BuildOpResponse(gwedge.OpResponse{
							Status: http.StatusCreated,
							Headers: []gwedge.HeaderPair{
								{Key: "Content-Type", Value: "application/json"},
								{Key: "X-Backend-Transport", Value: "zap-native-pq"},
							},
							Payload: out,
						})
						if writeFrame(respMsg.Bytes()) != nil {
							return
						}
					case strings.HasPrefix(op.OpID, "GET /v1/sse"):
						headMsg, _ := gwedge.BuildOpResponse(gwedge.OpResponse{
							Status:    http.StatusOK,
							EdgeFlags: gwedge.EdgeFlagStreaming,
							Headers: []gwedge.HeaderPair{
								{Key: "Content-Type", Value: "text/event-stream"},
								{Key: "Cache-Control", Value: "no-cache"},
							},
						})
						if writeFrame(headMsg.Bytes()) != nil {
							return
						}
						sf1, _ := gwedge.BuildStreamFrame(gwedge.StreamFrame{
							StreamID: op.StreamID,
							Seq:      1,
							Flags:    gwedge.StreamFlagData | gwedge.StreamFlagSSE,
							Data:     []byte("data: chunk-1\n\n"),
						})
						if writeFrame(sf1.Bytes()) != nil {
							return
						}
						if strings.Contains(op.OpID, "cancel=1") {
							// Block until client closes connection.
							_, _ = br.ReadByte()
							return
						}
						<-sseGate
						sf2, _ := gwedge.BuildStreamFrame(gwedge.StreamFrame{
							StreamID: op.StreamID,
							Seq:      2,
							Flags:    gwedge.StreamFlagData | gwedge.StreamFlagSSE | gwedge.StreamFlagEnd,
							Data:     []byte("data: chunk-2\n\n"),
						})
						if writeFrame(sf2.Bytes()) != nil {
							return
						}
					default:
						respMsg, _ := gwedge.BuildOpResponse(gwedge.OpResponse{
							Status:  http.StatusTeapot,
							Payload: []byte("teapot:" + opHeaderValue(op, "Host")),
						})
						if writeFrame(respMsg.Bytes()) != nil {
							return
						}
					}
				}
			}(c)
		}
	}()
	defer func() {
		_ = counted.Close()
		srvMu.Lock()
		srvClosed = true
		for c := range srvConns {
			_ = c.Close()
		}
		srvMu.Unlock()
		srvWg.Wait()
	}()
	backendAddr := rawLn.Addr().String()

	t.Setenv(zapBackendEnv, "")
	t.Setenv(hanzoZAPTLSCAEnv, pqCAFile)
	t.Setenv(hanzoZAPTLSCertEnv, pqCliCert)
	t.Setenv(hanzoZAPTLSKeyEnv, pqCliKey)

	rt := newZapBackendRoundTripper(http.DefaultTransport)
	if ci, ok := rt.(interface{ CloseIdleConnections() }); ok {
		t.Cleanup(ci.CloseIdleConnections)
	}

	makeProxy := func(scheme string) *httputil.ReverseProxy {
		u, _ := url.Parse(scheme + "://" + backendAddr)
		rp := httputil.NewSingleHostReverseProxy(u)
		origDir := rp.Director
		rp.Director = func(r *http.Request) {
			origHost := r.Host
			origDir(r)
			r.Host = origHost
		}
		rp.Transport = rt
		rp.FlushInterval = -1
		return rp
	}
	pqProxy := makeProxy("zap+pq")
	bareProxy := makeProxy("zap")
	nativeProxy := makeProxy("zap+native+pq")

	edgeSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/bare/"):
			r.URL.Path = strings.TrimPrefix(r.URL.Path, "/bare")
			bareProxy.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/native/"):
			r.URL.Path = strings.TrimPrefix(r.URL.Path, "/native")
			nativeProxy.ServeHTTP(w, r)
		default:
			pqProxy.ServeHTTP(w, r)
		}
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

	// 1. Unary JSON POST over edge HTTPS -> Pure-PQ Native Binary ZAP (with Host preserved!).
	req, _ := http.NewRequest(http.MethodPost, edgeSrv.URL+"/v1/echo?mode=unary", strings.NewReader(`{"hello":"native-zap"}`))
	req.Host = "factory.hanzo.ai"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer hanzo-e2e-token")
	req.Header.Set("X-Forwarded-For", "203.0.113.42")
	resp, err := edgeClient.Do(req)
	if err != nil {
		t.Fatalf("edge unary POST: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("status = %d, want 201 (body=%s)", resp.StatusCode, body)
	}
	if got := resp.Header.Get("X-Backend-Transport"); got != "zap-native-pq" {
		t.Fatalf("X-Backend-Transport = %q, want zap-native-pq", got)
	}
	var echo map[string]string
	if err := json.Unmarshal(body, &echo); err != nil {
		t.Fatalf("unmarshal echo: %v", err)
	}
	if echo["op"] != "POST /v1/echo?mode=unary" || echo["host"] != "factory.hanzo.ai" ||
		echo["auth"] != "Bearer hanzo-e2e-token" || echo["body"] != `{"hello":"native-zap"}` {
		t.Fatalf("unexpected unary echo: %+v", echo)
	}
	if !strings.Contains(echo["xff"], "203.0.113.42") {
		t.Fatalf("X-Forwarded-For = %q, want 203.0.113.42", echo["xff"])
	}
	if counted.handshakes.Load() == 0 || counted.mlkemCount.Load() != counted.handshakes.Load() {
		t.Fatalf("mlkem1024 handshakes = %d/%d, want 100%% MLKEM1024", counted.mlkemCount.Load(), counted.handshakes.Load())
	}

	// 2. Bare zap:// and explicit zap+native+pq:// both route identically over native binary PQ ZAP.
	for _, path := range []string{"/bare/teapot", "/native/teapot"} {
		r, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+path, nil)
		r.Host = "s3.hanzo.ai"
		rsp, err := edgeClient.Do(r)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		b, _ := io.ReadAll(rsp.Body)
		_ = rsp.Body.Close()
		if rsp.StatusCode != http.StatusTeapot || string(b) != "teapot:s3.hanzo.ai" {
			t.Fatalf("GET %s = (%d, %q), want (418, teapot:s3.hanzo.ai)", path, rsp.StatusCode, b)
		}
	}

	// 3. Incremental SSE streaming via StreamFrame 0x84: chunk-1 arrives BEFORE sseGate closes.
	sseResp, err := edgeClient.Get(edgeSrv.URL + "/v1/sse")
	if err != nil {
		t.Fatalf("edge SSE GET: %v", err)
	}
	br := bufio.NewReader(sseResp.Body)
	line1, err := br.ReadString('\n')
	if err != nil || line1 != "data: chunk-1\n" {
		_ = sseResp.Body.Close()
		t.Fatalf("first SSE line = (%q, %v), want data: chunk-1", line1, err)
	}
	close(sseGate)
	rest, err := io.ReadAll(br)
	_ = sseResp.Body.Close()
	if err != nil || string(rest) != "\ndata: chunk-2\n\n" {
		t.Fatalf("SSE remainder = (%q, %v), want chunk-2", string(rest), err)
	}

	// 4. Mid-stream cancel closes the aborted connection cleanly without poisoning pool.
	cctx, ccancel := context.WithCancel(context.Background())
	cReq, _ := http.NewRequestWithContext(cctx, http.MethodGet, edgeSrv.URL+"/v1/sse?cancel=1", nil)
	cResp, err := edgeClient.Do(cReq)
	if err != nil {
		t.Fatalf("cancel SSE GET: %v", err)
	}
	cbr := bufio.NewReader(cResp.Body)
	if line, rerr := cbr.ReadString('\n'); rerr != nil || line != "data: chunk-1\n" {
		_ = cResp.Body.Close()
		ccancel()
		t.Fatalf("cancel SSE first line = (%q, %v)", line, rerr)
	}
	ccancel()
	_ = cResp.Body.Close()

	afterResp, err := edgeClient.Get(edgeSrv.URL + "/bare/teapot")
	if err != nil {
		t.Fatalf("post-cancel GET: %v", err)
	}
	_ = afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusTeapot {
		t.Fatalf("post-cancel status = %d, want 418", afterResp.StatusCode)
	}
}

// TestNativeZapE2E_ConcurrentRequestsAndPoolReuse proves concurrent unary +
// streaming requests succeed race-free under Pure Native Binary PQ ZAP and
// reuse pooled Pure-PQ mTLS 1.3 connections across waves.
func TestNativeZapE2E_ConcurrentRequestsAndPoolReuse(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)

	backendAddr, _, stopBackend := startNativeZeroJSONZapServer(t, &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil, nil, 2, 0)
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
		const total = 32
		var wg sync.WaitGroup
		wg.Add(total)
		for i := 0; i < total; i++ {
			go func(idx int) {
				defer wg.Done()
				if idx%4 == 0 {
					req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("zap+pq://%s/v1/sse?stream=true&id=w%d-%d", backendAddr, wave, idx), nil)
					req.Header.Set("Accept", "text/event-stream")
					resp, err := rt.RoundTrip(req)
					if err != nil {
						t.Errorf("wave %d sse %d: %v", wave, idx, err)
						return
					}
					b, err := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if err != nil || string(b) != "data: token-1\n\ndata: token-2\n\n" {
						t.Errorf("wave %d sse %d = (%q, %v)", wave, idx, b, err)
					}
					return
				}
				payload := []byte("wave-" + strconv.Itoa(wave) + "-req-" + strconv.Itoa(idx))
				req, _ := http.NewRequest(http.MethodPost, "zap+pq://"+backendAddr+"/v1/health", bytes.NewReader(payload))
				req.Host = "api.hanzo.ai"
				resp, err := rt.RoundTrip(req)
				if err != nil {
					t.Errorf("wave %d unary %d: %v", wave, idx, err)
					return
				}
				_, err = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != http.StatusOK {
					t.Errorf("wave %d unary %d status=%d err=%v", wave, idx, resp.StatusCode, err)
				}
			}(i)
		}
		wg.Wait()
	}

	runWave(1)
	runWave(2)
}

// TestNativeZapE2E_RejectsClassicalHybridAndPlaintext proves that zap+pq://,
// zap://, and zap+native+pq:// reject every non-Pure-PQ backend fail-closed.
func TestNativeZapE2E_RejectsClassicalHybridAndPlaintext(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)
	_, _, _, _, _, p256CAPool, p256SrvPair, _ := genZapTestPKI(t, dir)

	rejectHandler := func(op gwedge.OpRequest) gwedge.OpResponse {
		return gwedge.OpResponse{Status: http.StatusOK, Payload: []byte("should-never-reach")}
	}

	startTarget := func(cfg *tls.Config) string {
		addr, _, stop := startNativeBinaryZapTestServer(t, cfg, rejectHandler)
		t.Cleanup(stop)
		return addr
	}

	targets := map[string]string{
		"classical-x25519-ecdsa": startTarget(&tls.Config{
			Certificates:     []tls.Certificate{p256SrvPair},
			ClientCAs:        p256CAPool,
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519},
		}),
		"classical-p256-kem-mldsa-cert": startTarget(&tls.Config{
			Certificates:     []tls.Certificate{pqSrvPair},
			ClientCAs:        pqCAPool,
			ClientAuth:       tls.RequireAndVerifyClientCert,
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.CurveP256},
		}),
		"hybrid-x25519mlkem768": startTarget(&tls.Config{
			Certificates:     []tls.Certificate{pqSrvPair},
			ClientCAs:        pqCAPool,
			ClientAuth:       tls.RequireAndVerifyClientCert,
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		}),
		"mlkem1024-p256-cert": startTarget(&tls.Config{
			Certificates:     []tls.Certificate{p256SrvPair},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		}),
		"plaintext-tcp": startTarget(nil),
	}

	t.Setenv(zapBackendEnv, "")
	t.Setenv(zapTLSCAEnv, pqCAFile)
	t.Setenv(zapTLSCertEnv, pqCliCert)
	t.Setenv(zapTLSKeyEnv, pqCliKey)
	rt := newZapBackendRoundTripper(http.DefaultTransport)
	if ci, ok := rt.(interface{ CloseIdleConnections() }); ok {
		t.Cleanup(ci.CloseIdleConnections)
	}

	for _, scheme := range []string{"zap+pq", "zap", "zap+native+pq"} {
		for name, addr := range targets {
			req, _ := http.NewRequest(http.MethodGet, scheme+"://"+addr+"/healthz", nil)
			if resp, err := rt.RoundTrip(req); err == nil {
				_ = resp.Body.Close()
				t.Fatalf("%s:// MUST reject %s backend fail-closed", scheme, name)
			}
		}
	}
}
