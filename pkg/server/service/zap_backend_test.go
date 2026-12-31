// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/types"
	zaplib "lux.network/zap"
	zaptransport "zap-proto.io/go/transport"
)

// startNativeBinaryZapTestServer starts a zero-JSON native binary ZAP server
// (OpRequest 0x82 -> OpResponse 0x83) wrapped with tlsCfg (or plaintext TCP if
// tlsCfg == nil). Returns host:port, handshake counter, and cleanup func.
func startNativeBinaryZapTestServer(t *testing.T, tlsCfg *tls.Config, handler func(gwedge.OpRequest) gwedge.OpResponse) (string, *atomic.Int64, func()) {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen native zap test server: %v", err)
	}
	var ln net.Listener = rawLn
	if tlsCfg != nil {
		ln = tls.NewListener(rawLn, tlsCfg)
	}
	handshakes := &atomic.Int64{}
	var (
		mu     sync.Mutex
		conns  = make(map[net.Conn]struct{})
		closed bool
		wg     sync.WaitGroup
	)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if closed {
				mu.Unlock()
				_ = c.Close()
				return
			}
			conns[c] = struct{}{}
			mu.Unlock()
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, conn)
					mu.Unlock()
					_ = conn.Close()
				}()
				if tc, ok := conn.(*tls.Conn); ok {
					if err := tc.Handshake(); err != nil {
						return
					}
					handshakes.Add(1)
				}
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
					opReq, err := gwedge.ReadOpRequest(msg)
					if err != nil {
						return
					}
					opResp := handler(opReq)
					respMsg, err := gwedge.BuildOpResponse(opResp)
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
	return rawLn.Addr().String(), handshakes, func() {
		_ = ln.Close()
		mu.Lock()
		closed = true
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	}
}

func opHeaderValue(op gwedge.OpRequest, key string) string {
	for _, kv := range op.Headers {
		if strings.EqualFold(kv.Key, key) {
			return kv.Value
		}
	}
	return ""
}

// TestZapBackendRoundTripper_RoutesAllowlistedHostToNativeZap verifies that
// Pure Native Binary PQ ZAP (OpRequest 0x82 / OpResponse 0x83 over Strict
// Pure-PQ mTLS 1.3) handles GET, body-carrying POST echo, Host virtual-host
// preservation, headers, and non-200 status codes, while non-allowlisted
// loopback HTTP passes through to next.
func TestZapBackendRoundTripper_RoutesAllowlistedHostToZap(t *testing.T) {
	dir := t.TempDir()
	_, cliCertFile, cliKeyFile, caPool, srvPair := genZapMLDSA65PKI(t, dir)
	cliPair, err := tls.LoadX509KeyPair(cliCertFile, cliKeyFile)
	if err != nil {
		t.Fatalf("load client pair: %v", err)
	}
	pureTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})

	zapAddr, _, stopZap := startNativeBinaryZapTestServer(t, pureTLS, func(op gwedge.OpRequest) gwedge.OpResponse {
		hdrs := []gwedge.HeaderPair{
			{Key: "X-Backend", Value: "zap-native"},
			{Key: "X-Seen-Host", Value: opHeaderValue(op, "Host")},
		}
		switch op.OpID {
		case "GET /healthz":
			return gwedge.OpResponse{Status: http.StatusOK, Headers: hdrs, Payload: []byte("zap-ok")}
		case "POST /echo":
			hdrs = append(hdrs, gwedge.HeaderPair{Key: "X-Echo-Len", Value: strconv.Itoa(len(op.Payload))})
			return gwedge.OpResponse{Status: http.StatusOK, Headers: hdrs, Payload: append([]byte(nil), op.Payload...)}
		case "GET /teapot":
			return gwedge.OpResponse{Status: http.StatusTeapot, Headers: hdrs, Payload: []byte("short and stout")}
		default:
			return gwedge.OpResponse{Status: http.StatusNotFound, Headers: hdrs, Payload: []byte("no route")}
		}
	})
	defer stopZap()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "http")
		_, _ = io.WriteString(w, "http-ok")
	}))
	defer httpSrv.Close()
	httpAddr := strings.TrimPrefix(httpSrv.URL, "http://")

	rt := &zapBackendRoundTripper{
		next:      http.DefaultTransport,
		allowlist: map[string]struct{}{zapAddr: {}},
		tlsConfig: &tls.Config{
			RootCAs:      caPool,
			Certificates: []tls.Certificate{cliPair},
		},
	}
	defer rt.CloseIdleConnections()

	// 1. GET with virtual Host header preserved.
	req, err := http.NewRequest(http.MethodGet, "http://"+zapAddr+"/healthz", nil)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
	req.Host = "factory.hanzo.ai"
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("zap GET roundtrip: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if got := string(body); got != "zap-ok" {
		t.Fatalf("zap GET body = %q, want zap-ok", got)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("zap GET status = %d, want 200", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Backend"); got != "zap-native" {
		t.Fatalf("zap GET header = %q, want zap-native", got)
	}
	if got := resp.Header.Get("X-Seen-Host"); got != "factory.hanzo.ai" {
		t.Fatalf("zap GET X-Seen-Host = %q, want factory.hanzo.ai", got)
	}

	// 2. POST with binary payload.
	payload := []byte("the quick brown fox\x00\x01\x02")
	postReq, err := http.NewRequest(http.MethodPost, "http://"+zapAddr+"/echo", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("new post req: %v", err)
	}
	postReq.Host = "api.hanzo.ai"
	postResp, err := rt.RoundTrip(postReq)
	if err != nil {
		t.Fatalf("zap POST roundtrip: %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if !bytes.Equal(postBody, payload) {
		t.Fatalf("zap POST echo body = %q, want %q", postBody, payload)
	}
	if got := postResp.Header.Get("X-Echo-Len"); got != strconv.Itoa(len(payload)) {
		t.Fatalf("zap POST X-Echo-Len = %q, want %d", got, len(payload))
	}
	if got := postResp.Header.Get("X-Seen-Host"); got != "api.hanzo.ai" {
		t.Fatalf("zap POST X-Seen-Host = %q, want api.hanzo.ai", got)
	}
	if postResp.ContentLength != int64(len(payload)) {
		t.Fatalf("zap POST ContentLength = %d, want %d", postResp.ContentLength, len(payload))
	}

	// 3. Non-200 status.
	teaReq, _ := http.NewRequest(http.MethodGet, "http://"+zapAddr+"/teapot", nil)
	teaResp, err := rt.RoundTrip(teaReq)
	if err != nil {
		t.Fatalf("zap teapot roundtrip: %v", err)
	}
	teaBody, _ := io.ReadAll(teaResp.Body)
	teaResp.Body.Close()
	if teaResp.StatusCode != http.StatusTeapot || string(teaBody) != "short and stout" {
		t.Fatalf("zap teapot = (%d, %q), want (418, short and stout)", teaResp.StatusCode, teaBody)
	}

	// 4. Non-allowlisted loopback HTTP falls through to next.
	req2, _ := http.NewRequest(http.MethodGet, "http://"+httpAddr+"/anything", nil)
	resp2, err := rt.RoundTrip(req2)
	if err != nil {
		t.Fatalf("http roundtrip: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(body2) != "http-ok" || resp2.Header.Get("X-Backend") != "http" {
		t.Fatalf("http fallback = (%q, %q)", body2, resp2.Header.Get("X-Backend"))
	}
}

// TestHTTPRequestToNativeOp_PreservesHost verifies that req.Host is ALWAYS
// encoded into OpRequest.Headers as "Host" (without duplication) so virtual
// host routing arrives intact over native binary ZAP.
func TestHTTPRequestToNativeOp_PreservesHost(t *testing.T) {
	for _, host := range []string{"factory.hanzo.ai", "api.hanzo.ai", "s3.hanzo.ai", "mpc.hanzo.ai"} {
		req := httptest.NewRequest(http.MethodGet, "zap+pq://backend.zt:9653/v1/test?a=1", nil)
		req.Host = host
		req.Header.Set("X-Request-Id", "req-42")
		var seq atomic.Uint64
		op, err := httpRequestToNativeOp(req, defaultMaxZapBodyBytes, &seq)
		if err != nil {
			t.Fatalf("httpRequestToNativeOp(%s): %v", host, err)
		}
		if op.OpID != "GET /v1/test?a=1" {
			t.Fatalf("OpID = %q, want GET /v1/test?a=1", op.OpID)
		}
		hostCount := 0
		var gotHost string
		for _, kv := range op.Headers {
			if strings.EqualFold(kv.Key, "Host") {
				hostCount++
				gotHost = kv.Value
			}
		}
		if hostCount != 1 || gotHost != host {
			t.Fatalf("Host header for %q: count=%d got=%q (headers=%+v)", host, hostCount, gotHost, op.Headers)
		}
	}
}

// TestHTTPRequestToNativeOp_BodyCapRejectsOversize proves the DoS guard: a
// request body larger than the cap is rejected instead of buffered unbounded.
func TestHTTPRequestToNativeOp_BodyCapRejectsOversize(t *testing.T) {
	const cap = 1024
	var seq atomic.Uint64

	over := httptest.NewRequest(http.MethodPost, "zap+pq://svc/echo", bytes.NewReader(make([]byte, cap+1)))
	if _, err := httpRequestToNativeOp(over, cap, &seq); err == nil {
		t.Fatal("expected over-cap body to be rejected, got nil error")
	}

	atCap := httptest.NewRequest(http.MethodPost, "zap+pq://svc/echo", bytes.NewReader(make([]byte, cap)))
	op, err := httpRequestToNativeOp(atCap, cap, &seq)
	if err != nil {
		t.Fatalf("body exactly at cap must pass, got %v", err)
	}
	if got := len(op.Payload); got != cap {
		t.Fatalf("at-cap body length = %d, want %d", got, cap)
	}
}

// TestZapHTTPForbiddenUnconditionally proves legacy ZAP-HTTP/1.0 schemes and
// INGRESS_ZAP_PROTOCOL=http/zap-http are rejected fail-closed unconditionally.
func TestZapHTTPForbiddenUnconditionally(t *testing.T) {
	for _, scheme := range []string{"zap-http", "zaphttp", "zap+http", "zap-http+zt", "zt+zap-http", "zap+http+pq"} {
		if !IsZapHTTPScheme(scheme) {
			t.Errorf("IsZapHTTPScheme(%q) = false, want true", scheme)
		}
		if IsZapScheme(scheme) {
			t.Errorf("IsZapScheme(%q) = true, want false", scheme)
		}
		if err := checkBackendRequirePQ(scheme, "cloud.zt:9653", false, false); !errors.Is(err, ErrZapHTTPForbidden) {
			t.Errorf("checkBackendRequirePQ(%q, requirePQ=false) = %v, want ErrZapHTTPForbidden", scheme, err)
		}
		if err := checkBackendRequirePQ(scheme, "127.0.0.1:9653", true, false); !errors.Is(err, ErrZapHTTPForbidden) {
			t.Errorf("checkBackendRequirePQ(%q, loopback) = %v, want ErrZapHTTPForbidden", scheme, err)
		}
	}

	t.Setenv(ingressAllowPlaintextHTTPEnv, "true")
	rt := newZapBackendRoundTripper(http.DefaultTransport)
	for _, u := range []string{"zap-http://cloud.zt:9653/v1/health", "zaphttp://cloud.zt:9653/v1/health", "zap+http://127.0.0.1:9653/v1/health"} {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		if resp, err := rt.RoundTrip(req); !errors.Is(err, ErrZapHTTPForbidden) {
			if resp != nil {
				_ = resp.Body.Close()
			}
			t.Fatalf("RoundTrip(%q) = %v, want ErrZapHTTPForbidden", u, err)
		}
	}

	// INGRESS_ZAP_PROTOCOL=http or zap-http must fail closed on ZAP requests.
	for _, proto := range []string{"http", "zap-http", "zaphttp"} {
		t.Run("INGRESS_ZAP_PROTOCOL="+proto, func(t *testing.T) {
			t.Setenv(zapProtocolEnv, proto)
			badRT := newZapBackendRoundTripper(http.DefaultTransport)
			req, _ := http.NewRequest(http.MethodGet, "zap+pq://cloud.zt:9653/v1/health", nil)
			if resp, err := badRT.RoundTrip(req); !errors.Is(err, ErrZapHTTPForbidden) {
				if resp != nil {
					_ = resp.Body.Close()
				}
				t.Fatalf("INGRESS_ZAP_PROTOCOL=%s expected ErrZapHTTPForbidden, got %v", proto, err)
			}
		})
	}
}

// TestNewZapBackendRoundTripper_EmptyEnvEnforcesStrictPQByDefault: when env is
// unset, Strict Pure-PQ is the default — non-loopback plaintext HTTP is rejected
// fail-closed, while loopback HTTP and PQ HTTPS pass through to next. Explicit
// opt-in (INGRESS_ALLOW_PLAINTEXT_HTTP=true) permits non-loopback HTTP.
func TestNewZapBackendRoundTripper_EmptyEnvPassesHTTPThrough(t *testing.T) {
	t.Setenv(zapBackendEnv, "")
	t.Setenv(ingressRequirePQEnv, "")
	t.Setenv(hanzoZapRequirePQEnv, "")
	t.Setenv(edgeRequirePQEnv, "")
	t.Setenv(ingressAllowPlaintextHTTPEnv, "")
	t.Setenv(edgeAllowPlaintextHTTPEnv, "")
	t.Setenv(ingressDenyLoopbackHTTPEnv, "")

	var calls atomic.Int64
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("http-passthrough")),
		}, nil
	})
	got := newZapBackendRoundTripper(next)

	plainReq, _ := http.NewRequest(http.MethodGet, "http://example.internal/ping", nil)
	if resp, err := got.RoundTrip(plainReq); !errors.Is(err, ErrPlaintextHTTPForbidden) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("unset env MUST reject non-loopback http:// fail-closed, got resp=%v err=%v", resp, err)
	}
	if calls.Load() != 0 {
		t.Fatalf("next called %d times for rejected plaintext request, want 0", calls.Load())
	}

	// Loopback HTTP and PQ HTTPS pass through to next unchanged.
	for _, u := range []string{"http://127.0.0.1:8096/ping", "https://example.internal/ping"} {
		req, _ := http.NewRequest(http.MethodGet, u, nil)
		resp, err := got.RoundTrip(req)
		if err != nil {
			t.Fatalf("passthrough for %s failed: %v", u, err)
		}
		_ = resp.Body.Close()
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 2 passthrough calls (loopback + https), got %d", calls.Load())
	}

	t.Setenv(ingressAllowPlaintextHTTPEnv, "true")
	optInRT := newZapBackendRoundTripper(next)
	resp, err := optInRT.RoundTrip(plainReq)
	if err != nil {
		t.Fatalf("explicit INGRESS_ALLOW_PLAINTEXT_HTTP=true failed: %v", err)
	}
	_ = resp.Body.Close()
	if calls.Load() != 3 {
		t.Fatalf("expected 3 total passthrough calls after opt-in, got %d", calls.Load())
	}
}

func TestParseZapBackendList(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"a:1", []string{"a:1"}},
		{"a:1,b:2", []string{"a:1", "b:2"}},
		{" a:1 , b:2 ,, ", []string{"a:1", "b:2"}},
	}
	for _, tt := range tests {
		got := parseZapBackendList(tt.in)
		if len(got) != len(tt.want) {
			t.Fatalf("parse(%q) = %v, want %v", tt.in, got, tt.want)
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Fatalf("parse(%q)[%d] = %q, want %q", tt.in, i, got[i], tt.want[i])
			}
		}
	}
}

func TestParseMaxBody(t *testing.T) {
	tests := []struct {
		in   string
		want int64
	}{
		{"", defaultMaxZapBodyBytes},
		{"  ", defaultMaxZapBodyBytes},
		{"0", defaultMaxZapBodyBytes},
		{"-5", defaultMaxZapBodyBytes},
		{"nope", defaultMaxZapBodyBytes},
		{"1048576", 1 << 20},
		{" 4096 ", 4096},
	}
	for _, tt := range tests {
		if got := parseMaxBody(tt.in); got != tt.want {
			t.Fatalf("parseMaxBody(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func genZapTestPKI(t *testing.T, dir string) (caFile, srvCertFile, srvKeyFile, cliCertFile, cliKeyFile string, caPool *x509.CertPool, srvPair, cliPair tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zap-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile = filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(name string) (string, string, tls.Certificate) {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kb, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		cf := filepath.Join(dir, name+".crt")
		kf := filepath.Join(dir, name+".key")
		if err := os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
			t.Fatal(err)
		}
		pair, err := tls.LoadX509KeyPair(cf, kf)
		if err != nil {
			t.Fatal(err)
		}
		return cf, kf, pair
	}

	srvCertFile, srvKeyFile, srvPair = makeLeaf("server")
	cliCertFile, cliKeyFile, cliPair = makeLeaf("client")
	return
}

// TestZapBackendRoundTripper_PQTLSSucceedsAndRejectsClassical verifies that
// ALL ZAP schemes (zap://, zap+pq://, zap+purepq://, zap+native://,
// zap+native+pq://) route exclusively through pqNativeZapTransport over
// unconditional Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65) and reject
// classical-only X25519 and plaintext backends fail-closed.
func TestZapBackendRoundTripper_PQTLSSucceedsAndRejectsClassical(t *testing.T) {
	dir := t.TempDir()
	caFile, cliCertFile, cliKeyFile, caPool, srvPair := genZapMLDSA65PKI(t, dir)
	cliPair, err := tls.LoadX509KeyPair(cliCertFile, cliKeyFile)
	if err != nil {
		t.Fatalf("load client pair: %v", err)
	}

	handler := func(op gwedge.OpRequest) gwedge.OpResponse {
		hdrs := []gwedge.HeaderPair{{Key: "X-Backend", Value: "zap-pq"}}
		switch op.OpID {
		case "GET /healthz":
			return gwedge.OpResponse{Status: http.StatusOK, Headers: hdrs, Payload: []byte("pq-ok")}
		case "POST /echo":
			hdrs = append(hdrs, gwedge.HeaderPair{Key: "X-PQ", Value: "mlkem1024-mldsa65"})
			return gwedge.OpResponse{Status: http.StatusOK, Headers: hdrs, Payload: append([]byte(nil), op.Payload...)}
		default:
			return gwedge.OpResponse{Status: http.StatusNotFound, Headers: hdrs}
		}
	}

	pqAddr, _, stopPQ := startNativeBinaryZapTestServer(t, zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}), handler)
	defer stopPQ()

	classicalAddr, _, stopClassical := startNativeBinaryZapTestServer(t, &tls.Config{
		Certificates:     []tls.Certificate{srvPair},
		ClientCAs:        caPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}, handler)
	defer stopClassical()

	plainAddr, _, stopPlain := startNativeBinaryZapTestServer(t, nil, handler)
	defer stopPlain()

	t.Setenv(zapBackendEnv, "zap+pq://"+pqAddr+",zap+pq://"+classicalAddr+",zap+pq://"+plainAddr)
	t.Setenv(zapTLSCAEnv, caFile)
	t.Setenv(zapTLSCertEnv, cliCertFile)
	t.Setenv(zapTLSKeyEnv, cliKeyFile)
	envRT := newZapBackendRoundTripper(http.DefaultTransport)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := []byte("hello-pq-" + strconv.Itoa(idx))
			req, err := http.NewRequest(http.MethodPost, "http://"+pqAddr+"/echo", bytes.NewReader(payload))
			if err != nil {
				t.Errorf("new req: %v", err)
				return
			}
			resp, err := envRT.RoundTrip(req)
			if err != nil {
				t.Errorf("pq roundtrip %d failed: %v", idx, err)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if !bytes.Equal(body, payload) {
				t.Errorf("pq echo %d = %q, want %q", idx, body, payload)
			}
			if got := resp.Header.Get("X-Backend"); got != "zap-pq" {
				t.Errorf("X-Backend = %q, want zap-pq", got)
			}
			if got := resp.Header.Get("X-PQ"); got != "mlkem1024-mldsa65" {
				t.Errorf("X-PQ = %q, want mlkem1024-mldsa65", got)
			}
		}(i)
	}
	wg.Wait()

	// Classical-only X25519 and plaintext MUST fail closed.
	for name, addr := range map[string]string{"classical": classicalAddr, "plaintext": plainAddr} {
		req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/healthz", nil)
		if resp, err := envRT.RoundTrip(req); err == nil {
			resp.Body.Close()
			t.Fatalf("zap+pq backend MUST reject %s server", name)
		}
	}

	// All canonical ZAP schemes dial native binary PQ ZAP even when base tlsConfig offers X25519.
	directRT := &zapBackendRoundTripper{
		next: http.DefaultTransport,
		tlsConfig: &tls.Config{
			RootCAs:          caPool,
			Certificates:     []tls.Certificate{cliPair},
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519},
		},
	}
	defer directRT.CloseIdleConnections()

	for _, scheme := range []string{"zap", "zap+pq", "zap+purepq", "zap+native", "zap+native+pq"} {
		req, _ := http.NewRequest(http.MethodGet, scheme+"://"+pqAddr+"/healthz", nil)
		resp, err := directRT.RoundTrip(req)
		if err != nil {
			t.Fatalf("%s:// scheme against native PQ server failed: %v", scheme, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "pq-ok" {
			t.Fatalf("%s:// body = %q, want pq-ok", scheme, body)
		}

		cReq, _ := http.NewRequest(http.MethodGet, scheme+"://"+classicalAddr+"/healthz", nil)
		if resp, err := directRT.RoundTrip(cReq); err == nil {
			resp.Body.Close()
			t.Fatalf("%s:// scheme MUST reject classical-only X25519 server", scheme)
		}
	}
}

func genZapMLDSA65PKI(t *testing.T, dir string) (caFile, cliCertFile, cliKeyFile string, caPool *x509.CertPool, srvPair tls.Certificate) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zap-purepq-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create ML-DSA-65 CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ML-DSA-65 CA: %v", err)
	}
	caFile = filepath.Join(dir, "mldsa-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatalf("write mldsa ca: %v", err)
	}
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(name string) (string, string, tls.Certificate) {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("mldsa.GenerateKey(%s): %v", name, err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, k.Public(), caKey)
		if err != nil {
			t.Fatalf("create ML-DSA-65 %s: %v", name, err)
		}
		kb, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatalf("marshal ML-DSA-65 %s: %v", name, err)
		}
		cf := filepath.Join(dir, name+".crt")
		kf := filepath.Join(dir, name+".key")
		if err := os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
			t.Fatal(err)
		}
		pair, err := tls.LoadX509KeyPair(cf, kf)
		if err != nil {
			t.Fatal(err)
		}
		return cf, kf, pair
	}

	_, _, srvPair = makeLeaf("mldsa-server")
	cliCertFile, cliKeyFile, _ = makeLeaf("mldsa-client")
	return
}

func TestZapBackendRoundTripper_PurePQ_MLKEM1024_MLDSA65_RejectsP256AndHybrid(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)
	p256CAFile, _, _, p256CliCert, p256CliKey, _, p256SrvPair, _ := genZapTestPKI(t, dir)

	echoHandler := func(op gwedge.OpRequest) gwedge.OpResponse {
		return gwedge.OpResponse{
			Status:  http.StatusOK,
			Headers: []gwedge.HeaderPair{{Key: "X-Backend", Value: "zap-pure-pq"}},
			Payload: append([]byte(nil), op.Payload...),
		}
	}

	pureAddr, _, stopPure := startNativeBinaryZapTestServer(t, zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}), echoHandler)
	defer stopPure()

	hybridAddr, _, stopHybrid := startNativeBinaryZapTestServer(t, &tls.Config{
		Certificates:     []tls.Certificate{pqSrvPair},
		ClientCAs:        pqCAPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}, echoHandler)
	defer stopHybrid()

	p256KEMAddr, _, stopP256KEM := startNativeBinaryZapTestServer(t, &tls.Config{
		Certificates:     []tls.Certificate{pqSrvPair},
		ClientCAs:        pqCAPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	}, echoHandler)
	defer stopP256KEM()

	p256CertAddr, _, stopP256Cert := startNativeBinaryZapTestServer(t, &tls.Config{
		Certificates:     []tls.Certificate{p256SrvPair},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	}, echoHandler)
	defer stopP256Cert()

	t.Setenv(zapBackendEnv, pureAddr)
	t.Setenv(zapTLSCAEnv, p256CAFile)
	t.Setenv(zapTLSCertEnv, p256CliCert)
	t.Setenv(zapTLSKeyEnv, p256CliKey)
	badRT := newZapBackendRoundTripper(http.DefaultTransport)
	badReq, _ := http.NewRequest(http.MethodPost, "http://"+pureAddr+"/echo", bytes.NewReader([]byte("x")))
	if resp, err := badRT.RoundTrip(badReq); err == nil {
		resp.Body.Close()
		t.Fatal("Pure-PQ ZAP transport MUST reject P-256 client cert unconditionally")
	} else if !errors.Is(err, zaptransport.ErrPurePQRequired) {
		t.Fatalf("expected ErrPurePQRequired for P-256 client cert, got %v", err)
	}

	t.Setenv(zapBackendEnv, strings.Join([]string{pureAddr, hybridAddr, p256KEMAddr, p256CertAddr}, ","))
	t.Setenv(zapTLSCAEnv, pqCAFile)
	t.Setenv(zapTLSCertEnv, pqCliCert)
	t.Setenv(zapTLSKeyEnv, pqCliKey)
	rt := newZapBackendRoundTripper(http.DefaultTransport)

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := []byte("pure-pq-" + strconv.Itoa(idx))
			req, _ := http.NewRequest(http.MethodPost, "http://"+pureAddr+"/echo", bytes.NewReader(payload))
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Errorf("pure-pq roundtrip %d failed: %v", idx, err)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if !bytes.Equal(body, payload) {
				t.Errorf("pure-pq echo %d = %q, want %q", idx, body, payload)
			}
		}(i)
	}
	wg.Wait()

	for name, addr := range map[string]string{
		"X25519MLKEM768 hybrid": hybridAddr,
		"P-256 KEM":             p256KEMAddr,
		"P-256 cert":            p256CertAddr,
	} {
		req, _ := http.NewRequest(http.MethodPost, "http://"+addr+"/echo", bytes.NewReader([]byte("nope")))
		if resp, err := rt.RoundTrip(req); err == nil {
			resp.Body.Close()
			t.Fatalf("Pure-PQ ZAP transport MUST reject %s server", name)
		}
	}
}

func TestLoadZapPurePQTLSConfig_FromZAPTLSDir(t *testing.T) {
	srcDir := t.TempDir()
	caFile, cliCert, cliKey, _, _ := genZapMLDSA65PKI(t, srcDir)

	bundleDir := t.TempDir()
	for dst, src := range map[string]string{
		"ca.crt":  caFile,
		"tls.crt": cliCert,
		"tls.key": cliKey,
	} {
		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatalf("read %s: %v", src, err)
		}
		if err := os.WriteFile(filepath.Join(bundleDir, dst), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", dst, err)
		}
	}

	t.Setenv(zapTLSCAEnv, "")
	t.Setenv(zapTLSCertEnv, "")
	t.Setenv(zapTLSKeyEnv, "")
	t.Setenv(zapTLSServerNameEnv, "")
	t.Setenv(zapTLSInsecureEnv, "")
	t.Setenv(zapTLSDirEnv, bundleDir)

	cfg, err := loadZapPurePQTLSConfig(nil)
	if err != nil {
		t.Fatalf("loadZapPurePQTLSConfig(ZAP_TLS_DIR): %v", err)
	}
	if cfg == nil || len(cfg.Certificates) != 1 || cfg.RootCAs == nil {
		t.Fatalf("expected loaded Pure-PQ TLS config with cert and RootCAs, got %+v", cfg)
	}
}

func TestCheckBackendRequirePQ(t *testing.T) {
	// requirePQ=false permits plaintext HTTP, while STILL unconditionally banning ZAP-HTTP.
	for _, tc := range []struct {
		scheme string
		host   string
	}{
		{"http", "s3-http.zt:9005"},
		{"http", "10.0.0.19:19630"},
		{"http", "explorer-api-lan.lux-mainnet.svc.cluster.local:8090"},
		{"http", "127.0.0.1:8096"},
	} {
		if err := checkBackendRequirePQ(tc.scheme, tc.host, false, false); err != nil {
			t.Fatalf("requirePQ=false rejected %s://%s: %v", tc.scheme, tc.host, err)
		}
	}

	// requirePQ=true, denyLoopbackHTTP=false.
	rejected := []struct {
		scheme string
		host   string
	}{
		{"http", "s3-http.zt:9005"},
		{"HTTP", "s3-http.zt:9005"},
		{"http", "10.0.0.19:19630"},
		{"http", "explorer-api-lan.lux-mainnet.svc.cluster.local:8090"},
		{"http", "127.0.0.1.evil.com:8096"},
		{"http", "0.0.0.0:8096"},
		{"http", ""},
		{"", "10.0.0.19:19630"},
		{"h2c", "10.0.0.19:19630"},
		{"ws", "s3-http.zt:9005"},
		{"zt", "s3-http.zt"},
	}
	for _, tc := range rejected {
		err := checkBackendRequirePQ(tc.scheme, tc.host, true, false)
		if !errors.Is(err, ErrPlaintextHTTPForbidden) {
			t.Errorf("checkBackendRequirePQ(%q, %q, true, false) = %v, want ErrPlaintextHTTPForbidden", tc.scheme, tc.host, err)
		}
	}

	// Allowed: Pure Native Binary PQ ZAP, PQ HTTP (https/wss), and loopback HTTP.
	allowed := []struct {
		scheme string
		host   string
	}{
		{"zap", "cloud.zt:9653"},
		{"zap+pq", "s3.zt:18902"},
		{"zap+purepq", "cloud.zt:9653"},
		{"zap+pq+zt", "cloud:9653"},
		{"zap+native", "gateway.zt:9653"},
		{"zap+native+pq", "gateway.zt:9653"},
		{"https", "s3.zt:9005"},
		{"https", "api.hanzo.ai:443"},
		{"zt+https", "s3:9005"},
		{"wss", "stream.zt:8443"},
		{"http", "127.0.0.1:8096"},
		{"http", "[::1]:8096"},
		{"http", "::1"},
		{"http", "localhost:8096"},
		{"http", "LOCALHOST:8096"},
	}
	for _, tc := range allowed {
		if err := checkBackendRequirePQ(tc.scheme, tc.host, true, false); err != nil {
			t.Errorf("checkBackendRequirePQ(%q, %q, true, false) unexpected error: %v", tc.scheme, tc.host, err)
		}
	}

	// denyLoopbackHTTP=true rejects even loopback HTTP while keeping PQ ZAP and PQ HTTP.
	for _, host := range []string{"127.0.0.1:8096", "[::1]:8096", "localhost:8096"} {
		if err := checkBackendRequirePQ("http", host, true, true); !errors.Is(err, ErrPlaintextHTTPForbidden) {
			t.Errorf("denyLoopbackHTTP=true should reject http://%s, got %v", host, err)
		}
	}
	for _, tc := range []struct{ scheme, host string }{
		{"zap+pq", "cloud.zt:9653"},
		{"zap+native+pq", "cloud.zt:9653"},
		{"https", "127.0.0.1:8443"},
	} {
		if err := checkBackendRequirePQ(tc.scheme, tc.host, true, true); err != nil {
			t.Errorf("denyLoopbackHTTP=true unexpectedly rejected %s://%s: %v", tc.scheme, tc.host, err)
		}
	}
}

func TestZapBackendRoundTripper_RequirePQFailClosed(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, caPool, pqSrvPair := genZapMLDSA65PKI(t, dir)

	pqAddr, _, stopPQ := startNativeBinaryZapTestServer(t, zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}), func(op gwedge.OpRequest) gwedge.OpResponse {
		return gwedge.OpResponse{Status: http.StatusOK, Payload: []byte("pq-allowed")}
	})
	defer stopPQ()

	rejectedURLs := []string{
		"http://s3-http.zt:9005/bucket/key",
		"http://10.0.0.19:19630/ext/bc/C/rpc",
		"http://explorer-api-lan.lux-mainnet.svc.cluster.local:8090/api/v2/blocks",
		"zt://s3-http/bucket/key",
		"h2c://10.0.0.19:19630/rpc",
		"ws://s3-http.zt:9005/stream",
	}

	for _, envVar := range []string{ingressRequirePQEnv, hanzoZapRequirePQEnv, edgeRequirePQEnv} {
		t.Run(envVar, func(t *testing.T) {
			t.Setenv(zapBackendEnv, "")
			t.Setenv(ingressRequirePQEnv, "")
			t.Setenv(hanzoZapRequirePQEnv, "")
			t.Setenv(edgeRequirePQEnv, "")
			t.Setenv(ingressDenyLoopbackHTTPEnv, "")
			t.Setenv(envVar, "true")
			t.Setenv(zapTLSCAEnv, pqCAFile)
			t.Setenv(zapTLSCertEnv, pqCliCert)
			t.Setenv(zapTLSKeyEnv, pqCliKey)

			var nextCalls atomic.Int64
			next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				nextCalls.Add(1)
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("next:" + req.URL.String())),
				}, nil
			})
			rt := newZapBackendRoundTripper(next)
			if closer, ok := rt.(interface{ CloseIdleConnections() }); ok {
				defer closer.CloseIdleConnections()
			}

			var wg sync.WaitGroup
			for _, rawURL := range rejectedURLs {
				wg.Add(1)
				go func(u string) {
					defer wg.Done()
					req, err := http.NewRequest(http.MethodGet, u, nil)
					if err != nil {
						t.Errorf("new req %s: %v", u, err)
						return
					}
					req.Host = "127.0.0.1:8096"
					resp, err := rt.RoundTrip(req)
					if !errors.Is(err, ErrPlaintextHTTPForbidden) {
						if resp != nil {
							_ = resp.Body.Close()
						}
						t.Errorf("%s=true MUST reject %s with ErrPlaintextHTTPForbidden, got resp=%v err=%v", envVar, u, resp, err)
					}
				}(rawURL)
			}
			wg.Wait()

			wsReq, _ := http.NewRequest(http.MethodGet, "http://10.0.0.19:19630/ws", nil)
			wsReq.Header.Set("Connection", "Upgrade")
			wsReq.Header.Set("Upgrade", "websocket")
			if resp, err := rt.RoundTrip(wsReq); !errors.Is(err, ErrPlaintextHTTPForbidden) {
				if resp != nil {
					_ = resp.Body.Close()
				}
				t.Fatalf("%s=true MUST reject plaintext upgrade request, got err=%v", envVar, err)
			}

			if got := nextCalls.Load(); got != 0 {
				t.Fatalf("next RoundTripper was invoked %d times for rejected plaintext requests, want 0", got)
			}

			target, _ := url.Parse("http://s3-http.zt:9005")
			proxy := httputil.NewSingleHostReverseProxy(target)
			proxy.Transport = rt
			rec := httptest.NewRecorder()
			inReq := httptest.NewRequest(http.MethodGet, "https://s3.hanzo.ai/bucket/key", nil)
			proxy.ServeHTTP(rec, inReq)
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("ReverseProxy status for rejected plaintext backend = %d, want 502 Bad Gateway", rec.Code)
			}

			for _, allowedURL := range []string{
				"https://api.hanzo.ai/v1/health",
				"https://s3.zt:9005/bucket/key",
				"http://127.0.0.1:8096/health",
				"http://[::1]:8096/health",
				"http://localhost:8096/health",
			} {
				req, _ := http.NewRequest(http.MethodGet, allowedURL, nil)
				req.Host = "status.hanzo.ai"
				resp, err := rt.RoundTrip(req)
				if err != nil {
					t.Fatalf("%s=true unexpectedly rejected allowed URL %s: %v", envVar, allowedURL, err)
				}
				_ = resp.Body.Close()
			}
			if got := nextCalls.Load(); got != 5 {
				t.Fatalf("next RoundTripper calls for allowed URLs = %d, want 5", got)
			}

			pqReq, _ := http.NewRequest(http.MethodGet, "zap+pq://"+pqAddr+"/healthz", nil)
			pqResp, err := rt.RoundTrip(pqReq)
			if err != nil {
				t.Fatalf("%s=true unexpectedly rejected zap+pq:// backend: %v", envVar, err)
			}
			pqBody, _ := io.ReadAll(pqResp.Body)
			_ = pqResp.Body.Close()
			if string(pqBody) != "pq-allowed" {
				t.Fatalf("zap+pq:// body = %q, want pq-allowed", pqBody)
			}
		})
	}

	t.Run("INGRESS_DENY_LOOPBACK_HTTP", func(t *testing.T) {
		t.Setenv(zapBackendEnv, "")
		t.Setenv(ingressRequirePQEnv, "true")
		t.Setenv(hanzoZapRequirePQEnv, "")
		t.Setenv(edgeRequirePQEnv, "")
		t.Setenv(ingressDenyLoopbackHTTPEnv, "true")

		var nextCalls atomic.Int64
		next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			nextCalls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		})
		rt := newZapBackendRoundTripper(next)

		for _, u := range []string{"http://127.0.0.1:8096/health", "http://[::1]:8096/health", "http://localhost:8096/health"} {
			req, _ := http.NewRequest(http.MethodGet, u, nil)
			if resp, err := rt.RoundTrip(req); !errors.Is(err, ErrPlaintextHTTPForbidden) {
				if resp != nil {
					_ = resp.Body.Close()
				}
				t.Fatalf("INGRESS_DENY_LOOPBACK_HTTP=true MUST reject %s, got err=%v", u, err)
			}
		}
		if got := nextCalls.Load(); got != 0 {
			t.Fatalf("next called %d times for denied loopback HTTP, want 0", got)
		}

		httpsReq, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:8443/health", nil)
		resp, err := rt.RoundTrip(httpsReq)
		if err != nil {
			t.Fatalf("INGRESS_DENY_LOOPBACK_HTTP=true unexpectedly rejected https://: %v", err)
		}
		_ = resp.Body.Close()
	})

	t.Run("DefaultUnsetEnforcesStrictPQFailClosed", func(t *testing.T) {
		t.Setenv(zapBackendEnv, "")
		t.Setenv(ingressRequirePQEnv, "")
		t.Setenv(hanzoZapRequirePQEnv, "")
		t.Setenv(edgeRequirePQEnv, "")
		t.Setenv(ingressAllowPlaintextHTTPEnv, "")
		t.Setenv(edgeAllowPlaintextHTTPEnv, "")
		t.Setenv(ingressDenyLoopbackHTTPEnv, "")

		var nextCalls atomic.Int64
		next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			nextCalls.Add(1)
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		})
		rt := newZapBackendRoundTripper(next)

		var wg sync.WaitGroup
		for _, u := range rejectedURLs {
			wg.Add(1)
			go func(raw string) {
				defer wg.Done()
				req, _ := http.NewRequest(http.MethodGet, raw, nil)
				if resp, err := rt.RoundTrip(req); !errors.Is(err, ErrPlaintextHTTPForbidden) {
					if resp != nil {
						_ = resp.Body.Close()
					}
					t.Errorf("default env unset MUST enforce Strict Pure-PQ and reject %s, got err=%v", raw, err)
				}
			}(u)
		}
		wg.Wait()
		if got := nextCalls.Load(); got != 0 {
			t.Fatalf("default env unset next calls for rejected plaintext = %d, want 0", got)
		}

		for _, u := range []string{"http://127.0.0.1:8096/health", "https://s3.zt:9005/bucket"} {
			req, _ := http.NewRequest(http.MethodGet, u, nil)
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("default env unset unexpectedly rejected %s: %v", u, err)
			}
			_ = resp.Body.Close()
		}
		if got := nextCalls.Load(); got != 2 {
			t.Fatalf("default env unset allowed next calls = %d, want 2", got)
		}
	})

	for _, optIn := range []struct {
		name string
		env  string
		val  string
	}{
		{"INGRESS_ALLOW_PLAINTEXT_HTTP", ingressAllowPlaintextHTTPEnv, "true"},
		{"EDGE_ALLOW_PLAINTEXT_HTTP", edgeAllowPlaintextHTTPEnv, "true"},
		{"INGRESS_REQUIRE_PQ_false", ingressRequirePQEnv, "false"},
		{"HANZO_ZAP_REQUIRE_PQ_false", hanzoZapRequirePQEnv, "false"},
		{"EDGE_REQUIRE_PQ_false", edgeRequirePQEnv, "false"},
	} {
		t.Run("ExplicitOptIn_"+optIn.name, func(t *testing.T) {
			t.Setenv(zapBackendEnv, "")
			t.Setenv(ingressRequirePQEnv, "")
			t.Setenv(hanzoZapRequirePQEnv, "")
			t.Setenv(edgeRequirePQEnv, "")
			t.Setenv(ingressAllowPlaintextHTTPEnv, "")
			t.Setenv(edgeAllowPlaintextHTTPEnv, "")
			t.Setenv(ingressDenyLoopbackHTTPEnv, "")
			t.Setenv(optIn.env, optIn.val)

			var nextCalls atomic.Int64
			next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				nextCalls.Add(1)
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("ok"))}, nil
			})
			rt := newZapBackendRoundTripper(next)

			for _, u := range []string{
				"http://s3-http.zt:9005/bucket/key",
				"http://10.0.0.19:19630/ext/bc/C/rpc",
				"http://explorer-api-lan.lux-mainnet.svc.cluster.local:8090/api/v2/blocks",
			} {
				req, _ := http.NewRequest(http.MethodGet, u, nil)
				resp, err := rt.RoundTrip(req)
				if err != nil {
					t.Fatalf("explicit opt-in %s=%s must allow %s, got %v", optIn.env, optIn.val, u, err)
				}
				_ = resp.Body.Close()
			}
			if got := nextCalls.Load(); got != 3 {
				t.Fatalf("explicit opt-in %s=%s next calls = %d, want 3", optIn.env, optIn.val, got)
			}
		})
	}
}

func genZapEd25519PKI(t *testing.T, dir string) (caFile, cliCertFile, cliKeyFile string, caPool *x509.CertPool, srvPair tls.Certificate) {
	t.Helper()
	caPub, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "zap-ed25519-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caPub, caPriv)
	if err != nil {
		t.Fatalf("create ed25519 CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ed25519 CA: %v", err)
	}
	caFile = filepath.Join(dir, "ed25519-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatalf("write ed25519 ca: %v", err)
	}
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(name string) (string, string, tls.Certificate) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey(%s): %v", name, err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, pub, caPriv)
		if err != nil {
			t.Fatalf("create ed25519 %s: %v", name, err)
		}
		kb, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatalf("marshal ed25519 %s: %v", name, err)
		}
		cf := filepath.Join(dir, name+".crt")
		kf := filepath.Join(dir, name+".key")
		if err := os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
			t.Fatal(err)
		}
		pair, err := tls.LoadX509KeyPair(cf, kf)
		if err != nil {
			t.Fatal(err)
		}
		return cf, kf, pair
	}

	_, _, srvPair = makeLeaf("ed25519-server")
	cliCertFile, cliKeyFile, _ = makeLeaf("ed25519-client")
	return
}

func TestZapBackendRoundTripper_P256StrictlyBannedEvenUnderHybridAndLegacyOptIn(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)
	edCAFile, edCliCert, edCliKey, edCAPool, edSrvPair := genZapEd25519PKI(t, dir)
	p256CAFile, _, _, p256CliCert, p256CliKey, _, p256SrvPair, _ := genZapTestPKI(t, dir)

	okHandler := func(op gwedge.OpRequest) gwedge.OpResponse {
		return gwedge.OpResponse{Status: http.StatusOK, Payload: []byte("ok")}
	}

	startTLSZap := func(cfg *tls.Config) string {
		addr, _, stop := startNativeBinaryZapTestServer(t, cfg, okHandler)
		t.Cleanup(stop)
		return addr
	}

	hybridAddr := startTLSZap(&tls.Config{
		Certificates:     []tls.Certificate{pqSrvPair},
		ClientCAs:        pqCAPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	x25519EdAddr := startTLSZap(&tls.Config{
		Certificates:     []tls.Certificate{edSrvPair},
		ClientCAs:        edCAPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	p256KEMAddr := startTLSZap(&tls.Config{
		Certificates:     []tls.Certificate{edSrvPair},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	})
	p256HybridKEMAddr := startTLSZap(&tls.Config{
		Certificates:     []tls.Certificate{edSrvPair},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768},
	})
	p256CertAddr := startTLSZap(&tls.Config{
		Certificates:     []tls.Certificate{p256SrvPair},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	})

	t.Run("P256ClientCertAndCARejectedEvenWithOptIn", func(t *testing.T) {
		t.Setenv(hanzoAllowHybridCryptoEnv, "true")
		t.Setenv(hanzoAllowLegacyCryptoEnv, "true")
		t.Setenv(zapBackendEnv, p256CertAddr)
		t.Setenv(zapTLSCAEnv, p256CAFile)
		t.Setenv(zapTLSCertEnv, p256CliCert)
		t.Setenv(zapTLSKeyEnv, p256CliKey)

		rt := newZapBackendRoundTripper(http.DefaultTransport)
		req, _ := http.NewRequest(http.MethodGet, "zap+pq://"+p256CertAddr+"/healthz", nil)
		resp, err := rt.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrP256Forbidden) {
			t.Fatalf("P-256 client cert MUST fail with ErrP256Forbidden even under hybrid+legacy opt-in, got %v", err)
		}

		t.Setenv(zapTLSCAEnv, p256CAFile)
		t.Setenv(zapTLSCertEnv, pqCliCert)
		t.Setenv(zapTLSKeyEnv, pqCliKey)
		rtCA := newZapBackendRoundTripper(http.DefaultTransport)
		resp, err = rtCA.RoundTrip(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrP256Forbidden) {
			t.Fatalf("P-256 CA MUST fail with ErrP256Forbidden even under hybrid+legacy opt-in, got %v", err)
		}
	})

	t.Run("HybridOptInAllowsX25519MLKEM768_StillBansP256AndClassical", func(t *testing.T) {
		t.Setenv(hanzoAllowHybridCryptoEnv, "true")
		t.Setenv(hanzoAllowLegacyCryptoEnv, "")
		t.Setenv(zapBackendEnv, "")
		t.Setenv(zapTLSCAEnv, pqCAFile)
		t.Setenv(zapTLSCertEnv, pqCliCert)
		t.Setenv(zapTLSKeyEnv, pqCliKey)

		rt := newZapBackendRoundTripper(http.DefaultTransport)
		if c, ok := rt.(interface{ CloseIdleConnections() }); ok {
			defer c.CloseIdleConnections()
		}

		req, _ := http.NewRequest(http.MethodGet, "zap+pq://"+hybridAddr+"/healthz", nil)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("HANZO_ALLOW_HYBRID_CRYPTO=true should allow X25519MLKEM768 server, got %v", err)
		}
		_ = resp.Body.Close()

		for name, addr := range map[string]string{
			"X25519 classical":  x25519EdAddr,
			"P-256 KEM":         p256KEMAddr,
			"SecP256r1MLKEM768": p256HybridKEMAddr,
			"P-256 cert":        p256CertAddr,
		} {
			r, _ := http.NewRequest(http.MethodGet, "zap+pq://"+addr+"/healthz", nil)
			if resp, err := rt.RoundTrip(r); err == nil {
				_ = resp.Body.Close()
				t.Fatalf("HANZO_ALLOW_HYBRID_CRYPTO=true MUST still reject %s", name)
			}
		}
	})

	t.Run("LegacyOptInAllowsEd25519X25519_StillUnconditionallyBansP256", func(t *testing.T) {
		t.Setenv(hanzoAllowHybridCryptoEnv, "true")
		t.Setenv(hanzoAllowLegacyCryptoEnv, "true")
		t.Setenv(zapBackendEnv, "")
		t.Setenv(zapTLSCAEnv, edCAFile)
		t.Setenv(zapTLSCertEnv, edCliCert)
		t.Setenv(zapTLSKeyEnv, edCliKey)

		rt := newZapBackendRoundTripper(http.DefaultTransport)
		if c, ok := rt.(interface{ CloseIdleConnections() }); ok {
			defer c.CloseIdleConnections()
		}

		req, _ := http.NewRequest(http.MethodGet, "zap+pq://"+x25519EdAddr+"/healthz", nil)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("HANZO_ALLOW_LEGACY_CRYPTO=true should allow X25519+Ed25519, got %v", err)
		}
		_ = resp.Body.Close()

		t.Setenv(zapTLSCAEnv, "")
		t.Setenv(zapTLSCertEnv, "")
		t.Setenv(zapTLSKeyEnv, "")
		t.Setenv(zapTLSInsecureEnv, "true")
		insecureLegacyRT := newZapBackendRoundTripper(http.DefaultTransport)
		if c, ok := insecureLegacyRT.(interface{ CloseIdleConnections() }); ok {
			defer c.CloseIdleConnections()
		}

		var wg sync.WaitGroup
		for name, addr := range map[string]string{
			"CurveP256 KEM":         p256KEMAddr,
			"SecP256r1MLKEM768 KEM": p256HybridKEMAddr,
			"elliptic.P256() cert":  p256CertAddr,
		} {
			for i := 0; i < 4; i++ {
				wg.Add(1)
				go func(label, target string) {
					defer wg.Done()
					r, _ := http.NewRequest(http.MethodGet, "zap+pq://"+target+"/healthz", nil)
					resp, err := insecureLegacyRT.RoundTrip(r)
					if err == nil {
						_ = resp.Body.Close()
						t.Errorf("P-256 (%s) MUST be rejected unconditionally even under HANZO_ALLOW_LEGACY_CRYPTO=true", label)
					}
					if label == "elliptic.P256() cert" && !errors.Is(err, ErrP256Forbidden) {
						t.Errorf("P-256 server cert expected ErrP256Forbidden, got %v", err)
					}
				}(name, addr)
			}
		}
		wg.Wait()

		p256HTTPS := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		p256HTTPS.TLS = &tls.Config{
			Certificates:     []tls.Certificate{p256SrvPair},
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		}
		p256HTTPS.StartTLS()
		defer p256HTTPS.Close()

		tm := NewTransportManager(nil)
		tm.Update(map[string]*dynamic.ServersTransport{
			"legacy-optin": {InsecureSkipVerify: true},
		})
		cfg, err := tm.GetTLSConfig("legacy-optin")
		if err != nil {
			t.Fatalf("GetTLSConfig: %v", err)
		}
		for _, c := range cfg.CurvePreferences {
			if isBannedP256Curve(c) {
				t.Fatalf("TransportManager CurvePreferences MUST never contain P-256: %v", cfg.CurvePreferences)
			}
		}
		tr, err := tm.GetRoundTripper("legacy-optin")
		if err != nil {
			t.Fatalf("GetRoundTripper: %v", err)
		}
		cli := &http.Client{Transport: tr}
		if resp, err := cli.Get(p256HTTPS.URL); err == nil {
			_ = resp.Body.Close()
			t.Fatal("TransportManager MUST reject P-256 server cert even under HANZO_ALLOW_LEGACY_CRYPTO=true")
		} else if !errors.Is(err, ErrP256Forbidden) {
			t.Fatalf("TransportManager P-256 server cert expected ErrP256Forbidden, got %v", err)
		}
		_ = types.FileOrContent("")
	})
}

// TestZapCanonicalSchemeAndBackendsParsing verifies that canonical zap://
// (alongside cutover aliases) parses with isPQ=true, isPurePQ=true,
// isNative=true, populates ZAP_BACKENDS allowlists for zap://cloud.zt:9653,
// and forces NextProtos: nil on Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65).
func TestZapCanonicalSchemeAndBackendsParsing(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"zap://cloud.zt", "cloud.zt:9999"},
		{"zap+pq://cloud.zt", "cloud.zt:9999"},
		{"zap+purepq://cloud.zt", "cloud.zt:9999"},
		{"zap+native+pq://cloud.zt", "cloud.zt:9999"},
		{"zap+native://cloud.zt", "cloud.zt:9999"},
		{"zap+purepq+zt://cloud", "cloud.zt:9999"},
		{"zap://cloud.zt:9653", "cloud.zt:9653"},
		{"zap+pq://cloud.zt:9653", "cloud.zt:9653"},
		{"zap+purepq://cloud.zt:9653", "cloud.zt:9653"},
		{"zap+native+pq://cloud.zt:9653", "cloud.zt:9653"},
		{"zap+native://cloud.zt:9653", "cloud.zt:9653"},
	} {
		addr, isPQ, isPurePQ, isNative := parseZapBackendSpec(tc.raw)
		if addr != tc.want || !isPQ || !isPurePQ || !isNative {
			t.Fatalf("parseZapBackendSpec(%q) = (%q, pq=%v, purePQ=%v, native=%v), want (%s, true, true, true)",
				tc.raw, addr, isPQ, isPurePQ, isNative, tc.want)
		}
	}

	t.Setenv(zapBackendEnv, "zap://cloud.zt,zap://cloud.zt:9653")
	rt, ok := newZapBackendRoundTripper(http.DefaultTransport).(*zapBackendRoundTripper)
	if !ok {
		t.Fatal("expected *zapBackendRoundTripper")
	}
	if _, ok := rt.allowlist["cloud.zt:9999"]; !ok {
		t.Fatalf("ZAP_BACKENDS=zap://cloud.zt missing cloud.zt:9999 from allowlist: %+v", rt.allowlist)
	}
	if !rt.matchPort("10.0.0.42:9999") {
		t.Fatalf("ZAP_BACKENDS=zap://cloud.zt missing port 9999 in allowPorts: %+v", rt.allowPorts)
	}
	if _, ok := rt.allowlist["cloud.zt:9653"]; !ok {
		t.Fatalf("ZAP_BACKENDS=zap://cloud.zt:9653 missing from allowlist: %+v", rt.allowlist)
	}
	if !rt.matchPort("10.0.0.42:9653") {
		t.Fatalf("ZAP_BACKENDS=zap://cloud.zt:9653 missing port 9653 in allowPorts: %+v", rt.allowPorts)
	}

	// Prove zap:// forces NextProtos: nil even when base TLS config offers HTTP ALPNs.
	dir := t.TempDir()
	_, cliCertFile, cliKeyFile, caPool, srvPair := genZapMLDSA65PKI(t, dir)
	cliPair, err := tls.LoadX509KeyPair(cliCertFile, cliKeyFile)
	if err != nil {
		t.Fatalf("load client pair: %v", err)
	}
	var gotALPN atomic.Value
	var gotCurve atomic.Uint32
	srvTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		NextProtos:   []string{"h2", "http/1.1"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			gotALPN.Store(cs.NegotiatedProtocol)
			gotCurve.Store(uint32(cs.CurveID))
			return nil
		},
	})
	pqAddr, _, stop := startNativeBinaryZapTestServer(t, srvTLS, func(op gwedge.OpRequest) gwedge.OpResponse {
		return gwedge.OpResponse{Status: http.StatusOK, Payload: []byte("ok:" + op.OpID)}
	})
	defer stop()

	directRT := &zapBackendRoundTripper{
		next: http.DefaultTransport,
		tlsConfig: &tls.Config{
			RootCAs:      caPool,
			Certificates: []tls.Certificate{cliPair},
			NextProtos:   []string{"h2", "http/1.1"},
		},
	}
	defer directRT.CloseIdleConnections()

	req, _ := http.NewRequest(http.MethodGet, "zap://"+pqAddr+"/readyz", nil)
	resp, err := directRT.RoundTrip(req)
	if err != nil {
		t.Fatalf("zap:// RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok:GET /readyz" {
		t.Fatalf("zap:// resp = (%d, %q), want (200, ok:GET /readyz)", resp.StatusCode, body)
	}
	if alpn, _ := gotALPN.Load().(string); alpn != "" {
		t.Fatalf("zap:// negotiated ALPN = %q, want empty (NextProtos: nil)", alpn)
	}
	if tls.CurveID(gotCurve.Load()) != tls.MLKEM1024 {
		t.Fatalf("zap:// negotiated curve = %v, want MLKEM1024", tls.CurveID(gotCurve.Load()))
	}
}

func TestBackendAddrDefaultZapPort(t *testing.T) {
	cases := []struct {
		rawURL string
		want   string
	}{
		{"zap://cloud.zt/v1/health", "cloud.zt:9999"},
		{"zap+pq://cloud.zt/v1/health", "cloud.zt:9999"},
		{"zap+purepq://cloud.zt/v1/health", "cloud.zt:9999"},
		{"zap+native+pq://cloud.zt/v1/health", "cloud.zt:9999"},
		{"zap+pq+zt://cloud/v1/health", "cloud.zt:9999"},
		{"zap://cloud.zt:9653/v1/health", "cloud.zt:9653"},
		{"zap+pq+zt://cloud:9653/v1/health", "cloud.zt:9653"},
		{"zap://[::1]/v1/health", "[::1]:9999"},
		{"zap://[::1]:9653/v1/health", "[::1]:9653"},
		{"https://api.hanzo.ai/v1/health", "api.hanzo.ai"},
		{"http://127.0.0.1:8096/health", "127.0.0.1:8096"},
	}
	for _, tc := range cases {
		req, err := http.NewRequest(http.MethodGet, tc.rawURL, nil)
		if err != nil {
			t.Fatalf("http.NewRequest(%q): %v", tc.rawURL, err)
		}
		if got := backendAddr(req); got != tc.want {
			t.Errorf("backendAddr(%q) = %q, want %q", tc.rawURL, got, tc.want)
		}
	}
}
