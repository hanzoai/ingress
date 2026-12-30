package service

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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

	"github.com/valyala/fasthttp"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/types"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

// TestZapBackendRoundTripper_RoutesAllowlistedHostToZap stands up a real
// ZAP-HTTP server (a fasthttp handler, per zap-proto/http v0.1) and marks its
// host:port as a ZAP backend in the allowlist. It exercises the full
// *http.Request -> *fasthttp.Request -> Transport.Do -> *fasthttp.Response ->
// *http.Response translation over three round trips — a GET, a body-carrying
// POST echo, and a non-200 status — asserting method, path, body, headers,
// status, and trailers survive. A second backend not in the allowlist is
// served over plain HTTP and must keep using the wrapped transport.
func TestZapBackendRoundTripper_RoutesAllowlistedHostToZap(t *testing.T) {
	// 1. Spin up the Pure-PQ mTLS 1.3 ZAP-HTTP backend (ML-KEM-1024 + ML-DSA-65).
	dir := t.TempDir()
	_, cliCertFile, cliKeyFile, caPool, srvPair := genZapMLDSA65PKI(t, dir)
	cliPair, err := tls.LoadX509KeyPair(cliCertFile, cliKeyFile)
	if err != nil {
		t.Fatalf("load client pair: %v", err)
	}
	rawZapLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	zapLn := zaptransport.WrapPurePQListener(rawZapLn, &tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	defer zapLn.Close()
	zapAddr := rawZapLn.Addr().String()

	zapHandler := func(ctx *fasthttp.RequestCtx) {
		ctx.Response.Header.Set("X-Backend", "zap")
		switch {
		case string(ctx.Path()) == "/healthz":
			ctx.SetBodyString("zap-ok")
		case string(ctx.Path()) == "/echo" && string(ctx.Method()) == fasthttp.MethodPost:
			// Echo the request body back and report its length, proving the
			// request body and method crossed the wire intact. A response
			// trailer exercises the trailer-lifting path.
			ctx.Response.Header.Set("X-Echo-Len", strconv.Itoa(len(ctx.PostBody())))
			_ = ctx.Response.Header.AddTrailer("X-Checksum")
			ctx.Response.Header.Set("X-Checksum", "deadbeef")
			ctx.Write(ctx.PostBody()) //nolint:errcheck
		case string(ctx.Path()) == "/teapot":
			ctx.SetStatusCode(fasthttp.StatusTeapot)
			ctx.SetBodyString("short and stout")
		default:
			ctx.SetStatusCode(fasthttp.StatusNotFound)
			ctx.SetBodyString("no route")
		}
	}
	zapSrv := &zaphttp.Server{Handler: zapHandler, ReadTimeout: 5 * time.Second}
	go func() { _ = zapSrv.Serve(zapLn) }()
	defer zapSrv.Close()

	// 2. Spin up the plain-HTTP backend (must not be touched by ZAP).
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Backend", "http")
		_, _ = io.WriteString(w, "http-ok")
	}))
	defer httpSrv.Close()
	httpAddr := strings.TrimPrefix(httpSrv.URL, "http://")

	// 3. Build the wrapper directly. We bypass env-var parsing so the test
	//    does not race with other tests in the same package.
	rt := &zapBackendRoundTripper{
		next:      http.DefaultTransport,
		allowlist: map[string]struct{}{zapAddr: {}},
		tlsConfig: &tls.Config{
			RootCAs:      caPool,
			Certificates: []tls.Certificate{cliPair},
		},
	}
	defer rt.CloseIdleConnections()

	// 4. Allowlisted host, GET: reaches the ZAP backend; header + body + status.
	req, err := http.NewRequest(http.MethodGet, "http://"+zapAddr+"/healthz", nil)
	if err != nil {
		t.Fatalf("new req: %v", err)
	}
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
	if got := resp.Header.Get("X-Backend"); got != "zap" {
		t.Fatalf("zap GET header = %q, want zap", got)
	}

	// 5. Allowlisted host, POST with a body: request body echoes back, and a
	//    response trailer is lifted into Response.Trailer (not Response.Header).
	payload := []byte("the quick brown fox\x00\x01\x02")
	postReq, err := http.NewRequest(http.MethodPost, "http://"+zapAddr+"/echo", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("new post req: %v", err)
	}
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
	if postResp.ContentLength != int64(len(payload)) {
		t.Fatalf("zap POST ContentLength = %d, want %d", postResp.ContentLength, len(payload))
	}
	if got := postResp.Trailer.Get("X-Checksum"); got != "deadbeef" {
		t.Fatalf("zap POST trailer X-Checksum = %q, want deadbeef", got)
	}
	if got := postResp.Header.Get("X-Checksum"); got != "" {
		t.Fatalf("zap POST leaked trailer into Header: X-Checksum = %q, want empty", got)
	}

	// 6. Allowlisted host, non-200: status and body propagate.
	teaReq, err := http.NewRequest(http.MethodGet, "http://"+zapAddr+"/teapot", nil)
	if err != nil {
		t.Fatalf("new teapot req: %v", err)
	}
	teaResp, err := rt.RoundTrip(teaReq)
	if err != nil {
		t.Fatalf("zap teapot roundtrip: %v", err)
	}
	teaBody, _ := io.ReadAll(teaResp.Body)
	teaResp.Body.Close()
	if teaResp.StatusCode != http.StatusTeapot {
		t.Fatalf("zap teapot status = %d, want 418", teaResp.StatusCode)
	}
	if got := string(teaBody); got != "short and stout" {
		t.Fatalf("zap teapot body = %q, want short and stout", got)
	}

	// 7. Non-allowlisted host: must fall through to the wrapped transport.
	req2, err := http.NewRequest(http.MethodGet, "http://"+httpAddr+"/anything", nil)
	if err != nil {
		t.Fatalf("new req2: %v", err)
	}
	resp2, err := rt.RoundTrip(req2)
	if err != nil {
		t.Fatalf("http roundtrip: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if got := string(body2); got != "http-ok" {
		t.Fatalf("http body = %q, want http-ok", got)
	}
	if got := resp2.Header.Get("X-Backend"); got != "http" {
		t.Fatalf("http header = %q, want http", got)
	}
}

// TestNewZapBackendRoundTripper_EmptyEnvEnforcesStrictPQByDefault: when env is
// unset, Strict Pure-PQ is the default — non-loopback plaintext HTTP is rejected
// fail-closed, while loopback HTTP and HTTPS pass through to next. Explicit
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

	// Unset env: non-loopback plaintext HTTP MUST fail closed by default.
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

	// Loopback HTTP and HTTPS pass through to next unchanged.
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

	// Explicit plaintext opt-in permits non-loopback HTTP.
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

// TestParseZapBackendList exercises the comma-separated env parser.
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
		{"0", defaultMaxZapBodyBytes},    // non-positive -> default
		{"-5", defaultMaxZapBodyBytes},   // non-positive -> default
		{"nope", defaultMaxZapBodyBytes}, // unparseable -> default
		{"1048576", 1 << 20},
		{" 4096 ", 4096},
	}
	for _, tt := range tests {
		if got := parseMaxBody(tt.in); got != tt.want {
			t.Fatalf("parseMaxBody(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

// TestHTTPToFastRequest_BodyCapRejectsOversize proves the DoS guard: a request
// body larger than the cap is rejected instead of being buffered unbounded.
func TestHTTPToFastRequest_BodyCapRejectsOversize(t *testing.T) {
	const cap = 1024
	freq := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(freq)

	over := httptest.NewRequest(http.MethodPost, "http://svc/echo", bytes.NewReader(make([]byte, cap+1)))
	if err := httpToFastRequest(over, freq, cap); err == nil {
		t.Fatal("expected over-cap body to be rejected, got nil error")
	}

	freq2 := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(freq2)
	atCap := httptest.NewRequest(http.MethodPost, "http://svc/echo", bytes.NewReader(make([]byte, cap)))
	if err := httpToFastRequest(atCap, freq2, cap); err != nil {
		t.Fatalf("body exactly at cap must pass, got %v", err)
	}
	if got := len(freq2.Body()); got != cap {
		t.Fatalf("at-cap body length = %d, want %d", got, cap)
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
// zap+pq:// and zap:// backends enforce unconditional Pure-PQ mTLS 1.3
// (ML-KEM-1024 + ML-DSA-65) with post-handshake verification, succeed under
// concurrent load (-race), and fail closed against classical-only X25519,
// hybrid X25519MLKEM768, and plaintext backends.
func TestZapBackendRoundTripper_PQTLSSucceedsAndRejectsClassical(t *testing.T) {
	dir := t.TempDir()
	caFile, cliCertFile, cliKeyFile, caPool, srvPair := genZapMLDSA65PKI(t, dir)
	cliPair, err := tls.LoadX509KeyPair(cliCertFile, cliKeyFile)
	if err != nil {
		t.Fatalf("load client pair: %v", err)
	}

	zapHandler := func(ctx *fasthttp.RequestCtx) {
		ctx.Response.Header.Set("X-Backend", "zap-pq")
		switch string(ctx.Path()) {
		case "/healthz":
			ctx.SetBodyString("pq-ok")
		case "/echo":
			_ = ctx.Response.Header.AddTrailer("X-PQ")
			ctx.Response.Header.Set("X-PQ", "mlkem1024-mldsa65")
			ctx.Write(ctx.PostBody()) //nolint:errcheck
		default:
			ctx.SetStatusCode(fasthttp.StatusNotFound)
		}
	}

	// 1. Pure-PQ TLS 1.3 (MLKEM1024 + ML-DSA-65) ZAP-HTTP server with mTLS.
	pqRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pq: %v", err)
	}
	pqLn := zaptransport.WrapPurePQListener(pqRawLn, &tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	pqSrv := &zaphttp.Server{Handler: zapHandler, ReadTimeout: 5 * time.Second}
	go func() { _ = pqSrv.Serve(pqLn) }()
	defer pqSrv.Close()
	pqAddr := pqRawLn.Addr().String()

	// 2. Classical-only TLS 1.3 (X25519) ZAP-HTTP server.
	classicalRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen classical: %v", err)
	}
	classicalLn := tls.NewListener(classicalRawLn, &tls.Config{
		Certificates:     []tls.Certificate{srvPair},
		ClientCAs:        caPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	classicalSrv := &zaphttp.Server{Handler: zapHandler, ReadTimeout: 5 * time.Second}
	go func() { _ = classicalSrv.Serve(classicalLn) }()
	defer classicalSrv.Close()
	classicalAddr := classicalRawLn.Addr().String()

	// 3. Plaintext ZAP-HTTP server.
	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen plain: %v", err)
	}
	plainSrv := &zaphttp.Server{Handler: zapHandler, ReadTimeout: 5 * time.Second}
	go func() { _ = plainSrv.Serve(plainLn) }()
	defer plainSrv.Close()
	plainAddr := plainLn.Addr().String()

	// 4. Env-configured zap+pq:// allowlist + mTLS files.
	t.Setenv(zapBackendEnv, "zap+pq://"+pqAddr+",zap+pq://"+classicalAddr+",zap+pq://"+plainAddr)
	t.Setenv(zapTLSCAEnv, caFile)
	t.Setenv(zapTLSCertEnv, cliCertFile)
	t.Setenv(zapTLSKeyEnv, cliKeyFile)
	envRT := newZapBackendRoundTripper(http.DefaultTransport)

	// Concurrent requests against the PQ server (exercises connection pooling under -race).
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
			if got := resp.Trailer.Get("X-PQ"); got != "mlkem1024-mldsa65" {
				t.Errorf("X-PQ trailer = %q, want mlkem1024-mldsa65", got)
			}
		}(i)
	}
	wg.Wait()

	// 5. Classical-only X25519 backend MUST be rejected fail-closed!
	classicalReq, err := http.NewRequest(http.MethodGet, "http://"+classicalAddr+"/healthz", nil)
	if err != nil {
		t.Fatalf("new classical req: %v", err)
	}
	if resp, err := envRT.RoundTrip(classicalReq); err == nil {
		resp.Body.Close()
		t.Fatal("zap+pq backend MUST reject classical-only X25519 server")
	}

	// 6. Plaintext backend MUST be rejected fail-closed when PQ is enabled!
	plainReq, err := http.NewRequest(http.MethodGet, "http://"+plainAddr+"/healthz", nil)
	if err != nil {
		t.Fatalf("new plain req: %v", err)
	}
	if resp, err := envRT.RoundTrip(plainReq); err == nil {
		resp.Body.Close()
		t.Fatal("zap+pq backend MUST reject plaintext server")
	}

	// 7. Direct zap+pq:// scheme + downgraded classical tlsConfig passed by caller
	// MUST still upgrade to PQ TLS 1.3 and reject classical-only server.
	directRT := &zapBackendRoundTripper{
		next: http.DefaultTransport,
		tlsConfig: &tls.Config{
			RootCAs:          caPool,
			Certificates:     []tls.Certificate{cliPair},
			MinVersion:       tls.VersionTLS12,
			CurvePreferences: []tls.CurveID{tls.X25519},
		},
	}
	pqSchemeReq, err := http.NewRequest(http.MethodGet, "zap+pq://"+pqAddr+"/healthz", nil)
	if err != nil {
		t.Fatalf("new zap+pq req: %v", err)
	}
	resp, err := directRT.RoundTrip(pqSchemeReq)
	if err != nil {
		t.Fatalf("zap+pq:// scheme against PQ server failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "pq-ok" {
		t.Fatalf("zap+pq:// body = %q, want pq-ok", body)
	}

	classicalSchemeReq, err := http.NewRequest(http.MethodGet, "zap+pq://"+classicalAddr+"/healthz", nil)
	if err != nil {
		t.Fatalf("new classical zap+pq req: %v", err)
	}
	if resp, err := directRT.RoundTrip(classicalSchemeReq); err == nil {
		resp.Body.Close()
		t.Fatal("zap+pq:// scheme MUST reject classical-only X25519 server even when base tlsConfig offered X25519")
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

	zapHandler := func(ctx *fasthttp.RequestCtx) {
		ctx.Response.Header.Set("X-Backend", "zap-pure-pq")
		ctx.Write(ctx.PostBody()) //nolint:errcheck
	}

	// 1. Pure-PQ ZAP-HTTP server (MLKEM1024 + ML-DSA-65 mTLS).
	pureRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pure-pq: %v", err)
	}
	pureLn := zaptransport.WrapPurePQListener(pureRawLn, &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCAPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	pureSrv := &zaphttp.Server{Handler: zapHandler, ReadTimeout: 5 * time.Second}
	go func() { _ = pureSrv.Serve(pureLn) }()
	defer pureSrv.Close()
	pureAddr := pureRawLn.Addr().String()

	// 2. Hybrid X25519MLKEM768 server (ML-DSA-65 cert).
	hybridRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen hybrid: %v", err)
	}
	hybridLn := tls.NewListener(hybridRawLn, &tls.Config{
		Certificates:     []tls.Certificate{pqSrvPair},
		ClientCAs:        pqCAPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	hybridSrv := &zaphttp.Server{Handler: zapHandler, ReadTimeout: 5 * time.Second}
	go func() { _ = hybridSrv.Serve(hybridLn) }()
	defer hybridSrv.Close()
	hybridAddr := hybridRawLn.Addr().String()

	// 3. P-256 KEM server (ML-DSA-65 cert).
	p256KEMRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen p256-kem: %v", err)
	}
	p256KEMLn := tls.NewListener(p256KEMRawLn, &tls.Config{
		Certificates:     []tls.Certificate{pqSrvPair},
		ClientCAs:        pqCAPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	})
	p256KEMSrv := &zaphttp.Server{Handler: zapHandler, ReadTimeout: 5 * time.Second}
	go func() { _ = p256KEMSrv.Serve(p256KEMLn) }()
	defer p256KEMSrv.Close()
	p256KEMAddr := p256KEMRawLn.Addr().String()

	// 4. P-256 cert server (MLKEM1024 KEM).
	p256CertRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen p256-cert: %v", err)
	}
	p256CertLn := tls.NewListener(p256CertRawLn, &tls.Config{
		Certificates:     []tls.Certificate{p256SrvPair},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	})
	p256CertSrv := &zaphttp.Server{Handler: zapHandler, ReadTimeout: 5 * time.Second}
	go func() { _ = p256CertSrv.Serve(p256CertLn) }()
	defer p256CertSrv.Close()
	p256CertAddr := p256CertRawLn.Addr().String()

	// 5. Configuring a P-256 client cert MUST fail closed unconditionally (no env toggle).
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

	// 6. Configure Pure-PQ ML-DSA-65 client cert (unconditional Pure-PQ, zero env toggles).
	t.Setenv(zapBackendEnv, strings.Join([]string{pureAddr, hybridAddr, p256KEMAddr, p256CertAddr}, ","))
	t.Setenv(zapTLSCAEnv, pqCAFile)
	t.Setenv(zapTLSCertEnv, pqCliCert)
	t.Setenv(zapTLSKeyEnv, pqCliKey)
	rt := newZapBackendRoundTripper(http.DefaultTransport)

	// Concurrent Pure-PQ requests succeed under -race.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			payload := []byte("pure-pq-" + strconv.Itoa(idx))
			req, err := http.NewRequest(http.MethodPost, "http://"+pureAddr+"/echo", bytes.NewReader(payload))
			if err != nil {
				t.Errorf("new req: %v", err)
				return
			}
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

	// Reject X25519MLKEM768 hybrid, P-256 KEM, and P-256 cert backends!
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
	// Default (requirePQ=false) permits everything for backwards compatibility.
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

	allowed := []struct {
		scheme string
		host   string
	}{
		{"zap+pq", "s3.zt:9005"},
		{"zap+purepq", "cloud.zt:9653"},
		{"zap+pq+zt", "cloud:9653"},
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

	// denyLoopbackHTTP=true rejects even loopback HTTP while keeping zap+pq:// and https://.
	for _, host := range []string{"127.0.0.1:8096", "[::1]:8096", "localhost:8096"} {
		if err := checkBackendRequirePQ("http", host, true, true); !errors.Is(err, ErrPlaintextHTTPForbidden) {
			t.Errorf("denyLoopbackHTTP=true should reject http://%s, got %v", host, err)
		}
	}
	for _, tc := range []struct{ scheme, host string }{
		{"zap+pq", "cloud.zt:9653"},
		{"https", "127.0.0.1:8443"},
	} {
		if err := checkBackendRequirePQ(tc.scheme, tc.host, true, true); err != nil {
			t.Errorf("denyLoopbackHTTP=true unexpectedly rejected %s://%s: %v", tc.scheme, tc.host, err)
		}
	}
}

func TestZapBackendRoundTripper_RequirePQFailClosed(t *testing.T) {
	// Stand up a real Pure-PQ ZAP server to verify zap+pq:// still succeeds end-to-end
	// when INGRESS_REQUIRE_PQ / HANZO_ZAP_REQUIRE_PQ / EDGE_REQUIRE_PQ is enabled.
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, _, pqSrvPair := genZapMLDSA65PKI(t, dir)
	pqCAPEM, err := os.ReadFile(pqCAFile)
	if err != nil {
		t.Fatalf("read ca: %v", err)
	}
	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(pqCAPEM)

	pqRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen pq: %v", err)
	}
	pqLn := zaptransport.WrapPurePQListener(pqRawLn, &tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	pqSrv := &zaphttp.Server{
		Handler: func(ctx *fasthttp.RequestCtx) {
			ctx.SetBodyString("pq-allowed")
		},
		ReadTimeout: 5 * time.Second,
	}
	go func() { _ = pqSrv.Serve(pqLn) }()
	defer pqSrv.Close()
	pqAddr := pqRawLn.Addr().String()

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

			// 1. All non-loopback plaintext HTTP URLs MUST be rejected fail-closed
			//    without ever invoking next, including concurrent calls (-race).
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
					// Even a spoofed client Host header pointing to loopback MUST NOT bypass.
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

			// WebSocket upgrade to non-loopback plaintext HTTP MUST also be rejected fail-closed.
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

			// 2. ReverseProxy translates the RoundTrip error to HTTP 502 Bad Gateway.
			target, _ := url.Parse("http://s3-http.zt:9005")
			proxy := httputil.NewSingleHostReverseProxy(target)
			proxy.Transport = rt
			rec := httptest.NewRecorder()
			inReq := httptest.NewRequest(http.MethodGet, "https://s3.hanzo.ai/bucket/key", nil)
			proxy.ServeHTTP(rec, inReq)
			if rec.Code != http.StatusBadGateway {
				t.Fatalf("ReverseProxy status for rejected plaintext backend = %d, want 502 Bad Gateway", rec.Code)
			}

			// 3. Allowed: https://, loopback http://127.0.0.1:8096 / [::1]:8096 / localhost:8096, and zap+pq://.
			for _, allowedURL := range []string{
				"https://api.hanzo.ai/v1/health",
				"https://s3.zt:9005/bucket/key",
				"http://127.0.0.1:8096/health",
				"http://[::1]:8096/health",
				"http://localhost:8096/health",
			} {
				req, err := http.NewRequest(http.MethodGet, allowedURL, nil)
				if err != nil {
					t.Fatalf("new req %s: %v", allowedURL, err)
				}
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

			pqReq, err := http.NewRequest(http.MethodGet, "zap+pq://"+pqAddr+"/healthz", nil)
			if err != nil {
				t.Fatalf("new zap+pq req: %v", err)
			}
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

		// https:// still succeeds.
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

		// Loopback HTTP and HTTPS remain permitted under default unset env.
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

// TestZapBackendRoundTripper_P256StrictlyBannedEvenUnderHybridAndLegacyOptIn
// proves under -race that:
//  1. Unset env enforces Strict Pure-PQ (rejects X25519MLKEM768 hybrid, X25519
//     classical, and all P-256 certs/curves).
//  2. HANZO_ALLOW_HYBRID_CRYPTO=true opts in to X25519MLKEM768 (still rejecting
//     classical X25519 and all P-256).
//  3. HANZO_ALLOW_LEGACY_CRYPTO=true opts in to non-P256 classical (X25519 +
//     Ed25519), while NIST P-256 (tls.CurveP256, tls.SecP256r1MLKEM768,
//     elliptic.P256() server/client/CA certs) remains STRICTLY BANNED
//     UNCONDITIONALLY in both ZAP and standard HTTPS TransportManager paths.
func TestZapBackendRoundTripper_P256StrictlyBannedEvenUnderHybridAndLegacyOptIn(t *testing.T) {
	dir := t.TempDir()
	pqCAFile, pqCliCert, pqCliKey, pqCAPool, pqSrvPair := genZapMLDSA65PKI(t, dir)
	edCAFile, edCliCert, edCliKey, edCAPool, edSrvPair := genZapEd25519PKI(t, dir)
	p256CAFile, _, _, p256CliCert, p256CliKey, _, p256SrvPair, _ := genZapTestPKI(t, dir)

	zapHandler := func(ctx *fasthttp.RequestCtx) {
		ctx.SetBodyString("ok")
	}

	startTLSZap := func(cfg *tls.Config) string {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		ln := tls.NewListener(rawLn, cfg)
		srv := &zaphttp.Server{Handler: zapHandler, ReadTimeout: 5 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		return rawLn.Addr().String()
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

	// 1. P-256 client cert / CA MUST be rejected with ErrP256Forbidden EVEN WHEN
	//    both HANZO_ALLOW_HYBRID_CRYPTO=true AND HANZO_ALLOW_LEGACY_CRYPTO=true!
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

		// P-256 CA alone (with valid ML-DSA client cert) MUST also fail with ErrP256Forbidden.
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

	// 2. Hybrid opt-in allows X25519MLKEM768 while still banning X25519 classical and ALL P-256.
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

	// 3. Legacy+Hybrid opt-in allows non-P256 classical (X25519+Ed25519) while
	//    STILL UNCONDITIONALLY BANNING CurveP256, SecP256r1MLKEM768, and P-256 certs under -race!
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

		// Non-P256 classical (X25519 + Ed25519) succeeds when opted in.
		req, _ := http.NewRequest(http.MethodGet, "zap+pq://"+x25519EdAddr+"/healthz", nil)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("HANZO_ALLOW_LEGACY_CRYPTO=true should allow X25519+Ed25519, got %v", err)
		}
		_ = resp.Body.Close()

		// Even with InsecureSkipVerify + legacy opt-in, P-256 server cert & P-256 KEMs MUST fail closed concurrently (-race)!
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

		// Standard HTTPS TransportManager MUST also ban P-256 cert & P-256 KEM even under legacy opt-in.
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
