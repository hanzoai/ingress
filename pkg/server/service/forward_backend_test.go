package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	zaplib "lux.network/zap"
	"lux.network/zap/forward"
	zaptransport "zap-proto.io/go/transport"
)

// pickFreePort returns an OS-assigned free TCP port. Mirrors lux.network/zap's
// forward test helper so node ports never collide across parallel tests.
func pickFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// TestForwardBackendRoundTripper_AIRouteTunnelsOverZAP stands up the
// canonical Forward terminal (forward.Serve) on a backend ZAP node, points
// the edge forwardBackendRoundTripper at it (this is the gateway-relay peer
// in the test), and proves that a matching AI request:
//
//   - is packaged into a Forward envelope and Call'd over ZAP (the response
//     carries X-Backend=zap, set by the terminal handler, and the round-trip
//     status/body are intact);
//   - keeps its Authorization Bearer JWT across the hop (the gateway-relay's
//     auth path), while
//   - a client-spoofed identity header (X-Org-Id) is STRIPPED on this leg —
//     the edge→gateway client leg never lets the client assert identity.
//
// A non-matching route is served by the wrapped (next) transport, untouched.
func TestForwardBackendRoundTripper_AIRouteTunnelsOverZAP(t *testing.T) {
	_, cliCertFile, cliKeyFile, caPool, srvPair := genZapMLDSA65PKI(t, t.TempDir())
	cliPair, err := tls.LoadX509KeyPair(cliCertFile, cliKeyFile)
	if err != nil {
		t.Fatalf("load client keypair: %v", err)
	}
	srvTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	cliTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cliPair},
		RootCAs:      caPool,
		ServerName:   "127.0.0.1",
	})

	bePort := pickFreePort(t)
	backend := zaplib.NewNode(zaplib.NodeConfig{
		NodeID:      "gateway-relay",
		Port:        bePort,
		NoDiscovery: true,
		TLS:         srvTLS,
	})
	if err := backend.Start(); err != nil {
		t.Fatalf("backend.Start: %v", err)
	}
	t.Cleanup(backend.Stop)

	// Canonical terminal: decodes the Forward, reconstructs the *http.Request
	// (injecting edge identity, stripping client-smuggled identity), serves
	// it, returns the Response envelope. The handler echoes back what it saw
	// so the test can assert what survived the hop.
	forward.Serve(backend, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		out := map[string]string{
			"auth":   r.Header.Get("Authorization"),
			"org":    r.Header.Get(forward.HeaderOrgID),
			"method": r.Method,
			"path":   r.URL.Path,
			"query":  r.URL.RawQuery,
			"body":   string(body),
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Backend", "zap")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(out)
	}))

	// nextSentinel proves the wrapped transport is used for non-AI routes and
	// is NEVER touched for matched AI routes.
	var nextHit bool
	next := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		nextHit = true
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"X-Backend": {"http"}},
			Body:       io.NopCloser(bytes.NewReader([]byte("http-ok"))),
		}, nil
	})

	// Build the wrapper directly (bypass env parsing so the test does not race
	// other tests via the process env). The wrapper lazily creates its own
	// edge node and ConnectDirectID's the backend (the gateway-relay peer),
	// exercising the real peer()/dial()/cache path.
	rt := &forwardBackendRoundTripper{
		next:      next,
		gwAddr:    "127.0.0.1:" + strconv.Itoa(bePort),
		prefixes:  []string{"/v1/chat", "/v1/completions", "/v1/models"},
		tlsConfig: cliTLS,
	}

	// --- Matched AI route: must tunnel over ZAP to the terminal. ---
	body := `{"model":"zen","messages":[{"role":"user","content":"hi"}]}`
	req, _ := http.NewRequest(http.MethodPost,
		"http://edge/v1/chat/completions?stream=true", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer test-jwt") // must SURVIVE the hop
	req.Header.Set(forward.HeaderOrgID, "evil-org")    // spoofed; must be STRIPPED

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := rt.RoundTrip(req.WithContext(ctx))
	if err != nil {
		t.Fatalf("AI-route RoundTrip: %v", err)
	}
	if nextHit {
		t.Fatal("matched AI route fell through to next transport; must tunnel over ZAP")
	}

	// The RoundTripper must NOT mutate the request it was given (the ingress may
	// reuse/retry it): stripEdgeIdentity clones, so the caller's request still
	// carries its original identity header here.
	if got := req.Header.Get(forward.HeaderOrgID); got != "evil-org" {
		t.Errorf("RoundTrip mutated caller's request headers: X-Org-Id=%q, want preserved on the original", got)
	}

	// Status + the terminal's marker header prove the response came back
	// through the ZAP hop, not net/http.
	if resp.StatusCode != http.StatusAccepted {
		t.Errorf("status: got %d want %d", resp.StatusCode, http.StatusAccepted)
	}
	if got := resp.Header.Get("X-Backend"); got != "zap" {
		t.Errorf("X-Backend: got %q want zap (response did not traverse ZAP)", got)
	}

	var echo map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&echo); err != nil {
		t.Fatalf("decode echo: %v", err)
	}
	_ = resp.Body.Close()

	// Body intact end-to-end.
	if echo["body"] != body {
		t.Errorf("body: got %q want %q", echo["body"], body)
	}
	if echo["method"] != http.MethodPost {
		t.Errorf("method: got %q want POST", echo["method"])
	}
	if echo["path"] != "/v1/chat/completions" {
		t.Errorf("path: got %q want /v1/chat/completions", echo["path"])
	}
	if echo["query"] != "stream=true" {
		t.Errorf("query: got %q want stream=true", echo["query"])
	}
	// INVARIANT (the security contract of this leg): Authorization survives,
	// client-asserted identity does NOT.
	//
	// Authorization must survive — the gateway-relay validates the forwarded
	// Bearer JWT; that is the real auth path.
	if echo["auth"] != "Bearer test-jwt" {
		t.Errorf("Authorization did not survive the hop: got %q want %q", echo["auth"], "Bearer test-jwt")
	}
	// Client-spoofed identity must be fully stripped on the edge→gateway leg.
	// The edge asserts NO validated identity (it is upstream of JWT
	// validation), so the terminal must see an EMPTY X-Org-Id — not the
	// spoofed "evil-org", and not any other value.
	if echo["org"] != "" {
		t.Errorf("client identity leaked through the Forward leg: X-Org-Id=%q, want empty", echo["org"])
	}

	// --- Non-matching route: must use the wrapped (next) transport. ---
	nextHit = false
	req2, _ := http.NewRequest(http.MethodGet, "http://edge/v1/other/thing", nil)
	resp2, err := rt.RoundTrip(req2)
	if err != nil {
		t.Fatalf("non-AI-route RoundTrip: %v", err)
	}
	if !nextHit {
		t.Fatal("non-AI route did not use next transport")
	}
	if got := resp2.Header.Get("X-Backend"); got != "http" {
		t.Errorf("non-AI route X-Backend: got %q want http", got)
	}
	b2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(b2) != "http-ok" {
		t.Errorf("non-AI body: got %q want http-ok", string(b2))
	}
}

func TestForwardBackendRoundTripper_RejectsPlaintextAndHybrid(t *testing.T) {
	_, cliCertFile, cliKeyFile, caPool, srvPair := genZapMLDSA65PKI(t, t.TempDir())
	cliPair, err := tls.LoadX509KeyPair(cliCertFile, cliKeyFile)
	if err != nil {
		t.Fatalf("load client keypair: %v", err)
	}
	cliTLS := &tls.Config{
		Certificates: []tls.Certificate{cliPair},
		RootCAs:      caPool,
		ServerName:   "127.0.0.1",
	}

	// 1. Plaintext ZAP forward relay MUST be rejected fail-closed even if tlsConfig is nil.
	plainPort := pickFreePort(t)
	plainNode := zaplib.NewNode(zaplib.NodeConfig{
		NodeID:      "gateway-plain",
		Port:        plainPort,
		NoDiscovery: true,
	})
	if err := plainNode.Start(); err != nil {
		t.Fatalf("plainNode.Start: %v", err)
	}
	t.Cleanup(plainNode.Stop)
	forward.Serve(plainNode, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	rtPlain := &forwardBackendRoundTripper{
		next:     &sentinelRT{},
		gwAddr:   "127.0.0.1:" + strconv.Itoa(plainPort),
		prefixes: []string{"/v1/chat"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://edge/v1/chat/completions", bytes.NewReader([]byte("{}")))
	if resp, err := rtPlain.RoundTrip(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected plaintext forward relay to be rejected fail-closed")
	}

	// 2. Hybrid X25519MLKEM768-only forward relay MUST be rejected fail-closed (MLKEM1024 only).
	hybridPort := pickFreePort(t)
	hybridNode := zaplib.NewNode(zaplib.NodeConfig{
		NodeID:      "gateway-hybrid",
		Port:        hybridPort,
		NoDiscovery: true,
		TLS: &tls.Config{
			Certificates:     []tls.Certificate{srvPair},
			ClientCAs:        caPool,
			ClientAuth:       tls.RequireAndVerifyClientCert,
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		},
	})
	if err := hybridNode.Start(); err != nil {
		t.Fatalf("hybridNode.Start: %v", err)
	}
	t.Cleanup(hybridNode.Stop)
	forward.Serve(hybridNode, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	rtHybrid := &forwardBackendRoundTripper{
		next:      &sentinelRT{},
		gwAddr:    "127.0.0.1:" + strconv.Itoa(hybridPort),
		prefixes:  []string{"/v1/chat"},
		tlsConfig: cliTLS,
	}
	if resp, err := rtHybrid.RoundTrip(req); err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected hybrid X25519MLKEM768-only forward relay to be rejected fail-closed")
	}
}

// TestForwardBackend_DefaultOff proves the additive-only guarantee: with
// neither env set, both the per-leg constructor and the composed edge seam
// return the wrapped transport UNCHANGED (zero behavior change, opt-in). The
// sentinel is a pointer type so interface equality is exact identity — the
// constructors must return the very value passed in, not a wrapper.
func TestForwardBackend_DefaultOff(t *testing.T) {
	next := &sentinelRT{}

	t.Run("forward leg constructor, empty env", func(t *testing.T) {
		t.Setenv(forwardZapAddrEnv, "")
		t.Setenv(forwardRoutesEnv, "")
		if got := newForwardBackendRoundTripper(next); got != next {
			t.Fatal("empty env must return next unchanged (forward leg disabled)")
		}
	})

	t.Run("addr set but no routes ⇒ inert", func(t *testing.T) {
		t.Setenv(forwardZapAddrEnv, "gateway.zt:9999")
		t.Setenv(forwardRoutesEnv, "")
		if got := newForwardBackendRoundTripper(next); got != next {
			t.Fatal("addr without routes must return next unchanged (no AI route can match)")
		}
	})

	t.Run("routes set but no addr ⇒ inert", func(t *testing.T) {
		t.Setenv(forwardZapAddrEnv, "")
		t.Setenv(forwardRoutesEnv, "/v1/chat")
		if got := newForwardBackendRoundTripper(next); got != next {
			t.Fatal("routes without addr must return next unchanged (no relay to dial)")
		}
	})

	t.Run("composed edge seam, both env empty enforces Strict Pure-PQ default and passes HTTPS/loopback through", func(t *testing.T) {
		// With both ZAP legs' env empty, forward leg is inert and Strict Pure-PQ
		// default rejects non-loopback plaintext http:// fail-closed while passing
		// HTTPS and loopback HTTP straight through to next (and explicit
		// INGRESS_ALLOW_PLAINTEXT_HTTP=true permits non-loopback HTTP).
		t.Setenv(forwardZapAddrEnv, "")
		t.Setenv(forwardRoutesEnv, "")
		t.Setenv(zapBackendEnv, "")
		t.Setenv(ingressRequirePQEnv, "")
		t.Setenv(hanzoZapRequirePQEnv, "")
		t.Setenv(edgeRequirePQEnv, "")
		t.Setenv(ingressAllowPlaintextHTTPEnv, "")
		t.Setenv(edgeAllowPlaintextHTTPEnv, "")
		var hits int
		pass := roundTripFunc(func(req *http.Request) (*http.Response, error) {
			hits++
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(nil))}, nil
		})
		got := newZapEdgeRoundTripper(pass)

		plainReq, _ := http.NewRequest(http.MethodGet, "http://example.internal/ok", nil)
		if resp, err := got.RoundTrip(plainReq); !errors.Is(err, ErrPlaintextHTTPForbidden) {
			if resp != nil {
				_ = resp.Body.Close()
			}
			t.Fatalf("composed edge seam default MUST reject non-loopback http:// fail-closed, got err=%v", err)
		}
		if hits != 0 {
			t.Fatalf("expected 0 next hits for rejected plaintext, got %d", hits)
		}

		for _, u := range []string{"https://example.internal/ok", "http://127.0.0.1:8096/ok"} {
			req, _ := http.NewRequest(http.MethodGet, u, nil)
			resp, err := got.RoundTrip(req)
			if err != nil {
				t.Fatalf("passthrough for %s failed: %v", u, err)
			}
			_ = resp.Body.Close()
		}
		if hits != 2 {
			t.Fatalf("composed edge seam must pass HTTPS and loopback HTTP through to next, got %d hits", hits)
		}

		t.Setenv(ingressAllowPlaintextHTTPEnv, "true")
		gotOptIn := newZapEdgeRoundTripper(pass)
		resp, err := gotOptIn.RoundTrip(plainReq)
		if err != nil {
			t.Fatalf("explicit opt-in http passthrough failed: %v", err)
		}
		_ = resp.Body.Close()
		if hits != 3 {
			t.Fatalf("expected 3 total hits after explicit plaintext opt-in, got %d", hits)
		}
	})
}

// TestParseForwardRoutes exercises the comma-separated prefix parser.
func TestParseForwardRoutes(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"/v1/chat", []string{"/v1/chat"}},
		{"/v1/chat,/v1/models", []string{"/v1/chat", "/v1/models"}},
		{" /v1/chat , /v1/models ,, ", []string{"/v1/chat", "/v1/models"}},
	}
	for _, tc := range cases {
		got := parseForwardRoutes(tc.in)
		if len(got) != len(tc.want) {
			t.Fatalf("parse(%q) = %v, want %v", tc.in, got, tc.want)
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Fatalf("parse(%q)[%d] = %q, want %q", tc.in, i, got[i], tc.want[i])
			}
		}
	}
}

// roundTripFunc adapts a func to http.RoundTripper for the active-path test
// next hop (where the func body flips a sentinel; never compared with ==).
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// sentinelRT is a comparable (pointer) RoundTripper used by the default-off
// tests: the constructors must return the EXACT value passed in when
// disabled, so interface == is pointer identity. It is never invoked.
type sentinelRT struct{}

func (*sentinelRT) RoundTrip(*http.Request) (*http.Response, error) {
	panic("sentinelRT.RoundTrip must never be called (disabled path)")
}

// TestZapForwardBackendEvictionStopsNode verifies that when a Forward RoundTrip
// fails (e.g. gateway-relay restart), forwardBackendRoundTripper stops the
// evicted zaplib.Node so listeners and goroutines never leak, evicts the cache
// entry so the next matched request re-dials cleanly, and ignores stale
// concurrent evictions for an already-replaced peer.
func TestZapForwardBackendEvictionStopsNode(t *testing.T) {
	_, cliCertFile, cliKeyFile, caPool, srvPair := genZapMLDSA65PKI(t, t.TempDir())
	cliPair, err := tls.LoadX509KeyPair(cliCertFile, cliKeyFile)
	if err != nil {
		t.Fatalf("load client keypair: %v", err)
	}
	srvTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	cliTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{cliPair},
		RootCAs:      caPool,
		ServerName:   "127.0.0.1",
	})

	bePort := pickFreePort(t)
	startRelay := func(nodeID string) *zaplib.Node {
		t.Helper()
		node := zaplib.NewNode(zaplib.NodeConfig{
			NodeID:      nodeID,
			Port:        bePort,
			NoDiscovery: true,
			TLS:         srvTLS.Clone(),
		})
		if err := node.Start(); err != nil {
			t.Fatalf("%s.Start: %v", nodeID, err)
		}
		forward.Serve(node, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Relay", nodeID)
			w.WriteHeader(http.StatusOK)
		}))
		return node
	}

	relay1 := startRelay("gateway-relay-1")

	rt := &forwardBackendRoundTripper{
		next:      &sentinelRT{},
		gwAddr:    "127.0.0.1:" + strconv.Itoa(bePort),
		prefixes:  []string{"/v1/chat"},
		tlsConfig: cliTLS,
	}
	t.Cleanup(func() {
		if v, ok := rt.nodes.Load(rt.gwAddr); ok {
			if p, ok := v.(*forwardPeer); ok && p != nil && p.node != nil {
				p.node.Stop()
			}
		}
	})

	send := func(timeout time.Duration) (*http.Response, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost,
			"http://edge/v1/chat/completions", bytes.NewReader([]byte(`{}`)))
		return rt.RoundTrip(req)
	}

	// 1. Initial request dials relay1 and caches firstPeer.
	resp1, err := send(5 * time.Second)
	if err != nil {
		relay1.Stop()
		t.Fatalf("initial RoundTrip: %v", err)
	}
	_ = resp1.Body.Close()
	if got := resp1.Header.Get("X-Relay"); got != "gateway-relay-1" {
		relay1.Stop()
		t.Fatalf("X-Relay = %q, want gateway-relay-1", got)
	}
	v1, ok := rt.nodes.Load(rt.gwAddr)
	if !ok {
		relay1.Stop()
		t.Fatal("expected cached forwardPeer after successful RoundTrip")
	}
	firstPeer := v1.(*forwardPeer)
	if firstPeer.node == nil {
		relay1.Stop()
		t.Fatal("expected started zaplib.Node on cached forwardPeer")
	}
	if peers := firstPeer.node.Peers(); len(peers) == 0 {
		relay1.Stop()
		t.Fatalf("expected connected peer on cached zaplib.Node, got %v", peers)
	}

	// 2. Kill relay1; the next request must fail closed, stop firstPeer.node,
	// and evict gwAddr from rt.nodes.
	relay1.Stop()
	if respFail, err := send(3 * time.Second); err == nil {
		_ = respFail.Body.Close()
		t.Fatal("expected RoundTrip error after relay1 stopped")
	}
	if _, ok := rt.nodes.Load(rt.gwAddr); ok {
		t.Fatal("failed RoundTrip must evict cached forwardPeer")
	}
	if peers := firstPeer.node.Peers(); len(peers) != 0 {
		t.Fatalf("evicted zaplib.Node still has active peers %v; Stop() was not called", peers)
	}

	// 3. Restart relay2 on the same address; the next request re-dials a fresh
	// node cleanly.
	relay2 := startRelay("gateway-relay-2")
	t.Cleanup(relay2.Stop)

	resp2, err := send(5 * time.Second)
	if err != nil {
		t.Fatalf("recovery RoundTrip after relay restart: %v", err)
	}
	_ = resp2.Body.Close()
	if got := resp2.Header.Get("X-Relay"); got != "gateway-relay-2" {
		t.Fatalf("recovery X-Relay = %q, want gateway-relay-2", got)
	}
	v2, ok := rt.nodes.Load(rt.gwAddr)
	if !ok {
		t.Fatal("expected new cached forwardPeer after recovery")
	}
	secondPeer := v2.(*forwardPeer)
	if secondPeer == firstPeer || secondPeer.node == firstPeer.node {
		t.Fatal("expected recovery RoundTrip to dial a distinct zaplib.Node")
	}

	// 4. Stale eviction for firstPeer must not evict or stop secondPeer.
	rt.evictPeer(firstPeer)
	v3, ok := rt.nodes.Load(rt.gwAddr)
	if !ok || v3.(*forwardPeer) != secondPeer {
		t.Fatal("stale evictPeer(firstPeer) evicted replacement secondPeer")
	}
	resp3, err := send(5 * time.Second)
	if err != nil {
		t.Fatalf("RoundTrip after stale evictPeer: %v", err)
	}
	_ = resp3.Body.Close()
	if got := resp3.Header.Get("X-Relay"); got != "gateway-relay-2" {
		t.Fatalf("post-stale-evict X-Relay = %q, want gateway-relay-2", got)
	}
}
