// Package service: forward_backend wires the canonical HIP-0110
// "HTTP-over-ZAP" Forward contract (lux.network/zap/forward) for
// selected AI routes. When a decrypted request's path matches the
// configured prefix allowlist, the request is packaged into a Forward
// envelope and Call'd to the gateway-relay's ZAP node instead of being
// dialed over net/http. Every other route falls through to the wrapped
// RoundTripper unchanged.
//
// This is the sibling of zap_backend.go. They are DIFFERENT protocols:
//
//   - zap_backend.go routes by upstream host:port (or zap*:// scheme) over
//     Pure Native Zero-Copy Binary PQ ZAP (gwedge OpRequest 0x82 / OpResponse 0x83
//     / StreamFrame 0x84 over Strict Pure-PQ mTLS 1.3).
//   - forward_backend.go routes by request-path prefix over
//     lux.network/zap/forward — it packages the request into the
//     Forward ENVELOPE that the gateway-relay (forward.Relay) authenticates
//     and forwards. The gateway-relay speaks the lux.network/zap Forward protocol.
//
// TLS termination is unaffected: the ingress still terminates the client TLS at
// the edge. This only changes what happens to the DECRYPTED request for the
// matched AI routes — it leaves the edge as a Forward envelope to the
// gateway-relay over ZAP.
//
// Identity discipline (delegated to forward.Forwarder.RoundTrip): the
// Authorization Bearer JWT is PRESERVED across the hop (the gateway-relay
// validates it), while every client-supplied identity header — X-Org-Id,
// X-User-Id, X-Roles, X-IAM-*, X-Hanzo-*, X-Gateway-*, identity cookies — is
// stripped before the envelope is built (forward/identity.go
// stripClientIdentity). A client cannot smuggle identity through this leg.
//
// Configuration (BOTH must be set to enable; either empty ⇒ pure
// pass-through, additive-only / opt-out by default):
//
//	ZAP_FORWARD_ADDR    — gateway-relay ZAP node addr, host:port, e.g.
//	                      gateway.zt:9999
//	ZAP_FORWARD_ROUTES  — comma-separated path-prefix allowlist, e.g.
//	                      /v1/chat,/v1/completions,/v1/models
package service

import (
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"

	zaplib "lux.network/zap"
	"lux.network/zap/forward"
	zaptransport "zap-proto.io/go/transport"

	"github.com/rs/zerolog/log"
)

const (
	// forwardZapAddrEnv names the gateway-relay's ZAP node address
	// (host:port). Empty disables the Forward leg entirely.
	forwardZapAddrEnv = "ZAP_FORWARD_ADDR"

	// forwardRoutesEnv names the comma-separated path-prefix allowlist for
	// AI routes that ride the Forward envelope. Empty disables the Forward
	// leg entirely (no route matches), so the address alone is inert.
	forwardRoutesEnv = "ZAP_FORWARD_ROUTES"

	// forwardNodeID is this edge node's ZAP NodeID. The gateway-relay
	// resolves the caller by the NodeID it learns during the handshake;
	// a stable, descriptive id keeps relay logs legible.
	forwardNodeID = "ingress"

	// forwardNodePort is the local ZAP listen port for the edge node. The
	// edge never receives inbound Forward calls (it is purely a client of
	// the gateway-relay), but a zaplib.Node still binds a listener. 0 lets
	// the OS pick an ephemeral port so multiple edge processes never clash.
	forwardNodePort = 0
)

// forwardBackendRoundTripper packages matching requests into a Forward
// envelope and Call's the gateway-relay over ZAP; everything else is
// delegated to the wrapped RoundTripper. It holds a single process-wide
// forward.Forwarder (one ZAP node + one learned peer), created lazily on
// first matching request and reused.
type forwardBackendRoundTripper struct {
	next      http.RoundTripper
	gwAddr    string      // gateway-relay ZAP node addr (host:port)
	prefixes  []string    // path-prefix allowlist, longest-first irrelevant (HasPrefix)
	tlsConfig *tls.Config // optional strict PQ / Pure-PQ TLS 1.3 config
	initErr   error       // fail-closed error if PQ TLS bundle loading failed

	// nodes caches the singleton node+peer keyed by gwAddr (a sync.Map,
	// mirroring the gateway's getOrCreateNode caching idiom). peerMu
	// serializes lazy dial and eviction so concurrent errors never leak
	// or double-stop a zaplib.Node or race with a fresh dial.
	nodes  sync.Map // gwAddr -> *forwardPeer
	peerMu sync.Mutex
}

// forwardPeer is the cached, dialed result: a started ZAP node connected to
// the gateway-relay, plus the forward.Forwarder bound to the learned peer.
// dialErr records a failed dial so a matching request fails closed (it does
// NOT silently fall through to net/http, which would bypass the gateway's
// auth/billing for an AI route).
type forwardPeer struct {
	node      *zaplib.Node
	forwarder *forward.Forwarder
	dialErr   error
}

// newZapEdgeRoundTripper is the single composition seam for ZAP transport
// decoration at the edge. It layers the two ORTHOGONAL, default-off ZAP legs
// over next, outermost first:
//
//  1. Forward leg (this file) — path-prefix routing of AI requests into the
//     HIP-0110 Forward envelope to the gateway-relay (lux.network/zap/forward).
//  2. ZAP-backend leg (zap_backend.go) — host:port / zap*:// routing of
//     backends over Pure Native Zero-Copy Binary PQ ZAP.
//
// Each leg returns next unchanged when its env is empty, so with neither env
// set this is exactly next — additive, non-breaking. The Forward leg is
// outermost: it makes the higher-level (request-path) routing decision and,
// on no match, delegates DOWN through the ZAP-backend leg to the real
// transport. The two legs never both fire for one request (path vs host axes
// are independent), but the layering makes their precedence explicit.
//
// This is the one and only place these legs are composed; the transport
// call sites use this, never the per-leg constructors directly.
func newZapEdgeRoundTripper(next http.RoundTripper, options ...zapBackendOptions) http.RoundTripper {
	return newForwardBackendRoundTripper(newZapBackendRoundTripper(next, options...))
}

// newForwardBackendRoundTripper wraps next. If either env var is empty it
// returns next unchanged so the call site stays oblivious — the Forward leg
// is opt-in and default-off (additive, non-breaking).
func newForwardBackendRoundTripper(next http.RoundTripper) http.RoundTripper {
	rawAddr := firstNonEmptyEnv(forwardZapAddrEnv, "INGRESS_FORWARD_ZAP_ADDR")
	prefixes := parseForwardRoutes(firstNonEmptyEnv(forwardRoutesEnv, "INGRESS_FORWARD_ROUTES"))
	if rawAddr == "" || len(prefixes) == 0 {
		return next
	}
	gwAddr, _, _, _ := parseZapBackendSpec(rawAddr)
	tlsCfg, initErr := loadZapTLSConfigFromEnv()
	if initErr != nil {
		log.Error().Err(initErr).Msg("[FORWARD-BACKEND] failed to load Pure-PQ TLS config (failing closed)")
	}
	if tlsCfg == nil {
		tlsCfg = zaptransport.PurePQTLSConfig(nil)
	}
	log.Info().
		Str("gateway", gwAddr).
		Strs("routes", prefixes).
		Bool("pure_pq", true).
		Msg("[FORWARD-BACKEND] AI routes will tunnel to gateway-relay over Pure-PQ ZAP Forward")
	return &forwardBackendRoundTripper{
		next:      next,
		gwAddr:    gwAddr,
		prefixes:  prefixes,
		tlsConfig: tlsCfg,
		initErr:   initErr,
	}
}

// parseForwardRoutes splits a comma-separated path-prefix list and trims
// whitespace. Empty entries are dropped. Each entry is matched with
// strings.HasPrefix against req.URL.Path.
func parseForwardRoutes(raw string) []string {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

// matchPath reports whether req's path is in the prefix allowlist.
func (f *forwardBackendRoundTripper) matchPath(path string) bool {
	for _, p := range f.prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// RoundTrip routes a matching AI request over the Forward envelope to the
// gateway-relay; everything else delegates to the wrapped transport. A
// matching request whose ZAP dial failed fails closed (502) rather than
// silently downgrading to net/http and bypassing the gateway.
func (f *forwardBackendRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if isUpgradeRequest(req) {
		return f.next.RoundTrip(req)
	}
	path := "/"
	if req.URL != nil && req.URL.Path != "" {
		path = req.URL.Path
	}
	if !f.matchPath(path) {
		return f.next.RoundTrip(req)
	}
	if f.initErr != nil {
		return nil, f.initErr
	}

	peer := f.peer()
	if peer.dialErr != nil {
		// Fail closed: an AI route MUST traverse the gateway (auth +
		// billing). Do not fall through to net/http on a dial failure.
		log.Error().Err(peer.dialErr).Str("gateway", f.gwAddr).Str("path", path).
			Msg("[FORWARD-BACKEND] gateway-relay unreachable; failing closed")
		return nil, peer.dialErr
	}
	log.Debug().Str("gateway", f.gwAddr).Str("path", path).
		Msg("[FORWARD-BACKEND] tunneling request to gateway-relay over ZAP Forward")
	resp, err := peer.forwarder.RoundTrip(stripEdgeIdentity(req))
	if err != nil {
		// Self-heal: a Call error may mean the gateway-relay restarted and this
		// cached connection is dead. Stop the evicted node and evict gwAddr so
		// failed rounds never leak ephemeral TCP listeners or goroutines, and
		// the NEXT matched request re-dials a fresh node. This request still
		// fails CLOSED (returns err — never falls through to net/http and never
		// bypasses gateway auth/billing).
		f.evictPeer(peer)
	}
	return resp, err
}

// evictPeer removes peer from the cache if it is still the active entry for
// gwAddr and stops its zaplib.Node so failed rounds never leak listeners or
// goroutines. CompareAndDelete ownership guarantees concurrent failing
// requests stop a peer at most once and never evict a newer replacement peer.
func (f *forwardBackendRoundTripper) evictPeer(peer *forwardPeer) {
	if peer == nil {
		return
	}
	f.peerMu.Lock()
	evicted := f.nodes.CompareAndDelete(f.gwAddr, peer)
	f.peerMu.Unlock()
	if evicted && peer.node != nil {
		peer.node.Stop()
	}
}

// CloseIdleConnections delegates to the wrapped RoundTripper if supported.
func (f *forwardBackendRoundTripper) CloseIdleConnections() {
	if ci, ok := f.next.(interface{ CloseIdleConnections() }); ok {
		ci.CloseIdleConnections()
	}
}

// stripEdgeIdentity returns req with the four PROMOTABLE identity headers
// deleted, so the edge asserts NO identity into the Forward envelope.
//
// This is the load-bearing topology distinction. forward.Forwarder is the
// canonical GATEWAY-side client: it trusts X-Org-Id / X-User-Id /
// X-User-IsAdmin / X-User-Permissions and promotes them into the typed
// Forward identity fields, because by the time the gateway runs Forwarder it
// has ALREADY validated the JWT and re-set those headers itself. The ingress
// runs Forwarder one hop EARLIER — at the edge, UPSTREAM of JWT validation —
// where those same four headers are attacker-controlled. If we let them ride,
// requestToForward would promote a client-spoofed X-Org-Id into f.TenantID
// and the terminal would re-inject it as trusted identity.
//
// The gateway-relay (forward.Relay + its Gate) is what validates the
// Authorization Bearer JWT and injects the REAL identity. So the edge must
// assert none: delete the four promotable headers here. The remaining
// identity surface (X-Roles, X-User-Email, X-IAM-*, X-Hanzo-*, X-Gateway-*,
// Cookie) is scrubbed from the envelope's header blob inside
// Forwarder.RoundTrip's stripClientIdentity; only these four escape via the
// typed-field promotion, so deleting exactly them closes the leak completely.
// Authorization is deliberately left intact — it is the real auth the
// gateway-relay validates.
//
// The caller's *http.Request is NOT mutated: a shallow copy with a cloned,
// scrubbed Header is returned, since a RoundTripper must not modify the
// request it is given (the ingress may reuse/retry it).
func stripEdgeIdentity(req *http.Request) *http.Request {
	clone := req.Clone(req.Context())
	clone.Header.Del(forward.HeaderOrgID)       // X-Org-Id
	clone.Header.Del(forward.HeaderUserID)      // X-User-Id
	clone.Header.Del(forward.HeaderUserIsAdmin) // X-User-IsAdmin
	clone.Header.Del(forward.HeaderUserPerms)   // X-User-Permissions
	return clone
}

// peer returns the singleton dialed forward.Forwarder for the gateway-relay,
// creating it lazily and reusing it across requests.
func (f *forwardBackendRoundTripper) peer() *forwardPeer {
	if v, ok := f.nodes.Load(f.gwAddr); ok {
		return v.(*forwardPeer)
	}
	f.peerMu.Lock()
	defer f.peerMu.Unlock()
	if v, ok := f.nodes.Load(f.gwAddr); ok {
		return v.(*forwardPeer)
	}
	p := f.dial()
	f.nodes.Store(f.gwAddr, p)
	return p
}

// dial starts the edge ZAP node and ConnectDirectID's the gateway-relay,
// learning its NodeID for the Forwarder.Peer. NoDiscovery is set: the edge
// reaches the gateway by its configured address, not via mDNS.
func (f *forwardBackendRoundTripper) dial() *forwardPeer {
	tlsCfg := zaptransport.PurePQTLSConfig(f.tlsConfig)
	if tlsCfg.ServerName == "" && !tlsCfg.InsecureSkipVerify {
		if host, _, err := net.SplitHostPort(f.gwAddr); err == nil && host != "" {
			tlsCfg.ServerName = host
		}
	}
	node := zaplib.NewNode(zaplib.NodeConfig{
		NodeID:      forwardNodeID,
		Port:        forwardNodePort,
		NoDiscovery: true,
		TLS:         tlsCfg,
		Logger:      slog.Default(),
	})
	if err := node.Start(); err != nil {
		return &forwardPeer{dialErr: err}
	}
	peerID, err := node.ConnectDirectID(f.gwAddr)
	if err != nil {
		node.Stop()
		return &forwardPeer{dialErr: err}
	}
	return &forwardPeer{
		node:      node,
		forwarder: &forward.Forwarder{Node: node, Peer: peerID},
	}
}
