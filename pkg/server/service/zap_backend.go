// Package service: zap_backend wires a ZAP-HTTP transport for selected
// upstream backends. When a backend's host:port matches the configured
// allowlist, requests are dialed via zap-proto.io/http instead of
// net/http. All other backends fall through to the wrapped RoundTripper
// unchanged. External (client-facing) TLS is unaffected.
//
// Configuration: env var INGRESS_ZAP_BACKENDS holds a comma-separated
// list of host:port or zap+pq://host:port targets, e.g.
//
//	INGRESS_ZAP_BACKENDS=svc1.ns.svc:8080,zap+pq://svc2.ns.svc:9999
//
// Any zap+pq:// (or zap+tls://) target, or any backend when TLS/PQ env vars
// (INGRESS_ZAP_REQUIRE_PQ, INGRESS_ZAP_TLS_*) or tlsConfig are enabled, is
// dialed over strict Post-Quantum TLS 1.3 (X25519MLKEM768 via
// zap-proto.io/go/transport.PQTLSConfig) with post-handshake curve
// verification (VerifyPQTLSState), failing closed against classical-only
// backends.
package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/valyala/fasthttp"
	"hanzo.ai/ingress/pkg/types"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

// zapHTTPProto is the fallback protocol label used when a decoded frame
// carries none. It matches zap-proto.io/http's own defaultProto so
// the reconstructed *http.Response is byte-for-byte what the previous
// net/http ZAP-HTTP codec produced.
const zapHTTPProto = "ZAP-HTTP/1.0"

// zapBackendEnv is the env var that lists ZAP-HTTP backend host:port (or
// zap+pq://host:port) targets, comma-separated.
const zapBackendEnv = "INGRESS_ZAP_BACKENDS"

// zapMaxBodyEnv overrides the per-request body cap (bytes) the ZAP-HTTP codec
// buffers. Defaults to defaultMaxZapBodyBytes.
const zapMaxBodyEnv = "INGRESS_ZAP_MAX_BODY_BYTES"

const (
	zapRequirePQEnv     = "INGRESS_ZAP_REQUIRE_PQ"
	zapPurePQEnv        = "INGRESS_ZAP_PURE_PQ"
	zapProtocolEnv      = "INGRESS_ZAP_PROTOCOL"
	zapTLSCAEnv         = "INGRESS_ZAP_TLS_CA"
	zapTLSCertEnv       = "INGRESS_ZAP_TLS_CERT"
	zapTLSKeyEnv        = "INGRESS_ZAP_TLS_KEY"
	zapTLSServerNameEnv = "INGRESS_ZAP_TLS_SERVER_NAME"
	zapTLSInsecureEnv   = "INGRESS_ZAP_TLS_INSECURE_SKIP_VERIFY"

	zapPQScheme       = "zap+pq"
	zapPurePQScheme   = "zap+purepq"
	zapTLSScheme      = "zap+tls"
	zapNativeScheme   = "zap+native"
	zapNativePQScheme = "zap+native+pq"

	defaultZapDialTimeout  = 10 * time.Second
	defaultZapReadTimeout  = 30 * time.Second
	defaultZapWriteTimeout = 10 * time.Second
	defaultZapMaxIdleConns = 32
	zapConnReadBufSize     = 16 << 10
)

// defaultMaxZapBodyBytes bounds the request body the ZAP-HTTP codec buffers in
// one frame. Without a cap, io.ReadAll on the request body lets a single
// oversized request OOM the ingress. 64 MiB is generous for API backends.
const defaultMaxZapBodyBytes int64 = 64 << 20

// zapBackendRoundTripper routes requests to a ZAP-HTTP transport when
// the request's destination host:port matches the allowlist (or uses the
// zap+pq:// scheme); everything else is delegated to the wrapped RoundTripper.
type zapBackendRoundTripper struct {
	next          http.RoundTripper
	allowlist     map[string]struct{}
	pqAllow       map[string]struct{} // host:port entries marked zap+pq://, zap+purepq://, or zap+tls://
	purePQAllow   map[string]struct{} // host:port entries marked zap+purepq:// or zap+native+pq://
	nativeAllow   map[string]struct{} // host:port entries speaking zero-JSON native ZAP (zap+native:// / zap+native+pq://)
	nativeDefault bool                // INGRESS_ZAP_PROTOCOL=native routes all allowlisted backends via zero-JSON native ZAP
	requirePQ     bool                // enforce strict PQ TLS 1.3 (MLKEM1024 / X25519MLKEM768) for all ZAP backends
	purePQ        bool                // enforce 100% Pure-PQ TLS 1.3 (MLKEM1024 + ML-DSA certs only) for all ZAP backends
	tlsConfig     *tls.Config         // optional TLS config; whenever non-nil, PQ TLS 1.3 is enforced
	initErr       error               // fail-closed error if TLS config parsing failed
	maxBody       int64
	transports    sync.Map // host:port -> *zaphttp.Transport (plaintext)
	pqClients     sync.Map // host:port -> *pqZapTransport (strict PQ / Pure-PQ TLS 1.3 zap-http)
	nativeClients sync.Map // host:port -> *pqNativeZapTransport (zero-JSON native Pure-PQ ZAP)
}

// newZapBackendRoundTripper wraps next. If the env var is empty, it
// returns next unchanged so the call site stays oblivious.
func newZapBackendRoundTripper(next http.RoundTripper) http.RoundTripper {
	entries := parseZapBackendList(os.Getenv(zapBackendEnv))
	if len(entries) == 0 {
		return next
	}
	allow := make(map[string]struct{}, len(entries))
	pqAllow := make(map[string]struct{})
	purePQAllow := make(map[string]struct{})
	nativeAllow := make(map[string]struct{})
	for _, raw := range entries {
		addr, isPQ, isPurePQ, isNative := parseZapBackendSpec(raw)
		if addr == "" {
			continue
		}
		allow[addr] = struct{}{}
		if isPQ {
			pqAllow[addr] = struct{}{}
		}
		if isPurePQ {
			purePQAllow[addr] = struct{}{}
		}
		if isNative {
			nativeAllow[addr] = struct{}{}
		}
	}
	if len(allow) == 0 {
		return next
	}

	nativeDefault := strings.EqualFold(strings.TrimSpace(os.Getenv(zapProtocolEnv)), "native")
	purePQ := parseEnvBool(os.Getenv(zapPurePQEnv)) || len(purePQAllow) > 0
	requirePQ := parseEnvBool(os.Getenv(zapRequirePQEnv)) || purePQ
	tlsCfg, detectedPurePQ, initErr := loadZapTLSConfigFromEnv(purePQ)
	if initErr != nil {
		log.Error().Err(initErr).Msg("[ZAP-BACKEND] failed to load PQ TLS config (failing closed)")
	}
	if detectedPurePQ {
		purePQ = true
	}
	if tlsCfg != nil {
		requirePQ = true
	}

	return &zapBackendRoundTripper{
		next:          next,
		allowlist:     allow,
		pqAllow:       pqAllow,
		purePQAllow:   purePQAllow,
		nativeAllow:   nativeAllow,
		nativeDefault: nativeDefault,
		requirePQ:     requirePQ,
		purePQ:        purePQ,
		tlsConfig:     tlsCfg,
		initErr:       initErr,
		maxBody:       parseMaxBody(os.Getenv(zapMaxBodyEnv)),
	}
}

func parseEnvBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func isZapPQScheme(scheme string) bool {
	return strings.EqualFold(scheme, zapPQScheme) ||
		strings.EqualFold(scheme, zapPurePQScheme) ||
		strings.EqualFold(scheme, zapTLSScheme)
}

func isZapNativeScheme(scheme string) bool {
	return strings.EqualFold(scheme, zapNativeScheme) || strings.EqualFold(scheme, zapNativePQScheme)
}

func parseZapBackendSpec(raw string) (addr string, isPQ, isPurePQ, isNative bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, false, false
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, zapNativePQScheme+"://"):
		return strings.TrimSuffix(s[len(zapNativePQScheme)+3:], "/"), true, true, true
	case strings.HasPrefix(lower, zapNativeScheme+"://"):
		return strings.TrimSuffix(s[len(zapNativeScheme)+3:], "/"), true, false, true
	case strings.HasPrefix(lower, zapPurePQScheme+"://"):
		return strings.TrimSuffix(s[len(zapPurePQScheme)+3:], "/"), true, true, false
	case strings.HasPrefix(lower, zapPQScheme+"://"):
		return strings.TrimSuffix(s[len(zapPQScheme)+3:], "/"), true, false, false
	case strings.HasPrefix(lower, zapTLSScheme+"://"):
		return strings.TrimSuffix(s[len(zapTLSScheme)+3:], "/"), true, false, false
	default:
		return s, false, false, false
	}
}

func validateZapPurePQCerts(cfg *tls.Config) error {
	if cfg == nil {
		return nil
	}
	for ci, cert := range cfg.Certificates {
		if len(cert.Certificate) == 0 {
			return fmt.Errorf("%w: zap-backend certificate[%d] has empty chain", zaptransport.ErrPurePQRequired, ci)
		}
		for i, der := range cert.Certificate {
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return fmt.Errorf("%w: zap-backend parse certificate[%d][%d]: %v", zaptransport.ErrPurePQRequired, ci, i, err)
			}
			if !zaptransport.IsPQCert(parsed) {
				return fmt.Errorf("%w: zap-backend certificate[%d][%d] uses %v/%v, want FIPS 204 ML-DSA",
					zaptransport.ErrPurePQRequired, ci, i, parsed.PublicKeyAlgorithm, parsed.SignatureAlgorithm)
			}
		}
	}
	return nil
}

func hasPQLeafCert(cfg *tls.Config) bool {
	if cfg == nil || len(cfg.Certificates) == 0 {
		return false
	}
	for _, cert := range cfg.Certificates {
		if len(cert.Certificate) == 0 {
			continue
		}
		parsed, err := x509.ParseCertificate(cert.Certificate[0])
		if err == nil && zaptransport.IsPQCert(parsed) {
			return true
		}
	}
	return false
}

func validateZapPurePQCA(ca string) error {
	if ca == "" {
		return nil
	}
	pemBytes := []byte(ca)
	if !strings.Contains(ca, "-----BEGIN") {
		var err error
		pemBytes, err = os.ReadFile(ca)
		if err != nil {
			return fmt.Errorf("%w: zap-backend read CA %s: %v", zaptransport.ErrPurePQRequired, ca, err)
		}
	}
	found := 0
	for len(pemBytes) > 0 {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("%w: zap-backend parse CA cert[%d]: %v", zaptransport.ErrPurePQRequired, found, err)
		}
		if !zaptransport.IsPQCert(parsed) {
			return fmt.Errorf("%w: zap-backend CA cert[%d] uses %v/%v, want FIPS 204 ML-DSA",
				zaptransport.ErrPurePQRequired, found, parsed.PublicKeyAlgorithm, parsed.SignatureAlgorithm)
		}
		found++
	}
	if found == 0 {
		return fmt.Errorf("%w: zap-backend CA bundle contains no certificates", zaptransport.ErrPurePQRequired)
	}
	return nil
}

func loadZapTLSConfigFromEnv(purePQ bool) (*tls.Config, bool, error) {
	ca := strings.TrimSpace(os.Getenv(zapTLSCAEnv))
	cert := strings.TrimSpace(os.Getenv(zapTLSCertEnv))
	key := strings.TrimSpace(os.Getenv(zapTLSKeyEnv))
	serverName := strings.TrimSpace(os.Getenv(zapTLSServerNameEnv))
	insecure := parseEnvBool(os.Getenv(zapTLSInsecureEnv))

	if ca == "" && cert == "" && key == "" && serverName == "" && !insecure {
		return nil, purePQ, nil
	}
	if (cert == "") != (key == "") {
		return nil, purePQ, errors.New("zap-backend: INGRESS_ZAP_TLS_CERT and INGRESS_ZAP_TLS_KEY must both be set")
	}

	clientTLS := &types.ClientTLS{
		CA:                 ca,
		Cert:               cert,
		Key:                key,
		InsecureSkipVerify: insecure,
	}
	base, err := clientTLS.CreateTLSConfig(context.Background())
	if err != nil {
		return nil, purePQ, fmt.Errorf("zap-backend: load TLS config: %w", err)
	}
	if base == nil {
		base = &tls.Config{}
	}
	base.ServerName = serverName

	// Auto-enforce Pure-PQ fail-closed when an ML-DSA client cert (e.g.
	// Secret/hanzo-pq-zap-tls) is configured, unless explicitly opted out.
	if !purePQ && hasPQLeafCert(base) {
		purePQ = true
	}
	if purePQ {
		if err := validateZapPurePQCerts(base); err != nil {
			return nil, true, err
		}
		if err := validateZapPurePQCA(ca); err != nil {
			return nil, true, err
		}
		return zaptransport.PurePQTLSConfig(base), true, nil
	}
	return zaptransport.PQTLSConfig(base), false, nil
}

// parseMaxBody parses the body-cap env; falls back to the default on empty or
// invalid input. A non-positive value is rejected (a zero cap would break all
// bodied requests).
func parseMaxBody(raw string) int64 {
	if raw != "" {
		if n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return defaultMaxZapBodyBytes
}

// parseZapBackendList splits a comma-separated list and trims whitespace.
// Empty entries are dropped.
func parseZapBackendList(raw string) []string {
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

// RoundTrip dispatches to ZAP-HTTP if the destination is in the
// allowlist, otherwise to the wrapped transport.
//
// Match strategy:
//
//  1. Exact host:port match against allowlist entries. Works when
//     IngressRoute backends point at a stable in-cluster address that
//     the ingress does NOT resolve before dialing.
//  2. Port-only fallback: if any allowlist entry's port matches the
//     request's port, route through ZAP-HTTP regardless of host.
//     The ingress resolves Service DNS to a Pod IP before invoking the
//     transport (req.URL.Host becomes 10.x.x.x:port at this layer);
//     pinning the dial to (resolved-IP, port) lets the ZAP transport
//     reach the same pod the regular transport would have. Operators
//     who want stricter routing should use a per-port port number that
//     no non-ZAP backend uses (we already do — :9999 isn't shared).
func (z *zapBackendRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if z.initErr != nil {
		return nil, z.initErr
	}
	// Preserve WebSockets and HTTP protocol upgrades verbatim via the wrapped
	// transport so raw connection hijacking works uninterrupted.
	if isUpgradeRequest(req) {
		return z.next.RoundTrip(req)
	}
	addr := backendAddr(req)
	if req.URL != nil && isZapNativeScheme(req.URL.Scheme) {
		pure := z.purePQ || strings.EqualFold(req.URL.Scheme, zapNativePQScheme)
		return z.nativeTransportFor(addr, pure).RoundTrip(req)
	}
	if req.URL != nil && isZapPQScheme(req.URL.Scheme) {
		pure := z.purePQ || strings.EqualFold(req.URL.Scheme, zapPurePQScheme)
		log.Info().Str("addr", addr).Str("path", req.URL.Path).
			Msg("[ZAP-BACKEND] dialing via zap-http over PQ TLS 1.3 (scheme)")
		return z.dialZapPQ(z.pqTransportFor(addr, pure), req)
	}
	if _, ok := z.allowlist[addr]; ok {
		if z.useNativeForExact(addr) {
			return z.nativeTransportFor(addr, z.usePurePQForExact(addr)).RoundTrip(req)
		}
		if z.usePQForExact(addr) {
			log.Info().Str("addr", addr).Str("path", req.URL.Path).
				Msg("[ZAP-BACKEND] dialing via zap-http over PQ TLS 1.3 (exact match)")
			return z.dialZapPQ(z.pqTransportFor(addr, z.usePurePQForExact(addr)), req)
		}
		log.Info().Str("addr", addr).Str("path", req.URL.Path).
			Msg("[ZAP-BACKEND] dialing via zap-http (exact match)")
		t := z.transportFor(addr)
		return z.dialZap(t, req)
	}
	if z.matchPort(addr) {
		if z.useNativeForPort(addr) {
			return z.nativeTransportFor(addr, z.usePurePQForPort(addr)).RoundTrip(req)
		}
		if z.usePQForPort(addr) {
			log.Info().Str("addr", addr).Str("path", req.URL.Path).
				Msg("[ZAP-BACKEND] dialing via zap-http over PQ TLS 1.3 (port match)")
			return z.dialZapPQ(z.pqTransportFor(addr, z.usePurePQForPort(addr)), req)
		}
		log.Info().Str("addr", addr).Str("path", req.URL.Path).
			Msg("[ZAP-BACKEND] dialing via zap-http (port match)")
		t := z.transportFor(addr)
		return z.dialZap(t, req)
	}
	return z.next.RoundTrip(req)
}

func (z *zapBackendRoundTripper) usePurePQForExact(addr string) bool {
	if z.purePQ {
		return true
	}
	_, ok := z.purePQAllow[addr]
	return ok
}

func (z *zapBackendRoundTripper) usePurePQForPort(addr string) bool {
	if z.purePQ {
		return true
	}
	_, port, ok := splitHostPort(addr)
	if !ok {
		return false
	}
	for entry := range z.purePQAllow {
		if _, p, ok := splitHostPort(entry); ok && p == port {
			return true
		}
	}
	return false
}

func (z *zapBackendRoundTripper) useNativeForExact(addr string) bool {
	if z.nativeDefault {
		return true
	}
	_, ok := z.nativeAllow[addr]
	return ok
}

func (z *zapBackendRoundTripper) useNativeForPort(addr string) bool {
	if z.nativeDefault {
		return true
	}
	_, port, ok := splitHostPort(addr)
	if !ok {
		return false
	}
	for entry := range z.nativeAllow {
		if _, p, ok := splitHostPort(entry); ok && p == port {
			return true
		}
	}
	return false
}

func (z *zapBackendRoundTripper) usePQForExact(addr string) bool {
	if z.requirePQ || z.purePQ || z.tlsConfig != nil {
		return true
	}
	_, ok := z.pqAllow[addr]
	return ok
}

func (z *zapBackendRoundTripper) usePQForPort(addr string) bool {
	if z.requirePQ || z.purePQ || z.tlsConfig != nil {
		return true
	}
	_, port, ok := splitHostPort(addr)
	if !ok {
		return false
	}
	for entry := range z.pqAllow {
		_, p, ok := splitHostPort(entry)
		if ok && p == port {
			return true
		}
	}
	return false
}

// CloseIdleConnections closes all idle pooled ZAP connections across
// zap-http and native Pure-PQ transports and delegates to next if supported.
func (z *zapBackendRoundTripper) CloseIdleConnections() {
	z.pqClients.Range(func(_, v any) bool {
		if t, ok := v.(*pqZapTransport); ok {
			t.CloseIdle()
		}
		return true
	})
	z.nativeClients.Range(func(_, v any) bool {
		if t, ok := v.(*pqNativeZapTransport); ok {
			t.CloseIdle()
		}
		return true
	})
	if ci, ok := z.next.(interface{ CloseIdleConnections() }); ok {
		ci.CloseIdleConnections()
	}
}

// matchPort returns true when the request's port matches the port of
// any allowlist entry. This is the resolved-pod-IP fallback described
// in RoundTrip.
func (z *zapBackendRoundTripper) matchPort(addr string) bool {
	_, port, ok := splitHostPort(addr)
	if !ok {
		return false
	}
	for entry := range z.allowlist {
		_, p, ok := splitHostPort(entry)
		if ok && p == port {
			return true
		}
	}
	return false
}

// splitHostPort is strings.LastIndex over ":" — host:port carriers
// here never have brackets or schemes, so a hand-rolled split is fine
// and avoids net.SplitHostPort's empty-port behaviour.
func splitHostPort(addr string) (host, port string, ok bool) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return addr, "", false
	}
	return addr[:i], addr[i+1:], true
}

// transportFor returns a per-addr ZAP transport, lazily created.
// zaphttp.Transport pins to a single peer (it ignores req.URL.Host),
// so we keep one per backend address.
func (z *zapBackendRoundTripper) transportFor(addr string) *zaphttp.Transport {
	if v, ok := z.transports.Load(addr); ok {
		return v.(*zaphttp.Transport)
	}
	t := zaphttp.Dial("tcp", addr)
	actual, _ := z.transports.LoadOrStore(addr, t)
	return actual.(*zaphttp.Transport)
}

// pqTransportFor returns a per-addr strict PQ (or Pure-PQ) TLS 1.3 ZAP-HTTP
// transport, lazily created.
func (z *zapBackendRoundTripper) pqTransportFor(addr string, purePQ bool) *pqZapTransport {
	key := addr
	if purePQ {
		key = "pure:" + addr
	}
	if v, ok := z.pqClients.Load(key); ok {
		return v.(*pqZapTransport)
	}
	t := newPQZapTransport(addr, z.tlsConfig, purePQ, z.maxBody)
	actual, _ := z.pqClients.LoadOrStore(key, t)
	return actual.(*pqZapTransport)
}

// nativeTransportFor returns a per-addr zero-JSON native Pure-PQ ZAP transport.
func (z *zapBackendRoundTripper) nativeTransportFor(addr string, purePQ bool) *pqNativeZapTransport {
	key := addr
	if purePQ {
		key = "pure:" + addr
	}
	if v, ok := z.nativeClients.Load(key); ok {
		return v.(*pqNativeZapTransport)
	}
	t := newPQNativeZapTransport(addr, z.tlsConfig, purePQ, z.maxBody)
	actual, _ := z.nativeClients.LoadOrStore(key, t)
	return actual.(*pqNativeZapTransport)
}

// dialZapPQ performs one ZAP-HTTP exchange over a strict Post-Quantum TLS 1.3
// connection, returning streaming FrameResponseHead replies incrementally with
// zero buffering-until-EOF, genuine backpressure, and immediate ctx cancellation.
func (z *zapBackendRoundTripper) dialZapPQ(t *pqZapTransport, req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	return t.DoStream(req.Context(), req, nil)
}

type pqPooledConn struct {
	c    *tls.Conn
	br   *bufio.Reader
	wbuf []byte
	rbuf []byte
}

// pqZapTransport speaks length-prefixed zap-proto.io/http frames over strict
// Post-Quantum TLS 1.3 (MLKEM1024 / X25519MLKEM768, or 100% Pure-PQ MLKEM1024
// + ML-DSA when purePQ is true), failing closed against classical-only peers
// via zaptransport.PQTLSConfig / PurePQTLSConfig and post-handshake
// VerifyPQTLSState / VerifyPurePQTLSState.
type pqZapTransport struct {
	addr         string
	tlsConfig    *tls.Config
	purePQ       bool
	dialTimeout  time.Duration
	readTimeout  time.Duration
	writeTimeout time.Duration
	maxIdleConns int
	maxBody      int64

	mu   sync.Mutex
	idle []*pqPooledConn
}

func newPQZapTransport(addr string, base *tls.Config, purePQ bool, maxBody int64) *pqZapTransport {
	var cfg *tls.Config
	if purePQ {
		cfg = zaptransport.PurePQTLSConfig(base)
	} else {
		cfg = zaptransport.PQTLSConfig(base)
	}
	if maxBody <= 0 {
		maxBody = defaultMaxZapBodyBytes
	}
	return &pqZapTransport{
		addr:         addr,
		tlsConfig:    cfg,
		purePQ:       purePQ,
		dialTimeout:  defaultZapDialTimeout,
		readTimeout:  defaultZapReadTimeout,
		writeTimeout: defaultZapWriteTimeout,
		maxIdleConns: defaultZapMaxIdleConns,
		maxBody:      maxBody,
	}
}

func (t *pqZapTransport) acquireConn(ctx context.Context) (*pqPooledConn, error) {
	t.mu.Lock()
	if n := len(t.idle); n > 0 {
		pc := t.idle[n-1]
		t.idle = t.idle[:n-1]
		t.mu.Unlock()
		return pc, nil
	}
	t.mu.Unlock()

	var cfg *tls.Config
	if t.purePQ {
		cfg = zaptransport.PurePQTLSConfig(t.tlsConfig)
	} else {
		cfg = zaptransport.PQTLSConfig(t.tlsConfig)
	}
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		if host, _, err := net.SplitHostPort(t.addr); err == nil && host != "" {
			cfg.ServerName = host
		}
	}

	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: t.dialTimeout},
		Config:    cfg,
	}
	raw, err := d.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return nil, err
	}
	tc, ok := raw.(*tls.Conn)
	if !ok {
		_ = raw.Close()
		return nil, errors.New("zap-backend: expected *tls.Conn from PQ dialer")
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, err
	}
	st := tc.ConnectionState()
	if t.purePQ {
		if err := zaptransport.VerifyPurePQTLSState(&st); err != nil {
			_ = tc.Close()
			return nil, err
		}
	} else {
		if err := zaptransport.VerifyPQTLSState(&st); err != nil {
			_ = tc.Close()
			return nil, err
		}
	}
	return &pqPooledConn{
		c:  tc,
		br: bufio.NewReaderSize(tc, zapConnReadBufSize),
	}, nil
}

func (t *pqZapTransport) CloseIdle() {
	t.mu.Lock()
	idle := t.idle
	t.idle = nil
	t.mu.Unlock()
	for _, pc := range idle {
		if pc != nil && pc.c != nil {
			_ = pc.c.Close()
		}
	}
}

func (t *pqZapTransport) releaseConn(pc *pqPooledConn) {
	t.mu.Lock()
	if len(t.idle) >= t.maxIdleConns {
		t.mu.Unlock()
		_ = pc.c.Close()
		return
	}
	t.idle = append(t.idle, pc)
	t.mu.Unlock()
}

// DoStream sends freq over strict PQ / Pure-PQ TLS 1.3. For unary responses it
// returns a buffered *http.Response and immediately recycles the connection.
// For streaming responses (zaphttp.FrameResponseHead), it returns IMMEDIATELY
// with an incremental pqZapStreamBody (zero buffering-until-EOF, real TCP/TLS
// backpressure, immediate ctx cancellation, pool recycle only on clean FrameEnd).
func (t *pqZapTransport) DoStream(ctx context.Context, req *http.Request, freq *fasthttp.Request) (*http.Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}
	pc, err := t.acquireConn(ctx)
	if err != nil {
		return nil, fmt.Errorf("zap-backend: pq dial %s: %w", t.addr, err)
	}
	trace := httptrace.ContextClientTrace(ctx)
	if freq == nil {
		freq = fasthttp.AcquireRequest()
		defer fasthttp.ReleaseRequest(freq)
		if err := httpToFastRequest(req, freq, t.maxBody); err != nil {
			if trace != nil && trace.WroteRequest != nil {
				trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
			}
			t.releaseConn(pc)
			return nil, err
		}
	}
	conn, br := pc.c, pc.br
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	fail := func(err error) (*http.Response, error) {
		stop()
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return nil, err
	}

	pc.wbuf = append(pc.wbuf[:0], 0, 0, 0, 0)
	pc.wbuf, err = zaphttp.AppendRequest(pc.wbuf, freq)
	if err != nil {
		return fail(err)
	}
	bodyLen := len(pc.wbuf) - 4
	if bodyLen <= 0 || uint64(bodyLen) > zaphttp.MaxFrameSize {
		return fail(fmt.Errorf("zap-backend: invalid request frame size %d", bodyLen))
	}
	binary.BigEndian.PutUint32(pc.wbuf[0:4], uint32(bodyLen))

	if t.writeTimeout > 0 {
		wd := time.Now().Add(t.writeTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(wd) {
			wd = d
		}
		_ = conn.SetWriteDeadline(wd)
	}
	_, err = conn.Write(pc.wbuf)
	if trace != nil {
		if err == nil && trace.WroteHeaders != nil {
			trace.WroteHeaders()
		}
		if trace.WroteRequest != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
		}
	}
	if err != nil {
		return fail(fmt.Errorf("zap-backend: write request: %w", err))
	}

	if t.readTimeout > 0 {
		rd := time.Now().Add(t.readTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(rd) {
			rd = d
		}
		_ = conn.SetReadDeadline(rd)
	}
	pc.rbuf, err = readZapFrameInto(br, pc.rbuf)
	if err != nil {
		return fail(fmt.Errorf("zap-backend: read response: %w", err))
	}
	ft, err := zaphttp.FrameTypeOf(pc.rbuf)
	if err != nil {
		return fail(fmt.Errorf("zap-backend: inspect response frame: %w", err))
	}

	fresp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(fresp)

	if ft == zaphttp.FrameResponseHead {
		if err := zaphttp.UnmarshalResponseHead(pc.rbuf, fresp); err != nil {
			return fail(fmt.Errorf("zap-backend: unmarshal response head: %w", err))
		}
		resp := fastToHTTPResponseHead(fresp, req)
		resp.ContentLength = -1
		resp.Body = &pqZapStreamBody{
			t:    t,
			pc:   pc,
			ctx:  ctx,
			stop: stop,
		}
		return resp, nil
	}

	if err := zaphttp.UnmarshalResponse(pc.rbuf, fresp); err != nil {
		return fail(fmt.Errorf("zap-backend: unmarshal response: %w", err))
	}
	resp := fastToHTTPResponse(fresp, req)
	if !stop() {
		_ = conn.Close()
		return nil, context.Cause(ctx)
	}
	_ = conn.SetDeadline(time.Time{})
	t.releaseConn(pc)
	return resp, nil
}

// pqZapStreamBody streams zaphttp.FrameData chunks incrementally off a pooled
// PQ TLS 1.3 connection on demand. It never buffers the full stream in memory,
// propagates downstream backpressure to the upstream TCP/TLS window, cancels
// immediately on ctx.Done(), and returns pc to the idle pool ONLY upon clean
// FrameEnd.
type pqZapStreamBody struct {
	t       *pqZapTransport
	pc      *pqPooledConn
	ctx     context.Context
	stop    func() bool
	pending []byte
	eof     bool
	closed  bool
	mu      sync.Mutex
}

func (b *pqZapStreamBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.pending) > 0 {
		n := copy(p, b.pending)
		b.pending = b.pending[n:]
		return n, nil
	}
	if b.eof {
		return 0, io.EOF
	}
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	if err := b.ctx.Err(); err != nil {
		b.abortLocked()
		return 0, context.Cause(b.ctx)
	}

	for {
		if b.t.readTimeout > 0 {
			rd := time.Now().Add(b.t.readTimeout)
			if d, ok := b.ctx.Deadline(); ok && d.Before(rd) {
				rd = d
			}
			_ = b.pc.c.SetReadDeadline(rd)
		}
		var err error
		b.pc.rbuf, err = readZapFrameInto(b.pc.br, b.pc.rbuf)
		if err != nil {
			b.abortLocked()
			if b.ctx.Err() != nil {
				return 0, context.Cause(b.ctx)
			}
			return 0, fmt.Errorf("zap-backend: read stream frame: %w", err)
		}
		sft, err := zaphttp.FrameTypeOf(b.pc.rbuf)
		if err != nil {
			b.abortLocked()
			return 0, fmt.Errorf("zap-backend: inspect stream frame: %w", err)
		}
		switch sft {
		case zaphttp.FrameData:
			chunk, err := zaphttp.DataChunkOf(b.pc.rbuf)
			if err != nil {
				b.abortLocked()
				return 0, err
			}
			if len(chunk) == 0 {
				continue
			}
			n := copy(p, chunk)
			if n < len(chunk) {
				b.pending = append(b.pending[:0], chunk[n:]...)
			}
			return n, nil
		case zaphttp.FrameEnd:
			b.finishCleanLocked()
			return 0, io.EOF
		default:
			b.abortLocked()
			return 0, fmt.Errorf("zap-backend: unexpected frame %#x mid-stream", sft)
		}
	}
}

func (b *pqZapStreamBody) finishCleanLocked() {
	if b.eof {
		return
	}
	b.eof = true
	if b.pc != nil {
		if b.stop != nil && !b.stop() {
			_ = b.pc.c.Close()
		} else {
			_ = b.pc.c.SetDeadline(time.Time{})
			b.t.releaseConn(b.pc)
		}
		b.pc = nil
	}
}

func (b *pqZapStreamBody) abortLocked() {
	b.closed = true
	b.eof = true
	if b.stop != nil {
		b.stop()
	}
	if b.pc != nil {
		_ = b.pc.c.Close()
		b.pc = nil
	}
}

func (b *pqZapStreamBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	if b.eof {
		b.closed = true
		return nil
	}
	b.abortLocked()
	return nil
}

func fastToHTTPResponseHead(fresp *fasthttp.Response, req *http.Request) *http.Response {
	status := fresp.StatusCode()
	if status == 0 {
		status = http.StatusOK
	}
	reason := string(fresp.Header.StatusMessage())
	if reason == "" {
		reason = http.StatusText(status)
	}
	proto := string(fresp.Header.Protocol())
	if proto == "" {
		proto = zapHTTPProto
	}
	header := make(http.Header)
	fresp.Header.VisitAll(func(key, value []byte) {
		k := textproto.CanonicalMIMEHeaderKey(string(key))
		if k == "Content-Length" || k == "Trailer" {
			return
		}
		header[k] = append(header[k], string(value))
	})
	return &http.Response{
		Status:     strconv.Itoa(status) + " " + reason,
		StatusCode: status,
		Proto:      proto,
		ProtoMajor: 1,
		ProtoMinor: 0,
		Header:     header,
		Request:    req,
	}
}

func readZapFrameInto(r *bufio.Reader, buf []byte) ([]byte, error) {
	hdr, err := r.Peek(4)
	if err != nil {
		return buf, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if _, err := r.Discard(4); err != nil {
		return buf, err
	}
	if n == 0 {
		return buf, errors.New("zap-backend: zero-length frame")
	}
	if n > zaphttp.MaxFrameSize {
		return buf, fmt.Errorf("zap-backend: frame size %d exceeds MaxFrameSize=%d", n, zaphttp.MaxFrameSize)
	}
	if uint32(cap(buf)) < n {
		buf = make([]byte, n)
	} else {
		buf = buf[:n]
	}
	if _, err := io.ReadFull(r, buf); err != nil {
		return buf, fmt.Errorf("zap-backend: short frame: %w", err)
	}
	return buf, nil
}

// backendAddr returns the upstream host:port for the request. The ingress
// rewrites req.URL to point at the chosen backend before invoking the
// transport, so URL.Host is the source of truth. Falls back to req.Host
// if URL.Host is empty (defensive; this is not expected in practice).
func backendAddr(req *http.Request) string {
	if req.URL != nil && req.URL.Host != "" {
		return req.URL.Host
	}
	return req.Host
}

// dialZap performs one ZAP-HTTP exchange for req over transport t and adapts
// it to the http.RoundTripper contract. zap-proto/http v0.1.0 speaks fasthttp:
// the inbound *http.Request is translated to a *fasthttp.Request, the round
// trip runs via Transport.Do, and the filled *fasthttp.Response is translated
// back to the *http.Response the caller expects. Do fully buffers the response
// and returns its pooled connection before it returns, so there is no
// caller-visible body/connection lifecycle to manage — unlike the prior
// net/http RoundTrip, whose Body.Close released the connection.
//
// SECURITY / do-not-enable notes (INGRESS_ZAP_BACKENDS is inert by default):
//   - v0.1.0 dials PLAINTEXT TCP (net.DialTimeout). It is NOT PQ-secure and
//     NOT encrypted — only route trusted in-cluster backends through it until
//     the transport negotiates a PQ/TLS handshake.
//   - The transport enforces a dial timeout (10s) and response-read timeout
//     (30s) but exposes no request-WRITE deadline; a slow-reading peer can
//     stall the write. Add a write deadline upstream before exposing this to
//     untrusted callers.
func (z *zapBackendRoundTripper) dialZap(t *zaphttp.Transport, req *http.Request) (*http.Response, error) {
	// Honour caller cancellation/deadline before spending work on the dial.
	if err := req.Context().Err(); err != nil {
		return nil, err
	}

	freq := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(freq)
	if err := httpToFastRequest(req, freq, z.maxBody); err != nil {
		return nil, err
	}

	fresp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(fresp)
	if err := t.DoContext(req.Context(), freq, fresp); err != nil {
		return nil, err
	}

	// Copy everything out of fresp before the deferred release recycles it.
	return fastToHTTPResponse(fresp, req), nil
}

// httpToFastRequest populates freq from req: method, origin-form request
// target, protocol, headers, host, body, and any declared trailers. Host and
// Content-Length are frame-owned by the ZAP-HTTP codec (Host rides fasthttp's
// Host slot, Content-Length is derived from the body), so they need no special
// casing beyond SetHost / SetBody. The request body is fully read and closed —
// the ZAP-HTTP frame carries the whole body in one shot.
func httpToFastRequest(req *http.Request, freq *fasthttp.Request, maxBody int64) error {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	freq.Header.SetMethod(method)

	target := req.RequestURI
	if target == "" && req.URL != nil {
		target = req.URL.RequestURI()
	}
	freq.SetRequestURI(target)

	if req.Proto != "" {
		freq.Header.SetProtocol(req.Proto)
	}
	if req.Host != "" {
		freq.Header.SetHost(req.Host)
	} else if req.URL != nil && req.URL.Host != "" {
		freq.Header.SetHost(req.URL.Host)
	}

	for name, values := range req.Header {
		for _, v := range values {
			freq.Header.Add(name, v)
		}
	}

	if req.Body != nil {
		// A non-positive cap means "unset" (e.g. a directly-constructed
		// transport) — fall back to the default rather than rejecting all
		// bodies.
		if maxBody <= 0 {
			maxBody = defaultMaxZapBodyBytes
		}
		// Cap the buffered body. The ZAP-HTTP frame carries the whole body in
		// one shot, so an unbounded io.ReadAll lets a single oversized request
		// OOM the ingress. Read one byte past the cap to detect (and reject) an
		// over-limit body instead of silently truncating it.
		body, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
		_ = req.Body.Close()
		if err != nil {
			return err
		}
		if int64(len(body)) > maxBody {
			return fmt.Errorf("zap-backend: request body exceeds %d-byte cap", maxBody)
		}
		freq.SetBody(body)
	}

	// Declared request trailers ride the frame's trailer slot; AddTrailer
	// registers the name so the codec routes it there rather than into the
	// headers map.
	for name, values := range req.Trailer {
		_ = freq.Header.AddTrailer(name)
		for _, v := range values {
			freq.Header.Add(name, v)
		}
	}
	return nil
}

// fastToHTTPResponse builds the *http.Response the RoundTripper contract
// expects from the fasthttp response Transport.Do filled. Body and header
// bytes are copied out of fresp so the caller may return it to fasthttp's
// pool. Header/trailer separation mirrors the ZAP-HTTP codec and net/http's
// own Transport: Content-Length and the Trailer meta-header are frame-owned
// (Content-Length is surfaced via Response.ContentLength), and declared
// trailers are lifted into Response.Trailer instead of being duplicated into
// Response.Header.
func fastToHTTPResponse(fresp *fasthttp.Response, req *http.Request) *http.Response {
	status := fresp.StatusCode()
	if status == 0 {
		status = http.StatusOK
	}
	reason := string(fresp.Header.StatusMessage())
	if reason == "" {
		reason = http.StatusText(status)
	}
	proto := string(fresp.Header.Protocol())
	if proto == "" {
		proto = zapHTTPProto
	}

	// Canonicalized set of declared trailer names, so their values are lifted
	// into Response.Trailer and excluded from Response.Header.
	var trailer http.Header
	trailerSet := map[string]bool{}
	if keys := fresp.Header.PeekTrailerKeys(); len(keys) > 0 {
		trailer = make(http.Header, len(keys))
		for _, k := range keys {
			ck := textproto.CanonicalMIMEHeaderKey(string(k))
			trailerSet[ck] = true
			for _, v := range fresp.Header.PeekAll(string(k)) {
				trailer[ck] = append(trailer[ck], string(v))
			}
		}
	}

	header := make(http.Header)
	fresp.Header.VisitAll(func(key, value []byte) {
		k := textproto.CanonicalMIMEHeaderKey(string(key))
		if k == "Content-Length" || k == "Trailer" || trailerSet[k] {
			return // frame-owned or lifted into Trailer
		}
		header[k] = append(header[k], string(value))
	})

	// The body is fully buffered inside fresp; copy it so the response holds
	// no reference into pooled fasthttp memory.
	body := append([]byte(nil), fresp.Body()...)

	return &http.Response{
		Status:        strconv.Itoa(status) + " " + reason,
		StatusCode:    status,
		Proto:         proto,
		ProtoMajor:    1,
		ProtoMinor:    0,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Trailer:       trailer,
		Request:       req,
	}
}
