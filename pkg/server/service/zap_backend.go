// Package service: zap_backend wires Pure Native Zero-Copy Binary PQ ZAP
// (pqNativeZapTransport: MsgTypeOpRequest 0x82 / MsgTypeOpResponse 0x83 /
// MsgTypeStreamFrame 0x84 over Strict Pure-PQ mTLS 1.3 ML-KEM-1024 + FIPS 204
// ML-DSA-65/87) as the ONLY ZAP backend transport in Hanzo Ingress.
//
// Two encrypted backend transports are supported:
//   - PQ ZAP  (zap://, zap+pq://, zap+purepq://, zap+native://, zap+native+pq://)
//     -> pqNativeZapTransport over Strict Pure-PQ mTLS 1.3 (zero JSON, zero ZAP-HTTP/1.0)
//   - PQ HTTP (https://, wss://)
//     -> TransportManager over Strict Pure-PQ TLS 1.3 (ML-KEM-1024 + ML-DSA)
//
// Legacy ZAP-HTTP/1.0 (zap-proto.io/http, zap-http://, zap+http://, zaphttp://)
// is completely deleted and rejected fail-closed unconditionally.
// Non-loopback plaintext HTTP (http://, h2c://, ws://, zt://) is rejected
// fail-closed by default (opt-in requires INGRESS_ALLOW_PLAINTEXT_HTTP=true).
// NIST P-256 (CurveP256, SecP256r1MLKEM768, elliptic.P256()) is strictly
// banned unconditionally in ALL modes.
package service

import (
	"bufio"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	"hanzo.ai/ingress/pkg/types"
	zaptransport "zap-proto.io/go/transport"
)

// zapBackendEnv is the env var that lists ZAP backend host:port (or
// zap://host:port) targets, comma-separated.
const (
	zapBackendEnv        = "ZAP_BACKENDS"
	ingressZapBackendEnv = "INGRESS_ZAP_BACKENDS"
)

// zapMaxBodyEnv overrides the per-request body cap (bytes) buffered for a
// native binary ZAP frame. Defaults to defaultMaxZapBodyBytes.
const (
	zapMaxBodyEnv        = "ZAP_MAX_BODY_BYTES"
	ingressZapMaxBodyEnv = "INGRESS_ZAP_MAX_BODY_BYTES"
)

const (
	zapProtocolEnv        = "ZAP_PROTOCOL"
	ingressZapProtocolEnv = "INGRESS_ZAP_PROTOCOL"

	zapTLSCAEnv         = "ZAP_TLS_CA"
	zapTLSCertEnv       = "ZAP_TLS_CERT"
	zapTLSKeyEnv        = "ZAP_TLS_KEY"
	zapTLSServerNameEnv = "ZAP_TLS_SERVER_NAME"
	zapTLSDirEnv        = "ZAP_TLS_DIR"
	zapTLSInsecureEnv   = "ZAP_TLS_INSECURE_SKIP_VERIFY"

	ingressZAPTLSCAEnv         = "INGRESS_ZAP_TLS_CA"
	ingressZAPTLSCertEnv       = "INGRESS_ZAP_TLS_CERT"
	ingressZAPTLSKeyEnv        = "INGRESS_ZAP_TLS_KEY"
	ingressZAPTLSServerNameEnv = "INGRESS_ZAP_TLS_SERVER_NAME"
	ingressZAPTLSDirEnv        = "INGRESS_ZAP_TLS_DIR"
	ingressZAPTLSInsecureEnv   = "INGRESS_ZAP_TLS_INSECURE_SKIP_VERIFY"

	hanzoZAPTLSCAEnv         = "HANZO_ZAP_TLS_CA"
	hanzoZAPTLSCertEnv       = "HANZO_ZAP_TLS_CERT"
	hanzoZAPTLSKeyEnv        = "HANZO_ZAP_TLS_KEY"
	hanzoZAPTLSServerNameEnv = "HANZO_ZAP_TLS_SERVER_NAME"
	hanzoPQTLSDIR            = "HANZO_PQ_TLS_DIR"
	defaultPQTLSDIR          = "/etc/hanzo/pq-tls"

	ingressRequirePQEnv          = "INGRESS_REQUIRE_PQ"
	hanzoZapRequirePQEnv         = "HANZO_ZAP_REQUIRE_PQ"
	edgeRequirePQEnv             = "EDGE_REQUIRE_PQ"
	ingressAllowPlaintextHTTPEnv = "INGRESS_ALLOW_PLAINTEXT_HTTP"
	edgeAllowPlaintextHTTPEnv    = "EDGE_ALLOW_PLAINTEXT_HTTP"
	ingressDenyLoopbackHTTPEnv   = "INGRESS_DENY_LOOPBACK_HTTP"
	hanzoAllowHybridCryptoEnv    = "HANZO_ALLOW_HYBRID_CRYPTO"
	hanzoAllowLegacyCryptoEnv    = "HANZO_ALLOW_LEGACY_CRYPTO"

	zapScheme         = "zap"
	zapsScheme        = "zaps"
	zapPQScheme       = "zap+pq"
	zapPurePQScheme   = "zap+purepq"
	zapTLSScheme      = "zap+tls"
	zapNativeScheme   = "zap+native"
	zapNativePQScheme = "zap+native+pq"

	ingressZapReadTimeoutEnv  = "INGRESS_ZAP_READ_TIMEOUT"
	ingressZapWriteTimeoutEnv = "INGRESS_ZAP_WRITE_TIMEOUT"

	defaultZAPPort = "9999"

	defaultZapDialTimeout            = 10 * time.Second
	defaultZapReadTimeout            = 120 * time.Second
	defaultZapWriteTimeout           = 30 * time.Second
	defaultZapProbeTimeout           = 5 * time.Second
	defaultZapReusedProbeReadTimeout = 1500 * time.Millisecond
	defaultZapFabricReuseTTL         = 5 * time.Minute
	defaultZapMaxIdleConns           = 128
	zapConnReadBufSize               = 16 << 10
	zapTCPBufBytes                   = 4 << 20
	zapTCPKeepAlivePeriod            = 15 * time.Second
)

// defaultMaxZapBodyBytes bounds the request body buffered in one native binary
// ZAP frame. Without a cap, io.ReadAll on the request body lets a single
// oversized request OOM the ingress. 64 MiB is generous for API backends.
const defaultMaxZapBodyBytes int64 = 64 << 20

// ErrPlaintextHTTPForbidden is returned fail-closed when Strict Pure-PQ
// transport enforcement is active (the default) and a request attempts to dial
// a non-loopback plaintext HTTP backend. Explicit opt-in via
// INGRESS_ALLOW_PLAINTEXT_HTTP=true, EDGE_ALLOW_PLAINTEXT_HTTP=true, or
// INGRESS_REQUIRE_PQ=false / HANZO_ZAP_REQUIRE_PQ=false / EDGE_REQUIRE_PQ=false
// is required to permit non-loopback plaintext HTTP.
var ErrPlaintextHTTPForbidden = errors.New("zap-backend: plaintext HTTP backend forbidden when PQ transport is required")

// ErrZapHTTPForbidden is returned unconditionally whenever legacy ZAP-HTTP/1.0
// (zap-proto.io/http, zap-http://, zap+http://, zaphttp://, or
// INGRESS_ZAP_PROTOCOL=http/zap-http) is requested. Pure Native Binary PQ ZAP
// is the ONLY ZAP transport.
var ErrZapHTTPForbidden = errors.New("zap-backend: legacy ZAP-HTTP/1.0 transport is removed and strictly forbidden; use Pure Native Binary PQ ZAP")

// ErrP256Forbidden is returned unconditionally whenever NIST P-256
// (secp256r1 / tls.CurveP256 / tls.SecP256r1MLKEM768 / elliptic.P256()) is
// configured, offered, or negotiated — even if HANZO_ALLOW_HYBRID_CRYPTO=true
// or HANZO_ALLOW_LEGACY_CRYPTO=true is set.
var ErrP256Forbidden = errors.New("zap-backend: NIST P-256 (secp256r1) is strictly banned unconditionally")

// zapCryptoPolicy controls optional non-Pure-PQ crypto opt-ins.
// The zero value is Strict Pure-PQ (ML-KEM-1024 + FIPS 204 ML-DSA only).
// NIST P-256 is strictly banned unconditionally in ALL modes.
type zapCryptoPolicy struct {
	allowHybrid bool // HANZO_ALLOW_HYBRID_CRYPTO=true (adds X25519MLKEM768)
	allowLegacy bool // HANZO_ALLOW_LEGACY_CRYPTO=true (adds X25519, CurveP384; NEVER P-256)
}

func zapCryptoPolicyFromEnv() zapCryptoPolicy {
	return zapCryptoPolicy{
		allowHybrid: allowHybridCryptoFromEnv(),
		allowLegacy: allowLegacyCryptoFromEnv(),
	}
}

func (p zapCryptoPolicy) isStrictPurePQ() bool {
	return !p.allowHybrid && !p.allowLegacy
}

// zapBackendRoundTripper routes all ZAP requests (zap://, zap+pq://,
// zap+purepq://, zap+native://, zap+native+pq://, or ZAP_BACKENDS)
// exclusively through pqNativeZapTransport (zero-copy binary OpRequest 0x82 /
// OpResponse 0x83 / StreamFrame 0x84 over Strict Pure-PQ mTLS 1.3).
// Legacy ZAP-HTTP/1.0 is rejected fail-closed unconditionally.
// Non-ZAP requests pass to next (PQ HTTP https:// over Strict Pure-PQ TLS 1.3
// or loopback HTTP), while non-loopback plaintext http:// is rejected
// fail-closed by default.
type zapBackendRoundTripper struct {
	next                  http.RoundTripper
	allowlist             map[string]struct{}
	allowPorts            map[string]struct{}
	portsOnce             sync.Once
	requirePQ             bool            // Default true; opt out via INGRESS_ALLOW_PLAINTEXT_HTTP / EDGE_ALLOW_PLAINTEXT_HTTP / *_REQUIRE_PQ=false
	denyLoopbackHTTP      bool            // INGRESS_DENY_LOOPBACK_HTTP
	cryptoPolicy          zapCryptoPolicy // Default strict Pure-PQ; opt in via HANZO_ALLOW_HYBRID_CRYPTO / HANZO_ALLOW_LEGACY_CRYPTO
	tlsConfig             *tls.Config     // Hardened TLS 1.3 config (Pure-PQ by default; P-256 always banned)
	initErr               error           // fail-closed error if TLS/protocol validation failed (applies to ZAP requests)
	maxBody               int64
	dialTimeout           time.Duration
	responseHeaderTimeout time.Duration
	idleConnTimeout       time.Duration
	nativeClients         sync.Map // host:port -> *pqNativeZapTransport (ONLY ZAP transport)
}

func (z *zapBackendRoundTripper) initPortSets() {
	if z.allowPorts == nil && len(z.allowlist) > 0 {
		ports := make(map[string]struct{}, len(z.allowlist))
		for entry := range z.allowlist {
			if _, p, ok := splitHostPort(entry); ok && p != "" {
				ports[p] = struct{}{}
			}
		}
		z.allowPorts = ports
	}
}

type zapBackendOptions struct {
	baseTLS               *tls.Config
	dialTimeout           time.Duration
	responseHeaderTimeout time.Duration
	idleConnTimeout       time.Duration
}

// newZapBackendRoundTripper wraps next so every zap*:// backend URL and
// ZAP_BACKENDS entry dials exclusively over Pure Native Binary PQ ZAP
// (pqNativeZapTransport). Legacy ZAP-HTTP/1.0 is rejected fail-closed.
// Non-ZAP requests pass through for PQ HTTP (https:// / wss://) and loopback
// HTTP, while non-loopback plaintext HTTP is rejected fail-closed by default.
func newZapBackendRoundTripper(next http.RoundTripper, options ...zapBackendOptions) http.RoundTripper {
	entries := parseZapBackendList(firstNonEmptyEnv(zapBackendEnv, ingressZapBackendEnv))
	var allow map[string]struct{}
	var allowPorts map[string]struct{}
	var initErr error

	if proto := strings.ToLower(firstNonEmptyEnv(zapProtocolEnv, ingressZapProtocolEnv)); proto != "" && proto != "native" {
		initErr = fmt.Errorf("%w: %s=%q", ErrZapHTTPForbidden, zapProtocolEnv, proto)
	}

	if len(entries) > 0 {
		allow = make(map[string]struct{}, len(entries))
		allowPorts = make(map[string]struct{}, len(entries))
		for _, raw := range entries {
			if idx := strings.Index(raw, "://"); idx > 0 && IsZapHTTPScheme(raw[:idx]) {
				initErr = fmt.Errorf("%w: allowlist entry %q", ErrZapHTTPForbidden, raw)
				continue
			}
			addr, _, _, _ := parseZapBackendSpec(raw)
			if addr == "" {
				continue
			}
			allow[addr] = struct{}{}
			if _, p, ok := splitHostPort(addr); ok && p != "" {
				allowPorts[p] = struct{}{}
			}
		}
	}

	requirePQ := requirePQFromEnv()
	denyLoopbackHTTP := denyLoopbackHTTPFromEnv()
	cryptoPolicy := zapCryptoPolicyFromEnv()
	if requirePQ {
		log.Info().
			Bool("deny_loopback_http", denyLoopbackHTTP).
			Bool("allow_hybrid_crypto", cryptoPolicy.allowHybrid).
			Bool("allow_legacy_crypto", cryptoPolicy.allowLegacy).
			Msg("[ZAP-BACKEND] Pure Native Binary PQ ZAP + PQ HTTP enforcement active (require_pq=true, zero ZAP-HTTP)")
	}
	var opts zapBackendOptions
	if len(options) > 0 {
		opts = options[0]
	}
	tlsCfg, tlsErr := loadZapTLSConfigForPolicy(opts.baseTLS, cryptoPolicy)
	if initErr == nil {
		initErr = tlsErr
	}
	if initErr != nil && len(allow) > 0 {
		log.Error().Err(initErr).Msg("[ZAP-BACKEND] failed to initialize Pure Native PQ ZAP config (failing closed for ZAP backends)")
	}

	rt := &zapBackendRoundTripper{
		next:                  next,
		allowlist:             allow,
		allowPorts:            allowPorts,
		requirePQ:             requirePQ,
		denyLoopbackHTTP:      denyLoopbackHTTP,
		cryptoPolicy:          cryptoPolicy,
		tlsConfig:             tlsCfg,
		initErr:               initErr,
		maxBody:               parseMaxBody(firstNonEmptyEnv(zapMaxBodyEnv, ingressZapMaxBodyEnv)),
		dialTimeout:           opts.dialTimeout,
		responseHeaderTimeout: opts.responseHeaderTimeout,
		idleConnTimeout:       opts.idleConnTimeout,
	}
	rt.portsOnce.Do(rt.initPortSets)
	return rt
}

func requirePQFromEnv() bool {
	if parseEnvBool(os.Getenv(ingressAllowPlaintextHTTPEnv)) ||
		parseEnvBool(os.Getenv(edgeAllowPlaintextHTTPEnv)) {
		return false
	}
	for _, key := range []string{ingressRequirePQEnv, hanzoZapRequirePQEnv, edgeRequirePQEnv} {
		if val, ok := parseEnvBoolState(os.Getenv(key)); ok {
			return val
		}
	}
	return true
}

func allowHybridCryptoFromEnv() bool {
	return parseEnvBool(os.Getenv(hanzoAllowHybridCryptoEnv))
}

func allowLegacyCryptoFromEnv() bool {
	return parseEnvBool(os.Getenv(hanzoAllowLegacyCryptoEnv))
}

func denyLoopbackHTTPFromEnv() bool {
	return parseEnvBool(os.Getenv(ingressDenyLoopbackHTTPEnv))
}

func isLoopbackBackendHost(hostport string) bool {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	} else {
		h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	}
	h = strings.TrimSpace(h)
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.IsLoopback()
}

// checkBackendRequirePQ enforces zero-plaintext-HTTP and zero-ZAP-HTTP.
// Legacy ZAP-HTTP/1.0 schemes are rejected unconditionally with
// ErrZapHTTPForbidden. When requirePQ is true (default), only Pure Native
// Binary PQ ZAP schemes (zap*://), PQ HTTP (https:// / wss:// over Strict
// Pure-PQ TLS 1.3), or strictly loopback HTTP (127.0.0.1 / ::1 / localhost,
// unless denyLoopbackHTTP is true) are allowed.
func checkBackendRequirePQ(scheme, host string, requirePQ, denyLoopbackHTTP bool) error {
	normScheme := strings.ToLower(strings.TrimSpace(scheme))
	if IsZapHTTPScheme(normScheme) {
		return fmt.Errorf("%w: scheme=%q host=%q", ErrZapHTTPForbidden, scheme, host)
	}
	if !requirePQ {
		return nil
	}
	if IsZapScheme(normScheme) {
		return nil
	}
	baseScheme := stripZTSchemeToken(normScheme)
	if baseScheme == "https" || baseScheme == "wss" {
		return nil
	}
	if (normScheme == "http" || normScheme == "" || normScheme == "h2c" || normScheme == "ws") &&
		!denyLoopbackHTTP && isLoopbackBackendHost(host) {
		return nil
	}
	return fmt.Errorf("%w: scheme=%q host=%q (use zap:// or PQ https://)", ErrPlaintextHTTPForbidden, scheme, host)
}

func (z *zapBackendRoundTripper) enforceRequirePQ(req *http.Request) error {
	scheme := ""
	if req != nil && req.URL != nil {
		scheme = req.URL.Scheme
	}
	host := ""
	if req != nil {
		host = backendAddr(req)
	}
	if err := checkBackendRequirePQ(scheme, host, z.requirePQ, z.denyLoopbackHTTP); err != nil {
		log.Error().
			Err(err).
			Str("scheme", scheme).
			Str("host", host).
			Bool("deny_loopback_http", z.denyLoopbackHTTP).
			Msg("[ZAP-BACKEND] rejecting disallowed backend request (fail-closed)")
		return err
	}
	return nil
}

func parseEnvBool(raw string) bool {
	val, _ := parseEnvBoolState(raw)
	return val
}

func parseEnvBoolState(raw string) (val bool, set bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
}

// IsZapHTTPScheme reports whether scheme designates the deleted legacy
// ZAP-HTTP/1.0 transport (zap-http, zaphttp, zap+http, including +zt variants).
func IsZapHTTPScheme(scheme string) bool {
	if len(scheme) < 7 || (scheme[0] != 'z' && scheme[0] != 'Z') {
		return false
	}
	base := stripZTSchemeToken(scheme)
	return base == "zap-http" || base == "zaphttp" || base == "zap+http" ||
		base == "zap-http+pq" || base == "zap+http+pq" || base == "zaphttp+pq"
}

// IsZapScheme reports whether scheme designates the Pure Native Binary PQ ZAP
// backend transport (zap, zaps, zap+pq, zap+purepq, zap+tls, zap+native, or
// zap+native+pq, including +zt variants). All of these route exclusively via
// pqNativeZapTransport.
func IsZapScheme(scheme string) bool {
	if len(scheme) < 3 || (scheme[0] != 'z' && scheme[0] != 'Z') {
		return false
	}
	base := stripZTSchemeToken(scheme)
	return strings.EqualFold(base, zapScheme) ||
		strings.EqualFold(base, zapsScheme) ||
		strings.EqualFold(base, zapPQScheme) ||
		strings.EqualFold(base, zapPurePQScheme) ||
		strings.EqualFold(base, zapTLSScheme) ||
		strings.EqualFold(base, zapNativeScheme) ||
		strings.EqualFold(base, zapNativePQScheme)
}

func stripZTSchemeToken(scheme string) string {
	lower := strings.ToLower(strings.TrimSpace(scheme))
	if !strings.Contains(lower, "+zt") && !strings.HasPrefix(lower, "zt+") {
		return lower
	}
	parts := strings.Split(lower, "+")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" && p != "zt" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "+")
}

func ensureDefaultZapPort(hostport string) string {
	h := strings.TrimSpace(hostport)
	if h == "" {
		return ""
	}
	if host, port, err := net.SplitHostPort(h); err == nil {
		if port == "" {
			return net.JoinHostPort(host, defaultZAPPort)
		}
		return h
	}
	return net.JoinHostPort(strings.TrimPrefix(strings.TrimSuffix(h, "]"), "["), defaultZAPPort)
}

func parseZapBackendSpec(raw string) (addr string, isPQ, isPurePQ, isNative bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, false, false
	}
	if normalized := ingressfabric.NormalizeHTTPURL(s); normalized != s {
		s = normalized
	}
	lower := strings.ToLower(s)
	var hostport string
	switch {
	case strings.HasPrefix(lower, zapNativePQScheme+"://"):
		hostport = strings.TrimSuffix(s[len(zapNativePQScheme)+3:], "/")
	case strings.HasPrefix(lower, zapNativeScheme+"://"):
		hostport = strings.TrimSuffix(s[len(zapNativeScheme)+3:], "/")
	case strings.HasPrefix(lower, zapPurePQScheme+"://"):
		hostport = strings.TrimSuffix(s[len(zapPurePQScheme)+3:], "/")
	case strings.HasPrefix(lower, zapPQScheme+"://"):
		hostport = strings.TrimSuffix(s[len(zapPQScheme)+3:], "/")
	case strings.HasPrefix(lower, zapTLSScheme+"://"):
		hostport = strings.TrimSuffix(s[len(zapTLSScheme)+3:], "/")
	case strings.HasPrefix(lower, zapsScheme+"://"):
		hostport = strings.TrimSuffix(s[len(zapsScheme)+3:], "/")
	case strings.HasPrefix(lower, zapScheme+"://"):
		hostport = strings.TrimSuffix(s[len(zapScheme)+3:], "/")
	default:
		hostport = strings.TrimSuffix(s, "/")
	}
	return ensureDefaultZapPort(hostport), true, true, true
}

// isBannedP256Curve reports whether c is NIST P-256 (secp256r1) or a P-256
// hybrid KEM. NIST P-256 is strictly banned unconditionally in all modes.
func isBannedP256Curve(c tls.CurveID) bool {
	return c == tls.CurveP256 || c == tls.SecP256r1MLKEM768
}

// isBannedP256PublicKey reports whether pub uses NIST P-256 (elliptic.P256() /
// ecdh.P256()).
func isBannedP256PublicKey(pub any) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return k != nil && k.Curve == elliptic.P256()
	case *ecdh.PublicKey:
		return k != nil && k.Curve() == ecdh.P256()
	default:
		return false
	}
}

func checkCertNoP256(cert *x509.Certificate, label string) error {
	if cert == nil {
		return nil
	}
	if isBannedP256PublicKey(cert.PublicKey) {
		return fmt.Errorf("%w: %s uses NIST P-256 (elliptic.P256())", ErrP256Forbidden, label)
	}
	return nil
}

func checkRawCertChainNoP256(chain [][]byte, label string) error {
	for i, der := range chain {
		parsed, err := x509.ParseCertificate(der)
		if err != nil {
			return fmt.Errorf("%w: parse %s[%d]: %v", ErrP256Forbidden, label, i, err)
		}
		if err := checkCertNoP256(parsed, fmt.Sprintf("%s[%d]", label, i)); err != nil {
			return err
		}
	}
	return nil
}

func checkTLSCertNoP256(cert *tls.Certificate, label string) error {
	if cert == nil {
		return nil
	}
	if len(cert.Certificate) > 0 {
		return checkRawCertChainNoP256(cert.Certificate, label)
	}
	if cert.Leaf != nil {
		return checkCertNoP256(cert.Leaf, label)
	}
	return nil
}

func checkTLSStateNoP256(st *tls.ConnectionState) error {
	if st == nil {
		return nil
	}
	if isBannedP256Curve(st.CurveID) {
		return fmt.Errorf("%w: negotiated curve %v", ErrP256Forbidden, st.CurveID)
	}
	for i, cert := range st.PeerCertificates {
		if err := checkCertNoP256(cert, fmt.Sprintf("peer certificate[%d]", i)); err != nil {
			return err
		}
	}
	for ci, chain := range st.VerifiedChains {
		for i, cert := range chain {
			if err := checkCertNoP256(cert, fmt.Sprintf("verified chain[%d][%d]", ci, i)); err != nil {
				return err
			}
		}
	}
	if len(st.LocalCertificate) > 0 {
		if err := checkRawCertChainNoP256(st.LocalCertificate, "local certificate"); err != nil {
			return err
		}
	}
	return nil
}

func verifyZapTLSState(st *tls.ConnectionState, pol zapCryptoPolicy) error {
	if st == nil {
		return fmt.Errorf("%w: missing TLS connection state", zaptransport.ErrPurePQRequired)
	}
	if err := checkTLSStateNoP256(st); err != nil {
		if pol.isStrictPurePQ() {
			return fmt.Errorf("%w: %w", zaptransport.ErrPurePQRequired, err)
		}
		return err
	}
	if pol.isStrictPurePQ() {
		return zaptransport.VerifyPurePQTLSState(st)
	}
	if st.Version != tls.VersionTLS13 {
		return fmt.Errorf("%w: negotiated TLS version 0x%04x, want TLS 1.3", zaptransport.ErrPQRequired, st.Version)
	}
	if pol.allowLegacy {
		switch st.CurveID {
		case tls.MLKEM1024, tls.X25519MLKEM768, tls.X25519, tls.CurveP384:
			return nil
		default:
			return fmt.Errorf("%w: negotiated curve %v not allowed (P-256 strictly banned)", zaptransport.ErrPQRequired, st.CurveID)
		}
	}
	// Hybrid opt-in: MLKEM1024 or X25519MLKEM768 only (zero classical, zero P-256).
	return zaptransport.VerifyPQTLSState(st)
}

func zapCurvePreferencesForPolicy(pol zapCryptoPolicy) []tls.CurveID {
	switch {
	case pol.allowLegacy:
		// Explicit legacy opt-in: still strictly excludes CurveP256 and SecP256r1MLKEM768.
		return []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768, tls.X25519, tls.CurveP384}
	case pol.allowHybrid:
		return []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}
	default:
		return []tls.CurveID{tls.MLKEM1024}
	}
}

func zapTLSConfigForPolicy(base *tls.Config, pol zapCryptoPolicy) *tls.Config {
	if pol.isStrictPurePQ() {
		c := zaptransport.PurePQTLSConfig(base)
		prevVerify := c.VerifyConnection
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			if err := checkTLSStateNoP256(&cs); err != nil {
				return fmt.Errorf("%w: %w", zaptransport.ErrPurePQRequired, err)
			}
			if prevVerify != nil {
				return prevVerify(cs)
			}
			return nil
		}
		return c
	}

	c := base.Clone()
	if c == nil {
		c = &tls.Config{}
	}
	c.MinVersion = tls.VersionTLS13
	c.MaxVersion = tls.VersionTLS13
	c.CurvePreferences = zapCurvePreferencesForPolicy(pol)

	certErr := validateZapCertsForPolicy(c, pol)
	if certErr != nil {
		if c.GetCertificate == nil {
			c.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
				return nil, certErr
			}
		}
		if c.GetClientCertificate == nil {
			c.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return nil, certErr
			}
		}
	}
	if prevGetCert := c.GetCertificate; prevGetCert != nil && certErr == nil {
		c.GetCertificate = func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := prevGetCert(chi)
			if err != nil || cert == nil {
				return cert, err
			}
			if err := checkTLSCertNoP256(cert, "server certificate"); err != nil {
				return nil, err
			}
			return cert, nil
		}
	}
	if prevGetClientCert := c.GetClientCertificate; prevGetClientCert != nil && certErr == nil {
		c.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			cert, err := prevGetClientCert(cri)
			if err != nil || cert == nil {
				return cert, err
			}
			if err := checkTLSCertNoP256(cert, "client certificate"); err != nil {
				return nil, err
			}
			return cert, nil
		}
	}

	prevVerify := c.VerifyConnection
	c.VerifyConnection = func(cs tls.ConnectionState) error {
		if certErr != nil {
			return certErr
		}
		if err := verifyZapTLSState(&cs, pol); err != nil {
			return err
		}
		if prevVerify != nil {
			return prevVerify(cs)
		}
		return nil
	}
	if prevGetCfg := c.GetConfigForClient; prevGetCfg != nil {
		c.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			sub, err := prevGetCfg(chi)
			if err != nil || sub == nil {
				return sub, err
			}
			return zapTLSConfigForPolicy(sub, pol), nil
		}
	}
	return c
}

func validateZapPurePQCerts(cfg *tls.Config) error {
	return validateZapCertsForPolicy(cfg, zapCryptoPolicy{})
}

func validateZapCertsForPolicy(cfg *tls.Config, pol zapCryptoPolicy) error {
	if cfg == nil {
		return nil
	}
	for ci, cert := range cfg.Certificates {
		if len(cert.Certificate) == 0 {
			if pol.isStrictPurePQ() {
				return fmt.Errorf("%w: zap-backend certificate[%d] has empty chain", zaptransport.ErrPurePQRequired, ci)
			}
			continue
		}
		for i, der := range cert.Certificate {
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return fmt.Errorf("%w: zap-backend parse certificate[%d][%d]: %v", zaptransport.ErrPurePQRequired, ci, i, err)
			}
			if err := checkCertNoP256(parsed, fmt.Sprintf("zap-backend certificate[%d][%d]", ci, i)); err != nil {
				if pol.isStrictPurePQ() {
					return fmt.Errorf("%w: %w", zaptransport.ErrPurePQRequired, err)
				}
				return err
			}
			if pol.isStrictPurePQ() && !zaptransport.IsPQCert(parsed) {
				return fmt.Errorf("%w: zap-backend certificate[%d][%d] uses %v/%v, want FIPS 204 ML-DSA",
					zaptransport.ErrPurePQRequired, ci, i, parsed.PublicKeyAlgorithm, parsed.SignatureAlgorithm)
			}
		}
	}
	return nil
}

func validateZapPurePQCA(ca string) error {
	return validateZapCAForPolicy(ca, zapCryptoPolicy{})
}

func validateZapCAForPolicy(ca string, pol zapCryptoPolicy) error {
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
		if err := checkCertNoP256(parsed, fmt.Sprintf("zap-backend CA cert[%d]", found)); err != nil {
			if pol.isStrictPurePQ() {
				return fmt.Errorf("%w: %w", zaptransport.ErrPurePQRequired, err)
			}
			return err
		}
		if pol.isStrictPurePQ() && !zaptransport.IsPQCert(parsed) {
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

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func loadZapPurePQTLSConfig(fallback *tls.Config) (*tls.Config, error) {
	return loadZapTLSConfigForPolicy(fallback, zapCryptoPolicy{})
}

func loadZapTLSConfigForPolicy(fallback *tls.Config, pol zapCryptoPolicy) (*tls.Config, error) {
	ca := firstNonEmptyEnv(zapTLSCAEnv, ingressZAPTLSCAEnv, hanzoZAPTLSCAEnv)
	cert := firstNonEmptyEnv(zapTLSCertEnv, ingressZAPTLSCertEnv, hanzoZAPTLSCertEnv)
	key := firstNonEmptyEnv(zapTLSKeyEnv, ingressZAPTLSKeyEnv, hanzoZAPTLSKeyEnv)
	serverName := firstNonEmptyEnv(zapTLSServerNameEnv, ingressZAPTLSServerNameEnv, hanzoZAPTLSServerNameEnv)
	insecure := parseEnvBool(firstNonEmptyEnv(zapTLSInsecureEnv, ingressZAPTLSInsecureEnv))

	if ca == "" && cert == "" && key == "" {
		if dir := firstNonEmptyEnv(zapTLSDirEnv, ingressZAPTLSDirEnv, hanzoPQTLSDIR); dir != "" {
			ca = filepath.Join(dir, "ca.crt")
			cert = filepath.Join(dir, "tls.crt")
			key = filepath.Join(dir, "tls.key")
		} else if fallback == nil && pqBundlePresent(defaultPQTLSDIR) {
			ca = filepath.Join(defaultPQTLSDIR, "ca.crt")
			cert = filepath.Join(defaultPQTLSDIR, "tls.crt")
			key = filepath.Join(defaultPQTLSDIR, "tls.key")
		}
	}

	if ca == "" && cert == "" && key == "" && serverName == "" && !insecure {
		if fallback == nil {
			return nil, nil
		}
		if err := validateZapCertsForPolicy(fallback, pol); err != nil {
			return nil, err
		}
		return zapTLSConfigForPolicy(fallback, pol), nil
	}
	if (cert == "") != (key == "") {
		return nil, errors.New("zap-backend: ZAP_TLS_CERT and ZAP_TLS_KEY must both be set")
	}

	clientTLS := &types.ClientTLS{
		CA:                 ca,
		Cert:               cert,
		Key:                key,
		InsecureSkipVerify: insecure,
	}
	base, err := clientTLS.CreateTLSConfig(context.Background())
	if err != nil {
		return nil, fmt.Errorf("zap-backend: load TLS config: %w", err)
	}
	if base == nil {
		base = &tls.Config{}
	}
	base.ServerName = serverName

	if err := validateZapCertsForPolicy(base, pol); err != nil {
		return nil, err
	}
	if err := validateZapCAForPolicy(ca, pol); err != nil {
		return nil, err
	}
	return zapTLSConfigForPolicy(base, pol), nil
}

func pqBundlePresent(dir string) bool {
	for _, name := range []string{"ca.crt", "tls.crt", "tls.key"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			return false
		}
	}
	return true
}

func loadZapTLSConfigFromEnv() (*tls.Config, error) {
	return loadZapPurePQTLSConfig(nil)
}

func parseZapDurationEnv(key string, fallback time.Duration) time.Duration {
	if raw := strings.TrimSpace(os.Getenv(key)); raw != "" {
		if d, err := time.ParseDuration(raw); err == nil && d > 0 {
			return d
		}
	}
	return fallback
}

func zapReadTimeoutFromEnv() time.Duration {
	return parseZapDurationEnv(ingressZapReadTimeoutEnv, defaultZapReadTimeout)
}

func zapWriteTimeoutFromEnv() time.Duration {
	return parseZapDurationEnv(ingressZapWriteTimeoutEnv, defaultZapWriteTimeout)
}

// zapTimeoutError wraps a ZAP backend read timeout and implements net.Error so
// httputil.ComputeStatusCode maps it cleanly to HTTP 504 Gateway Timeout
// rather than HTTP 500 Internal Server Error.
type zapTimeoutError struct {
	err error
}

var _ net.Error = (*zapTimeoutError)(nil)

func (e *zapTimeoutError) Error() string {
	if e == nil || e.err == nil {
		return "zap-backend: read timeout"
	}
	return e.err.Error()
}

func (e *zapTimeoutError) Unwrap() error   { return e.err }
func (e *zapTimeoutError) Timeout() bool   { return true }
func (e *zapTimeoutError) Temporary() bool { return true }

func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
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

// RoundTrip dispatches every ZAP scheme (zap://, zap+pq://, zap+purepq://,
// zap+native://, zap+native+pq://) and every allowlisted ZAP backend
// exclusively to pqNativeZapTransport (zero-copy binary OpRequest 0x82 /
// OpResponse 0x83 / StreamFrame 0x84 over Strict Pure-PQ mTLS 1.3).
// Legacy ZAP-HTTP/1.0 schemes are rejected fail-closed unconditionally.
// Non-ZAP requests enforce requirePQ (permitting PQ HTTP https:// and loopback
// HTTP while rejecting non-loopback plaintext http:// fail-closed) before
// delegating to the wrapped transport.
func (z *zapBackendRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	scheme := ""
	if req != nil && req.URL != nil {
		scheme = req.URL.Scheme
	}
	// Legacy ZAP-HTTP/1.0 is deleted and strictly forbidden unconditionally.
	if IsZapHTTPScheme(scheme) {
		return nil, fmt.Errorf("%w: scheme=%q host=%q", ErrZapHTTPForbidden, scheme, backendAddr(req))
	}
	// Preserve WebSockets and HTTP protocol upgrades verbatim via the wrapped
	// transport so raw connection hijacking works uninterrupted, while still
	// enforcing zero-plaintext-HTTP when requirePQ is enabled.
	if isUpgradeRequest(req) {
		if err := z.enforceRequirePQ(req); err != nil {
			return nil, err
		}
		return z.next.RoundTrip(req)
	}
	// Fast path: non-ZAP request with empty allowlist passes straight through
	// unless requirePQ rejects plaintext HTTP.
	if !IsZapScheme(scheme) && len(z.allowlist) == 0 {
		if err := z.enforceRequirePQ(req); err != nil {
			return nil, err
		}
		return z.next.RoundTrip(req)
	}

	addr := backendAddr(req)
	if IsZapScheme(scheme) {
		if z.initErr != nil {
			return nil, z.initErr
		}
		return z.nativeTransportFor(addr).RoundTrip(req)
	}
	if _, ok := z.allowlist[addr]; ok {
		if z.initErr != nil {
			return nil, z.initErr
		}
		return z.nativeTransportFor(addr).RoundTrip(req)
	}
	if z.matchPort(addr) {
		if z.initErr != nil {
			return nil, z.initErr
		}
		return z.nativeTransportFor(addr).RoundTrip(req)
	}
	if err := z.enforceRequirePQ(req); err != nil {
		return nil, err
	}
	return z.next.RoundTrip(req)
}

// CloseIdleConnections closes all idle pooled native Pure-PQ ZAP connections
// and delegates to next if supported.
func (z *zapBackendRoundTripper) CloseIdleConnections() {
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
	z.portsOnce.Do(z.initPortSets)
	_, match := z.allowPorts[port]
	return match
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

// nativeTransportFor returns a per-addr Pure Native Binary PQ ZAP transport.
func (z *zapBackendRoundTripper) nativeTransportFor(addr string) *pqNativeZapTransport {
	if v, ok := z.nativeClients.Load(addr); ok {
		return v.(*pqNativeZapTransport)
	}
	t := newPQNativeZapTransportWithPolicy(addr, z.tlsConfig, z.maxBody, z.cryptoPolicy)
	// Honor configured serversTransport.forwardingTimeouts.dialTimeout (capped
	// by defaultZapDialTimeout so a huge HTTP timeout cannot disable the native
	// upper bound). Also raise probeTimeout to at least dialTimeout (capped by
	// defaultZapDialTimeout) so short probes do not chop an explicitly configured
	// dialTimeout (e.g. 5s on dds-fabric) during cross-node PQ handshakes.
	if z.dialTimeout > 0 {
		if z.dialTimeout < t.dialTimeout {
			t.dialTimeout = z.dialTimeout
		}
		if z.dialTimeout > t.probeTimeout {
			if z.dialTimeout < defaultZapDialTimeout {
				t.probeTimeout = z.dialTimeout
			} else {
				t.probeTimeout = defaultZapDialTimeout
			}
		}
	}
	if z.responseHeaderTimeout > 0 {
		t.readTimeout = z.responseHeaderTimeout
	}
	if z.idleConnTimeout > 0 {
		t.idleConnTimeout = z.idleConnTimeout
	}
	actual, _ := z.nativeClients.LoadOrStore(addr, t)
	return actual.(*pqNativeZapTransport)
}

func tuneZapTCP(nc net.Conn) {
	tc, ok := nc.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(zapTCPKeepAlivePeriod)
	_ = tc.SetReadBuffer(zapTCPBufBytes)
	_ = tc.SetWriteBuffer(zapTCPBufBytes)
}

// zapFabricReuseTTL optionally overrides defaultZapFabricReuseTTL in tests;
// zero means defaultZapFabricReuseTTL.
var zapFabricReuseTTL atomic.Int64

func currentZapFabricReuseTTL() time.Duration {
	if d := time.Duration(zapFabricReuseTTL.Load()); d > 0 {
		return d
	}
	return defaultZapFabricReuseTTL
}

// A fabric dial pins one endpoint even after it leaves the ready set.
// Keep pooled *.zt connections alive for defaultZapFabricReuseTTL (5m) to
// avoid forced ZT circuit + ML-KEM-1024/ML-DSA-65 re-handshakes while still
// bounding stale endpoint lifetime. This is an admission deadline measured
// from dial start, never a deadline on an active response. Ordinary direct
// backends keep their existing unbounded policy.
func zapReuseUntil(addr string) time.Time {
	if ingressfabric.IsTarget(addr) {
		return time.Now().Add(currentZapFabricReuseTTL())
	}
	return time.Time{}
}

func zapExpired(until time.Time) bool {
	return !until.IsZero() && !time.Now().Before(until)
}

// An interrupted exchange owns this connection exclusively. A TLS Close
// sends close_notify with its own five-second deadline, even after the
// request deadline. Discard the failed socket directly and never pool it.
func abortZapConn(c net.Conn) {
	if tc, ok := c.(*tls.Conn); ok {
		c = tc.NetConn()
	}
	_ = c.Close()
}

// Limit the full exchange for cheap probes only. Inference and SSE keep their
// existing first-token and inter-frame budgets.
func zapShortProbe(req *http.Request) bool {
	if (req.Method != http.MethodGet && req.Method != http.MethodHead) || (req.Body != nil && req.Body != http.NoBody) {
		return false
	}
	switch req.URL.Path {
	case "/readyz", "/livez", "/health", "/healthz", "/v1/health", "/v1/version",
		"/.well-known/jwks.json", "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server",
		"/v1/iam/health", "/v1/iam/auth/application",
		"/v1/iam/.well-known/jwks", "/v1/iam/.well-known/jwks.json", "/v1/iam/.well-known/openid-configuration":
		return true
	}
	return false
}

// Ownership of the probe budget follows the response. A deferred cancel in
// RoundTrip would abort a valid streaming response on return. Keep the body's
// stop hook so that EOF or Close retires the timer promptly.
func zapProbeRoundTrip(req *http.Request, budget time.Duration, dispatch func(context.Context, *http.Request) (*http.Response, error)) (*http.Response, error) {
	ctx := req.Context()
	if budget <= 0 || !zapShortProbe(req) {
		return dispatch(ctx, req)
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	resp, err := dispatch(ctx, req)
	if err != nil || resp == nil {
		cancel()
		return resp, err
	}
	if body, ok := resp.Body.(*pqNativeStreamBody); ok && body.stop != nil {
		prevStop := body.stop
		body.stop = func() bool {
			stopped := prevStop()
			cancel()
			return stopped
		}
		return resp, nil
	}
	cancel()
	return resp, nil
}

func httpStatusLine(status int, reason string) string {
	if reason == "" || reason == http.StatusText(status) {
		switch status {
		case http.StatusOK:
			return "200 OK"
		case http.StatusCreated:
			return "201 Created"
		case http.StatusAccepted:
			return "202 Accepted"
		case http.StatusNoContent:
			return "204 No Content"
		case http.StatusMovedPermanently:
			return "301 Moved Permanently"
		case http.StatusFound:
			return "302 Found"
		case http.StatusNotModified:
			return "304 Not Modified"
		case http.StatusBadRequest:
			return "400 Bad Request"
		case http.StatusUnauthorized:
			return "401 Unauthorized"
		case http.StatusForbidden:
			return "403 Forbidden"
		case http.StatusNotFound:
			return "404 Not Found"
		case http.StatusTooManyRequests:
			return "429 Too Many Requests"
		case http.StatusInternalServerError:
			return "500 Internal Server Error"
		case http.StatusBadGateway:
			return "502 Bad Gateway"
		case http.StatusServiceUnavailable:
			return "503 Service Unavailable"
		case http.StatusGatewayTimeout:
			return "504 Gateway Timeout"
		}
		if reason == "" {
			reason = http.StatusText(status)
		}
	}
	return strconv.Itoa(status) + " " + reason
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
	if n > maxNativeZapFrameSize {
		return buf, fmt.Errorf("zap-backend: frame size %d exceeds maxNativeZapFrameSize=%d", n, maxNativeZapFrameSize)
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
	if req == nil {
		return ""
	}
	if req.URL != nil && req.URL.Host != "" {
		isZap := IsZapScheme(req.URL.Scheme)
		if req.URL.Scheme != "" && strings.Contains(strings.ToLower(req.URL.Scheme), "zt") {
			if svc, ok := ingressfabric.ServiceName(req.URL.String()); ok {
				if port := req.URL.Port(); port != "" {
					return net.JoinHostPort(svc+".zt", port)
				}
				if isZap {
					return net.JoinHostPort(svc+".zt", defaultZAPPort)
				}
				return svc + ".zt"
			}
		}
		if isZap {
			return ensureDefaultZapPort(req.URL.Host)
		}
		return req.URL.Host
	}
	return req.Host
}

// readBoundedBody reads at most maxBody bytes from rc (always closing rc),
// rejecting bodies exceeding maxBody. When contentLength is known and within
// cap, it allocates the exact buffer once instead of io.ReadAll's doubling loop.
func readBoundedBody(rc io.ReadCloser, contentLength, maxBody int64, prefix string) ([]byte, error) {
	if contentLength > maxBody {
		_ = rc.Close()
		return nil, fmt.Errorf("%s: request body exceeds %d-byte cap", prefix, maxBody)
	}
	if contentLength > 0 {
		buf := make([]byte, contentLength+1)
		n, err := io.ReadFull(rc, buf)
		_ = rc.Close()
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, err
		}
		if int64(n) > maxBody {
			return nil, fmt.Errorf("%s: request body exceeds %d-byte cap", prefix, maxBody)
		}
		return buf[:n], nil
	}
	body, err := io.ReadAll(io.LimitReader(rc, maxBody+1))
	_ = rc.Close()
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBody {
		return nil, fmt.Errorf("%s: request body exceeds %d-byte cap", prefix, maxBody)
	}
	return body, nil
}
