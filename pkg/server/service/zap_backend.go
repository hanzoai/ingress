// Package service: zap_backend wires an unconditional Pure-PQ mTLS 1.3 ZAP
// transport for internal Hanzo backends (e.g. hanzo-cloud:9653).
//
// Activation:
//  1. First-class backend URL scheme in route configs:
//     url: "zap+pq://cloud.hanzo.svc.cluster.local:9653"
//     url: "zap://cloud.hanzo.svc.cluster.local:9653"
//  2. Legacy host:port allowlist via env var INGRESS_ZAP_BACKENDS:
//     INGRESS_ZAP_BACKENDS=cloud.hanzo.svc.cluster.local:9653
//
// All ZAP backends dial unconditionally over Pure-PQ mTLS 1.3 (FIPS 203
// ML-KEM-1024 + FIPS 204 ML-DSA certificates) using zap-proto.io/go/transport
// striped multiplexing on ALPN "zap-stream/1". Classical TLS, hybrid
// X25519MLKEM768, non-ML-DSA certificates, and plaintext are rejected
// fail-closed. External (client-facing) HTTPS/TLS 1.3 is unaffected.
package service

import (
	"bufio"
	"bytes"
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
	"net/http/httptrace"
	"net/netip"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/valyala/fasthttp"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	"hanzo.ai/ingress/pkg/types"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

// zapHTTPProto is the fallback protocol label used when a decoded frame
// carries none. It matches zap-proto.io/http's own defaultProto so
// the reconstructed *http.Response is byte-for-byte what the previous
// net/http ZAP-HTTP codec produced.
const zapHTTPProto = "ZAP-HTTP/1.0"

// zapBackendEnv is the env var that lists ZAP backend host:port (or
// zap+pq://host:port) targets, comma-separated.
const zapBackendEnv = "INGRESS_ZAP_BACKENDS"

// zapMaxBodyEnv overrides the per-request body cap (bytes) the ZAP-HTTP codec
// buffers. Defaults to defaultMaxZapBodyBytes.
const zapMaxBodyEnv = "INGRESS_ZAP_MAX_BODY_BYTES"

const (
	zapProtocolEnv      = "INGRESS_ZAP_PROTOCOL"
	zapTLSCAEnv         = "INGRESS_ZAP_TLS_CA"
	zapTLSCertEnv       = "INGRESS_ZAP_TLS_CERT"
	zapTLSKeyEnv        = "INGRESS_ZAP_TLS_KEY"
	zapTLSServerNameEnv = "INGRESS_ZAP_TLS_SERVER_NAME"
	zapTLSInsecureEnv   = "INGRESS_ZAP_TLS_INSECURE_SKIP_VERIFY"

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

// ErrPlaintextHTTPForbidden is returned fail-closed when Strict Pure-PQ
// transport enforcement is active (the default) and a request attempts to dial
// a non-loopback plaintext HTTP backend. Explicit opt-in via
// INGRESS_ALLOW_PLAINTEXT_HTTP=true, EDGE_ALLOW_PLAINTEXT_HTTP=true, or
// INGRESS_REQUIRE_PQ=false / HANZO_ZAP_REQUIRE_PQ=false / EDGE_REQUIRE_PQ=false
// is required to permit non-loopback plaintext HTTP.
var ErrPlaintextHTTPForbidden = errors.New("zap-backend: plaintext HTTP backend forbidden when PQ transport is required")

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

// zapBackendRoundTripper routes requests to Pure-PQ mTLS 1.3 ZAP when the
// request uses a zap:// or zap+pq:// scheme (or matches INGRESS_ZAP_BACKENDS);
// everything else is delegated unchanged to the wrapped RoundTripper (or
// rejected fail-closed when requirePQ is enabled — the default — and the
// backend uses non-loopback plaintext HTTP).
type zapBackendRoundTripper struct {
	next             http.RoundTripper
	allowlist        map[string]struct{}
	allowPorts       map[string]struct{}
	nativeAllow      map[string]struct{} // host:port entries speaking zero-JSON native ZAP (zap+native:// / zap+native+pq://)
	nativePorts      map[string]struct{}
	portsOnce        sync.Once
	nativeDefault    bool            // INGRESS_ZAP_PROTOCOL=native routes all allowlisted backends via zero-JSON native ZAP
	requirePQ        bool            // Default true; opt out via INGRESS_ALLOW_PLAINTEXT_HTTP / EDGE_ALLOW_PLAINTEXT_HTTP / *_REQUIRE_PQ=false
	denyLoopbackHTTP bool            // INGRESS_DENY_LOOPBACK_HTTP
	cryptoPolicy     zapCryptoPolicy // Default strict Pure-PQ; opt in via HANZO_ALLOW_HYBRID_CRYPTO / HANZO_ALLOW_LEGACY_CRYPTO
	tlsConfig        *tls.Config     // Hardened TLS 1.3 config (Pure-PQ by default; P-256 always banned)
	initErr          error           // fail-closed error if TLS config parsing/validation failed (applies only to ZAP requests)
	maxBody          int64
	streamClients    sync.Map // host:port -> *zapStreamTransport (Pure-PQ mTLS 1.3 ALPN "zap-stream/1" striped mux)
	nativeClients    sync.Map // host:port -> *pqNativeZapTransport (zero-JSON native Pure-PQ ZAP)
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
	if z.nativePorts == nil && len(z.nativeAllow) > 0 {
		ports := make(map[string]struct{}, len(z.nativeAllow))
		for entry := range z.nativeAllow {
			if _, p, ok := splitHostPort(entry); ok && p != "" {
				ports[p] = struct{}{}
			}
		}
		z.nativePorts = ports
	}
}

// newZapBackendRoundTripper wraps next so zap:// / zap+pq:// backend URLs and
// INGRESS_ZAP_BACKENDS entries unconditionally dial over Pure-PQ mTLS 1.3 ZAP.
// Non-ZAP requests (http://, https://) pass straight through to next unless
// INGRESS_REQUIRE_PQ / HANZO_ZAP_REQUIRE_PQ / EDGE_REQUIRE_PQ is enabled, in
// which case plaintext HTTP requests to non-loopback backends (and loopback
// backends if INGRESS_DENY_LOOPBACK_HTTP=true) are rejected fail-closed.
func newZapBackendRoundTripper(next http.RoundTripper, baseTLS ...*tls.Config) http.RoundTripper {
	entries := parseZapBackendList(os.Getenv(zapBackendEnv))
	var allow map[string]struct{}
	var allowPorts map[string]struct{}
	var nativeAllow map[string]struct{}
	var nativePorts map[string]struct{}
	if len(entries) > 0 {
		allow = make(map[string]struct{}, len(entries))
		allowPorts = make(map[string]struct{}, len(entries))
		nativeAllow = make(map[string]struct{})
		nativePorts = make(map[string]struct{})
		for _, raw := range entries {
			addr, _, _, isNative := parseZapBackendSpec(raw)
			if addr == "" {
				continue
			}
			allow[addr] = struct{}{}
			if _, p, ok := splitHostPort(addr); ok && p != "" {
				allowPorts[p] = struct{}{}
			}
			if isNative {
				nativeAllow[addr] = struct{}{}
				if _, p, ok := splitHostPort(addr); ok && p != "" {
					nativePorts[p] = struct{}{}
				}
			}
		}
	}

	nativeDefault := strings.EqualFold(strings.TrimSpace(os.Getenv(zapProtocolEnv)), "native")
	requirePQ := requirePQFromEnv()
	denyLoopbackHTTP := denyLoopbackHTTPFromEnv()
	cryptoPolicy := zapCryptoPolicyFromEnv()
	if requirePQ {
		log.Info().
			Bool("deny_loopback_http", denyLoopbackHTTP).
			Bool("allow_hybrid_crypto", cryptoPolicy.allowHybrid).
			Bool("allow_legacy_crypto", cryptoPolicy.allowLegacy).
			Msg("[ZAP-BACKEND] zero-plaintext-HTTP enforcement active (require_pq=true)")
	}
	var base *tls.Config
	if len(baseTLS) > 0 {
		base = baseTLS[0]
	}
	tlsCfg, initErr := loadZapTLSConfigForPolicy(base, cryptoPolicy)
	if initErr != nil && len(allow) > 0 {
		log.Error().Err(initErr).Msg("[ZAP-BACKEND] failed to load PQ TLS config (failing closed for ZAP backends)")
	}

	rt := &zapBackendRoundTripper{
		next:             next,
		allowlist:        allow,
		allowPorts:       allowPorts,
		nativeAllow:      nativeAllow,
		nativePorts:      nativePorts,
		nativeDefault:    nativeDefault,
		requirePQ:        requirePQ,
		denyLoopbackHTTP: denyLoopbackHTTP,
		cryptoPolicy:     cryptoPolicy,
		tlsConfig:        tlsCfg,
		initErr:          initErr,
		maxBody:          parseMaxBody(os.Getenv(zapMaxBodyEnv)),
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

// checkBackendRequirePQ enforces zero-plaintext-HTTP when requirePQ is true.
// Only ZAP Pure-PQ schemes, HTTPS/WSS (strict PQ TLS 1.3), or strictly loopback
// HTTP (127.0.0.1 / ::1 / localhost, unless denyLoopbackHTTP is true) are allowed.
func checkBackendRequirePQ(scheme, host string, requirePQ, denyLoopbackHTTP bool) error {
	if !requirePQ {
		return nil
	}
	normScheme := strings.ToLower(strings.TrimSpace(scheme))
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
	return fmt.Errorf("%w: scheme=%q host=%q (use zap+pq:// or https://)", ErrPlaintextHTTPForbidden, scheme, host)
}

func (z *zapBackendRoundTripper) enforceRequirePQ(req *http.Request) error {
	if !z.requirePQ {
		return nil
	}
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
			Msg("[ZAP-BACKEND] rejecting plaintext backend request (fail-closed)")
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

// IsZapScheme reports whether scheme designates a ZAP backend transport
// (zap, zap+pq, zap+purepq, zap+tls, zap+native, or zap+native+pq).
func IsZapScheme(scheme string) bool {
	if len(scheme) < 3 || (scheme[0] != 'z' && scheme[0] != 'Z') {
		return false
	}
	return isZapStreamScheme(scheme) || isZapNativeScheme(scheme)
}

func isZapStreamScheme(scheme string) bool {
	if len(scheme) < 3 || (scheme[0] != 'z' && scheme[0] != 'Z') {
		return false
	}
	base := stripZTSchemeToken(scheme)
	return strings.EqualFold(base, zapScheme) ||
		strings.EqualFold(base, zapsScheme) ||
		strings.EqualFold(base, zapPQScheme) ||
		strings.EqualFold(base, zapPurePQScheme) ||
		strings.EqualFold(base, zapTLSScheme)
}

func isZapNativeScheme(scheme string) bool {
	if len(scheme) < 10 || (scheme[0] != 'z' && scheme[0] != 'Z') {
		return false
	}
	base := stripZTSchemeToken(scheme)
	return strings.EqualFold(base, zapNativeScheme) || strings.EqualFold(base, zapNativePQScheme)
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

func parseZapBackendSpec(raw string) (addr string, isPQ, isPurePQ, isNative bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, false, false
	}
	if normalized := ingressfabric.NormalizeHTTPURL(s); normalized != s {
		s = normalized
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, zapNativePQScheme+"://"):
		return strings.TrimSuffix(s[len(zapNativePQScheme)+3:], "/"), true, true, true
	case strings.HasPrefix(lower, zapNativeScheme+"://"):
		return strings.TrimSuffix(s[len(zapNativeScheme)+3:], "/"), true, true, true
	case strings.HasPrefix(lower, zapPurePQScheme+"://"):
		return strings.TrimSuffix(s[len(zapPurePQScheme)+3:], "/"), true, true, false
	case strings.HasPrefix(lower, zapPQScheme+"://"):
		return strings.TrimSuffix(s[len(zapPQScheme)+3:], "/"), true, true, false
	case strings.HasPrefix(lower, zapTLSScheme+"://"):
		return strings.TrimSuffix(s[len(zapTLSScheme)+3:], "/"), true, true, false
	case strings.HasPrefix(lower, zapsScheme+"://"):
		return strings.TrimSuffix(s[len(zapsScheme)+3:], "/"), true, true, false
	case strings.HasPrefix(lower, zapScheme+"://"):
		return strings.TrimSuffix(s[len(zapScheme)+3:], "/"), true, true, false
	default:
		return s, true, true, false
	}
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
	ca := firstNonEmptyEnv(zapTLSCAEnv, hanzoZAPTLSCAEnv)
	cert := firstNonEmptyEnv(zapTLSCertEnv, hanzoZAPTLSCertEnv)
	key := firstNonEmptyEnv(zapTLSKeyEnv, hanzoZAPTLSKeyEnv)
	serverName := firstNonEmptyEnv(zapTLSServerNameEnv, hanzoZAPTLSServerNameEnv)
	insecure := parseEnvBool(os.Getenv(zapTLSInsecureEnv))

	if ca == "" && cert == "" && key == "" {
		if dir := strings.TrimSpace(os.Getenv(hanzoPQTLSDIR)); dir != "" {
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
		return nil, errors.New("zap-backend: INGRESS_ZAP_TLS_CERT and INGRESS_ZAP_TLS_KEY must both be set")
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

// RoundTrip dispatches to Pure-PQ mTLS 1.3 ZAP when req uses a zap:// /
// zap+pq:// scheme or its destination matches the configured allowlist;
// otherwise it enforces requirePQ (rejecting non-loopback plaintext HTTP
// fail-closed when enabled) before delegating to the wrapped transport.
func (z *zapBackendRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// Preserve WebSockets and HTTP protocol upgrades verbatim via the wrapped
	// transport so raw connection hijacking works uninterrupted, while still
	// enforcing zero-plaintext-HTTP when requirePQ is enabled.
	if isUpgradeRequest(req) {
		if err := z.enforceRequirePQ(req); err != nil {
			return nil, err
		}
		return z.next.RoundTrip(req)
	}
	scheme := ""
	if req.URL != nil {
		scheme = req.URL.Scheme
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
	if isZapNativeScheme(scheme) {
		if z.initErr != nil {
			return nil, z.initErr
		}
		return z.nativeTransportFor(addr).RoundTrip(req)
	}
	if isZapStreamScheme(scheme) {
		if z.initErr != nil {
			return nil, z.initErr
		}
		return z.streamTransportFor(addr).RoundTrip(req)
	}
	if _, ok := z.allowlist[addr]; ok {
		if z.initErr != nil {
			return nil, z.initErr
		}
		if z.useNativeForExact(addr) {
			return z.nativeTransportFor(addr).RoundTrip(req)
		}
		return z.streamTransportFor(addr).RoundTrip(req)
	}
	if z.matchPort(addr) {
		if z.initErr != nil {
			return nil, z.initErr
		}
		if z.useNativeForPort(addr) {
			return z.nativeTransportFor(addr).RoundTrip(req)
		}
		return z.streamTransportFor(addr).RoundTrip(req)
	}
	if err := z.enforceRequirePQ(req); err != nil {
		return nil, err
	}
	return z.next.RoundTrip(req)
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
	z.portsOnce.Do(z.initPortSets)
	_, match := z.nativePorts[port]
	return match
}

// CloseIdleConnections closes all idle pooled ZAP connections across
// striped zap-stream/1 and native Pure-PQ transports and delegates to next if supported.
func (z *zapBackendRoundTripper) CloseIdleConnections() {
	z.streamClients.Range(func(_, v any) bool {
		if t, ok := v.(*zapStreamTransport); ok {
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

// streamTransportFor returns a per-addr Pure-PQ mTLS 1.3 ALPN "zap-stream/1"
// striped mux transport, lazily created.
func (z *zapBackendRoundTripper) streamTransportFor(addr string) *zapStreamTransport {
	if v, ok := z.streamClients.Load(addr); ok {
		return v.(*zapStreamTransport)
	}
	t := newZapStreamTransportWithPolicy(addr, z.tlsConfig, z.maxBody, z.cryptoPolicy)
	actual, _ := z.streamClients.LoadOrStore(addr, t)
	return actual.(*zapStreamTransport)
}

// nativeTransportFor returns a per-addr zero-JSON native Pure-PQ ZAP transport.
func (z *zapBackendRoundTripper) nativeTransportFor(addr string) *pqNativeZapTransport {
	if v, ok := z.nativeClients.Load(addr); ok {
		return v.(*pqNativeZapTransport)
	}
	t := newPQNativeZapTransportWithPolicy(addr, z.tlsConfig, z.maxBody, z.cryptoPolicy)
	actual, _ := z.nativeClients.LoadOrStore(addr, t)
	return actual.(*pqNativeZapTransport)
}

type pqPooledConn struct {
	reuseUntil time.Time
	c          *tls.Conn
	br         *bufio.Reader
	wbuf       []byte
	rbuf       []byte
}

// A fabric dial pins one endpoint even after it leaves the ready set.
// Leave five seconds of Cloud's 15s preStop for routing convergence.
// This is an admission deadline measured from dial start, never a deadline
// on an active response. Ordinary direct backends keep their existing policy.
func zapReuseUntil(addr string) time.Time {
	if ingressfabric.IsTarget(addr) {
		return time.Now().Add(10 * time.Second)
	}
	return time.Time{}
}

func zapExpired(until time.Time) bool {
	return !until.IsZero() && !time.Now().Before(until)
}

// pqZapTransport speaks length-prefixed zap-proto.io/http frames unconditionally
// over Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA), used as the rolling-upgrade
// path when a verified Pure-PQ backend negotiates empty ALPN instead of
// "zap-stream/1".
type pqZapTransport struct {
	addr         string
	tlsConfig    *tls.Config
	cryptoPolicy zapCryptoPolicy
	dialTimeout  time.Duration
	readTimeout  time.Duration
	writeTimeout time.Duration
	maxIdleConns int
	maxBody      int64

	mu   sync.Mutex
	idle []*pqPooledConn
}

func newPQZapTransport(addr string, base *tls.Config, maxBody int64) *pqZapTransport {
	return newPQZapTransportWithPolicy(addr, base, maxBody, zapCryptoPolicy{})
}

func newPQZapTransportWithPolicy(addr string, base *tls.Config, maxBody int64, pol zapCryptoPolicy) *pqZapTransport {
	if maxBody <= 0 {
		maxBody = defaultMaxZapBodyBytes
	}
	return &pqZapTransport{
		addr:         addr,
		tlsConfig:    zapTLSConfigForPolicy(base, pol),
		cryptoPolicy: pol,
		dialTimeout:  defaultZapDialTimeout,
		readTimeout:  defaultZapReadTimeout,
		writeTimeout: defaultZapWriteTimeout,
		maxIdleConns: defaultZapMaxIdleConns,
		maxBody:      maxBody,
	}
}

func (t *pqZapTransport) acquireConn(ctx context.Context) (*pqPooledConn, error) {
	for {
		t.mu.Lock()
		n := len(t.idle)
		if n == 0 {
			t.mu.Unlock()
			break
		}
		pc := t.idle[n-1]
		t.idle[n-1] = nil
		t.idle = t.idle[:n-1]
		t.mu.Unlock()
		if !zapExpired(pc.reuseUntil) {
			return pc, nil
		}
		abortZapConn(pc.c)
	}

	cfg := zapTLSConfigForPolicy(t.tlsConfig, t.cryptoPolicy)
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		if host, _, err := net.SplitHostPort(t.addr); err == nil && host != "" {
			cfg.ServerName = host
		} else if host := strings.TrimSpace(t.addr); host != "" {
			cfg.ServerName = host
		}
	}

	until := zapReuseUntil(t.addr)
	if !until.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, until)
		defer cancel()
	}
	if t.dialTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.dialTimeout)
		defer cancel()
	}
	raw, err := ingressfabric.DialTCP(ctx, t.dialTimeout, t.addr)
	if err != nil {
		return nil, err
	}
	tuneZapTCP(raw)
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, err
	}
	st := tc.ConnectionState()
	if err := verifyZapTLSState(&st, t.cryptoPolicy); err != nil {
		_ = tc.Close()
		return nil, err
	}
	return &pqPooledConn{
		reuseUntil: until,
		c:          tc,
		br:         bufio.NewReaderSize(tc, zapConnReadBufSize),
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
	if len(t.idle) >= t.maxIdleConns || zapExpired(pc.reuseUntil) {
		t.mu.Unlock()
		_ = pc.c.Close()
		return
	}
	t.idle = append(t.idle, pc)
	t.mu.Unlock()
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
	// The body may have taken longer than the entire drain window.
	// No frame has been written, and freq owns the already-read body.
	if zapExpired(pc.reuseUntil) {
		abortZapConn(pc.c)
		pc, err = t.acquireConn(ctx)
		if err != nil {
			if trace != nil && trace.WroteRequest != nil {
				trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
			}
			return nil, fmt.Errorf("zap-backend: refresh before dispatch: %w", err)
		}
	}
	conn, br := pc.c, pc.br
	stop := context.AfterFunc(ctx, func() { abortZapConn(conn) })
	fail := func(err error) (*http.Response, error) {
		stop()
		abortZapConn(conn)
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
		abortZapConn(conn)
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
			abortZapConn(b.pc.c)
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
		abortZapConn(b.pc.c)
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

// canonicalHeaderKeyBytes maps common response header names to static canonical
// string literals without allocating string(b) + CanonicalMIMEHeaderKey on the
// hot path.
func canonicalHeaderKeyBytes(b []byte) string {
	switch len(b) {
	case 4:
		if equalFoldASCIIBytes(b, "Date") {
			return "Date"
		}
		if equalFoldASCIIBytes(b, "Etag") {
			return "Etag"
		}
		if equalFoldASCIIBytes(b, "Vary") {
			return "Vary"
		}
	case 6:
		if equalFoldASCIIBytes(b, "Server") {
			return "Server"
		}
	case 7:
		if equalFoldASCIIBytes(b, "Trailer") {
			return "Trailer"
		}
	case 8:
		if equalFoldASCIIBytes(b, "Location") {
			return "Location"
		}
	case 9:
		if equalFoldASCIIBytes(b, "X-Backend") {
			return "X-Backend"
		}
	case 10:
		if equalFoldASCIIBytes(b, "Set-Cookie") {
			return "Set-Cookie"
		}
		if equalFoldASCIIBytes(b, "Connection") {
			return "Connection"
		}
		if equalFoldASCIIBytes(b, "Keep-Alive") {
			return "Keep-Alive"
		}
	case 12:
		if equalFoldASCIIBytes(b, "Content-Type") {
			return "Content-Type"
		}
		if equalFoldASCIIBytes(b, "X-Request-Id") {
			return "X-Request-Id"
		}
	case 13:
		if equalFoldASCIIBytes(b, "Cache-Control") {
			return "Cache-Control"
		}
		if equalFoldASCIIBytes(b, "Accept-Ranges") {
			return "Accept-Ranges"
		}
		if equalFoldASCIIBytes(b, "Last-Modified") {
			return "Last-Modified"
		}
	case 14:
		if equalFoldASCIIBytes(b, "Content-Length") {
			return "Content-Length"
		}
	case 16:
		if equalFoldASCIIBytes(b, "Content-Encoding") {
			return "Content-Encoding"
		}
	case 17:
		if equalFoldASCIIBytes(b, "Transfer-Encoding") {
			return "Transfer-Encoding"
		}
	case 22:
		if equalFoldASCIIBytes(b, "X-Content-Type-Options") {
			return "X-Content-Type-Options"
		}
	case 27:
		if equalFoldASCIIBytes(b, "Access-Control-Allow-Origin") {
			return "Access-Control-Allow-Origin"
		}
	}
	return textproto.CanonicalMIMEHeaderKey(string(b))
}

func equalFoldASCIIBytes(b []byte, target string) bool {
	if len(b) != len(target) {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		t := target[i]
		if c == t {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if t >= 'A' && t <= 'Z' {
			t += 'a' - 'A'
		}
		if c != t {
			return false
		}
	}
	return true
}

func fastToHTTPResponseHead(fresp *fasthttp.Response, req *http.Request) *http.Response {
	status := fresp.StatusCode()
	if status == 0 {
		status = http.StatusOK
	}
	var reason string
	if msg := fresp.Header.StatusMessage(); len(msg) > 0 && string(msg) != http.StatusText(status) {
		reason = string(msg)
	}
	proto := zapHTTPProto
	if p := fresp.Header.Protocol(); len(p) > 0 && string(p) != zapHTTPProto {
		proto = string(p)
	}
	nHdr := fresp.Header.Len()
	header := make(http.Header, nHdr)
	slab := make([]string, nHdr)
	si := 0
	fresp.Header.VisitAll(func(key, value []byte) {
		k := canonicalHeaderKeyBytes(key)
		if k == "Content-Length" || k == "Trailer" {
			return
		}
		v := string(value)
		if existing, ok := header[k]; ok {
			header[k] = append(existing, v)
			return
		}
		if si < len(slab) {
			slab[si] = v
			header[k] = slab[si : si+1 : si+1]
			si++
			return
		}
		header[k] = []string{v}
	})
	return &http.Response{
		Status:     httpStatusLine(status, reason),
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
		if req.URL.Scheme != "" && strings.Contains(strings.ToLower(req.URL.Scheme), "zt") {
			if svc, ok := ingressfabric.ServiceName(req.URL.String()); ok {
				if port := req.URL.Port(); port != "" {
					return net.JoinHostPort(svc+".zt", port)
				}
				return svc + ".zt"
			}
		}
		return req.URL.Host
	}
	return req.Host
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

	if req.Body != nil && req.Body != http.NoBody {
		// A non-positive cap means "unset" (e.g. a directly-constructed
		// transport) — fall back to the default rather than rejecting all
		// bodies.
		if maxBody <= 0 {
			maxBody = defaultMaxZapBodyBytes
		}
		body, err := readBoundedBody(req.Body, req.ContentLength, maxBody, "zap-backend")
		if err != nil {
			return err
		}
		freq.SetBodyRaw(body)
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
	var reason string
	if msg := fresp.Header.StatusMessage(); len(msg) > 0 && string(msg) != http.StatusText(status) {
		reason = string(msg)
	}
	proto := zapHTTPProto
	if p := fresp.Header.Protocol(); len(p) > 0 && string(p) != zapHTTPProto {
		proto = string(p)
	}

	// Canonicalized set of declared trailer names, so their values are lifted
	// into Response.Trailer and excluded from Response.Header.
	var trailer http.Header
	var trailerSet map[string]bool
	if keys := fresp.Header.PeekTrailerKeys(); len(keys) > 0 {
		trailer = make(http.Header, len(keys))
		trailerSet = make(map[string]bool, len(keys))
		for _, k := range keys {
			ck := canonicalHeaderKeyBytes(k)
			trailerSet[ck] = true
			for _, v := range fresp.Header.PeekAll(string(k)) {
				trailer[ck] = append(trailer[ck], string(v))
			}
		}
	}

	nHdr := fresp.Header.Len()
	header := make(http.Header, nHdr)
	slab := make([]string, nHdr)
	si := 0
	fresp.Header.VisitAll(func(key, value []byte) {
		k := canonicalHeaderKeyBytes(key)
		if k == "Content-Length" || k == "Trailer" || (trailerSet != nil && trailerSet[k]) {
			return // frame-owned or lifted into Trailer
		}
		v := string(value)
		if existing, ok := header[k]; ok {
			header[k] = append(existing, v)
			return
		}
		if si < len(slab) {
			slab[si] = v
			header[k] = slab[si : si+1 : si+1]
			si++
			return
		}
		header[k] = []string{v}
	})

	// The body is fully buffered inside fresp; copy it so the response holds
	// no reference into pooled fasthttp memory.
	rawBody := fresp.Body()
	var bodyReader io.ReadCloser = http.NoBody
	if len(rawBody) > 0 {
		body := make([]byte, len(rawBody))
		copy(body, rawBody)
		bodyReader = io.NopCloser(bytes.NewReader(body))
	}

	return &http.Response{
		Status:        httpStatusLine(status, reason),
		StatusCode:    status,
		Proto:         proto,
		ProtoMajor:    1,
		ProtoMinor:    0,
		Header:        header,
		Body:          bodyReader,
		ContentLength: int64(len(rawBody)),
		Trailer:       trailer,
		Request:       req,
	}
}
