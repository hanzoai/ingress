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

// zapBackendRoundTripper routes requests to Pure-PQ mTLS 1.3 ZAP when the
// request uses a zap:// or zap+pq:// scheme (or matches INGRESS_ZAP_BACKENDS);
// everything else is delegated unchanged to the wrapped RoundTripper.
type zapBackendRoundTripper struct {
	next          http.RoundTripper
	allowlist     map[string]struct{}
	nativeAllow   map[string]struct{} // host:port entries speaking zero-JSON native ZAP (zap+native:// / zap+native+pq://)
	nativeDefault bool                // INGRESS_ZAP_PROTOCOL=native routes all allowlisted backends via zero-JSON native ZAP
	tlsConfig     *tls.Config         // Pure-PQ mTLS 1.3 config (MLKEM1024 + ML-DSA)
	initErr       error               // fail-closed error if Pure-PQ TLS config parsing failed (applies only to ZAP requests)
	maxBody       int64
	streamClients sync.Map // host:port -> *zapStreamTransport (Pure-PQ mTLS 1.3 ALPN "zap-stream/1" striped mux)
	nativeClients sync.Map // host:port -> *pqNativeZapTransport (zero-JSON native Pure-PQ ZAP)
}

// newZapBackendRoundTripper wraps next so zap:// / zap+pq:// backend URLs and
// INGRESS_ZAP_BACKENDS entries unconditionally dial over Pure-PQ mTLS 1.3 ZAP.
// Non-ZAP requests (http://, https://) pass straight through to next.
func newZapBackendRoundTripper(next http.RoundTripper, baseTLS ...*tls.Config) http.RoundTripper {
	entries := parseZapBackendList(os.Getenv(zapBackendEnv))
	var allow map[string]struct{}
	var nativeAllow map[string]struct{}
	if len(entries) > 0 {
		allow = make(map[string]struct{}, len(entries))
		nativeAllow = make(map[string]struct{})
		for _, raw := range entries {
			addr, _, _, isNative := parseZapBackendSpec(raw)
			if addr == "" {
				continue
			}
			allow[addr] = struct{}{}
			if isNative {
				nativeAllow[addr] = struct{}{}
			}
		}
	}

	nativeDefault := strings.EqualFold(strings.TrimSpace(os.Getenv(zapProtocolEnv)), "native")
	var base *tls.Config
	if len(baseTLS) > 0 {
		base = baseTLS[0]
	}
	tlsCfg, initErr := loadZapPurePQTLSConfig(base)
	if initErr != nil && len(allow) > 0 {
		log.Error().Err(initErr).Msg("[ZAP-BACKEND] failed to load Pure-PQ TLS config (failing closed for ZAP backends)")
	}

	return &zapBackendRoundTripper{
		next:          next,
		allowlist:     allow,
		nativeAllow:   nativeAllow,
		nativeDefault: nativeDefault,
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

// IsZapScheme reports whether scheme designates a ZAP backend transport
// (zap, zap+pq, zap+purepq, zap+tls, zap+native, or zap+native+pq).
func IsZapScheme(scheme string) bool {
	return isZapStreamScheme(scheme) || isZapNativeScheme(scheme)
}

func isZapStreamScheme(scheme string) bool {
	base := stripZTSchemeToken(scheme)
	return strings.EqualFold(base, zapScheme) ||
		strings.EqualFold(base, zapsScheme) ||
		strings.EqualFold(base, zapPQScheme) ||
		strings.EqualFold(base, zapPurePQScheme) ||
		strings.EqualFold(base, zapTLSScheme)
}

func isZapNativeScheme(scheme string) bool {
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

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func loadZapPurePQTLSConfig(fallback *tls.Config) (*tls.Config, error) {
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
		if err := validateZapPurePQCerts(fallback); err != nil {
			return nil, err
		}
		return zaptransport.PurePQTLSConfig(fallback), nil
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

	if err := validateZapPurePQCerts(base); err != nil {
		return nil, err
	}
	if err := validateZapPurePQCA(ca); err != nil {
		return nil, err
	}
	return zaptransport.PurePQTLSConfig(base), nil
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
// otherwise it delegates to the wrapped transport unchanged.
func (z *zapBackendRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// Preserve WebSockets and HTTP protocol upgrades verbatim via the wrapped
	// transport so raw connection hijacking works uninterrupted.
	if isUpgradeRequest(req) {
		return z.next.RoundTrip(req)
	}
	scheme := ""
	if req.URL != nil {
		scheme = req.URL.Scheme
	}
	// Fast path: non-ZAP request with empty allowlist passes straight through.
	if !IsZapScheme(scheme) && len(z.allowlist) == 0 {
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
	for entry := range z.nativeAllow {
		if _, p, ok := splitHostPort(entry); ok && p == port {
			return true
		}
	}
	return false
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

// streamTransportFor returns a per-addr Pure-PQ mTLS 1.3 ALPN "zap-stream/1"
// striped mux transport, lazily created.
func (z *zapBackendRoundTripper) streamTransportFor(addr string) *zapStreamTransport {
	if v, ok := z.streamClients.Load(addr); ok {
		return v.(*zapStreamTransport)
	}
	t := newZapStreamTransport(addr, z.tlsConfig, z.maxBody)
	actual, _ := z.streamClients.LoadOrStore(addr, t)
	return actual.(*zapStreamTransport)
}

// nativeTransportFor returns a per-addr zero-JSON native Pure-PQ ZAP transport.
func (z *zapBackendRoundTripper) nativeTransportFor(addr string) *pqNativeZapTransport {
	if v, ok := z.nativeClients.Load(addr); ok {
		return v.(*pqNativeZapTransport)
	}
	t := newPQNativeZapTransport(addr, z.tlsConfig, z.maxBody)
	actual, _ := z.nativeClients.LoadOrStore(addr, t)
	return actual.(*pqNativeZapTransport)
}

type pqPooledConn struct {
	c    *tls.Conn
	br   *bufio.Reader
	wbuf []byte
	rbuf []byte
}

// pqZapTransport speaks length-prefixed zap-proto.io/http frames unconditionally
// over Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA), used as the rolling-upgrade
// path when a verified Pure-PQ backend negotiates empty ALPN instead of
// "zap-stream/1".
type pqZapTransport struct {
	addr         string
	tlsConfig    *tls.Config
	dialTimeout  time.Duration
	readTimeout  time.Duration
	writeTimeout time.Duration
	maxIdleConns int
	maxBody      int64

	mu   sync.Mutex
	idle []*pqPooledConn
}

func newPQZapTransport(addr string, base *tls.Config, maxBody int64) *pqZapTransport {
	if maxBody <= 0 {
		maxBody = defaultMaxZapBodyBytes
	}
	return &pqZapTransport{
		addr:         addr,
		tlsConfig:    zaptransport.PurePQTLSConfig(base),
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

	cfg := zaptransport.PurePQTLSConfig(t.tlsConfig)
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		if host, _, err := net.SplitHostPort(t.addr); err == nil && host != "" {
			cfg.ServerName = host
		} else if host := strings.TrimSpace(t.addr); host != "" {
			cfg.ServerName = host
		}
	}

	raw, err := ingressfabric.DialTCP(ctx, t.dialTimeout, t.addr)
	if err != nil {
		return nil, err
	}
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, err
	}
	st := tc.ConnectionState()
	if err := zaptransport.VerifyPurePQTLSState(&st); err != nil {
		_ = tc.Close()
		return nil, err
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
