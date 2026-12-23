// Copyright © 2026 Hanzo AI. Apache-2.0 License.

// Package fabric adapts hanzo.ai/fabric for hanzo-ingress backend dialing and
// URL normalization. Any *.zt or zt:// backend address routes strictly through
// hanzo.ai/fabric.DialContext with zero DNS lookup; non-ZT targets (such as
// the ZT controller bootstrap route or loopback relays) continue dialing
// through the caller's fallback dialer.
package fabric

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	hzfabric "hanzo.ai/fabric"
)

const (
	defaultDialTimeout   = 30 * time.Second
	defaultDialKeepAlive = 30 * time.Second
)

var (
	dialMu   sync.RWMutex
	dialFunc = hzfabric.DialContext
)

func currentDial() func(context.Context, string) (net.Conn, error) {
	dialMu.RLock()
	fn := dialFunc
	dialMu.RUnlock()
	return fn
}

// SetDialerForTest overrides the hanzo.ai/fabric dial function for deterministic
// unit tests and returns a restore function. Production always uses
// hanzo.ai/fabric.DialContext.
func SetDialerForTest(fn func(context.Context, string) (net.Conn, error)) func() {
	dialMu.Lock()
	prev := dialFunc
	if fn != nil {
		dialFunc = fn
	} else {
		dialFunc = hzfabric.DialContext
	}
	dialMu.Unlock()
	return func() {
		dialMu.Lock()
		dialFunc = prev
		dialMu.Unlock()
	}
}

// IsTarget reports whether addr (host, host:port, or URL) addresses a Hanzo
// Zero Trust fabric service (*.zt, zt://<svc>, or <proto>+zt://<svc>).
func IsTarget(addr string) bool {
	_, ok := hzfabric.ServiceName(addr)
	return ok
}

// ServiceName extracts the logical Hanzo Zero Trust service name from addr.
func ServiceName(addr string) (string, bool) {
	return hzfabric.ServiceName(addr)
}

// DialContext routes *.zt and zt:// targets strictly through hanzo.ai/fabric
// with zero DNS lookup. Non-ZT addresses delegate to fallback (or a standard
// net.Dialer when fallback is nil).
func DialContext(ctx context.Context, network, addr string, fallback func(context.Context, string, string) (net.Conn, error)) (net.Conn, error) {
	if svc, ok := hzfabric.ServiceName(addr); ok {
		return currentDial()(ctx, svc)
	}
	if fallback != nil {
		return fallback(ctx, network, addr)
	}
	return (&net.Dialer{
		Timeout:   defaultDialTimeout,
		KeepAlive: defaultDialKeepAlive,
	}).DialContext(ctx, network, addr)
}

// WrapDialContext wraps fallback into a net.Dialer.DialContext-compatible
// function that routes *.zt and zt:// targets through hanzo.ai/fabric.
func WrapDialContext(fallback func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		return DialContext(ctx, network, addr, fallback)
	}
}

// DialTCP dials addr over hanzo.ai/fabric when addr targets a *.zt or zt://
// service (enforcing timeout via context when timeout > 0), or via net.Dialer
// for non-ZT addresses.
func DialTCP(ctx context.Context, timeout time.Duration, addr string) (net.Conn, error) {
	if svc, ok := hzfabric.ServiceName(addr); ok {
		dialCtx := ctx
		var cancel context.CancelFunc
		if timeout > 0 {
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				dialCtx, cancel = context.WithTimeout(ctx, timeout)
				defer cancel()
			}
		}
		return currentDial()(dialCtx, svc)
	}
	return (&net.Dialer{
		Timeout:   timeout,
		KeepAlive: defaultDialKeepAlive,
	}).DialContext(ctx, "tcp", addr)
}

// NormalizeHTTPURL rewrites any ZT HTTP/HTTPS/ZAP URL (e.g. "zt://visor",
// "zt+https://api", "zap+pq+zt://cloud") into a standard URL with canonical
// "<service>.zt" host while preserving ports, paths, queries, and credentials.
// Non-ZT URLs are returned unchanged.
func NormalizeHTTPURL(raw string) string {
	normalized, _, isZT := hzfabric.NormalizeURL(raw, "http", "")
	if !isZT {
		return raw
	}
	return normalized
}

// NormalizeTCPAddress rewrites a ZT TCP backend address (e.g. "zt://sql-ro" or
// "sql-ro.zt") into a host:port acceptable to net.SplitHostPort while
// preserving explicit ports ("sql-ro.zt:5436" -> "sql-ro.zt:5436"). Non-ZT
// addresses are returned unchanged.
func NormalizeTCPAddress(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if !IsTarget(trimmed) {
		return raw
	}
	normalized, _, isZT := hzfabric.NormalizeURL(trimmed, "", "0")
	if !isZT {
		return raw
	}
	return normalized
}

// NormalizeS3Endpoint normalizes an S3_ENDPOINT entry (e.g. "zt://s3-http",
// "http://s3-http.zt:9005", "s3-http.zt") into the scheme-free host[:port]
// expected by the MinIO S3 client.
func NormalizeS3Endpoint(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if IsTarget(trimmed) {
		normalized, _, isZT := hzfabric.NormalizeURL(trimmed, "", "")
		if isZT {
			if idx := strings.Index(normalized, "://"); idx >= 0 {
				normalized = normalized[idx+3:]
			}
			return strings.TrimSuffix(normalized, "/")
		}
	}
	trimmed = strings.TrimPrefix(strings.TrimPrefix(trimmed, "https://"), "http://")
	return strings.TrimSuffix(trimmed, "/")
}
