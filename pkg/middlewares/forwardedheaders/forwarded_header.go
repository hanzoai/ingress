package forwardedheaders

import (
	"net"
	"net/http"
	"net/textproto"
	"os"
	"slices"
	"strings"

	"golang.org/x/net/http/httpguts"
	"hanzo.ai/ingress/pkg/ip"
	"hanzo.ai/ingress/pkg/proxy/httputil"
)

const (
	xForwardedProto             = "X-Forwarded-Proto"
	xForwardedFor               = "X-Forwarded-For"
	xForwardedHost              = "X-Forwarded-Host"
	xForwardedPort              = "X-Forwarded-Port"
	xForwardedServer            = "X-Forwarded-Server"
	xForwardedURI               = "X-Forwarded-Uri"
	xForwardedMethod            = "X-Forwarded-Method"
	xForwardedPrefix            = "X-Forwarded-Prefix"
	xForwardedTLSClientCert     = "X-Forwarded-Tls-Client-Cert"
	xForwardedTLSClientCertInfo = "X-Forwarded-Tls-Client-Cert-Info"
	xRealIP                     = "X-Real-Ip"
	connection                  = "Connection"
	upgrade                     = "Upgrade"
)

var xHeaders = []string{
	xForwardedProto,
	xForwardedFor,
	xForwardedHost,
	xForwardedPort,
	xForwardedServer,
	xForwardedURI,
	xForwardedMethod,
	xForwardedPrefix,
	xForwardedTLSClientCert,
	xForwardedTLSClientCertInfo,
	xRealIP,
}

// Headers in which a proxy states who or where the client is. Beyond the
// X-Forwarded set this edge writes itself, they are what edges in front of one
// write: Cloudflare's namespace (CF-Connecting-IP, CF-IPCountry, ...), App
// Engine's location headers, RFC 7239 Forwarded, and the client-address aliases
// that IP-resolution libraries consult. Only a trusted peer may send one.
// Matched zero-alloc by isProxyClaim below.

// isProxyClaim reports whether a request header is a proxy's statement about
// the client. The name is compared case-folded with '_' read as '-', because
// CGI and WSGI map CF_Connecting_IP and CF-Connecting-IP to the same
// HTTP_CF_CONNECTING_IP: both spellings are the one claim.
// Zero-allocation ASCII matcher.
func isProxyClaim(name string) bool {
	n := len(name)
	if n < 3 {
		return false
	}
	// Fast first-byte rejection: every proxy claim prefix or exact name starts
	// with 'x', 'c', 'f', 't', 'p', or 'w' (case-insensitive).
	c0 := lowerDash(name[0])
	switch c0 {
	case 'x':
		if hasPrefixFoldDash(name, "x-forwarded-") || hasPrefixFoldDash(name, "x-appengine-") {
			return true
		}
		switch n {
		case 9:
			return equalFoldDash(name, "x-real-ip")
		case 11:
			return equalFoldDash(name, "x-forwarded") || equalFoldDash(name, "x-client-ip") || equalFoldDash(name, "x-remote-ip")
		case 13:
			return equalFoldDash(name, "x-remote-addr")
		case 14:
			return equalFoldDash(name, "x-proxyuser-ip")
		case 16:
			return equalFoldDash(name, "x-originating-ip")
		case 19:
			return equalFoldDash(name, "x-cluster-client-ip")
		case 24:
			return equalFoldDash(name, "x-original-forwarded-for") || equalFoldDash(name, "x-envoy-external-address")
		}
	case 'c':
		if hasPrefixFoldDash(name, "cf-") {
			return true
		}
		if n == 9 {
			return equalFoldDash(name, "client-ip")
		}
	case 'f':
		switch n {
		case 9:
			return equalFoldDash(name, "forwarded")
		case 13:
			return equalFoldDash(name, "forwarded-for")
		case 16:
			return equalFoldDash(name, "fastly-client-ip")
		}
	case 't':
		if n == 14 {
			return equalFoldDash(name, "true-client-ip")
		}
	case 'p':
		if n == 15 {
			return equalFoldDash(name, "proxy-client-ip")
		}
	case 'w':
		if n == 18 {
			return equalFoldDash(name, "wl-proxy-client-ip")
		}
	}
	return false
}

func lowerDash(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	if b == '_' {
		return '-'
	}
	return b
}

func hasPrefixFoldDash(s, lowerPrefix string) bool {
	if len(s) < len(lowerPrefix) {
		return false
	}
	for i := 0; i < len(lowerPrefix); i++ {
		if lowerDash(s[i]) != lowerPrefix[i] {
			return false
		}
	}
	return true
}

func equalFoldDash(s, lowerTarget string) bool {
	if len(s) != len(lowerTarget) {
		return false
	}
	for i := 0; i < len(lowerTarget); i++ {
		if lowerDash(s[i]) != lowerTarget[i] {
			return false
		}
	}
	return true
}

// XForwarded is an HTTP handler wrapper that sets the X-Forwarded headers,
// and other relevant headers for a reverse-proxy.
// Unless insecure is set, it first removes every proxy claim about the client
// ([isProxyClaim]) if the remote address is not one of the trusted ones: from
// any other peer such a header is the client describing itself, and a backend
// keying a rate limit or a country rule on it would key it on the caller's choice.
type XForwarded struct {
	insecure               bool
	trustedIPs             []string
	connectionHeaders      []string
	notAppendXForwardedFor bool
	ipChecker              *ip.Checker
	next                   http.Handler
	hostname               string
}

// NewXForwarded creates a new XForwarded.
func NewXForwarded(insecure bool, trustedIPs []string, connectionHeaders []string, notAppendXForwardedFor bool, next http.Handler) (*XForwarded, error) {
	var ipChecker *ip.Checker
	if len(trustedIPs) > 0 {
		var err error
		ipChecker, err = ip.NewChecker(trustedIPs)
		if err != nil {
			return nil, err
		}
	}

	hostname, err := os.Hostname()
	if err != nil {
		hostname = "localhost"
	}

	canonicalConnectionHeaders := make([]string, len(connectionHeaders))
	for i, header := range connectionHeaders {
		canonicalConnectionHeaders[i] = http.CanonicalHeaderKey(header)
	}

	return &XForwarded{
		insecure:               insecure,
		trustedIPs:             trustedIPs,
		connectionHeaders:      canonicalConnectionHeaders,
		notAppendXForwardedFor: notAppendXForwardedFor,
		ipChecker:              ipChecker,
		next:                   next,
		hostname:               hostname,
	}, nil
}

// removeIPv6Zone removes the zone if the given IP is an ipv6 address and it has {zone} information in it,
// like "[fe80::d806:a55d:eb1b:49cc%vEthernet (vmxnet3 Ethernet Adapter - Virtual Switch)]:64692".
func removeIPv6Zone(clientIP string) string {
	if before, _, found := strings.Cut(clientIP, "%"); found {
		return before
	}
	return clientIP
}

// isWebsocketRequest returns whether the specified HTTP request is a websocket handshake request.
func isWebsocketRequest(req *http.Request) bool {
	containsHeader := func(name, value string) bool {
		h := unsafeHeader(req.Header).Get(name)
		for {
			before, after, found := strings.Cut(h, ",")
			if strings.EqualFold(value, strings.TrimSpace(before)) {
				return true
			}
			if !found {
				return false
			}
			h = after
		}
	}

	return containsHeader(connection, "upgrade") && containsHeader(upgrade, "websocket")
}

func forwardedPort(req *http.Request) string {
	if req == nil {
		return ""
	}

	if strings.IndexByte(req.Host, ':') >= 0 {
		if _, port, err := net.SplitHostPort(req.Host); err == nil && port != "" {
			return port
		}
	}

	if xfProto := unsafeHeader(req.Header).Get(xForwardedProto); xfProto == "https" || xfProto == "wss" {
		return "443"
	}

	if req.TLS != nil {
		return "443"
	}

	return "80"
}

// ServeHTTP implements http.Handler.
func (x *XForwarded) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !x.insecure && !x.isTrustedIP(r.RemoteAddr) {
		for name := range r.Header {
			if isProxyClaim(name) {
				delete(r.Header, name)
			}
		}
	}

	x.rewrite(r)

	x.removeConnectionHeaders(r)

	if x.notAppendXForwardedFor {
		r = r.WithContext(httputil.SetNotAppendXFF(r.Context()))
	}

	x.next.ServeHTTP(w, r)
}

func (x *XForwarded) isTrustedIP(ip string) bool {
	if x.ipChecker == nil {
		return false
	}
	return x.ipChecker.IsTrustedAddr(ip)
}

// splitRemoteIP extracts the IP host portion of RemoteAddr without allocating
// when RemoteAddr is a standard host:port.
func splitRemoteIP(remoteAddr string) (string, bool) {
	if i := strings.LastIndexByte(remoteAddr, ':'); i > 0 {
		if remoteAddr[0] == '[' {
			if remoteAddr[i-1] == ']' {
				return removeIPv6Zone(remoteAddr[1 : i-1]), true
			}
		} else if strings.IndexByte(remoteAddr[:i], ':') < 0 {
			return remoteAddr[:i], true
		}
	}
	if clientIP, _, err := net.SplitHostPort(remoteAddr); err == nil {
		return removeIPv6Zone(clientIP), true
	}
	return "", false
}

func (x *XForwarded) rewrite(outreq *http.Request) {
	// Single backing slab for canonical header values (cap=1 per slice prevents
	// downstream append aliasing).
	var hv [5]string
	hi := 0
	setHdr := func(k, v string) {
		hv[hi] = v
		outreq.Header[k] = hv[hi : hi+1 : hi+1]
		hi++
	}

	if clientIP, ok := splitRemoteIP(outreq.RemoteAddr); ok {
		if unsafeHeader(outreq.Header).Get(xRealIP) == "" {
			setHdr(xRealIP, clientIP)
		}
	}

	xfProto := unsafeHeader(outreq.Header).Get(xForwardedProto)
	if xfProto == "" {
		// TODO: is this expected to set the X-Forwarded-Proto header value to
		// ws(s) as the underlying request used to upgrade the connection is
		// made over HTTP(S)?
		if isWebsocketRequest(outreq) {
			if outreq.TLS != nil {
				setHdr(xForwardedProto, "wss")
			} else {
				setHdr(xForwardedProto, "ws")
			}
		} else {
			if outreq.TLS != nil {
				setHdr(xForwardedProto, "https")
			} else {
				setHdr(xForwardedProto, "http")
			}
		}
	}

	if xfPort := unsafeHeader(outreq.Header).Get(xForwardedPort); xfPort == "" {
		setHdr(xForwardedPort, forwardedPort(outreq))
	}

	if xfHost := unsafeHeader(outreq.Header).Get(xForwardedHost); xfHost == "" && outreq.Host != "" {
		setHdr(xForwardedHost, outreq.Host)
	}

	// Per https://www.rfc-editor.org/rfc/rfc2616#section-4.2, the Forwarded IPs list is in
	// the same order as the values in the X-Forwarded-For header(s).
	if xffs := unsafeHeader(outreq.Header).Values(xForwardedFor); len(xffs) > 1 {
		unsafeHeader(outreq.Header).Set(xForwardedFor, strings.Join(xffs, ", "))
	}

	if x.hostname != "" {
		setHdr(xForwardedServer, x.hostname)
	}
}

func (x *XForwarded) removeConnectionHeaders(req *http.Request) {
	connVals := req.Header[connection]
	if len(connVals) == 0 {
		return
	}

	var reqUpType string
	if httpguts.HeaderValuesContainsToken(connVals, upgrade) {
		reqUpType = unsafeHeader(req.Header).Get(upgrade)
	}

	var connectionHopByHopHeaders []string
	for _, f := range connVals {
		for sf := range strings.SplitSeq(f, ",") {
			if sf = textproto.TrimString(sf); sf != "" {
				key := http.CanonicalHeaderKey(sf)
				// Connection header cannot dictate to remove X- headers managed by Ingress,
				// as per rfc7230 https://datatracker.ietf.org/doc/html/rfc7230#section-6.1,
				// A proxy or gateway MUST ... and then remove the Connection header field itself
				// (or replace it with the intermediary's own connection options for the forwarded message).
				if slices.Contains(xHeaders, key) {
					continue
				}

				// Keep headers allowed through the middleware chain.
				if slices.Contains(x.connectionHeaders, key) {
					connectionHopByHopHeaders = append(connectionHopByHopHeaders, key)
					continue
				}

				// Apply Connection header option.
				delete(req.Header, key)
			}
		}
	}

	if reqUpType != "" {
		connectionHopByHopHeaders = append(connectionHopByHopHeaders, upgrade)
		unsafeHeader(req.Header).Set(upgrade, reqUpType)
	}
	if len(connectionHopByHopHeaders) > 0 {
		unsafeHeader(req.Header).Set(connection, strings.Join(connectionHopByHopHeaders, ","))
		return
	}

	unsafeHeader(req.Header).Del(connection)
}

// unsafeHeader allows to manage Header values.
// Must be used only when the header name is already a canonical key.
type unsafeHeader map[string][]string

func (h unsafeHeader) Set(key, value string) {
	h[key] = []string{value}
}

func (h unsafeHeader) Get(key string) string {
	if len(h[key]) == 0 {
		return ""
	}
	return h[key][0]
}

func (h unsafeHeader) Values(key string) []string {
	return h[key]
}

func (h unsafeHeader) Del(key string) {
	delete(h, key)
}
