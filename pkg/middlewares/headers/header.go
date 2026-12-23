package headers

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/vulcand/oxy/v2/forward"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/middlewares"
)

// Header is a middleware that helps setup a few basic security features.
// A single headerOptions struct can be provided to configure which features should be enabled,
// and the ability to override a few of the default values.
type Header struct {
	next               http.Handler
	hasCustomHeaders   bool
	hasCorsHeaders     bool
	headers            *dynamic.Headers
	allowOriginRegexes []*regexp.Regexp
}

// NewHeader constructs a new header instance from supplied frontend header struct.
func NewHeader(next http.Handler, cfg dynamic.Headers) (*Header, error) {
	hasCustomHeaders := cfg.HasCustomHeadersDefined()
	hasCorsHeaders := cfg.HasCorsHeadersDefined()

	regexes := make([]*regexp.Regexp, len(cfg.AccessControlAllowOriginListRegex))
	for i, str := range cfg.AccessControlAllowOriginListRegex {
		reg, err := regexp.Compile(anchorOriginRegex(str))
		if err != nil {
			return nil, fmt.Errorf("error occurred during origin parsing: %w", err)
		}
		regexes[i] = reg
	}

	return &Header{
		next:               next,
		headers:            &cfg,
		hasCustomHeaders:   hasCustomHeaders,
		hasCorsHeaders:     hasCorsHeaders,
		allowOriginRegexes: regexes,
	}, nil
}

func (s *Header) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	// Handle Cors headers and preflight if configured.
	if isPreflight := s.processCorsHeaders(rw, req); isPreflight {
		rw.Header().Set("Content-Length", "0")
		rw.WriteHeader(http.StatusOK)
		return
	}

	if s.hasCustomHeaders {
		s.modifyCustomRequestHeaders(req)
	}

	// If there is a next, call it.
	if s.next != nil {
		nextRW := rw
		var corsRW *corsResponseWriter
		if s.hasCorsHeaders {
			if origin := req.Header.Get("Origin"); origin != "" {
				corsRW = newCorsResponseWriter(rw, s, origin)
				nextRW = corsRW
			}
		}
		s.next.ServeHTTP(middlewares.NewResponseModifier(nextRW, req, s.PostRequestModifyResponseHeaders), req)
		if corsRW != nil && !corsRW.headersWritten {
			corsRW.ensureCorsHeaders()
		}
	}
}

// PostRequestModifyResponseHeaders set or delete response headers.
// This method is called AFTER the response is generated from the backend
// and can merge/override headers from the backend response.
func (s *Header) PostRequestModifyResponseHeaders(res *http.Response) error {
	// Loop through Custom response headers
	for header, value := range s.headers.CustomResponseHeaders {
		if value == "" {
			res.Header.Del(header)
		} else {
			res.Header.Set(header, value)
		}
	}

	hasOriginReq := res != nil && res.Request != nil
	var originHeader string
	if hasOriginReq {
		originHeader = res.Request.Header.Get("Origin")
	}
	s.applyCorsHeaders(res.Header, originHeader, hasOriginReq, true)
	return nil
}

// applyCorsHeaders writes the validated CORS response headers onto h.
// When overwrite is true (PostRequestModifyResponseHeaders), configured CORS
// headers replace any values previously set by the backend. When overwrite is
// false (direct/error ResponseWriter fallback), existing headers are preserved
// so nothing is duplicated.
func (s *Header) applyCorsHeaders(h http.Header, originHeader string, checkOrigin bool, overwrite bool) {
	// Access-Control-Allow-Credentials MUST only be emitted alongside a matched
	// Access-Control-Allow-Origin. Emitting it unconditionally lets a
	// credentialed response pair with a reflected/foreign origin set by another
	// layer (backend or CDN) — the near-account-takeover class. Gate the
	// credentials header on the same allow decision as the origin.
	originAllowed := false
	if checkOrigin {
		allowed, match := s.isOriginAllowed(originHeader)
		originAllowed = allowed

		if allowed && (overwrite || h.Get("Access-Control-Allow-Origin") == "") {
			h.Set("Access-Control-Allow-Origin", match)
		}
	}

	if originAllowed && s.headers.AccessControlAllowCredentials && (overwrite || h.Get("Access-Control-Allow-Credentials") == "") {
		h.Set("Access-Control-Allow-Credentials", "true")
	}

	if len(s.headers.AccessControlExposeHeaders) > 0 && (overwrite || h.Get("Access-Control-Expose-Headers") == "") {
		exposeHeaders := strings.Join(s.headers.AccessControlExposeHeaders, ",")
		h.Set("Access-Control-Expose-Headers", exposeHeaders)
	}

	if !s.headers.AddVaryHeader {
		return
	}

	addVaryOrigin(h)
}

func addVaryOrigin(h http.Header) {
	values := h.Values("Vary")
	for _, v := range values {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "Origin") {
				return
			}
		}
	}

	varyHeader := strings.Join(values, ",")
	if varyHeader != "" {
		varyHeader += ","
	}
	varyHeader += "Origin"

	h.Set("Vary", varyHeader)
}

// corsResponseWriter guarantees validated CORS headers are applied on
// WriteHeader/Write even when a downstream handler (such as a proxy
// ErrorHandler writing 502/503/504) writes directly to the ResponseWriter
// without going through PostRequestModifyResponseHeaders.
type corsResponseWriter struct {
	rw             http.ResponseWriter
	header         *Header
	origin         string
	headersWritten bool
}

func newCorsResponseWriter(rw http.ResponseWriter, header *Header, origin string) *corsResponseWriter {
	return &corsResponseWriter{
		rw:     rw,
		header: header,
		origin: origin,
	}
}

func (w *corsResponseWriter) ensureCorsHeaders() {
	w.header.applyCorsHeaders(w.rw.Header(), w.origin, true, false)
}

func (w *corsResponseWriter) Header() http.Header {
	return w.rw.Header()
}

func (w *corsResponseWriter) WriteHeader(code int) {
	if w.headersWritten {
		return
	}

	// Pass 1xx informational responses straight through without committing
	// final CORS headers.
	if code >= 100 && code <= 199 {
		w.rw.WriteHeader(code)
		return
	}

	w.ensureCorsHeaders()
	w.headersWritten = true
	w.rw.WriteHeader(code)
}

func (w *corsResponseWriter) Write(b []byte) (int, error) {
	if !w.headersWritten {
		w.ensureCorsHeaders()
		w.headersWritten = true
	}
	return w.rw.Write(b)
}

// Flush implements http.Flusher.
func (w *corsResponseWriter) Flush() {
	if !w.headersWritten {
		w.ensureCorsHeaders()
	}
	if flusher, ok := w.rw.(http.Flusher); ok {
		flusher.Flush()
	}
}

// Hijack implements http.Hijacker.
func (w *corsResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hijacker, ok := w.rw.(http.Hijacker); ok {
		return hijacker.Hijack()
	}
	return nil, nil, fmt.Errorf("not a hijacker: %T", w.rw)
}

// Unwrap exposes the underlying ResponseWriter for http.ResponseController.
func (w *corsResponseWriter) Unwrap() http.ResponseWriter {
	return w.rw
}

// modifyCustomRequestHeaders sets or deletes custom request headers.
func (s *Header) modifyCustomRequestHeaders(req *http.Request) {
	// Loop through Custom request headers
	for header, value := range s.headers.CustomRequestHeaders {
		switch {
		// Handling https://github.com/golang/go/commit/ecdbffd4ec68b509998792f120868fec319de59b.
		case value == "" && header == forward.XForwardedFor:
			req.Header[header] = nil

		case value == "":
			req.Header.Del(header)

		case strings.EqualFold(header, "Host"):
			req.Host = value

		default:
			req.Header.Set(header, value)
		}
	}
}

// processCorsHeaders processes the incoming request,
// and returns if it is a preflight request.
// If not a preflight, it handles the preRequestModifyCorsResponseHeaders.
func (s *Header) processCorsHeaders(rw http.ResponseWriter, req *http.Request) bool {
	if !s.hasCorsHeaders {
		return false
	}

	reqAcMethod := req.Header.Get("Access-Control-Request-Method")
	originHeader := req.Header.Get("Origin")

	if reqAcMethod != "" && originHeader != "" && req.Method == http.MethodOptions {
		// If the request is an OPTIONS request with an Access-Control-Request-Method header,
		// and Origin headers, then it is a CORS preflight request,
		// and we need to build a custom response: https://www.w3.org/TR/cors/#preflight-request
		allowed, match := s.isOriginAllowed(originHeader)
		if allowed {
			rw.Header().Set("Access-Control-Allow-Origin", match)
		}

		// Only advertise credentialed CORS to an allowlisted origin. Emitting
		// Access-Control-Allow-Credentials for an unmatched origin is the
		// near-account-takeover class (it pairs with a reflected origin).
		if allowed && s.headers.AccessControlAllowCredentials {
			rw.Header().Set("Access-Control-Allow-Credentials", "true")
		}

		allowHeaders := strings.Join(s.headers.AccessControlAllowHeaders, ",")
		if allowHeaders != "" {
			rw.Header().Set("Access-Control-Allow-Headers", allowHeaders)
		}

		allowMethods := strings.Join(s.headers.AccessControlAllowMethods, ",")
		if allowMethods != "" {
			rw.Header().Set("Access-Control-Allow-Methods", allowMethods)
		}

		rw.Header().Set("Access-Control-Max-Age", strconv.Itoa(int(s.headers.AccessControlMaxAge)))
		return true
	}

	return false
}

func (s *Header) isOriginAllowed(origin string) (bool, string) {
	for _, item := range s.headers.AccessControlAllowOriginList {
		if item == "*" || item == origin {
			return true, item
		}
	}

	for _, regex := range s.allowOriginRegexes {
		if regex.MatchString(origin) {
			return true, origin
		}
	}

	return false, ""
}

// anchorOriginRegex forces a configured origin pattern to match the WHOLE
// origin, never a substring. regexp.MatchString is unanchored, so an operator
// pattern like `https://([a-z0-9-]+\.)?hanzo\.ai` matches the attacker origin
// `https://hanzo.ai.evil.com` (found as a prefix) and would reflect it — the
// credentialed-CORS hole. We wrap every pattern in `^(?:…)$` so the match is
// full-string. The `(?:…)` group keeps top-level alternation intact (`a|b`
// would otherwise anchor as `^a|b$`). Any anchors the operator already added
// are stripped first so the result is never a doubly-anchored, never-matching
// `^(?:^…$)$`. Anchoring in code is defense in depth: even a mis-authored,
// unanchored CRD/middleware config can no longer re-open the hole.
func anchorOriginRegex(pattern string) string {
	p := strings.TrimPrefix(pattern, "^")
	p = strings.TrimSuffix(p, "$")
	return "^(?:" + p + ")$"
}
