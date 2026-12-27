package headers

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"

	"github.com/vulcand/oxy/v2/forward"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/middlewares"
)

type headerOp struct {
	key    string
	rawKey string
	value  string
	isHost bool
	isXFF  bool
}

// Header is a middleware that helps setup a few basic security features.
// A single headerOptions struct can be provided to configure which features should be enabled,
// and the ability to override a few of the default values.
type Header struct {
	next               http.Handler
	hasCustomHeaders   bool
	hasCustomResp      bool
	hasCorsHeaders     bool
	headers            *dynamic.Headers
	allowOriginRegexes []*regexp.Regexp
	customReqOps       []headerOp
	customRespOps      []headerOp
	exposeHeaders      string
	allowHeaders       string
	allowMethods       string
	maxAge             string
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

	var customReqOps []headerOp
	if len(cfg.CustomRequestHeaders) > 0 {
		customReqOps = make([]headerOp, 0, len(cfg.CustomRequestHeaders))
		for k, v := range cfg.CustomRequestHeaders {
			customReqOps = append(customReqOps, headerOp{
				key:    textproto.CanonicalMIMEHeaderKey(k),
				rawKey: k,
				value:  v,
				isHost: strings.EqualFold(k, "Host"),
				isXFF:  k == forward.XForwardedFor,
			})
		}
	}

	var customRespOps []headerOp
	if len(cfg.CustomResponseHeaders) > 0 {
		customRespOps = make([]headerOp, 0, len(cfg.CustomResponseHeaders))
		for k, v := range cfg.CustomResponseHeaders {
			customRespOps = append(customRespOps, headerOp{
				key:   textproto.CanonicalMIMEHeaderKey(k),
				value: v,
			})
		}
	}

	return &Header{
		next:               next,
		headers:            &cfg,
		hasCustomHeaders:   hasCustomHeaders,
		hasCustomResp:      len(customRespOps) > 0,
		hasCorsHeaders:     hasCorsHeaders,
		allowOriginRegexes: regexes,
		customReqOps:       customReqOps,
		customRespOps:      customRespOps,
		exposeHeaders:      strings.Join(cfg.AccessControlExposeHeaders, ","),
		allowHeaders:       strings.Join(cfg.AccessControlAllowHeaders, ","),
		allowMethods:       strings.Join(cfg.AccessControlAllowMethods, ","),
		maxAge:             strconv.Itoa(int(cfg.AccessControlMaxAge)),
	}, nil
}

func firstHeaderValue(h http.Header, canonicalKey string) string {
	if vs := h[canonicalKey]; len(vs) > 0 {
		return vs[0]
	}
	return ""
}

func (s *Header) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	// Handle Cors headers and preflight if configured.
	if isPreflight := s.processCorsHeaders(rw, req); isPreflight {
		rw.Header()["Content-Length"] = []string{"0"}
		rw.WriteHeader(http.StatusOK)
		return
	}

	if len(s.customReqOps) > 0 {
		s.modifyCustomRequestHeaders(req)
	}

	// If there is a next, call it.
	if s.next != nil {
		if !s.hasCustomResp && !s.hasCorsHeaders {
			s.next.ServeHTTP(rw, req)
			return
		}
		nextRW := rw
		var corsRW *corsResponseWriter
		if s.hasCorsHeaders {
			if origin := firstHeaderValue(req.Header, "Origin"); origin != "" {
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
	h := res.Header
	// Pre-sized single backing slab for custom response header slices (cap=1
	// prevents downstream append aliasing).
	if n := len(s.customRespOps); n > 0 {
		slab := make([]string, n)
		si := 0
		for _, op := range s.customRespOps {
			if op.value == "" {
				delete(h, op.key)
			} else {
				slab[si] = op.value
				h[op.key] = slab[si : si+1 : si+1]
				si++
			}
		}
	}

	if !s.hasCorsHeaders {
		return nil
	}

	hasOriginReq := res != nil && res.Request != nil
	var originHeader string
	if hasOriginReq {
		originHeader = firstHeaderValue(res.Request.Header, "Origin")
	}
	s.applyCorsHeaders(h, originHeader, hasOriginReq, true)
	return nil
}

// applyCorsHeaders writes the validated CORS response headers onto h.
// When overwrite is true (PostRequestModifyResponseHeaders), configured CORS
// headers replace any values previously set by the backend. When overwrite is
// false (direct/error ResponseWriter fallback), existing headers are preserved
// so nothing is duplicated.
func (s *Header) applyCorsHeaders(h http.Header, originHeader string, checkOrigin bool, overwrite bool) {
	var hv [4]string
	hi := 0
	setHdr := func(k, v string) {
		hv[hi] = v
		h[k] = hv[hi : hi+1 : hi+1]
		hi++
	}

	// Access-Control-Allow-Credentials MUST only be emitted alongside a matched
	// Access-Control-Allow-Origin. Emitting it unconditionally lets a
	// credentialed response pair with a reflected/foreign origin set by another
	// layer (backend or CDN) — the near-account-takeover class. Gate the
	// credentials header on the same allow decision as the origin.
	originAllowed := false
	if checkOrigin {
		allowed, match := s.isOriginAllowed(originHeader)
		originAllowed = allowed

		if allowed && (overwrite || firstHeaderValue(h, "Access-Control-Allow-Origin") == "") {
			setHdr("Access-Control-Allow-Origin", match)
		}
	}

	if originAllowed && s.headers.AccessControlAllowCredentials && (overwrite || firstHeaderValue(h, "Access-Control-Allow-Credentials") == "") {
		setHdr("Access-Control-Allow-Credentials", "true")
	}

	if s.exposeHeaders != "" && (overwrite || firstHeaderValue(h, "Access-Control-Expose-Headers") == "") {
		setHdr("Access-Control-Expose-Headers", s.exposeHeaders)
	}

	if !s.headers.AddVaryHeader {
		return
	}

	addVaryOrigin(h, &hv, &hi)
}

func addVaryOrigin(h http.Header, hv *[4]string, hi *int) {
	values := h["Vary"]
	if len(values) == 0 {
		hv[*hi] = "Origin"
		h["Vary"] = hv[*hi : *hi+1 : *hi+1]
		*hi++
		return
	}
	for _, v := range values {
		rem := v
		for len(rem) > 0 {
			var tok string
			if i := strings.IndexByte(rem, ','); i >= 0 {
				tok, rem = rem[:i], rem[i+1:]
			} else {
				tok, rem = rem, ""
			}
			if strings.EqualFold(strings.TrimSpace(tok), "Origin") {
				return
			}
		}
	}

	var varyHeader string
	if len(values) == 1 {
		if values[0] != "" {
			varyHeader = values[0] + ",Origin"
		} else {
			varyHeader = "Origin"
		}
	} else {
		varyHeader = strings.Join(values, ",")
		if varyHeader != "" {
			varyHeader += ","
		}
		varyHeader += "Origin"
	}

	hv[*hi] = varyHeader
	h["Vary"] = hv[*hi : *hi+1 : *hi+1]
	*hi++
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
	slab := make([]string, len(s.customReqOps))
	si := 0
	for _, op := range s.customReqOps {
		switch {
		// Handling https://github.com/golang/go/commit/ecdbffd4ec68b509998792f120868fec319de59b.
		case op.value == "" && op.isXFF:
			req.Header[op.rawKey] = nil

		case op.value == "":
			delete(req.Header, op.key)

		case op.isHost:
			req.Host = op.value

		default:
			slab[si] = op.value
			req.Header[op.key] = slab[si : si+1 : si+1]
			si++
		}
	}
}

// processCorsHeaders processes the incoming request,
// and returns if it is a preflight request.
// If not a preflight, it handles the preRequestModifyCorsResponseHeaders.
func (s *Header) processCorsHeaders(rw http.ResponseWriter, req *http.Request) bool {
	if !s.hasCorsHeaders || req.Method != http.MethodOptions {
		return false
	}

	reqAcMethod := firstHeaderValue(req.Header, "Access-Control-Request-Method")
	if reqAcMethod == "" {
		return false
	}
	originHeader := firstHeaderValue(req.Header, "Origin")
	if originHeader == "" {
		return false
	}

	// If the request is an OPTIONS request with an Access-Control-Request-Method header,
	// and Origin headers, then it is a CORS preflight request,
	// and we need to build a custom response: https://www.w3.org/TR/cors/#preflight-request
	h := rw.Header()
	var hv [5]string
	hi := 0
	setHdr := func(k, v string) {
		hv[hi] = v
		h[k] = hv[hi : hi+1 : hi+1]
		hi++
	}

	allowed, match := s.isOriginAllowed(originHeader)
	if allowed {
		setHdr("Access-Control-Allow-Origin", match)
	}

	// Only advertise credentialed CORS to an allowlisted origin. Emitting
	// Access-Control-Allow-Credentials for an unmatched origin is the
	// near-account-takeover class (it pairs with a reflected origin).
	if allowed && s.headers.AccessControlAllowCredentials {
		setHdr("Access-Control-Allow-Credentials", "true")
	}

	if s.allowHeaders != "" {
		setHdr("Access-Control-Allow-Headers", s.allowHeaders)
	}

	if s.allowMethods != "" {
		setHdr("Access-Control-Allow-Methods", s.allowMethods)
	}

	setHdr("Access-Control-Max-Age", s.maxAge)
	return true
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
