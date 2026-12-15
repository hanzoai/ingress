package headers

import (
	"bufio"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"hanzo.ai/ingress/pkg/config/dynamic"
)

func TestNewHeader_customRequestHeader(t *testing.T) {
	testCases := []struct {
		desc     string
		cfg      dynamic.Headers
		expected http.Header
	}{
		{
			desc: "adds a header",
			cfg: dynamic.Headers{
				CustomRequestHeaders: map[string]string{
					"X-Custom-Request-Header": "test_request",
				},
			},
			expected: http.Header{"Foo": []string{"bar"}, "X-Custom-Request-Header": []string{"test_request"}},
		},
		{
			desc: "delete a header",
			cfg: dynamic.Headers{
				CustomRequestHeaders: map[string]string{
					"X-Forwarded-For":         "",
					"X-Custom-Request-Header": "",
					"Foo":                     "",
				},
			},
			expected: http.Header{
				"X-Forwarded-For": nil,
			},
		},
		{
			desc: "override a header",
			cfg: dynamic.Headers{
				CustomRequestHeaders: map[string]string{
					"Foo": "test",
				},
			},
			expected: http.Header{"Foo": []string{"test"}},
		},
	}

	emptyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			mid, err := NewHeader(emptyHandler, test.cfg)
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/foo", nil)
			req.Header.Set("Foo", "bar")

			rw := httptest.NewRecorder()

			mid.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, test.expected, req.Header)
		})
	}
}

func TestNewHeader_customRequestHeader_Host(t *testing.T) {
	testCases := []struct {
		desc            string
		customHeaders   map[string]string
		expectedHost    string
		expectedURLHost string
	}{
		{
			desc:            "standard Host header",
			customHeaders:   map[string]string{},
			expectedHost:    "example.org",
			expectedURLHost: "example.org",
		},
		{
			desc: "custom Host header",
			customHeaders: map[string]string{
				"Host": "example.com",
			},
			expectedHost:    "example.com",
			expectedURLHost: "example.org",
		},
	}

	emptyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			mid, err := NewHeader(emptyHandler, dynamic.Headers{CustomRequestHeaders: test.customHeaders})
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "http://example.org/foo", nil)

			rw := httptest.NewRecorder()

			mid.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, test.expectedHost, req.Host)
			assert.Equal(t, test.expectedURLHost, req.URL.Host)
		})
	}
}

func TestNewHeader_CORSPreflights(t *testing.T) {
	testCases := []struct {
		desc           string
		cfg            dynamic.Headers
		requestHeaders http.Header
		expected       http.Header
	}{
		{
			desc: "Test Simple Preflight",
			cfg: dynamic.Headers{
				AccessControlAllowMethods:    []string{"GET", "OPTIONS", "PUT"},
				AccessControlAllowOriginList: []string{"https://foo.bar.org"},
				AccessControlMaxAge:          600,
			},
			requestHeaders: map[string][]string{
				"Access-Control-Request-Headers": {"origin"},
				"Access-Control-Request-Method":  {"GET", "OPTIONS"},
				"Origin":                         {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Content-Length":               {"0"},
				"Access-Control-Allow-Origin":  {"https://foo.bar.org"},
				"Access-Control-Max-Age":       {"600"},
				"Access-Control-Allow-Methods": {"GET,OPTIONS,PUT"},
			},
		},
		{
			desc: "Wildcard origin Preflight",
			cfg: dynamic.Headers{
				AccessControlAllowMethods:    []string{"GET", "OPTIONS", "PUT"},
				AccessControlAllowOriginList: []string{"*"},
				AccessControlMaxAge:          600,
			},
			requestHeaders: map[string][]string{
				"Access-Control-Request-Headers": {"origin"},
				"Access-Control-Request-Method":  {"GET", "OPTIONS"},
				"Origin":                         {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Content-Length":               {"0"},
				"Access-Control-Allow-Origin":  {"*"},
				"Access-Control-Max-Age":       {"600"},
				"Access-Control-Allow-Methods": {"GET,OPTIONS,PUT"},
			},
		},
		{
			desc: "Allow Credentials Preflight",
			cfg: dynamic.Headers{
				AccessControlAllowMethods:     []string{"GET", "OPTIONS", "PUT"},
				AccessControlAllowOriginList:  []string{"*"},
				AccessControlAllowCredentials: true,
				AccessControlMaxAge:           600,
			},
			requestHeaders: map[string][]string{
				"Access-Control-Request-Headers": {"origin"},
				"Access-Control-Request-Method":  {"GET", "OPTIONS"},
				"Origin":                         {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Content-Length":                   {"0"},
				"Access-Control-Allow-Origin":      {"*"},
				"Access-Control-Max-Age":           {"600"},
				"Access-Control-Allow-Methods":     {"GET,OPTIONS,PUT"},
				"Access-Control-Allow-Credentials": {"true"},
			},
		},
		{
			desc: "Allow Headers Preflight",
			cfg: dynamic.Headers{
				AccessControlAllowMethods:    []string{"GET", "OPTIONS", "PUT"},
				AccessControlAllowOriginList: []string{"*"},
				AccessControlAllowHeaders:    []string{"origin", "X-Forwarded-For"},
				AccessControlMaxAge:          600,
			},
			requestHeaders: map[string][]string{
				"Access-Control-Request-Headers": {"origin"},
				"Access-Control-Request-Method":  {"GET", "OPTIONS"},
				"Origin":                         {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Content-Length":               {"0"},
				"Access-Control-Allow-Origin":  {"*"},
				"Access-Control-Max-Age":       {"600"},
				"Access-Control-Allow-Methods": {"GET,OPTIONS,PUT"},
				"Access-Control-Allow-Headers": {"origin,X-Forwarded-For"},
			},
		},
		{
			desc: "No Request Headers Preflight",
			cfg: dynamic.Headers{
				AccessControlAllowMethods:    []string{"GET", "OPTIONS", "PUT"},
				AccessControlAllowOriginList: []string{"*"},
				AccessControlAllowHeaders:    []string{"origin", "X-Forwarded-For"},
				AccessControlMaxAge:          600,
			},
			requestHeaders: map[string][]string{
				"Access-Control-Request-Method": {"GET", "OPTIONS"},
				"Origin":                        {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Content-Length":               {"0"},
				"Access-Control-Allow-Origin":  {"*"},
				"Access-Control-Max-Age":       {"600"},
				"Access-Control-Allow-Methods": {"GET,OPTIONS,PUT"},
				"Access-Control-Allow-Headers": {"origin,X-Forwarded-For"},
			},
		},
	}

	emptyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			mid, err := NewHeader(emptyHandler, test.cfg)
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodOptions, "/foo", nil)
			req.Header = test.requestHeaders

			rw := httptest.NewRecorder()

			mid.ServeHTTP(rw, req)

			assert.Equal(t, test.expected, rw.Result().Header)
		})
	}
}

func TestNewHeader_CORSResponses(t *testing.T) {
	emptyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })

	testCases := []struct {
		desc           string
		next           http.Handler
		cfg            dynamic.Headers
		requestHeaders http.Header
		expected       http.Header
		expectedError  bool
	}{
		{
			desc: "Test Simple Request",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginList: []string{"https://foo.bar.org"},
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Access-Control-Allow-Origin": {"https://foo.bar.org"},
			},
		},
		{
			desc: "Wildcard origin Request",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginList: []string{"*"},
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Access-Control-Allow-Origin": {"*"},
			},
		},
		{
			desc: "Regexp Origin Request",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginListRegex: []string{"^https?://([a-z]+)\\.bar\\.org$"},
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Access-Control-Allow-Origin": {"https://foo.bar.org"},
			},
		},
		{
			// An unanchored config pattern must NOT substring-match the origin.
			// Before anchorOriginRegex, "([a-z]+)\.bar" matched *inside*
			// "https://foo.bar.org" and reflected it — the credentialed-CORS
			// hole. Every pattern is now wrapped in ^(?:…)$, so a partial
			// pattern can never reflect a foreign origin.
			desc: "Partial Regexp Origin Request is not substring-matched",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginListRegex: []string{"([a-z]+)\\.bar"},
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expected: map[string][]string{},
		},
		{
			// Regression for the live near-ATO: the ingress cors-allow-all
			// pattern is the UNANCHORED "https://([a-z0-9-]+\.)?hanzo\.ai".
			// Unanchored, it matches the attacker origin
			// "https://hanzo.ai.evil.com" as a prefix and reflects it with
			// credentials. Anchoring rejects it.
			desc: "Credentialed CORS: attacker suffix origin hanzo.ai.evil.com rejected",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginListRegex: []string{"https://([a-z0-9-]+\\.)?hanzo\\.ai"},
				AccessControlAllowCredentials:     true,
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://hanzo.ai.evil.com"},
			},
			expected: map[string][]string{},
		},
		{
			desc: "Credentialed CORS: null origin rejected (no reflect, no credentials)",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginListRegex: []string{"https://([a-z0-9-]+\\.)?hanzo\\.ai"},
				AccessControlAllowCredentials:     true,
			},
			requestHeaders: map[string][]string{
				"Origin": {"null"},
			},
			expected: map[string][]string{},
		},
		{
			// Credentials are emitted ONLY alongside a matched origin.
			desc: "Credentialed CORS: allowlisted subdomain reflects origin + credentials",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginListRegex: []string{"https://([a-z0-9-]+\\.)?hanzo\\.ai"},
				AccessControlAllowCredentials:     true,
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://console.hanzo.ai"},
			},
			expected: map[string][]string{
				"Access-Control-Allow-Origin":      {"https://console.hanzo.ai"},
				"Access-Control-Allow-Credentials": {"true"},
			},
		},
		{
			desc: "Regexp Malformed Origin Request",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginListRegex: []string{"a(b"},
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expectedError: true,
		},
		{
			desc: "Regexp Origin Request without matching",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginListRegex: []string{"([a-z]+)\\.bar\\.org"},
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://bar.org"},
			},
			expected: map[string][]string{},
		},
		{
			desc: "Empty origin Request",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginList: []string{"https://foo.bar.org"},
			},
			requestHeaders: map[string][]string{},
			expected:       map[string][]string{},
		},
		{
			desc:           "Not Defined origin Request",
			next:           emptyHandler,
			requestHeaders: map[string][]string{},
			expected:       map[string][]string{},
		},
		{
			desc: "Allow Credentials Request",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginList:  []string{"*"},
				AccessControlAllowCredentials: true,
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Access-Control-Allow-Origin":      {"*"},
				"Access-Control-Allow-Credentials": {"true"},
			},
		},
		{
			desc: "Expose Headers Request",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginList: []string{"*"},
				AccessControlExposeHeaders:   []string{"origin", "X-Forwarded-For"},
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Access-Control-Allow-Origin":   {"*"},
				"Access-Control-Expose-Headers": {"origin,X-Forwarded-For"},
			},
		},
		{
			desc: "Test Simple Request with Vary Headers",
			next: emptyHandler,
			cfg: dynamic.Headers{
				AccessControlAllowOriginList: []string{"https://foo.bar.org"},
				AddVaryHeader:                true,
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Access-Control-Allow-Origin": {"https://foo.bar.org"},
				"Vary":                        {"Origin"},
			},
		},
		{
			desc: "Test Simple Request with Vary Headers and non-empty response",
			next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// nonEmptyHandler
				w.Header().Set("Vary", "Testing")
				w.WriteHeader(http.StatusOK)
			}),
			cfg: dynamic.Headers{
				AccessControlAllowOriginList: []string{"https://foo.bar.org"},
				AddVaryHeader:                true,
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Access-Control-Allow-Origin": {"https://foo.bar.org"},
				"Vary":                        {"Testing,Origin"},
			},
		},
		{
			desc: "Test Simple Request with Vary Headers and existing vary:origin response",
			next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// existingOriginHandler
				w.Header().Set("Vary", "Origin")
				w.WriteHeader(http.StatusOK)
			}),
			cfg: dynamic.Headers{
				AccessControlAllowOriginList: []string{"https://foo.bar.org"},
				AddVaryHeader:                true,
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Access-Control-Allow-Origin": {"https://foo.bar.org"},
				"Vary":                        {"Origin"},
			},
		},
		{
			desc: "Test Simple Request with non-empty response: set ACAO",
			next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// existingAccessControlAllowOriginHandlerSet
				w.Header().Set("Access-Control-Allow-Origin", "http://foo.bar.org")
				w.WriteHeader(http.StatusOK)
			}),
			cfg: dynamic.Headers{
				AccessControlAllowOriginList: []string{"*"},
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Access-Control-Allow-Origin": {"*"},
			},
		},
		{
			desc: "Test Simple Request with non-empty response: add ACAO",
			next: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// existingAccessControlAllowOriginHandlerAdd
				w.Header().Add("Access-Control-Allow-Origin", "http://foo.bar.org")
				w.WriteHeader(http.StatusOK)
			}),
			cfg: dynamic.Headers{
				AccessControlAllowOriginList: []string{"*"},
			},
			requestHeaders: map[string][]string{
				"Origin": {"https://foo.bar.org"},
			},
			expected: map[string][]string{
				"Access-Control-Allow-Origin": {"*"},
			},
		},
		{
			desc: "Test Simple CustomRequestHeaders Not Hijacked by CORS",
			next: emptyHandler,
			cfg: dynamic.Headers{
				CustomRequestHeaders: map[string]string{"foo": "bar"},
			},
			requestHeaders: map[string][]string{
				"Access-Control-Request-Headers": {"origin"},
				"Access-Control-Request-Method":  {"GET", "OPTIONS"},
				"Origin":                         {"https://foo.bar.org"},
			},
			expected: map[string][]string{},
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			mid, err := NewHeader(test.next, test.cfg)
			if test.expectedError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/foo", nil)
			req.Header = test.requestHeaders

			rw := httptest.NewRecorder()

			mid.ServeHTTP(rw, req)

			assert.Equal(t, test.expected, rw.Result().Header)
		})
	}
}

// TestCORSPreflightCredentialsGated proves the preflight (OPTIONS) path emits
// Access-Control-Allow-Origin and Access-Control-Allow-Credentials ONLY for an
// allowlisted origin — never for an attacker origin that suffixes an
// unanchored brand pattern, and never for the "null" origin.
func TestCORSPreflightCredentialsGated(t *testing.T) {
	emptyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	cfg := dynamic.Headers{
		// The exact shape shipped by the ingress cors-allow-all middleware.
		AccessControlAllowOriginListRegex: []string{"https://([a-z0-9-]+\\.)?hanzo\\.ai"},
		AccessControlAllowCredentials:     true,
		AccessControlAllowMethods:         []string{"GET", "POST", "OPTIONS"},
		AccessControlMaxAge:               86400,
	}

	cases := []struct {
		desc         string
		origin       string
		wantOrigin   string // "" => header must be absent
		wantCredsSet bool
	}{
		{"allowlisted apex", "https://hanzo.ai", "https://hanzo.ai", true},
		{"allowlisted subdomain", "https://console.hanzo.ai", "https://console.hanzo.ai", true},
		{"attacker suffix", "https://hanzo.ai.evil.com", "", false},
		{"unrelated origin", "https://evil.example.com", "", false},
		{"null origin", "null", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			mid, err := NewHeader(emptyHandler, cfg)
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodOptions, "/foo", nil)
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Access-Control-Request-Method", "GET")

			rw := httptest.NewRecorder()
			mid.ServeHTTP(rw, req)
			h := rw.Result().Header

			assert.Equal(t, tc.wantOrigin, h.Get("Access-Control-Allow-Origin"),
				"Access-Control-Allow-Origin for origin %q", tc.origin)
			if tc.wantCredsSet {
				assert.Equal(t, "true", h.Get("Access-Control-Allow-Credentials"),
					"credentials must be advertised to an allowlisted origin")
			} else {
				assert.Empty(t, h.Get("Access-Control-Allow-Credentials"),
					"credentials MUST NOT be advertised to a non-allowlisted origin %q", tc.origin)
			}
		})
	}
}

func TestNewHeader_customResponseHeaders(t *testing.T) {
	testCases := []struct {
		desc     string
		config   map[string]string
		expected http.Header
	}{
		{
			desc: "Test Simple Response",
			config: map[string]string{
				"Testing":  "foo",
				"Testing2": "bar",
			},
			expected: map[string][]string{
				"Foo":      {"bar"},
				"Testing":  {"foo"},
				"Testing2": {"bar"},
			},
		},
		{
			desc: "empty Custom Header",
			config: map[string]string{
				"Testing":  "foo",
				"Testing2": "",
			},
			expected: map[string][]string{
				"Foo":     {"bar"},
				"Testing": {"foo"},
			},
		},
		{
			desc: "Deleting Custom Header",
			config: map[string]string{
				"Testing": "foo",
				"Foo":     "",
			},
			expected: map[string][]string{
				"Testing": {"foo"},
			},
		},
	}

	emptyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Foo", "bar")
		w.WriteHeader(http.StatusOK)
	})

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			mid, err := NewHeader(emptyHandler, dynamic.Headers{CustomResponseHeaders: test.config})
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/foo", nil)

			rw := httptest.NewRecorder()

			mid.ServeHTTP(rw, req)

			assert.Equal(t, test.expected, rw.Result().Header)
		})
	}
}

func TestNewHeader_CORSOnErrorResponses(t *testing.T) {
	cfg := dynamic.Headers{
		AccessControlAllowOriginList:  []string{"https://hanzo.app"},
		AccessControlAllowCredentials: true,
		AccessControlExposeHeaders:    []string{"X-Request-Id"},
		AddVaryHeader:                 true,
	}

	t.Run("502 Bad Gateway for allowlisted origin sets CORS headers", func(t *testing.T) {
		badGatewayHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("Bad Gateway"))
		})

		mid, err := NewHeader(badGatewayHandler, cfg)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
		req.Header.Set("Origin", "https://hanzo.app")

		rw := httptest.NewRecorder()
		mid.ServeHTTP(rw, req)

		res := rw.Result()
		assert.Equal(t, http.StatusBadGateway, res.StatusCode)
		assert.Equal(t, "https://hanzo.app", res.Header.Get("Access-Control-Allow-Origin"))
		assert.Equal(t, "true", res.Header.Get("Access-Control-Allow-Credentials"))
		assert.Equal(t, "X-Request-Id", res.Header.Get("Access-Control-Expose-Headers"))
		assert.Contains(t, res.Header.Get("Vary"), "Origin")
		assert.Len(t, res.Header.Values("Access-Control-Allow-Origin"), 1)
		assert.Len(t, res.Header.Values("Access-Control-Allow-Credentials"), 1)
	})

	t.Run("502 Bad Gateway for untrusted origin omits ACAO and ACAC", func(t *testing.T) {
		badGatewayHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("Bad Gateway"))
		})

		mid, err := NewHeader(badGatewayHandler, cfg)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
		req.Header.Set("Origin", "https://evil.example")

		rw := httptest.NewRecorder()
		mid.ServeHTTP(rw, req)

		res := rw.Result()
		assert.Equal(t, http.StatusBadGateway, res.StatusCode)
		assert.Empty(t, res.Header.Get("Access-Control-Allow-Origin"))
		assert.Empty(t, res.Header.Get("Access-Control-Allow-Credentials"))
	})

	t.Run("503 and 504 error responses for allowlisted origin preserve CORS and do not duplicate Vary", func(t *testing.T) {
		for _, status := range []int{http.StatusServiceUnavailable, http.StatusGatewayTimeout} {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Vary", "Accept-Encoding, Origin")
				w.WriteHeader(status)
				_, _ = w.Write([]byte(http.StatusText(status)))
			})

			mid, err := NewHeader(handler, cfg)
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
			req.Header.Set("Origin", "https://hanzo.app")

			rw := httptest.NewRecorder()
			mid.ServeHTTP(rw, req)

			res := rw.Result()
			assert.Equal(t, status, res.StatusCode)
			assert.Equal(t, "https://hanzo.app", res.Header.Get("Access-Control-Allow-Origin"))
			assert.Equal(t, "true", res.Header.Get("Access-Control-Allow-Credentials"))
			assert.Equal(t, "Accept-Encoding, Origin", res.Header.Get("Vary"))
		}
	})

	t.Run("ReverseProxy ErrorHandler 502 receives validated CORS headers", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		closedAddr := ln.Addr().String()
		require.NoError(t, ln.Close())

		target, err := url.Parse("http://" + closedAddr)
		require.NoError(t, err)
		proxy := httputil.NewSingleHostReverseProxy(target)

		mid, err := NewHeader(proxy, cfg)
		require.NoError(t, err)

		req := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
		req.Header.Set("Origin", "https://hanzo.app")

		rw := httptest.NewRecorder()
		mid.ServeHTTP(rw, req)

		res := rw.Result()
		assert.Equal(t, http.StatusBadGateway, res.StatusCode)
		assert.Equal(t, "https://hanzo.app", res.Header.Get("Access-Control-Allow-Origin"))
		assert.Equal(t, "true", res.Header.Get("Access-Control-Allow-Credentials"))
		assert.Contains(t, res.Header.Get("Vary"), "Origin")
	})
}

type mockFlusherHijackerRW struct {
	*httptest.ResponseRecorder
	flushed  bool
	hijacked bool
}

func (m *mockFlusherHijackerRW) Flush() {
	m.flushed = true
	m.ResponseRecorder.Flush()
}

func (m *mockFlusherHijackerRW) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	m.hijacked = true
	return nil, nil, nil
}

func TestCorsResponseWriter_DirectFallbackAndInterfaces(t *testing.T) {
	cfg := dynamic.Headers{
		AccessControlAllowOriginList:  []string{"https://hanzo.app"},
		AccessControlAllowCredentials: true,
		AccessControlExposeHeaders:    []string{"X-Request-Id"},
		AddVaryHeader:                 true,
	}

	mid, err := NewHeader(nil, cfg)
	require.NoError(t, err)

	t.Run("applies validated CORS headers on direct WriteHeader without ModifyResponse", func(t *testing.T) {
		base := &mockFlusherHijackerRW{ResponseRecorder: httptest.NewRecorder()}
		crw := newCorsResponseWriter(base, mid, "https://hanzo.app")

		crw.WriteHeader(http.StatusBadGateway)
		_, writeErr := crw.Write([]byte("Bad Gateway"))
		require.NoError(t, writeErr)

		assert.Equal(t, http.StatusBadGateway, base.Code)
		assert.Equal(t, "https://hanzo.app", base.Header().Get("Access-Control-Allow-Origin"))
		assert.Equal(t, "true", base.Header().Get("Access-Control-Allow-Credentials"))
		assert.Equal(t, "X-Request-Id", base.Header().Get("Access-Control-Expose-Headers"))
		assert.Equal(t, "Origin", base.Header().Get("Vary"))

		var _ http.Flusher = crw
		var _ http.Hijacker = crw
		assert.Same(t, base, crw.Unwrap())

		crw.Flush()
		assert.True(t, base.flushed)

		_, _, hijackErr := crw.Hijack()
		require.NoError(t, hijackErr)
		assert.True(t, base.hijacked)
	})

	t.Run("rejects untrusted origin on direct Write without ModifyResponse", func(t *testing.T) {
		base := httptest.NewRecorder()
		crw := newCorsResponseWriter(base, mid, "https://evil.example")

		_, writeErr := crw.Write([]byte("error"))
		require.NoError(t, writeErr)

		assert.Empty(t, base.Header().Get("Access-Control-Allow-Origin"))
		assert.Empty(t, base.Header().Get("Access-Control-Allow-Credentials"))
	})
}
