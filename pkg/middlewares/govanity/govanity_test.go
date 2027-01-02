package govanity

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"hanzo.ai/ingress/pkg/config/dynamic"
)

func fleetConfig() dynamic.GoVanity {
	return dynamic.GoVanity{
		GitHost:    "git.hanzo.ai",
		SourceHost: "factory.hanzo.ai",
		Domains: map[string]string{
			"hanzo.ai":     "hanzoai",
			"lux.network":  "luxfi",
			"zoo.ngo":      "zooai",
			"zap-proto.io": "zap-proto",
		},
	}
}

func TestGoVanity_FleetDomains(t *testing.T) {
	t.Parallel()

	nextCalled := false
	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		nextCalled = true
		rw.WriteHeader(http.StatusTeapot)
	})

	h, err := New(context.Background(), next, fleetConfig(), "go-vanity")
	require.NoError(t, err)

	tests := []struct {
		name       string
		host       string
		target     string
		wantImport string
		wantSource string
		wantRedir  string
	}{
		{
			name:       "hanzo root repo",
			host:       "hanzo.ai",
			target:     "/ha?go-get=1",
			wantImport: `<meta name="go-import" content="hanzo.ai/ha git https://git.hanzo.ai/hanzoai/ha.git">`,
			wantSource: `<meta name="go-source" content="hanzo.ai/ha https://factory.hanzo.ai/hanzoai/ha https://factory.hanzo.ai/hanzoai/ha/src/branch/main{/dir} https://factory.hanzo.ai/hanzoai/ha/src/branch/main{/dir}/{file}#L{line}">`,
			wantRedir:  `<meta http-equiv="refresh" content="0; url=https://factory.hanzo.ai/hanzoai/ha">`,
		},
		{
			name:       "hanzo deep subpackage",
			host:       "hanzo.ai",
			target:     "/ha/subpkg/deep?go-get=1",
			wantImport: `<meta name="go-import" content="hanzo.ai/ha git https://git.hanzo.ai/hanzoai/ha.git">`,
			wantSource: `<meta name="go-source" content="hanzo.ai/ha https://factory.hanzo.ai/hanzoai/ha https://factory.hanzo.ai/hanzoai/ha/src/branch/main{/dir} https://factory.hanzo.ai/hanzoai/ha/src/branch/main{/dir}/{file}#L{line}">`,
			wantRedir:  `<meta http-equiv="refresh" content="0; url=https://factory.hanzo.ai/hanzoai/ha">`,
		},
		{
			name:       "www.lux.network strips www",
			host:       "www.lux.network",
			target:     "/crypto?go-get=1",
			wantImport: `<meta name="go-import" content="lux.network/crypto git https://git.hanzo.ai/luxfi/crypto.git">`,
			wantSource: `<meta name="go-source" content="lux.network/crypto https://factory.hanzo.ai/luxfi/crypto https://factory.hanzo.ai/luxfi/crypto/src/branch/main{/dir} https://factory.hanzo.ai/luxfi/crypto/src/branch/main{/dir}/{file}#L{line}">`,
			wantRedir:  `<meta http-equiv="refresh" content="0; url=https://factory.hanzo.ai/luxfi/crypto">`,
		},
		{
			name:       "uppercase www host with port",
			host:       "WWW.LUX.NETWORK:443",
			target:     "/crypto?foo=bar&go-get=1",
			wantImport: `<meta name="go-import" content="lux.network/crypto git https://git.hanzo.ai/luxfi/crypto.git">`,
			wantSource: `<meta name="go-source" content="lux.network/crypto https://factory.hanzo.ai/luxfi/crypto https://factory.hanzo.ai/luxfi/crypto/src/branch/main{/dir} https://factory.hanzo.ai/luxfi/crypto/src/branch/main{/dir}/{file}#L{line}">`,
			wantRedir:  `<meta http-equiv="refresh" content="0; url=https://factory.hanzo.ai/luxfi/crypto">`,
		},
		{
			name:       "zoo.ngo cli",
			host:       "zoo.ngo",
			target:     "/cli?go-get=1",
			wantImport: `<meta name="go-import" content="zoo.ngo/cli git https://git.hanzo.ai/zooai/cli.git">`,
			wantSource: `<meta name="go-source" content="zoo.ngo/cli https://factory.hanzo.ai/zooai/cli https://factory.hanzo.ai/zooai/cli/src/branch/main{/dir} https://factory.hanzo.ai/zooai/cli/src/branch/main{/dir}/{file}#L{line}">`,
			wantRedir:  `<meta http-equiv="refresh" content="0; url=https://factory.hanzo.ai/zooai/cli">`,
		},
		{
			name:       "zap-proto.io go",
			host:       "zap-proto.io",
			target:     "/go?go-get=1",
			wantImport: `<meta name="go-import" content="zap-proto.io/go git https://git.hanzo.ai/zap-proto/go.git">`,
			wantSource: `<meta name="go-source" content="zap-proto.io/go https://factory.hanzo.ai/zap-proto/go https://factory.hanzo.ai/zap-proto/go/src/branch/main{/dir} https://factory.hanzo.ai/zap-proto/go/src/branch/main{/dir}/{file}#L{line}">`,
			wantRedir:  `<meta http-equiv="refresh" content="0; url=https://factory.hanzo.ai/zap-proto/go">`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://"+tc.host+tc.target, nil)
			req.Host = tc.host
			rw := httptest.NewRecorder()

			h.ServeHTTP(rw, req)

			require.False(t, nextCalled, "next handler should not be called for matched vanity requests")
			assert.Equal(t, http.StatusOK, rw.Code)
			assert.Equal(t, "text/html; charset=utf-8", rw.Header().Get("Content-Type"))
			assert.Equal(t, "public, max-age=300", rw.Header().Get("Cache-Control"))
			assert.Equal(t, "nosniff", rw.Header().Get("X-Content-Type-Options"))
			assert.Equal(t, strconv.Itoa(rw.Body.Len()), rw.Header().Get("Content-Length"))

			body := rw.Body.String()
			assert.Contains(t, body, tc.wantImport)
			assert.Contains(t, body, tc.wantSource)
			assert.Contains(t, body, tc.wantRedir)
		})
	}
}

func TestGoVanity_Passthrough(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		method string
		host   string
		target string
	}{
		{name: "normal page no query", method: http.MethodGet, host: "hanzo.ai", target: "/ha"},
		{name: "normal page with query", method: http.MethodGet, host: "hanzo.ai", target: "/ha?page=2&sort=asc"},
		{name: "go-get=0", method: http.MethodGet, host: "hanzo.ai", target: "/ha?go-get=0"},
		{name: "go-get=10", method: http.MethodGet, host: "hanzo.ai", target: "/ha?go-get=10"},
		{name: "go-get=0 before go-get=1", method: http.MethodGet, host: "hanzo.ai", target: "/ha?go-get=0&go-get=1"},
		{name: "go-get in value only", method: http.MethodGet, host: "hanzo.ai", target: "/ha?foo=go-get=1"},
		{name: "POST with go-get=1", method: http.MethodPost, host: "hanzo.ai", target: "/ha?go-get=1"},
		{name: "unmapped host", method: http.MethodGet, host: "example.com", target: "/ha?go-get=1"},
		{name: "unmapped host root", method: http.MethodGet, host: "example.com", target: "/?go-get=1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			called := false
			next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				called = true
				rw.WriteHeader(http.StatusAccepted)
				_, _ = rw.Write([]byte("upstream"))
			})

			h, err := New(context.Background(), next, fleetConfig(), "go-vanity")
			require.NoError(t, err)

			req := httptest.NewRequest(tc.method, "https://"+tc.host+tc.target, nil)
			req.Host = tc.host
			rw := httptest.NewRecorder()

			h.ServeHTTP(rw, req)

			assert.True(t, called, "expected request to pass through to next")
			assert.Equal(t, http.StatusAccepted, rw.Code)
			assert.Equal(t, "upstream", rw.Body.String())
		})
	}
}

func TestGoVanity_InvalidSlugsFailClosed(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		path string
	}{
		{name: "empty root", path: "/"},
		{name: "double leading slash", path: "//ha"},
		{name: "dotdot traversal", path: "/../etc"},
		{name: "nested dotdot traversal", path: "/ha/../etc"},
		{name: "xss script tag", path: "/<script>alert(1)</script>"},
		{name: "xss quote break", path: "/foo\"onload=\"alert(1)"},
		{name: "leading dot", path: "/.hidden"},
		{name: "leading dash", path: "/-flag"},
		{name: "space in slug", path: "/foo bar"},
		{name: "too long slug", path: "/" + strings.Repeat("a", 129)},
	}

	next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		t.Fatal("next handler must not be called for invalid slug on mapped domain")
	})

	h, err := New(context.Background(), next, fleetConfig(), "go-vanity")
	require.NoError(t, err)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/?go-get=1", nil)
			req.URL.Path = tc.path
			req.Host = "hanzo.ai"
			rw := httptest.NewRecorder()

			h.ServeHTTP(rw, req)

			assert.Equal(t, http.StatusNotFound, rw.Code)
			assert.NotContains(t, rw.Body.String(), "<script>")
			assert.NotContains(t, rw.Body.String(), "go-import")
		})
	}
}

func TestGoVanity_PerOrgOverrides(t *testing.T) {
	t.Parallel()

	cfg := dynamic.GoVanity{
		GitHost:       "git.hanzo.ai",
		SourceHost:    "factory.hanzo.ai",
		DefaultBranch: "main",
		Domains: map[string]string{
			"hanzo.ai": "hanzoai",
		},
		Orgs: map[string]dynamic.GoVanityOrg{
			"lux.network": {
				Org:           "luxfi",
				GitHost:       "git.lux.network",
				Branch:        "master",
				CacheControl:  "public, max-age=600",
				RepoOverrides: map[string]string{"sdk": "go-sdk"},
			},
			"hg.example.org": {
				Org:     "exorg",
				GitHost: "hg.example.org",
				VCS:     "hg",
			},
		},
	}

	h, err := New(context.Background(), http.NotFoundHandler(), cfg, "go-vanity")
	require.NoError(t, err)

	t.Run("org override with repoOverrides and inherited sourceHost from org gitHost", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://lux.network/sdk/v2?go-get=1", nil)
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)

		require.Equal(t, http.StatusOK, rw.Code)
		assert.Equal(t, "public, max-age=600", rw.Header().Get("Cache-Control"))
		body := rw.Body.String()
		assert.Contains(t, body, `<meta name="go-import" content="lux.network/sdk git https://git.lux.network/luxfi/go-sdk.git">`)
		assert.Contains(t, body, `<meta name="go-source" content="lux.network/sdk https://git.lux.network/luxfi/go-sdk https://git.lux.network/luxfi/go-sdk/src/branch/master{/dir} https://git.lux.network/luxfi/go-sdk/src/branch/master{/dir}/{file}#L{line}">`)
		assert.Contains(t, body, `<meta http-equiv="refresh" content="0; url=https://git.lux.network/luxfi/go-sdk">`)
	})

	t.Run("non-git vcs omits .git suffix", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://hg.example.org/tools?go-get=1", nil)
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)

		require.Equal(t, http.StatusOK, rw.Code)
		assert.Contains(t, rw.Body.String(), `<meta name="go-import" content="hg.example.org/tools hg https://hg.example.org/exorg/tools">`)
	})
}

func TestGoVanity_SingleOrgModeAndHeadAndCache(t *testing.T) {
	t.Parallel()

	t.Run("single org mode defaults sourceHost to gitHost and rejects bad Host", func(t *testing.T) {
		nextCalled := false
		next := http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			nextCalled = true
			rw.WriteHeader(http.StatusOK)
		})

		h, err := New(context.Background(), next, dynamic.GoVanity{
			GitHost:   "git.hanzo.ai",
			Org:       "hanzoai",
			CacheSize: -1, // uncached pool render path
		}, "single-org")
		require.NoError(t, err)

		// Valid host serves vanity HTML.
		req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/ingress?go-get=1", nil)
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, req)
		require.Equal(t, http.StatusOK, rw.Code)
		assert.Contains(t, rw.Body.String(), `content="hanzo.ai/ingress git https://git.hanzo.ai/hanzoai/ingress.git"`)
		assert.Contains(t, rw.Body.String(), `url=https://git.hanzo.ai/hanzoai/ingress`)

		// HEAD returns headers and empty body.
		headReq := httptest.NewRequest(http.MethodHead, "https://hanzo.ai/ingress?go-get=1", nil)
		headRW := httptest.NewRecorder()
		h.ServeHTTP(headRW, headReq)
		require.Equal(t, http.StatusOK, headRW.Code)
		assert.Empty(t, headRW.Body.Bytes())
		assert.NotEmpty(t, headRW.Header().Get("Content-Length"))

		// Malicious Host does not reflect into vanity response.
		badReq := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/ingress?go-get=1", nil)
		badReq.Host = `"><script>alert(1)</script>`
		badRW := httptest.NewRecorder()
		h.ServeHTTP(badRW, badReq)
		assert.True(t, nextCalled)
		assert.NotContains(t, badRW.Body.String(), "<script>")
	})

	t.Run("bounded cache evicts cleanly under concurrency", func(t *testing.T) {
		h, err := New(context.Background(), http.NotFoundHandler(), dynamic.GoVanity{
			GitHost:    "git.hanzo.ai",
			SourceHost: "factory.hanzo.ai",
			Domains:    map[string]string{"hanzo.ai": "hanzoai"},
			CacheSize:  4,
		}, "cached")
		require.NoError(t, err)

		var wg sync.WaitGroup
		repos := []string{"ha", "ingress", "base", "iam", "kms", "router", "sdk", "cli"}
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func(worker int) {
				defer wg.Done()
				for j := 0; j < 50; j++ {
					repo := repos[(worker+j)%len(repos)]
					req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/"+repo+"?go-get=1", nil)
					rw := httptest.NewRecorder()
					h.ServeHTTP(rw, req)
					assert.Equal(t, http.StatusOK, rw.Code)
					assert.Contains(t, rw.Body.String(), "hanzo.ai/"+repo+" git https://git.hanzo.ai/hanzoai/"+repo+".git")
				}
			}(i)
		}
		wg.Wait()
	})
}

func TestGoVanity_Folder(t *testing.T) {
	t.Parallel()

	h, err := New(context.Background(), http.NotFoundHandler(), dynamic.GoVanity{
		GitHost: "git.example.com",
		Domains: map[string]string{"example.com": "open", "example.com/team": "closed", "example.org": "other"},
	}, "go-vanity")
	require.NoError(t, err)

	tests := []struct {
		host, path, want string
	}{
		{"example.com", "/team/tool", "example.com/team/tool git https://git.example.com/closed/tool.git"},
		{"www.Example.com:443", "/team/tool/pkg/sub", "example.com/team/tool git https://git.example.com/closed/tool.git"},
		{"example.com", "/tool", "example.com/tool git https://git.example.com/open/tool.git"},
		{"example.org", "/team/tool", "example.org/team git https://git.example.com/other/team.git"},
		{"example.com", "/team", ""},
		{"example.com", "/team/../tool", ""},
	}
	for range 2 { // the second round answers from the cache
		for _, tc := range tests {
			req := httptest.NewRequest(http.MethodGet, "https://example.com/?go-get=1", nil)
			req.Host, req.URL.Path = tc.host, tc.path
			rw := httptest.NewRecorder()
			h.ServeHTTP(rw, req)
			if tc.want == "" {
				assert.Equal(t, http.StatusNotFound, rw.Code, tc.path)
				continue
			}
			assert.Contains(t, rw.Body.String(), `<meta name="go-import" content="`+tc.want+`">`, tc.host+tc.path)
		}
	}
}

func TestGoVanity_ConfigValidation(t *testing.T) {
	t.Parallel()

	badConfigs := []struct {
		name string
		cfg  dynamic.GoVanity
	}{
		{name: "empty config", cfg: dynamic.GoVanity{}},
		{name: "missing gitHost with domains", cfg: dynamic.GoVanity{Domains: map[string]string{"hanzo.ai": "hanzoai"}}},
		{name: "missing gitHost with org", cfg: dynamic.GoVanity{Org: "hanzoai"}},
		{name: "missing org and domains", cfg: dynamic.GoVanity{GitHost: "git.hanzo.ai"}},
		{name: "invalid gitHost", cfg: dynamic.GoVanity{GitHost: "git.hanzo.ai/bad", Org: "hanzoai"}},
		{name: "invalid domain", cfg: dynamic.GoVanity{GitHost: "git.hanzo.ai", Domains: map[string]string{"bad host": "hanzoai"}}},
		{name: "invalid folder", cfg: dynamic.GoVanity{GitHost: "git.hanzo.ai", Domains: map[string]string{"hanzo.ai/a/b": "hanzoai"}}},
		{name: "invalid org", cfg: dynamic.GoVanity{GitHost: "git.hanzo.ai", Org: "../escape"}},
		{name: "invalid branch", cfg: dynamic.GoVanity{GitHost: "git.hanzo.ai", Org: "hanzoai", DefaultBranch: "main\"xss"}},
		{name: "invalid vcs", cfg: dynamic.GoVanity{GitHost: "git.hanzo.ai", Org: "hanzoai", VCS: "git;rm"}},
		{name: "header injection cacheControl", cfg: dynamic.GoVanity{GitHost: "git.hanzo.ai", Org: "hanzoai", CacheControl: "public\r\nX-Bad: 1"}},
		{name: "invalid repoOverrides", cfg: dynamic.GoVanity{GitHost: "git.hanzo.ai", Org: "hanzoai", RepoOverrides: map[string]string{"../bad": "ok"}}},
	}

	for _, tc := range badConfigs {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(context.Background(), http.NotFoundHandler(), tc.cfg, "bad")
			require.Error(t, err)
		})
	}
}

func TestGoVanity_TracingInfo(t *testing.T) {
	t.Parallel()

	h, err := New(context.Background(), http.NotFoundHandler(), fleetConfig(), "my-vanity")
	require.NoError(t, err)

	gv, ok := h.(*goVanity)
	require.True(t, ok)
	name, typ := gv.GetTracingInformation()
	assert.Equal(t, "my-vanity", name)
	assert.Equal(t, typeName, typ)
}

type discardResponseWriter struct {
	hdr    http.Header
	status int
}

func (d *discardResponseWriter) Header() http.Header         { return d.hdr }
func (d *discardResponseWriter) WriteHeader(statusCode int)  { d.status = statusCode }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkGoVanity_Passthrough(b *testing.B) {
	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {})
	h, err := New(context.Background(), next, fleetConfig(), "bench")
	require.NoError(b, err)

	rw := &discardResponseWriter{hdr: make(http.Header, 8)}

	b.Run("NoQuery", func(b *testing.B) {
		req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/docs/getting-started", nil)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			h.ServeHTTP(rw, req)
		}
	})

	b.Run("OtherQuery", func(b *testing.B) {
		req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/docs?page=2&lang=en", nil)
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			h.ServeHTTP(rw, req)
		}
	})
}

func BenchmarkGoVanity_Serve(b *testing.B) {
	h, err := New(context.Background(), http.NotFoundHandler(), fleetConfig(), "bench")
	require.NoError(b, err)

	req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/ha/subpkg?go-get=1", nil)
	rw := &discardResponseWriter{hdr: make(http.Header, 8)}

	// Prime the response cache.
	h.ServeHTTP(rw, req)

	b.Run("CachedHit", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			h.ServeHTTP(rw, req)
		}
	})

	uncachedCfg := fleetConfig()
	uncachedCfg.CacheSize = -1
	hUncached, err := New(context.Background(), http.NotFoundHandler(), uncachedCfg, "bench-uncached")
	require.NoError(b, err)

	b.Run("UncachedPooled", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			hUncached.ServeHTTP(rw, req)
		}
	})
}

func BenchmarkGoVanity_Serve_Parallel(b *testing.B) {
	h, err := New(context.Background(), http.NotFoundHandler(), fleetConfig(), "bench-par")
	require.NoError(b, err)

	req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/ha/subpkg?go-get=1", nil)
	primeRW := &discardResponseWriter{hdr: make(http.Header, 8)}
	h.ServeHTTP(primeRW, req)

	b.Run("CachedHit", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			rw := &discardResponseWriter{hdr: make(http.Header, 8)}
			for pb.Next() {
				h.ServeHTTP(rw, req)
			}
		})
	})

	uncachedCfg := fleetConfig()
	uncachedCfg.CacheSize = -1
	hUncached, err := New(context.Background(), http.NotFoundHandler(), uncachedCfg, "bench-par-uncached")
	require.NoError(b, err)

	b.Run("UncachedPooled", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		b.RunParallel(func(pb *testing.PB) {
			rw := &discardResponseWriter{hdr: make(http.Header, 8)}
			for pb.Next() {
				hUncached.ServeHTTP(rw, req)
			}
		})
	})
}
