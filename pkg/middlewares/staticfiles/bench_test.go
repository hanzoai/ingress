package staticfiles

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hanzo.ai/ingress/pkg/config/dynamic"
)

type discardResponseWriter struct {
	header http.Header
	code   int
}

func newDiscardRW() *discardResponseWriter {
	return &discardResponseWriter{header: make(http.Header, 8)}
}

func (w *discardResponseWriter) reset() {
	clear(w.header)
	w.code = 0
}

func (w *discardResponseWriter) Header() http.Header         { return w.header }
func (w *discardResponseWriter) WriteHeader(code int)        { w.code = code }
func (w *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }

func setupWarmS3BenchHandler(b *testing.B, cfg dynamic.StaticFiles) (*staticFiles, string) {
	b.Helper()
	htmlPage := []byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>Hanzo AI</title></head><body>" +
		strings.Repeat("<p>Hanzo Edge Static SPA content block for realistic brotli and cache serving.</p>", 64) +
		"</body></html>")
	jsBundle := []byte(strings.Repeat("export function chunk(x){return x*2+1;}\n", 128))
	pricingPage := []byte("<!doctype html><html><head><title>Pricing</title></head><body><h1>Pricing</h1></body></html>")

	store := newMapStore(map[string][]byte{
		"hanzo/site/index.html":                htmlPage,
		"hanzo/site/_next/static/chunks/app.js": jsBundle,
		"hanzo/site/pricing.html":              pricingPage,
	})
	cache := newObjectCache(64<<20, 4<<20, 2<<20, storeConns, time.Hour)
	cs := &cachedStore{objectStore: store, bucket: "sites", cache: cache}
	h := s3Handler(cs, "hanzo/site", cfg)

	// Warm objects, negative miss for /pricing, and brotli twin.
	for _, p := range []string{"/", "/_next/static/chunks/app.js", "/pricing"} {
		req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai"+p, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("warmup %s: status=%d", p, rec.Code)
		}
	}
	// Wait briefly for background brotli encoding to land so warm brotli path is measured deterministically.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		e := cache.get("sites/hanzo/site/index.html")
		if e != nil && e.tried {
			break
		}
		time.Sleep(time.Millisecond)
	}
	return h, `"` + etagOf(htmlPage) + `"`
}

func BenchmarkStaticFiles_S3Cached_IndexHTML_Brotli(b *testing.B) {
	h, _ := setupWarmS3BenchHandler(b, dynamic.StaticFiles{SPAMode: true})
	req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	rw := newDiscardRW()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rw.reset()
		h.ServeHTTP(rw, req)
		if rw.code != http.StatusOK && rw.code != 0 {
			b.Fatalf("status=%d", rw.code)
		}
	}
}

func BenchmarkStaticFiles_S3Cached_IndexHTML_Parallel(b *testing.B) {
	h, _ := setupWarmS3BenchHandler(b, dynamic.StaticFiles{SPAMode: true})
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/", nil)
		req.Header.Set("Accept-Encoding", "gzip, deflate, br")
		rw := newDiscardRW()
		for pb.Next() {
			rw.reset()
			h.ServeHTTP(rw, req)
			if rw.code != http.StatusOK && rw.code != 0 {
				b.Fatalf("status=%d", rw.code)
			}
		}
	})
}

func BenchmarkStaticFiles_S3Cached_NextAsset(b *testing.B) {
	h, _ := setupWarmS3BenchHandler(b, dynamic.StaticFiles{SPAMode: true})
	req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/_next/static/chunks/app.js", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	rw := newDiscardRW()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rw.reset()
		h.ServeHTTP(rw, req)
		if rw.code != http.StatusOK && rw.code != 0 {
			b.Fatalf("status=%d", rw.code)
		}
	}
}

func BenchmarkStaticFiles_S3Cached_Conditional304(b *testing.B) {
	h, etag := setupWarmS3BenchHandler(b, dynamic.StaticFiles{SPAMode: true})
	brETag := strings.TrimSuffix(etag, `"`) + `-br"`
	req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	req.Header.Set("If-None-Match", brETag)
	rw := newDiscardRW()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rw.reset()
		h.ServeHTTP(rw, req)
		if rw.code != http.StatusNotModified {
			b.Fatalf("status=%d want 304", rw.code)
		}
	}
}

func BenchmarkStaticFiles_S3Cached_SPARoute(b *testing.B) {
	h, _ := setupWarmS3BenchHandler(b, dynamic.StaticFiles{SPAMode: true})
	req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/pricing", nil)
	rw := newDiscardRW()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rw.reset()
		h.ServeHTTP(rw, req)
		if rw.code != http.StatusOK && rw.code != 0 {
			b.Fatalf("status=%d", rw.code)
		}
	}
}

func BenchmarkStaticFiles_S3Cached_TaggedIndexHTML(b *testing.B) {
	h, _ := setupWarmS3BenchHandler(b, dynamic.StaticFiles{
		SPAMode: true,
		Tag:     "pk-benchtestkey0123456789abcdef",
	})
	req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/", nil)
	rw := newDiscardRW()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rw.reset()
		h.ServeHTTP(rw, req)
		if rw.code != http.StatusOK && rw.code != 0 {
			b.Fatalf("status=%d", rw.code)
		}
	}
}

func BenchmarkAcceptsBrotli(b *testing.B) {
	b.ReportAllocs()
	var sink bool
	for i := 0; i < b.N; i++ {
		sink = acceptsBrotli("gzip, deflate, br;q=1.0, zstd")
	}
	if !sink {
		b.Fatal("expected true")
	}
	_ = bytes.NewReader
}
