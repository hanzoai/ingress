package ratelimiter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"hanzo.ai/ingress/pkg/config/dynamic"
)

type noopRW struct{ h http.Header }

func (w *noopRW) Header() http.Header         { return w.h }
func (w *noopRW) WriteHeader(int)             {}
func (w *noopRW) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkRateLimiter_InMemory_Allow(b *testing.B) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h, err := New(context.Background(), next, dynamic.RateLimit{
		Average: 1_000_000,
		Burst:   1_000_000,
	}, "api-rl")
	if err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://api.hanzo.ai/v1/chat/completions", nil)
	req.RemoteAddr = "203.0.113.42:54321"
	rw := &noopRW{h: make(http.Header, 4)}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h.ServeHTTP(rw, req)
	}
}

func BenchmarkRateLimiter_InMemory_Allow_Parallel(b *testing.B) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h, err := New(context.Background(), next, dynamic.RateLimit{
		Average: 10_000_000,
		Burst:   10_000_000,
	}, "api-rl")
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		req := httptest.NewRequest(http.MethodGet, "https://api.hanzo.ai/v1/chat/completions", nil)
		req.RemoteAddr = "203.0.113.42:54321"
		rw := &noopRW{h: make(http.Header, 4)}
		for pb.Next() {
			h.ServeHTTP(rw, req)
		}
	})
}
