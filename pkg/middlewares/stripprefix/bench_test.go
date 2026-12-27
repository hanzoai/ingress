package stripprefix

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"hanzo.ai/ingress/pkg/config/dynamic"
)

type discardRW struct{ h http.Header }

func (w *discardRW) Header() http.Header         { return w.h }
func (w *discardRW) WriteHeader(int)             {}
func (w *discardRW) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkStripPrefix_ServeHTTP(b *testing.B) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})
	h, err := New(context.Background(), next, dynamic.StripPrefix{
		Prefixes: []string{"/v1/internal", "/v1/edge", "/api"},
	}, "strip-prefix")
	if err != nil {
		b.Fatal(err)
	}
	rw := &discardRW{h: make(http.Header, 4)}
	req := httptest.NewRequest(http.MethodGet, "https://api.hanzo.ai/v1/edge/status", nil)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req.URL.Path = "/v1/edge/status"
		req.Header.Del(ForwardedPrefixHeader)
		h.ServeHTTP(rw, req)
	}
}
