package headers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"hanzo.ai/ingress/pkg/config/dynamic"
)

type discardRW struct {
	h    http.Header
	code int
}

func (w *discardRW) Header() http.Header         { return w.h }
func (w *discardRW) WriteHeader(code int)        { w.code = code }
func (w *discardRW) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkHeaders_CustomAndCORS(b *testing.B) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
	})
	h, err := NewHeader(next, dynamic.Headers{
		CustomRequestHeaders: map[string]string{
			"X-Edge-Plane": "hanzo-edge",
			"X-Forwarded-Proto": "https",
		},
		CustomResponseHeaders: map[string]string{
			"X-Frame-Options":        "DENY",
			"X-Content-Type-Options": "nosniff",
			"Referrer-Policy":        "strict-origin-when-cross-origin",
		},
		AccessControlAllowOriginList:  []string{"https://hanzo.ai", "https://app.hanzo.ai", "https://console.hanzo.ai"},
		AccessControlAllowCredentials: true,
		AccessControlExposeHeaders:    []string{"X-Request-Id", "X-RateLimit-Remaining", "Retry-After"},
		AccessControlAllowHeaders:     []string{"Authorization", "Content-Type", "X-Request-Id"},
		AccessControlAllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AccessControlMaxAge:           86400,
		AddVaryHeader:                 true,
	})
	if err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://api.hanzo.ai/v1/models", nil)
	req.Header.Set("Origin", "https://console.hanzo.ai")
	rw := &discardRW{h: make(http.Header, 12)}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clear(rw.h)
		rw.code = 0
		h.ServeHTTP(rw, req)
	}
}

func BenchmarkHeaders_CORSPreflight(b *testing.B) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	h, err := NewHeader(next, dynamic.Headers{
		AccessControlAllowOriginList:  []string{"https://hanzo.ai", "https://app.hanzo.ai", "https://console.hanzo.ai"},
		AccessControlAllowCredentials: true,
		AccessControlAllowHeaders:     []string{"Authorization", "Content-Type", "X-Request-Id"},
		AccessControlAllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AccessControlMaxAge:           86400,
	})
	if err != nil {
		b.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodOptions, "https://api.hanzo.ai/v1/models", nil)
	req.Header.Set("Origin", "https://console.hanzo.ai")
	req.Header.Set("Access-Control-Request-Method", "POST")
	rw := &discardRW{h: make(http.Header, 12)}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clear(rw.h)
		rw.code = 0
		h.ServeHTTP(rw, req)
	}
}
