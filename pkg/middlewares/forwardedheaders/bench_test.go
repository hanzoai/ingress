package forwardedheaders

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

type discardRW struct{ h http.Header }

func (w *discardRW) Header() http.Header         { return w.h }
func (w *discardRW) WriteHeader(int)             {}
func (w *discardRW) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkXForwarded_UntrustedExternal(b *testing.B) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {})
	h, err := NewXForwarded(false, []string{"10.0.0.0/8", "127.0.0.1/32"}, nil, false, next)
	if err != nil {
		b.Fatal(err)
	}
	rw := &discardRW{h: make(http.Header, 4)}
	baseHeaders := http.Header{
		"Accept":             {"text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
		"Accept-Encoding":    {"gzip, deflate, br, zstd"},
		"Accept-Language":    {"en-US,en;q=0.9"},
		"Authorization":      {"Bearer eyJhbGciOiJNTERTQTZ1In0.payload.sig"},
		"Cache-Control":      {"no-cache"},
		"Content-Type":       {"application/json"},
		"Cookie":             {"session=abc123; theme=dark"},
		"Origin":             {"https://hanzo.ai"},
		"Referer":            {"https://hanzo.ai/chat"},
		"Sec-Fetch-Dest":     {"empty"},
		"Sec-Fetch-Mode":     {"cors"},
		"Sec-Fetch-Site":     {"same-site"},
		"User-Agent":         {"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"},
		"X-Request-Id":       {"req-0192837465"},
		"X-Forwarded-For":    {"1.2.3.4"},
		"Cf-Connecting-Ip":   {"1.2.3.4"},
	}

	req := httptest.NewRequest(http.MethodGet, "https://api.hanzo.ai/v1/models", nil)
	req.RemoteAddr = "198.51.100.42:51234"
	req.TLS = &tls.ConnectionState{}
	req.Header = make(http.Header, len(baseHeaders)+6)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		clear(req.Header)
		for k, v := range baseHeaders {
			req.Header[k] = v
		}
		h.ServeHTTP(rw, req)
	}
}
