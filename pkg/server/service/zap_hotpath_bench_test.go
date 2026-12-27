// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/valyala/fasthttp"
	zaphttp "zap-proto.io/http"
)

type noopRT struct {
	resp *http.Response
}

func (n *noopRT) RoundTrip(*http.Request) (*http.Response, error) {
	return n.resp, nil
}

func BenchmarkZapRoundTripper_AllowlistPassthrough(b *testing.B) {
	rt := &zapBackendRoundTripper{
		next: &noopRT{resp: &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}},
		allowlist: map[string]struct{}{
			"cloud.zt:9653":     {},
			"iam.zt:9654":       {},
			"kms.zt:9655":       {},
			"datastore.zt:9996": {},
		},
		nativeAllow: map[string]struct{}{
			"cloud.zt:9653": {},
		},
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/v1/health", nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Connection", "keep-alive")

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := rt.RoundTrip(req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkZapHTTP_Codec_Unary(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "http://cloud.zt:9653/v1/models?limit=20", nil)
	req.Header.Set("Authorization", "Bearer bench-token")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Request-Id", "req-123456")
	req.Header.Set("User-Agent", "hanzo-bench/1.0")

	var fresp fasthttp.Response
	fresp.SetStatusCode(http.StatusOK)
	fresp.Header.SetContentType("application/json")
	fresp.Header.Set("X-Request-Id", "req-123456")
	fresp.Header.Set("Cache-Control", "no-store")
	fresp.SetBodyString(`{"object":"list","data":[{"id":"zen7-35b-a3b"}]}`)

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		freq := fasthttp.AcquireRequest()
		if err := httpToFastRequest(req, freq, defaultMaxZapBodyBytes); err != nil {
			b.Fatal(err)
		}
		frame, err := zaphttp.MarshalRequest(freq)
		fasthttp.ReleaseRequest(freq)
		if err != nil || len(frame) == 0 {
			b.Fatalf("marshal: %v", err)
		}
		resp := fastToHTTPResponse(&fresp, req)
		if resp.StatusCode != http.StatusOK {
			b.Fatalf("status=%d", resp.StatusCode)
		}
	}
}

func BenchmarkZapStream_PurePQ_Unary(b *testing.B) {
	dir := b.TempDir()
	_, cliCert, cliKey, caPool, srvPair := genZapMLDSA65PKIHelper(b, dir)
	cliPair, err := tls.LoadX509KeyPair(cliCert, cliKey)
	if err != nil {
		b.Fatal(err)
	}
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	var fakeT testing.T
	addr, _, stop := startPurePQZapStreamBackend(&fakeT, srvTLS, func(ctx *fasthttp.RequestCtx) {
		ctx.SetStatusCode(fasthttp.StatusOK)
		ctx.SetContentType("application/json")
		ctx.Response.Header.Set("X-Backend", "zap-stream")
		ctx.SetBodyString(`{"ok":true}`)
	})
	if fakeT.Failed() {
		b.Fatal("startPurePQZapStreamBackend failed")
	}
	defer stop()

	tr := newZapStreamTransport(addr, &tls.Config{
		RootCAs:      caPool,
		Certificates: []tls.Certificate{cliPair},
	}, defaultMaxZapBodyBytes)
	defer tr.CloseIdle()

	// Warm striped Pure-PQ mTLS 1.3 connection.
	warmReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "zap+pq://"+addr+"/v1/health", nil)
	resp, err := tr.RoundTrip(warmReq)
	if err != nil {
		b.Fatalf("warmup: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	body := []byte(`{"prompt":"hello"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "zap+pq://"+addr+"/v1/chat", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		resp, err := tr.RoundTrip(req)
		if err != nil {
			b.Fatalf("RoundTrip: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			b.Fatalf("status=%d", resp.StatusCode)
		}
	}
}
