// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	gwedge "github.com/hanzoai/gateway/v2/edge"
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

func BenchmarkNativeZap_Codec_Unary(b *testing.B) {
	req := httptest.NewRequest(http.MethodGet, "zap+pq://cloud.zt:9653/v1/models?limit=20", nil)
	req.Host = "api.hanzo.ai"
	req.Header.Set("Authorization", "Bearer bench-token")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Request-Id", "req-123456")
	req.Header.Set("User-Agent", "hanzo-bench/1.0")
	var seq atomic.Uint64

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		opReq, err := httpRequestToNativeOp(req, defaultMaxZapBodyBytes, &seq)
		if err != nil {
			b.Fatal(err)
		}
		msg, err := gwedge.BuildOpRequest(opReq)
		if err != nil || len(msg.Bytes()) == 0 {
			b.Fatalf("BuildOpRequest: %v", err)
		}
	}
}

func BenchmarkNativeZap_PurePQ_Unary(b *testing.B) {
	dir := b.TempDir()
	_, cliCert, cliKey, caPool, srvPair := genZapMLDSA65PKIHelper(b, dir)
	cliPair, err := tls.LoadX509KeyPair(cliCert, cliKey)
	if err != nil {
		b.Fatal(err)
	}
	addr, _, stop := startNativeZeroJSONZapServer(b, &tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil, nil, 0, 0)
	defer stop()

	tr := newPQNativeZapTransport(addr, &tls.Config{
		RootCAs:      caPool,
		Certificates: []tls.Certificate{cliPair},
	}, defaultMaxZapBodyBytes)
	defer tr.CloseIdle()

	// Warm Pure-PQ mTLS 1.3 native connection.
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
		req.Host = "api.hanzo.ai"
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
