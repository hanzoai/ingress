package service

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zaptransport "zap-proto.io/go/transport"
)

// TestNativePQZAP_MockZT_ProductionIngressEnvVars_BothZapPQAndZapNativePQ
// reproduces the exact production ds/edge deployment configuration:
//   - Only INGRESS_ZAP_TLS_{CA,CERT,KEY,SERVER_NAME} and INGRESS_ZAP_BACKENDS
//     are set (flat ZAP_TLS_* env vars are unset).
//   - Both zap+pq://cloud.zt:9653 and zap+native+pq://dds-zap.zt:9653 dial
//     through hanzo.ai/fabric (*.zt) to Strict Pure-PQ mTLS 1.3
//     (RequireAndVerifyClientCert, ML-KEM-1024 + FIPS 204 ML-DSA-65) native
//     binary ZAP (OpRequest 0x82 / OpResponse 0x83) backends.
func TestNativePQZAP_MockZT_ProductionIngressEnvVars_BothZapPQAndZapNativePQ(t *testing.T) {
	caFile, cliCertFile, cliKeyFile, caPool, srvPair := genZapMLDSA65PKI(t, t.TempDir())

	srvTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})

	startEcho := func(name string) (string, func()) {
		addr, _, cleanup := startNativeBinaryZapTestServer(t, srvTLS, func(op gwedge.OpRequest) gwedge.OpResponse {
			host := opHeaderValue(op, "Host")
			return gwedge.OpResponse{
				Status: http.StatusOK,
				Headers: []gwedge.HeaderPair{
					{Key: "Content-Type", Value: "application/json"},
					{Key: "X-Backend", Value: name},
					{Key: "X-Seen-Host", Value: host},
				},
				Payload: []byte(`{"status":"ok","backend":"` + name + `","host":"` + host + `"}`),
			}
		})
		return addr, cleanup
	}

	cloudAddr, stopCloud := startEcho("cloud")
	defer stopCloud()
	ddsAddr, stopDDS := startEcho("dds-zap")
	defer stopDDS()

	routes := map[string]string{
		"cloud":   cloudAddr,
		"dds-zap": ddsAddr,
	}
	var dialMu sync.Mutex
	dialed := make(map[string]int)
	restore := ingressfabric.SetDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
		dialMu.Lock()
		dialed[service]++
		dialMu.Unlock()
		target, ok := routes[service]
		if !ok {
			return nil, &net.DNSError{Err: "unknown mock ZT service", Name: service}
		}
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", target)
	})
	defer restore()

	// Clear flat ZAP_* vars and set ONLY production INGRESS_ZAP_* vars.
	t.Setenv("ZAP_TLS_CA", "")
	t.Setenv("ZAP_TLS_CERT", "")
	t.Setenv("ZAP_TLS_KEY", "")
	t.Setenv("ZAP_TLS_SERVER_NAME", "")
	t.Setenv("ZAP_TLS_DIR", "")
	t.Setenv("ZAP_BACKENDS", "")
	t.Setenv("ZAP_PROTOCOL", "")
	t.Setenv("HANZO_ZAP_TLS_CA", "")
	t.Setenv("HANZO_ZAP_TLS_CERT", "")
	t.Setenv("HANZO_ZAP_TLS_KEY", "")
	t.Setenv("HANZO_ZAP_TLS_SERVER_NAME", "")
	t.Setenv("HANZO_PQ_TLS_DIR", "")

	t.Setenv("INGRESS_ZAP_TLS_CA", caFile)
	t.Setenv("INGRESS_ZAP_TLS_CERT", cliCertFile)
	t.Setenv("INGRESS_ZAP_TLS_KEY", cliKeyFile)
	t.Setenv("INGRESS_ZAP_TLS_SERVER_NAME", "127.0.0.1")
	t.Setenv("INGRESS_ZAP_BACKENDS", "zap+purepq://cloud.zt:9653")
	t.Setenv("INGRESS_REQUIRE_PQ", "true")

	rt := newZapBackendRoundTripper(http.DefaultTransport)

	cases := []struct {
		name        string
		rawURL      string
		reqHost     string
		wantBackend string
		wantZT      string
	}{
		{
			name:        "zap+pq_cloud_zt",
			rawURL:      "zap+pq://cloud.zt:9653/v1/health",
			reqHost:     "api.hanzo.ai",
			wantBackend: "cloud",
			wantZT:      "cloud",
		},
		{
			name:        "zap+native+pq_dds_zt",
			rawURL:      "zap+native+pq://dds-zap.zt:9653/v1/health",
			reqHost:     "dds.hanzo.app",
			wantBackend: "dds-zap",
			wantZT:      "dds-zap",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tc.rawURL, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Host = tc.reqHost

			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip(%s) failed: %v", tc.rawURL, err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200 (body=%q)", resp.StatusCode, string(body))
			}
			if got := resp.Header.Get("X-Backend"); got != tc.wantBackend {
				t.Fatalf("X-Backend = %q, want %q", got, tc.wantBackend)
			}
			if got := resp.Header.Get("X-Seen-Host"); got != tc.reqHost {
				t.Fatalf("X-Seen-Host = %q, want %q", got, tc.reqHost)
			}
		})
	}

	dialMu.Lock()
	defer dialMu.Unlock()
	if dialed["cloud"] == 0 || dialed["dds-zap"] == 0 {
		t.Fatalf("expected mock ZT dials for both cloud and dds-zap, got %+v", dialed)
	}
}
