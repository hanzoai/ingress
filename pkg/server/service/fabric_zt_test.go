// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	ptypes "github.com/hanzoai/ingress-parser/types"
	"hanzo.ai/ingress/pkg/config/dynamic"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
)

func TestTransportManagerRoutesZTThroughFabricWithZeroDNS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok:" + r.Host))
	}))
	defer srv.Close()

	var (
		mu       sync.Mutex
		services []string
	)
	restore := ingressfabric.SetDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
		mu.Lock()
		services = append(services, service)
		mu.Unlock()
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	})
	defer restore()

	tm := NewTransportManager(nil)
	tm.Update(map[string]*dynamic.ServersTransport{
		"default": {
			MaxIdleConnsPerHost: 4,
			ForwardingTimeouts: &dynamic.ForwardingTimeouts{
				DialTimeout: ptypes.Duration(5 * time.Second),
			},
		},
	})

	// Under the Strict Pure-PQ default, plaintext http://cloud-http.zt:8000
	// fails closed without dialing fabric.
	strictRT, err := tm.GetRoundTripper("default")
	if err != nil {
		t.Fatalf("GetRoundTripper: %v", err)
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://cloud-http.zt:8000/healthz", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if resp, err := strictRT.RoundTrip(req); !errors.Is(err, ErrPlaintextHTTPForbidden) {
		if resp != nil {
			_ = resp.Body.Close()
		}
		t.Fatalf("default Strict Pure-PQ must reject http://cloud-http.zt:8000 fail-closed, got err=%v", err)
	}

	// Explicit plaintext opt-in permits testing the fabric HTTP dialer over http://*.zt.
	t.Setenv(ingressAllowPlaintextHTTPEnv, "true")
	tmOptIn := NewTransportManager(nil)
	tmOptIn.Update(map[string]*dynamic.ServersTransport{
		"default": {
			MaxIdleConnsPerHost: 4,
			ForwardingTimeouts: &dynamic.ForwardingTimeouts{
				DialTimeout: ptypes.Duration(5 * time.Second),
			},
		},
	})
	rt, err := tmOptIn.GetRoundTripper("default")
	if err != nil {
		t.Fatalf("GetRoundTripper(opt-in): %v", err)
	}

	// Unresolvable *.zt hostname succeeds strictly via fabric dialer (zero DNS).
	resp, err := rt.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip(cloud-http.zt): %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok:cloud-http.zt:8000" {
		t.Fatalf("body = %q, want ok:cloud-http.zt:8000", string(body))
	}

	// Direct non-ZT loopback target must NOT invoke fabric dialer.
	directReq, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/direct", nil)
	if err != nil {
		t.Fatalf("NewRequest(direct): %v", err)
	}
	directResp, err := rt.RoundTrip(directReq)
	if err != nil {
		t.Fatalf("RoundTrip(direct): %v", err)
	}
	_ = directResp.Body.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(services) != 1 || services[0] != "cloud-http" {
		t.Fatalf("fabric services dialed = %v, want [cloud-http]", services)
	}
}

func TestZapBackendRoutesZTSchemesThroughFabricWithZeroDNS(t *testing.T) {
	if !IsZapScheme("zap+pq+zt") || !IsZapScheme("zap+purepq+zt") || !IsZapScheme("zap+native+pq+zt") {
		t.Fatal("IsZapScheme must accept +zt ZAP schemes")
	}
	if addr, _, _, isNative := parseZapBackendSpec("zap+purepq+zt://cloud"); addr != "cloud.zt" || isNative {
		t.Fatalf("parseZapBackendSpec(zap+purepq+zt://cloud) = (%q, native=%v), want (cloud.zt, false)", addr, isNative)
	}
	if addr, _, _, isNative := parseZapBackendSpec("zap+native+pq+zt://cloud:9653"); addr != "cloud.zt:9653" || !isNative {
		t.Fatalf("parseZapBackendSpec(zap+native+pq+zt://cloud:9653) = (%q, native=%v), want (cloud.zt:9653, true)", addr, isNative)
	}

	var (
		mu       sync.Mutex
		services []string
	)
	restore := ingressfabric.SetDialerForTest(func(_ context.Context, service string) (net.Conn, error) {
		mu.Lock()
		services = append(services, service)
		mu.Unlock()
		return nil, io.EOF
	})
	defer restore()

	// Exercise all 3 ZAP transports (stream, legacy pqZap, and native pqZap)
	// against unresolvable *.zt addresses — all must dial fabric with zero DNS.
	streamT := newZapStreamTransport("cloud.zt:9653", nil, defaultMaxZapBodyBytes)
	if _, _, err := streamT.acquire(context.Background()); err == nil || !strings.Contains(err.Error(), "EOF") {
		t.Fatalf("zapStreamTransport.acquire(cloud.zt:9653) err = %v, want EOF from fabric dialer", err)
	}

	legacyT := newPQZapTransport("cloud.zt:9653", nil, defaultMaxZapBodyBytes)
	if _, err := legacyT.acquireConn(context.Background()); err == nil || !strings.Contains(err.Error(), "EOF") {
		t.Fatalf("pqZapTransport.acquireConn(cloud.zt:9653) err = %v, want EOF from fabric dialer", err)
	}

	nativeT := newPQNativeZapTransport("cloud.zt:9653", nil, defaultMaxZapBodyBytes)
	if _, err := nativeT.acquireConn(context.Background()); err == nil || !strings.Contains(err.Error(), "EOF") {
		t.Fatalf("pqNativeZapTransport.acquireConn(cloud.zt:9653) err = %v, want EOF from fabric dialer", err)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{"cloud", "cloud", "cloud"}
	if len(services) != len(want) {
		t.Fatalf("fabric services dialed = %v, want %v", services, want)
	}
	for i := range want {
		if services[i] != want[i] {
			t.Errorf("services[%d] = %q, want %q", i, services[i], want[i])
		}
	}
}
