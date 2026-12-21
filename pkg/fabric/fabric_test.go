// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package fabric

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

func TestNormalizeHelpers(t *testing.T) {
	httpCases := []struct {
		in   string
		want string
	}{
		{"zt://visor", "http://visor.zt"},
		{"zt://cloud-http:8000", "http://cloud-http.zt:8000"},
		{"zt+https://api", "https://api.zt"},
		{"zap+pq+zt://cloud", "zap+pq://cloud.zt"},
		{"zap+purepq+zt://cloud:9653", "zap+purepq://cloud.zt:9653"},
		{"zap+native+pq+zt://cloud", "zap+native+pq://cloud.zt"},
		{"http://s3-http.zt:9005", "http://s3-http.zt:9005"},
		{"https://zt-ha.hanzo.svc.cluster.local:1280", "https://zt-ha.hanzo.svc.cluster.local:1280"},
		{"http://127.0.0.1:3035", "http://127.0.0.1:3035"},
	}
	for _, tc := range httpCases {
		if got := NormalizeHTTPURL(tc.in); got != tc.want {
			t.Errorf("NormalizeHTTPURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	tcpCases := []struct {
		in   string
		want string
	}{
		{"zt://sql-ro", "sql-ro.zt:0"},
		{"sql-ro.zt", "sql-ro.zt:0"},
		{"sql-ro.zt:5436", "sql-ro.zt:5436"},
		{"zt://s3-http:9005", "s3-http.zt:9005"},
		{"127.0.0.1:5432", "127.0.0.1:5432"},
		{"zt-ha.hanzo.svc.cluster.local:1280", "zt-ha.hanzo.svc.cluster.local:1280"},
	}
	for _, tc := range tcpCases {
		if got := NormalizeTCPAddress(tc.in); got != tc.want {
			t.Errorf("NormalizeTCPAddress(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	s3Cases := []struct {
		in   string
		want string
	}{
		{"zt://s3-http", "s3-http.zt"},
		{"zt://s3-http:9005", "s3-http.zt:9005"},
		{"http://s3-http.zt:9005", "s3-http.zt:9005"},
		{"https://s3-http.zt/", "s3-http.zt"},
		{"s3.hanzo.svc.cluster.local:9000", "s3.hanzo.svc.cluster.local:9000"},
	}
	for _, tc := range s3Cases {
		if got := NormalizeS3Endpoint(tc.in); got != tc.want {
			t.Errorf("NormalizeS3Endpoint(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestDialContextRoutesZTWithoutDNSAndPreservesDirectFallback(t *testing.T) {
	var (
		mu             sync.Mutex
		fabricServices []string
		fallbackAddrs  []string
	)
	restore := SetDialerForTest(func(_ context.Context, service string) (net.Conn, error) {
		mu.Lock()
		fabricServices = append(fabricServices, service)
		mu.Unlock()
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
	defer restore()

	fallback := func(_ context.Context, _ string, addr string) (net.Conn, error) {
		mu.Lock()
		fallbackAddrs = append(fallbackAddrs, addr)
		mu.Unlock()
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}

	wrapped := WrapDialContext(fallback)
	for _, addr := range []string{"cloud.zt:9653", "visor.zt:80", "zt://s3-http", "sql-ro.zt:0"} {
		conn, err := wrapped(context.Background(), "tcp", addr)
		if err != nil {
			t.Fatalf("WrapDialContext(%q) failed: %v", addr, err)
		}
		_ = conn.Close()
	}

	// Non-ZT bootstrap target must go directly to fallback, never fabric.
	conn, err := wrapped(context.Background(), "tcp", "zt-ha.hanzo.svc.cluster.local:1280")
	if err != nil {
		t.Fatalf("WrapDialContext(bootstrap) failed: %v", err)
	}
	_ = conn.Close()

	// DialTCP enforces timeout and routes *.zt through fabric.
	conn, err = DialTCP(context.Background(), 2*time.Second, "cloud.zt:9653")
	if err != nil {
		t.Fatalf("DialTCP(cloud.zt:9653) failed: %v", err)
	}
	_ = conn.Close()

	mu.Lock()
	defer mu.Unlock()
	wantFabric := []string{"cloud", "visor", "s3-http", "sql-ro", "cloud"}
	if len(fabricServices) != len(wantFabric) {
		t.Fatalf("fabricServices = %v, want %v", fabricServices, wantFabric)
	}
	for i := range wantFabric {
		if fabricServices[i] != wantFabric[i] {
			t.Errorf("fabricServices[%d] = %q, want %q", i, fabricServices[i], wantFabric[i])
		}
	}
	if len(fallbackAddrs) != 1 || fallbackAddrs[0] != "zt-ha.hanzo.svc.cluster.local:1280" {
		t.Fatalf("fallbackAddrs = %v, want [zt-ha.hanzo.svc.cluster.local:1280]", fallbackAddrs)
	}
}
