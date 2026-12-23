// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package staticfiles

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	ingressfabric "hanzo.ai/ingress/pkg/fabric"
)

func TestS3StaticClientRoutesZTThroughFabricWithZeroDNS(t *testing.T) {
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2006 15:04:05 GMT")
		w.Header().Set("ETag", `"abc"`)
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Length", "5")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("hello"))
	}))
	defer s3Srv.Close()

	var (
		mu       sync.Mutex
		services []string
	)
	restore := ingressfabric.SetDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
		mu.Lock()
		services = append(services, service)
		mu.Unlock()
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", s3Srv.Listener.Addr().String())
	})
	defer restore()

	t.Setenv("S3_ENDPOINT", "zt://s3-http")
	t.Setenv("S3_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "test-ak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-sk")
	t.Setenv("S3_USE_SSL", "false")

	fsys, err := newObjectFS("s3://hanzo-sites/test-zt")
	if err != nil {
		t.Fatalf("newObjectFS(zt://s3-http): %v", err)
	}
	f, err := fsys.Open("index.txt")
	if err != nil {
		t.Fatalf("s3FS.Open: %v", err)
	}
	_ = f.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(services) == 0 {
		t.Fatal("expected S3 static client to dial s3-http via fabric, got 0 calls")
	}
	for _, svc := range services {
		if svc != "s3-http" {
			t.Errorf("fabric service = %q, want s3-http", svc)
		}
	}
}
