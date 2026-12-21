// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package fast

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	ptypes "github.com/hanzoai/ingress-parser/types"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/config/static"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
)

type stubTransportManager struct {
	cfg *dynamic.ServersTransport
}

func (s stubTransportManager) Get(string) (*dynamic.ServersTransport, error) { return s.cfg, nil }
func (s stubTransportManager) GetTLSConfig(string) (*tls.Config, error)      { return nil, nil }

func TestFastProxyRoutesZTThroughFabricWithZeroDNS(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("fast-zt:" + r.URL.Path))
	}))
	defer backend.Close()

	var (
		mu       sync.Mutex
		services []string
	)
	restore := ingressfabric.SetDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
		mu.Lock()
		services = append(services, service)
		mu.Unlock()
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", backend.Listener.Addr().String())
	})
	defer restore()

	builder := NewProxyBuilder(stubTransportManager{
		cfg: &dynamic.ServersTransport{
			MaxIdleConnsPerHost: 4,
			ForwardingTimeouts: &dynamic.ForwardingTimeouts{
				DialTimeout: ptypes.Duration(5 * time.Second),
			},
		},
	}, static.FastProxyConfig{})
	defer builder.Update(nil)

	target, err := url.Parse("http://visor.zt:19000")
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	proxy, err := builder.Build("default", target, true, false)
	if err != nil {
		t.Fatalf("ProxyBuilder.Build(visor.zt): %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://visor.hanzo.ai/ping", nil)
	rw := httptest.NewRecorder()
	proxy.ServeHTTP(rw, req)

	if rw.Code != http.StatusOK || rw.Body.String() != "fast-zt:/ping" {
		t.Fatalf("fast proxy response = %d %q, want 200 fast-zt:/ping", rw.Code, rw.Body.String())
	}

	// Non-ZT target dials directly without touching fabric.
	directTarget, _ := url.Parse(backend.URL)
	directProxy, err := builder.Build("default", directTarget, true, false)
	if err != nil {
		t.Fatalf("ProxyBuilder.Build(direct): %v", err)
	}
	rw2 := httptest.NewRecorder()
	directProxy.ServeHTTP(rw2, httptest.NewRequest(http.MethodGet, "http://local/direct", nil))
	if rw2.Code != http.StatusOK {
		t.Fatalf("direct fast proxy status = %d, want 200", rw2.Code)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(services) != 1 || services[0] != "visor" {
		t.Fatalf("fabric services dialed = %v, want [visor]", services)
	}
}
