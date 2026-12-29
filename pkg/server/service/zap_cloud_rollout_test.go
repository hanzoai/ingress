// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ptypes "github.com/hanzoai/ingress-parser/types"
	"github.com/valyala/fasthttp"
	"hanzo.ai/ingress/pkg/config/dynamic"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	"hanzo.ai/ingress/pkg/middlewares/retry"
	"hanzo.ai/ingress/pkg/proxy/httputil"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

// Simulate a Service endpoint change. Existing connections still reach the
// terminating pod. Only new fabric dials can reach its healthy peer.
// Use elapsed time here so that a missing, sliding or incorrectly configured
// lifetime fails even if the pool's internal representation changes.
func TestZapCloudRollout(t *testing.T) {
	if testing.Short() {
		t.Skip("exercises the real 10s Cloud connection lifetime")
	}
	ca, cert, key, roots, pair := genZapMLDSA65PKI(t, t.TempDir())
	t.Setenv(zapTLSCAEnv, ca)
	t.Setenv(zapTLSCertEnv, cert)
	t.Setenv(zapTLSKeyEnv, key)
	t.Setenv(zapTLSServerNameEnv, "127.0.0.1")
	t.Setenv(zapTLSInsecureEnv, "false")
	t.Setenv(zapBackendEnv, "zap+purepq://cloud.zt:9653")
	t.Setenv(forwardZapAddrEnv, "")
	cfg := &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientCAs:    roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	var draining, unfit atomic.Bool
	type route struct {
		protocol           string
		old, next          string
		handler            http.Handler
		retries            *retryCounter
		oldPosts, newPosts atomic.Int32
	}
	var routes []*route
	for _, protocol := range []string{ZapStreamALPN, "empty-ALPN"} {
		r := &route{protocol: protocol, retries: &retryCounter{}}
		r.old = startCloudRolloutPod(t, cfg, protocol, &draining, "draining", &r.oldPosts)
		r.next = startCloudRolloutPod(t, cfg, protocol, &unfit, "unfit", &r.newPosts)
		// Match cloud-zap on api.hanzo.ai (host forwarding, immediate flush and api-retry).
		tm := NewTransportManager(nil)
		tm.Update(map[string]*dynamic.ServersTransport{"default@internal": {}})
		rt, err := tm.GetRoundTripper("")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup((&http.Client{Transport: rt}).CloseIdleConnections)
		target := &url.URL{Scheme: "zap+pq", Host: "cloud.zt:9653"}
		proxy, err := httputil.NewProxyBuilder(tm, nil).Build("", target, true, false, -1)
		if err != nil {
			t.Fatal(err)
		}
		r.handler, err = retry.New(t.Context(), retry.WrapHandler(proxy), dynamic.Retry{
			Attempts:        2,
			InitialInterval: ptypes.Duration(100 * time.Millisecond),
		}, r.retries, "api-retry")
		if err != nil {
			t.Fatal(err)
		}
		routes = append(routes, r)
	}
	request := func(r *route, endpoint, method, path string, status int, body string) {
		t.Helper()
		defer ingressfabric.SetDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
			if service != "cloud" {
				return nil, fmt.Errorf("unexpected fabric service %q", service)
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", endpoint)
		})()
		var payload io.Reader
		if method == http.MethodPost {
			payload = strings.NewReader("submit-once")
		}
		req := httptest.NewRequest(method, "https://api.hanzo.ai"+path, payload)
		rec := httptest.NewRecorder()
		r.handler.ServeHTTP(rec, req)
		if rec.Code != status || rec.Body.String() != body {
			t.Errorf("%s %s %s: got %d %q, want %d %q", r.protocol, method, path, rec.Code, rec.Body, status, body)
		}
	}
	for _, r := range routes {
		request(r, r.old, "GET", "/readyz", 200, "ready")
	}
	// Endpoint withdrawal can take up to 5s of Cloud's 15s preStop budget.
	// Keep both protocols warm during the remaining ten seconds.
	time.Sleep(5 * time.Second)
	for _, r := range routes {
		request(r, r.next, "GET", "/v1/health", 200, "ready")
	}
	time.Sleep(5 * time.Second)
	draining.Store(true)
	for _, r := range routes {
		request(r, r.next, "GET", "/readyz", 200, "ready")
		request(r, r.next, "POST", "/v1/submit", 200, "ready")
	}
	// A genuine error from the selected replica must reach the caller.
	unfit.Store(true)
	for _, r := range routes {
		request(r, r.next, "GET", "/readyz", 503, "unfit")
		request(r, r.next, "POST", "/v1/submit", 503, "unfit")
		if r.oldPosts.Load() != 0 || r.newPosts.Load() != 2 || r.retries.n.Load() != 0 {
			t.Errorf("%s: old POSTs=%d new POSTs=%d retries=%d", r.protocol, r.oldPosts.Load(), r.newPosts.Load(), r.retries.n.Load())
		}
	}
}

func startCloudRolloutPod(t *testing.T, cfg *tls.Config, protocol string, unavailable *atomic.Bool, reason string, posts *atomic.Int32) string {
	t.Helper()
	handle := func(ctx *fasthttp.RequestCtx) {
		if string(ctx.Host()) != "api.hanzo.ai" {
			ctx.SetStatusCode(400)
			return
		}
		if ctx.IsPost() {
			posts.Add(1)
			if string(ctx.PostBody()) != "submit-once" {
				ctx.SetStatusCode(400)
				return
			}
		}
		if unavailable.Load() {
			ctx.SetStatusCode(503)
			ctx.SetBodyString(reason)
			return
		}
		ctx.SetBodyString("ready")
	}
	if protocol == ZapStreamALPN {
		addr, _, closePod := startPurePQZapStreamBackend(t, cfg, handle)
		t.Cleanup(closePod)
		return addr
	}
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &zaphttp.Server{Handler: handle}
	go func() { _ = srv.Serve(zaptransport.WrapPurePQListener(raw, cfg.Clone())) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = raw.Close()
	})
	return raw.Addr().String()
}
