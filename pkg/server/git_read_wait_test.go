package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	haingress "hanzo.ai/ha/ingress"
	"hanzo.ai/ha/lease"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/config/runtime"
	"hanzo.ai/ingress/pkg/config/static"
	"hanzo.ai/ingress/pkg/middlewares"
	"hanzo.ai/ingress/pkg/provider/quasarha"
	"hanzo.ai/ingress/pkg/server/service"
	"hanzo.ai/ingress/pkg/server/service/loadbalancer"
	"hanzo.ai/ingress/pkg/tcp"
	"hanzo.ai/ingress/pkg/tls"
)

func TestGitRelayPublication(t *testing.T) {
	listener := quasarha.ListenerConfig{Address: "127.0.0.1:3035", Name: gitRelay, EntryPoint: gitRelay, Protocol: "http", Mode: "pinned_writer", LeaseKey: "/hanzo/ha/git/writer", TargetPort: 3030, Probe: "tcp"}
	p := &quasarha.Provider{Listeners: []quasarha.ListenerConfig{listener}}
	p.SetStore(lease.NewMemoryStore("test"))
	cfg := static.Configuration{EntryPoints: static.EntryPoints{gitRelay: {Address: "127.0.0.1:3035"}}, Providers: &static.Providers{QuasarHA: p}}
	require.Nil(t, newGitReadGate(cfg))
	p.PurePQ = true
	require.Nil(t, newGitReadGate(cfg))
	p.PurePQ = false
	p.Listeners[0].WaitForGitReads = true
	require.Nil(t, newGitReadGate(cfg))
	p.PurePQ = true
	require.NotNil(t, newGitReadGate(cfg))
	require.NoError(t, p.Init())
	tm := service.NewTransportManager(nil)
	tm.Update(map[string]*dynamic.ServersTransport{"default@internal": {}})
	mf := service.NewManagerFactory(cfg, nil, nil, tm, proxyBuilderMock{}, nil)
	factory, err := NewRouterFactory(cfg, mf, tls.NewManager(nil), nil, nil, tcp.NewDialerManager(nil))
	require.NoError(t, err)
	defer func() { factory.cancelPrevState() }()
	sw := middlewares.NewHandlerSwitcher(http.NotFoundHandler())
	ep := &TCPEntryPoint{httpServer: &httpServer{Switcher: sw}, httpsServer: &httpServer{Switcher: middlewares.NewHandlerSwitcher(http.NotFoundHandler())}, switcher: &tcp.HandlerSwitcher{}}
	route := haingress.Route{Name: gitRelay, EntryPoint: gitRelay, Protocol: haingress.ProtocolHTTP, Mode: haingress.ModePinnedWriter, LeaseKey: listener.LeaseKey}
	publish := func() {
		snap := haingress.Snapshot{Routes: map[string]haingress.Route{gitRelay: route}}
		merged := mergeConfiguration(dynamic.Configurations{"quasarha": p.BuildDynamicConfiguration(snap)}, nil)
		routers, _ := factory.CreateRouters(runtime.NewConfig(merged))
		require.NotNil(t, routers[gitRelay])
		ep.SwitchRouter(routers[gitRelay])
		require.IsType(t, &publishedGitRelay{}, sw.GetHandler())
	}
	publish()
	empty := sw.GetHandler()
	rec := httptest.NewRecorder()
	empty.ServeHTTP(rec, httptest.NewRequest("POST", "http://factory.hanzo.ai/api", nil))
	require.Equal(t, 503, rec.Code)
	require.Equal(t, "2", rec.Header().Get("Retry-After"))
	route.WriterEpoch = 1
	route.ExpiresAt = time.Now().Add(time.Minute)
	route.Backends = []haingress.Backend{{Address: "192.0.2.1:3030", NodeID: "new", Healthy: true}}
	publish()
	require.True(t, p.GitWriterCurrent("http://192.0.2.1:3030"))
	require.False(t, p.GitWriterCurrent("http://192.0.2.2:3030"))
	rec = httptest.NewRecorder()
	empty.ServeHTTP(rec, httptest.NewRequest("GET", "http://oci.hanzo.ai/v2/", nil))
	require.Equal(t, 200, rec.Code)
	// Fence the owner before the next handler is built.
	route.FencedClosed = true
	p.BuildDynamicConfiguration(haingress.Snapshot{Routes: map[string]haingress.Route{gitRelay: route}})
	rec = httptest.NewRecorder()
	empty.ServeHTTP(rec, httptest.NewRequest("GET", "http://oci.hanzo.ai/v2/", nil))
	require.Equal(t, 503, rec.Code)
}

func TestGitReadWait(t *testing.T) {
	for _, test := range []string{"recover", "real503", "healthy", "unauthorized", "exhaustion", "cancel", "shutdown", "timeout", "deadline", "superseded", "removed", "stale", "POST", "body", "upgrade", "connection", "chunked"} {
		t.Run(test, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				sw := middlewares.NewHandlerSwitcher(http.NotFoundHandler())
				ep := &TCPEntryPoint{httpServer: &httpServer{Switcher: sw}}
				gate := &gitReadGate{slots: make(chan struct{}, 1), current: func(string) bool { return test != "stale" }}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if test == "deadline" {
					var stop context.CancelFunc
					ctx, stop = context.WithTimeout(ctx, 20*time.Millisecond)
					defer stop()
				}
				req := httptest.NewRequestWithContext(ctx, "HEAD", "http://factory.hanzo.ai/v1/version", nil)
				switch test {
				case "POST":
					req.Method = "POST"
				case "body":
					req = httptest.NewRequestWithContext(ctx, "GET", "http://factory.hanzo.ai/", strings.NewReader("data"))
				case "upgrade":
					req.Header.Set("Upgrade", "websocket")
				case "connection":
					req.Header.Set("Connection", "Keep-Alive, Upgrade")
				case "chunked":
					req.TransferEncoding = []string{"chunked"}
				}
				empty := &gitRelayHandler{gate: gate, generation: t.Context(), Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { loadbalancer.WriteNoAvailableServer(w) })}
				ep.publishHTTP(empty)
				calls := 0
				code := 200
				if test == "real503" {
					code = 503
				}
				if test == "unauthorized" {
					code = 401
				}
				generation, stop := context.WithCancel(t.Context())
				defer stop()
				ready := &gitRelayHandler{gate: gate, generation: generation, writer: "http://new", Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					if r != req {
						t.Error("replaced original request")
					}
					w.Header().Set("From", "writer")
					w.WriteHeader(code)
				})}
				rec := httptest.NewRecorder()
				started := time.Now()
				if test == "healthy" {
					ep.publishHTTP(ready)
				}
				done := make(chan struct{})
				go func() { defer close(done); sw.ServeHTTP(rec, req) }()
				synctest.Wait()
				switch test {
				case "POST", "body", "upgrade", "connection", "chunked", "healthy":
					require.Empty(t, gate.slots)
				case "exhaustion":
					other := httptest.NewRecorder()
					sw.ServeHTTP(other, req)
					require.Equal(t, 503, other.Code)
					require.Equal(t, started, time.Now())
					cancel()
				case "cancel":
					cancel()
				case "shutdown":
					ep.transportConfiguration = &static.EntryPointsTransport{LifeCycle: &static.LifeCycle{}}
					ep.httpsServer = &httpServer{}
					ep.Shutdown(t.Context())
				case "timeout", "deadline":
				case "removed":
					ep.publishHTTP(http.NotFoundHandler())
				default:
					require.Len(t, gate.slots, 1)
					ep.publishHTTP(empty)
					synctest.Wait()
					require.Len(t, gate.slots, 1)
					if test == "superseded" {
						stop()
					}
					ep.publishHTTP(ready)
				}
				<-done
				require.Empty(t, gate.slots)
				elapsed := time.Since(started)
				switch test {
				case "timeout":
					require.Equal(t, gitReadWait, elapsed)
				case "deadline":
					require.Equal(t, 20*time.Millisecond, elapsed)
				default:
					require.Zero(t, elapsed)
				}
				switch test {
				case "healthy", "real503", "recover", "unauthorized":
					require.Equal(t, 1, calls)
					require.Equal(t, code, rec.Code)
					require.Equal(t, "writer", rec.Header().Get("From"))
				default:
					require.Zero(t, calls)
					if ctx.Err() == nil {
						require.Equal(t, 503, rec.Code)
					}
				}
			})
		})
	}
}

func TestGitRelayIgnoresOtherProviders(t *testing.T) {
	for _, key := range []string{"git-http@file", gitService} {
		cfg := runtime.NewConfig(dynamic.Configuration{HTTP: &dynamic.HTTPConfiguration{
			Routers: map[string]*dynamic.Router{
				key:          {EntryPoints: []string{gitRelay}, Service: gitRelay, Rule: "PathPrefix(`/`)"},
				"other@file": {EntryPoints: []string{gitRelay}, Service: "other", Rule: "Path(`/other`)"},
			},
			Services: map[string]*dynamic.Service{key: {LoadBalancer: &dynamic.ServersLoadBalancer{}}},
		}})
		if key != gitService {
			delete(cfg.Routers, "other@file")
		}
		handlers := map[string]http.Handler{gitRelay: http.NotFoundHandler()}
		(&gitReadGate{}).mark(t.Context(), cfg, handlers)
		_, marked := handlers[gitRelay].(*gitRelayHandler)
		require.False(t, marked)
	}
}
