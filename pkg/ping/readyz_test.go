package ping

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type stubZTReporter struct {
	err error
}

func (s stubZTReporter) ZTReady(_ context.Context) error {
	return s.err
}

func decodeReadyz(t *testing.T, rec *httptest.ResponseRecorder) ReadinessResponse {
	t.Helper()
	var resp ReadinessResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal /readyz response %q: %v", rec.Body.String(), err)
	}
	return resp
}

func TestReadyzHealthy(t *testing.T) {
	t.Run("no checks registered", func(t *testing.T) {
		h := &Handler{}
		h.SetDefaults()

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("/readyz status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		body := decodeReadyz(t, rec)
		if body.Status != "ready" {
			t.Fatalf("status = %q, want %q", body.Status, "ready")
		}

		pingRec := httptest.NewRecorder()
		h.ServeHTTP(pingRec, httptest.NewRequest(http.MethodGet, "/ping", nil))
		if pingRec.Code != http.StatusOK {
			t.Fatalf("/ping status = %d, want 200", pingRec.Code)
		}
	})

	t.Run("healthy ZT controller endpoint", func(t *testing.T) {
		ztSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"healthy":true,"checks":[{"id":"bolt.check","healthy":true}]},"meta":{}}`))
		}))
		defer ztSrv.Close()

		h := &Handler{}
		h.SetDefaults()
		h.RegisterReadinessCheck(ZTCtrlCheckName, NewZTCtrlReadinessCheckWithClient(ztSrv.URL+"/health-checks", ztSrv.Client()))

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("/readyz status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
		}
		body := decodeReadyz(t, rec)
		if body.Status != "ready" {
			t.Fatalf("status = %q, want %q", body.Status, "ready")
		}
		chk, ok := body.Checks[ZTCtrlCheckName]
		if !ok {
			t.Fatalf("missing check %q in %+v", ZTCtrlCheckName, body.Checks)
		}
		if chk.Status != "ready" {
			t.Fatalf("check %q status = %q, want %q", ZTCtrlCheckName, chk.Status, "ready")
		}
	})
}

func TestReadyzMarkDrainingImmediate(t *testing.T) {
	h := &Handler{}
	h.SetDefaults()
	h.RegisterReadinessCheck("ingress", func(_ context.Context) error { return nil })

	// Warm the readiness cache before draining.
	warm := httptest.NewRecorder()
	h.ServeHTTP(warm, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if warm.Code != http.StatusOK {
		t.Fatalf("pre-drain /readyz status = %d, want 200", warm.Code)
	}

	// MarkDraining must flip /readyz to 503 immediately while /ping still returns 200.
	h.MarkDraining()
	if !h.IsDraining() {
		t.Fatal("IsDraining() = false after MarkDraining()")
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("draining /readyz status = %d, want 503 (body=%s)", rec.Code, rec.Body.String())
	}
	body := decodeReadyz(t, rec)
	if body.Status != "draining" {
		t.Fatalf("draining /readyz status = %q, want %q", body.Status, "draining")
	}

	pingRec := httptest.NewRecorder()
	h.ServeHTTP(pingRec, httptest.NewRequest(http.MethodGet, "/ping", nil))
	if pingRec.Code != http.StatusOK {
		t.Fatalf("draining /ping status = %d, want 200 (liveness must remain backwards-compatible)", pingRec.Code)
	}
}

func TestReadyzContextCancelMarksDraining(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	h := &Handler{}
	h.SetDefaults()
	h.WithContext(ctx)

	cancel()
	deadline := time.Now().Add(time.Second)
	for !h.IsDraining() {
		if time.Now().After(deadline) {
			t.Fatal("handler did not enter draining state after context cancel")
		}
		time.Sleep(time.Millisecond)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("canceled /readyz status = %d, want 503", rec.Code)
	}
	body := decodeReadyz(t, rec)
	if body.Status != "draining" {
		t.Fatalf("canceled /readyz status = %q, want %q", body.Status, "draining")
	}
}

func TestReadyzFailingZTController(t *testing.T) {
	t.Run("http 503 from ZT controller", func(t *testing.T) {
		ztSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer ztSrv.Close()

		h := &Handler{}
		h.SetDefaults()
		h.RegisterReadinessCheck(ZTCtrlCheckName, NewZTCtrlReadinessCheckWithClient(ztSrv.URL+"/health-checks", ztSrv.Client()))

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("/readyz status = %d, want 503", rec.Code)
		}
		body := decodeReadyz(t, rec)
		if body.Status != "unready" {
			t.Fatalf("status = %q, want %q", body.Status, "unready")
		}
		chk, ok := body.Checks[ZTCtrlCheckName]
		if !ok {
			t.Fatalf("missing check %q in %+v", ZTCtrlCheckName, body.Checks)
		}
		if chk.Status != "unready" || !strings.Contains(chk.Error, "503") {
			t.Fatalf("unexpected check result: %+v", chk)
		}
	})

	t.Run("http 200 with unhealthy ZT health-checks JSON", func(t *testing.T) {
		ztSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"healthy":false,"checks":[{"id":"controller.raft","healthy":false}]}}`))
		}))
		defer ztSrv.Close()

		h := &Handler{}
		h.SetDefaults()
		h.RegisterReadinessCheck(ZTCtrlCheckName, NewZTCtrlReadinessCheckWithClient(ztSrv.URL+"/health-checks", ztSrv.Client()))

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("/readyz status = %d, want 503", rec.Code)
		}
		body := decodeReadyz(t, rec)
		if body.Status != "unready" {
			t.Fatalf("status = %q, want %q", body.Status, "unready")
		}
		chk, ok := body.Checks[ZTCtrlCheckName]
		if !ok || chk.Status != "unready" || !strings.Contains(chk.Error, "controller.raft") {
			t.Fatalf("unexpected check result: %+v", chk)
		}
	})

	t.Run("raft enabled without active leader", func(t *testing.T) {
		ztSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":{"healthy":true},"raft":{"isRaftEnabled":true,"isLeader":false}}`))
		}))
		defer ztSrv.Close()

		h := &Handler{}
		h.SetDefaults()
		h.RegisterReadinessCheck(ZTCtrlCheckName, NewZTCtrlReadinessCheckWithClient(ztSrv.URL+"/health-checks", ztSrv.Client()))

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("/readyz status = %d, want 503", rec.Code)
		}
		body := decodeReadyz(t, rec)
		chk, ok := body.Checks[ZTCtrlCheckName]
		if !ok || chk.Status != "unready" || !strings.Contains(chk.Error, "leader") {
			t.Fatalf("unexpected check result: %+v", chk)
		}
	})

	t.Run("embedded ZT controller handle reports wedge", func(t *testing.T) {
		h := &Handler{}
		h.SetDefaults()
		h.RegisterZTController(stubZTReporter{err: errors.New("ch{ctrl/ctrl} pulse failed")})

		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("/readyz status = %d, want 503", rec.Code)
		}
		body := decodeReadyz(t, rec)
		chk, ok := body.Checks[ZTCtrlCheckName]
		if !ok || chk.Status != "unready" || !strings.Contains(chk.Error, "pulse failed") {
			t.Fatalf("unexpected check result: %+v", chk)
		}
	})
}

func TestReadyzSlowZTCheckTimesOutWithin800ms(t *testing.T) {
	if DefaultReadinessCheckTimeout != 800*time.Millisecond {
		t.Fatalf("DefaultReadinessCheckTimeout = %s, want 800ms", DefaultReadinessCheckTimeout)
	}

	t.Run("wedged ZT HTTP endpoint times out within 800ms", func(t *testing.T) {
		ztSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer ztSrv.Close()

		h := &Handler{}
		h.SetDefaults()
		h.RegisterReadinessCheck(ZTCtrlCheckName, NewZTCtrlReadinessCheckWithClient(ztSrv.URL+"/health-checks", ztSrv.Client()))

		start := time.Now()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		elapsed := time.Since(start)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("/readyz status = %d, want 503", rec.Code)
		}
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("/readyz took %s, expected timeout bounded at 800ms", elapsed)
		}
		body := decodeReadyz(t, rec)
		chk, ok := body.Checks[ZTCtrlCheckName]
		if !ok || chk.Status != "unready" {
			t.Fatalf("unexpected check result: %+v", chk)
		}
	})

	t.Run("callback ignoring context still times out without blocking", func(t *testing.T) {
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		h := &Handler{}
		h.SetDefaults()
		h.SetReadinessTimeout(150 * time.Millisecond)
		h.RegisterReadinessCheck(ZTCtrlCheckName, func(_ context.Context) error {
			<-release
			return nil
		})

		start := time.Now()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
		elapsed := time.Since(start)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("/readyz status = %d, want 503", rec.Code)
		}
		if elapsed > 800*time.Millisecond {
			t.Fatalf("/readyz blocked for %s, want <= 800ms", elapsed)
		}
		body := decodeReadyz(t, rec)
		chk, ok := body.Checks[ZTCtrlCheckName]
		if !ok || chk.Status != "unready" {
			t.Fatalf("unexpected check result: %+v", chk)
		}
	})
}

func TestReadyzCoalescesProbeFlood(t *testing.T) {
	var calls atomic.Int32
	h := &Handler{}
	h.SetDefaults()
	h.RegisterReadinessCheck(ZTCtrlCheckName, func(_ context.Context) error {
		calls.Add(1)
		time.Sleep(40 * time.Millisecond)
		return nil
	})

	const concurrency = 16
	var wg sync.WaitGroup
	codes := make([]int, concurrency)
	for i := range concurrency {
		wg.Go(func() {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			codes[i] = rec.Code
		})
	}
	wg.Wait()

	for i, code := range codes {
		if code != http.StatusOK {
			t.Fatalf("probe %d status = %d, want 200", i, code)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("check invoked %d times across %d concurrent probes, want 1", got, concurrency)
	}
}

func TestReadyzRegisterZTCtrlFromEnv(t *testing.T) {
	ztSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"healthy":true}}`))
	}))
	defer ztSrv.Close()

	t.Setenv(EnvZTCtrlReadyURL, ztSrv.URL+"/health-checks")

	h := &Handler{}
	h.SetDefaults()
	if !h.RegisterZTCtrlFromEnv() {
		t.Fatal("RegisterZTCtrlFromEnv() = false, want true")
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz status = %d, want 200 (body=%s)", rec.Code, rec.Body.String())
	}
	body := decodeReadyz(t, rec)
	if _, ok := body.Checks[ZTCtrlCheckName]; !ok {
		t.Fatalf("missing check %q in %+v", ZTCtrlCheckName, body.Checks)
	}
}

type stubZTRouterReporter struct {
	ready atomic.Bool
	err   string
}

func (s *stubZTRouterReporter) ZTRouterReady(_ context.Context) error {
	if s.ready.Load() {
		return nil
	}
	return errors.New(s.err)
}

func TestReadyzEmbeddedZTRouterLifecycle(t *testing.T) {
	router := &stubZTRouterReporter{err: "no active edge forwarder: controller link pending"}
	h := &Handler{}
	h.SetDefaults()
	h.SetReadinessCacheTTL(0)
	h.RegisterZTController(stubZTReporter{err: nil})
	h.RegisterZTRouter(router)

	// Cold start: ZT router forwarders not yet registered -> /readyz 503 with reason, /ping 200.
	coldRec := httptest.NewRecorder()
	h.ServeHTTP(coldRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if coldRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("cold-start /readyz status = %d, want 503 (body=%s)", coldRec.Code, coldRec.Body.String())
	}
	coldBody := decodeReadyz(t, coldRec)
	if coldBody.Status != "unready" {
		t.Fatalf("cold-start status = %q, want unready", coldBody.Status)
	}
	if !strings.Contains(coldBody.Reason, ZTRouterCheckName) || !strings.Contains(coldBody.Reason, "no active edge forwarder") {
		t.Fatalf("cold-start reason = %q, want %q and failure detail", coldBody.Reason, ZTRouterCheckName)
	}
	if chk, ok := coldBody.Checks[ZTRouterCheckName]; !ok || chk.Status != "unready" {
		t.Fatalf("cold-start check %q = %+v (present=%v), want unready", ZTRouterCheckName, chk, ok)
	}
	if chk, ok := coldBody.Checks[ZTCtrlCheckName]; !ok || chk.Status != "ready" {
		t.Fatalf("zt_controller check must coexist independently with zt_router: %+v (present=%v)", chk, ok)
	}

	pingRec := httptest.NewRecorder()
	h.ServeHTTP(pingRec, httptest.NewRequest(http.MethodGet, "/ping", nil))
	if pingRec.Code != http.StatusOK {
		t.Fatalf("cold-start /ping status = %d, want 200", pingRec.Code)
	}

	// ZT router connects and registers edge forwarders -> /readyz flips to 200.
	router.ready.Store(true)
	readyRec := httptest.NewRecorder()
	h.ServeHTTP(readyRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if readyRec.Code != http.StatusOK {
		t.Fatalf("warm /readyz status = %d, want 200 (body=%s)", readyRec.Code, readyRec.Body.String())
	}
	readyBody := decodeReadyz(t, readyRec)
	if readyBody.Status != "ready" || readyBody.Reason != "" {
		t.Fatalf("warm body = %+v, want status=ready reason empty", readyBody)
	}

	// MarkDraining flips /readyz to 503 immediately even while ZT router is healthy.
	h.SetReadinessCacheTTL(5 * time.Second)
	warmCache := httptest.NewRecorder()
	h.ServeHTTP(warmCache, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if warmCache.Code != http.StatusOK {
		t.Fatalf("cached warm /readyz status = %d, want 200", warmCache.Code)
	}

	h.MarkDraining()
	drainRec := httptest.NewRecorder()
	h.ServeHTTP(drainRec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if drainRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("draining /readyz status = %d, want 503 (body=%s)", drainRec.Code, drainRec.Body.String())
	}
	drainBody := decodeReadyz(t, drainRec)
	if drainBody.Status != "draining" || drainBody.Reason != "draining" {
		t.Fatalf("draining body = %+v, want status=draining reason=draining", drainBody)
	}
	pingAfterDrain := httptest.NewRecorder()
	h.ServeHTTP(pingAfterDrain, httptest.NewRequest(http.MethodGet, "/ping", nil))
	if pingAfterDrain.Code != http.StatusOK {
		t.Fatalf("draining /ping status = %d, want 200", pingAfterDrain.Code)
	}
}

func TestReadyzRegisterReadyCheckAndUnregister(t *testing.T) {
	h := &Handler{}
	h.SetDefaults()

	h.RegisterReadyCheck("edge_forwarder", func(_ context.Context) error {
		return errors.New("waiting for terminator bind")
	})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want 503", rec.Code)
	}
	body := decodeReadyz(t, rec)
	if body.Reason != "edge_forwarder: waiting for terminator bind" {
		t.Fatalf("reason = %q, want %q", body.Reason, "edge_forwarder: waiting for terminator bind")
	}

	// Replacing with a healthy check immediately invalidates the 503 cache.
	h.RegisterReadyCheck("edge_forwarder", func(_ context.Context) error { return nil })
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec2.Code != http.StatusOK {
		t.Fatalf("replaced check /readyz status = %d, want 200 (body=%s)", rec2.Code, rec2.Body.String())
	}

	// Re-fail then unregister -> back to 200 ready immediately.
	h.RegisterReadyCheck("edge_forwarder", func(_ context.Context) error { return errors.New("down") })
	h.UnregisterReadinessCheck("edge_forwarder")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec3.Code != http.StatusOK {
		t.Fatalf("unregistered check /readyz status = %d, want 200 (body=%s)", rec3.Code, rec3.Body.String())
	}
}

func TestReadyzConcurrentRegisterServeAndDrain(t *testing.T) {
	h := &Handler{}
	h.SetDefaults()
	h.SetReadinessCacheTTL(5 * time.Millisecond)

	var wg sync.WaitGroup
	stop := make(chan struct{})

	// Concurrent writers mutating registered checks.
	for i := range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					if i%2 == 0 {
						h.RegisterReadyCheck("zt_router", func(_ context.Context) error { return nil })
					} else {
						h.RegisterReadyCheck("zt_forwarder", func(_ context.Context) error {
							return errors.New("warming")
						})
						h.UnregisterReadinessCheck("zt_forwarder")
					}
				}
			}
		})
	}

	// Concurrent readers probing /readyz and /ping.
	for i := range 16 {
		wg.Go(func() {
			reqReady := httptest.NewRequest(http.MethodGet, "/readyz", nil)
			reqPing := httptest.NewRequest(http.MethodGet, "/ping", nil)
			for {
				select {
				case <-stop:
					return
				default:
					rec := httptest.NewRecorder()
					if i%4 == 0 {
						h.ServeHTTP(rec, reqPing)
						if rec.Code != http.StatusOK {
							t.Errorf("/ping returned %d, want 200", rec.Code)
						}
					} else {
						h.ServeHTTP(rec, reqReady)
						if rec.Code != http.StatusOK && rec.Code != http.StatusServiceUnavailable {
							t.Errorf("/readyz returned unexpected %d", rec.Code)
						}
					}
				}
			}
		})
	}

	time.Sleep(40 * time.Millisecond)
	h.MarkDraining()
	time.Sleep(20 * time.Millisecond)
	close(stop)
	wg.Wait()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("post-drain /readyz status = %d, want 503", rec.Code)
	}
	if body := decodeReadyz(t, rec); body.Status != "draining" {
		t.Fatalf("post-drain status = %q, want draining", body.Status)
	}
}

type discardResponseWriter struct {
	hdr  http.Header
	code int
}

func (d *discardResponseWriter) Header() http.Header         { return d.hdr }
func (d *discardResponseWriter) WriteHeader(code int)        { d.code = code }
func (d *discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }

func BenchmarkReadyzCachedHotPath(b *testing.B) {
	h := &Handler{}
	h.SetDefaults()
	h.SetReadinessCacheTTL(time.Minute)
	h.RegisterReadyCheck(ZTRouterCheckName, func(_ context.Context) error { return nil })

	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	w := &discardResponseWriter{hdr: make(http.Header, 4)}
	// Warm the lock-free cache before measuring.
	h.ServeReadyz(w, req)
	if w.code != http.StatusOK {
		b.Fatalf("warm status = %d, want 200", w.code)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		h.ServeReadyz(w, req)
	}
}

func BenchmarkReadyzDrainingHotPath(b *testing.B) {
	h := &Handler{}
	h.SetDefaults()
	h.MarkDraining()

	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	w := &discardResponseWriter{hdr: make(http.Header, 4)}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		h.ServeReadyz(w, req)
	}
}
