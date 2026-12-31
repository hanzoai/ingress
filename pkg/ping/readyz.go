package ping

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// DefaultReadinessCheckTimeout bounds every readiness check so a wedged
	// dependency can never stall kubelet probes or accumulate goroutines.
	DefaultReadinessCheckTimeout = 800 * time.Millisecond

	// DefaultReadinessCacheTTL coalesces bursts of /readyz probes while
	// keeping failure detection sub-second.
	DefaultReadinessCacheTTL = 500 * time.Millisecond

	// EnvZTCtrlReadyURL configures the built-in ZT controller readiness probe URL.
	EnvZTCtrlReadyURL = "ZT_CTRL_READY_URL"

	// ZTCtrlCheckName is the canonical check key for the ZT controller probe.
	ZTCtrlCheckName = "zt_controller"

	// ZTRouterCheckName is the canonical check key for an embedded ZT router
	// readiness probe (active controller links and edge forwarders/terminators).
	ZTRouterCheckName = "zt_router"

	maxZTCtrlBodyBytes = 64 << 10
	defaultPQCADir     = "/etc/ssl/hanzo-pq-ca"
)

var (
	readyzContentType  = []string{"application/json"}
	readyzCacheControl = []string{"no-store"}
	readyzReadyBody    = []byte(`{"status":"ready"}`)
	readyzDrainingBody = []byte(`{"status":"draining","reason":"draining"}`)
	readyzUnreadyBody  = []byte(`{"status":"unready","reason":"readiness probe canceled"}`)
)

// ReadinessCheck probes one readiness dependency within a bounded deadline.
// Returning nil signals ready; any non-nil error marks the pod unready.
type ReadinessCheck func(ctx context.Context) error

// ZTStatusReporter is implemented by an embedded ZT controller handle to report
// active leader/session readiness to /readyz.
type ZTStatusReporter interface {
	ZTReady(ctx context.Context) error
}

// ZTRouterReporter is implemented by an embedded ZT router handle (such as
// hanzoai/edge) to gate /readyz on active controller links and edge forwarder
// readiness.
type ZTRouterReporter interface {
	ZTRouterReady(ctx context.Context) error
}

// ReadinessCheckResult records the outcome of a single readiness check.
type ReadinessCheckResult struct {
	Status    string `json:"status"`
	Error     string `json:"error,omitempty"`
	LatencyMS int64  `json:"latencyMs"`
}

// ReadinessResponse is the JSON payload returned by GET /readyz.
type ReadinessResponse struct {
	Status string                          `json:"status"`
	Reason string                          `json:"reason,omitempty"`
	Checks map[string]ReadinessCheckResult `json:"checks,omitempty"`
}

type namedCheck struct {
	name  string
	check ReadinessCheck
}

type readyEval struct {
	statusCode      int
	body            []byte
	expiresUnixNano int64
}

type inFlightEval struct {
	done chan struct{}
	res  readyEval
}

type readyState struct {
	cachedPtr  atomic.Pointer[readyEval]
	mu         sync.Mutex
	checks     []namedCheck
	timeout    time.Duration
	cacheTTL   time.Duration
	inFlight   *inFlightEval
	generation uint64
}

func (h *Handler) readinessState() *readyState {
	if s := h.ready.Load(); s != nil {
		return s
	}
	fresh := &readyState{
		timeout:  DefaultReadinessCheckTimeout,
		cacheTTL: DefaultReadinessCacheTTL,
	}
	if h.ready.CompareAndSwap(nil, fresh) {
		return fresh
	}
	return h.ready.Load()
}

// RegisterReadyCheck registers or replaces a named readiness check on the
// handler and immediately invalidates any cached /readyz result.
func (h *Handler) RegisterReadyCheck(name string, check func(context.Context) error) {
	if check == nil {
		return
	}
	h.RegisterReadinessCheck(name, ReadinessCheck(check))
}

// RegisterReadinessCheck registers or replaces a named readiness check on the
// handler and invalidates any cached probe result.
func (h *Handler) RegisterReadinessCheck(name string, check ReadinessCheck) {
	name = strings.TrimSpace(name)
	if name == "" || check == nil {
		return
	}

	s := h.readinessState()
	s.mu.Lock()
	replaced := false
	for i := range s.checks {
		if s.checks[i].name == name {
			s.checks[i].check = check
			replaced = true
			break
		}
	}
	if !replaced {
		s.checks = append(s.checks, namedCheck{name: name, check: check})
	}
	s.cachedPtr.Store(nil)
	s.inFlight = nil
	s.generation++
	s.mu.Unlock()
}

// UnregisterReadinessCheck removes a previously registered readiness check and
// invalidates any cached /readyz result.
func (h *Handler) UnregisterReadinessCheck(name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	s := h.ready.Load()
	if s == nil {
		return
	}
	s.mu.Lock()
	for i := range s.checks {
		if s.checks[i].name == name {
			s.checks = slices.Delete(s.checks, i, i+1)
			s.cachedPtr.Store(nil)
			s.inFlight = nil
			s.generation++
			break
		}
	}
	s.mu.Unlock()
}

// RegisterZTController registers a readiness check backed by an embedded ZT
// controller handle.
func (h *Handler) RegisterZTController(reporter ZTStatusReporter) {
	if reporter == nil {
		return
	}
	h.RegisterReadinessCheck(ZTCtrlCheckName, reporter.ZTReady)
}

// RegisterZTRouter registers a readiness check backed by an embedded ZT router
// handle (active controller links and edge forwarders/terminators) under the
// canonical ZTRouterCheckName key, independent of ZTCtrlCheckName.
func (h *Handler) RegisterZTRouter(reporter ZTRouterReporter) {
	if reporter == nil {
		return
	}
	h.RegisterReadinessCheck(ZTRouterCheckName, reporter.ZTRouterReady)
}

// RegisterZTCtrlFromEnv registers the built-in ZT controller readiness check
// when ZT_CTRL_READY_URL is set in the process environment.
func (h *Handler) RegisterZTCtrlFromEnv() bool {
	rawURL := strings.TrimSpace(os.Getenv(EnvZTCtrlReadyURL))
	if rawURL == "" {
		return false
	}
	h.RegisterReadinessCheck(ZTCtrlCheckName, NewZTCtrlReadinessCheck(rawURL))
	return true
}

// SetReadinessTimeout configures the per-check timeout, clamped to (0, 800ms].
func (h *Handler) SetReadinessTimeout(d time.Duration) {
	if d <= 0 || d > DefaultReadinessCheckTimeout {
		d = DefaultReadinessCheckTimeout
	}
	s := h.readinessState()
	s.mu.Lock()
	s.timeout = d
	s.cachedPtr.Store(nil)
	s.inFlight = nil
	s.generation++
	s.mu.Unlock()
}

// SetReadinessCacheTTL configures how long probe results are cached to coalesce
// bursts. Zero disables caching (concurrent probes still coalesce in-flight);
// negative values restore DefaultReadinessCacheTTL.
func (h *Handler) SetReadinessCacheTTL(d time.Duration) {
	if d < 0 {
		d = DefaultReadinessCacheTTL
	}
	s := h.readinessState()
	s.mu.Lock()
	s.cacheTTL = d
	s.cachedPtr.Store(nil)
	s.inFlight = nil
	s.generation++
	s.mu.Unlock()
}

// ServeReadyz handles GET/HEAD /readyz deep readiness probes.
func (h *Handler) ServeReadyz(response http.ResponseWriter, request *http.Request) {
	if h.draining.Load() {
		writeReadyzRaw(response, request, http.StatusServiceUnavailable, readyzDrainingBody)
		return
	}

	s := h.ready.Load()
	if s == nil {
		writeReadyzRaw(response, request, http.StatusOK, readyzReadyBody)
		return
	}

	// Lock-free, zero-allocation fast path for fresh cached probe evaluations.
	if cached := s.cachedPtr.Load(); cached != nil && time.Now().UnixNano() < cached.expiresUnixNano {
		if h.draining.Load() {
			writeReadyzRaw(response, request, http.StatusServiceUnavailable, readyzDrainingBody)
			return
		}
		writeReadyzRaw(response, request, cached.statusCode, cached.body)
		return
	}

	reqCtx := context.Background()
	if request != nil {
		reqCtx = request.Context()
	}
	eval := s.evaluate(reqCtx)

	// Re-check draining after checks finish so SIGTERM/MarkDraining always wins
	// immediately over a concurrent or cached ready result.
	if h.draining.Load() {
		writeReadyzRaw(response, request, http.StatusServiceUnavailable, readyzDrainingBody)
		return
	}

	writeReadyzRaw(response, request, eval.statusCode, eval.body)
}

func (s *readyState) evaluate(reqCtx context.Context) readyEval {
	s.mu.Lock()
	if len(s.checks) == 0 {
		s.mu.Unlock()
		return readyEval{
			statusCode: http.StatusOK,
			body:       readyzReadyBody,
		}
	}

	if cached := s.cachedPtr.Load(); cached != nil && s.cacheTTL > 0 && time.Now().UnixNano() < cached.expiresUnixNano {
		res := *cached
		s.mu.Unlock()
		return res
	}

	if s.inFlight != nil {
		flight := s.inFlight
		s.mu.Unlock()
		return waitForFlight(reqCtx, flight)
	}

	checks := slices.Clone(s.checks)
	timeout := s.timeout
	if timeout <= 0 || timeout > DefaultReadinessCheckTimeout {
		timeout = DefaultReadinessCheckTimeout
	}
	gen := s.generation
	flight := &inFlightEval{done: make(chan struct{})}
	s.inFlight = flight
	s.mu.Unlock()

	go func() {
		res := runReadinessChecks(checks, timeout)
		s.mu.Lock()
		flight.res = res
		if s.generation == gen && s.cacheTTL > 0 {
			cached := res
			cached.expiresUnixNano = time.Now().Add(s.cacheTTL).UnixNano()
			s.cachedPtr.Store(&cached)
		}
		if s.inFlight == flight {
			s.inFlight = nil
		}
		close(flight.done)
		s.mu.Unlock()
	}()

	return waitForFlight(reqCtx, flight)
}

func waitForFlight(ctx context.Context, flight *inFlightEval) readyEval {
	select {
	case <-flight.done:
		return flight.res
	case <-ctx.Done():
		return readyEval{
			statusCode: http.StatusServiceUnavailable,
			body:       readyzUnreadyBody,
		}
	}
}

func runReadinessChecks(checks []namedCheck, timeout time.Duration) readyEval {
	outcomes := make([]ReadinessCheckResult, len(checks))
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Go(func() {
			outcomes[i] = runCheckBounded(c.check, timeout)
		})
	}
	wg.Wait()

	results := make(map[string]ReadinessCheckResult, len(checks))
	var failedReasons []string
	for i, c := range checks {
		results[c.name] = outcomes[i]
		if outcomes[i].Status != "ready" {
			detail := outcomes[i].Error
			if detail == "" {
				detail = "unready"
			}
			failedReasons = append(failedReasons, c.name+": "+detail)
		}
	}

	statusCode := http.StatusOK
	status := "ready"
	reason := ""
	if len(failedReasons) > 0 {
		slices.Sort(failedReasons)
		statusCode = http.StatusServiceUnavailable
		status = "unready"
		reason = strings.Join(failedReasons, "; ")
	}

	body, err := json.Marshal(ReadinessResponse{
		Status: status,
		Reason: reason,
		Checks: results,
	})
	if err != nil {
		statusCode = http.StatusServiceUnavailable
		body = readyzUnreadyBody
	}

	return readyEval{
		statusCode: statusCode,
		body:       body,
	}
}

func runCheckBounded(check ReadinessCheck, timeout time.Duration) ReadinessCheckResult {
	start := time.Now()
	checkCtx, cancel := context.WithTimeout(context.Background(), timeout)
	errCh := make(chan error, 1)

	go func() {
		defer func() {
			if r := recover(); r != nil {
				errCh <- fmt.Errorf("readiness check panic: %v", r)
			}
		}()
		errCh <- check(checkCtx)
	}()

	var err error
	select {
	case err = <-errCh:
	case <-checkCtx.Done():
		err = checkCtx.Err()
	}
	cancel()

	latencyMS := time.Since(start).Milliseconds()
	if err != nil {
		return ReadinessCheckResult{
			Status:    "unready",
			Error:     err.Error(),
			LatencyMS: latencyMS,
		}
	}
	return ReadinessCheckResult{
		Status:    "ready",
		LatencyMS: latencyMS,
	}
}

func writeReadyzRaw(w http.ResponseWriter, r *http.Request, statusCode int, body []byte) {
	hdr := w.Header()
	hdr["Content-Type"] = readyzContentType
	hdr["Cache-Control"] = readyzCacheControl
	w.WriteHeader(statusCode)
	if r == nil || r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

// NewZTCtrlReadinessCheck builds a fail-closed ReadinessCheck that probes a ZT
// controller/router HTTP(S) readiness endpoint (e.g. /health-checks or
// /edge/client/v1/version) within DefaultReadinessCheckTimeout using strict
// TLS 1.3 + PQ curves.
func NewZTCtrlReadinessCheck(ctrlURL string) ReadinessCheck {
	return NewZTCtrlReadinessCheckWithClient(ctrlURL, nil)
}

// NewZTCtrlReadinessCheckWithClient builds a fail-closed ZT controller
// ReadinessCheck using the supplied HTTP client (or a default strict TLS 1.3
// client when client is nil).
func NewZTCtrlReadinessCheckWithClient(ctrlURL string, client *http.Client) ReadinessCheck {
	targetURL := strings.TrimSpace(ctrlURL)
	parsed, parseErr := url.Parse(targetURL)
	if parseErr != nil || parsed == nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return func(_ context.Context) error {
			return fmt.Errorf("invalid zt controller readiness URL %q", ctrlURL)
		}
	}

	httpClient := client
	if httpClient == nil {
		httpClient = defaultZTCtrlHTTPClient()
	}

	return func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return fmt.Errorf("build zt controller probe request: %w", err)
		}
		req.Header.Set("Accept", "application/json")

		resp, err := httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("zt controller probe failed: %w", err)
		}
		defer resp.Body.Close()

		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxZTCtrlBodyBytes))
		if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
			return fmt.Errorf("zt controller returned HTTP %d", resp.StatusCode)
		}
		if readErr != nil {
			return fmt.Errorf("read zt controller probe response: %w", readErr)
		}

		return validateZTCtrlBody(body)
	}
}

func defaultZTCtrlHTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   DefaultReadinessCheckTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   DefaultReadinessCheckTimeout,
		ResponseHeaderTimeout: DefaultReadinessCheckTimeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConnsPerHost:   2,
		TLSClientConfig: &tls.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768},
			RootCAs:          loadZTRootCAs(),
		},
	}
	return &http.Client{
		Timeout:   DefaultReadinessCheckTimeout,
		Transport: tr,
	}
}

func loadZTRootCAs() *x509.CertPool {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}

	for _, envKey := range []string{"ZT_CTRL_CA_FILE", "HANZO_PQ_TLS_CA", "INGRESS_PING_CA_FILE"} {
		if path := strings.TrimSpace(os.Getenv(envKey)); path != "" {
			if pemBytes, readErr := os.ReadFile(path); readErr == nil {
				roots.AppendCertsFromPEM(pemBytes)
			}
		}
	}

	caDir := strings.TrimSpace(os.Getenv("HANZO_PQ_CA_DIR"))
	if caDir == "" {
		caDir = defaultPQCADir
	}
	if entries, readErr := os.ReadDir(caDir); readErr == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			lower := strings.ToLower(entry.Name())
			if !strings.HasSuffix(lower, ".crt") && !strings.HasSuffix(lower, ".pem") {
				continue
			}
			if pemBytes, fileErr := os.ReadFile(filepath.Join(caDir, entry.Name())); fileErr == nil {
				roots.AppendCertsFromPEM(pemBytes)
			}
		}
	}

	return roots
}

type ztHealthPayload struct {
	Healthy *bool  `json:"healthy"`
	Ready   *bool  `json:"ready"`
	Status  string `json:"status"`
	Leader  *bool  `json:"leader"`
	Data    *struct {
		Healthy *bool `json:"healthy"`
		Ready   *bool `json:"ready"`
		Checks  []struct {
			ID      string `json:"id"`
			Healthy *bool  `json:"healthy"`
		} `json:"checks"`
		Leader *string `json:"leader"`
	} `json:"data"`
	Raft *struct {
		IsRaftEnabled bool   `json:"isRaftEnabled"`
		IsLeader      bool   `json:"isLeader"`
		Leader        string `json:"leader"`
		HasLeader     *bool  `json:"hasLeader"`
	} `json:"raft"`
}

func validateZTCtrlBody(body []byte) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return nil
	}

	var payload ztHealthPayload
	if err := json.Unmarshal(trimmed, &payload); err != nil {
		return fmt.Errorf("zt controller returned invalid JSON: %w", err)
	}

	if payload.Healthy != nil && !*payload.Healthy {
		return errors.New("zt controller reported healthy=false")
	}
	if payload.Ready != nil && !*payload.Ready {
		return errors.New("zt controller reported ready=false")
	}
	switch strings.ToLower(strings.TrimSpace(payload.Status)) {
	case "unready", "unhealthy", "draining", "degraded", "error", "down", "wedged":
		return fmt.Errorf("zt controller reported status=%q", payload.Status)
	}
	if payload.Leader != nil && !*payload.Leader {
		return errors.New("zt controller has no active leader")
	}

	if payload.Data != nil {
		if payload.Data.Ready != nil && !*payload.Data.Ready {
			return errors.New("zt controller reported data.ready=false")
		}
		var failed []string
		for _, c := range payload.Data.Checks {
			if c.Healthy != nil && !*c.Healthy {
				id := strings.TrimSpace(c.ID)
				if id == "" {
					id = "unknown"
				}
				failed = append(failed, id)
			}
		}
		if payload.Data.Healthy != nil && !*payload.Data.Healthy {
			if len(failed) > 0 {
				return fmt.Errorf("zt controller unhealthy (checks: %s)", strings.Join(failed, ","))
			}
			return errors.New("zt controller reported data.healthy=false")
		}
		if len(failed) > 0 {
			return fmt.Errorf("zt controller checks unhealthy: %s", strings.Join(failed, ","))
		}
		if payload.Data.Leader != nil && strings.TrimSpace(*payload.Data.Leader) == "" {
			return errors.New("zt controller reported empty leader")
		}
	}

	if payload.Raft != nil && payload.Raft.IsRaftEnabled {
		if payload.Raft.HasLeader != nil && !*payload.Raft.HasLeader {
			return errors.New("zt controller raft has no leader")
		}
		if !payload.Raft.IsLeader && strings.TrimSpace(payload.Raft.Leader) == "" && payload.Raft.HasLeader == nil {
			return errors.New("zt controller raft has no active leader")
		}
	}

	return nil
}
