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

	// ZTCtrlCheckName is the canonical check key for the ZT controller/router probe.
	ZTCtrlCheckName = "zt_controller"

	maxZTCtrlBodyBytes = 64 << 10
	defaultPQCADir     = "/etc/ssl/hanzo-pq-ca"
)

// ReadinessCheck probes one readiness dependency within a bounded deadline.
// Returning nil signals ready; any non-nil error marks the pod unready.
type ReadinessCheck func(ctx context.Context) error

// ZTStatusReporter is implemented by an embedded ZT controller or router
// handle to report active leader/session readiness to /readyz.
type ZTStatusReporter interface {
	ZTReady(ctx context.Context) error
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
	Checks map[string]ReadinessCheckResult `json:"checks,omitempty"`
}

type namedCheck struct {
	name  string
	check ReadinessCheck
}

type readyEval struct {
	statusCode int
	resp       ReadinessResponse
	at         time.Time
}

type inFlightEval struct {
	done chan struct{}
	res  readyEval
}

type readyState struct {
	mu         sync.Mutex
	checks     []namedCheck
	timeout    time.Duration
	cacheTTL   time.Duration
	cacheSet   bool
	cached     readyEval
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
	s.cacheSet = false
	s.inFlight = nil
	s.generation++
	s.mu.Unlock()
}

// RegisterZTController registers a readiness check backed by an embedded ZT
// controller/router handle.
func (h *Handler) RegisterZTController(reporter ZTStatusReporter) {
	if reporter == nil {
		return
	}
	h.RegisterReadinessCheck(ZTCtrlCheckName, reporter.ZTReady)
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
	s.cacheSet = false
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
	s.cacheSet = false
	s.inFlight = nil
	s.generation++
	s.mu.Unlock()
}

// ServeReadyz handles GET/HEAD /readyz deep readiness probes.
func (h *Handler) ServeReadyz(response http.ResponseWriter, request *http.Request) {
	if h.draining.Load() {
		writeReadyzJSON(response, request, http.StatusServiceUnavailable, ReadinessResponse{Status: "draining"})
		return
	}

	s := h.ready.Load()
	if s == nil {
		writeReadyzJSON(response, request, http.StatusOK, ReadinessResponse{Status: "ready"})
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
		writeReadyzJSON(response, request, http.StatusServiceUnavailable, ReadinessResponse{Status: "draining"})
		return
	}

	writeReadyzJSON(response, request, eval.statusCode, eval.resp)
}

func (s *readyState) evaluate(reqCtx context.Context) readyEval {
	s.mu.Lock()
	if len(s.checks) == 0 {
		s.mu.Unlock()
		return readyEval{
			statusCode: http.StatusOK,
			resp:       ReadinessResponse{Status: "ready"},
		}
	}

	if s.cacheTTL > 0 && s.cacheSet && time.Since(s.cached.at) < s.cacheTTL {
		cached := s.cached
		s.mu.Unlock()
		return cached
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
		if s.generation == gen {
			s.cached = res
			s.cacheSet = true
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
			resp:       ReadinessResponse{Status: "unready"},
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
	allReady := true
	for i, c := range checks {
		results[c.name] = outcomes[i]
		if outcomes[i].Status != "ready" {
			allReady = false
		}
	}

	statusCode := http.StatusOK
	status := "ready"
	if !allReady {
		statusCode = http.StatusServiceUnavailable
		status = "unready"
	}

	return readyEval{
		statusCode: statusCode,
		resp: ReadinessResponse{
			Status: status,
			Checks: results,
		},
		at: time.Now(),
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

func writeReadyzJSON(w http.ResponseWriter, r *http.Request, statusCode int, payload ReadinessResponse) {
	body, err := json.Marshal(payload)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		if r == nil || r.Method != http.MethodHead {
			_, _ = w.Write([]byte(`{"status":"unready"}`))
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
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
