package ping

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
)

// Handler expose ping routes.
type Handler struct {
	EntryPoint            string `description:"EntryPoint" json:"entryPoint,omitempty" toml:"entryPoint,omitempty" yaml:"entryPoint,omitempty" export:"true"`
	ManualRouting         bool   `description:"Manual routing" json:"manualRouting,omitempty" toml:"manualRouting,omitempty" yaml:"manualRouting,omitempty" export:"true"`
	TerminatingStatusCode int    `description:"Terminating status code" json:"terminatingStatusCode,omitempty" toml:"terminatingStatusCode,omitempty" yaml:"terminatingStatusCode,omitempty" export:"true"`
	terminating           atomic.Bool
	draining              atomic.Bool
	ready                 atomic.Pointer[readyState]
}

// SetDefaults sets the default values.
func (h *Handler) SetDefaults() {
	h.EntryPoint = "ingress"
	h.TerminatingStatusCode = http.StatusServiceUnavailable
}

// WithContext marks the handler draining and causes the ping endpoint to serve
// non 200 responses once ctx is canceled (e.g. on SIGTERM/SIGINT).
func (h *Handler) WithContext(ctx context.Context) {
	context.AfterFunc(ctx, func() {
		h.MarkDraining()
		h.terminating.Store(true)
	})
}

// MarkDraining immediately flips /readyz to 503 Service Unavailable without
// altering /ping liveness responses.
func (h *Handler) MarkDraining() {
	h.draining.Store(true)
	if s := h.ready.Load(); s != nil {
		s.cachedPtr.Store(nil)
	}
}

// IsDraining reports whether the handler is draining.
func (h *Handler) IsDraining() bool {
	return h.draining.Load()
}

func (h *Handler) ServeHTTP(response http.ResponseWriter, request *http.Request) {
	if request != nil && request.URL != nil && request.URL.Path == "/readyz" {
		h.ServeReadyz(response, request)
		return
	}

	statusCode := http.StatusOK
	if h.terminating.Load() {
		statusCode = h.TerminatingStatusCode
	}
	response.WriteHeader(statusCode)
	fmt.Fprint(response, http.StatusText(statusCode))
}
