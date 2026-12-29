package server

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"
	"hanzo.ai/ingress/pkg/config/runtime"
	"hanzo.ai/ingress/pkg/config/static"
)

const (
	gitRelay    = "git-http"
	gitService  = gitRelay + "@quasarha"
	gitReadWait = 2 * time.Second
)

// One limit across all configuration generations. This never issues probes,
// refreshes a lease, caches responses or stores a backend handler.
type gitReadGate struct {
	slots   chan struct{}
	current func(string) bool
}

func newGitReadGate(cfg static.Configuration) *gitReadGate {
	if cfg.Providers == nil || cfg.Providers.QuasarHA == nil {
		return nil
	}
	p := cfg.Providers.QuasarHA
	ep := cfg.EntryPoints[gitRelay]
	if !p.PurePQ || ep == nil || ep.Address != "127.0.0.1:3035" {
		return nil
	}
	for _, l := range p.Listeners {
		if l.WaitForGitReads && l.Address == ep.Address && l.Name == gitRelay && l.EntryPoint == gitRelay && l.Protocol == "http" && l.Mode == "pinned_writer" &&
			l.LeaseKey == "/hanzo/ha/git/writer" && l.TargetPort == 3030 && l.Probe == "tcp" {
			return &gitReadGate{slots: make(chan struct{}, 16), current: p.GitWriterCurrent}
		}
	}
	return nil
}

// Mark only a dedicated Quasar relay, before a request can enter its router.
// No HTTP response (including the writer's own 503) can enter this decision.
func (g *gitReadGate) mark(ctx context.Context, cfg *runtime.Configuration, handlers map[string]http.Handler) {
	if g == nil || handlers[gitRelay] == nil {
		return
	}
	r, s := cfg.Routers[gitService], cfg.Services[gitService]
	if r == nil || r.Router == nil || r.Status != runtime.StatusEnabled || r.Service != gitRelay || r.Rule != "PathPrefix(`/`)" ||
		len(r.EntryPoints) != 1 || r.EntryPoints[0] != gitRelay || r.TLS != nil ||
		s == nil || s.Service == nil || s.Status != runtime.StatusEnabled || s.LoadBalancer == nil || len(s.LoadBalancer.Servers) > 1 {
		return
	}
	for name, other := range cfg.Routers {
		if name != gitService && other != nil && other.Router != nil && slices.Contains(other.EntryPoints, gitRelay) {
			return
		}
	}
	relay := &gitRelayHandler{Handler: handlers[gitRelay], gate: g, generation: ctx}
	if len(s.LoadBalancer.Servers) == 1 {
		relay.writer = s.LoadBalancer.Servers[0].URL
		if relay.writer == "" {
			return
		}
	}
	handlers[gitRelay] = relay
}

type gitRelayHandler struct {
	http.Handler
	gate       *gitReadGate
	generation context.Context
	writer     string
}

type publishedGitRelay struct {
	*gitRelayHandler
	entry   *TCPEntryPoint
	changed <-chan struct{}
	signal  func()
}

func signalGitReaders(handler http.Handler) {
	if prev, ok := handler.(*publishedGitRelay); ok {
		prev.signal()
	}
}

func (e *TCPEntryPoint) publishHTTP(next http.Handler) {
	sw := e.httpServer.Switcher
	prev := sw.GetHandler()
	if relay, ok := next.(*gitRelayHandler); ok {
		ch := make(chan struct{})
		next = &publishedGitRelay{relay, e, ch, sync.OnceFunc(func() { close(ch) })}
	}
	sw.UpdateHandler(next)
	signalGitReaders(prev)
}

func (h *publishedGitRelay) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.writer != "" || (r.Method != http.MethodGet && r.Method != http.MethodHead) ||
		(r.Body != nil && r.Body != http.NoBody) || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		r.Header.Get("Upgrade") != "" || httpguts.HeaderValuesContainsToken(r.Header.Values("Connection"), "upgrade") {
		h.Handler.ServeHTTP(w, r)
		return
	}
	if next := h.wait(r.Context()); next != nil {
		// Invoke the newly published, complete router once, retaining its entire
		// middleware chain and the original request, deadline and cancellation.
		next.Handler.ServeHTTP(w, r)
	} else {
		// The original empty router owns normal admission and 503 semantics.
		h.Handler.ServeHTTP(w, r)
	}
}

func (h *publishedGitRelay) wait(ctx context.Context) *publishedGitRelay {
	until := time.Now().Add(gitReadWait)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	select {
	case h.gate.slots <- struct{}{}:
		defer func() { <-h.gate.slots }()
	default:
		return nil
	}
	timer := time.NewTimer(time.Until(until))
	defer timer.Stop()
	current := h
	for !h.entry.inShutdown.Load() && ctx.Err() == nil && time.Now().Before(until) {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
			return nil
		case <-current.changed:
		}
		next, ok := h.entry.httpServer.Switcher.GetHandler().(*publishedGitRelay)
		if !ok || next.gate != h.gate || next == current {
			return nil
		}
		if next.writer != "" {
			if next.gate.current(next.writer) && next.generation.Err() == nil && h.entry.httpServer.Switcher.GetHandler() == next &&
				!h.entry.inShutdown.Load() && ctx.Err() == nil && time.Now().Before(until) {
				return next
			}
			return nil
		}
		current = next
	}
	return nil
}
