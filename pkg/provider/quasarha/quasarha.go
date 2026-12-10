package quasarha

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hanzoai/ha"
	haingress "github.com/hanzoai/ha/ingress"
	haquasar "github.com/hanzoai/ha/quasarha"
	ptypes "github.com/hanzoai/ingress-parser/types"
	"github.com/rs/zerolog/log"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/safe"
	"hanzo.ai/ingress/pkg/tcp"
)

const (
	// ProviderName is the dynamic configuration provider identifier emitted in dynamic.Message.
	ProviderName = "quasarha"

	defaultPollInterval = 2 * time.Second
)

// ListenerSpec describes one canonical HA Proxy listener absorbed natively by
// Hanzo Ingress (replacing standalone hanzo-ha-proxy).
type ListenerSpec struct {
	Name       string
	EntryPoint string
	Address    string
	Protocol   haingress.Protocol
	Mode       haingress.RouteMode
	LeaseKey   string
}

// DefaultHAListeners returns the canonical HA Proxy listener table absorbed by
// Hanzo Ingress:
//   - :5435 PG RW (pinned writer)
//   - :9655 PG ZAP (pinned writer)
//   - :5436 PG RO (healthy pool)
//   - :6381 KV (pinned writer)
//   - :9005 S3 (healthy pool)
//   - :8085 / :8086 / :8087 AI (healthy pools)
func DefaultHAListeners() []ListenerSpec {
	return []ListenerSpec{
		{
			Name:       "pg-rw",
			EntryPoint: "pg-rw",
			Address:    ":5435",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   "data/sql/primary",
		},
		{
			Name:       "pg-zap",
			EntryPoint: "pg-zap",
			Address:    ":9655",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   "data/sql/zap-primary",
		},
		{
			Name:       "pg-ro",
			EntryPoint: "pg-ro",
			Address:    ":5436",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModeHealthyPool,
		},
		{
			Name:       "kv",
			EntryPoint: "kv",
			Address:    ":6381",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   "data/kv/master",
		},
		{
			Name:       "s3",
			EntryPoint: "s3",
			Address:    ":9005",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModeHealthyPool,
		},
		{
			Name:       "ai-8085",
			EntryPoint: "ai-8085",
			Address:    ":8085",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModeHealthyPool,
		},
		{
			Name:       "ai-8086",
			EntryPoint: "ai-8086",
			Address:    ":8086",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModeHealthyPool,
		},
		{
			Name:       "ai-8087",
			EntryPoint: "ai-8087",
			Address:    ":8087",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModeHealthyPool,
		},
	}
}

type routeState struct {
	epoch  uint64
	lease  ha.Lease
	cert   *haquasar.LeaseCertificate
	fenced bool
}

// Provider integrates github.com/hanzoai/ha/ingress.DynamicProvider into Hanzo
// Ingress as a native dynamic configuration provider with Quasar-backed writer
// pinning, monotonic epoch fencing, and active stale-connection draining.
type Provider struct {
	PollInterval ptypes.Duration `description:"Reconciliation interval for Quasar HA leases and pools." json:"pollInterval,omitempty" toml:"pollInterval,omitempty" yaml:"pollInterval,omitempty" export:"true"`

	dynamic   *haingress.DynamicProvider
	tracker   *haingress.EpochConnectionTracker
	authority *haquasar.Authority
	fence     *ha.EpochFence

	mu     sync.RWMutex
	states map[string]routeState
}

// New constructs a QuasarHA provider backed by dp and optional Quasar authority.
// If dp is nil, a fresh ha/ingress.DynamicProvider is created.
func New(dp *haingress.DynamicProvider, authority *haquasar.Authority) *Provider {
	var tracker *haingress.EpochConnectionTracker
	if dp == nil {
		tracker = haingress.NewEpochConnectionTracker()
		dp = haingress.NewDynamicProvider(tracker, nil)
	} else {
		tracker = dp.Tracker()
	}
	return &Provider{
		PollInterval: ptypes.Duration(defaultPollInterval),
		dynamic:      dp,
		tracker:      tracker,
		authority:    authority,
		fence:        ha.NewEpochFence(),
		states:       make(map[string]routeState),
	}
}

// SetDefaults sets the default provider values.
func (p *Provider) SetDefaults() {
	p.PollInterval = ptypes.Duration(defaultPollInterval)
}

// Init initializes internal provider state.
func (p *Provider) Init() error {
	if p.tracker == nil {
		if p.dynamic != nil {
			p.tracker = p.dynamic.Tracker()
		} else {
			p.tracker = haingress.NewEpochConnectionTracker()
		}
	}
	if p.dynamic == nil {
		p.dynamic = haingress.NewDynamicProvider(p.tracker, nil)
	}
	if p.fence == nil {
		p.fence = ha.NewEpochFence()
	}
	if p.states == nil {
		p.states = make(map[string]routeState)
	}
	if p.PollInterval <= 0 {
		p.PollInterval = ptypes.Duration(defaultPollInterval)
	}
	return nil
}

// ThrottleDuration returns 0 so failover and quorum-loss fail-closed snapshots
// are delivered immediately without aggregator throttling.
func (p *Provider) ThrottleDuration() time.Duration {
	return 0
}

// Dynamic returns the underlying ha/ingress.DynamicProvider for registering
// pinned writer specs and healthy pools.
func (p *Provider) Dynamic() *haingress.DynamicProvider {
	return p.dynamic
}

// Tracker returns the active EpochConnectionTracker used to drain stale TCP
// connections whenever a writer epoch changes or fails closed.
func (p *Provider) Tracker() *haingress.EpochConnectionTracker {
	return p.tracker
}

// Provide watches the underlying ha/ingress.DynamicProvider and emits atomic
// dynamic.Message updates into Hanzo Ingress until the pool context closes.
func (p *Provider) Provide(configurationChan chan<- dynamic.Message, pool *safe.Pool) error {
	if err := p.Init(); err != nil {
		return err
	}

	interval := time.Duration(p.PollInterval)
	if interval <= 0 {
		interval = defaultPollInterval
	}

	pool.GoCtx(func(ctx context.Context) {
		ch := p.dynamic.Watch(ctx, interval)
		for {
			select {
			case <-ctx.Done():
				return
			case snap, ok := <-ch:
				if !ok {
					return
				}
				cfg := p.BuildDynamicConfiguration(snap)
				select {
				case configurationChan <- dynamic.Message{
					ProviderName:  ProviderName,
					Configuration: cfg,
				}:
				case <-ctx.Done():
					return
				}
			}
		}
	})

	return nil
}

// BuildDynamicConfiguration validates snap against monotonic epoch fencing and
// optional Quasar ML-DSA-65 certificates, drains superseded TCP connections on
// epoch/owner change or quorum loss, and translates the snapshot into Hanzo
// Ingress dynamic TCP and HTTP routers and services.
func (p *Provider) BuildDynamicConfiguration(snap haingress.Snapshot) *dynamic.Configuration {
	_ = p.Init()

	cfg := &dynamic.Configuration{
		TCP: &dynamic.TCPConfiguration{
			Routers:  make(map[string]*dynamic.TCPRouter),
			Services: make(map[string]*dynamic.TCPService),
		},
		HTTP: &dynamic.HTTPConfiguration{
			Routers:  make(map[string]*dynamic.Router),
			Services: make(map[string]*dynamic.Service),
		},
	}

	for name, route := range snap.Routes {
		if route.Name == "" {
			route.Name = name
		}
		ep := route.EntryPoint
		if ep == "" {
			ep = route.Name
		}

		admittedBackends := p.admitRoute(route)

		switch route.Protocol {
		case haingress.ProtocolHTTP:
			cfg.HTTP.Routers[route.Name] = &dynamic.Router{
				EntryPoints: []string{ep},
				Rule:        "PathPrefix(`/`)",
				Service:     route.Name,
			}
			servers := make([]dynamic.Server, 0, len(admittedBackends))
			for _, b := range admittedBackends {
				u := b.Address
				if !strings.Contains(u, "://") {
					u = "http://" + u
				}
				srv := dynamic.Server{URL: u}
				if b.Weight > 0 {
					w := b.Weight
					srv.Weight = &w
				}
				servers = append(servers, srv)
			}
			cfg.HTTP.Services[route.Name] = &dynamic.Service{
				LoadBalancer: &dynamic.ServersLoadBalancer{
					Servers: servers,
				},
			}

		default: // ProtocolTCP
			cfg.TCP.Routers[route.Name] = &dynamic.TCPRouter{
				EntryPoints: []string{ep},
				Rule:        "HostSNI(`*`)",
				Service:     route.Name,
			}
			servers := make([]dynamic.TCPServer, 0, len(admittedBackends))
			for _, b := range admittedBackends {
				servers = append(servers, dynamic.TCPServer{
					Address: b.Address,
				})
			}
			cfg.TCP.Services[route.Name] = &dynamic.TCPService{
				LoadBalancer: &dynamic.TCPServersLoadBalancer{
					Servers: servers,
				},
			}
		}
	}

	return cfg
}

// admitRoute enforces fail-closed writer fencing, Quasar cert verification, and
// active connection draining for pinned writer routes.
func (p *Provider) admitRoute(route haingress.Route) []haingress.Backend {
	if route.Mode != haingress.ModePinnedWriter {
		if route.FencedClosed {
			return nil
		}
		out := make([]haingress.Backend, 0, len(route.Backends))
		for _, b := range route.Backends {
			if b.Healthy && b.Address != "" {
				out = append(out, b)
			}
		}
		return out
	}

	// Pinned writer route: FAIL CLOSED on quorum loss, missing backend, zero
	// epoch, invalid Quasar cert, or stale/regressive fencing epoch.
	if route.FencedClosed || route.WriterEpoch == 0 || len(route.Backends) == 0 {
		p.failClosedRoute(route.Name, "quorum loss or no healthy writer")
		return nil
	}

	writer := route.Backends[0]
	if !writer.Healthy || writer.Address == "" {
		p.failClosedRoute(route.Name, "writer backend unhealthy")
		return nil
	}

	if p.authority != nil {
		if err := p.authority.VerifyLeaseCert(route.QuasarCert); err != nil {
			p.failClosedRoute(route.Name, fmt.Sprintf("invalid quasar cert: %v", err))
			return nil
		}
	}

	leaseKey := route.LeaseKey
	if leaseKey == "" {
		leaseKey = route.Name
	}
	ownerID := writer.NodeID
	if ownerID == "" {
		ownerID = writer.Address
	}
	leaseVal := ha.Lease{
		Key:   leaseKey,
		Owner: ha.Member{ID: ownerID, Addr: writer.Address},
		Round: ha.Round(route.WriterEpoch),
	}

	if err := p.fence.Admit(leaseVal); err != nil {
		p.failClosedRoute(route.Name, fmt.Sprintf("stale fencing epoch: %v", err))
		return nil
	}

	// Advance the tracker epoch: closes all live TCP connections bound to any
	// superseded writer epoch immediately.
	if closed := p.tracker.AdvanceEpoch(route.Name, route.WriterEpoch); closed > 0 {
		log.Info().
			Str("route", route.Name).
			Uint64("epoch", route.WriterEpoch).
			Str("writer", writer.Address).
			Int("drainedConnections", closed).
			Msg("Drained stale-epoch TCP connections after writer handoff")
	}

	p.mu.Lock()
	p.states[route.Name] = routeState{
		epoch:  route.WriterEpoch,
		lease:  leaseVal,
		cert:   route.QuasarCert,
		fenced: false,
	}
	p.mu.Unlock()

	return []haingress.Backend{writer}
}

func (p *Provider) failClosedRoute(routeName, reason string) {
	closed := p.tracker.AdvanceEpoch(routeName, 0)
	if closed > 0 {
		log.Warn().
			Str("route", routeName).
			Str("reason", reason).
			Int("drainedConnections", closed).
			Msg("Fenced writer route closed and drained active TCP connections")
	}
	p.mu.Lock()
	st := p.states[routeName]
	st.fenced = true
	p.states[routeName] = st
	p.mu.Unlock()
}

// WrapTCPHandler wraps next in a tcp.FencedProxy bound to the latest admitted
// epoch, monotonic fence, and Quasar certificate for routeName. Returns an
// error if routeName is currently fenced closed or has no admitted epoch.
func (p *Provider) WrapTCPHandler(routeName string, next tcp.Handler) (tcp.Handler, error) {
	p.mu.RLock()
	st, ok := p.states[routeName]
	p.mu.RUnlock()
	if !ok || st.fenced || st.epoch == 0 {
		return nil, fmt.Errorf("quasarha: route %q is fenced closed (no active writer epoch)", routeName)
	}
	leaseCopy := st.lease
	return tcp.NewFencedProxy(next, tcp.FencedProxyOptions{
		RouteName: routeName,
		Epoch:     st.epoch,
		Tracker:   p.tracker,
		Lease:     &leaseCopy,
		Fence:     p.fence,
		Authority: p.authority,
		Cert:      st.cert,
	})
}

// ActiveEpoch returns the last admitted monotonic writer epoch for routeName
// and whether the route is currently open (not fenced closed).
func (p *Provider) ActiveEpoch(routeName string) (uint64, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	st, ok := p.states[routeName]
	if !ok || st.fenced {
		return 0, false
	}
	return st.epoch, true
}

// RegisterAllListeners registers pinned writer specs and pool specs matching
// DefaultHAListeners onto the underlying ha/ingress.DynamicProvider.
func (p *Provider) RegisterAllListeners(writers map[string]haingress.PinnedWriterSpec, pools map[string]haingress.PoolSpec) error {
	if err := p.Init(); err != nil {
		return err
	}
	for _, spec := range writers {
		if err := p.dynamic.RegisterPinnedWriter(spec); err != nil {
			return err
		}
	}
	for _, spec := range pools {
		if err := p.dynamic.RegisterPool(spec); err != nil {
			return err
		}
	}
	return nil
}

// ErrStaleEpoch wraps ha.ErrStaleRound for callers checking fence rejections.
var ErrStaleEpoch = errors.New("quasarha: stale writer epoch")
