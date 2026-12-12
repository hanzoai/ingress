package quasarha

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hanzoai/ha"
	haingress "github.com/hanzoai/ha/ingress"
	hakine "github.com/hanzoai/ha/kine"
	"github.com/hanzoai/ha/lease"
	haquasar "github.com/hanzoai/ha/quasarha"
	"github.com/hanzoai/ha/topology"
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

	// Canonical lease keys shared with hanzoai/ha adapters & hanzod coordinator.
	CanonicalPGWriterLeaseKey        = "/hanzo/ha/pg/writer"
	CanonicalKVMasterLeaseKey        = "/hanzo/ha/kv/master"
	CanonicalDatastoreWriterLeaseKey = "/hanzo/ha/datastore/writer"
	CanonicalS3FilerLeaseKey         = "/hanzo/ha/s3/filer"
	CanonicalBaseWriterLeaseKey      = "/hanzo/ha/base/writer"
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
	TargetPort int
	Domain     haquasar.Domain
	Probe      string
}

// DefaultHAListeners returns the canonical HA Proxy listener table
// absorbed by Hanzo Ingress:
//   - :5435 PG RW            (pinned writer, /hanzo/ha/pg/writer, DomainDataSQL)
//   - :9655 PG ZAP           (pinned writer, shares /hanzo/ha/pg/writer, targetPort 9652, DomainDataSQL)
//   - :5436 PG RO            (healthy pool, local-first 10:1)
//   - :6381 KV               (pinned writer, /hanzo/ha/kv/master, DomainDataKV)
//   - :8125 Datastore HTTP   (pinned writer, /hanzo/ha/datastore/writer, DomainDataDatastore)
//   - :9015 Datastore Native (pinned writer, /hanzo/ha/datastore/writer, targetPort 9010, DomainDataDatastore)
//   - :8126 Datastore RO     (healthy pool, HTTP /ping)
//   - :8097 Base             (pinned writer, /hanzo/ha/base/writer, DomainDataBase; :8095/:8096 reserved for hanzo-status)
//   - :9005 S3               (healthy pool, S3 master quorum probe on :9333/cluster/status)
//   - :8085 AI Enso          (healthy pool, HTTP)
//   - :8086 AI Zen           (healthy pool, HTTP)
//   - :8087 AI Kai           (healthy pool, HTTP)
func DefaultHAListeners() []ListenerSpec {
	return []ListenerSpec{
		{
			Name:       "pg-rw",
			EntryPoint: "pg-rw",
			Address:    ":5435",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   CanonicalPGWriterLeaseKey,
			Domain:     haquasar.DomainDataSQL,
			Probe:      "pg",
		},
		{
			Name:       "pg-zap",
			EntryPoint: "pg-zap",
			Address:    ":9655",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   CanonicalPGWriterLeaseKey,
			TargetPort: 9652,
			Domain:     haquasar.DomainDataSQL,
			Probe:      "tcp",
		},
		{
			Name:       "pg-ro",
			EntryPoint: "pg-ro",
			Address:    ":5436",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModeHealthyPool,
			Probe:      "pg",
		},
		{
			Name:       "kv",
			EntryPoint: "kv",
			Address:    ":6381",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   CanonicalKVMasterLeaseKey,
			Domain:     haquasar.DomainDataKV,
			Probe:      "kv",
		},
		{
			Name:       "datastore-http",
			EntryPoint: "datastore-http",
			Address:    ":8125",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   CanonicalDatastoreWriterLeaseKey,
			Domain:     haquasar.DomainDataDatastore,
			Probe:      "datastore",
		},
		{
			Name:       "datastore-native",
			EntryPoint: "datastore-native",
			Address:    ":9015",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   CanonicalDatastoreWriterLeaseKey,
			TargetPort: 9010,
			Domain:     haquasar.DomainDataDatastore,
			Probe:      "tcp",
		},
		{
			Name:       "datastore-ro",
			EntryPoint: "datastore-ro",
			Address:    ":8126",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModeHealthyPool,
			Probe:      "datastore",
		},
		{
			Name:       "base",
			EntryPoint: "base",
			Address:    ":8097",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   CanonicalBaseWriterLeaseKey,
			Domain:     haquasar.DomainDataBase,
			Probe:      "http",
		},
		{
			Name:       "s3",
			EntryPoint: "s3",
			Address:    ":9005",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModeHealthyPool,
			Probe:      "s3-master",
		},
		{
			Name:       "ai-8085",
			EntryPoint: "ai-8085",
			Address:    ":8085",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModeHealthyPool,
			Probe:      "http",
		},
		{
			Name:       "ai-8086",
			EntryPoint: "ai-8086",
			Address:    ":8086",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModeHealthyPool,
			Probe:      "http",
		},
		{
			Name:       "ai-8087",
			EntryPoint: "ai-8087",
			Address:    ":8087",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModeHealthyPool,
			Probe:      "http",
		},
	}
}

// VoterConfig declares the public-key-only identity of one Quasar consensus
// voter for static YAML/TOML/JSON configuration. Ingress never holds voter
// private signing keys.
type VoterConfig struct {
	NodeID      string `description:"Stable voter node ID." json:"nodeID,omitempty" toml:"nodeID,omitempty" yaml:"nodeID,omitempty" export:"true"`
	FaultDomain string `description:"Voter fault domain (must satisfy quorum profile placement)." json:"faultDomain,omitempty" toml:"faultDomain,omitempty" yaml:"faultDomain,omitempty" export:"true"`
	PublicKey   string `description:"Base64-encoded FIPS 204 ML-DSA-65 public key." json:"publicKey,omitempty" toml:"publicKey,omitempty" yaml:"publicKey,omitempty"`
	Weight      uint64 `description:"Voting weight (defaults to 1)." json:"weight,omitempty" toml:"weight,omitempty" yaml:"weight,omitempty" export:"true"`
	KeyVersion  uint32 `description:"Key version (defaults to 1)." json:"keyVersion,omitempty" toml:"keyVersion,omitempty" yaml:"keyVersion,omitempty" export:"true"`
}

// MemberConfig describes one backend member in a declarative healthy pool.
type MemberConfig struct {
	ID   string `description:"Stable member node ID." json:"id,omitempty" toml:"id,omitempty" yaml:"id,omitempty" export:"true"`
	Addr string `description:"Reachable host:port address." json:"addr,omitempty" toml:"addr,omitempty" yaml:"addr,omitempty" export:"true"`
}

// ListenerConfig declares a pinned-writer or healthy-pool listener in static
// Hanzo Ingress configuration (replacing hanzo-ha-proxy listeners).
type ListenerConfig struct {
	Name        string         `description:"Route and service name (e.g. pg-rw, pg-zap, pg-ro, kv, s3, ai-8085)." json:"name,omitempty" toml:"name,omitempty" yaml:"name,omitempty" export:"true"`
	EntryPoint  string         `description:"Hanzo Ingress entrypoint name (defaults to name)." json:"entryPoint,omitempty" toml:"entryPoint,omitempty" yaml:"entryPoint,omitempty" export:"true"`
	Address     string         `description:"Bind address when autoEntryPoints is enabled (e.g. :5435)." json:"address,omitempty" toml:"address,omitempty" yaml:"address,omitempty" export:"true"`
	Protocol    string         `description:"Listener protocol: tcp or http." json:"protocol,omitempty" toml:"protocol,omitempty" yaml:"protocol,omitempty" export:"true"`
	Mode        string         `description:"Routing mode: pinned_writer or healthy_pool." json:"mode,omitempty" toml:"mode,omitempty" yaml:"mode,omitempty" export:"true"`
	LeaseKey    string         `description:"Authoritative lease key in Kine/Quasar store (for pinned_writer)." json:"leaseKey,omitempty" toml:"leaseKey,omitempty" yaml:"leaseKey,omitempty" export:"true"`
	TargetPort  int            `description:"Optional backend port override applied to resolved writer host (e.g. 9652 for pg-zap sharing /hanzo/ha/pg/writer)." json:"targetPort,omitempty" toml:"targetPort,omitempty" yaml:"targetPort,omitempty" export:"true"`
	Domain      string         `description:"Expected Quasar certificate domain (e.g. data.sql, data.kv, ingress)." json:"domain,omitempty" toml:"domain,omitempty" yaml:"domain,omitempty" export:"true"`
	Probe       string         `description:"Health probe type: pg, kv, http, tcp, or none." json:"probe,omitempty" toml:"probe,omitempty" yaml:"probe,omitempty" export:"true"`
	LocalMember *MemberConfig  `description:"Optional local-first backend member (weight 10 vs 1)." json:"localMember,omitempty" toml:"localMember,omitempty" yaml:"localMember,omitempty" export:"true"`
	Members     []MemberConfig `description:"Backend pool members (for healthy_pool)." json:"members,omitempty" toml:"members,omitempty" yaml:"members,omitempty" export:"true"`
}

type routeState struct {
	epoch     uint64
	lease     ha.Lease
	cert      *haquasar.LeaseCertificate
	expiresAt time.Time
	domain    haquasar.Domain
	fenced    bool
}

// Provider integrates github.com/hanzoai/ha/ingress.DynamicProvider into Hanzo
// Ingress as a native dynamic configuration provider with Quasar-backed writer
// pinning, per-domain ML-DSA-65 verification, monotonic epoch fencing, and
// active stale-connection draining.
type Provider struct {
	PollInterval    ptypes.Duration  `description:"Reconciliation interval for Quasar HA leases and pools." json:"pollInterval,omitempty" toml:"pollInterval,omitempty" yaml:"pollInterval,omitempty" export:"true"`
	KineEndpoints   []string         `description:"Hanzo Kine / etcd v3 endpoints for read-only writer lease observation." json:"kineEndpoints,omitempty" toml:"kineEndpoints,omitempty" yaml:"kineEndpoints,omitempty" export:"true"`
	LocalNodeID     string           `description:"Local node identifier for local-first healthy pool affinity." json:"localNodeID,omitempty" toml:"localNodeID,omitempty" yaml:"localNodeID,omitempty" export:"true"`
	QuorumProfile   string           `description:"Quasar quorum profile (cft-3-2of3, cft-5-3of5, bft-4-3of4, bft-5-4of5, bft-7-5of7-hip0125)." json:"quorumProfile,omitempty" toml:"quorumProfile,omitempty" yaml:"quorumProfile,omitempty" export:"true"`
	Voters          []VoterConfig    `description:"Committed public keys of Quasar consensus voters (verify-only; no private keys)." json:"voters,omitempty" toml:"voters,omitempty" yaml:"voters,omitempty" export:"true"`
	AutoEntryPoints bool             `description:"Automatically register missing static EntryPoints for configured listeners (or DefaultHAListeners)." json:"autoEntryPoints,omitempty" toml:"autoEntryPoints,omitempty" yaml:"autoEntryPoints,omitempty" export:"true"`
	Listeners       []ListenerConfig `description:"Declarative HA listener definitions (pinned writers and healthy pools)." json:"listeners,omitempty" toml:"listeners,omitempty" yaml:"listeners,omitempty" export:"true"`

	dynamic     *haingress.DynamicProvider
	tracker     *haingress.EpochConnectionTracker
	authority   *haquasar.Authority
	authorities map[haquasar.Domain]*haquasar.Authority
	routeDomain map[string]haquasar.Domain
	routePort   map[string]int
	store       lease.Store
	fence       *ha.EpochFence
	now         func() time.Time
	bootstrapped bool

	mu     sync.RWMutex
	states map[string]routeState
}

// New constructs a QuasarHA provider backed by dp and optional default Quasar
// authority. Additional per-domain verifiers (e.g. DomainDataSQL, DomainDataKV)
// can be installed via SetDomainAuthority.
func New(dp *haingress.DynamicProvider, authority *haquasar.Authority) *Provider {
	var tracker *haingress.EpochConnectionTracker
	if dp == nil {
		tracker = haingress.NewEpochConnectionTracker()
		dp = haingress.NewDynamicProvider(tracker, nil)
	} else {
		tracker = dp.Tracker()
	}
	p := &Provider{
		PollInterval: ptypes.Duration(defaultPollInterval),
		dynamic:      dp,
		tracker:      tracker,
		authority:    authority,
		authorities:  make(map[haquasar.Domain]*haquasar.Authority),
		routeDomain:  make(map[string]haquasar.Domain),
		routePort:    make(map[string]int),
		fence:        ha.NewEpochFence(),
		now:          time.Now,
		states:       make(map[string]routeState),
	}
	if authority != nil {
		p.authorities[authority.Domain()] = authority
	}
	return p
}

// SetDefaults sets the default provider values.
func (p *Provider) SetDefaults() {
	p.PollInterval = ptypes.Duration(defaultPollInterval)
}

// SetClock overrides the clock used for lease expiry validation (for tests).
func (p *Provider) SetClock(now func() time.Time) {
	if now == nil {
		now = time.Now
	}
	p.mu.Lock()
	p.now = now
	p.mu.Unlock()
}

// SetStore injects a read-only lease.Store used during declarative Init()
// instead of dialing KineEndpoints (useful for QuorumStore or tests).
func (p *Provider) SetStore(store lease.Store) {
	p.mu.Lock()
	p.store = store
	p.mu.Unlock()
}

// SetDomainAuthority installs a domain-specific Quasar verifier (typically
// built via ha/quasarha.NewVerifier) and optionally binds route names to it.
func (p *Provider) SetDomainAuthority(domain haquasar.Domain, auth *haquasar.Authority, routes ...string) {
	p.mu.Lock()
	if p.authorities == nil {
		p.authorities = make(map[haquasar.Domain]*haquasar.Authority)
	}
	if p.routeDomain == nil {
		p.routeDomain = make(map[string]haquasar.Domain)
	}
	if auth != nil {
		p.authorities[domain] = auth
	}
	for _, r := range routes {
		if r != "" {
			p.routeDomain[r] = domain
		}
	}
	p.mu.Unlock()
}

// EffectiveEntryPoints returns the entrypoint name -> bind address map needed
// when AutoEntryPoints is enabled in static configuration.
func (p *Provider) EffectiveEntryPoints() map[string]string {
	out := make(map[string]string)
	if len(p.Listeners) > 0 {
		for _, l := range p.Listeners {
			if l.Address == "" {
				continue
			}
			ep := l.EntryPoint
			if ep == "" {
				ep = l.Name
			}
			if ep != "" {
				out[ep] = l.Address
			}
		}
		return out
	}
	for _, d := range DefaultHAListeners() {
		out[d.EntryPoint] = d.Address
	}
	return out
}

func resolveQuorumProfile(name string) (topology.QuorumProfile, bool, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "":
		return topology.QuorumProfile{}, false, nil
	case "cft-3-2of3", "cft3":
		return topology.ProfileCFT3, true, nil
	case "cft-5-3of5", "cft5":
		return topology.ProfileCFT5, true, nil
	case "bft-4-3of4", "bft4":
		return topology.ProfileBFT4, true, nil
	case "bft-5-4of5", "bft5":
		return topology.ProfileBFT5, true, nil
	case "bft-7-5of7-hip0125", "bft7", "hip0125":
		return topology.ProfileBFT7HIP0125, true, nil
	default:
		return topology.QuorumProfile{}, false, fmt.Errorf("quasarha: unknown quorumProfile %q", name)
	}
}

// ProbeDatastore checks a Hanzo Datastore HTTP endpoint via GET /ping and
// requires HTTP 200 with a body starting with "Ok.".
// NOTE: Ingress probes verify reachability/readiness of a lease-selected endpoint
// only; Ingress never elects writers itself.
func ProbeDatastore(addr string) bool {
	return ProbeDatastoreWithTimeout(addr, 1200*time.Millisecond)
}

// ProbeDatastoreWithTimeout runs ProbeDatastore with a custom timeout.
func ProbeDatastoreWithTimeout(addr string, timeout time.Duration) bool {
	u := strings.TrimSpace(addr)
	if u == "" {
		return false
	}
	if !strings.Contains(u, "://") {
		u = "http://" + u
	}
	u = strings.TrimRight(u, "/") + "/ping"
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(u)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		return false
	}
	return strings.HasPrefix(strings.TrimSpace(string(body)), "Ok.")
}

// ProbeS3Master verifies SeaweedFS/S3 master leadership via GET /cluster/status
// (mapping filer port 9000 to master port 9333) and requires IsWriter=true.
// NOTE: Ingress probes verify readiness/reachability of endpoints; writer leases
// remain governed by the Quasar HA coordinator.
func ProbeS3Master(addr string) bool {
	return ProbeS3MasterWithTimeout(addr, 1200*time.Millisecond)
}

// ProbeS3MasterWithTimeout runs ProbeS3Master with a custom timeout.
func ProbeS3MasterWithTimeout(addr string, timeout time.Duration) bool {
	raw := strings.TrimSpace(addr)
	if raw == "" {
		return false
	}
	raw = strings.TrimPrefix(raw, "http://")
	raw = strings.TrimPrefix(raw, "https://")
	raw = strings.SplitN(raw, "/", 2)[0]
	host, port, err := net.SplitHostPort(raw)
	target := raw
	if err == nil && (port == "9000" || port == "") {
		target = net.JoinHostPort(host, "9333")
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get("http://" + target + "/cluster/status")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var status struct {
		IsWriter bool     `json:"IsWriter"`
		Members  []string `json:"Members"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 16*1024)).Decode(&status); err != nil {
		return false
	}
	return status.IsWriter && len(status.Members) > 0
}

func probeFuncForName(name string) haingress.ProbeFunc {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "pg", "postgres", "postgresql":
		return haingress.ProbePG
	case "kv", "redis", "resp":
		return haingress.ProbeKV
	case "datastore", "datastore-http", "ping":
		return ProbeDatastore
	case "s3", "s3-master", "s3_master":
		return ProbeS3Master
	case "http", "https":
		return haingress.ProbeHTTP
	case "tcp":
		return haingress.ProbeTCP
	case "none":
		return func(string) bool { return true }
	default:
		return nil
	}
}

func parsePublicVoters(cfgs []VoterConfig) ([]haquasar.PublicVoter, error) {
	voters := make([]haquasar.PublicVoter, len(cfgs))
	for i, vc := range cfgs {
		pubBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(vc.PublicKey))
		if err != nil {
			return nil, fmt.Errorf("quasarha: decode voter %q publicKey: %w", vc.NodeID, err)
		}
		voters[i] = haquasar.PublicVoter{
			NodeID:      strings.TrimSpace(vc.NodeID),
			FaultDomain: strings.TrimSpace(vc.FaultDomain),
			PublicKey:   pubBytes,
			Weight:      vc.Weight,
			KeyVersion:  vc.KeyVersion,
		}
	}
	return voters, nil
}

// Init initializes internal provider state, builds verify-only per-domain
// Quasar authorities from Voters, connects read-only Kine store if configured,
// and registers declarative Listeners onto the underlying DynamicProvider.
func (p *Provider) Init() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.now == nil {
		p.now = time.Now
	}
	if p.tracker == nil {
		if p.dynamic != nil {
			p.tracker = p.dynamic.Tracker()
		} else {
			p.tracker = haingress.NewEpochConnectionTracker()
		}
	}
	if p.dynamic == nil {
		p.dynamic = haingress.NewDynamicProvider(p.tracker, p.now)
	}
	if p.fence == nil {
		p.fence = ha.NewEpochFence()
	}
	if p.states == nil {
		p.states = make(map[string]routeState)
	}
	if p.authorities == nil {
		p.authorities = make(map[haquasar.Domain]*haquasar.Authority)
	}
	if p.routeDomain == nil {
		p.routeDomain = make(map[string]haquasar.Domain)
	}
	if p.routePort == nil {
		p.routePort = make(map[string]int)
	}
	if p.authority != nil {
		if _, exists := p.authorities[p.authority.Domain()]; !exists {
			p.authorities[p.authority.Domain()] = p.authority
		}
	}
	if p.PollInterval <= 0 {
		p.PollInterval = ptypes.Duration(defaultPollInterval)
	}

	if p.bootstrapped {
		return nil
	}
	p.bootstrapped = true

	// Build verify-only per-domain Quasar authorities if public voters are configured.
	var pubVoters []haquasar.PublicVoter
	var verifierOpts []haquasar.VerifierOption
	if len(p.Voters) > 0 {
		var err error
		pubVoters, err = parsePublicVoters(p.Voters)
		if err != nil {
			return err
		}
		if prof, ok, err := resolveQuorumProfile(p.QuorumProfile); err != nil {
			return err
		} else if ok {
			verifierOpts = append(verifierOpts, haquasar.WithProfile(prof))
		}
		// Pre-build canonical verifiers for all unified data-plane & ingress domains.
		for _, dom := range []haquasar.Domain{
			haquasar.DomainDataSQL,
			haquasar.DomainDataKV,
			haquasar.DomainDataS3,
			haquasar.DomainDataDatastore,
			haquasar.DomainDataBase,
			haquasar.DomainIngress,
		} {
			if _, exists := p.authorities[dom]; exists {
				continue
			}
			v, err := haquasar.NewVerifier(pubVoters, dom, verifierOpts...)
			if err != nil {
				return fmt.Errorf("quasarha: build verifier for domain %q: %w", dom, err)
			}
			p.authorities[dom] = v
		}
	}

	// Build read-only Kine store if KineEndpoints are provided and no store was injected.
	if p.store == nil && len(p.KineEndpoints) > 0 {
		p.store = hakine.NewStore(hakine.Config{
			Endpoints: p.KineEndpoints,
		})
	}

	// Bootstrap declarative Listeners (if configured).
	if len(p.Listeners) > 0 {
		for _, lc := range p.Listeners {
			name := strings.TrimSpace(lc.Name)
			if name == "" {
				return errors.New("quasarha: listener name is required")
			}
			ep := strings.TrimSpace(lc.EntryPoint)
			if ep == "" {
				ep = name
			}
			proto := haingress.ProtocolTCP
			if strings.EqualFold(strings.TrimSpace(lc.Protocol), string(haingress.ProtocolHTTP)) {
				proto = haingress.ProtocolHTTP
			}
			probe := probeFuncForName(lc.Probe)
			mode := strings.ToLower(strings.TrimSpace(lc.Mode))
			if mode == "" {
				if lc.LeaseKey != "" {
					mode = string(haingress.ModePinnedWriter)
				} else {
					mode = string(haingress.ModeHealthyPool)
				}
			}

			switch haingress.RouteMode(mode) {
			case haingress.ModePinnedWriter:
				if p.store == nil {
					return fmt.Errorf("quasarha: pinned writer listener %q requires kineEndpoints or injected store", name)
				}
				if strings.TrimSpace(lc.LeaseKey) == "" {
					return fmt.Errorf("quasarha: pinned writer listener %q requires leaseKey", name)
				}
				dom := haquasar.Domain(strings.TrimSpace(lc.Domain))
				var auth *haquasar.Authority
				if dom != "" {
					p.routeDomain[name] = dom
					auth = p.authorities[dom]
					if auth == nil && len(pubVoters) > 0 {
						var err error
						auth, err = haquasar.NewVerifier(pubVoters, dom, verifierOpts...)
						if err != nil {
							return fmt.Errorf("quasarha: build verifier for listener %q domain %q: %w", name, dom, err)
						}
						p.authorities[dom] = auth
					}
				}
				if auth == nil {
					auth = p.authority
				}
				if lc.TargetPort > 0 {
					p.routePort[name] = lc.TargetPort
				}
				if err := p.dynamic.RegisterPinnedWriter(haingress.PinnedWriterSpec{
					Name:       name,
					Protocol:   proto,
					EntryPoint: ep,
					Store:      p.store,
					LeaseKey:   strings.TrimSpace(lc.LeaseKey),
					TargetPort: lc.TargetPort,
					Authority:  auth,
					Probe:      probe,
				}); err != nil {
					return err
				}

			case haingress.ModeHealthyPool:
				members := make([]ha.Member, 0, len(lc.Members))
				var local *ha.Member
				if lc.LocalMember != nil && lc.LocalMember.Addr != "" {
					m := ha.Member{ID: lc.LocalMember.ID, Addr: lc.LocalMember.Addr}
					local = &m
				}
				for _, mc := range lc.Members {
					if mc.Addr == "" {
						continue
					}
					m := ha.Member{ID: mc.ID, Addr: mc.Addr}
					if local == nil && p.LocalNodeID != "" && mc.ID == p.LocalNodeID {
						cp := m
						local = &cp
					}
					members = append(members, m)
				}
				if err := p.dynamic.RegisterPool(haingress.PoolSpec{
					Name:        name,
					Protocol:    proto,
					EntryPoint:  ep,
					LocalMember: local,
					Members:     members,
					Probe:       probe,
				}); err != nil {
					return err
				}

			default:
				return fmt.Errorf("quasarha: listener %q has unsupported mode %q", name, lc.Mode)
			}
		}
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
// per-domain Quasar ML-DSA-65 certificates, drains superseded TCP connections on
// epoch/owner change or quorum loss, and translates the snapshot into Hanzo
// Ingress dynamic TCP and HTTP routers, services, and TCPEpochFence middlewares.
func (p *Provider) BuildDynamicConfiguration(snap haingress.Snapshot) *dynamic.Configuration {
	_ = p.Init()

	cfg := &dynamic.Configuration{
		TCP: &dynamic.TCPConfiguration{
			Routers:     make(map[string]*dynamic.TCPRouter),
			Services:    make(map[string]*dynamic.TCPService),
			Middlewares: make(map[string]*dynamic.TCPMiddleware),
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
			router := &dynamic.TCPRouter{
				EntryPoints: []string{ep},
				Rule:        "HostSNI(`*`)",
				Service:     route.Name,
			}

			if route.Mode == haingress.ModePinnedWriter {
				// Attach TCPEpochFence middleware so RouterFactory wraps the live
				// TCP handler in tcp.FencedProxy AND ConfigurationWatcher detects
				// epoch/owner/expiry changes even when backend IP:port is unchanged.
				mwName := route.Name + "-fence"
				p.mu.RLock()
				st := p.states[route.Name]
				p.mu.RUnlock()

				ef := &dynamic.TCPEpochFence{
					Route:        route.Name,
					LeaseKey:     route.LeaseKey,
					FencedClosed: st.fenced || len(admittedBackends) == 0,
				}
				if !ef.FencedClosed {
					ef.Epoch = st.epoch
					ef.OwnerID = st.lease.Owner.ID
					if !st.expiresAt.IsZero() {
						ef.ExpiresAtUnix = st.expiresAt.UnixNano()
					}
				}
				cfg.TCP.Middlewares[mwName] = &dynamic.TCPMiddleware{
					EpochFence: ef,
				}
				router.Middlewares = []string{mwName}
			}
			cfg.TCP.Routers[route.Name] = router

			// Preserve local-first weighting (e.g. 10:1 on :5436 pg-ro) via
			// TCPWeightedRoundRobin when a TCP healthy pool has non-uniform weights.
			if route.Mode == haingress.ModeHealthyPool && hasNonUniformWeights(admittedBackends) {
				wrrServices := make([]dynamic.TCPWRRService, 0, len(admittedBackends))
				for i, b := range admittedBackends {
					childName := fmt.Sprintf("%s-member-%d", route.Name, i)
					cfg.TCP.Services[childName] = &dynamic.TCPService{
						LoadBalancer: &dynamic.TCPServersLoadBalancer{
							Servers: []dynamic.TCPServer{{Address: b.Address}},
						},
					}
					w := b.Weight
					if w <= 0 {
						w = 1
					}
					wrrServices = append(wrrServices, dynamic.TCPWRRService{
						Name:   childName,
						Weight: &w,
					})
				}
				cfg.TCP.Services[route.Name] = &dynamic.TCPService{
					Weighted: &dynamic.TCPWeightedRoundRobin{
						Services: wrrServices,
					},
				}
			} else {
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
	}

	return cfg
}

func hasNonUniformWeights(backends []haingress.Backend) bool {
	if len(backends) < 2 {
		return false
	}
	first := backends[0].Weight
	if first <= 0 {
		first = 1
	}
	for _, b := range backends[1:] {
		w := b.Weight
		if w <= 0 {
			w = 1
		}
		if w != first {
			return true
		}
	}
	return false
}

func (p *Provider) authorityForRoute(route haingress.Route) (*haquasar.Authority, haquasar.Domain) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if dom, ok := p.routeDomain[route.Name]; ok {
		if a := p.authorities[dom]; a != nil {
			return a, dom
		}
	}
	// If the route carries a cert with a known domain that matches a registered
	// verifier, check whether this route is constrained to a specific domain first.
	if route.QuasarCert != nil && route.QuasarCert.Domain != "" {
		if a := p.authorities[route.QuasarCert.Domain]; a != nil {
			return a, route.QuasarCert.Domain
		}
	}
	if p.authority != nil {
		return p.authority, p.authority.Domain()
	}
	return nil, ""
}

func sameHost(addrA, addrB string) bool {
	hA, _, errA := net.SplitHostPort(addrA)
	hB, _, errB := net.SplitHostPort(addrB)
	if errA != nil || errB != nil {
		return addrA == addrB
	}
	return hA == hB
}

// admitRoute enforces fail-closed writer fencing, lease expiration, per-domain
// Quasar cert binding, and active connection draining for pinned writer routes.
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
	// epoch, expired lease, invalid Quasar cert, or stale/regressive fencing epoch.
	if route.FencedClosed || route.WriterEpoch == 0 || len(route.Backends) == 0 {
		p.failClosedRoute(route.Name, "quorum loss or no healthy writer")
		return nil
	}

	p.mu.RLock()
	nowFn := p.now
	targetPort := p.routePort[route.Name]
	p.mu.RUnlock()
	if nowFn == nil {
		nowFn = time.Now
	}

	if !route.ExpiresAt.IsZero() && !nowFn().UTC().Before(route.ExpiresAt) {
		p.failClosedRoute(route.Name, fmt.Sprintf("writer lease expired at %s", route.ExpiresAt.UTC().Format(time.RFC3339)))
		return nil
	}

	writer := route.Backends[0]
	if !writer.Healthy || writer.Address == "" {
		p.failClosedRoute(route.Name, "writer backend unhealthy")
		return nil
	}

	leaseKey := route.LeaseKey
	if leaseKey == "" {
		leaseKey = route.Name
	}
	ownerID := writer.NodeID
	if ownerID == "" {
		ownerID = writer.Address
	}

	// For port-remapped listeners (e.g. :9655 pg-zap sharing /hanzo/ha/pg/writer),
	// the Quasar cert binds the writer's canonical lease address (same host,
	// canonical PG port) while writer.Address carries the remapped ZAP port.
	expectedLeaseAddr := writer.Address
	if targetPort > 0 && route.QuasarCert != nil && sameHost(route.QuasarCert.Lease.Owner.Addr, writer.Address) {
		expectedLeaseAddr = route.QuasarCert.Lease.Owner.Addr
	}
	leaseVal := ha.Lease{
		Key:   leaseKey,
		Owner: ha.Member{ID: ownerID, Addr: expectedLeaseAddr},
		Round: ha.Round(route.WriterEpoch),
	}

	auth, dom := p.authorityForRoute(route)
	if auth != nil {
		if err := auth.VerifyBoundLeaseGrant(route.QuasarCert, leaseVal); err != nil {
			p.failClosedRoute(route.Name, fmt.Sprintf("invalid quasar cert: %v", err))
			return nil
		}
	}

	if err := p.fence.Admit(leaseVal); err != nil {
		p.failClosedRoute(route.Name, fmt.Sprintf("stale fencing epoch: %v", err))
		return nil
	}

	// Advance the tracker epoch: closes all live TCP connections bound to any
	// superseded writer epoch immediately and clears fenced-closed state.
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
		epoch:     route.WriterEpoch,
		lease:     leaseVal,
		cert:      route.QuasarCert,
		expiresAt: route.ExpiresAt.UTC(),
		domain:    dom,
		fenced:    false,
	}
	p.mu.Unlock()

	return []haingress.Backend{writer}
}

func (p *Provider) failClosedRoute(routeName, reason string) {
	closed := p.tracker.Fence(routeName)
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
// epoch, monotonic fence, lease expiry, and per-domain Quasar certificate for
// routeName. Returns an error if routeName is currently fenced closed or has no
// admitted epoch.
func (p *Provider) WrapTCPHandler(routeName string, next tcp.Handler) (tcp.Handler, error) {
	p.mu.RLock()
	st, ok := p.states[routeName]
	var auth *haquasar.Authority
	if st.domain != "" {
		auth = p.authorities[st.domain]
	}
	if auth == nil {
		if dom, has := p.routeDomain[routeName]; has {
			auth = p.authorities[dom]
		}
	}
	if auth == nil {
		auth = p.authority
	}
	nowFn := p.now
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
		Authority: auth,
		Cert:      st.cert,
		ExpiresAt: st.expiresAt,
		Now:       nowFn,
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
		if spec.Authority != nil {
			p.SetDomainAuthority(spec.Authority.Domain(), spec.Authority, spec.Name)
		}
		if spec.TargetPort > 0 {
			p.mu.Lock()
			p.routePort[spec.Name] = spec.TargetPort
			p.mu.Unlock()
		}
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
