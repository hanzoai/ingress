package quasarha

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ptypes "github.com/hanzoai/ingress-parser/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"hanzo.ai/ha"
	haingress "hanzo.ai/ha/ingress"
	hakine "hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
	haquasar "hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/safe"
	"hanzo.ai/ingress/pkg/tcp"
	ingresstls "hanzo.ai/ingress/pkg/tls"
	"hanzo.ai/ingress/pkg/types"
	zaptransport "zap-proto.io/go/transport"
)

const (
	// ProviderName is the dynamic configuration provider identifier emitted in dynamic.Message.
	ProviderName = "quasarha"

	defaultPollInterval = 2 * time.Second

	// Canonical lease keys shared with hanzo.ai/ha adapters across all Quasar HA domains.
	CanonicalPGWriterLeaseKey    = "/hanzo/ha/pg/writer"
	CanonicalKVMasterLeaseKey    = "/hanzo/ha/kv/master"
	CanonicalS3FilerLeaseKey     = "/hanzo/ha/s3/filer"
	CanonicalDatastoreLeaseKey   = "/hanzo/ha/datastore/writer"
	CanonicalBaseWriterLeaseKey  = "/hanzo/ha/base/writer"
	CanonicalCloudLeaderLeaseKey = "/hanzo/ha/cloud/leader"
	CanonicalChainLeaderLeaseKey = "/hanzo/ha/chain/leader"
)

// CanonicalDomains returns all canonical Quasar consensus domains defined by
// hanzo.ai/ha/quasarha. Custom domains are also supported dynamically without
// restriction.
func CanonicalDomains() []haquasar.Domain {
	return []haquasar.Domain{
		haquasar.DomainCloud,
		haquasar.DomainIngress,
		haquasar.DomainDataSQL,
		haquasar.DomainDataKV,
		haquasar.DomainDataS3,
		haquasar.DomainDataDatastore,
		haquasar.DomainDataBase,
		haquasar.DomainChain,
	}
}

// DomainForLeaseKey infers the canonical Quasar domain for well-known
// /hanzo/ha/<domain>/... lease keys when ListenerConfig.Domain is omitted.
// Returns "" for custom/unrecognized lease keys so callers remain unrestricted.
func DomainForLeaseKey(leaseKey string) haquasar.Domain {
	k := strings.ToLower(strings.TrimSpace(leaseKey))
	switch {
	case strings.HasPrefix(k, "/hanzo/ha/pg/"), strings.HasPrefix(k, "/hanzo/ha/sql/"):
		return haquasar.DomainDataSQL
	case strings.HasPrefix(k, "/hanzo/ha/kv/"):
		return haquasar.DomainDataKV
	case strings.HasPrefix(k, "/hanzo/ha/s3/"):
		return haquasar.DomainDataS3
	case strings.HasPrefix(k, "/hanzo/ha/datastore/"), strings.HasPrefix(k, "/hanzo/ha/ds/"):
		return haquasar.DomainDataDatastore
	case strings.HasPrefix(k, "/hanzo/ha/base/"):
		return haquasar.DomainDataBase
	case strings.HasPrefix(k, "/hanzo/ha/cloud/"):
		return haquasar.DomainCloud
	case strings.HasPrefix(k, "/hanzo/ha/chain/"):
		return haquasar.DomainChain
	case strings.HasPrefix(k, "/hanzo/ha/ingress/"):
		return haquasar.DomainIngress
	default:
		return ""
	}
}

// ListenerSpec describes one canonical HA Proxy listener absorbed natively by
// Hanzo Ingress (replacing standalone hanzo-ha-proxy).
type ListenerSpec struct {
	Name          string
	EntryPoint    string
	Address       string
	Protocol      haingress.Protocol
	Mode          haingress.RouteMode
	LeaseKey      string
	TargetPort    int
	Domain        haquasar.Domain
	Probe         string
	BackendPQ     bool
	BackendPurePQ bool
}

// DefaultHAListeners returns the canonical HA Proxy listener table
// absorbed by Hanzo Ingress:
//   - :5435  PG RW            (pinned writer, /hanzo/ha/pg/writer, DomainDataSQL)
//   - :9655  PG ZAP           (pinned writer, /hanzo/ha/pg/writer -> :9651, PQ TLS 1.3, DomainDataSQL)
//   - :5436  PG RO            (healthy pool, local-first 10:1)
//   - :6381  KV               (pinned writer, /hanzo/ha/kv/master, DomainDataKV)
//   - :9656  KV ZAP           (pinned writer, /hanzo/ha/kv/master -> :9653, PQ TLS 1.3, DomainDataKV)
//   - :8125  Datastore HTTP   (pinned writer, /hanzo/ha/datastore/writer, DomainDataDatastore)
//   - :9015  Datastore Native (pinned writer, /hanzo/ha/datastore/writer, targetPort 9010, DomainDataDatastore)
//   - :9997  Datastore ZAP    (pinned writer, /hanzo/ha/datastore/writer -> :9996, PQ TLS 1.3, DomainDataDatastore)
//   - :8126  Datastore RO     (healthy pool, HTTP /ping)
//   - :8097  Base             (pinned writer, /hanzo/ha/base/writer, DomainDataBase; :8095/:8096 reserved for hanzo-status)
//   - :9005  S3               (healthy pool, S3 master quorum probe on :9333/cluster/status)
//   - :18902 S3 ZAP           (pinned writer, /hanzo/ha/s3/filer -> :18901, PQ TLS 1.3, DomainDataS3)
//   - :8085  AI Enso          (healthy pool, HTTP)
//   - :8086  AI Zen           (healthy pool, HTTP)
//   - :8087  AI Kai           (healthy pool, HTTP)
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
			TargetPort: 9651,
			Domain:     haquasar.DomainDataSQL,
			Probe:      "tcp",
			BackendPQ:  true,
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
			Name:       "kv-zap",
			EntryPoint: "kv-zap",
			Address:    ":9656",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   CanonicalKVMasterLeaseKey,
			TargetPort: 9653,
			Domain:     haquasar.DomainDataKV,
			Probe:      "tcp",
			BackendPQ:  true,
		},
		{
			Name:       "datastore-http",
			EntryPoint: "datastore-http",
			Address:    ":8125",
			Protocol:   haingress.ProtocolHTTP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   CanonicalDatastoreLeaseKey,
			Domain:     haquasar.DomainDataDatastore,
			Probe:      "datastore",
		},
		{
			Name:       "datastore-native",
			EntryPoint: "datastore-native",
			Address:    ":9015",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   CanonicalDatastoreLeaseKey,
			TargetPort: 9010,
			Domain:     haquasar.DomainDataDatastore,
			Probe:      "tcp",
		},
		{
			Name:       "datastore-zap",
			EntryPoint: "datastore-zap",
			Address:    ":9997",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   CanonicalDatastoreLeaseKey,
			TargetPort: 9996,
			Domain:     haquasar.DomainDataDatastore,
			Probe:      "tcp",
			BackendPQ:  true,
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
			Name:       "s3-zap",
			EntryPoint: "s3-zap",
			Address:    ":18902",
			Protocol:   haingress.ProtocolTCP,
			Mode:       haingress.ModePinnedWriter,
			LeaseKey:   CanonicalS3FilerLeaseKey,
			TargetPort: 18901,
			Domain:     haquasar.DomainDataS3,
			Probe:      "tcp",
			BackendPQ:  true,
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

// BackendTLSConfig configures upstream TLS for a QuasarHA listener's backend
// dials. Upstream TLS always enforces strict Post-Quantum TLS 1.3
// (MLKEM1024 / X25519MLKEM768) with post-handshake curve verification, and
// 100% Pure-PQ (MLKEM1024 + ML-DSA certs only) when PurePQ is enabled.
type BackendTLSConfig struct {
	CAFile             string `description:"CA certificate file (or PEM) validating backend server certificates." json:"caFile,omitempty" toml:"caFile,omitempty" yaml:"caFile,omitempty" export:"true"`
	CertFile           string `description:"Client certificate file (or PEM) for upstream mTLS." json:"certFile,omitempty" toml:"certFile,omitempty" yaml:"certFile,omitempty" export:"true"`
	KeyFile            string `description:"Client private key file (or PEM) for upstream mTLS." json:"keyFile,omitempty" toml:"keyFile,omitempty" yaml:"keyFile,omitempty" loggable:"false"`
	ServerName         string `description:"SNI / certificate ServerName for backend TLS verification." json:"serverName,omitempty" toml:"serverName,omitempty" yaml:"serverName,omitempty" export:"true"`
	InsecureSkipVerify bool   `description:"Disable server certificate verification while still enforcing PQ TLS 1.3." json:"insecureSkipVerify,omitempty" toml:"insecureSkipVerify,omitempty" yaml:"insecureSkipVerify,omitempty" export:"true"`
	PurePQ             bool   `description:"Enforce 100% Pure Post-Quantum TLS 1.3 (MLKEM1024 + FIPS 204 ML-DSA certificates only)." json:"purePQ,omitempty" toml:"purePQ,omitempty" yaml:"purePQ,omitempty" export:"true"`
}

// ListenerConfig declares a pinned-writer or healthy-pool listener in static
// Hanzo Ingress configuration (replacing hanzo-ha-proxy listeners).
type ListenerConfig struct {
	WaitForGitReads bool `description:"Allow a bounded pre-dispatch read wait on the dedicated Git HTTP writer relay." json:"waitForGitReads,omitempty" toml:"waitForGitReads,omitempty" yaml:"waitForGitReads,omitempty" export:"true"`

	Name          string            `description:"Route and service name (e.g. pg-rw, pg-zap, kv-zap, s3-zap, datastore-zap, pg-ro, kv, s3, ai-8085)." json:"name,omitempty" toml:"name,omitempty" yaml:"name,omitempty" export:"true"`
	EntryPoint    string            `description:"Hanzo Ingress entrypoint name (defaults to name)." json:"entryPoint,omitempty" toml:"entryPoint,omitempty" yaml:"entryPoint,omitempty" export:"true"`
	Address       string            `description:"Bind address when autoEntryPoints is enabled (e.g. :5435)." json:"address,omitempty" toml:"address,omitempty" yaml:"address,omitempty" export:"true"`
	Protocol      string            `description:"Listener protocol: tcp or http." json:"protocol,omitempty" toml:"protocol,omitempty" yaml:"protocol,omitempty" export:"true"`
	Mode          string            `description:"Routing mode: pinned_writer or healthy_pool." json:"mode,omitempty" toml:"mode,omitempty" yaml:"mode,omitempty" export:"true"`
	LeaseKey      string            `description:"Authoritative lease key in Kine/Quasar store (for pinned_writer)." json:"leaseKey,omitempty" toml:"leaseKey,omitempty" yaml:"leaseKey,omitempty" export:"true"`
	TargetPort    int               `description:"Optional backend port override applied to resolved writer host (e.g. 9651 for pg-zap sharing /hanzo/ha/pg/writer)." json:"targetPort,omitempty" toml:"targetPort,omitempty" yaml:"targetPort,omitempty" export:"true"`
	Domain        string            `description:"Expected Quasar certificate domain (e.g. data.sql, data.kv, data.s3, data.datastore, data.base, cloud, chain, ingress)." json:"domain,omitempty" toml:"domain,omitempty" yaml:"domain,omitempty" export:"true"`
	TLSCAFile     string            `description:"CA that signed the backends (probe etcd over mutual TLS)." json:"tlsCAFile,omitempty" toml:"tlsCAFile,omitempty" yaml:"tlsCAFile,omitempty" export:"true"`
	TLSCertFile   string            `description:"Client certificate the etcd probe presents (read-only role)." json:"tlsCertFile,omitempty" toml:"tlsCertFile,omitempty" yaml:"tlsCertFile,omitempty" export:"true"`
	TLSKeyFile    string            `description:"Private key for tlsCertFile." json:"tlsKeyFile,omitempty" toml:"tlsKeyFile,omitempty" yaml:"tlsKeyFile,omitempty" export:"true"`
	BackendPQ     bool              `description:"Dial upstream TCP/ZAP backends over strict Post-Quantum TLS 1.3 (MLKEM1024 / X25519MLKEM768) with post-handshake curve verification." json:"backendPQ,omitempty" toml:"backendPQ,omitempty" yaml:"backendPQ,omitempty" export:"true"`
	BackendPurePQ bool              `description:"Dial upstream TCP/ZAP backends over 100% Pure Post-Quantum TLS 1.3 (MLKEM1024 + FIPS 204 ML-DSA certificates only)." json:"backendPurePQ,omitempty" toml:"backendPurePQ,omitempty" yaml:"backendPurePQ,omitempty" export:"true"`
	BackendTLS    *BackendTLSConfig `description:"Optional upstream TLS configuration for backend dialing (always pinned to strict PQ TLS 1.3)." json:"backendTLS,omitempty" toml:"backendTLS,omitempty" yaml:"backendTLS,omitempty" export:"true"`
	Probe         string            `description:"Health probe type: pg, kv, http, tcp, or none." json:"probe,omitempty" toml:"probe,omitempty" yaml:"probe,omitempty" export:"true"`
	LocalMember   *MemberConfig     `description:"Optional local-first backend member (weight 10 vs 1)." json:"localMember,omitempty" toml:"localMember,omitempty" yaml:"localMember,omitempty" export:"true"`
	Members       []MemberConfig    `description:"Backend pool members (for healthy_pool)." json:"members,omitempty" toml:"members,omitempty" yaml:"members,omitempty" export:"true"`
}

type routeState struct {
	epoch     uint64
	lease     ha.Lease
	cert      *haquasar.LeaseCertificate
	expiresAt time.Time
	domain    haquasar.Domain
	fenced    bool
}

type verifiedCertEntry struct {
	auth  *haquasar.Authority
	dom   haquasar.Domain
	lease ha.Lease
	cert  *haquasar.LeaseCertificate
}

type pinnedRouteMeta struct {
	entryPoint string
	leaseKey   string
}

// Provider integrates hanzo.ai/ha/ingress.DynamicProvider into Hanzo
// Ingress as a native dynamic configuration provider with Quasar-backed writer
// pinning, per-domain ML-DSA-65 verification, monotonic epoch fencing, and
// active stale-connection draining.
type Provider struct {
	PollInterval    ptypes.Duration  `description:"Reconciliation interval for Quasar HA leases and pools." json:"pollInterval,omitempty" toml:"pollInterval,omitempty" yaml:"pollInterval,omitempty" export:"true"`
	KineEndpoints   []string         `description:"Hanzo Kine / etcd v3 endpoints for read-only writer lease observation." json:"kineEndpoints,omitempty" toml:"kineEndpoints,omitempty" yaml:"kineEndpoints,omitempty" export:"true"`
	KineTLS         *types.ClientTLS `description:"Optional TLS configuration for Kine / etcd v3 endpoints (always pinned to PQ TLS 1.3)." json:"kineTLS,omitempty" toml:"kineTLS,omitempty" yaml:"kineTLS,omitempty" export:"true"`
	LeaseEndpoints  []string         `description:"Hanzo hanzod Pure-PQ mTLS /v1/ha/leases HTTPS endpoints (port 9183) for read-only writer lease observation without :2379 access." json:"leaseEndpoints,omitempty" toml:"leaseEndpoints,omitempty" yaml:"leaseEndpoints,omitempty" export:"true"`
	LeaseTLS        *types.ClientTLS `description:"TLS configuration for LeaseEndpoints (falls back to KineTLS; always pinned to PQ/Pure-PQ TLS 1.3)." json:"leaseTLS,omitempty" toml:"leaseTLS,omitempty" yaml:"leaseTLS,omitempty" export:"true"`
	LeaseTokenFile  string           `description:"Optional bearer token file for LeaseEndpoints." json:"leaseTokenFile,omitempty" toml:"leaseTokenFile,omitempty" yaml:"leaseTokenFile,omitempty" export:"true"`
	RequirePQ       bool             `description:"Fail closed if KineEndpoints or etcd probes lack PQ TLS 1.3 (MLKEM1024 / X25519MLKEM768) configuration." json:"requirePQ,omitempty" toml:"requirePQ,omitempty" yaml:"requirePQ,omitempty" export:"true"`
	PurePQ          bool             `description:"Fail closed and enforce 100% Pure Post-Quantum TLS 1.3 (MLKEM1024 + FIPS 204 ML-DSA certificates only) for KineEndpoints, etcd probes, and PQ backends." json:"purePQ,omitempty" toml:"purePQ,omitempty" yaml:"purePQ,omitempty" export:"true"`
	LocalNodeID     string           `description:"Local node identifier for local-first healthy pool affinity." json:"localNodeID,omitempty" toml:"localNodeID,omitempty" yaml:"localNodeID,omitempty" export:"true"`
	QuorumProfile   string           `description:"Quasar quorum profile (cft-3-2of3, cft-5-3of5, bft-4-3of4, bft-5-4of5, bft-7-5of7-hip0125)." json:"quorumProfile,omitempty" toml:"quorumProfile,omitempty" yaml:"quorumProfile,omitempty" export:"true"`
	Voters          []VoterConfig    `description:"Committed public keys of Quasar consensus voters (verify-only; no private keys)." json:"voters,omitempty" toml:"voters,omitempty" yaml:"voters,omitempty" export:"true"`
	AutoEntryPoints bool             `description:"Automatically register missing static EntryPoints for configured listeners (or DefaultHAListeners)." json:"autoEntryPoints,omitempty" toml:"autoEntryPoints,omitempty" yaml:"autoEntryPoints,omitempty" export:"true"`
	Listeners       []ListenerConfig `description:"Declarative HA listener definitions (pinned writers and healthy pools)." json:"listeners,omitempty" toml:"listeners,omitempty" yaml:"listeners,omitempty" export:"true"`

	dynamic         *haingress.DynamicProvider
	writerLogger    *zerolog.Logger
	tracker         *haingress.EpochConnectionTracker
	authority       *haquasar.Authority
	authorities     map[haquasar.Domain]*haquasar.Authority
	routeDomain     map[string]haquasar.Domain
	routePort       map[string]int
	pinnedRoutes    map[string]pinnedRouteMeta
	routeBackendTLS map[string]*BackendTLSConfig
	kineTLS         *tls.Config
	store           lease.Store
	fence           *ha.EpochFence
	now             func() time.Time
	bootstrapped    bool

	mu           sync.RWMutex
	states       map[string]routeState
	expiries     map[string]*atomic.Int64
	expiryTimers map[string]*time.Timer
	verified     map[string]verifiedCertEntry
	// pools holds the backends each healthy-pool route last admitted, so a
	// member that leaves can have its live connections cut.
	pools map[string]map[string]struct{}
}

// New constructs a QuasarHA provider backed by dp and optional default Quasar
// authority. Additional per-domain verifiers (e.g. DomainDataSQL, DomainDataKV,
// DomainDataS3, DomainDataDatastore, DomainDataBase, DomainCloud, DomainChain)
// can be installed via SetDomainAuthority.
func New(dp *haingress.DynamicProvider, authority *haquasar.Authority) *Provider {
	p := &Provider{
		PollInterval:    ptypes.Duration(defaultPollInterval),
		authority:       authority,
		authorities:     make(map[haquasar.Domain]*haquasar.Authority),
		routeDomain:     make(map[string]haquasar.Domain),
		routePort:       make(map[string]int),
		pinnedRoutes:    make(map[string]pinnedRouteMeta),
		routeBackendTLS: make(map[string]*BackendTLSConfig),
		fence:           ha.NewEpochFence(),
		now:             time.Now,
		states:          make(map[string]routeState),
		expiries:        make(map[string]*atomic.Int64),
		expiryTimers:    make(map[string]*time.Timer),
		verified:        make(map[string]verifiedCertEntry),
	}
	if dp == nil {
		p.tracker = haingress.NewEpochConnectionTracker()
		p.dynamic = haingress.NewDynamicProvider(p.tracker, p.currentTime)
	} else {
		p.dynamic = dp
		p.tracker = dp.Tracker()
	}
	if authority != nil {
		p.authorities[authority.Domain()] = authority
	}
	return p
}

func (p *Provider) currentTime() time.Time {
	p.mu.RLock()
	fn := p.now
	p.mu.RUnlock()
	if fn == nil {
		return time.Now()
	}
	return fn()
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

// SetKineTLSConfig programmatically installs a TLS configuration for
// KineEndpoints. Whenever non-nil, it is strictly pinned to TLS 1.3 +
// MLKEM1024 (Pure-PQ when PurePQ=true) or MLKEM1024/X25519MLKEM768 with
// post-handshake verification.
func (p *Provider) SetKineTLSConfig(cfg *tls.Config) {
	p.mu.Lock()
	if cfg != nil {
		if p.PurePQ {
			p.kineTLS = hakine.PurePQTLSConfig(zaptransport.PurePQTLSConfig(cfg))
		} else {
			p.kineTLS = zaptransport.PQTLSConfig(cfg)
		}
	} else {
		p.kineTLS = nil
	}
	p.mu.Unlock()
}

func validatePurePQTLSConfigCerts(cfg *tls.Config) error {
	if cfg == nil {
		return nil
	}
	for ci, cert := range cfg.Certificates {
		if len(cert.Certificate) == 0 {
			return fmt.Errorf("%w: certificate[%d] has empty chain", zaptransport.ErrPurePQRequired, ci)
		}
		for i, der := range cert.Certificate {
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return fmt.Errorf("%w: parse certificate[%d][%d]: %v", zaptransport.ErrPurePQRequired, ci, i, err)
			}
			if !zaptransport.IsPQCert(parsed) {
				return fmt.Errorf("%w: certificate[%d][%d] uses %v/%v, want FIPS 204 ML-DSA",
					zaptransport.ErrPurePQRequired, ci, i, parsed.PublicKeyAlgorithm, parsed.SignatureAlgorithm)
			}
		}
	}
	return nil
}

// KineTLSConfig returns a clone of the active PQ-pinned TLS configuration used
// for KineEndpoints, or nil if no Kine TLS is configured.
func (p *Provider) KineTLSConfig() *tls.Config {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.kineTLS == nil {
		return nil
	}
	return p.kineTLS.Clone()
}

// SetListenerBackendPQ enables strict Post-Quantum TLS 1.3 (X25519MLKEM768)
// upstream dialing for routeName, optionally with custom CA/mTLS settings.
func (p *Provider) SetListenerBackendPQ(routeName string, cfg *BackendTLSConfig) {
	p.mu.Lock()
	if p.routeBackendTLS == nil {
		p.routeBackendTLS = make(map[string]*BackendTLSConfig)
	}
	if cfg != nil {
		cp := *cfg
		p.routeBackendTLS[routeName] = &cp
	} else {
		p.routeBackendTLS[routeName] = &BackendTLSConfig{}
	}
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

// ProbeDatastore checks Hanzo Datastore HTTP health on GET /ping ("Ok.").
// Ingress probes verify readiness/reachability only; writer election stays in hanzod.
func ProbeDatastore(addr string) bool {
	return ProbeDatastoreWithTimeout(addr, 1200*time.Millisecond)
}

// probeTransport is shared across periodic QuasarHA HTTP probes so every
// 2s poll reuses pooled keep-alive sockets instead of allocating a fresh
// http.Client/Transport pair.
var probeTransport = &http.Transport{
	MaxIdleConns:        16,
	MaxIdleConnsPerHost: 4,
	IdleConnTimeout:     30 * time.Second,
	DisableCompression:  true,
}

func probeHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: probeTransport,
	}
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
	resp, err := probeHTTPClient(timeout).Get(u)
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

// ProbeS3Master verifies Hanzo S3 master leadership via GET /cluster/status
// (mapping filer port 9000 to master port 9333) and requires IsWriter=true.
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
	resp, err := probeHTTPClient(timeout).Get("http://" + target + "/cluster/status")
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
	case "etcd", "kine":
		return etcdProbe(plainEtcd, "http")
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
		p.dynamic = haingress.NewDynamicProvider(p.tracker, p.currentTime)
	}
	if p.fence == nil {
		p.fence = ha.NewEpochFence()
	}
	if p.states == nil {
		p.states = make(map[string]routeState)
	}
	if p.expiries == nil {
		p.expiries = make(map[string]*atomic.Int64)
	}
	if p.expiryTimers == nil {
		p.expiryTimers = make(map[string]*time.Timer)
	}
	if p.pinnedRoutes == nil {
		p.pinnedRoutes = make(map[string]pinnedRouteMeta)
	}
	if p.verified == nil {
		p.verified = make(map[string]verifiedCertEntry)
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
	if p.routeBackendTLS == nil {
		p.routeBackendTLS = make(map[string]*BackendTLSConfig)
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
		// Pre-build verify-only authorities for all canonical Quasar HA domains
		// (cloud, ingress, data.sql, data.kv, data.s3, data.datastore, data.base, chain).
		// Custom listener domains are built dynamically below without restriction.
		for _, dom := range CanonicalDomains() {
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

	// Resolve Kine TLS config; whenever configured, ALWAYS pin strict PQ TLS 1.3
	// (or 100% Pure-PQ TLS 1.3 MLKEM1024 + ML-DSA when PurePQ=true).
	requirePQ := p.RequirePQ || p.PurePQ
	var kineTLS *tls.Config
	if p.kineTLS != nil {
		if p.PurePQ {
			if err := validatePurePQTLSConfigCerts(p.kineTLS); err != nil {
				return fmt.Errorf("quasarha: kine pure-PQ tls config: %w", err)
			}
			kineTLS = hakine.PurePQTLSConfig(zaptransport.PurePQTLSConfig(p.kineTLS))
		} else {
			kineTLS = zaptransport.PQTLSConfig(p.kineTLS)
		}
	} else if p.KineTLS != nil {
		base, err := p.KineTLS.CreateTLSConfig(context.Background())
		if err != nil {
			return fmt.Errorf("quasarha: kine tls config: %w", err)
		}
		if p.PurePQ {
			if err := validatePurePQTLSConfigCerts(base); err != nil {
				return fmt.Errorf("quasarha: kine pure-PQ tls config: %w", err)
			}
			kineTLS = hakine.PurePQTLSConfig(zaptransport.PurePQTLSConfig(base))
		} else {
			kineTLS = zaptransport.PQTLSConfig(base)
		}
	}
	p.kineTLS = kineTLS

	// Build read-only lease store: prefer dedicated Pure-PQ mTLS LeaseEndpoints (:9183)
	// over legacy KineEndpoints (:2379). When RequirePQ=true or PurePQ=true without a
	// TLS config (and no injected store), fail closed.
	if p.store == nil {
		if len(p.LeaseEndpoints) > 0 {
			leaseTLS := kineTLS
			if p.LeaseTLS != nil {
				base, err := p.LeaseTLS.CreateTLSConfig(context.Background())
				if err != nil {
					return fmt.Errorf("quasarha: lease tls config: %w", err)
				}
				if p.PurePQ {
					if err := validatePurePQTLSConfigCerts(base); err != nil {
						return fmt.Errorf("quasarha: lease pure-PQ tls config: %w", err)
					}
					leaseTLS = hakine.PurePQTLSConfig(zaptransport.PurePQTLSConfig(base))
				} else {
					leaseTLS = zaptransport.PQTLSConfig(base)
				}
			}
			store, err := newHanzodLeaseStore(p.LeaseEndpoints, leaseTLS, p.LeaseTokenFile, requirePQ, p.PurePQ)
			if err != nil {
				return fmt.Errorf("quasarha: %w", err)
			}
			p.store = store
		} else {
			if requirePQ && kineTLS == nil {
				return fmt.Errorf("quasarha: %w", hakine.ErrPQConfigRequired)
			}
			if len(p.KineEndpoints) > 0 {
				p.store = hakine.NewStore(hakine.Config{
					Endpoints: p.KineEndpoints,
					TLSConfig: kineTLS,
					RequirePQ: requirePQ,
					PurePQ:    p.PurePQ,
				})
			}
		}
	}

	// Bootstrap declarative Listeners (if configured). When AutoEntryPoints is
	// enabled with a lease store but no explicit Listeners, auto-register the
	// canonical pinned-writer listeners so those sockets are never left unrouted.
	listeners := p.Listeners
	if len(listeners) == 0 && p.AutoEntryPoints && p.store != nil {
		for _, d := range DefaultHAListeners() {
			if d.Mode != haingress.ModePinnedWriter {
				continue
			}
			listeners = append(listeners, ListenerConfig{
				Name:          d.Name,
				EntryPoint:    d.EntryPoint,
				Address:       d.Address,
				Protocol:      string(d.Protocol),
				Mode:          string(d.Mode),
				LeaseKey:      d.LeaseKey,
				TargetPort:    d.TargetPort,
				Domain:        string(d.Domain),
				Probe:         d.Probe,
				BackendPQ:     d.BackendPQ,
				BackendPurePQ: d.BackendPurePQ,
			})
		}
	}
	if len(listeners) > 0 {
		for _, lc := range listeners {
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
			if lc.TLSCAFile != "" || lc.TLSCertFile != "" || lc.TLSKeyFile != "" {
				if !strings.EqualFold(lc.Probe, "etcd") {
					return fmt.Errorf("quasarha: listener %q sets tls files but probe is %q, not etcd", name, lc.Probe)
				}
				var (
					client *http.Client
					err    error
				)
				if p.PurePQ {
					client, err = EtcdPurePQTLS(lc.TLSCAFile, lc.TLSCertFile, lc.TLSKeyFile)
				} else {
					client, err = EtcdTLS(lc.TLSCAFile, lc.TLSCertFile, lc.TLSKeyFile)
				}
				if err != nil {
					return fmt.Errorf("quasarha: listener %q etcd probe tls: %w", name, err)
				}
				probe = etcdProbe(client, "https")
			} else if requirePQ && strings.EqualFold(strings.TrimSpace(lc.Probe), "etcd") {
				return fmt.Errorf("quasarha: listener %q etcd probe requires TLS when requirePQ/purePQ=true: %w", name, hakine.ErrPQConfigRequired)
			}
			if lc.BackendPQ || lc.BackendPurePQ || lc.BackendTLS != nil {
				var bt BackendTLSConfig
				if lc.BackendTLS != nil {
					bt = *lc.BackendTLS
					if (bt.CertFile != "") != (bt.KeyFile != "") {
						return fmt.Errorf("quasarha: listener %q backendTLS requires both certFile and keyFile", name)
					}
				}
				if lc.BackendPurePQ || p.PurePQ {
					bt.PurePQ = true
				}
				p.routeBackendTLS[name] = &bt
			}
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
				leaseKey := strings.TrimSpace(lc.LeaseKey)
				if leaseKey == "" {
					return fmt.Errorf("quasarha: pinned writer listener %q requires leaseKey", name)
				}
				dom := haquasar.Domain(strings.TrimSpace(lc.Domain))
				if dom == "" {
					if inferred := DomainForLeaseKey(leaseKey); inferred != "" && (len(pubVoters) > 0 || p.authorities[inferred] != nil) {
						dom = inferred
					}
				}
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
				spec := haingress.PinnedWriterSpec{
					Name:       name,
					Protocol:   proto,
					EntryPoint: ep,
					Store:      p.store,
					LeaseKey:   leaseKey,
					TargetPort: lc.TargetPort,
					Authority:  auth,
					Probe:      probe,
				}
				// Retry a transient TCP failure inside the lease observer only.
				if strings.EqualFold(strings.TrimSpace(lc.Probe), "tcp") {
					spec.UseWriterTCPProbe()
				}
				if err := p.dynamic.RegisterPinnedWriter(spec); err != nil {
					return err
				}
				if proto == haingress.ProtocolTCP {
					p.pinnedRoutes[name] = pinnedRouteMeta{
						entryPoint: ep,
						leaseKey:   leaseKey,
					}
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

	p.bootstrapped = true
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
		defer p.stopAllExpiryTimers()
		defer p.closeStore()

		// Emit an immediate fail-closed TCP config for pinned writers before the
		// first Kine/probe reconcile completes so incoming Postgres/KV clients
		// never fall through to TLS/STARTTLS sniffing on an unrouted entrypoint.
		if initCfg := p.initialFailClosedConfig(); initCfg != nil {
			select {
			case configurationChan <- dynamic.Message{
				ProviderName:  ProviderName,
				Configuration: initCfg,
			}:
			case <-ctx.Done():
				return
			}
		}

		ch := p.dynamic.Watch(ctx, interval)
		var lastCfg *dynamic.Configuration
		for {
			select {
			case <-ctx.Done():
				return
			case snap, ok := <-ch:
				if !ok {
					return
				}
				cfg := p.BuildDynamicConfiguration(snap)
				if lastCfg != nil && reflect.DeepEqual(lastCfg, cfg) {
					continue
				}
				lastCfg = cfg.DeepCopy()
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
			p.mu.RLock()
			bt, hasPQ := p.routeBackendTLS[route.Name]
			p.mu.RUnlock()

			var httpServersTransport string
			if hasPQ && hasCustomHTTPBackendTLS(bt) {
				httpServersTransport = route.Name + "-pq"
				if cfg.HTTP.ServersTransports == nil {
					cfg.HTTP.ServersTransports = make(map[string]*dynamic.ServersTransport)
				}
				cfg.HTTP.ServersTransports[httpServersTransport] = buildPQHTTPServersTransport(bt)
			}

			servers := make([]dynamic.Server, 0, len(admittedBackends))
			for _, b := range admittedBackends {
				u := b.Address
				if !strings.Contains(u, "://") {
					if hasPQ {
						u = "zap+native+pq://" + u
					} else {
						u = "http://" + u
					}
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
					Servers:          servers,
					ServersTransport: httpServersTransport,
				},
			}

		default: // ProtocolTCP
			router := &dynamic.TCPRouter{
				EntryPoints: []string{ep},
				Rule:        "HostSNI(`*`)",
				Service:     route.Name,
			}

			if route.Mode == haingress.ModeHealthyPool {
				p.drainDepartedMembers(route.Name, admittedBackends)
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
					// Live lease expiry is tracked in-place via Provider's atomic
					// route expiry read by FencedProxy.ExpiresAtFunc so routine
					// lease-TTL renewals do not mutate TCPEpochFence and trigger
					// full RouterFactory.CreateRouters rebuilds every few seconds.
				}
				cfg.TCP.Middlewares[mwName] = &dynamic.TCPMiddleware{
					EpochFence: ef,
				}
				router.Middlewares = []string{mwName}
			}
			cfg.TCP.Routers[route.Name] = router

			p.mu.RLock()
			bt, hasPQ := p.routeBackendTLS[route.Name]
			p.mu.RUnlock()
			var serversTransport string
			if hasPQ {
				serversTransport = route.Name + "-pq"
				if cfg.TCP.ServersTransports == nil {
					cfg.TCP.ServersTransports = make(map[string]*dynamic.TCPServersTransport)
				}
				cfg.TCP.ServersTransports[serversTransport] = buildPQServersTransport(bt)
			}

			// Preserve local-first weighting (e.g. 10:1 on :5436 pg-ro) via
			// TCPWeightedRoundRobin when a TCP healthy pool has non-uniform weights.
			if route.Mode == haingress.ModeHealthyPool && hasNonUniformWeights(admittedBackends) {
				wrrServices := make([]dynamic.TCPWRRService, 0, len(admittedBackends))
				for i, b := range admittedBackends {
					childName := fmt.Sprintf("%s-member-%d", route.Name, i)
					cfg.TCP.Services[childName] = &dynamic.TCPService{
						LoadBalancer: &dynamic.TCPServersLoadBalancer{
							Servers:          []dynamic.TCPServer{{Address: b.Address, TLS: hasPQ}},
							ServersTransport: serversTransport,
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
						TLS:     hasPQ,
					})
				}
				cfg.TCP.Services[route.Name] = &dynamic.TCPService{
					LoadBalancer: &dynamic.TCPServersLoadBalancer{
						Servers:          servers,
						ServersTransport: serversTransport,
					},
				}
			}
		}
	}

	return cfg
}

func hasCustomHTTPBackendTLS(bt *BackendTLSConfig) bool {
	if bt == nil {
		return false
	}
	return bt.CAFile != "" || bt.CertFile != "" || bt.KeyFile != "" || bt.ServerName != "" || bt.InsecureSkipVerify
}

func buildPQHTTPServersTransport(bt *BackendTLSConfig) *dynamic.ServersTransport {
	st := &dynamic.ServersTransport{}
	if bt != nil {
		st.ServerName = bt.ServerName
		st.InsecureSkipVerify = bt.InsecureSkipVerify
		if bt.CAFile != "" {
			st.RootCAs = []types.FileOrContent{types.FileOrContent(bt.CAFile)}
		}
		if bt.CertFile != "" && bt.KeyFile != "" {
			st.Certificates = ingresstls.Certificates{{
				CertFile: types.FileOrContent(bt.CertFile),
				KeyFile:  types.FileOrContent(bt.KeyFile),
			}}
		}
	}
	return st
}

func buildPQServersTransport(bt *BackendTLSConfig) *dynamic.TCPServersTransport {
	tlsCfg := &dynamic.TLSClientConfig{
		RequirePQ: true,
		PurePQ:    bt != nil && bt.PurePQ,
	}
	if bt != nil {
		tlsCfg.ServerName = bt.ServerName
		tlsCfg.InsecureSkipVerify = bt.InsecureSkipVerify
		if bt.CAFile != "" {
			tlsCfg.RootCAs = []types.FileOrContent{types.FileOrContent(bt.CAFile)}
		}
		if bt.CertFile != "" && bt.KeyFile != "" {
			tlsCfg.Certificates = ingresstls.Certificates{{
				CertFile: types.FileOrContent(bt.CertFile),
				KeyFile:  types.FileOrContent(bt.KeyFile),
			}}
		}
	}
	st := &dynamic.TCPServersTransport{
		TLS: tlsCfg,
	}
	st.SetDefaults()
	return st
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
		p.failClosedRoute(route.Name, writerFailureReason(route.Error))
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
		p.mu.RLock()
		prev, hasPrev := p.verified[route.Name]
		p.mu.RUnlock()
		alreadyVerified := hasPrev &&
			prev.auth == auth &&
			prev.dom == dom &&
			prev.lease == leaseVal &&
			reflect.DeepEqual(prev.cert, route.QuasarCert)
		if !alreadyVerified {
			if err := auth.VerifyBoundLeaseGrant(route.QuasarCert, leaseVal); err != nil {
				p.failClosedRoute(route.Name, "invalid quasar certificate")
				return nil
			}
			p.mu.Lock()
			if p.verified == nil {
				p.verified = make(map[string]verifiedCertEntry)
			}
			p.verified[route.Name] = verifiedCertEntry{
				auth:  auth,
				dom:   dom,
				lease: leaseVal,
				cert:  route.QuasarCert,
			}
			p.mu.Unlock()
		}
	}

	if err := p.fence.Admit(leaseVal); err != nil {
		p.failClosedRoute(route.Name, "stale fencing epoch")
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

	expUTC := route.ExpiresAt.UTC()
	p.mu.Lock()
	if p.expiries == nil {
		p.expiries = make(map[string]*atomic.Int64)
	}
	expAtom := p.expiries[route.Name]
	if expAtom == nil {
		expAtom = &atomic.Int64{}
		p.expiries[route.Name] = expAtom
	}
	if !route.ExpiresAt.IsZero() {
		expAtom.Store(expUTC.UnixNano())
	} else {
		expAtom.Store(0)
	}
	wasFenced := p.states[route.Name].fenced
	p.states[route.Name] = routeState{
		epoch:     route.WriterEpoch,
		lease:     leaseVal,
		cert:      route.QuasarCert,
		expiresAt: expUTC,
		domain:    dom,
		fenced:    false,
	}
	p.resetExpiryTimerLocked(route.Name, expUTC, nowFn)
	p.mu.Unlock()
	if wasFenced {
		p.writerLog().Info().Str("route", route.Name).Uint64("epoch", route.WriterEpoch).
			Msg("Writer route recovered")
	}

	return []haingress.Backend{writer}
}

func (p *Provider) resetExpiryTimerLocked(routeName string, expiresAt time.Time, nowFn func() time.Time) {
	if p.expiryTimers == nil {
		p.expiryTimers = make(map[string]*time.Timer)
	}
	if old, ok := p.expiryTimers[routeName]; ok {
		old.Stop()
		delete(p.expiryTimers, routeName)
	}
	if expiresAt.IsZero() {
		return
	}
	d := expiresAt.Sub(nowFn().UTC())
	if d <= 0 {
		return
	}
	p.expiryTimers[routeName] = time.AfterFunc(d, func() {
		p.mu.RLock()
		st, ok := p.states[routeName]
		nf := p.now
		p.mu.RUnlock()
		if !ok || st.fenced || st.expiresAt.IsZero() || !st.expiresAt.Equal(expiresAt) {
			return
		}
		if nf == nil {
			nf = time.Now
		}
		if !nf().UTC().Before(st.expiresAt) {
			p.failClosedRoute(routeName, fmt.Sprintf("writer lease expired at %s", st.expiresAt.UTC().Format(time.RFC3339)))
		}
	})
}

func (p *Provider) stopAllExpiryTimers() {
	p.mu.Lock()
	for k, t := range p.expiryTimers {
		t.Stop()
		delete(p.expiryTimers, k)
	}
	p.mu.Unlock()
}

func (p *Provider) closeStore() {
	p.mu.RLock()
	st := p.store
	p.mu.RUnlock()
	if closer, ok := st.(interface{ Close() }); ok {
		closer.Close()
	}
}

func (p *Provider) initialFailClosedConfig() *dynamic.Configuration {
	p.mu.RLock()
	if len(p.pinnedRoutes) == 0 {
		p.mu.RUnlock()
		return nil
	}
	routes := make(map[string]pinnedRouteMeta, len(p.pinnedRoutes))
	for k, v := range p.pinnedRoutes {
		routes[k] = v
	}
	p.mu.RUnlock()

	cfg := &dynamic.Configuration{
		TCP: &dynamic.TCPConfiguration{
			Routers:     make(map[string]*dynamic.TCPRouter, len(routes)),
			Services:    make(map[string]*dynamic.TCPService, len(routes)),
			Middlewares: make(map[string]*dynamic.TCPMiddleware, len(routes)),
		},
	}
	for name, meta := range routes {
		mwName := name + "-fence"
		cfg.TCP.Middlewares[mwName] = &dynamic.TCPMiddleware{
			EpochFence: &dynamic.TCPEpochFence{
				Route:        name,
				LeaseKey:     meta.leaseKey,
				FencedClosed: true,
			},
		}
		cfg.TCP.Routers[name] = &dynamic.TCPRouter{
			EntryPoints: []string{meta.entryPoint},
			Rule:        "HostSNI(`*`)",
			Service:     name,
			Middlewares: []string{mwName},
		}
		cfg.TCP.Services[name] = &dynamic.TCPService{
			LoadBalancer: &dynamic.TCPServersLoadBalancer{},
		}
	}
	return cfg
}

// Store errors can contain transport details. Log a bounded category only.
func writerFailureReason(detail string) string {
	switch {
	case detail == "active lease holder failed live probe":
		return "writer probe failed"
	case strings.HasPrefix(detail, "lease store read failed:"):
		return "lease store read failed"
	case strings.HasPrefix(detail, "writer lease expired at "):
		return "writer lease expired"
	case detail == "no active writer lease":
		return detail
	default:
		return "quorum loss or no healthy writer"
	}
}

func (p *Provider) writerLog() *zerolog.Logger {
	if p.writerLogger != nil {
		return p.writerLogger
	}
	return &log.Logger
}

func (p *Provider) failClosedRoute(routeName, reason string) {
	closed := p.tracker.Fence(routeName)
	p.mu.Lock()
	if t, ok := p.expiryTimers[routeName]; ok {
		t.Stop()
		delete(p.expiryTimers, routeName)
	}
	st := p.states[routeName]
	wasFenced := st.fenced
	st.fenced = true
	p.states[routeName] = st
	delete(p.verified, routeName)
	p.mu.Unlock()
	if !wasFenced || closed > 0 {
		p.writerLog().Warn().Str("route", routeName).Str("reason", reason).
			Int("drainedConnections", closed).Msg("Writer route fenced closed")
	}
}

// WrapTCPHandler wraps next in a tcp.FencedProxy bound to the latest admitted
// epoch, monotonic fence, lease expiry, and per-domain Quasar certificate for
// routeName. Returns an error if routeName is currently fenced closed or has no
// admitted epoch.
func (p *Provider) WrapTCPHandler(routeName string, next tcp.Handler) (tcp.Handler, error) {
	p.mu.RLock()
	st, ok := p.states[routeName]
	expAtom := p.expiries[routeName]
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
	var expFn func() time.Time
	if expAtom != nil {
		expFn = func() time.Time {
			if ns := expAtom.Load(); ns > 0 {
				return time.Unix(0, ns).UTC()
			}
			return time.Time{}
		}
	}
	leaseCopy := st.lease
	return tcp.NewFencedProxy(next, tcp.FencedProxyOptions{
		RouteName:     routeName,
		Epoch:         st.epoch,
		Tracker:       p.tracker,
		Lease:         &leaseCopy,
		Fence:         p.fence,
		Authority:     auth,
		Cert:          st.cert,
		ExpiresAt:     st.expiresAt,
		ExpiresAtFunc: expFn,
		Now:           nowFn,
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
		if spec.Protocol == haingress.ProtocolTCP || spec.Protocol == "" {
			ep := spec.EntryPoint
			if ep == "" {
				ep = spec.Name
			}
			p.mu.Lock()
			if p.pinnedRoutes == nil {
				p.pinnedRoutes = make(map[string]pinnedRouteMeta)
			}
			p.pinnedRoutes[spec.Name] = pinnedRouteMeta{
				entryPoint: ep,
				leaseKey:   spec.LeaseKey,
			}
			p.mu.Unlock()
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

// drainDepartedMembers closes the live connections of every member that the
// pool admitted last time and no longer admits. A hung member keeps its sockets
// open, so removing it from the service alone would leave clients pinned to it.
func (p *Provider) drainDepartedMembers(route string, admitted []haingress.Backend) {
	now := make(map[string]struct{}, len(admitted))
	for _, b := range admitted {
		now[b.Address] = struct{}{}
	}
	p.mu.Lock()
	if p.pools == nil {
		p.pools = make(map[string]map[string]struct{})
	}
	prev := p.pools[route]
	p.pools[route] = now
	p.mu.Unlock()

	for addr := range prev {
		if _, ok := now[addr]; ok {
			continue
		}
		if n := tcp.DrainBackend(route, addr); n > 0 {
			log.Warn().Str("route", route).Str("backend", addr).Int("closed", n).
				Msg("Pool member left; closed its live connections")
		}
	}
}

// GitWriterCurrent confirms a newly published relay still names the writer
// admitted by the provider. Never block waiting for admission or renew here.
func (p *Provider) GitWriterCurrent(serverURL string) bool {
	if !p.mu.TryRLock() {
		return false
	}
	defer p.mu.RUnlock()
	s, ok := p.states["git-http"]
	return ok && !s.fenced && s.epoch != 0 && s.lease.Key == "/hanzo/ha/git/writer" &&
		serverURL == "http://"+s.lease.Owner.Addr && p.now != nil && p.now().Before(s.expiresAt)
}
