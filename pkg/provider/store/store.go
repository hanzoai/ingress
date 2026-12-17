package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	ptypes "github.com/hanzoai/ingress-parser/types"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/observability/logs"
	"hanzo.ai/ingress/pkg/provider"
	"hanzo.ai/ingress/pkg/safe"
	"hanzo.ai/ingress/pkg/types"
)

// ProviderName is the provider identifier emitted in dynamic.Message.
const ProviderName = "store"

const (
	defaultPrefix   = "/hanzo/ingress/v1/"
	defaultPoll     = 10 * time.Second
	defaultDial     = 5 * time.Second
	resyncOnWatch   = 250 * time.Millisecond
	reconnectBackof = 2 * time.Second
)

var _ provider.Provider = (*Provider)(nil)

// Provider reads the routing configuration from a shared store. Every node
// reads the same keys; NodeID only names this node in its health report.
type Provider struct {
	TLS          *types.ClientTLS `description:"Client TLS (ca, cert, key) for the store connection." json:"tls,omitempty" toml:"tls,omitempty" yaml:"tls,omitempty" export:"true"`
	Endpoints    []string         `description:"etcd-API (Hanzo kine) endpoints holding the routing configuration." json:"endpoints,omitempty" toml:"endpoints,omitempty" yaml:"endpoints,omitempty" export:"true"`
	Prefix       string           `description:"Key prefix; fragments live under <prefix>config/." json:"prefix,omitempty" toml:"prefix,omitempty" yaml:"prefix,omitempty" export:"true"`
	NodeID       string           `description:"This node's identifier. When set, the node reports its applied configuration hash under <prefix>nodes/<id>. Leave empty for a read-only instance." json:"nodeID,omitempty" toml:"nodeID,omitempty" yaml:"nodeID,omitempty" export:"true"`
	PollInterval ptypes.Duration  `description:"Full resync interval; watch events apply sooner." json:"pollInterval,omitempty" toml:"pollInterval,omitempty" yaml:"pollInterval,omitempty" export:"true"`
	Snapshot     string           `description:"File that caches the last applied set. Loaded only when the store is unreachable at start; the store stays the source of truth." json:"snapshot,omitempty" toml:"snapshot,omitempty" yaml:"snapshot,omitempty" export:"true"`
	DialTimeout  ptypes.Duration  `description:"Timeout for the first connection to the store." json:"dialTimeout,omitempty" toml:"dialTimeout,omitempty" yaml:"dialTimeout,omitempty" export:"true"`

	backend Backend // set by tests; Provide dials otherwise
}

// SetDefaults sets the default values.
func (p *Provider) SetDefaults() {
	p.Prefix = defaultPrefix
	p.PollInterval = ptypes.Duration(defaultPoll)
	p.DialTimeout = ptypes.Duration(defaultDial)
}

// Init validates the provider.
func (p *Provider) Init() error {
	if p.backend == nil && len(p.Endpoints) == 0 {
		return fmt.Errorf("store provider: endpoints are required")
	}
	if p.backend == nil && p.TLS == nil {
		return fmt.Errorf("store provider: %w", ErrPlaintext)
	}
	return nil
}

// Provide loads the configuration once, synchronously, so a node that cannot
// reach the store fails here and is retried with backoff by the aggregator.
// It then follows the store until ctx ends.
func (p *Provider) Provide(configurationChan chan<- dynamic.Message, pool *safe.Pool) error {
	if p.backend == nil {
		var tlsCfg *tls.Config
		if p.TLS != nil {
			c, err := p.TLS.CreateTLSConfig(context.Background())
			if err != nil {
				return fmt.Errorf("store provider: tls: %w", err)
			}
			tlsCfg = c
		}
		b, err := Dial(p.Endpoints, p.Prefix, time.Duration(p.DialTimeout), tlsCfg)
		if err != nil {
			return err
		}
		p.backend = b
	}

	logger := log.With().Str(logs.ProviderName, ProviderName).Logger()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(p.DialTimeout)+5*time.Second)
	entries, _, err := p.backend.List(ctx)
	cancel()

	last := ""
	switch {
	case err != nil:
		cached, serr := p.loadSnapshot()
		if serr != nil {
			return fmt.Errorf("store: initial load: %w", err)
		}
		cfg, aerr := Assemble(cached)
		if aerr != nil {
			return fmt.Errorf("store: initial load: %w; snapshot unusable: %v", err, aerr)
		}
		logger.Warn().Err(err).Str("snapshot", p.Snapshot).Int("fragments", len(cached)).Msg("store unreachable at start; serving the last applied set")
		configurationChan <- dynamic.Message{ProviderName: ProviderName, Configuration: cfg}
	default:
		cfg, aerr := Assemble(entries)
		if aerr != nil {
			return fmt.Errorf("store: initial configuration is invalid: %w", aerr)
		}
		last = digest(entries)
		configurationChan <- dynamic.Message{ProviderName: ProviderName, Configuration: cfg}
		p.saveSnapshot(logger, entries)
		p.report(logger, last, len(entries))
	}

	pool.GoCtx(func(ctx context.Context) { p.follow(ctx, logger, configurationChan, last) })
	return nil
}

// follow resyncs on every watch event and on a timer. A change that does not
// assemble is rejected and the previous configuration keeps serving.
func (p *Provider) follow(ctx context.Context, logger zerolog.Logger, ch chan<- dynamic.Message, last string) {
	poll := time.Duration(p.PollInterval)
	if poll <= 0 {
		poll = defaultPoll
	}
	tick := time.NewTicker(poll)
	defer tick.Stop()

	events := p.backend.Watch(ctx)
	for {
		select {
		case <-ctx.Done():
			_ = p.backend.Close()
			return
		case _, ok := <-events:
			if !ok {
				select {
				case <-ctx.Done():
					continue
				case <-time.After(reconnectBackof):
				}
				events = p.backend.Watch(ctx)
				continue
			}
			// Coalesce a burst of writes into one reload.
			select {
			case <-time.After(resyncOnWatch):
			case <-ctx.Done():
				continue
			}
		case <-tick.C:
		}
		last = p.resync(ctx, logger, ch, last)
	}
}

// resync reloads the store and emits when the content changed.
func (p *Provider) resync(ctx context.Context, logger zerolog.Logger, ch chan<- dynamic.Message, last string) string {
	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	entries, _, err := p.backend.List(rctx)
	if err != nil {
		logger.Warn().Err(err).Msg("store unreachable; keeping the current configuration")
		return last
	}
	h := digest(entries)
	if h == last {
		return last
	}
	// An emptied store would unroute every host at once. A real teardown writes
	// the replacement set first; removing the last fragment is refused.
	if len(entries) == 0 && last != "" && last != digest(nil) {
		logger.Error().Msg("store holds no fragments after a non-empty set was applied; keeping the previous configuration")
		return last
	}
	cfg, err := Assemble(entries)
	if err != nil {
		logger.Error().Err(err).Msg("store holds an invalid configuration; keeping the previous one")
		return last
	}
	select {
	case ch <- dynamic.Message{ProviderName: ProviderName, Configuration: cfg}:
	case <-ctx.Done():
		return last
	}
	logger.Info().Str("hash", h[:12]).Int("fragments", len(entries)).Msg("applied configuration")
	p.saveSnapshot(logger, entries)
	p.report(logger, h, len(entries))
	return h
}

// report records the applied hash for this node. It is advisory: a failed
// report never affects routing.
func (p *Provider) report(logger zerolog.Logger, hash string, fragments int) {
	if p.NodeID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	v := fmt.Sprintf(`{"hash":%q,"fragments":%d,"at":%q}`, hash, fragments, time.Now().UTC().Format(time.RFC3339))
	if err := p.backend.Report(ctx, p.NodeID, []byte(v)); err != nil {
		logger.Warn().Err(err).Msg("could not report applied hash")
	}
}

// Digest returns a content hash of the fragment set, independent of order.
func Digest(entries []Entry) string { return digest(entries) }

func digest(entries []Entry) string {
	sorted := append([]Entry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	h := sha256.New()
	for _, e := range sorted {
		h.Write([]byte(e.Name))
		h.Write([]byte{0})
		h.Write(bytes.TrimSpace(e.Content))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// saveSnapshot caches the applied set atomically. It is best effort: a failed
// write never affects routing.
func (p *Provider) saveSnapshot(logger zerolog.Logger, entries []Entry) {
	if p.Snapshot == "" {
		return
	}
	m := make(map[string]string, len(entries))
	for _, e := range entries {
		m[e.Name] = string(e.Content)
	}
	data, err := json.Marshal(m)
	if err == nil {
		tmp := p.Snapshot + ".tmp"
		if err = os.WriteFile(tmp, data, 0o600); err == nil {
			err = os.Rename(tmp, p.Snapshot)
		}
	}
	if err != nil {
		logger.Warn().Err(err).Str("snapshot", p.Snapshot).Msg("could not write snapshot")
	}
}

func (p *Provider) loadSnapshot() ([]Entry, error) {
	if p.Snapshot == "" {
		return nil, errors.New("no snapshot configured")
	}
	data, err := os.ReadFile(p.Snapshot)
	if err != nil {
		return nil, err
	}
	var m map[string]string
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	if len(m) == 0 {
		return nil, errors.New("snapshot is empty")
	}
	out := make([]Entry, 0, len(m))
	for k, v := range m {
		out = append(out, Entry{Name: k, Content: []byte(v)})
	}
	return out, nil
}
