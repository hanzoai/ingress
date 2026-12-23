package quasarha

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	hakine "hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
)

const maxLeaseHTTPRespBytes = 256 * 1024

// hanzodLeaseStore implements read-only lease.Store against hanzod's dedicated
// Pure-PQ mTLS 1.3 `/v1/ha/leases` HTTPS listener (port 9183), letting edge
// pods observe writer leases with hostNetwork: false and zero :2379 access.
type hanzodLeaseStore struct {
	endpoints []string
	tokenFile string
	client    *http.Client

	mu  sync.Mutex
	idx int
}

var _ lease.Store = (*hanzodLeaseStore)(nil)

func newHanzodLeaseStore(endpoints []string, tlsCfg *tls.Config, tokenFile string, requirePQ, purePQ bool) (*hanzodLeaseStore, error) {
	eps := make([]string, 0, len(endpoints))
	for _, raw := range endpoints {
		ep := strings.TrimSpace(raw)
		if ep == "" {
			continue
		}
		if !strings.Contains(ep, "://") {
			if tlsCfg != nil || requirePQ || purePQ {
				ep = "https://" + ep
			} else {
				ep = "http://" + ep
			}
		}
		ep = strings.TrimRight(ep, "/")
		ep = strings.TrimSuffix(ep, "/v1/ha/leases")
		ep = strings.TrimSuffix(ep, "/v1/ha")
		eps = append(eps, ep)
	}
	if len(eps) == 0 {
		return nil, errors.New("quasarha: leaseEndpoints requires at least one endpoint")
	}
	if (requirePQ || purePQ) && tlsCfg == nil {
		return nil, hakine.ErrPQConfigRequired
	}
	var resolvedTLS *tls.Config
	if tlsCfg != nil {
		if purePQ {
			resolvedTLS = hakine.PurePQTLSConfig(tlsCfg)
		} else {
			resolvedTLS = hakine.PQTLSConfig(tlsCfg)
		}
	}
	return &hanzodLeaseStore{
		endpoints: eps,
		tokenFile: strings.TrimSpace(tokenFile),
		client: &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     resolvedTLS,
				MaxIdleConns:        8,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     60 * time.Second,
			},
		},
	}, nil
}

func (s *hanzodLeaseStore) orderedEndpoints() []string {
	s.mu.Lock()
	start := s.idx % len(s.endpoints)
	s.mu.Unlock()
	out := make([]string, len(s.endpoints))
	for i := range s.endpoints {
		out[i] = s.endpoints[(start+i)%len(s.endpoints)]
	}
	return out
}

func (s *hanzodLeaseStore) advance() {
	s.mu.Lock()
	s.idx = (s.idx + 1) % len(s.endpoints)
	s.mu.Unlock()
}

func (s *hanzodLeaseStore) bearer() string {
	if s.tokenFile == "" {
		return ""
	}
	raw, err := os.ReadFile(s.tokenFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

type leaseHTTPResp struct {
	Exists bool            `json:"exists"`
	ModRev int64           `json:"mod_rev"`
	Key    string          `json:"key"`
	Value  json.RawMessage `json:"value,omitempty"`
	Error  string          `json:"error,omitempty"`
}

func (s *hanzodLeaseStore) Get(ctx context.Context, key string) (lease.Record, error) {
	path := "/v1/ha/leases?key=" + url.QueryEscape(key)
	tok := s.bearer()
	var lastErr error
	for _, ep := range s.orderedEndpoints() {
		if ctx.Err() != nil {
			return lease.Record{}, ctx.Err()
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep+path, nil)
		if err != nil {
			lastErr = err
			s.advance()
			continue
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := s.client.Do(req)
		if err != nil {
			lastErr = err
			s.advance()
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, maxLeaseHTTPRespBytes))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			s.advance()
			continue
		}
		var parsed leaseHTTPResp
		_ = json.Unmarshal(raw, &parsed)
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("quasarha: lease-tls %s status %d (%s)", ep, resp.StatusCode, parsed.Error)
			s.advance()
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return lease.Record{}, fmt.Errorf("quasarha: lease-tls get %s status %d (%s)", key, resp.StatusCode, parsed.Error)
		}
		if !parsed.Exists || len(parsed.Value) == 0 || string(parsed.Value) == "null" {
			return lease.Record{Exists: false, ModRev: parsed.ModRev}, nil
		}
		var wl lease.WriterLease
		if err := json.Unmarshal(parsed.Value, &wl); err != nil {
			return lease.Record{}, fmt.Errorf("quasarha: decode lease %s: %w", key, err)
		}
		return lease.Record{Lease: wl, ModRev: parsed.ModRev, Exists: true}, nil
	}
	if lastErr == nil {
		lastErr = lease.ErrQuorumLost
	}
	return lease.Record{}, fmt.Errorf("%w: %v", lease.ErrQuorumLost, lastErr)
}

func (s *hanzodLeaseStore) Create(context.Context, string, lease.WriterLease) (bool, lease.Record, error) {
	return false, lease.Record{}, errors.New("quasarha: hanzodLeaseStore is read-only")
}

func (s *hanzodLeaseStore) CompareAndSwap(context.Context, string, int64, lease.WriterLease) (bool, lease.Record, error) {
	return false, lease.Record{}, errors.New("quasarha: hanzodLeaseStore is read-only")
}
