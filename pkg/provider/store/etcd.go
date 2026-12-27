package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// ErrConflict means another writer changed the key first; retry.
var ErrConflict = errors.New("store changed concurrently")

// Backend is the slice of the KV API the provider and the config command use.
type Backend interface {
	// List returns every fragment and the store revision it was read at.
	List(ctx context.Context) ([]Entry, int64, error)
	// Watch signals each change under the config prefix. The channel closes
	// when the watch ends; callers re-establish it.
	Watch(ctx context.Context) <-chan struct{}
	// Put writes one fragment, compare-and-swap on that fragment's revision.
	Put(ctx context.Context, name string, content []byte) error
	// Delete removes one fragment, compare-and-swap on that fragment's revision.
	Delete(ctx context.Context, name string) error
	// Report records the applied configuration hash for this node.
	Report(ctx context.Context, nodeID string, value []byte) error
	// Nodes returns the per-node reports.
	Nodes(ctx context.Context) (map[string][]byte, error)
	Close() error
}

// ErrPlaintext means the connection would carry routing configuration in the
// clear. The store decides every route and certificate this node serves, so it
// is only ever dialed over TLS.
var ErrPlaintext = errors.New("store: refusing a plaintext connection; configure TLS (ca, cert, key)")

const (
	keepaliveTime    = 10 * time.Second
	keepaliveTimeout = 2 * time.Second
)

// httpKVBackend speaks the etcd v3 HTTP/JSON gateway (/v3/kv/*, /v3/watch)
// over TLS using stdlib net/http with zero gRPC or protobuf dependencies.
type httpKVBackend struct {
	endpoints []string
	prefix    string
	client    *http.Client
	watchCli  *http.Client
	rr        atomic.Uint64
}

// Dial opens a Backend on TLS endpoints under prefix. A nil tlsCfg or an
// http:// endpoint is refused with ErrPlaintext.
func Dial(endpoints []string, prefix string, timeout time.Duration, tlsCfg *tls.Config) (Backend, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("store: no endpoints")
	}
	if tlsCfg == nil {
		return nil, ErrPlaintext
	}
	normalized := make([]string, 0, len(endpoints))
	for _, e := range endpoints {
		trimmed := strings.TrimSpace(e)
		if strings.HasPrefix(strings.ToLower(trimmed), "http://") {
			return nil, fmt.Errorf("%w: endpoint %q", ErrPlaintext, e)
		}
		if !strings.HasPrefix(strings.ToLower(trimmed), "https://") {
			trimmed = "https://" + trimmed
		}
		normalized = append(normalized, strings.TrimRight(trimmed, "/"))
	}
	if !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") {
		return nil, fmt.Errorf("store: prefix %q must start and end with /", prefix)
	}
	if timeout <= 0 {
		timeout = defaultDial
	}
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			KeepAlive: keepaliveTime,
		}).DialContext,
		TLSClientConfig:       tlsCfg.Clone(),
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: keepaliveTime + keepaliveTimeout,
	}
	return &httpKVBackend{
		endpoints: normalized,
		prefix:    prefix,
		client:    &http.Client{Transport: tr, Timeout: timeout},
		watchCli:  &http.Client{Transport: tr},
	}, nil
}

func (b *httpKVBackend) cfg() string  { return b.prefix + "config/" }
func (b *httpKVBackend) node() string { return b.prefix + "nodes/" }

func b64(s string) string      { return base64.StdEncoding.EncodeToString([]byte(s)) }
func b64Bytes(v []byte) string { return base64.StdEncoding.EncodeToString(v) }

func prefixRangeEnd(prefix string) string {
	end := []byte(prefix)
	for i := len(end) - 1; i >= 0; i-- {
		if end[i] < 0xff {
			end[i]++
			return string(end[:i+1])
		}
	}
	return "\x00"
}

type kvHeader struct {
	Revision string `json:"revision"`
}

type kvItem struct {
	Key         string `json:"key"`
	Value       string `json:"value"`
	ModRevision string `json:"mod_revision"`
}

type rangeResp struct {
	Header kvHeader `json:"header"`
	Kvs    []kvItem `json:"kvs"`
}

type txnResp struct {
	Succeeded bool `json:"succeeded"`
}

func parseInt64(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

func (b *httpKVBackend) postJSON(ctx context.Context, path string, payload any, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	var lastErr error
	start := int(b.rr.Add(1)-1) % len(b.endpoints)
	for i := range b.endpoints {
		ep := b.endpoints[(start+i)%len(b.endpoints)]
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep+path, bytes.NewReader(body))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := b.client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		raw, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastErr = fmt.Errorf("store: %s returned HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(raw)))
			continue
		}
		if out != nil {
			if err := json.Unmarshal(raw, out); err != nil {
				return fmt.Errorf("store: decode %s response: %w", path, err)
			}
		}
		return nil
	}
	return lastErr
}

func (b *httpKVBackend) getPrefix(ctx context.Context, prefix string) ([]kvItem, int64, error) {
	var resp rangeResp
	err := b.postJSON(ctx, "/v3/kv/range", map[string]any{
		"key":       b64(prefix),
		"range_end": b64(prefixRangeEnd(prefix)),
	}, &resp)
	if err != nil {
		return nil, 0, err
	}
	return resp.Kvs, parseInt64(resp.Header.Revision), nil
}

func (b *httpKVBackend) getModRevision(ctx context.Context, key string) (int64, error) {
	var resp rangeResp
	err := b.postJSON(ctx, "/v3/kv/range", map[string]any{
		"key": b64(key),
	}, &resp)
	if err != nil {
		return 0, err
	}
	if len(resp.Kvs) == 0 {
		return 0, nil
	}
	return parseInt64(resp.Kvs[0].ModRevision), nil
}

func (b *httpKVBackend) List(ctx context.Context) ([]Entry, int64, error) {
	kvs, rev, err := b.getPrefix(ctx, b.cfg())
	if err != nil {
		return nil, 0, err
	}
	out := make([]Entry, 0, len(kvs))
	for _, kv := range kvs {
		k, err := base64.StdEncoding.DecodeString(kv.Key)
		if err != nil {
			return nil, 0, err
		}
		v, err := base64.StdEncoding.DecodeString(kv.Value)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, Entry{Name: strings.TrimPrefix(string(k), b.cfg()), Content: v})
	}
	return out, rev, nil
}

func (b *httpKVBackend) Watch(ctx context.Context) <-chan struct{} {
	out := make(chan struct{}, 1)
	go func() {
		defer close(out)
		payload, err := json.Marshal(map[string]any{
			"create_request": map[string]any{
				"key":       b64(b.cfg()),
				"range_end": b64(prefixRangeEnd(b.cfg())),
			},
		})
		if err != nil {
			return
		}
		ep := b.endpoints[int(b.rr.Add(1)-1)%len(b.endpoints)]
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, ep+"/v3/watch", bytes.NewReader(payload))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := b.watchCli.Do(req)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return
		}
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			if len(bytes.TrimSpace(scanner.Bytes())) == 0 {
				continue
			}
			select {
			case out <- struct{}{}:
			default:
			}
		}
	}()
	return out
}

func (b *httpKVBackend) Put(ctx context.Context, name string, content []byte) error {
	if len(content) > MaxFragmentBytes {
		return fmt.Errorf("fragment %q is %d bytes, over the %d cap", name, len(content), MaxFragmentBytes)
	}
	key := b.cfg() + name
	mod, err := b.getModRevision(ctx, key)
	if err != nil {
		return err
	}
	var resp txnResp
	err = b.postJSON(ctx, "/v3/kv/txn", map[string]any{
		"compare": []map[string]any{{
			"target":       "MOD",
			"result":       "EQUAL",
			"key":          b64(key),
			"mod_revision": strconv.FormatInt(mod, 10),
		}},
		"success": []map[string]any{{
			"request_put": map[string]any{
				"key":   b64(key),
				"value": b64Bytes(content),
			},
		}},
		"failure": []map[string]any{{
			"request_range": map[string]any{
				"key": b64(key),
			},
		}},
	}, &resp)
	if err != nil {
		return err
	}
	if !resp.Succeeded {
		return ErrConflict
	}
	return nil
}

func (b *httpKVBackend) Delete(ctx context.Context, name string) error {
	key := b.cfg() + name
	mod, err := b.getModRevision(ctx, key)
	if err != nil {
		return err
	}
	var resp txnResp
	err = b.postJSON(ctx, "/v3/kv/txn", map[string]any{
		"compare": []map[string]any{{
			"target":       "MOD",
			"result":       "EQUAL",
			"key":          b64(key),
			"mod_revision": strconv.FormatInt(mod, 10),
		}},
		"success": []map[string]any{{
			"request_delete_range": map[string]any{
				"key": b64(key),
			},
		}},
		"failure": []map[string]any{{
			"request_range": map[string]any{
				"key": b64(key),
			},
		}},
	}, &resp)
	if err != nil {
		return err
	}
	if !resp.Succeeded {
		return ErrConflict
	}
	return nil
}

func (b *httpKVBackend) Report(ctx context.Context, nodeID string, value []byte) error {
	return b.postJSON(ctx, "/v3/kv/put", map[string]any{
		"key":   b64(b.node() + nodeID),
		"value": b64Bytes(value),
	}, nil)
}

func (b *httpKVBackend) Nodes(ctx context.Context) (map[string][]byte, error) {
	kvs, _, err := b.getPrefix(ctx, b.node())
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(kvs))
	for _, kv := range kvs {
		k, err := base64.StdEncoding.DecodeString(kv.Key)
		if err != nil {
			return nil, err
		}
		v, err := base64.StdEncoding.DecodeString(kv.Value)
		if err != nil {
			return nil, err
		}
		out[strings.TrimPrefix(string(k), b.node())] = v
	}
	return out, nil
}

func (b *httpKVBackend) Close() error {
	b.client.CloseIdleConnections()
	b.watchCli.CloseIdleConnections()
	return nil
}
