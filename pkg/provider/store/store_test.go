package store

import (
	"context"
	gotls "crypto/tls"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ptypes "github.com/hanzoai/ingress-parser/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/safe"
	"hanzo.ai/ingress/pkg/types"
)

const (
	fragA = `
http:
  routers:
    a: {rule: "Host(` + "`a.test`" + `)", service: sa}
  services:
    sa:
      loadBalancer:
        servers: [{url: "http://127.0.0.1:1"}]
`
	fragB = `
http:
  routers:
    b: {rule: "Host(` + "`b.test`" + `)", service: sb}
  services:
    sb:
      loadBalancer:
        servers: [{url: "http://127.0.0.1:2"}]
`
)

type fake struct {
	mu      sync.Mutex
	entries map[string][]byte
	down    bool
	events  chan struct{}
	reports map[string][]byte
}

func newFake(kv map[string]string) *fake {
	f := &fake{entries: map[string][]byte{}, events: make(chan struct{}, 8), reports: map[string][]byte{}}
	for k, v := range kv {
		f.entries[k] = []byte(v)
	}
	return f
}

func (f *fake) set(name, v string) {
	f.mu.Lock()
	f.entries[name] = []byte(v)
	f.mu.Unlock()
	f.events <- struct{}{}
}

func (f *fake) remove(name string) {
	f.mu.Lock()
	delete(f.entries, name)
	f.mu.Unlock()
	f.events <- struct{}{}
}

func (f *fake) List(context.Context) ([]Entry, int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, 0, errors.New("down")
	}
	var out []Entry
	for k, v := range f.entries {
		out = append(out, Entry{k, v})
	}
	return out, 1, nil
}
func (f *fake) Watch(context.Context) <-chan struct{}            { return f.events }
func (f *fake) Put(context.Context, string, []byte) error        { return nil }
func (f *fake) Delete(context.Context, string) error             { return nil }
func (f *fake) Nodes(context.Context) (map[string][]byte, error) { return f.reports, nil }
func (f *fake) Close() error                                     { return nil }
func (f *fake) Report(_ context.Context, id string, v []byte) error {
	f.mu.Lock()
	f.reports[id] = v
	f.mu.Unlock()
	return nil
}

func TestAssembleMergesFragments(t *testing.T) {
	c, err := Assemble([]Entry{{"a", []byte(fragA)}, {"b", []byte(fragB)}})
	require.NoError(t, err)
	assert.Len(t, c.HTTP.Routers, 2)
	assert.Len(t, c.HTTP.Services, 2)
}

func TestAssembleRejectsDuplicate(t *testing.T) {
	_, err := Assemble([]Entry{{"a", []byte(fragA)}, {"b", []byte(fragA)}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "http.router/a defined in \"a\" and \"b\"")
}

func TestAssembleRejectsOversizeAndGarbage(t *testing.T) {
	_, err := Assemble([]Entry{{"big", make([]byte, MaxFragmentBytes+1)}})
	require.Error(t, err)
	_, err = Assemble([]Entry{{"bad", []byte("http: [")}})
	require.Error(t, err)
}

func TestDigestIgnoresOrder(t *testing.T) {
	x := []Entry{{"a", []byte(fragA)}, {"b", []byte(fragB)}}
	y := []Entry{{"b", []byte(fragB)}, {"a", []byte(fragA)}}
	assert.Equal(t, Digest(x), Digest(y))
	assert.NotEqual(t, Digest(x), Digest(x[:1]))
}

func recv(t *testing.T, ch <-chan dynamic.Message) dynamic.Message {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("no configuration")
		return dynamic.Message{}
	}
}

func TestProviderAppliesChangesAndKeepsLastGood(t *testing.T) {
	f := newFake(map[string]string{"a": fragA})
	p := &Provider{NodeID: "n1", backend: f}
	p.SetDefaults()
	p.PollInterval = 0
	require.NoError(t, p.Init())

	ch := make(chan dynamic.Message, 4)
	pool := safe.NewPool(context.Background())
	defer pool.Stop()
	require.NoError(t, p.Provide(ch, pool))

	m := recv(t, ch)
	assert.Equal(t, ProviderName, m.ProviderName)
	assert.Len(t, m.Configuration.HTTP.Routers, 1)
	assert.Contains(t, string(f.reports["n1"]), `"fragments":1`)

	f.set("b", fragB)
	m = recv(t, ch)
	assert.Len(t, m.Configuration.HTTP.Routers, 2)

	// A colliding write is rejected; nothing is emitted.
	f.set("c", fragA)
	select {
	case m := <-ch:
		t.Fatalf("emitted an invalid configuration: %v", m)
	case <-time.After(700 * time.Millisecond):
	}
}

// Removing every fragment must not unroute the node: the previous set keeps
// serving, and a later non-empty set applies.
func TestEmptyStoreKeepsPreviousConfiguration(t *testing.T) {
	f := newFake(map[string]string{"a": fragA})
	p := &Provider{backend: f}
	p.SetDefaults()
	p.PollInterval = 0
	require.NoError(t, p.Init())

	ch := make(chan dynamic.Message, 4)
	pool := safe.NewPool(context.Background())
	defer pool.Stop()
	require.NoError(t, p.Provide(ch, pool))
	assert.Len(t, recv(t, ch).Configuration.HTTP.Routers, 1)

	f.remove("a")
	select {
	case m := <-ch:
		t.Fatalf("emitted a configuration for an emptied store: %v", m)
	case <-time.After(700 * time.Millisecond):
	}

	f.set("b", fragB)
	m := recv(t, ch)
	assert.Len(t, m.Configuration.HTTP.Routers, 1)
}

// The store is never dialed in the clear: no TLS block, a nil config, or an
// http:// endpoint is an error, not a warning.
func TestStoreRefusesPlaintext(t *testing.T) {
	p := &Provider{Endpoints: []string{"127.0.0.1:2379"}}
	p.SetDefaults()
	err := p.Init()
	require.ErrorIs(t, err, ErrPlaintext)

	_, err = Dial([]string{"127.0.0.1:2379"}, "/hanzo/ingress/v1/", time.Second, nil)
	require.ErrorIs(t, err, ErrPlaintext)

	_, err = Dial([]string{"http://127.0.0.1:2379"}, "/hanzo/ingress/v1/", time.Second, &gotls.Config{MinVersion: gotls.VersionTLS13})
	require.ErrorIs(t, err, ErrPlaintext)
}

// A TLS dial builds a client carrying the keepalive settings.
func TestDialOverTLSBuildsClient(t *testing.T) {
	b, err := Dial([]string{"https://127.0.0.1:1"}, "/hanzo/ingress/v1/", time.Second, &gotls.Config{MinVersion: gotls.VersionTLS13})
	require.NoError(t, err)
	require.NoError(t, b.Close())
	assert.Equal(t, 10*time.Second, keepaliveTime)
	assert.Equal(t, 2*time.Second, keepaliveTimeout)
}

func TestSnapshotServesWhenStoreDownAtStart(t *testing.T) {
	snap := filepath.Join(t.TempDir(), "snap.json")

	// Node 1 applies from the store and writes the snapshot.
	f := newFake(map[string]string{"a": fragA, "b": fragB})
	p := &Provider{backend: f, Snapshot: snap}
	p.SetDefaults()
	ch := make(chan dynamic.Message, 2)
	pool := safe.NewPool(context.Background())
	defer pool.Stop()
	require.NoError(t, p.Provide(ch, pool))
	recv(t, ch)
	require.FileExists(t, snap)

	// Cold start with the store down: the cache is served, then the store wins.
	down := newFake(nil)
	down.down = true
	q := &Provider{backend: down, Snapshot: snap}
	q.SetDefaults()
	q.PollInterval = ptypes.Duration(100 * time.Millisecond)
	ch2 := make(chan dynamic.Message, 2)
	require.NoError(t, q.Provide(ch2, pool))
	m := recv(t, ch2)
	assert.Len(t, m.Configuration.HTTP.Routers, 2)

	down.mu.Lock()
	down.down = false
	down.entries["a"] = []byte(fragA)
	down.mu.Unlock()
	m = recv(t, ch2)
	assert.Len(t, m.Configuration.HTTP.Routers, 1, "the store, once back, is the source of truth")
}

func TestNoSnapshotMeansFailFast(t *testing.T) {
	down := newFake(nil)
	down.down = true
	p := &Provider{backend: down, Snapshot: filepath.Join(t.TempDir(), "missing.json")}
	p.SetDefaults()
	require.Error(t, p.Provide(make(chan dynamic.Message, 1), safe.NewPool(context.Background())))
}

func TestProviderFailsFastWhenStoreDown(t *testing.T) {
	f := newFake(nil)
	f.down = true
	p := &Provider{backend: f}
	p.SetDefaults()
	err := p.Provide(make(chan dynamic.Message, 1), safe.NewPool(context.Background()))
	require.Error(t, err)
}

func TestReadOnlyInstanceReportsNothing(t *testing.T) {
	f := newFake(map[string]string{"a": fragA})
	p := &Provider{backend: f}
	p.SetDefaults()
	ch := make(chan dynamic.Message, 1)
	pool := safe.NewPool(context.Background())
	defer pool.Stop()
	require.NoError(t, p.Provide(ch, pool))
	recv(t, ch)
	assert.Empty(t, f.reports)
}

// A TLS block that cannot be loaded stops the provider; it never falls back to
// plaintext.
func TestProvideBadTLSFails(t *testing.T) {
	p := &Provider{Endpoints: []string{"127.0.0.1:1"}, TLS: &types.ClientTLS{CA: "not a pem"}}
	p.SetDefaults()
	err := p.Provide(make(chan dynamic.Message, 1), safe.NewPool(context.Background()))
	if err == nil || !strings.Contains(err.Error(), "tls") {
		t.Fatalf("Provide err=%v, want tls failure", err)
	}
}
