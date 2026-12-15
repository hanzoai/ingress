package store

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// ErrConflict means another writer changed the key first; retry.
var ErrConflict = errors.New("store changed concurrently")

// Backend is the slice of the etcd API the provider and the config command use.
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

type etcdBackend struct {
	cli    *clientv3.Client
	prefix string
}

// ErrPlaintext means the connection would carry routing configuration in the
// clear. The store decides every route and certificate this node serves, so it
// is only ever dialed over TLS.
var ErrPlaintext = errors.New("store: refusing a plaintext connection; configure TLS (ca, cert, key)")

// Keepalive makes a half-open connection fail within keepaliveTime plus
// keepaliveTimeout instead of stalling every resync.
const (
	keepaliveTime    = 10 * time.Second
	keepaliveTimeout = 2 * time.Second
)

// Dial opens a Backend on etcd-API endpoints under prefix over TLS. A nil
// tlsCfg or an http:// endpoint is refused with ErrPlaintext.
func Dial(endpoints []string, prefix string, timeout time.Duration, tlsCfg *tls.Config) (Backend, error) {
	if len(endpoints) == 0 {
		return nil, errors.New("store: no endpoints")
	}
	if tlsCfg == nil {
		return nil, ErrPlaintext
	}
	for _, e := range endpoints {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(e)), "http://") {
			return nil, fmt.Errorf("%w: endpoint %q", ErrPlaintext, e)
		}
	}
	if !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") {
		return nil, fmt.Errorf("store: prefix %q must start and end with /", prefix)
	}
	cli, err := clientv3.New(clientv3.Config{
		Endpoints:            endpoints,
		DialTimeout:          timeout,
		DialKeepAliveTime:    keepaliveTime,
		DialKeepAliveTimeout: keepaliveTimeout,
		PermitWithoutStream:  true,
		TLS:                  tlsCfg,
	})
	if err != nil {
		return nil, err
	}
	return &etcdBackend{cli: cli, prefix: prefix}, nil
}

func (b *etcdBackend) cfg() string  { return b.prefix + "config/" }
func (b *etcdBackend) node() string { return b.prefix + "nodes/" }

func (b *etcdBackend) List(ctx context.Context) ([]Entry, int64, error) {
	resp, err := b.cli.Get(ctx, b.cfg(), clientv3.WithPrefix())
	if err != nil {
		return nil, 0, err
	}
	out := make([]Entry, 0, len(resp.Kvs))
	for _, kv := range resp.Kvs {
		out = append(out, Entry{Name: strings.TrimPrefix(string(kv.Key), b.cfg()), Content: kv.Value})
	}
	return out, resp.Header.Revision, nil
}

func (b *etcdBackend) Watch(ctx context.Context) <-chan struct{} {
	out := make(chan struct{}, 1)
	w := b.cli.Watch(ctx, b.cfg(), clientv3.WithPrefix())
	go func() {
		defer close(out)
		for r := range w {
			if r.Err() != nil {
				return
			}
			select {
			case out <- struct{}{}:
			default:
			}
		}
	}()
	return out
}

// guard compares on the key's own revision (0 when absent). Kine supports only
// single-key transactions shaped create/update/delete with a Range failure arm, so there is no cross-key counter; the provider instead refuses
// to apply any combined set that does not assemble.
func (b *etcdBackend) guard(ctx context.Context, key string) (clientv3.Cmp, error) {
	resp, err := b.cli.Get(ctx, key)
	if err != nil {
		return clientv3.Cmp{}, err
	}
	var mod int64 // an absent key compares as revision 0: create-if-absent
	if len(resp.Kvs) > 0 {
		mod = resp.Kvs[0].ModRevision
	}
	return clientv3.Compare(clientv3.ModRevision(key), "=", mod), nil
}

func (b *etcdBackend) Put(ctx context.Context, name string, content []byte) error {
	if len(content) > MaxFragmentBytes {
		return fmt.Errorf("fragment %q is %d bytes, over the %d cap", name, len(content), MaxFragmentBytes)
	}
	key := b.cfg() + name
	cmp, err := b.guard(ctx, key)
	if err != nil {
		return err
	}
	r, err := b.cli.Txn(ctx).If(cmp).Then(clientv3.OpPut(key, string(content))).Else(clientv3.OpGet(key)).Commit()
	if err != nil {
		return err
	}
	if !r.Succeeded {
		return ErrConflict
	}
	return nil
}

func (b *etcdBackend) Delete(ctx context.Context, name string) error {
	key := b.cfg() + name
	cmp, err := b.guard(ctx, key)
	if err != nil {
		return err
	}
	r, err := b.cli.Txn(ctx).If(cmp).Then(clientv3.OpDelete(key)).Else(clientv3.OpGet(key)).Commit()
	if err != nil {
		return err
	}
	if !r.Succeeded {
		return ErrConflict
	}
	return nil
}

func (b *etcdBackend) Report(ctx context.Context, nodeID string, value []byte) error {
	_, err := b.cli.Put(ctx, b.node()+nodeID, string(value))
	return err
}

func (b *etcdBackend) Nodes(ctx context.Context) (map[string][]byte, error) {
	resp, err := b.cli.Get(ctx, b.node(), clientv3.WithPrefix())
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, kv := range resp.Kvs {
		out[strings.TrimPrefix(string(kv.Key), b.node())] = kv.Value
	}
	return out, nil
}

func (b *etcdBackend) Close() error { return b.cli.Close() }
