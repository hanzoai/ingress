package staticfiles

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"testing"
	"time"
)

// member is an object store that can be killed, optionally part way through a
// read: the endpoint is gone as far as the client can tell.
type member struct {
	*mapStore
	dead    bool
	dieAt   int // when > 0, an open stream errors after this many bytes
	opens   int
	stats   int
	deadErr error
}

func (m *member) err() error { return fmt.Errorf("%w: %w", errObjectStoreUnavailable, m.deadErr) }

func (m *member) stat(ctx context.Context, key string) (objectInfo, error) {
	m.stats++
	if m.dead {
		return objectInfo{}, m.err()
	}
	return m.mapStore.stat(ctx, key)
}

func (m *member) open(ctx context.Context, key, etag string) (readSeekCloser, error) {
	m.opens++
	if m.dead {
		return nil, m.err()
	}
	rc, err := m.mapStore.open(ctx, key, etag)
	if err != nil {
		return nil, err
	}
	return &dyingStream{readSeekCloser: rc, m: m}, nil
}

func (m *member) list(ctx context.Context, prefix string) ([]objectInfo, error) {
	if m.dead {
		return nil, m.err()
	}
	return m.mapStore.list(ctx, prefix)
}

type dyingStream struct {
	readSeekCloser
	m    *member
	read int
}

func (d *dyingStream) Read(p []byte) (int, error) {
	if d.m.dead {
		return 0, errors.New("connection reset")
	}
	if d.m.dieAt > 0 && d.read >= d.m.dieAt {
		d.m.dead = true
		return 0, errors.New("connection reset")
	}
	if d.m.dieAt > 0 && len(p) > d.m.dieAt-d.read {
		p = p[:d.m.dieAt-d.read]
	}
	n, err := d.readSeekCloser.Read(p)
	d.read += n
	return n, err
}

func pair(body []byte) (*member, *member, *failoverStore) {
	objs := func() *mapStore { return newMapStore(map[string][]byte{"a/big.bin": body}) }
	a := &member{mapStore: objs(), deadErr: errors.New("a down")}
	b := &member{mapStore: objs(), deadErr: errors.New("b down")}
	f := newObjectFailover(a, b)
	return a, b, f
}

func newObjectFailover(ms ...*member) *failoverStore {
	var s []objectStore
	for _, m := range ms {
		s = append(s, m)
	}
	return newFailoverStore(s).(*failoverStore)
}

func TestFailoverKillsEndpointMidRead(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	a, b, f := pair(body)
	// Member a serves the read first and is killed 10 KiB in.
	f.next.Store(1)
	a.dieAt = 10 << 10

	rc, err := f.open(context.Background(), "a/big.bin", "")
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("read across a killed endpoint: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("body differs after failover: got %d bytes want %d", len(got), len(body))
	}
	if !a.dead || b.dead || b.opens != 1 {
		t.Fatalf("want a killed mid-read and b to finish it: a.dead=%v b.dead=%v b.opens=%d", a.dead, b.dead, b.opens)
	}
}

func TestFailoverPassesOverDownMember(t *testing.T) {
	body := []byte("hello")
	a, b, f := pair(body)
	a.dead = true
	for i := 0; i < 20; i++ {
		if _, err := f.stat(context.Background(), "a/big.bin"); err != nil {
			t.Fatalf("stat %d with one member down: %v", i, err)
		}
	}
	if a.stats > 1 {
		t.Fatalf("a dead member was asked %d times; want 1 then passed over", a.stats)
	}
	if b.stats < 19 {
		t.Fatalf("live member answered %d of 20", b.stats)
	}
}

func TestFailoverRecoversWhenMemberReturns(t *testing.T) {
	a, b, f := pair([]byte("x"))
	now := time.Now()
	f.now = func() time.Time { return now }
	a.dead, b.dead = true, true
	if _, err := f.stat(context.Background(), "a/big.bin"); !errors.Is(err, errObjectStoreUnavailable) {
		t.Fatalf("all down: err=%v", err)
	}
	a.dead = false // both marked down, one is back: it is found at once
	if _, err := f.stat(context.Background(), "a/big.bin"); err != nil {
		t.Fatalf("recovered member not found: %v", err)
	}
}

func TestFailoverNotFoundIsAnAnswer(t *testing.T) {
	a, b, f := pair([]byte("x"))
	if _, err := f.stat(context.Background(), "a/none"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err=%v want not-exist", err)
	}
	if a.stats+b.stats != 1 {
		t.Fatalf("not-found asked %d members; want 1", a.stats+b.stats)
	}
}

// With every endpoint down the last good object keeps being served.
func TestFailoverAllDownServesLastGood(t *testing.T) {
	body := []byte("last good page")
	a, b, f := pair(body)
	now := time.Now()
	cache := newObjectCache(1<<20, 1<<10, 1<<20, 4, time.Second)
	cache.now = func() time.Time { return now }
	st := &cachedStore{objectStore: f, bucket: "bkt", cache: cache}

	rc, err := st.open(context.Background(), "a/big.bin", "")
	if err != nil {
		t.Fatal(err)
	}
	rc.Close()

	a.dead, b.dead = true, true
	now = now.Add(time.Minute) // entry is stale: the store is asked, and cannot answer
	rc, err = st.open(context.Background(), "a/big.bin", "")
	if err != nil {
		t.Fatalf("all members down, held object not served: %v", err)
	}
	got, _ := io.ReadAll(rc)
	if !bytes.Equal(got, body) {
		t.Fatalf("served %q want %q", got, body)
	}
}
