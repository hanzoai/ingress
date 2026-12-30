package staticfiles

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	s3 "github.com/hanzos3/go"
)

// downFor is how long a member that failed with an availability error is passed
// over while another member is up.
const downFor = 5 * time.Second

// failoverStore reads one logical bucket through several equivalent endpoints.
// An availability failure (connection error, timeout, 5xx) on one member moves
// the call to the next; not-found and access-denied are answers, not failures,
// and return at once. A member that failed is passed over for downFor, so a
// restarting member costs one failed attempt rather than one per request. When
// every member is down all are tried, so a recovered store is found at once.
type failoverStore struct {
	members []objectStore
	now     func() time.Time

	mu   sync.Mutex
	down []time.Time // member i is passed over until down[i]
}

func newFailoverStore(members []objectStore) objectStore {
	if len(members) == 1 {
		return members[0]
	}
	return &failoverStore{members: members, now: time.Now, down: make([]time.Time, len(members))}
}

// order lists member indexes to try: healthy members in the order configured
// (the first is the preferred, usually node-local, member), then members
// currently marked down.
func (f *failoverStore) order() []int {
	n := len(f.members)
	now := f.now()
	f.mu.Lock()
	defer f.mu.Unlock()
	up, dn := make([]int, 0, n), make([]int, 0, n)
	for i := 0; i < n; i++ {
		m := i
		if now.Before(f.down[m]) {
			dn = append(dn, m)
		} else {
			up = append(up, m)
		}
	}
	return append(up, dn...)
}

func (f *failoverStore) fail(m int) {
	f.mu.Lock()
	f.down[m] = f.now().Add(downFor)
	f.mu.Unlock()
}

// try runs call against members in order until one answers.
func (f *failoverStore) try(ctx context.Context, call func(m int) error) error {
	var last error
	for _, m := range f.order() {
		err := call(m)
		if err == nil || !errors.Is(err, errObjectStoreUnavailable) {
			return err
		}
		if ctx.Err() != nil {
			return err
		}
		f.fail(m)
		last = err
	}
	return last
}

func (f *failoverStore) stat(ctx context.Context, key string) (info objectInfo, err error) {
	err = f.try(ctx, func(m int) (e error) { info, e = f.members[m].stat(ctx, key); return })
	return
}

func (f *failoverStore) list(ctx context.Context, prefix string) (out []objectInfo, err error) {
	err = f.try(ctx, func(m int) (e error) { out, e = f.members[m].list(ctx, prefix); return })
	return
}

func (f *failoverStore) hasPrefix(ctx context.Context, prefix string) (found bool, err error) {
	err = f.try(ctx, func(m int) error {
		if pc, ok := f.members[m].(prefixChecker); ok {
			var e error
			found, e = pc.hasPrefix(ctx, prefix)
			return e
		}
		items, e := f.members[m].list(ctx, prefix)
		if e != nil {
			return e
		}
		found = len(items) > 0
		return nil
	})
	return
}

// versioned is a stream that can report the version of the object it reads.
type versioned interface{ Stat() (s3.ObjectInfo, error) }

func (f *failoverStore) open(ctx context.Context, key, etag string) (readSeekCloser, error) {
	fs := &failoverStream{store: f, ctx: ctx, key: key, etag: etag}
	if err := fs.reopen(0); err != nil {
		return nil, err
	}
	return fs, nil
}

// failoverStream is one object read that survives the loss of its member: a
// read error moves it to another member, at the same offset and pinned to the
// version it started with, so the body is never spliced from two versions.
type failoverStream struct {
	store *failoverStore
	ctx   context.Context
	key   string
	etag  string
	cur   readSeekCloser
	off   int64
}

// reopen opens the object on a member and positions it at off.
func (s *failoverStream) reopen(off int64) error {
	if s.cur != nil {
		s.cur.Close()
		s.cur = nil
	}
	return s.store.try(s.ctx, func(m int) error {
		rc, err := s.store.members[m].open(s.ctx, s.key, s.etag)
		if err != nil {
			return err
		}
		if s.etag == "" {
			if v, ok := rc.(versioned); ok {
				oi, err := v.Stat()
				if err != nil {
					rc.Close()
					return classifyStoreErr(err)
				}
				s.etag = oi.ETag
			}
		}
		if off > 0 {
			if _, err := rc.Seek(off, io.SeekStart); err != nil {
				rc.Close()
				return classifyStoreErr(err)
			}
		}
		s.cur = rc
		return nil
	})
}

func (s *failoverStream) Read(p []byte) (int, error) {
	for {
		n, err := s.cur.Read(p)
		s.off += int64(n)
		if err == nil || errors.Is(err, io.EOF) || s.ctx.Err() != nil {
			return n, err
		}
		// The member died mid-read: continue on another from where this stopped.
		if rerr := s.reopen(s.off); rerr != nil {
			return n, rerr
		}
		if n > 0 {
			return n, nil
		}
	}
}

func (s *failoverStream) Seek(off int64, whence int) (int64, error) {
	pos, err := s.cur.Seek(off, whence)
	if err == nil {
		s.off = pos
	}
	return pos, err
}

func (s *failoverStream) Close() error {
	if s.cur == nil {
		return nil
	}
	return s.cur.Close()
}
