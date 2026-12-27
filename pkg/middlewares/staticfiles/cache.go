package staticfiles

import (
	"bytes"
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/bits"
	"mime"
	"net/http"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"golang.org/x/sync/singleflight"
)

const (
	// defaultCacheBytes bounds the objects the process holds across every site
	// when INGRESS_STATIC_CACHE_MB is unset. Kept compact (64 MiB) so a stateless
	// ingress pod stays lean under GOMEMLIMIT/GOGC.
	defaultCacheBytes = 64 << 20
	minCacheBytes     = 8 << 20
	maxCacheBytes     = 1024 << 20
	// missBytes bounds the absences it holds, apart from the objects, so a flood
	// of requests for paths that do not exist cannot push a single object out.
	missBytes = 4 << 20
	// cacheObjectMax is the largest object held. A larger one streams from the
	// store on every request, as it did before the cache.
	cacheObjectMax = 2 << 20
	// cacheFresh is how long an entry is served without asking the store. Sites
	// publish in place (cloud apps/projects writes <org>/<slug>/ and keeps the
	// keys), so it is also the longest a publish waits to be served.
	cacheFresh = time.Second
	// entryOverhead is charged per entry on top of its bytes.
	entryOverhead = 256
	// brotliQuality trades ratio for time; the encoding runs once per version.
	brotliQuality = 5
)

func staticCacheBytes() int64 {
	raw := strings.TrimSpace(os.Getenv("INGRESS_STATIC_CACHE_MB"))
	if raw == "" {
		return defaultCacheBytes
	}
	mb, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || mb <= 0 {
		return defaultCacheBytes
	}
	b := mb << 20
	if b < minCacheBytes {
		return minCacheBytes
	}
	if b > maxCacheBytes {
		return maxCacheBytes
	}
	return b
}

// objects is the cache every object-store root in the process shares: one bound
// for the process, and a configuration reload, which rebuilds every middleware,
// keeps what it holds.
var objects = newObjectCache(staticCacheBytes(), missBytes, cacheObjectMax, storeConns, cacheFresh)

// objectCache holds objects as last read from the store, least recently used
// first out. An entry checked within fresh is served from memory; an older one
// costs one HEAD, and its bytes are read again only when the ETag moved. Absence
// is held the same way, in its own bound, so the page ladder's probes ("pricing"
// before "pricing.html") stop costing a round trip each.
type objectCache struct {
	max   int64
	fresh time.Duration
	now   func() time.Time

	mu      sync.RWMutex
	index   map[string]*list.Element
	lists   [2]*list.List // held objects, held absences; most recent first
	bytes   [2]int64
	limits  [2]int64
	pending map[string]bool // ids being encoded

	flight singleflight.Group
	ahead  map[string]bool // hot index refreshes in progress, guarded by mu
	// encoders bounds the brotli encodings running at once. An encoding that
	// finds no free slot is not queued; the next request for the object tries
	// again.
	encoders chan struct{}
	// fills bounds the reads into the cache running at once, at the store
	// client's pool of kept-alive connections. A refresh that finds none free
	// holds no bytes, and its request streams, as for an object over max.
	fills chan struct{}
}

// cacheEntry is one object as last read, or the fact that it was absent. It is
// never changed once stored; a refresh stores a new one.
type cacheEntry struct {
	id         string
	info       objectInfo
	missing    bool
	body       []byte // nil when the object is larger than max, or was not read
	br         []byte // body brotli-encoded, once that has run and paid off
	tried      bool   // the encoding ran, whether or not it paid off
	at         int64  // where the page takes the event tag (locate), once placed
	placed     bool
	checked    time.Time
	validated  time.Time // last successful HEAD, unchanged on outage fallback
	prefetched bool

	// Immutable HTTP metadata precomputed once when stored in the cache.
	metaReady    bool
	baseName     string
	ext          string
	contentType  string
	fileKind     kind
	lastModified string
	etagQuoted   string
	etagBrQuoted string
}

func (e *cacheEntry) initMeta() {
	if e.metaReady || e.missing {
		return
	}
	e.baseName = path.Base(e.info.key)
	e.ext = path.Ext(e.baseName)
	e.contentType = mime.TypeByExtension(e.ext)
	e.fileKind = kindOfContentType(e.contentType)
	e.lastModified = e.info.modTime.UTC().Format(http.TimeFormat)
	if tag := e.info.etag; tag != "" {
		if !strings.HasPrefix(tag, `"`) {
			tag = `"` + tag + `"`
		}
		e.etagQuoted = tag
		e.etagBrQuoted = strings.TrimSuffix(tag, `"`) + `-br"`
	}
	e.metaReady = true
}

func (e *cacheEntry) cost() int64 { return int64(len(e.id)+len(e.body)+len(e.br)) + entryOverhead }

func (e *cacheEntry) class() int {
	if e.missing {
		return 1
	}
	return 0
}

func newObjectCache(limit, missLimit, objectMax int64, fills int, fresh time.Duration) *objectCache {
	return &objectCache{
		max: objectMax, fresh: fresh, now: time.Now,
		index:    map[string]*list.Element{},
		lists:    [2]*list.List{list.New(), list.New()},
		limits:   [2]int64{limit, missLimit},
		pending:  map[string]bool{},
		ahead:    map[string]bool{},
		encoders: make(chan struct{}, max(1, runtime.GOMAXPROCS(0)/2)),
		fills:    make(chan struct{}, fills),
	}
}

func (c *objectCache) get(id string) *cacheEntry {
	c.mu.RLock()
	el, ok := c.index[id]
	if !ok {
		c.mu.RUnlock()
		return nil
	}
	e := el.Value.(*cacheEntry)
	if el == c.lists[e.class()].Front() {
		c.mu.RUnlock()
		return e
	}
	c.mu.RUnlock()

	c.mu.Lock()
	el, ok = c.index[id]
	if !ok {
		c.mu.Unlock()
		return nil
	}
	e = el.Value.(*cacheEntry)
	c.lists[e.class()].MoveToFront(el)
	c.mu.Unlock()
	return e
}

func (c *objectCache) put(e *cacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.putLocked(e)
}

// swap stores e only while old is still the entry for its id, so a late writer
// never replaces a newer answer.
func (c *objectCache) swap(old, e *cacheEntry) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.index[e.id]; !ok || el.Value.(*cacheEntry) != old {
		return false
	}
	c.putLocked(e)
	return true
}

// land attaches an encoding to the entry for e's id.
func (c *objectCache) land(e *cacheEntry, br []byte) {
	c.amend(e, func(d *cacheEntry) bool {
		if d.tried {
			return false
		}
		d.br, d.tried = br, true
		return true
	})
}

// settle records where the page in e's bytes takes the event tag, so it is read
// for that once per version.
func (c *objectCache) settle(e *cacheEntry, at int64) {
	c.amend(e, func(d *cacheEntry) bool {
		if d.placed {
			return false
		}
		d.at, d.placed = at, true
		return true
	})
}

// amend stores a changed copy of the entry for e's id while that entry still
// holds e's bytes, however often it was revalidated meanwhile.
func (c *objectCache) amend(e *cacheEntry, change func(*cacheEntry) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.index[e.id]
	if !ok {
		return
	}
	cur := el.Value.(*cacheEntry)
	if cur.missing || !sameVersion(cur.info, e.info) || !sameBytes(cur.body, e.body) {
		return
	}
	done := *cur
	if change(&done) {
		c.putLocked(&done)
	}
}

func sameVersion(a, b objectInfo) bool {
	return a.etag == b.etag && a.size == b.size && a.modTime.Equal(b.modTime)
}

// sameBytes reports whether a and b are one held body, not equal contents.
func sameBytes(a, b []byte) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

func (c *objectCache) putLocked(e *cacheEntry) {
	e.initMeta()
	if el, ok := c.index[e.id]; ok {
		old := el.Value.(*cacheEntry)
		c.lists[old.class()].Remove(el)
		c.bytes[old.class()] -= old.cost()
	}
	k := e.class()
	c.index[e.id] = c.lists[k].PushFront(e)
	c.bytes[k] += e.cost()
	for c.bytes[k] > c.limits[k] {
		el := c.lists[k].Back()
		old := el.Value.(*cacheEntry)
		c.lists[k].Remove(el)
		delete(c.index, old.id)
		c.bytes[k] -= old.cost()
	}
}

// encode brotli-encodes e's body in the background when a slot is free, and
// lands the result on whatever entry still holds those bytes. A request never
// waits on it: the object is sent as it is until its twin exists.
func (c *objectCache) encode(e *cacheEntry, key string) {
	if e.tried || e.body == nil {
		return
	}
	if len(e.body) < 1024 || !compressible(key) {
		c.land(e, nil)
		return
	}
	c.mu.Lock()
	if c.pending[e.id] {
		c.mu.Unlock()
		return
	}
	select {
	case c.encoders <- struct{}{}:
	default:
		c.mu.Unlock()
		return
	}
	c.pending[e.id] = true
	c.mu.Unlock()

	go func() {
		defer func() { <-c.encoders }()
		br := brotliOf(e.body)
		c.mu.Lock()
		delete(c.pending, e.id)
		c.mu.Unlock()
		c.land(e, br)
	}()
}

// cachedStore is an objectStore answered from an objectCache where it can. s3FS
// and the handler do not change for it.
type cachedStore struct {
	objectStore
	bucket string
	cache  *objectCache
}

func (s *cachedStore) stat(ctx context.Context, key string) (objectInfo, error) {
	e, err := s.entry(ctx, key)
	if err != nil {
		return objectInfo{}, err
	}
	return e.info, nil
}

func (s *cachedStore) open(ctx context.Context, key, etag string) (readSeekCloser, error) {
	e, err := s.entry(ctx, key)
	if err != nil {
		return nil, err
	}
	if e.body == nil {
		return s.objectStore.open(ctx, key, etag)
	}
	if !e.tried {
		s.cache.encode(e, key)
	}
	cb := &cachedBody{e: e, cache: s.cache}
	cb.Reader.Reset(e.body)
	return cb, nil
}

// openFile resolves stat and body in one cache lookup. On a warm in-memory hit
// it allocates zero context timers and returns cachedBody directly as an
// http.File.
func (s *cachedStore) openFile(ctx context.Context, key string) (http.File, error) {
	e, err := s.entry(ctx, key)
	if err != nil {
		return nil, err
	}
	if e.body != nil {
		if !e.tried {
			s.cache.encode(e, key)
		}
		cb := &cachedBody{e: e, cache: s.cache}
		cb.Reader.Reset(e.body)
		return cb, nil
	}
	octx, ocancel := context.WithTimeout(ctx, objectServeTimeout)
	rc, err := s.objectStore.open(octx, key, "")
	if err != nil {
		ocancel()
		return nil, err
	}
	return &s3File{rc: rc, info: e.info, cancel: ocancel}, nil
}

// Refresh a hot SPA shell in the last quarter of its freshness window.
// Limit speculative work across sites and join the normal per-key flight.
func (s *cachedStore) refreshIndex(e *cacheEntry, key string) {
	c := s.cache
	c.mu.Lock()
	el := c.index[e.id]
	if len(c.ahead) >= 4 || c.ahead[e.id] || el == nil || el.Value != e || e.prefetched {
		c.mu.Unlock()
		return
	}
	marked := *e
	marked.prefetched = true
	el.Value = &marked
	c.ahead[e.id] = true
	c.mu.Unlock()
	go func() {
		defer func() {
			c.mu.Lock()
			delete(c.ahead, e.id)
			c.mu.Unlock()
		}()
		_, _, _ = c.flight.Do(e.id, func() (any, error) {
			if cur := c.get(e.id); cur != nil && cur.checked.After(e.checked) {
				return cur, nil
			}
			return s.refresh(e.id, key, e)
		})
	}()
}

// entry is key's current entry: from memory when it was checked within fresh,
// otherwise from the store, asked once per key however many requests wait.
func (s *cachedStore) entry(ctx context.Context, key string) (*cacheEntry, error) {
	id := s.bucket + "/" + key
	e := s.cache.get(id)
	now := s.cache.now()
	if e == nil || now.Sub(e.checked) >= s.cache.fresh {
		old := e
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("%w: %w", errObjectStoreUnavailable, ctx.Err())
		case r := <-s.cache.flight.DoChan(id, func() (any, error) { return s.refresh(id, key, old) }):
			switch {
			case r.Err == nil:
				e = r.Val.(*cacheEntry)
			case old == nil || !errors.Is(r.Err, errObjectStoreUnavailable):
				return nil, r.Err
			default:
				// The store could not answer and the last answer is held: the
				// site keeps serving through the outage, and the store is asked
				// again once per fresh rather than once per request.
				held := *old
				held.checked = s.cache.now()
				held.prefetched = false
				s.cache.swap(old, &held)
				e = &held
			}
		}
	} else if !e.prefetched && e.body != nil && now.Sub(e.checked) >= s.cache.fresh*3/4 && path.Base(key) == "index.html" && ctx.Err() == nil {
		s.refreshIndex(e, key)
	}
	if e.missing {
		return nil, fs.ErrNotExist
	}
	return e, nil
}

// refresh asks the store about key. Absence is held; a store failure is not, so
// an outage is asked about again on the next request. The context is the
// refresh's own, because every request waiting on it shares the answer.
func (s *cachedStore) refresh(id, key string, old *cacheEntry) (*cacheEntry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), metadataTimeout)
	defer cancel()

	// The newest entry, not the one the first waiter saw: an encoding may have
	// landed since.
	if cur := s.cache.get(id); cur != nil {
		old = cur
	}
	now := s.cache.now()
	// Only shorten a warm HEAD. After five seconds without a successful
	// check, give a slow store the full budget to pick up a new release.
	probe := ctx
	if old != nil && old.body != nil && path.Base(key) == "index.html" && now.Sub(old.validated) < 5*time.Second {
		var stop context.CancelFunc
		probe, stop = context.WithTimeout(ctx, 200*time.Millisecond)
		defer stop()
	}
	info, err := s.objectStore.stat(probe, key)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		e := &cacheEntry{id: id, missing: true, checked: now}
		s.cache.put(e)
		return e, nil
	case err != nil:
		return nil, err
	}

	held := old != nil && !old.missing && (old.body != nil || info.size > s.cache.max)
	if held && sameVersion(old.info, info) {
		e := *old
		e.info, e.checked = info, now
		e.validated, e.prefetched = now, false
		s.cache.put(&e)
		return &e, nil
	}

	// The bytes are read when a fill slot is free. Without one, or when the read
	// fails (changed, gone or unreadable since the HEAD), the entry holds no
	// bytes: requests stream from the store until a refresh after fresh reads
	// them.
	e := &cacheEntry{id: id, info: info, checked: now, validated: now}
	if info.size <= s.cache.max {
		select {
		case s.cache.fills <- struct{}{}:
			e.body = s.read(ctx, key, info)
			<-s.cache.fills
		default:
		}
	}
	s.cache.put(e)
	return e, nil
}

// read returns the bytes of exactly the version the HEAD saw: the read carries
// its ETag as If-Match, so a store answering from an older copy fails the read
// instead of filing old bytes under the new version. nil when that, or the size,
// does not hold.
func (s *cachedStore) read(ctx context.Context, key string, info objectInfo) []byte {
	rc, err := s.objectStore.open(ctx, key, info.etag)
	if err != nil {
		return nil
	}
	defer rc.Close()
	body := make([]byte, info.size)
	if _, err := io.ReadFull(rc, body); err != nil {
		return nil
	}
	var more [1]byte
	if n, _ := io.ReadFull(rc, more[:]); n != 0 {
		return nil
	}
	return body
}

// brotliOf returns body brotli-encoded when that saves a tenth or more, else
// nil. The window is sized to the body, which is what bounds the encoder's
// memory to a small multiple of the input.
func brotliOf(body []byte) []byte {
	var buf bytes.Buffer
	w := brotli.NewWriterOptions(&buf, brotli.WriterOptions{
		Quality: brotliQuality,
		LGWin:   min(max(bits.Len(uint(len(body)-1)), 10), 24),
	})
	if _, err := w.Write(body); err != nil {
		return nil
	}
	if err := w.Close(); err != nil || buf.Len() > len(body)*9/10 {
		return nil
	}
	return buf.Bytes()
}

func compressible(key string) bool {
	t, _, _ := strings.Cut(mime.TypeByExtension(path.Ext(key)), ";")
	switch t = strings.TrimSpace(t); {
	case strings.HasPrefix(t, "text/"), strings.HasSuffix(t, "+json"), strings.HasSuffix(t, "+xml"):
		return true
	}
	switch t {
	case "application/javascript", "application/json", "application/xml", "application/wasm":
		return true
	}
	return false
}

// cachedBody is a held object's bytes as a stream and http.File, with what the
// cache keeps beside them: the encoded twin, precomputed HTTP metadata, and
// where the page takes the event tag.
type cachedBody struct {
	bytes.Reader
	e     *cacheEntry
	cache *objectCache
}

func (*cachedBody) Close() error               { return nil }
func (b *cachedBody) Stat() (fs.FileInfo, error) { return b.e.info, nil }
func (b *cachedBody) Readdir(int) ([]fs.FileInfo, error) {
	return nil, &os.PathError{Op: "readdir", Path: b.e.info.key, Err: os.ErrInvalid}
}
func (b *cachedBody) brotli() []byte           { return b.e.br }
func (b *cachedBody) placement() (int64, bool) { return b.e.at, b.e.placed }
func (b *cachedBody) place(at int64)           { b.cache.settle(b.e, at) }
func (b *cachedBody) cachedEntry() *cacheEntry { return b.e }
