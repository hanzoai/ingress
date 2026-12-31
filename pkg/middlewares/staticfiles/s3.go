package staticfiles

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
)

const (
	// metadataTimeout bounds a single object-store metadata call (stat, list).
	metadataTimeout = 10 * time.Second
	// objectServeTimeout bounds the lifetime of one streamed object read.
	objectServeTimeout = 5 * time.Minute
)

// objectInfo is the metadata the file server needs about one object.
// It satisfies fs.FileInfo so it flows through the existing handler unchanged,
// and exposes ETag and CacheControl so the handler can set a strong validator
// and honor explicit per-object Cache-Control metadata.
type objectInfo struct {
	key          string
	size         int64
	modTime      time.Time
	etag         string
	cacheControl string
	isDir        bool
}

func (i objectInfo) Name() string { return path.Base(i.key) }
func (i objectInfo) Size() int64  { return i.size }
func (i objectInfo) Mode() fs.FileMode {
	if i.isDir {
		return fs.ModeDir | 0o555
	}
	return 0o444
}
func (i objectInfo) ModTime() time.Time   { return i.modTime }
func (i objectInfo) IsDir() bool          { return i.isDir }
func (i objectInfo) Sys() any             { return nil }
func (i objectInfo) ETag() string         { return i.etag }
func (i objectInfo) CacheControl() string { return i.cacheControl }

// etagger is implemented by fs.FileInfo values that carry a strong validator.
// Local os.FileInfo does not implement it, so the ETag header is set only for
// the object-store origin.
type etagger interface{ ETag() string }

// cacheController is implemented by fs.FileInfo values that carry an explicit
// Cache-Control directive from the object store. Local os.FileInfo does not
// implement it.
type cacheController interface{ CacheControl() string }

// readSeekCloser is the streaming, seekable body of one object. The object
// store's implementation reads ranges lazily so memory stays bounded — the
// whole object is never buffered.
type readSeekCloser interface {
	io.Reader
	io.Seeker
	io.Closer
}

// objectStore is the minimal object-store surface the S3 file system needs.
// It is bucket-scoped. Splitting it from the http.FileSystem keeps the transport
// (real S3 vs. a test double) orthogonal to the serving logic.
type objectStore interface {
	// stat returns object metadata, or fs.ErrNotExist when the key is absent.
	stat(ctx context.Context, key string) (objectInfo, error)
	// open returns a bounded, seekable stream for the object. A non-empty etag
	// is the version the read must return (If-Match); any other fails it.
	open(ctx context.Context, key, etag string) (readSeekCloser, error)
	// list returns the immediate children of a prefix (one directory level).
	list(ctx context.Context, prefix string) ([]objectInfo, error)
}

// s3FS is an http.FileSystem backed by an object store under a fixed prefix.
type s3FS struct {
	store  objectStore
	prefix string
}

// parseObjectRoot parses an "s3://bucket/prefix" root into its parts.
func parseObjectRoot(root string) (bucket, prefix string, ok bool) {
	u, err := url.Parse(root)
	if err != nil || u.Scheme != "s3" || u.Host == "" {
		return "", "", false
	}
	return u.Host, strings.Trim(u.Path, "/"), true
}

// cleanRel collapses ".", ".." and duplicate slashes against an absolute root.
// path.Clean on an absolute path can never escape above "/", so the result is
// always safe to join under the middleware's prefix — a request can never read
// outside its own site.
func cleanRel(name string) string {
	s := name
	if len(s) > 0 && s[0] == '/' {
		s = s[1:]
	}
	if s == "" {
		return ""
	}
	if isCleanRelPath(s) {
		return s
	}
	if strings.IndexByte(s, '\\') >= 0 {
		s = strings.ReplaceAll(s, "\\", "/")
	}
	return strings.TrimPrefix(path.Clean("/"+s), "/")
}

// isCleanRelPath reports whether a leading-slash-trimmed path is already
// canonical (no empty segments, no "." or ".." segments, no trailing slash,
// no backslashes or NUL bytes).
func isCleanRelPath(s string) bool {
	if s[len(s)-1] == '/' {
		return false
	}
	segStart := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '/' {
			seg := s[segStart:i]
			if len(seg) == 0 || seg == "." || seg == ".." {
				return false
			}
			segStart = i + 1
		} else if s[i] == '\\' || s[i] == 0 {
			return false
		}
	}
	return true
}

// keyFor maps a request path to an object key inside the configured prefix.
func (s *s3FS) keyFor(name string) string {
	rel := cleanRel(name)
	switch {
	case s.prefix == "":
		return rel
	case rel == "":
		return s.prefix
	default:
		return s.prefix + "/" + rel
	}
}

// Open implements http.FileSystem with a background context.
func (s *s3FS) Open(name string) (http.File, error) {
	return s.openCtx(context.Background(), name)
}

// fileOpener is optionally implemented by objectStores (such as cachedStore)
// that can resolve metadata and body in a single lookup.
type fileOpener interface {
	openFile(ctx context.Context, key string) (http.File, error)
}

// openCtx resolves a path bound to ctx, so a client disconnect cancels the
// object-store reads. Directories (root and any trailing-slash path) resolve to
// a lazily-listed directory; everything else resolves to an object, or
// fs.ErrNotExist so the handler can apply its SPA / 404 policy.
func (s *s3FS) openCtx(ctx context.Context, name string) (http.File, error) {
	if name == "" {
		name = "/"
	}
	if strings.IndexByte(name, 0) >= 0 {
		return nil, mapOpenErr(name, fs.ErrNotExist)
	}

	key := s.keyFor(name)

	if name == "/" || name[len(name)-1] == '/' {
		return &s3Dir{store: s.store, key: key}, nil
	}

	if fo, ok := s.store.(fileOpener); ok {
		f, err := fo.openFile(ctx, key)
		if err != nil {
			return nil, mapOpenErr(name, err)
		}
		return f, nil
	}

	sctx, cancel := context.WithTimeout(ctx, metadataTimeout)
	info, err := s.store.stat(sctx, key)
	cancel()
	if err != nil {
		return nil, mapOpenErr(name, err)
	}

	// The stream lives until Close; its context is a child of the request's,
	// with an objectServeTimeout backstop, and is cancelled in Close — so a
	// disconnected or slow client frees the upstream connection promptly.
	octx, ocancel := context.WithTimeout(ctx, objectServeTimeout)
	rc, err := s.store.open(octx, key, "")
	if err != nil {
		ocancel()
		return nil, mapOpenErr(name, err)
	}
	return &s3File{rc: rc, info: info, cancel: ocancel}, nil
}

// mapOpenErr normalizes a not-found into os.ErrNotExist (so os.IsNotExist drives
// the handler's SPA / 404 policy) and passes every other error through so the
// handler can tell access-denied from an object-store outage.
func mapOpenErr(name string, err error) error {
	if errors.Is(err, fs.ErrNotExist) {
		return &os.PathError{Op: "open", Path: name, Err: os.ErrNotExist}
	}
	return err
}

// s3File is one object exposed as an http.File. Read/Seek delegate to the
// store's bounded stream, so http.ServeContent (which seeks to size, then
// streams) never buffers the whole object.
type s3File struct {
	rc     readSeekCloser
	info   objectInfo
	cancel context.CancelFunc
}

func (f *s3File) Read(p []byte) (int, error)                { return f.rc.Read(p) }
func (f *s3File) Seek(off int64, whence int) (int64, error) { return f.rc.Seek(off, whence) }
func (f *s3File) Stat() (fs.FileInfo, error)                { return f.info, nil }
func (f *s3File) Readdir(int) ([]fs.FileInfo, error) {
	return nil, &os.PathError{Op: "readdir", Path: f.info.key, Err: os.ErrInvalid}
}
func (f *s3File) Close() error {
	if f.cancel != nil {
		f.cancel()
	}
	return f.rc.Close()
}

// brotli is the object's encoded twin when the cache holds one.
func (f *s3File) brotli() []byte {
	if e, ok := f.rc.(encoded); ok {
		return e.brotli()
	}
	return nil
}

// placement and place reach the cache's record of where the page takes the
// event tag; a streamed object has none.
func (f *s3File) placement() (int64, bool) {
	if p, ok := f.rc.(placed); ok {
		return p.placement()
	}
	return 0, false
}

func (f *s3File) place(at int64) {
	if p, ok := f.rc.(placed); ok {
		p.place(at)
	}
}

// s3Dir is a directory (prefix) exposed as an http.File. Only Stat and Readdir
// are meaningful; Read/Seek exist to satisfy http.File and are never reached
// because the handler branches on IsDir first.
type s3Dir struct {
	store objectStore
	key   string
}

func (d *s3Dir) Read([]byte) (int, error) {
	return 0, &os.PathError{Op: "read", Path: d.key, Err: os.ErrInvalid}
}
func (d *s3Dir) Seek(int64, int) (int64, error) {
	return 0, &os.PathError{Op: "seek", Path: d.key, Err: os.ErrInvalid}
}
func (d *s3Dir) Close() error { return nil }
func (d *s3Dir) Stat() (fs.FileInfo, error) {
	return objectInfo{key: d.key, isDir: true}, nil
}
func (d *s3Dir) Readdir(int) ([]fs.FileInfo, error) {
	prefix := d.key
	if prefix != "" {
		prefix += "/"
	}
	ctx, cancel := context.WithTimeout(context.Background(), metadataTimeout)
	defer cancel()
	infos, err := d.store.list(ctx, prefix)
	if err != nil {
		return nil, err
	}
	out := make([]fs.FileInfo, 0, len(infos))
	for _, i := range infos {
		out = append(out, i)
	}
	return out, nil
}

// prefixChecker is optionally implemented by objectStores that can check
// whether any object exists under a prefix in a single 1-key list call.
type prefixChecker interface {
	hasPrefix(ctx context.Context, prefix string) (bool, error)
}

// errObjectStoreUnavailable marks an object-store transport/availability
// failure (down, timeout, 5xx) so the handler answers 502 rather than
// mislabeling an outage as an authorization failure.
var errObjectStoreUnavailable = errors.New("object store unavailable")

// newObjectFS builds an object-store file system for an "s3://bucket/prefix"
// root. The object store (endpoint, credentials) is defined ONLY by the
// ingress environment — one shared store for the whole fleet — so a Middleware
// CR can neither point the ingress credential at another host nor leak a secret
// into the dynamic configuration plane. It fails closed: an empty prefix (which
// would expose the whole shared bucket), a missing endpoint, or missing
// credentials all refuse the build.
func newObjectFS(root string) (*s3FS, error) {
	bucket, prefix, ok := parseObjectRoot(root)
	if !ok {
		return nil, fmt.Errorf("invalid s3 root %q (want s3://bucket/prefix)", root)
	}
	if prefix == "" {
		return nil, fmt.Errorf("s3 root %q needs a non-empty prefix (s3://bucket/prefix); serving a whole bucket would expose every other site", root)
	}

	raw, err := newRawBucketStore(bucket, root)
	if err != nil {
		return nil, err
	}
	store := &cachedStore{objectStore: raw, bucket: bucket, cache: objects}
	return &s3FS{store: store, prefix: prefix}, nil
}

// newRawBucketStore builds the failover-backed objectStore for bucket from the
// ingress environment (S3_ZAP_ENDPOINT / S3_ZAP_ADDR / S3_ENDPOINT,
// AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY), dialing Pure-PQ mTLS 1.3 ZAP
// (:18901) exclusively with zero HTTP fallback.
func newRawBucketStore(bucket, root string) (objectStore, error) {
	endpoint := firstNonEmptyEnv("S3_ZAP_ENDPOINT", "S3_ZAP_ADDR", "S3_ENDPOINT")
	if endpoint == "" {
		return nil, fmt.Errorf("s3 root %q needs S3_ENDPOINT (or S3_ZAP_ENDPOINT) in the ingress environment", root)
	}

	accessKey := os.Getenv("AWS_ACCESS_KEY_ID")
	secretKey := os.Getenv("AWS_SECRET_ACCESS_KEY")
	if accessKey == "" || secretKey == "" {
		return nil, fmt.Errorf("s3 root %q needs credentials in AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY", root)
	}

	// S3_ENDPOINT is one endpoint or a comma-separated list of equivalent
	// ones; reads fail over across the list over Pure-PQ ZAP (:18901).
	var members []objectStore
	for _, raw := range strings.Split(endpoint, ",") {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		target, err := parseS3ZAPEndpoint(raw)
		if err != nil {
			return nil, fmt.Errorf("s3 root %q: %w", root, err)
		}
		client, err := zapS3ClientFor(target, accessKey, secretKey)
		if err != nil {
			return nil, fmt.Errorf("s3 zap client: %w", err)
		}
		members = append(members, &zapS3Store{client: client, bucket: bucket})
	}
	if len(members) == 0 {
		return nil, fmt.Errorf("s3 root %q: S3_ENDPOINT lists no endpoint", root)
	}
	return newFailoverStore(members), nil
}

// storeConns bounds how many concurrent cache fills run at once against S3.
const storeConns = 64
