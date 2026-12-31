package staticfiles

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"hanzo.ai/ingress/pkg/config/dynamic"
)

// mapStore is an in-memory objectStore for hermetic tests. It exercises the real
// s3FS and the real handler; only the transport is a double.
type mapStore struct {
	objects      map[string][]byte
	cacheControl map[string]string
	mod          time.Time
}

func newMapStore(objs map[string][]byte) *mapStore {
	return &mapStore{objects: objs, mod: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}

func etagOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:16])
}

func (m *mapStore) stat(_ context.Context, key string) (objectInfo, error) {
	b, ok := m.objects[key]
	if !ok {
		return objectInfo{}, fs.ErrNotExist
	}
	return objectInfo{
		key:          key,
		size:         int64(len(b)),
		modTime:      m.mod,
		etag:         etagOf(b),
		cacheControl: m.cacheControl[key],
	}, nil
}

func (m *mapStore) open(_ context.Context, key, _ string) (readSeekCloser, error) {
	b, ok := m.objects[key]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return nopSeekCloser{bytes.NewReader(b)}, nil
}

func (m *mapStore) list(_ context.Context, prefix string) ([]objectInfo, error) {
	seen := map[string]bool{}
	var out []objectInfo
	for k, b := range m.objects {
		if !strings.HasPrefix(k, prefix) {
			continue
		}
		rest := strings.TrimPrefix(k, prefix)
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			dir := prefix + rest[:i]
			if !seen[dir] {
				seen[dir] = true
				out = append(out, objectInfo{key: dir, isDir: true, modTime: m.mod})
			}
			continue
		}
		out = append(out, objectInfo{key: k, size: int64(len(b)), modTime: m.mod, etag: etagOf(b)})
	}
	return out, nil
}

type nopSeekCloser struct{ *bytes.Reader }

func (nopSeekCloser) Close() error { return nil }

// s3Handler builds the real middleware over the injected store, applying the
// same defaults as New so tests track production behavior.
func s3Handler(store objectStore, prefix string, cfg dynamic.StaticFiles) *staticFiles {
	indexFiles := cfg.IndexFiles
	if len(indexFiles) == 0 {
		indexFiles = []string{"index.html", "index.htm"}
	}
	spaIndex := cfg.SPAIndex
	if spaIndex == "" {
		spaIndex = "index.html"
	}
	event, eventSum := eventOf(cfg.Tag)
	return &staticFiles{
		root:             &s3FS{store: store, prefix: prefix},
		enableDirListing: cfg.EnableDirectoryListing,
		indexFiles:       indexFiles,
		spaMode:          cfg.SPAMode,
		spaIndex:         spaIndex,
		errorPage404:     cfg.ErrorPage404,
		event:            event,
		eventSum:         eventSum,
		cacheControl:     cfg.CacheControl,
		cacheTag:         siteTag(prefix),
		name:             "test",
		next:             http.NotFoundHandler(),
	}
}

func TestS3IndexServedAtRoot(t *testing.T) {
	store := newMapStore(map[string][]byte{
		"cd/index.html": []byte("<!doctype html><title>cd</title>"),
	})
	srv := httptest.NewServer(s3Handler(store, "cd", dynamic.StaticFiles{}))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("root: want 200, got %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), "<title>cd</title>") {
		t.Fatalf("root did not resolve to index.html, got %q", body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("root content-type = %q, want text/html", ct)
	}
}

func TestS3AssetContentTypeAndValidators(t *testing.T) {
	js := []byte("export const x = 1;\n")
	store := newMapStore(map[string][]byte{
		"cd/assets/app.js": js,
	})
	srv := httptest.NewServer(s3Handler(store, "cd", dynamic.StaticFiles{}))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("asset: want 200, got %d", resp.StatusCode)
	}
	if !bytes.Equal(body, js) {
		t.Fatalf("asset body mismatch: got %q", body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Fatalf("asset content-type = %q, want javascript (derived from extension)", ct)
	}
	if resp.Header.Get("Cache-Control") == "" {
		t.Fatal("asset missing Cache-Control")
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("asset missing nosniff, got %q", resp.Header.Get("X-Content-Type-Options"))
	}
	wantETag := `"` + etagOf(js) + `"`
	if got := resp.Header.Get("ETag"); got != wantETag {
		t.Fatalf("asset ETag = %q, want %q", got, wantETag)
	}
}

func TestS3ConditionalRequestNotModified(t *testing.T) {
	js := []byte("console.log('hi')\n")
	store := newMapStore(map[string][]byte{"cd/a.js": js})
	srv := httptest.NewServer(s3Handler(store, "cd", dynamic.StaticFiles{}))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/a.js", nil)
	req.Header.Set("If-None-Match", `"`+etagOf(js)+`"`)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("If-None-Match: want 304, got %d", resp.StatusCode)
	}
}

func TestS3SPAFallback(t *testing.T) {
	index := []byte("<!doctype html><div id=app></div>")
	store := newMapStore(map[string][]byte{"cd/index.html": index})
	srv := httptest.NewServer(s3Handler(store, "cd", dynamic.StaticFiles{SPAMode: true}))
	defer srv.Close()

	// A deep client route with no backing object must serve index.html (200),
	// not 404 — that is the whole point of SPA mode.
	resp, err := srv.Client().Get(srv.URL + "/applications/deploy/123")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("spa deep route: want 200, got %d", resp.StatusCode)
	}
	if !bytes.Equal(body, index) {
		t.Fatalf("spa deep route did not serve index.html, got %q", body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("spa fallback content-type = %q", ct)
	}
}

func TestS3MissingAssetNonSPA404(t *testing.T) {
	store := newMapStore(map[string][]byte{"cd/index.html": []byte("x")})
	srv := httptest.NewServer(s3Handler(store, "cd", dynamic.StaticFiles{})) // non-spa, no error page
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/missing.js")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("missing asset non-spa: want 404, got %d", resp.StatusCode)
	}
}

func TestS3ErrorPage(t *testing.T) {
	store := newMapStore(map[string][]byte{
		"cd/index.html": []byte("home"),
		"cd/404.html":   []byte("custom not found"),
	})
	srv := httptest.NewServer(s3Handler(store, "cd", dynamic.StaticFiles{ErrorPage404: "404.html"}))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/does/not/exist")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "custom not found") {
		t.Fatalf("error page: want 404 with the page, got %d %q", resp.StatusCode, body)
	}
}

func TestS3RangeRequestStreams(t *testing.T) {
	// A body large enough that a Range read is a genuine partial fetch.
	payload := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	store := newMapStore(map[string][]byte{"cd/big.bin": payload})
	srv := httptest.NewServer(s3Handler(store, "cd", dynamic.StaticFiles{}))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/big.bin", nil)
	req.Header.Set("Range", "bytes=100-199")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusPartialContent {
		t.Fatalf("range: want 206, got %d", resp.StatusCode)
	}
	if len(body) != 100 {
		t.Fatalf("range length = %d, want 100", len(body))
	}
	if !bytes.Equal(body, payload[100:200]) {
		t.Fatal("range bytes mismatch")
	}
}

func TestS3CacheControlByExtension(t *testing.T) {
	store := newMapStore(map[string][]byte{"cd/app.js": []byte("x")})
	cfg := dynamic.StaticFiles{CacheControl: map[string]string{".js": "max-age=31536000, immutable"}}
	srv := httptest.NewServer(s3Handler(store, "cd", cfg))
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL + "/app.js")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("Cache-Control"); got != "max-age=31536000, immutable" {
		t.Fatalf("Cache-Control = %q", got)
	}
}

// TestS3PrefixIsolationTraversal proves a request can never read outside its own
// site prefix, even with ../ escapes. Uses a raw recorder so no client/server
// path-cleaning masks the check.
func TestS3PrefixIsolationTraversal(t *testing.T) {
	store := newMapStore(map[string][]byte{
		"cd/index.html":     []byte("cd home"),
		"other/secret.html": []byte("SECRET"), // a different site's prefix
		"secret.txt":        []byte("ROOT SECRET"),
	})
	h := s3Handler(store, "cd", dynamic.StaticFiles{})

	for _, target := range []string{
		"/../other/secret.html",
		"/../../other/secret.html",
		"/../secret.txt",
		"/a/../../secret.txt",
		"/%2e%2e/other/secret.html",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://x"+target, nil)
		h.ServeHTTP(rec, req)
		body := rec.Body.String()
		if strings.Contains(body, "SECRET") || strings.Contains(body, "ROOT SECRET") {
			t.Fatalf("traversal %q leaked cross-prefix content: %q (status %d)", target, body, rec.Code)
		}
	}
}

// TestKeyForNeverEscapesPrefix is the deterministic unit-level proof of the
// traversal defense.
func TestKeyForNeverEscapesPrefix(t *testing.T) {
	s := &s3FS{prefix: "cd"}
	cases := map[string]string{
		"/index.html":       "cd/index.html",
		"/assets/app.js":    "cd/assets/app.js",
		"/../secret":        "cd/secret",
		"/../../etc/passwd": "cd/etc/passwd",
		"/a/../../b":        "cd/b",
		"/./x":              "cd/x",
		"//x":               "cd/x",
		"/":                 "cd",
	}
	for in, want := range cases {
		if got := s.keyFor(in); got != want {
			t.Errorf("keyFor(%q) = %q, want %q", in, got, want)
		}
		if got := s.keyFor(in); !strings.HasPrefix(got, "cd") {
			t.Errorf("keyFor(%q) = %q escaped prefix", in, got)
		}
	}
}

func TestParseObjectRoot(t *testing.T) {
	cases := []struct {
		root   string
		bucket string
		prefix string
		ok     bool
	}{
		{"s3://cdn/cd", "cdn", "cd", true},
		{"s3://cdn/cd/", "cdn", "cd", true},
		{"s3://cdn/sites/cd/", "cdn", "sites/cd", true},
		{"s3://cdn", "cdn", "", true},
		{"s3://cdn/", "cdn", "", true},
		{"/var/www", "", "", false},
		{".", "", "", false},
		{"s3://", "", "", false},
		{"http://cdn/cd", "", "", false},
	}
	for _, c := range cases {
		b, p, ok := parseObjectRoot(c.root)
		if ok != c.ok || b != c.bucket || p != c.prefix {
			t.Errorf("parseObjectRoot(%q) = (%q,%q,%v), want (%q,%q,%v)", c.root, b, p, ok, c.bucket, c.prefix, c.ok)
		}
	}
}

// TestNewObjectFSFailsClosed proves the middleware refuses to build an S3 origin
// that would be unsafe or misconfigured: an empty prefix (whole-bucket exposure),
// a missing endpoint, or missing credentials all fail closed. Endpoint, region
// and credentials come only from the environment — never from the resource.
func TestNewObjectFSFailsClosed(t *testing.T) {
	t.Setenv("S3_ENDPOINT", "s3.local:9000")
	t.Setenv("AWS_ACCESS_KEY_ID", "ak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sk")

	// Empty prefix -> reject (would let a site read the whole shared bucket).
	for _, root := range []string{"s3://cdn", "s3://cdn/"} {
		if _, err := newObjectFS(root); err == nil {
			t.Fatalf("expected error for empty-prefix root %q", root)
		}
	}

	// Missing endpoint.
	t.Setenv("S3_ENDPOINT", "")
	if _, err := newObjectFS("s3://cdn/cd"); err == nil {
		t.Fatal("expected error with no S3_ENDPOINT")
	}

	// Missing credentials.
	t.Setenv("S3_ENDPOINT", "zap+pq://s3.local:18901")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	if _, err := newObjectFS("s3://cdn/cd"); err == nil {
		t.Fatal("expected error with no credentials")
	}

	// Plaintext HTTP endpoint refused fail-closed.
	t.Setenv("S3_ENDPOINT", "http://s3-ha:9005")
	t.Setenv("AWS_ACCESS_KEY_ID", "ak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sk")
	if _, err := newObjectFS("s3://cdn/cd"); err == nil {
		t.Fatal("expected error for http:// endpoint")
	}

	// Endpoint + credentials + non-empty prefix -> builds for canonical zap:// and cutover aliases.
	for _, ep := range []string{"zap://s3.zt", "zap://s3.zt:18901", "zap+pq://s3.local:18901", "zap+native+pq://s3.local:18901"} {
		t.Setenv("S3_ENDPOINT", ep)
		if _, err := newObjectFS("s3://cdn/cd"); err != nil {
			t.Fatalf("expected success for %s, got %v", ep, err)
		}
	}
}

// ctxStore is a fake objectStore driven by injected functions, used to observe
// the context threaded into a read and to force specific store errors.
type ctxStore struct {
	statFn func(context.Context, string) (objectInfo, error)
	openFn func(context.Context, string) (readSeekCloser, error)
	listFn func(context.Context, string) ([]objectInfo, error)
}

func (c *ctxStore) stat(ctx context.Context, k string) (objectInfo, error) { return c.statFn(ctx, k) }
func (c *ctxStore) open(ctx context.Context, k, _ string) (readSeekCloser, error) {
	return c.openFn(ctx, k)
}
func (c *ctxStore) list(ctx context.Context, k string) ([]objectInfo, error) { return c.listFn(ctx, k) }

// TestOpenCtxBindsToRequestContext proves the object read is bound to the caller's
// context, so a client disconnect cancels the upstream read (frees the conn).
func TestOpenCtxBindsToRequestContext(t *testing.T) {
	var captured context.Context
	store := &ctxStore{
		statFn: func(_ context.Context, k string) (objectInfo, error) { return objectInfo{key: k, size: 1}, nil },
		openFn: func(ctx context.Context, _ string) (readSeekCloser, error) {
			captured = ctx
			return nopSeekCloser{bytes.NewReader([]byte("x"))}, nil
		},
	}
	fsys := &s3FS{store: store, prefix: "cd"}

	parent, cancel := context.WithCancel(context.Background())
	f, err := fsys.openCtx(parent, "/a.js")
	if err != nil {
		t.Fatal(err)
	}
	if captured == nil {
		t.Fatal("read context not captured")
	}
	if captured.Err() != nil {
		t.Fatal("read context already cancelled before parent")
	}
	cancel() // simulate client disconnect
	if captured.Err() == nil {
		t.Fatal("cancelling the request context did not cancel the object read")
	}
	f.Close()
}

// TestS3ErrorMapping proves an object-store outage is a 502 (availability), a
// genuine access-denied is a 403 (authorization), and a missing object is a 404.
func TestS3ErrorMapping(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want int
	}{
		{"outage", fmt.Errorf("%w: dial tcp: connection refused", errObjectStoreUnavailable), http.StatusBadGateway},
		{"accessDenied", fs.ErrPermission, http.StatusForbidden},
		{"missing", fs.ErrNotExist, http.StatusNotFound},
	}
	for _, c := range cases {
		store := &ctxStore{
			statFn: func(context.Context, string) (objectInfo, error) { return objectInfo{}, c.err },
			openFn: func(context.Context, string) (readSeekCloser, error) { return nil, c.err },
			listFn: func(context.Context, string) ([]objectInfo, error) { return nil, c.err },
		}
		srv := httptest.NewServer(s3Handler(store, "cd", dynamic.StaticFiles{}))
		resp, err := srv.Client().Get(srv.URL + "/whatever.js")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		srv.Close()
		if resp.StatusCode != c.want {
			t.Fatalf("%s: got %d, want %d", c.name, resp.StatusCode, c.want)
		}
	}
}

// TestS3SPAAssetMiss404 proves SPA fallback is gated: a missing hashed asset is a
// visible 404, while an extensionless client route still falls back to the shell.
func TestS3SPAAssetMiss404(t *testing.T) {
	store := newMapStore(map[string][]byte{"cd/index.html": []byte("<div id=app></div>")})
	srv := httptest.NewServer(s3Handler(store, "cd", dynamic.StaticFiles{SPAMode: true}))
	defer srv.Close()

	for _, asset := range []string{"/assets/app.deadbeef.js", "/styles.abc.css", "/img/logo.png", "/app.wasm"} {
		resp, err := srv.Client().Get(srv.URL + asset)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("missing asset %s in spa: want 404, got %d", asset, resp.StatusCode)
		}
	}

	resp, _ := srv.Client().Get(srv.URL + "/applications/deploy/xyz")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "id=app") {
		t.Fatalf("client route: want 200 shell, got %d %q", resp.StatusCode, body)
	}
}

// TestS3CacheControlDefaults proves the SPA shell is revalidated by browsers
// and held a minute at most by a shared cache, while other assets keep the
// long default.
func TestS3CacheControlDefaults(t *testing.T) {
	store := newMapStore(map[string][]byte{
		"cd/index.html": []byte("<html></html>"),
		"cd/app.js":     []byte("x"),
	})
	srv := httptest.NewServer(s3Handler(store, "cd", dynamic.StaticFiles{}))
	defer srv.Close()

	// index.html served directly (not via the root redirect).
	resp, _ := srv.Client().Get(srv.URL + "/index.html")
	resp.Body.Close()
	if got := resp.Header.Get("Cache-Control"); got != htmlCacheControl {
		t.Fatalf("index.html Cache-Control = %q, want %q", got, htmlCacheControl)
	}
	resp2, _ := srv.Client().Get(srv.URL + "/app.js")
	resp2.Body.Close()
	if got := resp2.Header.Get("Cache-Control"); got != "max-age=86400" {
		t.Fatalf("app.js Cache-Control = %q, want max-age=86400", got)
	}
}

// A page of a Sites plane root carries the tag cloud purges when the site
// publishes; an asset carries none, and neither does a root of any other shape.
func TestS3PageCarriesTheSiteTag(t *testing.T) {
	store := newMapStore(map[string][]byte{
		"hanzo/hanzo-ai/index.html":        []byte("<html></html>"),
		"hanzo/hanzo-ai/about.html":        []byte("<html>about</html>"),
		"hanzo/hanzo-ai/_next/static/a.js": []byte("x"),
		"hanzo/hanzo-ai/data.json":         []byte("{}"),
	})
	srv := httptest.NewServer(s3Handler(store, "hanzo/hanzo-ai", dynamic.StaticFiles{}))
	defer srv.Close()

	for path, want := range map[string]string{
		"/":                  "site-hanzo-hanzo-ai",
		"/about":             "site-hanzo-hanzo-ai",
		"/about.html":        "site-hanzo-hanzo-ai",
		"/_next/static/a.js": "",
		"/data.json":         "",
	} {
		resp, err := srv.Client().Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", path, resp.StatusCode)
		}
		if got := resp.Header.Get("Cache-Tag"); got != want {
			t.Errorf("%s: Cache-Tag = %q, want %q", path, got, want)
		}
	}

	for prefix, want := range map[string]string{
		"hanzo/hanzo-ai": "site-hanzo-hanzo-ai",
		"lux/foundation": "site-lux-foundation",
		"hanzo-ai":       "",
		"a/b/c":          "",
		"":               "",
	} {
		if got := siteTag(prefix); got != want {
			t.Errorf("siteTag(%q) = %q, want %q", prefix, got, want)
		}
	}
}

// TestS3ObjectCacheControlMetadata proves S3 object Cache-Control metadata is
// honored for unmapped extensions and extensionless files (such as latest.txt,
// install.sh, and SHA256SUMS) while explicit extension rules, immutable
// _next/static assets, wildcard rules, and HTML revalidation keep precedence.
func TestS3ObjectCacheControlMetadata(t *testing.T) {
	store := newMapStore(map[string][]byte{
		"hanzoai/sh/releases/hanzoai/cli/latest.txt": []byte("v1.2.3\n"),
		"hanzoai/sh/releases/hanzoai/cli/SHA256SUMS": []byte("abc  hanzo\n"),
		"hanzoai/sh/install.sh":                      []byte("#!/bin/sh\n"),
		"hanzoai/sh/app.js":                          []byte("console.log(1)\n"),
		"hanzoai/sh/_next/static/chunks/main.js":     []byte("console.log(2)\n"),
		"hanzoai/sh/index.html":                      []byte("<!doctype html>"),
		"hanzoai/sh/plain.bin":                       []byte("data"),
	})
	store.cacheControl = map[string]string{
		"hanzoai/sh/releases/hanzoai/cli/latest.txt": "no-store, no-transform",
		"hanzoai/sh/releases/hanzoai/cli/SHA256SUMS": "no-store, no-transform",
		"hanzoai/sh/install.sh":                      "no-store, no-transform",
		"hanzoai/sh/app.js":                          "no-store",
		"hanzoai/sh/_next/static/chunks/main.js":     "public, max-age=3600",
		"hanzoai/sh/index.html":                      "public, max-age=60, s-maxage=86400",
	}

	cfg := dynamic.StaticFiles{
		CacheControl: map[string]string{
			".js": "public, max-age=31536000, immutable",
		},
	}
	srv := httptest.NewServer(s3Handler(store, "hanzoai/sh", cfg))
	defer srv.Close()

	for p, want := range map[string]string{
		"/releases/hanzoai/cli/latest.txt": "no-store, no-transform",
		"/releases/hanzoai/cli/SHA256SUMS": "no-store, no-transform",
		"/install.sh":                      "no-store, no-transform",
		"/app.js":                          "public, max-age=31536000, immutable",
		"/_next/static/chunks/main.js":     "public, max-age=31536000, immutable",
		"/index.html":                      htmlCacheControl,
		"/plain.bin":                       "max-age=86400",
	} {
		resp, err := srv.Client().Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", p, resp.StatusCode)
		}
		if got := resp.Header.Get("Cache-Control"); got != want {
			t.Errorf("%s: Cache-Control = %q, want %q", p, got, want)
		}
	}

	// Explicit wildcard rule still overrides object-level Cache-Control.
	wildSrv := httptest.NewServer(s3Handler(store, "hanzoai/sh", dynamic.StaticFiles{
		CacheControl: map[string]string{"*": "public, max-age=60"},
	}))
	defer wildSrv.Close()
	resp, err := wildSrv.Client().Get(wildSrv.URL + "/releases/hanzoai/cli/latest.txt")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("Cache-Control"); got != "public, max-age=60" {
		t.Errorf("wildcard override: Cache-Control = %q, want %q", got, "public, max-age=60")
	}
}

// TestZAPS3StoreOverPurePQ proves the real Pure-PQ mTLS 1.3 HanzoS3Object ZAP
// (:18901) client preserves Cache-Control/ETag/ModTime on Stat, streams small,
// empty, and multi-chunk (>4 MiB) objects with Seek/IfMatch, lists prefixes,
// and maps NoSuchKey/AccessDenied cleanly.
func TestZAPS3StoreOverPurePQ(t *testing.T) {
	const wantCC = "no-store, no-transform"
	bigPayload := bytes.Repeat([]byte("0123456789abcdef"), (zapReadChunkSize+4096)/16)
	mod := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)

	srv := startFakePurePQZAPS3Server(t, map[string]fakeZAPObject{
		"hanzo-sites/hanzoai/sh/releases/hanzoai/cli/latest.txt": {
			data:         []byte("v1.2.3\n"),
			etag:         "deadbeef",
			cacheControl: "  " + wantCC + "  ",
			modTime:      mod,
		},
		"hanzo-sites/hanzoai/sh/empty.txt": {
			data:    nil,
			etag:    "e3b0c442",
			modTime: mod,
		},
		"hanzo-sites/hanzoai/sh/big.bin": {
			data:    bigPayload,
			etag:    "bigetag1",
			modTime: mod,
		},
	}, "ak", "sk")

	t.Setenv("S3_ZAP_TLS_CA", srv.caFile)
	t.Setenv("S3_ZAP_TLS_CERT", srv.cliCert)
	t.Setenv("S3_ZAP_TLS_KEY", srv.cliKey)
	t.Setenv("S3_ZAP_TLS_SERVER_NAME", "hanzo-pq-zap.internal")

	target, err := parseS3ZAPEndpoint("zap://" + srv.addr)
	if err != nil {
		t.Fatalf("parseS3ZAPEndpoint: %v", err)
	}
	cli, err := zapS3ClientFor(target, "ak", "sk")
	if err != nil {
		t.Fatalf("zapS3ClientFor: %v", err)
	}
	zs := &zapS3Store{client: cli, bucket: "hanzo-sites"}

	// Stat preserves Cache-Control, ETag, Size, ModTime.
	info, err := zs.stat(t.Context(), "hanzoai/sh/releases/hanzoai/cli/latest.txt")
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.CacheControl() != wantCC || info.ETag() != "deadbeef" || info.Size() != 7 || !info.ModTime().Equal(mod) {
		t.Fatalf("stat info = %+v, want cc=%q etag=deadbeef size=7 mod=%v", info, wantCC, mod)
	}

	// Missing key -> fs.ErrNotExist.
	if _, err := zs.stat(t.Context(), "hanzoai/sh/missing.txt"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing stat err = %v, want fs.ErrNotExist", err)
	}

	// Empty (0-byte) object reads cleanly without InvalidRange.
	erc, err := zs.open(t.Context(), "hanzoai/sh/empty.txt", "e3b0c442")
	if err != nil {
		t.Fatalf("open empty: %v", err)
	}
	ebody, err := io.ReadAll(erc)
	_ = erc.Close()
	if err != nil || len(ebody) != 0 {
		t.Fatalf("empty read = (%d bytes, %v), want (0, nil)", len(ebody), err)
	}

	// Multi-chunk (>4 MiB) object streams across multiple ranged GetObject RPCs and supports Seek.
	brc, err := zs.open(t.Context(), "hanzoai/sh/big.bin", "bigetag1")
	if err != nil {
		t.Fatalf("open big: %v", err)
	}
	gotBig, err := io.ReadAll(brc)
	if err != nil {
		t.Fatalf("read big: %v", err)
	}
	if !bytes.Equal(gotBig, bigPayload) {
		t.Fatalf("big body mismatch: got %d bytes want %d", len(gotBig), len(bigPayload))
	}
	pos, err := brc.Seek(-32, io.SeekEnd)
	if err != nil || pos != int64(len(bigPayload)-32) {
		t.Fatalf("SeekEnd(-32) = (%d, %v)", pos, err)
	}
	tail, err := io.ReadAll(brc)
	_ = brc.Close()
	if err != nil || !bytes.Equal(tail, bigPayload[len(bigPayload)-32:]) {
		t.Fatalf("tail read mismatch: err=%v len=%d", err, len(tail))
	}

	// Prefix check & directory listing.
	found, err := zs.hasPrefix(t.Context(), "hanzoai/sh/")
	if err != nil || !found {
		t.Fatalf("hasPrefix(hanzoai/sh/) = (%v, %v), want (true, nil)", found, err)
	}
	items, err := zs.list(t.Context(), "hanzoai/sh/")
	if err != nil || len(items) < 3 {
		t.Fatalf("list(hanzoai/sh/) = (%d items, %v), want >=3", len(items), err)
	}

	// Wrong credentials -> fs.ErrPermission.
	badCli, err := zapS3ClientFor(target, "wrong", "creds")
	if err != nil {
		t.Fatalf("zapS3ClientFor(bad): %v", err)
	}
	badStore := &zapS3Store{client: badCli, bucket: "hanzo-sites"}
	if _, err := badStore.stat(t.Context(), "hanzoai/sh/empty.txt"); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("bad creds err = %v, want fs.ErrPermission", err)
	}
}
