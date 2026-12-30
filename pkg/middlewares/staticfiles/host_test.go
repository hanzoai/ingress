package staticfiles

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ptypes "github.com/hanzoai/ingress-parser/types"
	"github.com/rs/zerolog"
	"hanzo.ai/ingress/pkg/config/dynamic"
)

// countingStore wraps an in-memory object map with atomic counters, fault
// injection, and optional prefixChecker support for deterministic host-lookup
// and concurrency tests.
type countingStore struct {
	mu      sync.RWMutex
	objects map[string][]byte
	mod     time.Time
	failErr error

	stats          atomic.Int64
	opens          atomic.Int64
	lists          atomic.Int64
	hasPrefixCalls atomic.Int64
}

func newCountingStore(objs map[string][]byte) *countingStore {
	cp := make(map[string][]byte, len(objs))
	for k, v := range objs {
		cp[k] = append([]byte(nil), v...)
	}
	return &countingStore{
		objects: cp,
		mod:     time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC),
	}
}

func (s *countingStore) set(key string, val []byte) {
	s.mu.Lock()
	s.objects[key] = append([]byte(nil), val...)
	s.mu.Unlock()
}

func (s *countingStore) del(key string) {
	s.mu.Lock()
	delete(s.objects, key)
	s.mu.Unlock()
}

func (s *countingStore) setErr(err error) {
	s.mu.Lock()
	s.failErr = err
	s.mu.Unlock()
}

func (s *countingStore) stat(_ context.Context, key string) (objectInfo, error) {
	s.stats.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.failErr != nil {
		return objectInfo{}, s.failErr
	}
	b, ok := s.objects[key]
	if !ok {
		return objectInfo{}, fs.ErrNotExist
	}
	return objectInfo{key: key, size: int64(len(b)), modTime: s.mod, etag: etagOf(b)}, nil
}

func (s *countingStore) open(_ context.Context, key, etag string) (readSeekCloser, error) {
	s.opens.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.failErr != nil {
		return nil, s.failErr
	}
	b, ok := s.objects[key]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if etag != "" && etagOf(b) != etag {
		return nil, fs.ErrNotExist
	}
	cp := append([]byte(nil), b...)
	return nopSeekCloser{bytes.NewReader(cp)}, nil
}

func (s *countingStore) list(_ context.Context, prefix string) ([]objectInfo, error) {
	s.lists.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.failErr != nil {
		return nil, s.failErr
	}
	var out []objectInfo
	for k, b := range s.objects {
		if strings.HasPrefix(k, prefix) {
			out = append(out, objectInfo{key: k, size: int64(len(b)), modTime: s.mod, etag: etagOf(b)})
		}
	}
	return out, nil
}

func (s *countingStore) hasPrefix(_ context.Context, prefix string) (bool, error) {
	s.hasPrefixCalls.Add(1)
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.failErr != nil {
		return false, s.failErr
	}
	for k := range s.objects {
		if strings.HasPrefix(k, prefix) {
			return true, nil
		}
	}
	return false, nil
}

func newTestHostHandler(t *testing.T, raw *countingStore, basePrefix string, cfg dynamic.StaticFiles) (*hostStaticFiles, *objectCache) {
	t.Helper()
	cache := newObjectCache(16<<20, 2<<20, 2<<20, storeConns, time.Hour)
	cs := &cachedStore{objectStore: raw, bucket: "hanzo-sites", cache: cache}
	h, err := newHostStaticFilesWithStore(raw, cs, "hanzo-sites", basePrefix, cfg, "test-host", http.NotFoundHandler(), zerolog.Nop())
	if err != nil {
		t.Fatalf("newHostStaticFilesWithStore: %v", err)
	}
	return h, cache
}

func doHostReq(h http.Handler, host, target string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "https://example.invalid"+target, nil)
	req.Host = host
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSanitizeHost(t *testing.T) {
	valid := map[string]string{
		"hanzo.ai":              "hanzo.ai",
		"HANZO.AI":              "hanzo.ai",
		"docs.hanzo.ai:443":     "docs.hanzo.ai",
		"7stars.dev:8080":       "7stars.dev",
		"a.b.c-d.hanzo.ai.":     "a.b.c-d.hanzo.ai",
		"xn--bcher-kva.example": "xn--bcher-kva.example",
		"sub.xn--p1ai":          "sub.xn--p1ai",
		"0-9.example.com":       "0-9.example.com",
	}
	for in, want := range valid {
		got, ok := sanitizeHost(in)
		if !ok || got != want {
			t.Errorf("sanitizeHost(%q) = (%q, %v), want (%q, true)", in, got, ok, want)
		}
	}

	invalid := []string{
		"",
		"localhost",
		"singlelabel",
		"127.0.0.1",
		"127.0.0.1:443",
		"10.0.0.1",
		"0177.0.0.1",
		"2130706433",
		"[::1]",
		"[::1]:443",
		"::1",
		"2001:db8::1",
		"../etc/passwd",
		"foo/../bar.com",
		"foo/bar.com",
		`foo\bar.com`,
		"foo..bar.com",
		".hanzo.ai",
		"hanzo.ai..",
		"-hanzo.ai",
		"hanzo-.ai",
		"hanzo.-ai",
		"hanzo.ai-",
		"hanzo.123",
		"hanzo.a",
		"_sites.json",
		"foo_bar.hanzo.ai",
		"hanzo.ai:0",
		"hanzo.ai:65536",
		"hanzo.ai:abc",
		"hanzo.ai:",
		"hanzo.ai:80:80",
		"hanzo.ai\r\nX-Injected: 1",
		"hanzo.ai\x00.evil.com",
		"hanzo.ai ",
		" hanzo.ai",
		strings.Repeat("a", 64) + ".com",
		strings.Repeat("a.", 128) + "com",
	}
	for _, in := range invalid {
		if got, ok := sanitizeHost(in); ok {
			t.Errorf("sanitizeHost(%q) unexpectedly accepted as %q", in, got)
		}
	}
}

func TestSanitizePrefix(t *testing.T) {
	valid := map[string]string{
		"7stars/dev":         "7stars/dev",
		"/hanzo/a/":          "hanzo/a",
		"docs.hanzo.ai":      "docs.hanzo.ai",
		"hanzo-inc/app_v1.2": "hanzo-inc/app_v1.2",
	}
	for in, want := range valid {
		got, ok := sanitizePrefix(in)
		if !ok || got != want {
			t.Errorf("sanitizePrefix(%q) = (%q, %v), want (%q, true)", in, got, ok, want)
		}
	}

	invalid := []string{
		"",
		"/",
		"//",
		".",
		"..",
		"a/../b",
		"../secret",
		"a/./b",
		"a//b",
		`a\b`,
		"s3://bucket/prefix",
		"hanzo/a\x00b",
		"hanzo/a b",
		"hanzo/a\nb",
	}
	for _, in := range invalid {
		if got, ok := sanitizePrefix(in); ok {
			t.Errorf("sanitizePrefix(%q) unexpectedly accepted as %q", in, got)
		}
	}
}

func TestHostLookupNewFailClosed(t *testing.T) {
	t.Setenv("S3_ENDPOINT", "s3.local:9000")
	t.Setenv("AWS_ACCESS_KEY_ID", "ak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sk")

	bad := []dynamic.StaticFiles{
		{Root: "/var/www", HostLookup: true},
		{Root: "s3://hanzo-sites/a", HostManifest: "_sites.json"},
		{Root: "s3://hanzo-sites/a", HostAliases: map[string]string{"www.a.com": "a.com"}},
		{Root: "s3://hanzo-sites", HostLookup: true, HostManifest: "../secret.json"},
		{Root: "s3://hanzo-sites", HostLookup: true, HostAliases: map[string]string{"127.0.0.1": "a.com"}},
		{Root: "s3://hanzo-sites", HostLookup: true, HostAliases: map[string]string{"a.com": "../escape"}},
	}
	for i, cfg := range bad {
		if _, err := New(context.Background(), http.NotFoundHandler(), cfg, "bad"); err == nil {
			t.Errorf("case %d (%+v): expected error, got nil", i, cfg)
		}
	}

	// Valid bucket-root HostLookup builds cleanly.
	h, err := New(context.Background(), http.NotFoundHandler(), dynamic.StaticFiles{
		Root:         "s3://hanzo-sites",
		HostLookup:   true,
		HostManifest: "_sites.json",
		HostAliases:  map[string]string{"www.7stars.dev": "7stars.dev"},
		HostCacheTTL: ptypes.Duration(10 * time.Second),
	}, "ok-host")
	if err != nil {
		t.Fatalf("expected valid HostLookup config to succeed, got %v", err)
	}
	if hs, ok := h.(*hostStaticFiles); !ok || hs.bucket != "hanzo-sites" || hs.manifestKey != "_sites.json" {
		t.Fatalf("unexpected handler: %T %+v", h, h)
	}
}

func TestHostManifestRoutingFeatures(t *testing.T) {
	spaTrue := true
	spaFalse := false
	manifestBytes, err := json.Marshal(hostManifest{
		Hosts: map[string]hostSiteConfig{
			"7stars.dev": {
				Prefix:     "7stars/dev",
				SPAMode:    &spaTrue,
				IndexFiles: []string{"index.html"},
			},
			"www.7stars.dev": {
				AliasOf: "7stars.dev",
			},
			"a.hanzo.ai": {
				Prefix:       "hanzo/a",
				SPAMode:      &spaFalse,
				ErrorPage404: "404.html",
				CacheControl: map[string]string{".js": "public, max-age=31536000, immutable"},
				Headers: map[string]string{
					"X-Frame-Options":           "DENY",
					"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
				},
			},
			"www.hanzo.agency": {
				Redirect:     "https://hanzo.agency",
				RedirectCode: http.StatusMovedPermanently,
				PreservePath: true,
			},
			"apply.lux.finance": {
				Redirect:     "https://lux.credit",
				RedirectCode: http.StatusFound,
			},
			"bad-cycle-a.example": {AliasOf: "bad-cycle-b.example"},
			"bad-cycle-b.example": {AliasOf: "bad-cycle-a.example"},
			"evil-redir.example":  {Redirect: "javascript:alert(1)"},
			"evil-prefix.example": {Prefix: "../escape"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	store := newCountingStore(map[string][]byte{
		"_sites.json":           manifestBytes,
		"7stars/dev/index.html": []byte("<!doctype html><title>7stars</title>"),
		"hanzo/a/index.html":    []byte("<!doctype html><title>a-hanzo</title>"),
		"hanzo/a/app.js":        []byte("console.log('ok');"),
		"hanzo/a/404.html":      []byte("<h1>custom a 404</h1>"),
	})

	h, _ := newTestHostHandler(t, store, "", dynamic.StaticFiles{
		HostLookup:   true,
		HostManifest: "_sites.json",
		HostAliases:  map[string]string{"legacy.7stars.dev": "7stars.dev"},
		HostCacheTTL: ptypes.Duration(30 * time.Second),
	})

	// 1. SPA site + deep client route + Cache-Tag.
	rec := doHostReq(h, "7stars.dev:443", "/dashboard/settings")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "7stars") {
		t.Fatalf("7stars SPA: code=%d body=%q", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Cache-Tag"); got != "site-7stars-dev" {
		t.Fatalf("7stars Cache-Tag = %q, want site-7stars-dev", got)
	}

	// 2. Manifest aliasOf + uppercase host normalization.
	rec = doHostReq(h, "WWW.7STARS.DEV", "/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "7stars") {
		t.Fatalf("www.7stars alias: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 3. Inline HostAliases fallback onto manifest host.
	rec = doHostReq(h, "legacy.7stars.dev", "/deep")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "7stars") {
		t.Fatalf("legacy alias: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 4. Non-SPA site with custom headers, Cache-Control, and 404 page.
	rec = doHostReq(h, "a.hanzo.ai", "/app.js")
	if rec.Code != http.StatusOK || rec.Header().Get("X-Frame-Options") != "DENY" ||
		rec.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("a.hanzo.ai asset: code=%d hdr=%v", rec.Code, rec.Header())
	}
	rec = doHostReq(h, "a.hanzo.ai", "/missing-page")
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "custom a 404") {
		t.Fatalf("a.hanzo.ai 404: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 5. Redirect preserving path + query.
	rec = doHostReq(h, "www.hanzo.agency", "/work/case?ref=home")
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "https://hanzo.agency/work/case?ref=home" {
		t.Fatalf("agency redirect: code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 6. Fixed-target redirect.
	rec = doHostReq(h, "apply.lux.finance", "/anything")
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "https://lux.credit" {
		t.Fatalf("apply redirect: code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// 7. Unknown host, cyclic alias, bad redirect, bad prefix, and invalid Host:
	//    all fail closed 404 with ZERO S3 calls!
	statsBefore := store.stats.Load()
	opensBefore := store.opens.Load()
	for _, badHost := range []string{
		"unknown.attacker.com",
		"bad-cycle-a.example",
		"evil-redir.example",
		"evil-prefix.example",
		"127.0.0.1",
		"../hanzo/a",
		"_sites.json",
	} {
		rec = doHostReq(h, badHost, "/")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("host %q: want 404, got %d", badHost, rec.Code)
		}
		if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("host %q: Cache-Control=%q want no-store", badHost, cc)
		}
	}
	if store.stats.Load() != statsBefore || store.opens.Load() != opensBefore {
		t.Fatalf("unknown/invalid hosts triggered S3 traffic: stats +%d opens +%d",
			store.stats.Load()-statsBefore, store.opens.Load()-opensBefore)
	}
}

func TestHostManifestETagRevalidationAndOutageFallback(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	m1, _ := json.Marshal(hostManifest{
		Hosts: map[string]hostSiteConfig{
			"one.example.com": {Prefix: "org/one"},
		},
	})
	m2, _ := json.Marshal(hostManifest{
		Hosts: map[string]hostSiteConfig{
			"two.example.com": {Prefix: "org/two"},
		},
	})

	store := newCountingStore(map[string][]byte{
		"_sites.json":        m1,
		"org/one/index.html": []byte("site one"),
		"org/two/index.html": []byte("site two"),
	})

	h, _ := newTestHostHandler(t, store, "", dynamic.StaticFiles{
		HostLookup:   true,
		HostManifest: "_sites.json",
		HostCacheTTL: ptypes.Duration(10 * time.Second),
	})
	h.now = clock

	// Cold load: 1 stat + 1 open for manifest.
	rec := doHostReq(h, "one.example.com", "/")
	if rec.Code != http.StatusOK || rec.Body.String() != "site one" {
		t.Fatalf("initial: code=%d body=%q", rec.Code, rec.Body.String())
	}
	opensAfterLoad := store.opens.Load()
	statsAfterLoad := store.stats.Load()

	// Within TTL: zero manifest S3 calls.
	advance(5 * time.Second)
	rec = doHostReq(h, "one.example.com", "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("warm: code=%d", rec.Code)
	}
	if store.stats.Load() != statsAfterLoad || store.opens.Load() != opensAfterLoad {
		t.Fatalf("warm hit touched S3: stats +%d opens +%d", store.stats.Load()-statsAfterLoad, store.opens.Load()-opensAfterLoad)
	}

	// Expire TTL with unchanged ETag: 1 HEAD, 0 GETs!
	advance(6 * time.Second)
	rec = doHostReq(h, "one.example.com", "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("revalidate: code=%d", rec.Code)
	}
	if store.stats.Load() != statsAfterLoad+1 || store.opens.Load() != opensAfterLoad {
		t.Fatalf("unchanged ETag should cost 1 stat and 0 opens: stats +%d opens +%d",
			store.stats.Load()-statsAfterLoad, store.opens.Load()-opensAfterLoad)
	}

	// Outage on next expiry: serves stale snapshot cleanly instead of 502.
	store.setErr(fmt.Errorf("%w: connection refused", errObjectStoreUnavailable))
	advance(11 * time.Second)
	rec = doHostReq(h, "one.example.com", "/")
	if rec.Code != http.StatusOK || rec.Body.String() != "site one" {
		t.Fatalf("outage fallback: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// Recover + upload new manifest (changed ETag): picks up site two, drops site one.
	store.setErr(nil)
	store.set("_sites.json", m2)
	advance(11 * time.Second)
	rec = doHostReq(h, "two.example.com", "/")
	if rec.Code != http.StatusOK || rec.Body.String() != "site two" {
		t.Fatalf("reloaded site two: code=%d body=%q", rec.Code, rec.Body.String())
	}
	rec = doHostReq(h, "one.example.com", "/")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("removed site one: want 404, got %d", rec.Code)
	}
}

func TestHostDirectPrefixNegativeCacheTraversalAndStreaming(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		nowMu.Lock()
		now = now.Add(d)
		nowMu.Unlock()
	}

	bigPayload := bytes.Repeat([]byte("0123456789abcdef"), 4096) // 64 KiB
	store := newCountingStore(map[string][]byte{
		"docs.hanzo.ai/index.html":  []byte("<!doctype html><title>docs</title>"),
		"docs.hanzo.ai/big.bin":     bigPayload,
		"7stars/dev/index.html":     []byte("<!doctype html><title>7stars-direct</title>"),
		"assets.hanzo.ai/data.json": []byte(`{"ok":true}`),
		"other.hanzo.ai/secret.txt": []byte("TOP_SECRET"),
	})

	h, _ := newTestHostHandler(t, store, "", dynamic.StaticFiles{
		HostLookup: true,
		SPAMode:    true,
		HostAliases: map[string]string{
			"www.7stars.dev": "7stars.dev",
			"7stars.dev":     "7stars/dev",
		},
		HostCacheTTL: ptypes.Duration(30 * time.Second),
	})
	h.now = clock

	// 1. Direct host lookup + SPA fallback.
	rec := doHostReq(h, "docs.hanzo.ai", "/guides/intro")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "docs") {
		t.Fatalf("direct host SPA: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 2. Chained HostAliases (www.7stars.dev -> 7stars.dev -> 7stars/dev).
	rec = doHostReq(h, "www.7stars.dev", "/")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "7stars-direct") {
		t.Fatalf("chained alias: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 3. Asset-only site without index.html discovered via hasPrefix.
	rec = doHostReq(h, "assets.hanzo.ai", "/data.json")
	if rec.Code != http.StatusOK || rec.Body.String() != `{"ok":true}` {
		t.Fatalf("asset-only site: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 4. Range streaming works without buffering issues.
	req := httptest.NewRequest(http.MethodGet, "https://docs.hanzo.ai/big.bin", nil)
	req.Host = "docs.hanzo.ai"
	req.Header.Set("Range", "bytes=100-199")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusPartialContent || !bytes.Equal(rec.Body.Bytes(), bigPayload[100:200]) {
		t.Fatalf("range stream: code=%d len=%d", rec.Code, rec.Body.Len())
	}

	// 5. Cross-tenant traversal attempts (POSIX + backslash + NUL) are strictly isolated.
	for _, badPath := range []string{
		"/../other.hanzo.ai/secret.txt",
		"/../../other.hanzo.ai/secret.txt",
		`/..\other.hanzo.ai\secret.txt`,
		"/%2e%2e/other.hanzo.ai/secret.txt",
	} {
		rec = doHostReq(h, "docs.hanzo.ai", badPath)
		if strings.Contains(rec.Body.String(), "TOP_SECRET") {
			t.Fatalf("traversal %q leaked cross-host secret!", badPath)
		}
	}

	// 6. Unknown host is negative-cached: 50 paths cost only 1 probe until negTTL expires.
	statsBefore := store.stats.Load()
	hpBefore := store.hasPrefixCalls.Load()
	for i := 0; i < 50; i++ {
		rec = doHostReq(h, "ghost.example.com", fmt.Sprintf("/path-%d", i))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("unknown host path %d: want 404, got %d", i, rec.Code)
		}
	}
	if store.stats.Load()-statsBefore != 1 || store.hasPrefixCalls.Load()-hpBefore != 1 {
		t.Fatalf("unknown host not negative-cached: stats +%d hasPrefix +%d",
			store.stats.Load()-statsBefore, store.hasPrefixCalls.Load()-hpBefore)
	}

	// 7. After negTTL (15s), newly published site is discovered immediately.
	store.set("ghost.example.com/index.html", []byte("now live"))
	advance(16 * time.Second)
	rec = doHostReq(h, "ghost.example.com", "/")
	if rec.Code != http.StatusOK || rec.Body.String() != "now live" {
		t.Fatalf("after negTTL publish: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 8. S3 outage on a brand-new host returns 502 and is NOT negative-cached.
	store.setErr(fmt.Errorf("%w: down", errObjectStoreUnavailable))
	rec = doHostReq(h, "flaky.example.com", "/")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("outage cold host: want 502, got %d", rec.Code)
	}
	store.setErr(nil)
	store.set("flaky.example.com/index.html", []byte("recovered"))
	rec = doHostReq(h, "flaky.example.com", "/")
	if rec.Code != http.StatusOK || rec.Body.String() != "recovered" {
		t.Fatalf("recovered host should not be negative-cached: code=%d body=%q", rec.Code, rec.Body.String())
	}
}

func TestHostDirectUnknownFloodDoesNotEvictLiveSites(t *testing.T) {
	store := newCountingStore(map[string][]byte{
		"live.example.com/index.html": []byte("live"),
	})
	h, _ := newTestHostHandler(t, store, "", dynamic.StaticFiles{
		HostLookup:   true,
		HostCacheTTL: ptypes.Duration(time.Hour),
	})
	// Use a small negative limit to test strict class isolation.
	h.hosts = newHostCache(4, 4)

	rec := doHostReq(h, "live.example.com", "/")
	if rec.Code != http.StatusOK {
		t.Fatalf("live: code=%d", rec.Code)
	}

	// Flood 50 distinct unknown hosts to overflow negative class 12x over.
	for i := 0; i < 50; i++ {
		rec = doHostReq(h, fmt.Sprintf("flood-%d.attacker.example", i), "/")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("flood %d: code=%d", i, rec.Code)
		}
	}

	// Live site must still be cached with zero S3 probes.
	statsBefore := store.stats.Load()
	rec = doHostReq(h, "live.example.com", "/")
	if rec.Code != http.StatusOK || store.stats.Load() != statsBefore {
		t.Fatalf("live site was evicted by unknown-host flood: code=%d stats +%d",
			rec.Code, store.stats.Load()-statsBefore)
	}
}

func TestHostLookupConcurrencyRace(t *testing.T) {
	spaTrue := true
	makeManifest := func(tag string) []byte {
		b, _ := json.Marshal(hostManifest{
			Hosts: map[string]hostSiteConfig{
				"site-a.example.com": {
					Prefix:  "org/a",
					SPAMode: &spaTrue,
					Headers: map[string]string{"X-Rev": tag},
				},
				"www.site-a.example.com": {AliasOf: "site-a.example.com"},
				"redir.example.com":      {Redirect: "https://site-a.example.com", PreservePath: true},
			},
		})
		return b
	}

	store := newCountingStore(map[string][]byte{
		"_sites.json":      makeManifest("v1"),
		"org/a/index.html": []byte("<!doctype html><title>A</title>"),
		"org/a/app.js":     []byte("export const ok = 1;"),
	})

	h, _ := newTestHostHandler(t, store, "", dynamic.StaticFiles{
		HostLookup:   true,
		HostManifest: "_sites.json",
		HostCacheTTL: ptypes.Duration(5 * time.Millisecond),
	})

	var readersWG, updaterWG sync.WaitGroup
	stop := make(chan struct{})

	// Background manifest updater flipping versions concurrently.
	updaterWG.Add(1)
	go func() {
		defer updaterWG.Done()
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				store.set("_sites.json", makeManifest(fmt.Sprintf("v%d", i)))
				time.Sleep(2 * time.Millisecond)
			}
		}
	}()

	// 16 concurrent readers hitting valid hosts, aliases, redirects, unknowns, and bad hosts.
	for g := 0; g < 16; g++ {
		readersWG.Add(1)
		go func(id int) {
			defer readersWG.Done()
			for i := 0; i < 100; i++ {
				switch (id + i) % 5 {
				case 0:
					rec := doHostReq(h, "site-a.example.com", "/app/route")
					if rec.Code != http.StatusOK {
						t.Errorf("site-a: code=%d", rec.Code)
					}
				case 1:
					rec := doHostReq(h, "www.site-a.example.com", "/app.js")
					if rec.Code != http.StatusOK {
						t.Errorf("www.site-a: code=%d", rec.Code)
					}
				case 2:
					rec := doHostReq(h, "redir.example.com", "/docs")
					if rec.Code != http.StatusMovedPermanently {
						t.Errorf("redir: code=%d", rec.Code)
					}
				case 3:
					rec := doHostReq(h, "unknown.example.com", "/")
					if rec.Code != http.StatusNotFound {
						t.Errorf("unknown: code=%d", rec.Code)
					}
				case 4:
					rec := doHostReq(h, "../evil/host", "/")
					if rec.Code != http.StatusNotFound {
						t.Errorf("bad host: code=%d", rec.Code)
					}
				}
			}
		}(g)
	}

	readersWG.Wait()
	close(stop)
	updaterWG.Wait()
}

func BenchmarkSanitizeHost(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		h, ok := sanitizeHost("docs.hanzo.ai:443")
		if !ok || h != "docs.hanzo.ai" {
			b.Fatal("unexpected")
		}
	}
}

func BenchmarkHostLookup_Manifest_UnknownHost(b *testing.B) {
	m, _ := json.Marshal(hostManifest{
		Hosts: map[string]hostSiteConfig{
			"hanzo.ai": {Prefix: "hanzo/site"},
		},
	})
	store := newCountingStore(map[string][]byte{
		"_sites.json":           m,
		"hanzo/site/index.html": []byte("<h1>hi</h1>"),
	})
	cache := newObjectCache(16<<20, 2<<20, 2<<20, storeConns, time.Hour)
	cs := &cachedStore{objectStore: store, bucket: "hanzo-sites", cache: cache}
	h, err := newHostStaticFilesWithStore(store, cs, "hanzo-sites", "", dynamic.StaticFiles{
		HostLookup:   true,
		HostManifest: "_sites.json",
		HostCacheTTL: ptypes.Duration(time.Hour),
	}, "bench", http.NotFoundHandler(), zerolog.Nop())
	if err != nil {
		b.Fatal(err)
	}
	// Warm manifest.
	_ = doHostReq(h, "hanzo.ai", "/")

	req := httptest.NewRequest(http.MethodGet, "https://unknown.example.com/", nil)
	req.Host = "unknown.example.com"
	rw := newDiscardRW()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rw.reset()
		h.ServeHTTP(rw, req)
		if rw.code != http.StatusNotFound {
			b.Fatalf("code=%d", rw.code)
		}
	}
}

func BenchmarkHostLookup_Manifest_Hit(b *testing.B) {
	htmlPage := []byte("<!doctype html><html><head><title>Hanzo</title></head><body>" +
		strings.Repeat("<p>Fast dynamic static host lookup.</p>", 32) + "</body></html>")
	m, _ := json.Marshal(hostManifest{
		Hosts: map[string]hostSiteConfig{
			"hanzo.ai": {
				Prefix:  "hanzo/site",
				Headers: map[string]string{"X-Frame-Options": "DENY"},
			},
		},
	})
	store := newCountingStore(map[string][]byte{
		"_sites.json":           m,
		"hanzo/site/index.html": htmlPage,
	})
	cache := newObjectCache(16<<20, 2<<20, 2<<20, storeConns, time.Hour)
	cs := &cachedStore{objectStore: store, bucket: "hanzo-sites", cache: cache}
	h, err := newHostStaticFilesWithStore(store, cs, "hanzo-sites", "", dynamic.StaticFiles{
		HostLookup:   true,
		HostManifest: "_sites.json",
		HostCacheTTL: ptypes.Duration(time.Hour),
	}, "bench", http.NotFoundHandler(), zerolog.Nop())
	if err != nil {
		b.Fatal(err)
	}
	_ = doHostReq(h, "hanzo.ai", "/")
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if e := cache.get("hanzo-sites/hanzo/site/index.html"); e != nil && e.tried {
			break
		}
		time.Sleep(time.Millisecond)
	}

	req := httptest.NewRequest(http.MethodGet, "https://hanzo.ai/", nil)
	req.Host = "hanzo.ai"
	req.Header.Set("Accept-Encoding", "br")
	rw := newDiscardRW()

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rw.reset()
		h.ServeHTTP(rw, req)
		if rw.code != http.StatusOK && rw.code != 0 {
			b.Fatalf("code=%d", rw.code)
		}
	}
}
