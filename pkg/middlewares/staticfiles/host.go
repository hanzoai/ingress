package staticfiles

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sync/singleflight"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/middlewares"
)

const (
	defaultHostCacheTTL = 30 * time.Second
	maxNegativeHostTTL  = 15 * time.Second
	maxHostCacheEntries = 4096
	maxManifestBytes    = 4 << 20
	maxAliasDepth       = 4
)

// hostManifest is the JSON document loaded from HostManifest in S3.
type hostManifest struct {
	Hosts map[string]hostSiteConfig `json:"hosts"`
}

// hostSiteConfig declares a single host's routing and serving policy inside a
// HostManifest. Omitted fields inherit the StaticFiles middleware defaults.
type hostSiteConfig struct {
	Prefix       string            `json:"prefix,omitempty"`
	AliasOf      string            `json:"aliasOf,omitempty"`
	Redirect     string            `json:"redirect,omitempty"`
	RedirectCode int               `json:"redirectCode,omitempty"`
	PreservePath bool              `json:"preservePath,omitempty"`
	SPAMode      *bool             `json:"spaMode,omitempty"`
	SPAIndex     string            `json:"spaIndex,omitempty"`
	IndexFiles   []string          `json:"indexFiles,omitempty"`
	ErrorPage404 string            `json:"errorPage404,omitempty"`
	Tag          string            `json:"tag,omitempty"`
	CacheControl map[string]string `json:"cacheControl,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
}

type headerKV struct {
	key    string
	values []string // cap == 1 so downstream append never mutates shared slice
}

type hostRedirect struct {
	target       string
	targetValues []string // cap == 1 for zero-alloc static redirects
	baseNoSlash  string
	preservePath bool
	code         int
}

func (rd *hostRedirect) serve(w http.ResponseWriter, r *http.Request) {
	hdr := w.Header()
	if !rd.preservePath {
		hdr["Location"] = rd.targetValues
		w.WriteHeader(rd.code)
		return
	}
	p := r.URL.Path
	if p == "" {
		p = "/"
	} else if p[0] != '/' {
		p = "/" + p
	}
	loc := rd.baseNoSlash + p
	if r.URL.RawQuery != "" {
		loc += "?" + r.URL.RawQuery
	}
	hdr["Location"] = []string{loc}
	w.WriteHeader(rd.code)
}

type resolvedSite struct {
	handler  *staticFiles
	redirect *hostRedirect
	headers  []headerKV
}

type manifestSnapshot struct {
	etag    string
	checked time.Time
	missing bool
	sites   map[string]*resolvedSite
}

// hostCache is a bounded two-class LRU cache separating known sites (class 0)
// from absent hosts (class 1) so an unknown-host flood can never evict live
// sites. While a class is below capacity, hits stay read-locked with zero
// write contention.
type hostCache struct {
	mu     sync.RWMutex
	index  map[string]*list.Element
	lists  [2]*list.List
	limits [2]int
}

type hostCacheEntry struct {
	host    string
	prefix  string
	handler *staticFiles
	missing bool
	checked time.Time
}

func (e *hostCacheEntry) class() int {
	if e.missing {
		return 1
	}
	return 0
}

func newHostCache(posLimit, negLimit int) *hostCache {
	return &hostCache{
		index:  make(map[string]*list.Element),
		lists:  [2]*list.List{list.New(), list.New()},
		limits: [2]int{posLimit, negLimit},
	}
}

func (c *hostCache) get(host string) *hostCacheEntry {
	c.mu.RLock()
	el, ok := c.index[host]
	if !ok {
		c.mu.RUnlock()
		return nil
	}
	e := el.Value.(*hostCacheEntry)
	k := e.class()
	if c.lists[k].Len() < c.limits[k] || el == c.lists[k].Front() {
		c.mu.RUnlock()
		return e
	}
	c.mu.RUnlock()

	c.mu.Lock()
	el, ok = c.index[host]
	if !ok {
		c.mu.Unlock()
		return nil
	}
	e = el.Value.(*hostCacheEntry)
	c.lists[e.class()].MoveToFront(el)
	c.mu.Unlock()
	return e
}

func (c *hostCache) put(e *hostCacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.index[e.host]; ok {
		old := el.Value.(*hostCacheEntry)
		c.lists[old.class()].Remove(el)
	}
	k := e.class()
	c.index[e.host] = c.lists[k].PushFront(e)
	for c.lists[k].Len() > c.limits[k] {
		el := c.lists[k].Back()
		old := el.Value.(*hostCacheEntry)
		c.lists[k].Remove(el)
		delete(c.index, old.host)
	}
}

// hostStaticFiles serves multiple static sites from a single S3 bucket by
// resolving each request's sanitized Host header.
type hostStaticFiles struct {
	store       objectStore // shared cachedStore for serving site objects
	rawStore    objectStore // uncached failover store for manifest loads & prefix probes
	bucket      string
	basePrefix  string
	manifestKey string
	aliases     map[string]string
	defaults    dynamic.StaticFiles
	indexFiles  []string
	cacheTTL    time.Duration
	negTTL      time.Duration
	name        string
	next        http.Handler
	logger      zerolog.Logger
	now         func() time.Time

	manifest         atomic.Pointer[manifestSnapshot]
	manifestFlight   singleflight.Group
	manifestPrefetch atomic.Bool

	hosts      *hostCache
	hostFlight singleflight.Group
}

func newHostStaticFiles(ctx context.Context, next http.Handler, config dynamic.StaticFiles, name string) (*hostStaticFiles, error) {
	bucket, basePrefix, ok := parseObjectRoot(config.Root)
	if !ok {
		return nil, fmt.Errorf("staticFiles: hostLookup requires an s3:// root (got %q)", config.Root)
	}
	if basePrefix != "" {
		cleanBase, ok := sanitizePrefix(basePrefix)
		if !ok {
			return nil, fmt.Errorf("staticFiles: invalid base prefix in root %q", config.Root)
		}
		basePrefix = cleanBase
	}

	raw, err := newRawBucketStore(bucket, config.Root)
	if err != nil {
		return nil, err
	}
	store := &cachedStore{objectStore: raw, bucket: bucket, cache: objects}
	logger := middlewares.GetLogger(ctx, name, typeName)
	return newHostStaticFilesWithStore(raw, store, bucket, basePrefix, config, name, next, *logger)
}

func newHostStaticFilesWithStore(
	rawStore, serveStore objectStore,
	bucket, basePrefix string,
	config dynamic.StaticFiles,
	name string,
	next http.Handler,
	logger zerolog.Logger,
) (*hostStaticFiles, error) {
	var manifestKey string
	if config.HostManifest != "" {
		mk, ok := sanitizeManifestKey(config.HostManifest)
		if !ok {
			return nil, fmt.Errorf("staticFiles: invalid hostManifest key %q", config.HostManifest)
		}
		manifestKey = joinPrefix(basePrefix, mk)
	}

	var aliases map[string]string
	if len(config.HostAliases) > 0 {
		aliases = make(map[string]string, len(config.HostAliases))
		for rawHost, rawTarget := range config.HostAliases {
			host, ok := sanitizeHost(rawHost)
			if !ok {
				return nil, fmt.Errorf("staticFiles: invalid hostAliases key %q", rawHost)
			}
			var target string
			if strings.IndexByte(rawTarget, '/') >= 0 {
				target, ok = sanitizePrefix(rawTarget)
			} else {
				target, ok = sanitizeHost(rawTarget)
			}
			if !ok {
				return nil, fmt.Errorf("staticFiles: invalid hostAliases target %q for %q", rawTarget, rawHost)
			}
			aliases[host] = target
		}
	}

	ttl := time.Duration(config.HostCacheTTL)
	if ttl <= 0 {
		ttl = defaultHostCacheTTL
	}
	negTTL := min(ttl, maxNegativeHostTTL)

	indexFiles := config.IndexFiles
	if len(indexFiles) == 0 {
		indexFiles = []string{"index.html", "index.htm"}
	}

	return &hostStaticFiles{
		store:       serveStore,
		rawStore:    rawStore,
		bucket:      bucket,
		basePrefix:  basePrefix,
		manifestKey: manifestKey,
		aliases:     aliases,
		defaults:    config,
		indexFiles:  indexFiles,
		cacheTTL:    ttl,
		negTTL:      negTTL,
		name:        name,
		next:        next,
		logger:      logger,
		now:         time.Now,
		hosts:       newHostCache(maxHostCacheEntries, maxHostCacheEntries),
	}, nil
}

func (h *hostStaticFiles) GetTracingInformation() (string, string) {
	return h.name, typeName
}

func (h *hostStaticFiles) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, ok := sanitizeHost(r.Host)
	if !ok {
		writeNotFound(w)
		return
	}
	if h.manifestKey != "" {
		h.serveManifest(w, r, host)
		return
	}
	h.serveDirect(w, r, host)
}

func (h *hostStaticFiles) serveManifest(w http.ResponseWriter, r *http.Request, host string) {
	snap := h.manifest.Load()
	now := h.now()
	expired := snap == nil ||
		(!snap.missing && now.Sub(snap.checked) >= h.cacheTTL) ||
		(snap.missing && now.Sub(snap.checked) >= h.negTTL)
	if expired {
		var err error
		snap, err = h.loadManifest(r.Context(), snap)
		if err != nil {
			if errors.Is(err, errObjectStoreUnavailable) {
				http.Error(w, "Bad Gateway", http.StatusBadGateway)
				return
			}
			if errors.Is(err, fs.ErrPermission) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			writeNotFound(w)
			return
		}
	} else if !snap.missing && now.Sub(snap.checked) >= h.cacheTTL*3/4 && r.Context().Err() == nil {
		h.prefetchManifest(snap)
	}

	if snap == nil || snap.missing {
		writeNotFound(w)
		return
	}

	site := snap.sites[host]
	if site == nil && len(h.aliases) > 0 {
		if target := resolveInlineAlias(host, h.aliases); target != host {
			site = snap.sites[target]
		}
	}
	if site == nil {
		writeNotFound(w)
		return
	}

	applySiteHeaders(w.Header(), site.headers)
	if site.redirect != nil {
		site.redirect.serve(w, r)
		return
	}
	site.handler.ServeHTTP(w, r)
}

func (h *hostStaticFiles) prefetchManifest(old *manifestSnapshot) {
	if !h.manifestPrefetch.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer h.manifestPrefetch.Store(false)
		_, _, _ = h.manifestFlight.Do(h.manifestKey, func() (any, error) {
			if cur := h.manifest.Load(); cur != nil && cur.checked.After(old.checked) {
				return cur, nil
			}
			return h.refreshManifest(old)
		})
	}()
}

func (h *hostStaticFiles) loadManifest(ctx context.Context, old *manifestSnapshot) (*manifestSnapshot, error) {
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", errObjectStoreUnavailable, ctx.Err())
	case res := <-h.manifestFlight.DoChan(h.manifestKey, func() (any, error) {
		return h.refreshManifest(old)
	}):
		if res.Err == nil {
			return res.Val.(*manifestSnapshot), nil
		}
		if old != nil && !old.missing && errors.Is(res.Err, errObjectStoreUnavailable) {
			held := *old
			held.checked = h.now()
			h.manifest.Store(&held)
			return &held, nil
		}
		return nil, res.Err
	}
}

func (h *hostStaticFiles) refreshManifest(old *manifestSnapshot) (*manifestSnapshot, error) {
	ctx, cancel := context.WithTimeout(context.Background(), metadataTimeout)
	defer cancel()

	if cur := h.manifest.Load(); cur != nil {
		old = cur
	}
	now := h.now()
	info, err := h.rawStore.stat(ctx, h.manifestKey)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		snap := &manifestSnapshot{checked: now, missing: true}
		h.manifest.Store(snap)
		return snap, nil
	case err != nil:
		return nil, err
	}

	if old != nil && !old.missing && info.etag != "" && old.etag == info.etag {
		refreshed := *old
		refreshed.checked = now
		h.manifest.Store(&refreshed)
		return &refreshed, nil
	}

	if info.size > maxManifestBytes {
		h.logger.Error().Str("key", h.manifestKey).Int64("size", info.size).Msg("hostManifest exceeds 4 MiB limit")
		if old != nil && !old.missing {
			held := *old
			held.checked = now
			h.manifest.Store(&held)
			return &held, nil
		}
		return nil, fmt.Errorf("%w: hostManifest too large (%d bytes)", errObjectStoreUnavailable, info.size)
	}

	rc, err := h.rawStore.open(ctx, h.manifestKey, info.etag)
	if err != nil {
		return nil, err
	}
	data, rerr := io.ReadAll(io.LimitReader(rc, maxManifestBytes+1))
	_ = rc.Close()
	if rerr != nil {
		return nil, fmt.Errorf("%w: %w", errObjectStoreUnavailable, rerr)
	}
	if len(data) > maxManifestBytes {
		if old != nil && !old.missing {
			held := *old
			held.checked = now
			h.manifest.Store(&held)
			return &held, nil
		}
		return nil, fmt.Errorf("%w: hostManifest exceeds %d bytes", errObjectStoreUnavailable, maxManifestBytes)
	}

	var doc hostManifest
	if err := json.Unmarshal(data, &doc); err != nil {
		h.logger.Error().Err(err).Str("key", h.manifestKey).Msg("invalid hostManifest JSON")
		if old != nil && !old.missing {
			held := *old
			held.checked = now
			h.manifest.Store(&held)
			return &held, nil
		}
		return nil, fmt.Errorf("%w: parse hostManifest: %w", errObjectStoreUnavailable, err)
	}

	sites := h.compileManifest(doc.Hosts)
	snap := &manifestSnapshot{
		etag:    info.etag,
		checked: now,
		sites:   sites,
	}
	h.manifest.Store(snap)
	return snap, nil
}

func (h *hostStaticFiles) compileManifest(raw map[string]hostSiteConfig) map[string]*resolvedSite {
	if len(raw) == 0 {
		return nil
	}

	// First pass: normalize keys and compile primary (non-alias) entries.
	normalized := make(map[string]hostSiteConfig, len(raw))
	for rawHost, cfg := range raw {
		host, ok := sanitizeHost(rawHost)
		if !ok {
			h.logger.Warn().Str("host", rawHost).Msg("skipping invalid host in hostManifest")
			continue
		}
		normalized[host] = cfg
	}

	sites := make(map[string]*resolvedSite, len(normalized))
	for host, cfg := range normalized {
		if cfg.AliasOf != "" {
			continue
		}
		site, ok := h.compileSite(host, cfg)
		if ok {
			sites[host] = site
		}
	}

	// Second pass: resolve aliasOf chains (cycle-safe, max depth 4).
	for host, cfg := range normalized {
		if cfg.AliasOf == "" {
			continue
		}
		target, ok := resolveAliasTarget(host, normalized)
		if !ok {
			h.logger.Warn().Str("host", host).Str("aliasOf", cfg.AliasOf).Msg("skipping unresolved or cyclic alias in hostManifest")
			continue
		}
		if primary := sites[target]; primary != nil {
			if len(cfg.Headers) == 0 {
				sites[host] = primary
			} else {
				merged := *primary
				merged.headers = compileHeaders(cfg.Headers, h.logger)
				sites[host] = &merged
			}
		}
	}
	return sites
}

func resolveAliasTarget(start string, entries map[string]hostSiteConfig) (string, bool) {
	cur := start
	for depth := 0; depth < maxAliasDepth; depth++ {
		cfg, ok := entries[cur]
		if !ok {
			return "", false
		}
		if cfg.AliasOf == "" {
			return cur, true
		}
		next, ok := sanitizeHost(cfg.AliasOf)
		if !ok || next == start || next == cur {
			return "", false
		}
		cur = next
	}
	return "", false
}

func (h *hostStaticFiles) compileSite(host string, cfg hostSiteConfig) (*resolvedSite, bool) {
	hdrs := compileHeaders(cfg.Headers, h.logger)

	if cfg.Redirect != "" {
		rd, ok := compileRedirect(cfg.Redirect, cfg.RedirectCode, cfg.PreservePath)
		if !ok {
			h.logger.Warn().Str("host", host).Str("redirect", cfg.Redirect).Msg("skipping invalid redirect in hostManifest")
			return nil, false
		}
		return &resolvedSite{redirect: rd, headers: hdrs}, true
	}

	sitePrefix := cfg.Prefix
	if sitePrefix == "" {
		sitePrefix = host
	}
	cleanSite, ok := sanitizePrefix(sitePrefix)
	if !ok {
		h.logger.Warn().Str("host", host).Str("prefix", sitePrefix).Msg("skipping invalid prefix in hostManifest")
		return nil, false
	}
	fullPrefix := joinPrefix(h.basePrefix, cleanSite)
	if fullPrefix == "" || fullPrefix == h.manifestKey {
		return nil, false
	}

	eff := h.defaults
	if cfg.SPAMode != nil {
		eff.SPAMode = *cfg.SPAMode
	}
	if cfg.SPAIndex != "" {
		eff.SPAIndex = cfg.SPAIndex
	}
	if len(cfg.IndexFiles) > 0 {
		eff.IndexFiles = cfg.IndexFiles
	}
	if cfg.ErrorPage404 != "" {
		eff.ErrorPage404 = cfg.ErrorPage404
	}
	if cfg.Tag != "" {
		eff.Tag = cfg.Tag
	}
	if len(cfg.CacheControl) > 0 {
		eff.CacheControl = cfg.CacheControl
	}
	// Host-lookup never enables directory listings implicitly.
	eff.EnableDirectoryListing = false

	fsys := &s3FS{store: h.store, prefix: fullPrefix}
	handler := newStaticFilesHandler(fsys, siteTag(cleanSite), eff, h.name, h.next)
	if eff.Tag != "" && handler.event == nil {
		h.logger.Error().Str("host", host).Msg("tag is not a publishable key (pk-...); serving pages without the event tag")
	}
	return &resolvedSite{handler: handler, headers: hdrs}, true
}

func compileRedirect(raw string, code int, preservePath bool) (*hostRedirect, bool) {
	if strings.ContainsAny(raw, "\r\n") {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, false
	}
	switch code {
	case 0:
		code = http.StatusMovedPermanently
	case http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return nil, false
	}
	tv := []string{raw}
	return &hostRedirect{
		target:       raw,
		targetValues: tv[:1:1],
		baseNoSlash:  strings.TrimRight(raw, "/"),
		preservePath: preservePath,
		code:         code,
	}, true
}

func compileHeaders(raw map[string]string, logger zerolog.Logger) []headerKV {
	if len(raw) == 0 {
		return nil
	}
	out := make([]headerKV, 0, len(raw))
	for k, v := range raw {
		if k == "" || strings.ContainsAny(k, "\r\n :") || strings.ContainsAny(v, "\r\n") {
			logger.Warn().Str("header", k).Msg("skipping invalid header in hostManifest")
			continue
		}
		vals := []string{v}
		out = append(out, headerKV{
			key:    textproto.CanonicalMIMEHeaderKey(k),
			values: vals[:1:1],
		})
	}
	return out
}

func applySiteHeaders(hdr http.Header, kvs []headerKV) {
	for i := range kvs {
		hdr[kvs[i].key] = kvs[i].values
	}
}

func resolveInlineAlias(host string, aliases map[string]string) string {
	cur := host
	for depth := 0; depth < maxAliasDepth; depth++ {
		next, ok := aliases[cur]
		if !ok || next == cur || next == host {
			return cur
		}
		cur = next
	}
	return cur
}

func (h *hostStaticFiles) serveDirect(w http.ResponseWriter, r *http.Request, host string) {
	entry := h.hosts.get(host)
	now := h.now()
	expired := entry == nil ||
		(!entry.missing && now.Sub(entry.checked) >= h.cacheTTL) ||
		(entry.missing && now.Sub(entry.checked) >= h.negTTL)
	if expired {
		var err error
		entry, err = h.resolveDirectHost(r.Context(), host, entry)
		if err != nil {
			if errors.Is(err, errObjectStoreUnavailable) {
				http.Error(w, "Bad Gateway", http.StatusBadGateway)
				return
			}
			if errors.Is(err, fs.ErrPermission) {
				http.Error(w, "Forbidden", http.StatusForbidden)
				return
			}
			writeNotFound(w)
			return
		}
	}

	if entry == nil || entry.missing || entry.handler == nil {
		writeNotFound(w)
		return
	}
	entry.handler.ServeHTTP(w, r)
}

func (h *hostStaticFiles) resolveDirectHost(ctx context.Context, host string, old *hostCacheEntry) (*hostCacheEntry, error) {
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", errObjectStoreUnavailable, ctx.Err())
	case res := <-h.hostFlight.DoChan(host, func() (any, error) {
		return h.probeDirectHost(host, old)
	}):
		if res.Err == nil {
			return res.Val.(*hostCacheEntry), nil
		}
		if old != nil && !old.missing && errors.Is(res.Err, errObjectStoreUnavailable) {
			held := *old
			held.checked = h.now()
			h.hosts.put(&held)
			return &held, nil
		}
		return nil, res.Err
	}
}

func (h *hostStaticFiles) probeDirectHost(host string, old *hostCacheEntry) (*hostCacheEntry, error) {
	if cur := h.hosts.get(host); cur != nil {
		old = cur
	}
	now := h.now()

	target := host
	if len(h.aliases) > 0 {
		target = resolveInlineAlias(host, h.aliases)
	}
	fullPrefix := joinPrefix(h.basePrefix, target)
	if fullPrefix == "" {
		return nil, fs.ErrNotExist
	}

	ctx, cancel := context.WithTimeout(context.Background(), metadataTimeout)
	defer cancel()

	// Fast probe: stat the primary index object first (1 HEAD). If absent,
	// fall back to a 1-key prefix check so asset-only sites without index.html
	// are still discovered while unknown hosts fail closed in 1-2 cheap calls.
	exists, err := h.prefixExists(ctx, fullPrefix)
	if err != nil {
		return nil, err
	}
	if !exists {
		miss := &hostCacheEntry{host: host, missing: true, checked: now}
		h.hosts.put(miss)
		return miss, nil
	}

	if old != nil && !old.missing && old.prefix == fullPrefix && old.handler != nil {
		refreshed := *old
		refreshed.checked = now
		h.hosts.put(&refreshed)
		return &refreshed, nil
	}

	eff := h.defaults
	eff.EnableDirectoryListing = false
	fsys := &s3FS{store: h.store, prefix: fullPrefix}
	handler := newStaticFilesHandler(fsys, siteTag(target), eff, h.name, h.next)
	entry := &hostCacheEntry{
		host:    host,
		prefix:  fullPrefix,
		handler: handler,
		checked: now,
	}
	h.hosts.put(entry)
	return entry, nil
}

func (h *hostStaticFiles) prefixExists(ctx context.Context, prefix string) (bool, error) {
	idxKey := prefix + "/" + strings.TrimPrefix(h.indexFiles[0], "/")
	if _, err := h.rawStore.stat(ctx, idxKey); err == nil {
		return true, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}

	if pc, ok := h.rawStore.(prefixChecker); ok {
		return pc.hasPrefix(ctx, prefix+"/")
	}
	items, err := h.rawStore.list(ctx, prefix+"/")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return len(items) > 0, nil
}

var (
	notFoundCacheControl = []string{"no-store"}[:1:1]
	notFoundNoSniff      = []string{"nosniff"}[:1:1]
	notFoundContentType  = []string{"text/plain; charset=utf-8"}[:1:1]
	notFoundBody         = []byte("404 page not found\n")
)

func writeNotFound(w http.ResponseWriter) {
	hdr := w.Header()
	hdr["Cache-Control"] = notFoundCacheControl
	hdr["X-Content-Type-Options"] = notFoundNoSniff
	hdr["Content-Type"] = notFoundContentType
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(notFoundBody)
}

// sanitizeHost validates and normalizes an HTTP Host header into a lowercase
// RFC 1123 hostname safe for use as an S3 prefix or map key.
//
// Rejects empty hosts, IPv4/IPv6/numeric literals, single-label hosts, path
// separators, traversal sequences, underscores, whitespace, control bytes,
// invalid ports, and oversized labels/names. Zero allocations on lowercase
// valid hosts.
func sanitizeHost(raw string) (string, bool) {
	if raw == "" || raw[0] == '[' {
		return "", false
	}

	host := raw
	if colon := strings.IndexByte(host, ':'); colon >= 0 {
		// Reject IPv6 literals or multiple colons.
		if strings.IndexByte(host[colon+1:], ':') >= 0 {
			return "", false
		}
		portStr := host[colon+1:]
		if len(portStr) == 0 || len(portStr) > 5 {
			return "", false
		}
		for i := 0; i < len(portStr); i++ {
			if portStr[i] < '0' || portStr[i] > '9' {
				return "", false
			}
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", false
		}
		host = host[:colon]
	}

	// Normalize a single FQDN trailing dot ("example.com." -> "example.com").
	if len(host) > 1 && host[len(host)-1] == '.' {
		host = host[:len(host)-1]
	}
	if len(host) < 3 || len(host) > 253 {
		return "", false
	}

	hasUpper := false
	hasDot := false
	labelStart := 0
	lastLabelStart := 0

	for i := 0; i <= len(host); i++ {
		if i == len(host) || host[i] == '.' {
			labelLen := i - labelStart
			if labelLen == 0 || labelLen > 63 {
				return "", false
			}
			if host[labelStart] == '-' || host[i-1] == '-' {
				return "", false
			}
			if i < len(host) {
				hasDot = true
				lastLabelStart = i + 1
			}
			labelStart = i + 1
			continue
		}
		c := host[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		default:
			return "", false
		}
	}

	if !hasDot {
		return "", false
	}

	// Final label (TLD) must be purely alphabetic (>=2 chars) or punycode
	// ("xn--..."). This rejects IPv4 literals (127.0.0.1), octal/decimal IPs,
	// and numeric spoofs while accepting every valid DNS domain.
	tld := host[lastLabelStart:]
	if !validTLD(tld) {
		return "", false
	}

	if hasUpper {
		return strings.ToLower(host), true
	}
	return host, true
}

func validTLD(tld string) bool {
	if len(tld) < 2 {
		return false
	}
	if len(tld) > 4 &&
		(tld[0] == 'x' || tld[0] == 'X') &&
		(tld[1] == 'n' || tld[1] == 'N') &&
		tld[2] == '-' && tld[3] == '-' {
		return true
	}
	for i := 0; i < len(tld); i++ {
		c := tld[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return false
		}
	}
	return true
}

// sanitizePrefix validates a relative S3 prefix (e.g. "7stars/dev" or
// "docs.hanzo.ai"), rejecting empty prefixes, traversal segments, backslashes,
// schemes, whitespace, and control bytes.
func sanitizePrefix(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	s := strings.Trim(raw, "/")
	if s == "" {
		return "", false
	}
	segStart := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '/' {
			seg := s[segStart:i]
			if len(seg) == 0 || seg == "." || seg == ".." {
				return "", false
			}
			segStart = i + 1
			continue
		}
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '\\' || c == ':' {
			return "", false
		}
	}
	return s, true
}

func sanitizeManifestKey(raw string) (string, bool) {
	return sanitizePrefix(raw)
}

func joinPrefix(base, rel string) string {
	switch {
	case base == "":
		return rel
	case rel == "":
		return base
	default:
		return base + "/" + rel
	}
}
