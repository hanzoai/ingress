// Package govanity implements a high-performance native Go vanity import path
// (?go-get=1) middleware for Hanzo Ingress.
//
// Normal web and API traffic bypasses the middleware on a zero-allocation
// RawQuery fast path. Go toolchain discovery requests (?go-get=1) are answered
// directly from the edge with escaped <meta name="go-import"> and
// <meta name="go-source"> tags backed by a pre-parsed domain table, a pooled
// render buffer, and a bounded in-memory response cache.
package govanity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/middlewares"
)

const (
	typeName            = "GoVanity"
	defaultBranch       = "main"
	defaultVCS          = "git"
	defaultCacheControl = "public, max-age=300"
	defaultCacheSize    = 1024
)

var (
	headerContentTypeHTML = []string{"text/html; charset=utf-8"}[:1:1]
	headerNoSniff         = []string{"nosniff"}[:1:1]
)

type resolvedOrg struct {
	org           string
	gitHost       string
	sourceHost    string
	branch        string
	vcs           string
	cacheControl  []string
	repoOverrides map[string]string
}

type cacheKey struct {
	host string
	repo string
}

type cachedResponse struct {
	body          []byte
	contentLength []string
	cacheControl  []string
}

type responseCache struct {
	mu      sync.RWMutex
	entries map[cacheKey]*cachedResponse
	ring    []cacheKey
	head    int
	cap     int
}

func newResponseCache(capacity int) *responseCache {
	return &responseCache{
		entries: make(map[cacheKey]*cachedResponse, capacity),
		ring:    make([]cacheKey, capacity),
		cap:     capacity,
	}
}

func (c *responseCache) get(host, repo string) (*cachedResponse, bool) {
	c.mu.RLock()
	resp, ok := c.entries[cacheKey{host: host, repo: repo}]
	c.mu.RUnlock()
	return resp, ok
}

func (c *responseCache) put(host, repo string, resp *cachedResponse) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if _, exists := c.entries[cacheKey{host: host, repo: repo}]; exists {
		return
	}
	if len(c.entries) >= c.cap {
		delete(c.entries, c.ring[c.head])
	}
	// Clone slices of request strings so cached keys never pin request buffers.
	k := cacheKey{
		host: strings.Clone(host),
		repo: strings.Clone(repo),
	}
	c.ring[c.head] = k
	c.head = (c.head + 1) % c.cap
	c.entries[k] = resp
}

type goVanity struct {
	next       http.Handler
	name       string
	hosts      map[string]*resolvedOrg
	defaultOrg *resolvedOrg
	cache      *responseCache
	bufPool    sync.Pool
}

// New constructs a GoVanity middleware from dynamic configuration.
func New(ctx context.Context, next http.Handler, config dynamic.GoVanity, name string) (http.Handler, error) {
	middlewares.GetLogger(ctx, name, typeName).Debug().Msg("Creating middleware")

	baseGitHost, err := normalizeHost(config.GitHost)
	if err != nil {
		return nil, fmt.Errorf("govanity: invalid gitHost: %w", err)
	}
	baseSourceHost, err := normalizeHost(config.SourceHost)
	if err != nil {
		return nil, fmt.Errorf("govanity: invalid sourceHost: %w", err)
	}
	if baseSourceHost == "" {
		baseSourceHost = baseGitHost
	}

	baseBranch, err := normalizeBranch(config.DefaultBranch, defaultBranch)
	if err != nil {
		return nil, fmt.Errorf("govanity: invalid defaultBranch: %w", err)
	}
	baseVCS, err := normalizeVCS(config.VCS, defaultVCS)
	if err != nil {
		return nil, fmt.Errorf("govanity: invalid vcs: %w", err)
	}
	baseCacheControl, err := normalizeHeaderValue(config.CacheControl, defaultCacheControl)
	if err != nil {
		return nil, fmt.Errorf("govanity: invalid cacheControl: %w", err)
	}
	baseOverrides, err := validateOverrides(config.RepoOverrides)
	if err != nil {
		return nil, fmt.Errorf("govanity: invalid repoOverrides: %w", err)
	}

	baseOrg := strings.TrimSpace(config.Org)
	if baseOrg != "" && !validOrgSlug(baseOrg) {
		return nil, fmt.Errorf("govanity: invalid org %q", baseOrg)
	}

	hosts := make(map[string]*resolvedOrg, len(config.Domains)+len(config.Orgs))

	for rawDomain, rawOrg := range config.Domains {
		domain := canonicalHost(rawDomain)
		if !validHost(domain) {
			return nil, fmt.Errorf("govanity: invalid domain %q", rawDomain)
		}
		org := strings.TrimSpace(rawOrg)
		if !validOrgSlug(org) {
			return nil, fmt.Errorf("govanity: invalid org %q for domain %q", rawOrg, rawDomain)
		}
		if baseGitHost == "" {
			return nil, fmt.Errorf("govanity: gitHost is required for domain %q", domain)
		}
		hosts[domain] = &resolvedOrg{
			org:           org,
			gitHost:       baseGitHost,
			sourceHost:    baseSourceHost,
			branch:        baseBranch,
			vcs:           baseVCS,
			cacheControl:  []string{baseCacheControl}[:1:1],
			repoOverrides: baseOverrides,
		}
	}

	for rawDomain, orgCfg := range config.Orgs {
		domain := canonicalHost(rawDomain)
		if !validHost(domain) {
			return nil, fmt.Errorf("govanity: invalid org domain %q", rawDomain)
		}

		org := strings.TrimSpace(orgCfg.Org)
		if org == "" {
			if existing, ok := hosts[domain]; ok {
				org = existing.org
			} else {
				org = baseOrg
			}
		}
		if !validOrgSlug(org) {
			return nil, fmt.Errorf("govanity: invalid org %q for domain %q", org, rawDomain)
		}

		gitHost, err := normalizeHost(orgCfg.GitHost)
		if err != nil {
			return nil, fmt.Errorf("govanity: invalid gitHost for domain %q: %w", domain, err)
		}
		sourceHost, err := normalizeHost(orgCfg.SourceHost)
		if err != nil {
			return nil, fmt.Errorf("govanity: invalid sourceHost for domain %q: %w", domain, err)
		}
		if gitHost == "" {
			gitHost = baseGitHost
			if sourceHost == "" {
				sourceHost = baseSourceHost
			}
		} else if sourceHost == "" {
			sourceHost = gitHost
		}
		if gitHost == "" {
			return nil, fmt.Errorf("govanity: gitHost is required for domain %q", domain)
		}
		if sourceHost == "" {
			sourceHost = gitHost
		}

		branch, err := normalizeBranch(orgCfg.Branch, baseBranch)
		if err != nil {
			return nil, fmt.Errorf("govanity: invalid branch for domain %q: %w", domain, err)
		}
		vcs, err := normalizeVCS(orgCfg.VCS, baseVCS)
		if err != nil {
			return nil, fmt.Errorf("govanity: invalid vcs for domain %q: %w", domain, err)
		}
		cacheControl, err := normalizeHeaderValue(orgCfg.CacheControl, baseCacheControl)
		if err != nil {
			return nil, fmt.Errorf("govanity: invalid cacheControl for domain %q: %w", domain, err)
		}

		orgOverrides, err := validateOverrides(orgCfg.RepoOverrides)
		if err != nil {
			return nil, fmt.Errorf("govanity: invalid repoOverrides for domain %q: %w", domain, err)
		}
		mergedOverrides := mergeOverrides(baseOverrides, orgOverrides)

		hosts[domain] = &resolvedOrg{
			org:           org,
			gitHost:       gitHost,
			sourceHost:    sourceHost,
			branch:        branch,
			vcs:           vcs,
			cacheControl:  []string{cacheControl}[:1:1],
			repoOverrides: mergedOverrides,
		}
	}

	var defOrg *resolvedOrg
	if baseOrg != "" {
		if baseGitHost == "" {
			return nil, errors.New("govanity: gitHost is required")
		}
		defOrg = &resolvedOrg{
			org:           baseOrg,
			gitHost:       baseGitHost,
			sourceHost:    baseSourceHost,
			branch:        baseBranch,
			vcs:           baseVCS,
			cacheControl:  []string{baseCacheControl}[:1:1],
			repoOverrides: baseOverrides,
		}
	}

	if len(hosts) == 0 && defOrg == nil {
		return nil, errors.New("govanity: either org, domains, or orgs must be configured")
	}

	var cache *responseCache
	switch {
	case config.CacheSize > 0:
		cache = newResponseCache(config.CacheSize)
	case config.CacheSize == 0:
		cache = newResponseCache(defaultCacheSize)
	}

	return &goVanity{
		next:       next,
		name:       name,
		hosts:      hosts,
		defaultOrg: defOrg,
		cache:      cache,
		bufPool: sync.Pool{
			New: func() any {
				return bytes.NewBuffer(make([]byte, 0, 512))
			},
		},
	}, nil
}

func (g *goVanity) GetTracingInformation() (string, string) {
	return g.name, typeName
}

func (g *goVanity) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	// Zero-allocation fast path for normal web/API traffic.
	if !isGoGet(r.URL.RawQuery) {
		g.next.ServeHTTP(rw, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		g.next.ServeHTTP(rw, r)
		return
	}

	host := canonicalHost(r.Host)
	entry := g.hosts[host]
	if entry == nil {
		if g.defaultOrg == nil || !validHost(host) {
			g.next.ServeHTTP(rw, r)
			return
		}
		entry = g.defaultOrg
	}

	repo, ok := extractRepo(r.URL.Path)
	if !ok {
		http.NotFound(rw, r)
		return
	}

	if g.cache != nil {
		if resp, hit := g.cache.get(host, repo); hit {
			writeVanityResponse(rw, r.Method, resp)
			return
		}
		resp := g.buildCachedResponse(host, repo, entry)
		g.cache.put(host, repo, resp)
		writeVanityResponse(rw, r.Method, resp)
		return
	}

	buf := g.bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	renderHTML(buf, host, repo, entry)

	h := rw.Header()
	h["Content-Type"] = headerContentTypeHTML
	h["Cache-Control"] = entry.cacheControl
	h["X-Content-Type-Options"] = headerNoSniff
	h.Set("Content-Length", strconv.Itoa(buf.Len()))
	rw.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = rw.Write(buf.Bytes())
	}
	if buf.Cap() <= 4096 {
		g.bufPool.Put(buf)
	}
}

func (g *goVanity) buildCachedResponse(host, repo string, entry *resolvedOrg) *cachedResponse {
	buf := g.bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	renderHTML(buf, host, repo, entry)

	body := make([]byte, buf.Len())
	copy(body, buf.Bytes())
	if buf.Cap() <= 4096 {
		g.bufPool.Put(buf)
	}

	return &cachedResponse{
		body:          body,
		contentLength: []string{strconv.Itoa(len(body))}[:1:1],
		cacheControl:  entry.cacheControl,
	}
}

func writeVanityResponse(rw http.ResponseWriter, method string, resp *cachedResponse) {
	h := rw.Header()
	h["Content-Type"] = headerContentTypeHTML
	h["Cache-Control"] = resp.cacheControl
	h["X-Content-Type-Options"] = headerNoSniff
	h["Content-Length"] = resp.contentLength
	rw.WriteHeader(http.StatusOK)
	if method != http.MethodHead {
		_, _ = rw.Write(resp.body)
	}
}

func renderHTML(buf *bytes.Buffer, domain, importSlug string, entry *resolvedOrg) {
	targetRepo := importSlug
	if entry.repoOverrides != nil {
		if mapped, ok := entry.repoOverrides[importSlug]; ok {
			targetRepo = mapped
		}
	}

	escDomain := html.EscapeString(domain)
	escImport := html.EscapeString(importSlug)
	escGitHost := html.EscapeString(entry.gitHost)
	escSourceHost := html.EscapeString(entry.sourceHost)
	escOrg := html.EscapeString(entry.org)
	escRepo := html.EscapeString(targetRepo)
	escBranch := html.EscapeString(entry.branch)
	escVCS := html.EscapeString(entry.vcs)

	buf.WriteString("<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"go-import\" content=\"")
	buf.WriteString(escDomain)
	buf.WriteByte('/')
	buf.WriteString(escImport)
	buf.WriteByte(' ')
	buf.WriteString(escVCS)
	buf.WriteString(" https://")
	buf.WriteString(escGitHost)
	buf.WriteByte('/')
	buf.WriteString(escOrg)
	buf.WriteByte('/')
	buf.WriteString(escRepo)
	if entry.vcs == "git" {
		buf.WriteString(".git")
	}
	buf.WriteString("\">\n<meta name=\"go-source\" content=\"")
	buf.WriteString(escDomain)
	buf.WriteByte('/')
	buf.WriteString(escImport)
	buf.WriteString(" https://")
	buf.WriteString(escSourceHost)
	buf.WriteByte('/')
	buf.WriteString(escOrg)
	buf.WriteByte('/')
	buf.WriteString(escRepo)
	buf.WriteString(" https://")
	buf.WriteString(escSourceHost)
	buf.WriteByte('/')
	buf.WriteString(escOrg)
	buf.WriteByte('/')
	buf.WriteString(escRepo)
	buf.WriteString("/src/branch/")
	buf.WriteString(escBranch)
	buf.WriteString("{/dir} https://")
	buf.WriteString(escSourceHost)
	buf.WriteByte('/')
	buf.WriteString(escOrg)
	buf.WriteByte('/')
	buf.WriteString(escRepo)
	buf.WriteString("/src/branch/")
	buf.WriteString(escBranch)
	buf.WriteString("{/dir}/{file}#L{line}\">\n<meta http-equiv=\"refresh\" content=\"0; url=https://")
	buf.WriteString(escSourceHost)
	buf.WriteByte('/')
	buf.WriteString(escOrg)
	buf.WriteByte('/')
	buf.WriteString(escRepo)
	buf.WriteString("\">\n</head>\n<body>\nNothing to see here; <a href=\"https://")
	buf.WriteString(escSourceHost)
	buf.WriteByte('/')
	buf.WriteString(escOrg)
	buf.WriteByte('/')
	buf.WriteString(escRepo)
	buf.WriteString("\">move along</a>.\n</body>\n</html>\n")
}

// isGoGet checks whether the query string has go-get=1 without allocating a
// url.Values map. Matches url.Values.Get("go-get") == "1" semantics.
func isGoGet(rawQuery string) bool {
	if rawQuery == "" {
		return false
	}
	if rawQuery == "go-get=1" {
		return true
	}
	if !strings.Contains(rawQuery, "go-get") {
		return false
	}
	for rawQuery != "" {
		var part string
		part, rawQuery, _ = strings.Cut(rawQuery, "&")
		if part == "go-get=1" {
			return true
		}
		if k, v, ok := strings.Cut(part, "="); ok && k == "go-get" {
			return v == "1" || v == "%31"
		}
	}
	return false
}

// canonicalHost strips port, trailing dot, and optional leading "www.", and
// lowercases ASCII letters. Performs zero allocations when the input is already
// lowercase (the common case).
func canonicalHost(raw string) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		return ""
	}
	if strings.IndexByte(h, ':') >= 0 {
		if strings.HasPrefix(h, "[") {
			if host, _, err := net.SplitHostPort(h); err == nil {
				h = host
			}
		} else if i := strings.LastIndexByte(h, ':'); i >= 0 && strings.IndexByte(h, ':') == i {
			h = h[:i]
		}
	}
	h = strings.TrimSuffix(h, ".")
	if hasUpperASCII(h) {
		h = strings.ToLower(h)
	}
	h = strings.TrimPrefix(h, "www.")
	return h
}

func hasUpperASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

// extractRepo returns the first path segment validated against
// ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$ and rejects any ".." traversal segments.
func extractRepo(path string) (string, bool) {
	trimmed := strings.TrimPrefix(path, "/")
	if trimmed == "" {
		return "", false
	}
	repo, rest, hasRest := strings.Cut(trimmed, "/")
	if !validRepoSlug(repo) {
		return "", false
	}
	for hasRest {
		var seg string
		seg, rest, hasRest = strings.Cut(rest, "/")
		if seg == ".." {
			return "", false
		}
	}
	return repo, true
}

// validRepoSlug matches ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$ with zero allocations.
func validRepoSlug(s string) bool {
	n := len(s)
	if n == 0 || n > 128 {
		return false
	}
	if !isAlphaNum(s[0]) {
		return false
	}
	for i := 1; i < n; i++ {
		c := s[i]
		if !isAlphaNum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func validOrgSlug(s string) bool {
	if s == "" {
		return false
	}
	for s != "" {
		var seg string
		var more bool
		seg, s, more = strings.Cut(s, "/")
		if !validRepoSlug(seg) {
			return false
		}
		if more && s == "" {
			return false
		}
	}
	return true
}

func validHost(h string) bool {
	if len(h) == 0 || len(h) > 253 {
		return false
	}
	for h != "" {
		var label string
		var more bool
		label, h, more = strings.Cut(h, ".")
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if !isLowerAlphaNum(label[0]) || !isLowerAlphaNum(label[len(label)-1]) {
			return false
		}
		for i := 1; i < len(label)-1; i++ {
			c := label[i]
			if !isLowerAlphaNum(c) && c != '-' {
				return false
			}
		}
		if more && h == "" {
			return false
		}
	}
	return true
}

func normalizeHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", nil
	}
	h = strings.TrimPrefix(h, "https://")
	h = strings.TrimPrefix(h, "http://")
	h = strings.TrimSuffix(h, "/")
	if hasUpperASCII(h) {
		h = strings.ToLower(h)
	}
	hostPart := h
	if strings.IndexByte(h, ':') >= 0 {
		host, port, err := net.SplitHostPort(h)
		if err != nil {
			return "", fmt.Errorf("malformed host:port %q", raw)
		}
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return "", fmt.Errorf("invalid port in %q", raw)
		}
		hostPart = host
	}
	if !validHost(hostPart) {
		return "", fmt.Errorf("malformed hostname %q", raw)
	}
	return h, nil
}

func normalizeBranch(raw, fallback string) (string, error) {
	b := strings.TrimSpace(raw)
	if b == "" {
		return fallback, nil
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c <= 0x20 || c >= 0x7f || c == '<' || c == '>' || c == '"' || c == '\'' || c == '&' {
			return "", fmt.Errorf("invalid character in branch %q", raw)
		}
	}
	return b, nil
}

func normalizeVCS(raw, fallback string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return fallback, nil
	}
	for i := 0; i < len(v); i++ {
		if !isLowerAlphaNum(v[i]) {
			return "", fmt.Errorf("invalid vcs %q", raw)
		}
	}
	return v, nil
}

func normalizeHeaderValue(raw, fallback string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return fallback, nil
	}
	for i := 0; i < len(v); i++ {
		if v[i] == '\r' || v[i] == '\n' || v[i] == 0 {
			return "", fmt.Errorf("invalid control character in header value %q", raw)
		}
	}
	return v, nil
}

func validateOverrides(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !validRepoSlug(k) || !validRepoSlug(v) {
			return nil, fmt.Errorf("invalid mapping %q -> %q", k, v)
		}
		out[k] = v
	}
	return out, nil
}

func mergeOverrides(base, extra map[string]string) map[string]string {
	if len(extra) == 0 {
		return base
	}
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func isAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isLowerAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}
