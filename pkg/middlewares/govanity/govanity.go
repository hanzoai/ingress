// Package govanity implements a high-performance native Go vanity import path
// (?go-get=1) middleware for Hanzo Ingress.
//
// Normal web and API traffic bypasses the middleware on a zero-allocation
// RawQuery fast path. Go toolchain discovery requests (?go-get=1) are answered
// directly from the edge with escaped <meta name="go-import"> and
// <meta name="go-source"> tags backed by a pre-parsed domain table, a pooled
// render buffer, and a lock-free sharded copy-on-write response cache.
//
// A configured domain is a host ("example.com") or a host with one folder
// ("example.com/team"), whose modules belong to their own organization.
package govanity

import (
	"context"
	"errors"
	"fmt"
	"html"
	"maps"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/middlewares"
)

const (
	typeName            = "GoVanity"
	defaultBranch       = "main"
	defaultVCS          = "git"
	defaultCacheControl = "public, max-age=300"
	defaultCacheSize    = 1024

	htmlPrefix = "<!DOCTYPE html>\n<html>\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"go-import\" content=\""
	htmlSuffix = "\">move along</a>.\n</body>\n</html>\n"
)

const (
	charLowerAlphaNum uint8 = 1 << iota
	charAlphaNum
	charRepoSlug
)

var (
	headerContentTypeHTML = []string{"text/html; charset=utf-8"}[:1:1]
	headerNoSniff         = []string{"nosniff"}[:1:1]

	// contentLengthTable preallocates immutable single-element header slices for
	// typical vanity HTML lengths so uncached pooled responses allocate 0 bytes.
	contentLengthTable [4096][]string

	// charClass maps ASCII bytes to validation bitmasks for branch-light loops.
	charClass [256]uint8
)

func init() {
	for i := range contentLengthTable {
		contentLengthTable[i] = []string{strconv.Itoa(i)}[:1:1]
	}
	for c := '0'; c <= '9'; c++ {
		charClass[c] = charLowerAlphaNum | charAlphaNum | charRepoSlug
	}
	for c := 'a'; c <= 'z'; c++ {
		charClass[c] = charLowerAlphaNum | charAlphaNum | charRepoSlug
	}
	for c := 'A'; c <= 'Z'; c++ {
		charClass[c] = charAlphaNum | charRepoSlug
	}
	charClass['.'] = charRepoSlug
	charClass['_'] = charRepoSlug
	charClass['-'] = charRepoSlug
}

func contentLengthHeader(n int) []string {
	if n >= 0 && n < len(contentLengthTable) {
		return contentLengthTable[n]
	}
	return []string{strconv.Itoa(n)}[:1:1]
}

type resolvedOrg struct {
	org           string
	gitHost       string
	sourceHost    string
	branch        string
	vcs           string
	cacheControl  []string
	repoOverrides map[string]string

	// Pre-escaped static template fragments derived once at New() time.
	goImportMid string
	goImportEnd string
	goSourceMid string
	goSourceDir string
	goSourceEnd string
	bodyMid     string
}

func newResolvedOrg(org, gitHost, sourceHost, branch, vcs, cacheControl string, overrides map[string]string) *resolvedOrg {
	escGitHost := html.EscapeString(gitHost)
	escSourceHost := html.EscapeString(sourceHost)
	escOrg := html.EscapeString(org)
	escBranch := html.EscapeString(branch)
	escVCS := html.EscapeString(vcs)

	gitSuffix := "\">\n<meta name=\"go-source\" content=\""
	if vcs == "git" {
		gitSuffix = ".git\">\n<meta name=\"go-source\" content=\""
	}
	sourcePrefix := "https://" + escSourceHost + "/" + escOrg + "/"

	return &resolvedOrg{
		org:           org,
		gitHost:       gitHost,
		sourceHost:    sourceHost,
		branch:        branch,
		vcs:           vcs,
		cacheControl:  []string{cacheControl}[:1:1],
		repoOverrides: overrides,
		goImportMid:   " " + escVCS + " https://" + escGitHost + "/" + escOrg + "/",
		goImportEnd:   gitSuffix,
		goSourceMid:   " " + sourcePrefix,
		goSourceDir:   "/src/branch/" + escBranch + "{/dir} " + sourcePrefix,
		goSourceEnd:   "/src/branch/" + escBranch + "{/dir}/{file}#L{line}\">\n<meta http-equiv=\"refresh\" content=\"0; url=" + sourcePrefix,
		bodyMid:       "\">\n</head>\n<body>\nNothing to see here; <a href=\"" + sourcePrefix,
	}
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

// cacheShard stores a bounded FIFO subset of cached responses. Reads are
// completely lock-free via an immutable map snapshot published through an
// atomic pointer; rare misses serialize under mu and publish a cloned shard
// snapshot. Sharding bounds clone cost per miss (at most cap/shards entries)
// and eliminates multi-core RWMutex cache-line bouncing on hot hits.
type cacheShard struct {
	snap    atomic.Pointer[map[cacheKey]*cachedResponse]
	mu      sync.Mutex
	entries map[cacheKey]*cachedResponse
	ring    []cacheKey
	head    int
	cap     int
	_       [64]byte // isolate shard cache lines under concurrent writers
}

type responseCache struct {
	shards []cacheShard
	mask   uint64
}

func newResponseCache(capacity int) *responseCache {
	numShards := 1
	switch {
	case capacity >= 512:
		numShards = 64
	case capacity >= 64:
		numShards = 16
	}
	shardCap := (capacity + numShards - 1) / numShards
	if shardCap < 1 {
		shardCap = 1
	}

	shards := make([]cacheShard, numShards)
	for i := range shards {
		empty := make(map[cacheKey]*cachedResponse)
		shards[i].snap.Store(&empty)
		shards[i].entries = make(map[cacheKey]*cachedResponse, shardCap)
		shards[i].ring = make([]cacheKey, shardCap)
		shards[i].cap = shardCap
	}
	return &responseCache{
		shards: shards,
		mask:   uint64(numShards - 1),
	}
}

func (c *responseCache) shardFor(host, repo string) *cacheShard {
	if c.mask == 0 {
		return &c.shards[0]
	}
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	h := uint64(offset64)
	for i := 0; i < len(repo); i++ {
		h ^= uint64(repo[i])
		h *= prime64
	}
	h ^= 0xff
	h *= prime64
	for i := 0; i < len(host); i++ {
		h ^= uint64(host[i])
		h *= prime64
	}
	return &c.shards[h&c.mask]
}

func (c *responseCache) get(host, repo string) (*cachedResponse, bool) {
	m := c.shardFor(host, repo).snap.Load()
	resp, ok := (*m)[cacheKey{host: host, repo: repo}]
	return resp, ok
}

func (c *responseCache) put(host, repo string, resp *cachedResponse) {
	s := c.shardFor(host, repo)
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.entries[cacheKey{host: host, repo: repo}]; exists {
		return
	}
	if len(s.entries) >= s.cap {
		delete(s.entries, s.ring[s.head])
	}
	// Clone slices of request strings so cached keys never pin request buffers.
	k := cacheKey{
		host: strings.Clone(host),
		repo: strings.Clone(repo),
	}
	s.ring[s.head] = k
	s.head = (s.head + 1) % s.cap
	s.entries[k] = resp

	snap := maps.Clone(s.entries)
	s.snap.Store(&snap)
}

type goVanity struct {
	next       http.Handler
	name       string
	hosts      map[string]*resolvedOrg // by host, or by host/folder
	folders    map[string]bool         // the folders in hosts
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
	folders := make(map[string]bool)

	for rawDomain, rawOrg := range config.Domains {
		domain, folder, ok := parseDomain(rawDomain)
		if !ok {
			return nil, fmt.Errorf("govanity: invalid domain %q", rawDomain)
		}
		if folder != "" {
			folders[folder] = true
		}
		org := strings.TrimSpace(rawOrg)
		if !validOrgSlug(org) {
			return nil, fmt.Errorf("govanity: invalid org %q for domain %q", rawOrg, rawDomain)
		}
		if baseGitHost == "" {
			return nil, fmt.Errorf("govanity: gitHost is required for domain %q", domain)
		}
		hosts[domain] = newResolvedOrg(org, baseGitHost, baseSourceHost, baseBranch, baseVCS, baseCacheControl, baseOverrides)
	}

	for rawDomain, orgCfg := range config.Orgs {
		domain, folder, ok := parseDomain(rawDomain)
		if !ok {
			return nil, fmt.Errorf("govanity: invalid org domain %q", rawDomain)
		}
		if folder != "" {
			folders[folder] = true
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

		hosts[domain] = newResolvedOrg(org, gitHost, sourceHost, branch, vcs, cacheControl, mergedOverrides)
	}

	var defOrg *resolvedOrg
	if baseOrg != "" {
		if baseGitHost == "" {
			return nil, errors.New("govanity: gitHost is required")
		}
		defOrg = newResolvedOrg(baseOrg, baseGitHost, baseSourceHost, baseBranch, baseVCS, baseCacheControl, baseOverrides)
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
		folders:    folders,
		defaultOrg: defOrg,
		cache:      cache,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, 0, 768)
				return &b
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

	repo, repoOK := extractRepo(r.URL.Path)

	// A folder such as hanzo.ai/inc has its own organization; the repository is
	// the segment after it.
	if repoOK && g.folders[repo] {
		host := canonicalHost(r.Host) + "/" + repo
		if entry := g.hosts[host]; entry != nil {
			repo, repoOK = extractRepo(strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/"), repo))
			g.serve(rw, r, host, repo, repoOK, entry)
			return
		}
	}

	// Lock-free single-lookup fast path: entries are only inserted into g.cache
	// after canonicalizing and authorizing the host, so a hit on r.Host proves
	// both host authorization and canonical form without a second map lookup.
	if g.cache != nil && repoOK {
		if resp, hit := g.cache.get(r.Host, repo); hit {
			writeVanityResponse(rw, r.Method, resp)
			return
		}
	}

	// Fast-path host lookup: every key in g.hosts is already canonical, so a
	// direct hit avoids scanning/normalizing r.Host.
	host := r.Host
	entry := g.hosts[host]
	if entry == nil {
		host = canonicalHost(r.Host)
		entry = g.hosts[host]
		if entry == nil {
			if g.defaultOrg == nil || !validHost(host) {
				g.next.ServeHTTP(rw, r)
				return
			}
			entry = g.defaultOrg
		}
	}
	g.serve(rw, r, host, repo, repoOK, entry)
}

// serve answers with the tags of one repository, from the cache when it can.
func (g *goVanity) serve(rw http.ResponseWriter, r *http.Request, host, repo string, repoOK bool, entry *resolvedOrg) {
	if !repoOK {
		http.NotFound(rw, r)
		return
	}

	if g.cache != nil {
		if host != r.Host {
			if resp, hit := g.cache.get(host, repo); hit {
				writeVanityResponse(rw, r.Method, resp)
				return
			}
		}
		resp := g.buildCachedResponse(host, repo, entry)
		g.cache.put(host, repo, resp)
		writeVanityResponse(rw, r.Method, resp)
		return
	}

	bp := g.bufPool.Get().(*[]byte)
	buf := renderHTML((*bp)[:0], host, repo, entry)

	h := rw.Header()
	h["Content-Type"] = headerContentTypeHTML
	h["Cache-Control"] = entry.cacheControl
	h["X-Content-Type-Options"] = headerNoSniff
	h["Content-Length"] = contentLengthHeader(len(buf))
	rw.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = rw.Write(buf)
	}
	if cap(buf) <= 4096 {
		*bp = buf
		g.bufPool.Put(bp)
	}
}

func (g *goVanity) buildCachedResponse(host, repo string, entry *resolvedOrg) *cachedResponse {
	bp := g.bufPool.Get().(*[]byte)
	buf := renderHTML((*bp)[:0], host, repo, entry)

	body := make([]byte, len(buf))
	copy(body, buf)
	if cap(buf) <= 4096 {
		*bp = buf
		g.bufPool.Put(bp)
	}

	return &cachedResponse{
		body:          body,
		contentLength: contentLengthHeader(len(body)),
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

// renderHTML appends the go-import / go-source HTML document to dst.
// Callers guarantee domain satisfies parseDomain and importSlug /
// targetRepo satisfy validRepoSlug ([a-zA-Z0-9._-]), which contain no HTML
// metacharacters; all static org fields are pre-escaped in newResolvedOrg.
func renderHTML(dst []byte, domain, importSlug string, entry *resolvedOrg) []byte {
	targetRepo := importSlug
	if entry.repoOverrides != nil {
		if mapped, ok := entry.repoOverrides[importSlug]; ok {
			targetRepo = mapped
		}
	}

	dst = append(dst, htmlPrefix...)
	dst = append(dst, domain...)
	dst = append(dst, '/')
	dst = append(dst, importSlug...)
	dst = append(dst, entry.goImportMid...)
	dst = append(dst, targetRepo...)
	dst = append(dst, entry.goImportEnd...)
	dst = append(dst, domain...)
	dst = append(dst, '/')
	dst = append(dst, importSlug...)
	dst = append(dst, entry.goSourceMid...)
	dst = append(dst, targetRepo...)
	dst = append(dst, entry.goSourceMid...)
	dst = append(dst, targetRepo...)
	dst = append(dst, entry.goSourceDir...)
	dst = append(dst, targetRepo...)
	dst = append(dst, entry.goSourceEnd...)
	dst = append(dst, targetRepo...)
	dst = append(dst, entry.bodyMid...)
	dst = append(dst, targetRepo...)
	dst = append(dst, htmlSuffix...)
	return dst
}

// isGoGet checks whether the query string has go-get=1 without allocating a
// url.Values map. Matches url.Values.Get("go-get") == "1" semantics.
func isGoGet(rawQuery string) bool {
	if len(rawQuery) < len("go-get=1") {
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

// parseDomain reads a configured domain, "host" or "host/folder", into its key
// in hosts and its folder.
func parseDomain(raw string) (key, folder string, ok bool) {
	host, folder, nested := strings.Cut(strings.TrimSpace(raw), "/")
	host = canonicalHost(host)
	if !validHost(host) {
		return "", "", false
	}
	if !nested {
		return host, "", true
	}
	return host + "/" + folder, folder, validRepoSlug(folder)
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
	for strings.HasPrefix(h, "www.") {
		h = h[4:]
	}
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
	if len(path) == 0 {
		return "", false
	}
	trimmed := path
	if trimmed[0] == '/' {
		trimmed = trimmed[1:]
		if len(trimmed) == 0 {
			return "", false
		}
	}
	repo, rest, hasRest := strings.Cut(trimmed, "/")
	if !validRepoSlug(repo) {
		return "", false
	}
	if hasRest && strings.IndexByte(rest, '.') >= 0 {
		for hasRest {
			var seg string
			seg, rest, hasRest = strings.Cut(rest, "/")
			if seg == ".." {
				return "", false
			}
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
	if charClass[s[0]]&charAlphaNum == 0 {
		return false
	}
	for i := 1; i < n; i++ {
		if charClass[s[i]]&charRepoSlug == 0 {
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
		if charClass[label[0]]&charLowerAlphaNum == 0 || charClass[label[len(label)-1]]&charLowerAlphaNum == 0 {
			return false
		}
		for i := 1; i < len(label)-1; i++ {
			c := label[i]
			if charClass[c]&charLowerAlphaNum == 0 && c != '-' {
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
		if charClass[v[i]]&charLowerAlphaNum == 0 {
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
