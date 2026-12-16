package tcp

import (
	"io"
	"regexp"
	"strings"
	"sync"
)

// slot names one pool member of one route. The same address can serve several
// routes; draining it for one route must not touch the others.
type slot struct{ route, address string }

var memberSuffix = regexp.MustCompile(`-member-\d+$`)

// RouteOf maps a service name to its route: it drops the provider qualifier
// ("route@quasarha") and the weighted-child suffix ("route-member-2").
func RouteOf(service string) string {
	if i := strings.IndexByte(service, '@'); i >= 0 {
		service = service[:i]
	}
	return memberSuffix.ReplaceAllString(service, "")
}

// backends tracks the open client and backend connections of every Proxy by
// backend address, so a backend that is declared down can be cut off at once.
// A healthy-pool member that hangs keeps its sockets open; waiting for the
// peers' own timeouts leaves clients pinned to a dead endpoint.
var backends = struct {
	mu    sync.Mutex
	conns map[slot]map[io.Closer]struct{}
}{conns: make(map[slot]map[io.Closer]struct{})}

func trackBackend(route, address string, conns ...io.Closer) (untrack func()) {
	key := slot{route, address}
	backends.mu.Lock()
	set := backends.conns[key]
	if set == nil {
		set = make(map[io.Closer]struct{})
		backends.conns[key] = set
	}
	for _, c := range conns {
		set[c] = struct{}{}
	}
	backends.mu.Unlock()

	return func() {
		backends.mu.Lock()
		defer backends.mu.Unlock()
		set := backends.conns[key]
		for _, c := range conns {
			delete(set, c)
		}
		if len(set) == 0 {
			delete(backends.conns, key)
		}
	}
}

// DrainBackend closes every connection a route currently forwards to address,
// and returns how many sockets it closed. Other routes using the same address
// are untouched. New connections are unaffected: the caller removes the backend
// from the service first.
func DrainBackend(route, address string) int {
	key := slot{route, address}
	backends.mu.Lock()
	set := backends.conns[key]
	delete(backends.conns, key)
	closers := make([]io.Closer, 0, len(set))
	for c := range set {
		closers = append(closers, c)
	}
	backends.mu.Unlock()

	for _, c := range closers {
		_ = c.Close()
	}
	return len(closers)
}
