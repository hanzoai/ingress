package tcp

import (
	"io"
	"sync"
)

// backends tracks the open client and backend connections of every Proxy by
// backend address, so a backend that is declared down can be cut off at once.
// A healthy-pool member that hangs keeps its sockets open; waiting for the
// peers' own timeouts leaves clients pinned to a dead endpoint.
var backends = struct {
	mu    sync.Mutex
	conns map[string]map[io.Closer]struct{}
}{conns: make(map[string]map[io.Closer]struct{})}

func trackBackend(address string, conns ...io.Closer) (untrack func()) {
	backends.mu.Lock()
	set := backends.conns[address]
	if set == nil {
		set = make(map[io.Closer]struct{})
		backends.conns[address] = set
	}
	for _, c := range conns {
		set[c] = struct{}{}
	}
	backends.mu.Unlock()

	return func() {
		backends.mu.Lock()
		defer backends.mu.Unlock()
		set := backends.conns[address]
		for _, c := range conns {
			delete(set, c)
		}
		if len(set) == 0 {
			delete(backends.conns, address)
		}
	}
}

// DrainBackend closes every connection currently forwarded to address, and
// returns how many sockets it closed. New connections are unaffected: the
// caller removes the backend from the service first.
func DrainBackend(address string) int {
	backends.mu.Lock()
	set := backends.conns[address]
	delete(backends.conns, address)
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
