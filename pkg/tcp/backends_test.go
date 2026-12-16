package tcp

import (
	"io"
	"net"
	"testing"
	"time"
)

// A backend that accepts and never answers must lose its clients the moment it
// is drained, with the client stream still open.
func TestDrainBackendClosesLiveStreamToHungBackend(t *testing.T) {
	hung, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hung.Close()
	go func() {
		for {
			c, err := hung.Accept()
			if err != nil {
				return
			}
			defer c.Close() // held open, never read, never written
		}
	}()

	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	addr := hung.Addr().String()
	proxy, _ := NewProxy(addr, tcpDialer{&net.Dialer{}, 10 * time.Millisecond, nil})
	proxy.ForRoute("pool@quasarha")
	go func() {
		for {
			c, err := front.Accept()
			if err != nil {
				return
			}
			go proxy.ServeTCP(c.(*net.TCPConn))
		}
	}()

	client, err := net.Dial("tcp", front.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_, _ = client.Write([]byte("open stream"))

	deadline := time.Now().Add(2 * time.Second)
	for DrainBackendCount("pool", addr) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("connection to backend never registered")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if n := DrainBackend("pool", addr); n < 2 {
		t.Fatalf("drained %d sockets, want client and backend side", n)
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); err != io.EOF && !isClosed(err) {
		t.Fatalf("client not cut off: %v", err)
	}
	if n := DrainBackend("pool", addr); n != 0 {
		t.Fatalf("second drain closed %d, want 0", n)
	}
}

func isClosed(err error) bool {
	ne, ok := err.(net.Error)
	return err != nil && !(ok && ne.Timeout())
}

func DrainBackendCount(route, address string) int {
	backends.mu.Lock()
	defer backends.mu.Unlock()
	return len(backends.conns[slot{route, address}])
}

// Two routes may share a backend address. Draining it for one route leaves the
// other route's connections open.
func TestDrainBackendIsScopedToRoute(t *testing.T) {
	var a, b closeCounter
	untrackA := trackBackend("alpha", "10.0.0.1:1", &a)
	untrackB := trackBackend("beta", "10.0.0.1:1", &b)
	defer untrackA()
	defer untrackB()

	if n := DrainBackend("alpha", "10.0.0.1:1"); n != 1 {
		t.Fatalf("drained %d, want 1", n)
	}
	if a.n != 1 || b.n != 0 {
		t.Fatalf("alpha closed %d, beta closed %d; want 1 and 0", a.n, b.n)
	}
}

func TestRouteOf(t *testing.T) {
	for in, want := range map[string]string{
		"pg@quasarha":          "pg",
		"pg-member-3@quasarha": "pg",
		"pg-member-x":          "pg-member-x",
		"pg":                   "pg",
	} {
		if got := RouteOf(in); got != want {
			t.Errorf("RouteOf(%q) = %q, want %q", in, got, want)
		}
	}
}

type closeCounter struct{ n int }

func (c *closeCounter) Close() error { c.n++; return nil }
