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
	for DrainBackendCount(addr) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("connection to backend never registered")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if n := DrainBackend(addr); n < 2 {
		t.Fatalf("drained %d sockets, want client and backend side", n)
	}
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := client.Read(make([]byte, 1)); err != io.EOF && !isClosed(err) {
		t.Fatalf("client not cut off: %v", err)
	}
	if n := DrainBackend(addr); n != 0 {
		t.Fatalf("second drain closed %d, want 0", n)
	}
}

func isClosed(err error) bool {
	ne, ok := err.(net.Error)
	return err != nil && !(ok && ne.Timeout())
}

func DrainBackendCount(address string) int {
	backends.mu.Lock()
	defer backends.mu.Unlock()
	return len(backends.conns[address])
}
