// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package tcp

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"hanzo.ai/ingress/pkg/config/dynamic"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
)

func TestTCPDialerRoutesZTThroughFabricWithZeroDNS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("pong"))
			_ = c.Close()
		}
	}()

	var (
		mu       sync.Mutex
		services []string
	)
	restore := ingressfabric.SetDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
		mu.Lock()
		services = append(services, service)
		mu.Unlock()
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", ln.Addr().String())
	})
	defer restore()

	dm := NewDialerManager(nil)
	dm.Update(map[string]*dynamic.TCPServersTransport{"default": {}})
	d, err := dm.Build(&dynamic.TCPServersLoadBalancer{ServersTransport: "default"}, false)
	if err != nil {
		t.Fatalf("DialerManager.Build: %v", err)
	}

	// Unresolvable *.zt TCP backend routes via fabric (zero DNS).
	conn, err := d.DialContext(context.Background(), "tcp", "sql-ro.zt:5436", nil)
	if err != nil {
		t.Fatalf("DialContext(sql-ro.zt:5436): %v", err)
	}
	got, _ := io.ReadAll(conn)
	_ = conn.Close()
	if string(got) != "pong" {
		t.Fatalf("tcp fabric payload = %q, want pong", string(got))
	}

	// Direct loopback target bypasses fabric.
	directConn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String(), nil)
	if err != nil {
		t.Fatalf("DialContext(direct): %v", err)
	}
	_, _ = io.ReadAll(directConn)
	_ = directConn.Close()

	mu.Lock()
	defer mu.Unlock()
	if len(services) != 1 || services[0] != "sql-ro" {
		t.Fatalf("fabric services dialed = %v, want [sql-ro]", services)
	}
}
