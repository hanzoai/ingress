package quasarha

import (
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	haingress "hanzo.ai/ha/ingress"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/tcp"
)

func h2cServer(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h2c.NewHandler(h, &http2.Server{})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return l.Addr().String()
}

func TestProbeEtcdRequiresARealRead(t *testing.T) {
	ok := h2cServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(200)
		w.Header().Set("Grpc-Status", "0")
	})
	unimplemented := h2cServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "12")
	})
	hang := h2cServer(t, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })

	if !ProbeEtcd(ok, time.Second) {
		t.Fatal("serving backend probed down")
	}
	if ProbeEtcd(unimplemented, time.Second) {
		t.Fatal("a backend that does not serve Range probed up")
	}
	start := time.Now()
	if ProbeEtcd(hang, 300*time.Millisecond) {
		t.Fatal("hung backend probed up")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("hung probe took %v", d)
	}
	if ProbeEtcd("127.0.0.1:1", time.Second) {
		t.Fatal("refused backend probed up")
	}
}

func TestPoolMemberThatLeavesLosesItsConnections(t *testing.T) {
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
			defer c.Close()
		}
	}()
	addr := hung.Addr().String()

	p := &Provider{}
	snap := func(members ...string) haingress.Snapshot {
		var bs []haingress.Backend
		for _, m := range members {
			bs = append(bs, haingress.Backend{Address: m, Healthy: true, Weight: 1})
		}
		return haingress.Snapshot{Routes: map[string]haingress.Route{
			"etcd": {Name: "etcd", Protocol: haingress.ProtocolTCP, Mode: haingress.ModeHealthyPool, Backends: bs},
		}}
	}
	p.BuildDynamicConfiguration(snap(addr, "127.0.0.1:1"))

	front, _ := net.Listen("tcp", "127.0.0.1:0")
	defer front.Close()
	dm := tcp.NewDialerManager(nil)
	dm.Update(map[string]*dynamic.TCPServersTransport{"default@internal": {}})
	dialer, err := dm.Build(&dynamic.TCPServersLoadBalancer{}, false)
	if err != nil {
		t.Fatal(err)
	}
	proxy, _ := tcp.NewProxy(addr, dialer)
	proxy.ForRoute("etcd@quasarha")
	go func() {
		c, err := front.Accept()
		if err == nil {
			proxy.ServeTCP(c.(*net.TCPConn))
		}
	}()
	client, err := net.Dial("tcp", front.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_, _ = client.Write([]byte("x"))
	time.Sleep(200 * time.Millisecond)

	p.BuildDynamicConfiguration(snap("127.0.0.1:1"))
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	_, err = client.Read(make([]byte, 1))
	if err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("client still attached to the departed member: %v", err)
	}
}
