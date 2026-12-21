// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package tcp

import (
	"context"
	"testing"

	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/config/runtime"
	"hanzo.ai/ingress/pkg/tcp"
)

func TestBuildTCPAcceptsZTAddress(t *testing.T) {
	conf := &runtime.Configuration{
		TCPServices: map[string]*runtime.TCPServiceInfo{
			"sql-ro": {
				TCPService: &dynamic.TCPService{
					LoadBalancer: &dynamic.TCPServersLoadBalancer{
						Servers: []dynamic.TCPServer{
							{Address: "zt://sql-ro"},
						},
					},
				},
			},
		},
	}

	dm := tcp.NewDialerManager(nil)
	dm.Update(map[string]*dynamic.TCPServersTransport{"default@internal": {}})
	mgr := NewManager(conf, dm)

	h, err := mgr.BuildTCP(context.Background(), "sql-ro")
	if err != nil {
		t.Fatalf("BuildTCP(zt://sql-ro): %v", err)
	}
	if h == nil {
		t.Fatal("BuildTCP(zt://sql-ro) returned nil handler")
	}
	if status := conf.TCPServices["sql-ro"].GetAllStatus(); status["sql-ro.zt:0"] != runtime.StatusUp {
		t.Fatalf("TCP service status = %v, want sql-ro.zt:0=UP", status)
	}
}
