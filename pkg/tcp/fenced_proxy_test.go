package tcp

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"hanzo.ai/ha"
	haingress "hanzo.ai/ha/ingress"
	"hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"hanzo.ai/ingress/pkg/config/dynamic"
)

func startEchoTCPServer(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func newTestQuasarAuthority(t *testing.T) *quasarha.Authority {
	t.Helper()
	v1, err := quasarha.GenerateVoter("voter-1", "az-1", 1)
	require.NoError(t, err)
	v2, err := quasarha.GenerateVoter("voter-2", "az-2", 1)
	require.NoError(t, err)
	v3, err := quasarha.GenerateVoter("voter-3", "az-3", 1)
	require.NoError(t, err)

	auth, err := quasarha.NewAuthority(quasarha.AuthorityConfig{
		Domain:  quasarha.DomainIngress,
		Profile: topology.ProfileCFT3,
		Voters:  []quasarha.VoterSigner{v1, v2, v3},
	})
	require.NoError(t, err)
	return auth
}

func TestFencedProxy_DrainsConnectionsOnEpochChange(t *testing.T) {
	backendAddr, stopBackend := startEchoTCPServer(t)
	defer stopBackend()

	dm := NewDialerManager(nil)
	dm.Update(map[string]*dynamic.TCPServersTransport{"default@internal": {}})
	dialer, err := dm.Build(&dynamic.TCPServersLoadBalancer{}, false)
	require.NoError(t, err)
	proxy, err := NewProxy(backendAddr, dialer)
	require.NoError(t, err)

	tracker := haingress.NewEpochConnectionTracker()
	fenced, err := NewFencedProxy(proxy, FencedProxyOptions{
		RouteName: "pg-rw",
		Epoch:     1,
		Tracker:   tracker,
	})
	require.NoError(t, err)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	served := make(chan struct{})
	go func() {
		defer close(served)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		fenced.ServeTCP(c.(*net.TCPConn))
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer client.Close()

	// Verify active TCP echo works at epoch 1.
	_, err = client.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(client, buf)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(buf))

	// Failover advances pg-rw to epoch 2: active epoch-1 connection must be drained/closed.
	closed := tracker.AdvanceEpoch("pg-rw", 2)
	assert.Equal(t, 1, closed)

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = client.Read(buf)
	assert.Error(t, err, "client connection must be closed when writer epoch advances")

	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("FencedProxy.ServeTCP did not exit after epoch drain")
	}
}

func TestFencedProxy_RejectsStaleEpochAndInvalidQuasarCert(t *testing.T) {
	var dialed atomic.Int32
	stubHandler := HandlerFunc(func(conn WriteCloser) {
		dialed.Add(1)
		_ = conn.Close()
	})

	tracker := haingress.NewEpochConnectionTracker()
	tracker.AdvanceEpoch("pg-rw", 5)

	// 1. Stale epoch (epoch 4 < active epoch 5) must be rejected before handler runs.
	staleProxy, err := NewFencedProxy(stubHandler, FencedProxyOptions{
		RouteName: "pg-rw",
		Epoch:     4,
		Tracker:   tracker,
	})
	require.NoError(t, err)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		staleProxy.ServeTCP(c.(*net.TCPConn))
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer client.Close()
	_ = client.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	_, err = client.Read(buf)
	assert.Error(t, err)
	assert.Equal(t, int32(0), dialed.Load(), "stale epoch connection must not reach backend handler")

	// 2. Invalid Quasar certificate must be rejected even at a current epoch.
	auth := newTestQuasarAuthority(t)
	badCertProxy, err := NewFencedProxy(stubHandler, FencedProxyOptions{
		RouteName: "pg-rw",
		Epoch:     5,
		Tracker:   tracker,
		Authority: auth,
		Cert:      nil, // missing cert
	})
	require.NoError(t, err)

	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		badCertProxy.ServeTCP(c.(*net.TCPConn))
	}()

	client2, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer client2.Close()
	_ = client2.SetReadDeadline(time.Now().Add(time.Second))
	_, err = client2.Read(buf)
	assert.Error(t, err)
	assert.Equal(t, int32(0), dialed.Load(), "uncertified connection must not reach backend handler")

	// 3. Valid Quasar certificate + current epoch + monotonic EpochFence succeeds.
	leaseVal := ha.Lease{Key: "pg/primary", Owner: ha.Member{ID: "pg-1", Addr: "10.0.0.1:5432"}, Round: 5}
	cert, err := auth.CertifyLease(context.Background(), leaseVal)
	require.NoError(t, err)

	fence := ha.NewEpochFence()
	goodProxy, err := NewFencedProxy(stubHandler, FencedProxyOptions{
		RouteName: "pg-rw",
		Epoch:     5,
		Tracker:   tracker,
		Lease:     &leaseVal,
		Fence:     fence,
		Authority: auth,
		Cert:      cert,
	})
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		goodProxy.ServeTCP(c.(*net.TCPConn))
	}()

	client3, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer client3.Close()
	<-done
	assert.Equal(t, int32(1), dialed.Load(), "certified current-epoch connection must reach backend handler")
}

func TestFencedProxy_RejectsExpiredLeaseFencedRouteAndSubstitutedCert(t *testing.T) {
	var dialed atomic.Int32
	stubHandler := HandlerFunc(func(conn WriteCloser) {
		dialed.Add(1)
		_ = conn.Close()
	})

	auth := newTestQuasarAuthority(t)
	now := time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)
	leaseVal := ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "pg-1", Addr: "10.0.0.1:5432"}, Round: 5}
	cert, err := auth.CertifyLease(context.Background(), leaseVal)
	require.NoError(t, err)

	tracker := haingress.NewEpochConnectionTracker()
	tracker.AdvanceEpoch("pg-rw", 5)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	dialOnce := func(h Handler) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			h.ServeTCP(c.(*net.TCPConn))
		}()
		c, err := net.Dial("tcp", ln.Addr().String())
		require.NoError(t, err)
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1)
		_, _ = c.Read(buf)
		<-done
	}

	// 1. Expired lease must fail closed without dialing backend.
	expiredProxy, err := NewFencedProxy(stubHandler, FencedProxyOptions{
		RouteName: "pg-rw",
		Epoch:     5,
		Tracker:   tracker,
		Lease:     &leaseVal,
		Authority: auth,
		Cert:      cert,
		ExpiresAt: now.Add(-1 * time.Second),
		Now:       func() time.Time { return now },
	})
	require.NoError(t, err)
	dialOnce(expiredProxy)
	assert.Equal(t, int32(0), dialed.Load(), "expired lease must not reach backend")

	// 2. Substituted cert (valid cert for a different owner) must fail closed.
	otherLease := ha.Lease{Key: "/hanzo/ha/pg/writer", Owner: ha.Member{ID: "pg-2", Addr: "10.0.0.2:5432"}, Round: 5}
	subProxy, err := NewFencedProxy(stubHandler, FencedProxyOptions{
		RouteName: "pg-rw",
		Epoch:     5,
		Tracker:   tracker,
		Lease:     &otherLease,
		Authority: auth,
		Cert:      cert, // bound to pg-1, not pg-2!
		ExpiresAt: now.Add(15 * time.Second),
		Now:       func() time.Time { return now },
	})
	require.NoError(t, err)
	dialOnce(subProxy)
	assert.Equal(t, int32(0), dialed.Load(), "substituted cert must not reach backend")

	// 3. Fenced-closed route (quorum loss) must reject even at current epoch 5.
	tracker.Fence("pg-rw")
	fencedProxy, err := NewFencedProxy(stubHandler, FencedProxyOptions{
		RouteName: "pg-rw",
		Epoch:     5,
		Tracker:   tracker,
		Lease:     &leaseVal,
		Authority: auth,
		Cert:      cert,
		ExpiresAt: now.Add(15 * time.Second),
		Now:       func() time.Time { return now },
	})
	require.NoError(t, err)
	dialOnce(fencedProxy)
	assert.Equal(t, int32(0), dialed.Load(), "fenced-closed route must reject new connections")
}

func TestFencedProxy_LiveExpiresAtFuncTracksLeaseRenewal(t *testing.T) {
	var dialed atomic.Int32
	stubHandler := HandlerFunc(func(conn WriteCloser) {
		dialed.Add(1)
		_ = conn.Close()
	})

	var nowNs atomic.Int64
	nowNs.Store(time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC).UnixNano())
	var liveExp atomic.Int64
	liveExp.Store(time.Unix(0, nowNs.Load()).Add(15 * time.Second).UnixNano())

	tracker := haingress.NewEpochConnectionTracker()
	tracker.AdvanceEpoch("pg-rw", 5)

	proxy, err := NewFencedProxy(stubHandler, FencedProxyOptions{
		RouteName: "pg-rw",
		Epoch:     5,
		Tracker:   tracker,
		ExpiresAt: time.Unix(0, liveExp.Load()).UTC(),
		ExpiresAtFunc: func() time.Time {
			return time.Unix(0, liveExp.Load()).UTC()
		},
		Now: func() time.Time { return time.Unix(0, nowNs.Load()).UTC() },
	})
	require.NoError(t, err)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	dialOnce := func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			c, err := ln.Accept()
			if err != nil {
				return
			}
			proxy.ServeTCP(c.(*net.TCPConn))
		}()
		c, err := net.Dial("tcp", ln.Addr().String())
		require.NoError(t, err)
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 1)
		_, _ = c.Read(buf)
		<-done
	}

	// Lease renewed in-place past initial 15s snapshot without rebuilding FencedProxy.
	t2 := time.Unix(0, nowNs.Load()).Add(20 * time.Second)
	nowNs.Store(t2.UnixNano())
	liveExp.Store(t2.Add(15 * time.Second).UnixNano())
	dialOnce()
	assert.Equal(t, int32(1), dialed.Load(), "renewed live expiry must admit connection")

	// Once clock crosses renewed live expiry, fail closed immediately.
	nowNs.Store(t2.Add(16 * time.Second).UnixNano())
	dialOnce()
	assert.Equal(t, int32(1), dialed.Load(), "expired live expiry must fail closed")
}

