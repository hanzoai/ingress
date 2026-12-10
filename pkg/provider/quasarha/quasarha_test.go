package quasarha

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/hanzoai/ha"
	haingress "github.com/hanzoai/ha/ingress"
	"github.com/hanzoai/ha/lease"
	haquasar "github.com/hanzoai/ha/quasarha"
	"github.com/hanzoai/ha/topology"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/safe"
	"hanzo.ai/ingress/pkg/tcp"
)

func newTestAuthority(t *testing.T, domain haquasar.Domain) (*haquasar.Authority, []*haquasar.LocalVoter) {
	t.Helper()
	v1, err := haquasar.GenerateVoter("voter-1", "az-1", 1)
	require.NoError(t, err)
	v2, err := haquasar.GenerateVoter("voter-2", "az-2", 1)
	require.NoError(t, err)
	v3, err := haquasar.GenerateVoter("voter-3", "az-3", 1)
	require.NoError(t, err)

	auth, err := haquasar.NewAuthority(haquasar.AuthorityConfig{
		Domain:  domain,
		Profile: topology.ProfileCFT3,
		Voters:  []haquasar.VoterSigner{v1, v2, v3},
	})
	require.NoError(t, err)
	return auth, []*haquasar.LocalVoter{v1, v2, v3}
}

func startEchoServer(t *testing.T) (string, func()) {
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

func TestDefaultHAListeners_AbsorbsAllHAProxyPorts(t *testing.T) {
	listeners := DefaultHAListeners()
	byPort := make(map[string]ListenerSpec, len(listeners))
	for _, l := range listeners {
		byPort[l.Address] = l
	}

	expectedPorts := []string{":5435", ":9655", ":5436", ":6381", ":9005", ":8085", ":8086", ":8087"}
	for _, port := range expectedPorts {
		_, ok := byPort[port]
		assert.True(t, ok, "missing canonical HA Proxy listener %s", port)
	}
	assert.Equal(t, haingress.ModePinnedWriter, byPort[":5435"].Mode)
	assert.Equal(t, haingress.ModePinnedWriter, byPort[":9655"].Mode)
	assert.Equal(t, haingress.ModeHealthyPool, byPort[":5436"].Mode)
	assert.Equal(t, haingress.ModePinnedWriter, byPort[":6381"].Mode)
	assert.Equal(t, haingress.ModeHealthyPool, byPort[":9005"].Mode)
	assert.Equal(t, haingress.ProtocolHTTP, byPort[":9005"].Protocol)
	assert.Equal(t, haingress.ProtocolHTTP, byPort[":8085"].Protocol)
}

func TestProvider_WriterRoutingAndPoolTranslation(t *testing.T) {
	ctx := context.Background()
	auth, voters := newTestAuthority(t, haquasar.DomainIngress)

	p1 := lease.NewMemoryStore("store-1")
	p2 := lease.NewMemoryStore("store-2")
	p3 := lease.NewMemoryStore("store-3")
	qStore, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	require.NoError(t, err)

	now := time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	pgNode1 := ha.Member{ID: "pg-1", Addr: "10.0.0.11:5432"}
	pgNode2 := ha.Member{ID: "pg-2", Addr: "10.0.0.12:5432"}
	kvNode1 := ha.Member{ID: "kv-1", Addr: "10.0.0.21:6379"}

	pgElector, err := lease.NewElector(lease.ElectorConfig{
		Store:     qStore,
		Key:       "data/sql/primary",
		Self:      pgNode1,
		Peers:     []ha.Member{pgNode1, pgNode2},
		LeaseTTL:  15 * time.Second,
		Authority: auth,
		Now:       func() time.Time { return now },
	})
	require.NoError(t, err)

	kvElector, err := lease.NewElector(lease.ElectorConfig{
		Store:     qStore,
		Key:       "data/kv/master",
		Self:      kvNode1,
		Peers:     []ha.Member{kvNode1},
		LeaseTTL:  15 * time.Second,
		Authority: auth,
		Now:       func() time.Time { return now },
	})
	require.NoError(t, err)

	prv := New(nil, auth)
	require.NoError(t, prv.RegisterAllListeners(
		map[string]haingress.PinnedWriterSpec{
			"pg-rw": {
				Name:       "pg-rw",
				Protocol:   haingress.ProtocolTCP,
				EntryPoint: "pg-rw",
				Elector:    pgElector,
				Authority:  auth,
				Probe:      func(string) bool { return true },
			},
			"kv": {
				Name:       "kv",
				Protocol:   haingress.ProtocolTCP,
				EntryPoint: "kv",
				Elector:    kvElector,
				Authority:  auth,
				Probe:      func(string) bool { return true },
			},
		},
		map[string]haingress.PoolSpec{
			"pg-ro": {
				Name:        "pg-ro",
				Protocol:    haingress.ProtocolTCP,
				EntryPoint:  "pg-ro",
				LocalMember: &pgNode2,
				Members:     []ha.Member{pgNode1, pgNode2},
				Probe:       func(string) bool { return true },
			},
			"s3": {
				Name:       "s3",
				Protocol:   haingress.ProtocolHTTP,
				EntryPoint: "s3",
				Members:    []ha.Member{{ID: "s3-1", Addr: "10.0.0.31:9000"}},
				Probe:      func(string) bool { return true },
			},
			"ai-8085": {
				Name:       "ai-8085",
				Protocol:   haingress.ProtocolHTTP,
				EntryPoint: "ai-8085",
				Members:    []ha.Member{{ID: "ai-1", Addr: "10.0.0.41:8085"}},
				Probe:      func(string) bool { return true },
			},
		},
	))

	snap := prv.Dynamic().Reconcile(ctx)
	cfg := prv.BuildDynamicConfiguration(snap)

	// Pinned writers route to exactly 1 certified primary.
	require.Contains(t, cfg.TCP.Services, "pg-rw")
	require.Len(t, cfg.TCP.Services["pg-rw"].LoadBalancer.Servers, 1)
	assert.Contains(t, []string{pgNode1.Addr, pgNode2.Addr}, cfg.TCP.Services["pg-rw"].LoadBalancer.Servers[0].Address)
	assert.Equal(t, []string{"pg-rw"}, cfg.TCP.Routers["pg-rw"].EntryPoints)

	require.Contains(t, cfg.TCP.Services, "kv")
	require.Len(t, cfg.TCP.Services["kv"].LoadBalancer.Servers, 1)
	assert.Equal(t, kvNode1.Addr, cfg.TCP.Services["kv"].LoadBalancer.Servers[0].Address)

	// Healthy TCP and HTTP pools route to healthy backends.
	require.Len(t, cfg.TCP.Services["pg-ro"].LoadBalancer.Servers, 2)
	assert.Equal(t, pgNode2.Addr, cfg.TCP.Services["pg-ro"].LoadBalancer.Servers[0].Address, "local member should be first")
	require.Len(t, cfg.HTTP.Services["s3"].LoadBalancer.Servers, 1)
	assert.Equal(t, "http://10.0.0.31:9000", cfg.HTTP.Services["s3"].LoadBalancer.Servers[0].URL)
	require.Len(t, cfg.HTTP.Services["ai-8085"].LoadBalancer.Servers, 1)
	assert.Equal(t, "http://10.0.0.41:8085", cfg.HTTP.Services["ai-8085"].LoadBalancer.Servers[0].URL)

	// Simulate quorum loss (2 of 3 store peers down AND 2 of 3 voters offline):
	// pinned writers MUST fail closed (0 backends).
	p2.SetAvailable(false)
	p3.SetAvailable(false)
	voters[1].SetOnline(false)
	voters[2].SetOnline(false)

	lostSnap := prv.Dynamic().Reconcile(ctx)
	lostCfg := prv.BuildDynamicConfiguration(lostSnap)
	assert.Empty(t, lostCfg.TCP.Services["pg-rw"].LoadBalancer.Servers, "pg-rw must fail closed on quorum loss")
	assert.Empty(t, lostCfg.TCP.Services["kv"].LoadBalancer.Servers, "kv must fail closed on quorum loss")
	_, open := prv.ActiveEpoch("pg-rw")
	assert.False(t, open, "pg-rw must report fenced closed on quorum loss")
}

func TestProvider_EpochChangeDrainsActiveTCPConnections(t *testing.T) {
	ctx := context.Background()
	auth, _ := newTestAuthority(t, haquasar.DomainIngress)
	prv := New(nil, auth)

	writer1Addr, stop1 := startEchoServer(t)
	defer stop1()
	writer2Addr, stop2 := startEchoServer(t)
	defer stop2()

	lease1 := ha.Lease{Key: "data/sql/primary", Owner: ha.Member{ID: "pg-1", Addr: writer1Addr}, Round: 1}
	cert1, err := auth.CertifyLease(ctx, lease1)
	require.NoError(t, err)

	cfg1 := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 1,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    "data/sql/primary",
				WriterEpoch: 1,
				Backends:    []haingress.Backend{{NodeID: "pg-1", Address: writer1Addr, Healthy: true, Weight: 1}},
				QuasarCert:  cert1,
			},
		},
	})
	require.Len(t, cfg1.TCP.Services["pg-rw"].LoadBalancer.Servers, 1)

	dm := tcp.NewDialerManager(nil)
	dm.Update(map[string]*dynamic.TCPServersTransport{"default@internal": {}})
	dialer, err := dm.Build(&dynamic.TCPServersLoadBalancer{}, false)
	require.NoError(t, err)
	rawProxy, err := tcp.NewProxy(writer1Addr, dialer)
	require.NoError(t, err)
	fencedHandler, err := prv.WrapTCPHandler("pg-rw", rawProxy)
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
		fencedHandler.ServeTCP(c.(*net.TCPConn))
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer client.Close()

	_, err = client.Write([]byte("hello"))
	require.NoError(t, err)
	buf := make([]byte, 5)
	_, err = io.ReadFull(client, buf)
	require.NoError(t, err)
	assert.Equal(t, "hello", string(buf))

	// Owner handoff to pg-2 at epoch 2: must update target AND actively drain epoch-1 connection.
	lease2 := ha.Lease{Key: "data/sql/primary", Owner: ha.Member{ID: "pg-2", Addr: writer2Addr}, Round: 2}
	cert2, err := auth.CertifyLease(ctx, lease2)
	require.NoError(t, err)

	cfg2 := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 2,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    "data/sql/primary",
				WriterEpoch: 2,
				Backends:    []haingress.Backend{{NodeID: "pg-2", Address: writer2Addr, Healthy: true, Weight: 1}},
				QuasarCert:  cert2,
			},
		},
	})
	require.Len(t, cfg2.TCP.Services["pg-rw"].LoadBalancer.Servers, 1)
	assert.Equal(t, writer2Addr, cfg2.TCP.Services["pg-rw"].LoadBalancer.Servers[0].Address)

	_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = client.Read(buf)
	assert.Error(t, err, "epoch-1 writer connection must be closed on handoff to epoch 2")

	select {
	case <-served:
	case <-time.After(2 * time.Second):
		t.Fatal("fenced TCP handler did not exit after epoch drain")
	}
}

func TestProvider_RejectsStaleEpochAndOwnerConflict(t *testing.T) {
	ctx := context.Background()
	auth, _ := newTestAuthority(t, haquasar.DomainIngress)
	prv := New(nil, auth)

	// Admit epoch 5 for pg-1.
	lease5 := ha.Lease{Key: "data/sql/primary", Owner: ha.Member{ID: "pg-1", Addr: "10.0.0.1:5432"}, Round: 5}
	cert5, err := auth.CertifyLease(ctx, lease5)
	require.NoError(t, err)

	cfg5 := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 1,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    "data/sql/primary",
				WriterEpoch: 5,
				Backends:    []haingress.Backend{{NodeID: "pg-1", Address: "10.0.0.1:5432", Healthy: true, Weight: 1}},
				QuasarCert:  cert5,
			},
		},
	})
	require.Len(t, cfg5.TCP.Services["pg-rw"].LoadBalancer.Servers, 1)
	ep, ok := prv.ActiveEpoch("pg-rw")
	assert.True(t, ok)
	assert.Equal(t, uint64(5), ep)

	// Stale epoch 4 snapshot must be rejected (fail closed).
	lease4 := ha.Lease{Key: "data/sql/primary", Owner: ha.Member{ID: "pg-0", Addr: "10.0.0.9:5432"}, Round: 4}
	cert4, err := auth.CertifyLease(ctx, lease4)
	require.NoError(t, err)

	cfgStale := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 2,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    "data/sql/primary",
				WriterEpoch: 4,
				Backends:    []haingress.Backend{{NodeID: "pg-0", Address: "10.0.0.9:5432", Healthy: true, Weight: 1}},
				QuasarCert:  cert4,
			},
		},
	})
	assert.Empty(t, cfgStale.TCP.Services["pg-rw"].LoadBalancer.Servers, "stale epoch 4 must be rejected fail-closed")
	_, ok = prv.ActiveEpoch("pg-rw")
	assert.False(t, ok)

	// Same epoch 5 with a different owner (split-brain attempt) must be rejected.
	lease5Conflict := ha.Lease{Key: "data/sql/primary", Owner: ha.Member{ID: "pg-2", Addr: "10.0.0.2:5432"}, Round: 5}
	cert5Conflict, err := auth.CertifyLease(ctx, lease5Conflict)
	require.NoError(t, err)

	cfgConflict := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 3,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    "data/sql/primary",
				WriterEpoch: 5,
				Backends:    []haingress.Backend{{NodeID: "pg-2", Address: "10.0.0.2:5432", Healthy: true, Weight: 1}},
				QuasarCert:  cert5Conflict,
			},
		},
	})
	assert.Empty(t, cfgConflict.TCP.Services["pg-rw"].LoadBalancer.Servers, "conflicting owner at same epoch must be rejected")

	// Cert signed for wrong domain (DomainDataSQL instead of DomainIngress) must be rejected.
	wrongDomainAuth, _ := newTestAuthority(t, haquasar.DomainDataSQL)
	lease6 := ha.Lease{Key: "data/sql/primary", Owner: ha.Member{ID: "pg-2", Addr: "10.0.0.2:5432"}, Round: 6}
	wrongCert, err := wrongDomainAuth.CertifyLease(ctx, lease6)
	require.NoError(t, err)

	cfgWrongDomain := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 4,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    "data/sql/primary",
				WriterEpoch: 6,
				Backends:    []haingress.Backend{{NodeID: "pg-2", Address: "10.0.0.2:5432", Healthy: true, Weight: 1}},
				QuasarCert:  wrongCert,
			},
		},
	})
	assert.Empty(t, cfgWrongDomain.TCP.Services["pg-rw"].LoadBalancer.Servers, "cross-domain Quasar cert must be rejected")
}

func TestProvider_ProvideEmitsDynamicMessages(t *testing.T) {
	prv := New(nil, nil)
	prv.PollInterval = 50 * 1e6 // 50ms
	require.NoError(t, prv.Dynamic().RegisterPool(haingress.PoolSpec{
		Name:       "ai-8086",
		Protocol:   haingress.ProtocolHTTP,
		EntryPoint: "ai-8086",
		Members:    []ha.Member{{ID: "ai-2", Addr: "10.0.0.42:8086"}},
		Probe:      func(string) bool { return true },
	}))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := safe.NewPool(ctx)
	defer pool.Stop()

	ch := make(chan dynamic.Message, 4)
	require.NoError(t, prv.Provide(ch, pool))

	select {
	case msg := <-ch:
		assert.Equal(t, ProviderName, msg.ProviderName)
		require.NotNil(t, msg.Configuration)
		require.Contains(t, msg.Configuration.HTTP.Services, "ai-8086")
		require.Len(t, msg.Configuration.HTTP.Services["ai-8086"].LoadBalancer.Servers, 1)
		assert.Equal(t, "http://10.0.0.42:8086", msg.Configuration.HTTP.Services["ai-8086"].LoadBalancer.Servers[0].URL)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for dynamic.Message from quasarha.Provider")
	}
}
