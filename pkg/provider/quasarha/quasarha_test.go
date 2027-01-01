package quasarha

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"hanzo.ai/ha"
	haingress "hanzo.ai/ha/ingress"
	hakine "hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
	haquasar "hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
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

	// Hanzo SQL speaks Pure-PQ mTLS 1.3 ZAP natively on :9999 (zap://sql.zt);
	// no redundant SQL proxy entrypoints (:5435, :9655, :5436) in ingress.
	for _, removed := range []string{":5435", ":9655", ":5436"} {
		_, ok := byPort[removed]
		assert.False(t, ok, "redundant SQL proxy port %s must be removed from DefaultHAListeners", removed)
	}

	expectedPorts := []string{
		":6381", ":9656",
		":8125", ":9015", ":9997", ":8126", ":8097",
		":9005", ":18902", ":8085", ":8086", ":8087",
	}
	for _, port := range expectedPorts {
		_, ok := byPort[port]
		assert.True(t, ok, "missing canonical HA Proxy listener %s", port)
	}

	// KV (:6381) and KV ZAP (:9656 -> :9999) use canonical KV master lease & DomainDataKV.
	assert.Equal(t, haingress.ModePinnedWriter, byPort[":6381"].Mode)
	assert.Equal(t, CanonicalKVMasterLeaseKey, byPort[":6381"].LeaseKey)
	assert.Equal(t, haquasar.DomainDataKV, byPort[":6381"].Domain)
	assert.Equal(t, 9999, byPort[":9656"].TargetPort)
	assert.True(t, byPort[":9656"].BackendPurePQ)

	// Datastore HTTP (:8125), Native (:9015), & ZAP (:9997 -> :9999) share /hanzo/ha/datastore/writer & DomainDataDatastore.
	assert.Equal(t, haingress.ModePinnedWriter, byPort[":8125"].Mode)
	assert.Equal(t, haingress.ProtocolHTTP, byPort[":8125"].Protocol)
	assert.Equal(t, CanonicalDatastoreLeaseKey, byPort[":8125"].LeaseKey)
	assert.Equal(t, haquasar.DomainDataDatastore, byPort[":8125"].Domain)
	assert.Equal(t, "datastore", byPort[":8125"].Probe)

	assert.Equal(t, haingress.ModePinnedWriter, byPort[":9015"].Mode)
	assert.Equal(t, haingress.ProtocolTCP, byPort[":9015"].Protocol)
	assert.Equal(t, CanonicalDatastoreLeaseKey, byPort[":9015"].LeaseKey)
	assert.Equal(t, haquasar.DomainDataDatastore, byPort[":9015"].Domain)
	assert.Equal(t, 9010, byPort[":9015"].TargetPort)
	assert.Equal(t, 9999, byPort[":9997"].TargetPort)
	assert.True(t, byPort[":9997"].BackendPurePQ)

	// Base (:8097) uses canonical Base writer lease & DomainDataBase.
	assert.Equal(t, haingress.ModePinnedWriter, byPort[":8097"].Mode)
	assert.Equal(t, haingress.ProtocolHTTP, byPort[":8097"].Protocol)
	assert.Equal(t, CanonicalBaseWriterLeaseKey, byPort[":8097"].LeaseKey)
	assert.Equal(t, haquasar.DomainDataBase, byPort[":8097"].Domain)

	// Read/stateless pools & S3 ZAP (:18902 -> :9999).
	assert.Equal(t, haingress.ModeHealthyPool, byPort[":8126"].Mode)
	assert.Equal(t, haingress.ProtocolHTTP, byPort[":8126"].Protocol)
	assert.Equal(t, haingress.ModeHealthyPool, byPort[":9005"].Mode)
	assert.Equal(t, haingress.ProtocolHTTP, byPort[":9005"].Protocol)
	assert.Equal(t, "s3-master", byPort[":9005"].Probe)
	assert.Equal(t, 9999, byPort[":18902"].TargetPort)
	assert.True(t, byPort[":18902"].BackendPurePQ)
	assert.Equal(t, haingress.ProtocolHTTP, byPort[":8085"].Protocol)
}

func TestProvider_WriterRoutingAndPoolTranslation(t *testing.T) {
	ctx := context.Background()
	sqlSigner, voters := newTestAuthority(t, haquasar.DomainDataSQL)
	pubVoters := make([]haquasar.PublicVoter, len(voters))
	signers := make([]haquasar.VoterSigner, len(voters))
	for i, v := range voters {
		pubVoters[i] = haquasar.PublicVoterFromSigner(v)
		signers[i] = v
	}
	kvSigner, err := haquasar.NewAuthority(haquasar.AuthorityConfig{
		Domain:  haquasar.DomainDataKV,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	require.NoError(t, err)

	// Ingress uses verify-only authorities (no private keys).
	sqlVerifier, err := haquasar.NewVerifier(pubVoters, haquasar.DomainDataSQL)
	require.NoError(t, err)
	kvVerifier, err := haquasar.NewVerifier(pubVoters, haquasar.DomainDataKV)
	require.NoError(t, err)

	p1 := lease.NewMemoryStore("store-1")
	p2 := lease.NewMemoryStore("store-2")
	p3 := lease.NewMemoryStore("store-3")
	qStore, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	require.NoError(t, err)

	now := time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	pgNode1 := ha.Member{ID: "pg-1", Addr: "10.0.0.11:5432"}
	pgNode2 := ha.Member{ID: "pg-2", Addr: "10.0.0.12:5432"}
	kvNode1 := ha.Member{ID: "kv-1", Addr: "10.0.0.21:6379"}

	pgLease := lease.WriterLease{
		Key:       CanonicalPGWriterLeaseKey,
		Node:      pgNode1.ID,
		Addr:      pgNode1.Addr,
		Epoch:     1,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}
	pgCert, err := sqlSigner.CertifyLease(ctx, pgLease.ToHaLease())
	require.NoError(t, err)
	pgLease.QuasarCert = pgCert
	ok, _, err := qStore.Create(ctx, CanonicalPGWriterLeaseKey, pgLease)
	require.NoError(t, err)
	require.True(t, ok)

	kvLease := lease.WriterLease{
		Key:       CanonicalKVMasterLeaseKey,
		Node:      kvNode1.ID,
		Addr:      kvNode1.Addr,
		Epoch:     1,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}
	kvCert, err := kvSigner.CertifyLease(ctx, kvLease.ToHaLease())
	require.NoError(t, err)
	kvLease.QuasarCert = kvCert
	ok, _, err = qStore.Create(ctx, CanonicalKVMasterLeaseKey, kvLease)
	require.NoError(t, err)
	require.True(t, ok)

	dp := haingress.NewDynamicProvider(nil, func() time.Time { return now })
	prv := New(dp, nil)
	prv.SetClock(func() time.Time { return now })

	require.NoError(t, prv.RegisterAllListeners(
		map[string]haingress.PinnedWriterSpec{
			"pg-rw": {
				Name:       "pg-rw",
				Protocol:   haingress.ProtocolTCP,
				EntryPoint: "pg-rw",
				Store:      qStore,
				LeaseKey:   CanonicalPGWriterLeaseKey,
				Authority:  sqlVerifier,
				Probe:      func(string) bool { return true },
			},
			"pg-zap": {
				Name:       "pg-zap",
				Protocol:   haingress.ProtocolTCP,
				EntryPoint: "pg-zap",
				Store:      qStore,
				LeaseKey:   CanonicalPGWriterLeaseKey,
				TargetPort: 9999,
				Authority:  sqlVerifier,
				Probe:      func(string) bool { return true },
			},
			"kv": {
				Name:       "kv",
				Protocol:   haingress.ProtocolTCP,
				EntryPoint: "kv",
				Store:      qStore,
				LeaseKey:   CanonicalKVMasterLeaseKey,
				Authority:  kvVerifier,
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

	// Pinned writers route to certified primary + attach TCPEpochFence middleware.
	require.Contains(t, cfg.TCP.Services, "pg-rw")
	require.Len(t, cfg.TCP.Services["pg-rw"].LoadBalancer.Servers, 1)
	assert.Equal(t, pgNode1.Addr, cfg.TCP.Services["pg-rw"].LoadBalancer.Servers[0].Address)
	assert.Equal(t, []string{"pg-rw-fence"}, cfg.TCP.Routers["pg-rw"].Middlewares)
	require.NotNil(t, cfg.TCP.Middlewares["pg-rw-fence"].EpochFence)
	assert.Equal(t, uint64(1), cfg.TCP.Middlewares["pg-rw-fence"].EpochFence.Epoch)
	assert.False(t, cfg.TCP.Middlewares["pg-rw-fence"].EpochFence.FencedClosed)

	// pg-zap shares /hanzo/ha/pg/writer and rewrites target port to 9999.
	require.Contains(t, cfg.TCP.Services, "pg-zap")
	require.Len(t, cfg.TCP.Services["pg-zap"].LoadBalancer.Servers, 1)
	assert.Equal(t, "10.0.0.11:9999", cfg.TCP.Services["pg-zap"].LoadBalancer.Servers[0].Address)
	assert.Equal(t, []string{"pg-zap-fence"}, cfg.TCP.Routers["pg-zap"].Middlewares)

	require.Contains(t, cfg.TCP.Services, "kv")
	require.Len(t, cfg.TCP.Services["kv"].LoadBalancer.Servers, 1)
	assert.Equal(t, kvNode1.Addr, cfg.TCP.Services["kv"].LoadBalancer.Servers[0].Address)

	// pg-ro preserves 10:1 local-first weight via TCPWeightedRoundRobin!
	require.NotNil(t, cfg.TCP.Services["pg-ro"].Weighted, "pg-ro must emit Weighted TCP service for 10:1 local affinity")
	require.Len(t, cfg.TCP.Services["pg-ro"].Weighted.Services, 2)
	assert.Equal(t, 10, *cfg.TCP.Services["pg-ro"].Weighted.Services[0].Weight)
	assert.Equal(t, 1, *cfg.TCP.Services["pg-ro"].Weighted.Services[1].Weight)
	firstChild := cfg.TCP.Services["pg-ro"].Weighted.Services[0].Name
	assert.Equal(t, pgNode2.Addr, cfg.TCP.Services[firstChild].LoadBalancer.Servers[0].Address)

	require.Len(t, cfg.HTTP.Services["s3"].LoadBalancer.Servers, 1)
	assert.Equal(t, "http://10.0.0.31:9000", cfg.HTTP.Services["s3"].LoadBalancer.Servers[0].URL)
	require.Len(t, cfg.HTTP.Services["ai-8085"].LoadBalancer.Servers, 1)
	assert.Equal(t, "http://10.0.0.41:8085", cfg.HTTP.Services["ai-8085"].LoadBalancer.Servers[0].URL)

	// Simulate quorum loss (2 of 3 store peers down): pinned writers MUST fail closed!
	p2.SetAvailable(false)
	p3.SetAvailable(false)

	lostSnap := prv.Dynamic().Reconcile(ctx)
	lostCfg := prv.BuildDynamicConfiguration(lostSnap)
	assert.Empty(t, lostCfg.TCP.Services["pg-rw"].LoadBalancer.Servers, "pg-rw must fail closed on quorum loss")
	assert.Empty(t, lostCfg.TCP.Services["pg-zap"].LoadBalancer.Servers, "pg-zap must fail closed on quorum loss")
	assert.Empty(t, lostCfg.TCP.Services["kv"].LoadBalancer.Servers, "kv must fail closed on quorum loss")
	assert.True(t, lostCfg.TCP.Middlewares["pg-rw-fence"].EpochFence.FencedClosed)
	_, open := prv.ActiveEpoch("pg-rw")
	assert.False(t, open, "pg-rw must report fenced closed on quorum loss")
}

func TestProvider_DeclarativeStaticConfigAndAutoEntryPoints(t *testing.T) {
	ctx := context.Background()
	sqlSigner, voters := newTestAuthority(t, haquasar.DomainDataSQL)

	voterCfgs := make([]VoterConfig, len(voters))
	for i, v := range voters {
		voterCfgs[i] = VoterConfig{
			NodeID:      v.NodeID(),
			FaultDomain: v.FaultDomain(),
			PublicKey:   base64.StdEncoding.EncodeToString(v.PublicKey()),
			Weight:      v.Weight(),
			KeyVersion:  v.KeyVersion(),
		}
	}

	now := time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)
	store := lease.NewMemoryStore("kine-sim")
	wl := lease.WriterLease{
		Key:       CanonicalPGWriterLeaseKey,
		Node:      "pg-1",
		Addr:      "10.0.0.11:5432",
		Epoch:     3,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}
	cert, err := sqlSigner.CertifyLease(ctx, wl.ToHaLease())
	require.NoError(t, err)
	wl.QuasarCert = cert
	ok, _, err := store.Create(ctx, CanonicalPGWriterLeaseKey, wl)
	require.NoError(t, err)
	require.True(t, ok)

	// Build provider purely from declarative static configuration struct fields!
	prv := &Provider{
		LocalNodeID:     "pg-2",
		QuorumProfile:   "cft-3-2of3",
		Voters:          voterCfgs,
		AutoEntryPoints: true,
		Listeners: []ListenerConfig{
			{
				Name:     "pg-rw",
				Address:  ":5435",
				Protocol: "tcp",
				Mode:     "pinned_writer",
				LeaseKey: CanonicalPGWriterLeaseKey,
				Domain:   string(haquasar.DomainDataSQL),
				Probe:    "none",
			},
			{
				Name:       "pg-zap",
				Address:    ":9999",
				Protocol:   "tcp",
				Mode:       "pinned_writer",
				LeaseKey:   CanonicalPGWriterLeaseKey,
				TargetPort: 9999,
				Domain:     string(haquasar.DomainDataSQL),
				Probe:      "none",
			},
			{
				Name:     "pg-ro",
				Address:  ":5436",
				Protocol: "tcp",
				Mode:     "healthy_pool",
				Probe:    "none",
				Members: []MemberConfig{
					{ID: "pg-1", Addr: "10.0.0.11:5432"},
					{ID: "pg-2", Addr: "10.0.0.12:5432"},
				},
			},
		},
	}
	prv.SetStore(store)
	prv.SetClock(func() time.Time { return now })
	require.NoError(t, prv.Init())

	eps := prv.EffectiveEntryPoints()
	assert.Equal(t, ":5435", eps["pg-rw"])
	assert.Equal(t, ":9999", eps["pg-zap"])
	assert.Equal(t, ":5436", eps["pg-ro"])

	snap := prv.Dynamic().Reconcile(ctx)
	cfg := prv.BuildDynamicConfiguration(snap)
	require.Len(t, cfg.TCP.Services["pg-rw"].LoadBalancer.Servers, 1)
	assert.Equal(t, "10.0.0.11:5432", cfg.TCP.Services["pg-rw"].LoadBalancer.Servers[0].Address)
	require.Len(t, cfg.TCP.Services["pg-zap"].LoadBalancer.Servers, 1)
	assert.Equal(t, "10.0.0.11:9999", cfg.TCP.Services["pg-zap"].LoadBalancer.Servers[0].Address)

	// Advance clock past ExpiresAt -> BOTH pg-rw and pg-zap MUST fail closed!
	now = now.Add(20 * time.Second)
	expiredCfg := prv.BuildDynamicConfiguration(prv.Dynamic().Reconcile(ctx))
	assert.Empty(t, expiredCfg.TCP.Services["pg-rw"].LoadBalancer.Servers)
	assert.Empty(t, expiredCfg.TCP.Services["pg-zap"].LoadBalancer.Servers)
	assert.True(t, expiredCfg.TCP.Middlewares["pg-rw-fence"].EpochFence.FencedClosed)
	assert.True(t, prv.Tracker().IsFenced("pg-rw"))
}

func TestProvider_SameAddressEpochBumpChangesDynamicConfig(t *testing.T) {
	ctx := context.Background()
	auth, _ := newTestAuthority(t, haquasar.DomainDataSQL)
	prv := New(nil, auth)
	now := time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)
	prv.SetClock(func() time.Time { return now })

	l1 := ha.Lease{Key: CanonicalPGWriterLeaseKey, Owner: ha.Member{ID: "pg-1", Addr: "10.0.0.11:5432"}, Round: 1}
	c1, err := auth.CertifyLease(ctx, l1)
	require.NoError(t, err)
	cfg1 := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 1,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 1,
				ExpiresAt:   now.Add(15 * time.Second),
				Backends:    []haingress.Backend{{NodeID: "pg-1", Address: "10.0.0.11:5432", Healthy: true, Weight: 1}},
				QuasarCert:  c1,
			},
		},
	})

	// Same IP:port, bumped epoch 2 -> dynamic config MUST differ so ConfigurationWatcher reloads!
	l2 := ha.Lease{Key: CanonicalPGWriterLeaseKey, Owner: ha.Member{ID: "pg-1", Addr: "10.0.0.11:5432"}, Round: 2}
	c2, err := auth.CertifyLease(ctx, l2)
	require.NoError(t, err)
	cfg2 := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 2,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 2,
				ExpiresAt:   now.Add(25 * time.Second),
				Backends:    []haingress.Backend{{NodeID: "pg-1", Address: "10.0.0.11:5432", Healthy: true, Weight: 1}},
				QuasarCert:  c2,
			},
		},
	})

	assert.False(t, reflect.DeepEqual(cfg1, cfg2), "same-address epoch advance must produce distinct dynamic.Configuration")
	assert.Equal(t, uint64(1), cfg1.TCP.Middlewares["pg-rw-fence"].EpochFence.Epoch)
	assert.Equal(t, uint64(2), cfg2.TCP.Middlewares["pg-rw-fence"].EpochFence.Epoch)
}

func TestProvider_EpochChangeDrainsActiveTCPConnections(t *testing.T) {
	ctx := context.Background()
	auth, _ := newTestAuthority(t, haquasar.DomainDataSQL)
	prv := New(nil, auth)
	now := time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)
	prv.SetClock(func() time.Time { return now })

	writer1Addr, stop1 := startEchoServer(t)
	defer stop1()
	writer2Addr, stop2 := startEchoServer(t)
	defer stop2()

	lease1 := ha.Lease{Key: CanonicalPGWriterLeaseKey, Owner: ha.Member{ID: "pg-1", Addr: writer1Addr}, Round: 1}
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
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 1,
				ExpiresAt:   now.Add(15 * time.Second),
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
	lease2 := ha.Lease{Key: CanonicalPGWriterLeaseKey, Owner: ha.Member{ID: "pg-2", Addr: writer2Addr}, Round: 2}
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
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 2,
				ExpiresAt:   now.Add(15 * time.Second),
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
	auth, _ := newTestAuthority(t, haquasar.DomainDataSQL)
	prv := New(nil, auth)
	now := time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)
	prv.SetClock(func() time.Time { return now })

	// Admit epoch 5 for pg-1.
	lease5 := ha.Lease{Key: CanonicalPGWriterLeaseKey, Owner: ha.Member{ID: "pg-1", Addr: "10.0.0.1:5432"}, Round: 5}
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
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 5,
				ExpiresAt:   now.Add(15 * time.Second),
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
	lease4 := ha.Lease{Key: CanonicalPGWriterLeaseKey, Owner: ha.Member{ID: "pg-0", Addr: "10.0.0.9:5432"}, Round: 4}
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
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 4,
				ExpiresAt:   now.Add(15 * time.Second),
				Backends:    []haingress.Backend{{NodeID: "pg-0", Address: "10.0.0.9:5432", Healthy: true, Weight: 1}},
				QuasarCert:  cert4,
			},
		},
	})
	assert.Empty(t, cfgStale.TCP.Services["pg-rw"].LoadBalancer.Servers, "stale epoch 4 must be rejected fail-closed")
	_, ok = prv.ActiveEpoch("pg-rw")
	assert.False(t, ok)

	// Same epoch 5 with a different owner (split-brain attempt) must be rejected.
	lease5Conflict := ha.Lease{Key: CanonicalPGWriterLeaseKey, Owner: ha.Member{ID: "pg-2", Addr: "10.0.0.2:5432"}, Round: 5}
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
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 5,
				ExpiresAt:   now.Add(15 * time.Second),
				Backends:    []haingress.Backend{{NodeID: "pg-2", Address: "10.0.0.2:5432", Healthy: true, Weight: 1}},
				QuasarCert:  cert5Conflict,
			},
		},
	})
	assert.Empty(t, cfgConflict.TCP.Services["pg-rw"].LoadBalancer.Servers, "conflicting owner at same epoch must be rejected")

	// Cert signed for wrong domain (DomainDataKV instead of DomainDataSQL) must be rejected.
	wrongDomainAuth, _ := newTestAuthority(t, haquasar.DomainDataKV)
	lease6 := ha.Lease{Key: CanonicalPGWriterLeaseKey, Owner: ha.Member{ID: "pg-2", Addr: "10.0.0.2:5432"}, Round: 6}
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
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 6,
				ExpiresAt:   now.Add(15 * time.Second),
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

	// Unchanged polling ticks must NOT re-emit duplicate dynamic.Messages.
	select {
	case extra := <-ch:
		t.Fatalf("unexpected duplicate dynamic.Message emitted for unchanged config: %+v", extra)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestProvider_LeaseRenewalSkipsConfigReloadAndUpdatesLiveExpiry(t *testing.T) {
	ctx := context.Background()
	auth, _ := newTestAuthority(t, haquasar.DomainDataSQL)
	prv := New(nil, auth)
	var nowNs atomic.Int64
	now0 := time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)
	nowNs.Store(now0.UnixNano())
	prv.SetClock(func() time.Time { return time.Unix(0, nowNs.Load()).UTC() })

	writerAddr, stop := startEchoServer(t)
	defer stop()

	l1 := ha.Lease{Key: CanonicalPGWriterLeaseKey, Owner: ha.Member{ID: "pg-1", Addr: writerAddr}, Round: 1}
	c1, err := auth.CertifyLease(ctx, l1)
	require.NoError(t, err)

	cfg1 := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 1,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 1,
				ExpiresAt:   now0.Add(15 * time.Second),
				Backends:    []haingress.Backend{{NodeID: "pg-1", Address: writerAddr, Healthy: true, Weight: 1}},
				QuasarCert:  c1,
			},
		},
	})

	dm := tcp.NewDialerManager(nil)
	dm.Update(map[string]*dynamic.TCPServersTransport{"default@internal": {}})
	dialer, err := dm.Build(&dynamic.TCPServersLoadBalancer{}, false)
	require.NoError(t, err)
	rawProxy, err := tcp.NewProxy(writerAddr, dialer)
	require.NoError(t, err)
	var backendDials atomic.Int32
	countingBackend := tcp.HandlerFunc(func(conn tcp.WriteCloser) {
		backendDials.Add(1)
		rawProxy.ServeTCP(conn)
	})
	fencedHandler, err := prv.WrapTCPHandler("pg-rw", countingBackend)
	require.NoError(t, err)

	// Lease renewal: same owner/epoch/backend, extended ExpiresAt -> dynamic.Configuration MUST be identical!
	now1 := now0.Add(10 * time.Second)
	finalDeadline := now1.Add(15 * time.Second) // now0 + 25s
	nowNs.Store(now1.UnixNano())
	cfg2 := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 2,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 1,
				ExpiresAt:   finalDeadline,
				Backends:    []haingress.Backend{{NodeID: "pg-1", Address: writerAddr, Healthy: true, Weight: 1}},
				QuasarCert:  c1,
			},
		},
	})
	assert.True(t, reflect.DeepEqual(cfg1, cfg2), "routine lease renewal must produce identical dynamic.Configuration")

	// Existing fencedHandler (installed once, never rebuilt) must accept connections
	// after the original deadline (now0+15s) while the renewed lease is valid.
	nowNs.Store(now0.Add(20 * time.Second).UnixNano())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go fencedHandler.ServeTCP(c.(*net.TCPConn))
		}
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	_, err = c.Write([]byte("ok"))
	require.NoError(t, err)
	buf := make([]byte, 2)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	_, err = io.ReadFull(c, buf)
	require.NoError(t, err)
	assert.Equal(t, "ok", string(buf))
	assert.Equal(t, int32(1), backendDials.Load(), "accepted post-original-deadline connection must dial backend")
	_ = c.Close()

	// Reconciliation has stopped (no further Reconcile/BuildDynamicConfiguration calls).
	// At the exact final deadline AND after it, connections MUST be rejected with ZERO backend dials.
	for _, ts := range []time.Time{finalDeadline, finalDeadline.Add(5 * time.Second)} {
		nowNs.Store(ts.UnixNano())
		cExp, err := net.Dial("tcp", ln.Addr().String())
		require.NoError(t, err)
		_ = cExp.SetReadDeadline(time.Now().Add(time.Second))
		_, err = cExp.Read(buf)
		assert.Error(t, err, "must fail closed at/after final deadline %s", ts)
		_ = cExp.Close()
		assert.Equal(t, int32(1), backendDials.Load(), "rejected connection at/after final deadline must make zero backend dials")
	}
}

func TestProvider_AllCanonicalQuasarHADomainsAndCustomDomain(t *testing.T) {
	ctx := context.Background()
	_, voters := newTestAuthority(t, haquasar.DomainDataSQL)

	signers := make([]haquasar.VoterSigner, len(voters))
	voterCfgs := make([]VoterConfig, len(voters))
	for i, v := range voters {
		signers[i] = v
		voterCfgs[i] = VoterConfig{
			NodeID:      v.NodeID(),
			FaultDomain: v.FaultDomain(),
			PublicKey:   base64.StdEncoding.EncodeToString(v.PublicKey()),
			Weight:      v.Weight(),
			KeyVersion:  v.KeyVersion(),
		}
	}

	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	store := lease.NewMemoryStore("quasar-all-domains")

	type domainCase struct {
		name         string
		leaseKey     string
		domain       haquasar.Domain
		explicitDom  bool
		nodeID       string
		addr         string
		targetPort   int
		expectedAddr string
	}

	cases := []domainCase{
		{name: "pg-rw", leaseKey: CanonicalPGWriterLeaseKey, domain: haquasar.DomainDataSQL, nodeID: "pg-1", addr: "10.0.1.1:5432", expectedAddr: "10.0.1.1:5432"},
		{name: "pg-zap", leaseKey: CanonicalPGWriterLeaseKey, domain: haquasar.DomainDataSQL, nodeID: "pg-1", addr: "10.0.1.1:5432", targetPort: 9999, expectedAddr: "10.0.1.1:9999"},
		{name: "kv", leaseKey: CanonicalKVMasterLeaseKey, domain: haquasar.DomainDataKV, nodeID: "kv-1", addr: "10.0.2.1:6379", expectedAddr: "10.0.2.1:6379"},
		{name: "s3", leaseKey: CanonicalS3FilerLeaseKey, domain: haquasar.DomainDataS3, nodeID: "s3-1", addr: "10.0.3.1:9000", expectedAddr: "10.0.3.1:9000"},
		{name: "datastore", leaseKey: CanonicalDatastoreLeaseKey, domain: haquasar.DomainDataDatastore, nodeID: "ds-1", addr: "10.0.4.1:9000", expectedAddr: "10.0.4.1:9000"},
		{name: "base", leaseKey: CanonicalBaseWriterLeaseKey, domain: haquasar.DomainDataBase, nodeID: "base-1", addr: "10.0.5.1:8090", expectedAddr: "10.0.5.1:8090"},
		{name: "cloud", leaseKey: CanonicalCloudLeaderLeaseKey, domain: haquasar.DomainCloud, nodeID: "cloud-1", addr: "10.0.6.1:8080", expectedAddr: "10.0.6.1:8080"},
		{name: "chain", leaseKey: CanonicalChainLeaderLeaseKey, domain: haquasar.DomainChain, nodeID: "chain-1", addr: "10.0.7.1:9650", expectedAddr: "10.0.7.1:9650"},
		{name: "custom-svc", leaseKey: "/custom/ml/coordinator", domain: haquasar.Domain("custom.ml"), explicitDom: true, nodeID: "ml-1", addr: "10.0.8.1:7000", expectedAddr: "10.0.8.1:7000"},
	}

	seededKeys := make(map[string]bool)
	listeners := make([]ListenerConfig, 0, len(cases))
	for _, tc := range cases {
		if !seededKeys[tc.leaseKey] {
			auth, err := haquasar.NewAuthority(haquasar.AuthorityConfig{
				Domain:  tc.domain,
				Profile: topology.ProfileCFT3,
				Voters:  signers,
			})
			require.NoError(t, err)

			wl := lease.WriterLease{
				Key:       tc.leaseKey,
				Node:      tc.nodeID,
				Addr:      tc.addr,
				Epoch:     1,
				TTLSec:    30,
				UpdatedAt: now,
				ExpiresAt: now.Add(30 * time.Second),
			}
			cert, err := auth.CertifyLease(ctx, wl.ToHaLease())
			require.NoError(t, err)
			wl.QuasarCert = cert

			ok, _, err := store.Create(ctx, tc.leaseKey, wl)
			require.NoError(t, err)
			require.True(t, ok)
			seededKeys[tc.leaseKey] = true
		}

		lc := ListenerConfig{
			Name:       tc.name,
			Protocol:   "tcp",
			Mode:       "pinned_writer",
			LeaseKey:   tc.leaseKey,
			TargetPort: tc.targetPort,
			Probe:      "none",
		}
		if tc.explicitDom {
			lc.Domain = string(tc.domain)
		}
		listeners = append(listeners, lc)
	}

	prv := &Provider{
		QuorumProfile: "cft-3-2of3",
		Voters:        voterCfgs,
		Listeners:     listeners,
	}
	prv.SetStore(store)
	prv.SetClock(func() time.Time { return now })
	require.NoError(t, prv.Init())

	snap := prv.Dynamic().Reconcile(ctx)
	cfg := prv.BuildDynamicConfiguration(snap)

	for _, tc := range cases {
		require.Contains(t, cfg.TCP.Services, tc.name, "missing service for domain %s", tc.domain)
		require.Len(t, cfg.TCP.Services[tc.name].LoadBalancer.Servers, 1, "route %s must admit certified writer", tc.name)
		assert.Equal(t, tc.expectedAddr, cfg.TCP.Services[tc.name].LoadBalancer.Servers[0].Address, "route %s target mismatch", tc.name)
		assert.False(t, cfg.TCP.Middlewares[tc.name+"-fence"].EpochFence.FencedClosed, "route %s must not be fenced closed", tc.name)
		ep, open := prv.ActiveEpoch(tc.name)
		assert.True(t, open, "route %s must report active epoch", tc.name)
		assert.Equal(t, uint64(1), ep)
	}
}

type mockKineKVClient struct {
	endpoint string
	getFn    func(ctx context.Context, ep, key string) (hakine.KVRecord, error)
}

func (m *mockKineKVClient) Get(ctx context.Context, key string) (hakine.KVRecord, error) {
	return m.getFn(ctx, m.endpoint, key)
}

func (m *mockKineKVClient) Create(context.Context, string, []byte) (bool, hakine.KVRecord, error) {
	return false, hakine.KVRecord{}, nil
}

func (m *mockKineKVClient) CompareAndSwap(context.Context, string, int64, []byte) (bool, hakine.KVRecord, error) {
	return false, hakine.KVRecord{}, nil
}

func (m *mockKineKVClient) Close() error { return nil }

func TestProvider_KineEndpointRotationAndTransientRPCErrorHoldsUnexpiredLease(t *testing.T) {
	ctx := context.Background()
	sqlSigner, voters := newTestAuthority(t, haquasar.DomainDataSQL)

	voterCfgs := make([]VoterConfig, len(voters))
	for i, v := range voters {
		voterCfgs[i] = VoterConfig{
			NodeID:      v.NodeID(),
			FaultDomain: v.FaultDomain(),
			PublicKey:   base64.StdEncoding.EncodeToString(v.PublicKey()),
			Weight:      v.Weight(),
			KeyVersion:  v.KeyVersion(),
		}
	}

	now := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	wl := lease.WriterLease{
		Key:       CanonicalPGWriterLeaseKey,
		Node:      "pg-1",
		Addr:      "10.0.0.11:5432",
		Epoch:     1,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}
	cert, err := sqlSigner.CertifyLease(ctx, wl.ToHaLease())
	require.NoError(t, err)
	wl.QuasarCert = cert
	payload, err := json.Marshal(wl)
	require.NoError(t, err)

	var allFail atomic.Bool
	var ep0Calls, ep1Calls atomic.Int32
	kineStore := hakine.NewStore(hakine.Config{
		Endpoints: []string{"stalled-kine:2379", "healthy-kine:2379"},
		Dial: func(endpoints []string, _ time.Duration) (hakine.KVClient, error) {
			return &mockKineKVClient{
				endpoint: endpoints[0],
				getFn: func(_ context.Context, ep, key string) (hakine.KVRecord, error) {
					if allFail.Load() {
						return hakine.KVRecord{}, context.DeadlineExceeded
					}
					if ep == "stalled-kine:2379" {
						ep0Calls.Add(1)
						return hakine.KVRecord{}, errors.New("rpc timeout on stalled local kine")
					}
					ep1Calls.Add(1)
					return hakine.KVRecord{
						Key:         key,
						Value:       payload,
						ModRevision: 7,
						Exists:      true,
					}, nil
				},
			}, nil
		},
	})

	prv := &Provider{
		QuorumProfile: "cft-3-2of3",
		Voters:        voterCfgs,
		Listeners: []ListenerConfig{
			{
				Name:     "pg-rw",
				Protocol: "tcp",
				Mode:     "pinned_writer",
				LeaseKey: CanonicalPGWriterLeaseKey,
				Domain:   string(haquasar.DomainDataSQL),
				Probe:    "none",
			},
		},
	}
	prv.SetStore(kineStore)
	prv.SetClock(func() time.Time { return now })
	require.NoError(t, prv.Init())

	// 1. Stalled endpoint 0 must rotate within the same Get call to healthy endpoint 1.
	cfg1 := prv.BuildDynamicConfiguration(prv.Dynamic().Reconcile(ctx))
	require.Len(t, cfg1.TCP.Services["pg-rw"].LoadBalancer.Servers, 1)
	assert.Equal(t, "10.0.0.11:5432", cfg1.TCP.Services["pg-rw"].LoadBalancer.Servers[0].Address)
	assert.Equal(t, int32(1), ep0Calls.Load())
	assert.Equal(t, int32(1), ep1Calls.Load())
	assert.False(t, prv.Tracker().IsFenced("pg-rw"))

	// 2. Transient RPC timeout on all endpoints while lease is strictly unexpired (now < ExpiresAt):
	//    must hold verified unexpired lease without fencing closed or draining.
	allFail.Store(true)
	now = now.Add(5 * time.Second)
	cfgHeld := prv.BuildDynamicConfiguration(prv.Dynamic().Reconcile(ctx))
	require.Len(t, cfgHeld.TCP.Services["pg-rw"].LoadBalancer.Servers, 1, "unexpired verified lease must be held across transient RPC error")
	assert.Equal(t, "10.0.0.11:5432", cfgHeld.TCP.Services["pg-rw"].LoadBalancer.Servers[0].Address)
	assert.False(t, cfgHeld.TCP.Middlewares["pg-rw-fence"].EpochFence.FencedClosed)
	assert.False(t, prv.Tracker().IsFenced("pg-rw"))

	// 3. Once clock reaches ExpiresAt during ongoing RPC error: MUST fail closed and fence immediately.
	now = now.Add(10 * time.Second)
	cfgExpired := prv.BuildDynamicConfiguration(prv.Dynamic().Reconcile(ctx))
	assert.Empty(t, cfgExpired.TCP.Services["pg-rw"].LoadBalancer.Servers, "expired lease during RPC error must fail closed")
	assert.True(t, cfgExpired.TCP.Middlewares["pg-rw-fence"].EpochFence.FencedClosed)
	assert.True(t, prv.Tracker().IsFenced("pg-rw"))
}

func TestProbeDatastore_And_ProbeS3Master(t *testing.T) {
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ping" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Ok.\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer okSrv.Close()

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("Not ok"))
	}))
	defer badSrv.Close()

	assert.True(t, ProbeDatastore(okSrv.Listener.Addr().String()))
	assert.False(t, ProbeDatastore(badSrv.Listener.Addr().String()))
	assert.NotNil(t, probeFuncForName("datastore"))

	s3MasterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cluster/status" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"IsWriter":true,"Writer":"10.0.0.19:9333.19333","Members":["10.0.0.19:9333.19333","10.0.0.57:9333.19333"]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer s3MasterSrv.Close()

	s3StandbySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cluster/status" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"IsWriter":false,"Writer":"10.0.0.19:9333.19333","Members":["10.0.0.19:9333.19333"]}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer s3StandbySrv.Close()

	assert.True(t, ProbeS3Master(s3MasterSrv.Listener.Addr().String()))
	assert.False(t, ProbeS3Master(s3StandbySrv.Listener.Addr().String()))
	assert.NotNil(t, probeFuncForName("s3-master"))
}

func TestProvider_RenewalNoConfigChurnAndLiveExpiryDrain(t *testing.T) {
	ctx := context.Background()
	auth, _ := newTestAuthority(t, haquasar.DomainDataSQL)
	prv := New(nil, auth)

	// Start an idle TCP backend to verify active-connection expiry draining.
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer backendLn.Close()
	go func() {
		for {
			c, err := backendLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				for {
					n, rerr := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write(buf[:n])
					}
					if rerr != nil {
						return
					}
				}
			}(c)
		}
	}()

	l1 := ha.Lease{Key: CanonicalPGWriterLeaseKey, Owner: ha.Member{ID: "pg-1", Addr: backendLn.Addr().String()}, Round: 1}
	c1, err := auth.CertifyLease(ctx, l1)
	require.NoError(t, err)

	exp1 := time.Now().UTC().Add(150 * time.Millisecond)
	cfg1 := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 1,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 1,
				ExpiresAt:   exp1,
				Backends:    []haingress.Backend{{NodeID: "pg-1", Address: backendLn.Addr().String(), Healthy: true, Weight: 1}},
				QuasarCert:  c1,
			},
		},
	})

	// Same-epoch renewal extending ExpiresAt must NOT change dynamic.Configuration
	// (avoids full Ingress router rebuilds every lease renewal).
	exp2 := time.Now().UTC().Add(250 * time.Millisecond)
	cfg2 := prv.BuildDynamicConfiguration(haingress.Snapshot{
		Revision: 2,
		Routes: map[string]haingress.Route{
			"pg-rw": {
				Name:        "pg-rw",
				Protocol:    haingress.ProtocolTCP,
				Mode:        haingress.ModePinnedWriter,
				EntryPoint:  "pg-rw",
				LeaseKey:    CanonicalPGWriterLeaseKey,
				WriterEpoch: 1,
				ExpiresAt:   exp2,
				Backends:    []haingress.Backend{{NodeID: "pg-1", Address: backendLn.Addr().String(), Healthy: true, Weight: 1}},
				QuasarCert:  c1,
			},
		},
	})
	assert.True(t, reflect.DeepEqual(cfg1, cfg2), "same-epoch lease renewal should not churn dynamic.Configuration")

	// Wrap a real TCP proxy and establish a live connection.
	dm := tcp.NewDialerManager(nil)
	dm.Update(map[string]*dynamic.TCPServersTransport{"default@internal": {}})
	dialer, err := dm.Build(&dynamic.TCPServersLoadBalancer{}, false)
	require.NoError(t, err)
	rawProxy, err := tcp.NewProxy(backendLn.Addr().String(), dialer)
	require.NoError(t, err)
	fenced, err := prv.WrapTCPHandler("pg-rw", rawProxy)
	require.NoError(t, err)

	frontLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer frontLn.Close()
	go func() {
		for {
			c, err := frontLn.Accept()
			if err != nil {
				return
			}
			go fenced.ServeTCP(c.(*net.TCPConn))
		}
	}()

	cli, err := net.Dial("tcp", frontLn.Addr().String())
	require.NoError(t, err)
	defer cli.Close()
	_, err = cli.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(cli, buf)
	require.NoError(t, err)
	assert.Equal(t, "ping", string(buf))

	// Without any further Watch() poll, the hard expiry timer must drain the
	// active connection once exp2 passes.
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = cli.Read(buf)
	require.Error(t, err, "active TCP connection must be drained automatically when lease expires")
	assert.True(t, prv.Tracker().IsFenced("pg-rw"))
}

func TestProvider_AutoEntryPointsBootstrapsPinnedWritersAndEmitsInitialFailClosed(t *testing.T) {
	store := lease.NewMemoryStore("kine-empty")
	prv := &Provider{
		PollInterval:    5 * 1e9,
		AutoEntryPoints: true,
	}
	prv.SetStore(store)
	require.NoError(t, prv.Init())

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
		require.NotNil(t, msg.Configuration.TCP)
		for _, removed := range []string{"pg-rw", "pg-zap", "pg-ro"} {
			assert.NotContains(t, msg.Configuration.TCP.Routers, removed)
		}
		for _, name := range []string{"kv", "kv-zap", "s3-zap", "datastore-zap"} {
			require.Contains(t, msg.Configuration.TCP.Routers, name)
			mw := msg.Configuration.TCP.Middlewares[name+"-fence"]
			require.NotNil(t, mw)
			require.NotNil(t, mw.EpochFence)
			assert.True(t, mw.EpochFence.FencedClosed, "startup route %s must be fenced closed until lease verified", name)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial fail-closed message")
	}
}
