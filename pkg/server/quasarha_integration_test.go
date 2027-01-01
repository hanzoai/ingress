package server

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"hanzo.ai/ha/lease"
	haquasar "hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/config/runtime"
	"hanzo.ai/ingress/pkg/config/static"
	"hanzo.ai/ingress/pkg/provider/quasarha"
	"hanzo.ai/ingress/pkg/server/service"
	"hanzo.ai/ingress/pkg/tcp"
	"hanzo.ai/ingress/pkg/tls"
)

func startTaggedEchoBackend(t *testing.T, tag string) (string, int, func()) {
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
				buf := make([]byte, 128)
				for {
					n, rerr := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write([]byte(tag + ":" + string(buf[:n])))
					}
					if rerr != nil {
						return
					}
				}
			}(c)
		}
	}()
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return ln.Addr().String(), port, func() {
		_ = ln.Close()
		<-done
	}
}

func TestStaticConfig_QuasarHAAutoEntryPoints(t *testing.T) {
	cfg := static.Configuration{
		Providers: &static.Providers{
			QuasarHA: &quasarha.Provider{
				AutoEntryPoints: true,
			},
		},
	}
	cfg.SetEffectiveConfiguration()

	for _, removed := range []string{"pg-rw", "pg-zap", "pg-ro"} {
		_, ok := cfg.EntryPoints[removed]
		assert.False(t, ok, "redundant SQL entrypoint %q must not be auto-registered", removed)
	}

	expected := map[string]string{
		"kv":               ":6381",
		"kv-zap":           ":9656",
		"datastore-http":   ":8125",
		"datastore-native": ":9015",
		"datastore-zap":    ":9997",
		"datastore-ro":     ":8126",
		"base":             ":8097",
		"s3":               ":9005",
		"s3-zap":           ":18902",
		"ai-8085":          ":8085",
		"ai-8086":          ":8086",
		"ai-8087":          ":8087",
	}
	for ep, addr := range expected {
		got, ok := cfg.EntryPoints[ep]
		require.True(t, ok, "missing auto-registered entrypoint %q", ep)
		assert.Equal(t, addr, got.Address)
		require.NotNil(t, got.Transport)
		require.NotNil(t, got.Transport.LifeCycle)
		assert.Equal(t, 5*time.Second, time.Duration(got.Transport.LifeCycle.RequestAcceptGraceTimeout))
		assert.Equal(t, 30*time.Second, time.Duration(got.Transport.LifeCycle.GraceTimeOut))
	}
}

func TestQuasarHA_RouterFactoryLiveTCPFailoverDrainsAndFailsClosed(t *testing.T) {
	ctx := context.Background()

	// 1. Start tagged TCP backends for PG1, PG2, PG-ZAP (shared host 127.0.0.1), and KV1.
	pg1Addr, _, stopPG1 := startTaggedEchoBackend(t, "pg1")
	defer stopPG1()
	pg2Addr, _, stopPG2 := startTaggedEchoBackend(t, "pg2")
	defer stopPG2()
	_, zapPort, stopZAP := startTaggedEchoBackend(t, "pgzap")
	defer stopZAP()
	kv1Addr, _, stopKV1 := startTaggedEchoBackend(t, "kv1")
	defer stopKV1()

	// 2. Build 3-voter CFT Quasar signers (SQL & KV domains) and public-only voter configs for Ingress.
	signers := make([]haquasar.VoterSigner, 3)
	voterCfgs := make([]quasarha.VoterConfig, 3)
	for i, name := range []string{"evo", "dgx", "van"} {
		v, err := haquasar.GenerateVoter(name, "az-"+name, 1)
		require.NoError(t, err)
		signers[i] = v
		voterCfgs[i] = quasarha.VoterConfig{
			NodeID:      v.NodeID(),
			FaultDomain: v.FaultDomain(),
			PublicKey:   base64.StdEncoding.EncodeToString(v.PublicKey()),
			Weight:      v.Weight(),
			KeyVersion:  v.KeyVersion(),
		}
	}
	sqlSigner, err := haquasar.NewAuthority(haquasar.AuthorityConfig{
		Domain:  haquasar.DomainDataSQL,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	require.NoError(t, err)
	kvSigner, err := haquasar.NewAuthority(haquasar.AuthorityConfig{
		Domain:  haquasar.DomainDataKV,
		Profile: topology.ProfileCFT3,
		Voters:  signers,
	})
	require.NoError(t, err)

	// 3. Seed 3-peer CFT QuorumStore with PG epoch 1 (pg1) and KV epoch 1 (kv1).
	p1 := lease.NewMemoryStore("s1")
	p2 := lease.NewMemoryStore("s2")
	p3 := lease.NewMemoryStore("s3")
	qStore, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	require.NoError(t, err)

	now := time.Date(2026, 12, 10, 7, 0, 0, 0, time.UTC)
	pgLease1 := lease.WriterLease{
		Key:       quasarha.CanonicalPGWriterLeaseKey,
		Node:      "pg-1",
		Addr:      pg1Addr,
		Epoch:     1,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}
	pgCert1, err := sqlSigner.CertifyLease(ctx, pgLease1.ToHaLease())
	require.NoError(t, err)
	pgLease1.QuasarCert = pgCert1
	ok, recPG1, err := qStore.Create(ctx, quasarha.CanonicalPGWriterLeaseKey, pgLease1)
	require.NoError(t, err)
	require.True(t, ok)

	kvLease1 := lease.WriterLease{
		Key:       quasarha.CanonicalKVMasterLeaseKey,
		Node:      "kv-1",
		Addr:      kv1Addr,
		Epoch:     1,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}
	kvCert1, err := kvSigner.CertifyLease(ctx, kvLease1.ToHaLease())
	require.NoError(t, err)
	kvLease1.QuasarCert = kvCert1
	ok, _, err = qStore.Create(ctx, quasarha.CanonicalKVMasterLeaseKey, kvLease1)
	require.NoError(t, err)
	require.True(t, ok)

	// 4. Construct declarative QuasarHA provider + real RouterFactory (wires FencedProxy via TCPEpochFence!).
	prv := &quasarha.Provider{
		QuorumProfile: "cft-3-2of3",
		Voters:        voterCfgs,
		Listeners: []quasarha.ListenerConfig{
			{
				Name:     "pg-rw",
				Protocol: "tcp",
				Mode:     "pinned_writer",
				LeaseKey: quasarha.CanonicalPGWriterLeaseKey,
				Domain:   string(haquasar.DomainDataSQL),
				Probe:    "tcp",
			},
			{
				Name:       "pg-zap",
				Protocol:   "tcp",
				Mode:       "pinned_writer",
				LeaseKey:   quasarha.CanonicalPGWriterLeaseKey,
				TargetPort: zapPort,
				Domain:     string(haquasar.DomainDataSQL),
				Probe:      "tcp",
			},
			{
				Name:     "kv",
				Protocol: "tcp",
				Mode:     "pinned_writer",
				LeaseKey: quasarha.CanonicalKVMasterLeaseKey,
				Domain:   string(haquasar.DomainDataKV),
				Probe:    "tcp",
			},
		},
	}
	prv.SetStore(qStore)
	prv.SetClock(func() time.Time { return now })
	require.NoError(t, prv.Init())

	staticCfg := static.Configuration{
		EntryPoints: map[string]*static.EntryPoint{
			"pg-rw":  {Address: ":5435"},
			"pg-zap": {Address: ":9655"},
			"kv":     {Address: ":6381"},
		},
		Providers: &static.Providers{
			QuasarHA: prv,
		},
	}
	transportMgr := service.NewTransportManager(nil)
	transportMgr.Update(map[string]*dynamic.ServersTransport{"default@internal": {}})
	managerFactory := service.NewManagerFactory(staticCfg, nil, nil, transportMgr, proxyBuilderMock{}, nil)
	tlsMgr := tls.NewManager(nil)
	dialerMgr := tcp.NewDialerManager(nil)
	dialerMgr.Update(map[string]*dynamic.TCPServersTransport{"default@internal": {}})

	factory, err := NewRouterFactory(staticCfg, managerFactory, tlsMgr, nil, nil, dialerMgr)
	require.NoError(t, err)

	// Helper to reconcile + build live TCP routers through RouterFactory.
	reconcileRouters := func() map[string]*tcp.HandlerSwitcher {
		dynCfg := prv.BuildDynamicConfiguration(prv.Dynamic().Reconcile(ctx))
		rtConf := runtime.NewConfig(*dynCfg)
		routersTCP, _ := factory.CreateRouters(rtConf)
		out := make(map[string]*tcp.HandlerSwitcher, len(routersTCP))
		for ep, rt := range routersTCP {
			sw := &tcp.HandlerSwitcher{}
			sw.Switch(rt)
			out[ep] = sw
		}
		return out
	}

	// Start live TCP listeners backed by HandlerSwitchers (mirrors TCPEntryPoint).
	switchers := reconcileRouters()
	listenEP := func(ep string) (string, *tcp.HandlerSwitcher, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		sw := switchers[ep]
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go sw.ServeTCP(c.(*net.TCPConn))
			}
		}()
		return ln.Addr().String(), sw, func() {
			_ = ln.Close()
			<-done
		}
	}

	pgRWAddr, pgRWSW, stopRWLn := listenEP("pg-rw")
	defer stopRWLn()
	pgZAPAddr, pgZAPSW, stopZAPLn := listenEP("pg-zap")
	defer stopZAPLn()
	kvAddr, kvSW, stopKVLn := listenEP("kv")
	defer stopKVLn()

	swapAll := func() {
		dynCfg := prv.BuildDynamicConfiguration(prv.Dynamic().Reconcile(ctx))
		rtConf := runtime.NewConfig(*dynCfg)
		routersTCP, _ := factory.CreateRouters(rtConf)
		pgRWSW.Switch(routersTCP["pg-rw"])
		pgZAPSW.Switch(routersTCP["pg-zap"])
		kvSW.Switch(routersTCP["kv"])
	}

	// 5. Connect live clients at epoch 1 through the real RouterFactory-built handlers.
	clientRW1, err := net.Dial("tcp", pgRWAddr)
	require.NoError(t, err)
	defer clientRW1.Close()
	_, err = clientRW1.Write([]byte("hi"))
	require.NoError(t, err)
	buf := make([]byte, 32)
	_ = clientRW1.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := clientRW1.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "pg1:hi", string(buf[:n]))

	clientZAP1, err := net.Dial("tcp", pgZAPAddr)
	require.NoError(t, err)
	defer clientZAP1.Close()
	_, err = clientZAP1.Write([]byte("hi"))
	require.NoError(t, err)
	_ = clientZAP1.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = clientZAP1.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "pgzap:hi", string(buf[:n]))

	clientKV1, err := net.Dial("tcp", kvAddr)
	require.NoError(t, err)
	defer clientKV1.Close()
	_, err = clientKV1.Write([]byte("ok"))
	require.NoError(t, err)
	_ = clientKV1.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = clientKV1.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "kv1:ok", string(buf[:n]))

	// 6. Failover PG writer to pg-2 at epoch 2 -> MUST drain live epoch-1 TCP conns on BOTH pg-rw and pg-zap!
	pgLease2 := lease.WriterLease{
		Key:       quasarha.CanonicalPGWriterLeaseKey,
		Node:      "pg-2",
		Addr:      pg2Addr,
		Epoch:     2,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}
	pgCert2, err := sqlSigner.CertifyLease(ctx, pgLease2.ToHaLease())
	require.NoError(t, err)
	pgLease2.QuasarCert = pgCert2
	ok, _, err = qStore.CompareAndSwap(ctx, quasarha.CanonicalPGWriterLeaseKey, recPG1.ModRev, pgLease2)
	require.NoError(t, err)
	require.True(t, ok)

	swapAll()

	// Both live epoch-1 connections MUST be severed immediately!
	_ = clientRW1.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = clientRW1.Read(buf)
	assert.Error(t, err, "live pg-rw epoch-1 connection MUST be drained on epoch-2 handoff")

	_ = clientZAP1.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = clientZAP1.Read(buf)
	assert.Error(t, err, "live pg-zap epoch-1 connection MUST be drained on epoch-2 handoff")

	// New pg-rw connection MUST route to pg2!
	clientRW2, err := net.Dial("tcp", pgRWAddr)
	require.NoError(t, err)
	defer clientRW2.Close()
	_, err = clientRW2.Write([]byte("e2"))
	require.NoError(t, err)
	_ = clientRW2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = clientRW2.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "pg2:e2", string(buf[:n]))

	// 7. Quorum loss (2/3 store peers down) -> MUST drain live epoch-2 pg-rw & epoch-1 kv conns AND reject new conns fail-closed!
	p2.SetAvailable(false)
	p3.SetAvailable(false)
	swapAll()

	_ = clientRW2.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = clientRW2.Read(buf)
	assert.Error(t, err, "live pg-rw epoch-2 connection MUST be drained on quorum loss")

	_ = clientKV1.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err = clientKV1.Read(buf)
	assert.Error(t, err, "live kv epoch-1 connection MUST be drained on quorum loss")

	// New connection during quorum loss MUST be closed immediately (fail-closed, zero bytes forwarded).
	clientClosed, err := net.Dial("tcp", pgRWAddr)
	require.NoError(t, err)
	defer clientClosed.Close()
	_ = clientClosed.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = clientClosed.Read(buf)
	assert.Error(t, err, "new pg-rw connection during quorum loss must be closed immediately")
	assert.Equal(t, 0, n)
	assert.True(t, err == io.EOF || err != nil)
}
