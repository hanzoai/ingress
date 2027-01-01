package quasarha

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	haingress "hanzo.ai/ha/ingress"
	hakine "hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
	haquasar "hanzo.ai/ha/quasarha"
	"hanzo.ai/ha/topology"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/tcp"
	"hanzo.ai/ingress/pkg/types"
	zaptransport "zap-proto.io/go/transport"
)

func TestProvider_KineTLSPinsPQAndFailsClosedWithoutTLS(t *testing.T) {
	dir := t.TempDir()
	ca := newCA(t)
	caFile := filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(caFile, ca.pem, 0o600))
	clientCert, clientKey := ca.leaf(t, dir, "kine-client")

	// 1. RequirePQ=true with KineEndpoints and NO TLS config MUST fail closed.
	pFail1 := &Provider{
		KineEndpoints: []string{"https://127.0.0.1:2379"},
		RequirePQ:     true,
	}
	err := pFail1.Init()
	require.Error(t, err)
	assert.True(t, errors.Is(err, hakine.ErrPQConfigRequired), "expected ErrPQConfigRequired, got %v", err)

	// Calling Init() a second time MUST still fail closed (bootstrapped not stuck true).
	err = pFail1.Init()
	require.Error(t, err)
	assert.True(t, errors.Is(err, hakine.ErrPQConfigRequired))

	// 2. RequirePQ=true with no KineTLS and no injected store MUST fail closed.
	pFail2 := &Provider{RequirePQ: true}
	err = pFail2.Init()
	require.Error(t, err)
	assert.True(t, errors.Is(err, hakine.ErrPQConfigRequired))

	// 3. RequirePQ=true with plaintext etcd probe listener MUST fail closed.
	pFail3 := &Provider{
		KineEndpoints: []string{"https://127.0.0.1:2379"},
		KineTLS: &types.ClientTLS{
			CA:   caFile,
			Cert: clientCert,
			Key:  clientKey,
		},
		RequirePQ: true,
		Listeners: []ListenerConfig{
			{
				Name:  "etcd-quorum",
				Mode:  "healthy_pool",
				Probe: "etcd",
			},
		},
	}
	err = pFail3.Init()
	require.Error(t, err)
	assert.True(t, errors.Is(err, hakine.ErrPQConfigRequired))

	// 4. Whenever KineTLS is configured (even with RequirePQ=false), TLS MUST pin
	// TLS 1.3 + X25519MLKEM768 + VerifyConnection.
	pTLS := &Provider{
		KineEndpoints: []string{"https://127.0.0.1:2379"},
		KineTLS: &types.ClientTLS{
			CA:   caFile,
			Cert: clientCert,
			Key:  clientKey,
		},
	}
	require.NoError(t, pTLS.Init())
	cfg := pTLS.KineTLSConfig()
	require.NotNil(t, cfg)
	assert.Equal(t, uint16(tls.VersionTLS13), cfg.MinVersion)
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}, cfg.CurvePreferences)
	assert.NotNil(t, cfg.VerifyConnection)
	// VerifyConnection MUST reject a classical-only connection state.
	assert.Error(t, cfg.VerifyConnection(tls.ConnectionState{
		Version: tls.VersionTLS13,
		CurveID: tls.X25519,
	}))
	assert.NoError(t, cfg.VerifyConnection(tls.ConnectionState{
		Version: tls.VersionTLS13,
		CurveID: tls.MLKEM1024,
	}))
	assert.NoError(t, cfg.VerifyConnection(tls.ConnectionState{
		Version: tls.VersionTLS13,
		CurveID: tls.X25519MLKEM768,
	}))

	// 5. Programmatic SetKineTLSConfig MUST upgrade classical config to PQ TLS 1.3.
	pProg := &Provider{
		KineEndpoints: []string{"https://127.0.0.1:2379"},
		RequirePQ:     true,
	}
	pProg.SetKineTLSConfig(&tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519},
	})
	require.NoError(t, pProg.Init())
	progCfg := pProg.KineTLSConfig()
	require.NotNil(t, progCfg)
	assert.Equal(t, uint16(tls.VersionTLS13), progCfg.MinVersion)
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}, progCfg.CurvePreferences)

	// 6. Backward compatibility: existing live config without RequirePQ / KineTLS still works.
	pCompat := &Provider{
		KineEndpoints: []string{"127.0.0.1:2379"},
	}
	require.NoError(t, pCompat.Init())
	assert.Nil(t, pCompat.KineTLSConfig())
}

func TestDefaultHAListeners_CanonicalZAPPlanes(t *testing.T) {
	byName := make(map[string]ListenerSpec)
	for _, l := range DefaultHAListeners() {
		byName[l.Name] = l
	}

	// Hanzo SQL speaks Pure-PQ mTLS 1.3 ZAP natively on :9999 (zap://sql.zt)
	// with native writer redirects — zero ingress SQL proxy listeners.
	for _, removed := range []string{"pg-rw", "pg-zap", "pg-ro"} {
		_, ok := byName[removed]
		assert.False(t, ok, "redundant SQL listener %q must not be in DefaultHAListeners", removed)
	}

	want := []struct {
		name       string
		addr       string
		targetPort int
		leaseKey   string
		domain     haquasar.Domain
	}{
		{"kv-zap", ":9656", 9999, CanonicalKVMasterLeaseKey, haquasar.DomainDataKV},
		{"s3-zap", ":18902", 9999, CanonicalS3FilerLeaseKey, haquasar.DomainDataS3},
		{"datastore-zap", ":9997", 9999, CanonicalDatastoreLeaseKey, haquasar.DomainDataDatastore},
	}

	for _, w := range want {
		spec, ok := byName[w.name]
		require.True(t, ok, "missing canonical ZAP listener %q", w.name)
		assert.Equal(t, w.addr, spec.Address)
		assert.Equal(t, haingress.ProtocolTCP, spec.Protocol)
		assert.Equal(t, haingress.ModePinnedWriter, spec.Mode)
		assert.Equal(t, w.leaseKey, spec.LeaseKey)
		assert.Equal(t, w.targetPort, spec.TargetPort)
		assert.Equal(t, w.domain, spec.Domain)
		assert.True(t, spec.BackendPQ, "ZAP listener %q must enable BackendPQ", w.name)
		assert.True(t, spec.BackendPurePQ, "ZAP listener %q must enable BackendPurePQ", w.name)
	}
}

func startTaggedTLSBackend(t *testing.T, tag string, tlsCfg *tls.Config) (addr string, port int, lastCurve *atomic.Uint32, stop func()) {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ln := tls.NewListener(rawLn, tlsCfg)

	curve := &atomic.Uint32{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer conn.Close()
				tc := conn.(*tls.Conn)
				if err := tc.Handshake(); err != nil {
					return
				}
				st := tc.ConnectionState()
				curve.Store(uint32(st.CurveID))
				buf := make([]byte, 128)
				for {
					n, rerr := tc.Read(buf)
					if n > 0 {
						_, _ = tc.Write([]byte(tag + ":" + string(buf[:n])))
					}
					if rerr != nil {
						return
					}
				}
			}(c)
		}
	}()

	_, portStr, err := net.SplitHostPort(rawLn.Addr().String())
	require.NoError(t, err)
	p, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return rawLn.Addr().String(), p, curve, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestQuasarHA_AllFourDataPlanes_PQUpstreamDialAndClassicalRejection(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	ca := newCA(t)
	caFile := filepath.Join(dir, "ca.pem")
	require.NoError(t, os.WriteFile(caFile, ca.pem, 0o600))
	srvCertFile, srvKeyFile := ca.leaf(t, dir, "zap-backend")
	srvPair, err := tls.LoadX509KeyPair(srvCertFile, srvKeyFile)
	require.NoError(t, err)
	clientCertFile, clientKeyFile := ca.leaf(t, dir, "ingress-client")

	clientPool := x509.NewCertPool()
	clientPool.AddCert(ca.cert)

	pqServerTLS := zaptransport.PQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    clientPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	classicalServerTLS := &tls.Config{
		Certificates:     []tls.Certificate{srvPair},
		ClientCAs:        clientPool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}

	// Start 4 PQ ZAP servers (one per canonical data plane) + 1 classical-only server.
	type planeSetup struct {
		name       string
		leaseKey   string
		domain     haquasar.Domain
		nodeID     string
		basePort   int
		zapPort    int
		zapAddr    string
		lastCurve  *atomic.Uint32
		stopServer func()
	}
	planes := []planeSetup{
		{name: "pg-zap", leaseKey: CanonicalPGWriterLeaseKey, domain: haquasar.DomainDataSQL, nodeID: "pg-1", basePort: 5432},
		{name: "kv-zap", leaseKey: CanonicalKVMasterLeaseKey, domain: haquasar.DomainDataKV, nodeID: "kv-1", basePort: 6379},
		{name: "s3-zap", leaseKey: CanonicalS3FilerLeaseKey, domain: haquasar.DomainDataS3, nodeID: "s3-1", basePort: 9000},
		{name: "datastore-zap", leaseKey: CanonicalDatastoreLeaseKey, domain: haquasar.DomainDataDatastore, nodeID: "ds-1", basePort: 8123},
	}
	for i := range planes {
		addr, port, curve, stop := startTaggedTLSBackend(t, planes[i].name, pqServerTLS)
		defer stop()
		planes[i].zapAddr = addr
		planes[i].zapPort = port
		planes[i].lastCurve = curve
		planes[i].stopServer = stop
	}
	classicalAddr, _, _, stopClassical := startTaggedTLSBackend(t, "classical", classicalServerTLS)
	defer stopClassical()

	// Build 3-voter CFT Quasar signers across all 4 canonical data planes.
	signers := make([]haquasar.VoterSigner, 3)
	voterCfgs := make([]VoterConfig, 3)
	for i, name := range []string{"evo", "dgx", "van"} {
		v, err := haquasar.GenerateVoter(name, "az-"+name, 1)
		require.NoError(t, err)
		signers[i] = v
		voterCfgs[i] = VoterConfig{
			NodeID:      v.NodeID(),
			FaultDomain: v.FaultDomain(),
			PublicKey:   base64.StdEncoding.EncodeToString(v.PublicKey()),
			Weight:      v.Weight(),
			KeyVersion:  v.KeyVersion(),
		}
	}

	p1 := lease.NewMemoryStore("s1")
	p2 := lease.NewMemoryStore("s2")
	p3 := lease.NewMemoryStore("s3")
	qStore, err := lease.NewQuorumStore(topology.ProfileCFT3, p1, p2, p3)
	require.NoError(t, err)

	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	listeners := make([]ListenerConfig, 0, len(planes))
	for _, pl := range planes {
		auth, err := haquasar.NewAuthority(haquasar.AuthorityConfig{
			Domain:  pl.domain,
			Profile: topology.ProfileCFT3,
			Voters:  signers,
		})
		require.NoError(t, err)

		wl := lease.WriterLease{
			Key:       pl.leaseKey,
			Node:      pl.nodeID,
			Addr:      net.JoinHostPort("127.0.0.1", strconv.Itoa(pl.basePort)),
			Epoch:     1,
			TTLSec:    15,
			UpdatedAt: now,
			ExpiresAt: now.Add(15 * time.Second),
		}
		cert, err := auth.CertifyLease(ctx, wl.ToHaLease())
		require.NoError(t, err)
		wl.QuasarCert = cert
		ok, _, err := qStore.Create(ctx, pl.leaseKey, wl)
		require.NoError(t, err)
		require.True(t, ok)

		listeners = append(listeners, ListenerConfig{
			Name:       pl.name,
			Protocol:   "tcp",
			Mode:       "pinned_writer",
			LeaseKey:   pl.leaseKey,
			TargetPort: pl.zapPort,
			Domain:     string(pl.domain),
			Probe:      "tcp",
			BackendPQ:  true,
			BackendTLS: &BackendTLSConfig{
				CAFile:   caFile,
				CertFile: clientCertFile,
				KeyFile:  clientKeyFile,
			},
		})
	}

	prv := &Provider{
		QuorumProfile: "cft-3-2of3",
		Voters:        voterCfgs,
		Listeners:     listeners,
	}
	prv.SetStore(qStore)
	prv.SetClock(func() time.Time { return now })
	require.NoError(t, prv.Init())

	snap := prv.Dynamic().Reconcile(ctx)
	cfg := prv.BuildDynamicConfiguration(snap)

	dm := tcp.NewDialerManager(nil)
	dm.Update(cfg.TCP.ServersTransports)

	// Verify all 4 canonical data planes dial over strict PQ TLS 1.3 (X25519MLKEM768)
	// through FencedProxy AND reject classical-only X25519 backends.
	var wg sync.WaitGroup
	for _, pl := range planes {
		pl := pl
		svc := cfg.TCP.Services[pl.name]
		require.NotNil(t, svc, "missing TCP service %q", pl.name)
		require.NotNil(t, svc.LoadBalancer)
		require.Len(t, svc.LoadBalancer.Servers, 1)
		srv := svc.LoadBalancer.Servers[0]
		assert.Equal(t, pl.zapAddr, srv.Address)
		assert.True(t, srv.TLS, "listener %q must enable upstream TLS", pl.name)
		assert.Equal(t, pl.name+"-pq", svc.LoadBalancer.ServersTransport)

		st := cfg.TCP.ServersTransports[svc.LoadBalancer.ServersTransport]
		require.NotNil(t, st)
		require.NotNil(t, st.TLS)
		assert.True(t, st.TLS.RequirePQ)

		dialer, err := dm.Build(svc.LoadBalancer, srv.TLS)
		require.NoError(t, err)

		// Classical-only X25519 backend MUST be rejected fail-closed.
		_, classicalErr := dialer.DialContext(ctx, "tcp", classicalAddr, nil)
		require.Error(t, classicalErr, "listener %q MUST reject classical-only X25519 backend", pl.name)

		// End-to-end proxy through FencedProxy + PQ TLS dialer concurrently under -race.
		proxy, err := tcp.NewProxy(srv.Address, dialer)
		require.NoError(t, err)
		fenced, err := prv.WrapTCPHandler(pl.name, proxy)
		require.NoError(t, err)

		wg.Add(1)
		go func() {
			defer wg.Done()
			feLn, err := net.Listen("tcp", "127.0.0.1:0")
			if !assert.NoError(t, err) {
				return
			}
			defer feLn.Close()
			accepted := make(chan struct{})
			go func() {
				defer close(accepted)
				c, err := feLn.Accept()
				if err != nil {
					return
				}
				fenced.ServeTCP(c.(*net.TCPConn))
			}()

			client, err := net.Dial("tcp", feLn.Addr().String())
			if !assert.NoError(t, err) {
				return
			}
			_, err = client.Write([]byte("ping"))
			assert.NoError(t, err)
			buf := make([]byte, 64)
			_ = client.SetReadDeadline(time.Now().Add(2 * time.Second))
			n, err := client.Read(buf)
			assert.NoError(t, err)
			assert.Equal(t, pl.name+":ping", string(buf[:n]))
			_ = client.Close()
			<-accepted

			gotCurve := tls.CurveID(pl.lastCurve.Load())
			assert.Contains(t, []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}, gotCurve,
				"data plane %s (%s) must negotiate a PQ curve (MLKEM1024 or X25519MLKEM768)", pl.domain, pl.name)
		}()
	}
	wg.Wait()

	// Quorum loss (2/3 store peers down) MUST fail closed across all 4 data planes.
	p2.SetAvailable(false)
	p3.SetAvailable(false)
	lostCfg := prv.BuildDynamicConfiguration(prv.Dynamic().Reconcile(ctx))
	for _, pl := range planes {
		assert.Empty(t, lostCfg.TCP.Services[pl.name].LoadBalancer.Servers,
			"data plane %s must fail closed on quorum loss", pl.domain)
		assert.True(t, lostCfg.TCP.Middlewares[pl.name+"-fence"].EpochFence.FencedClosed)
	}
}

type mldsaPKI struct {
	cert   *x509.Certificate
	key    *mldsa.PrivateKey
	pem    []byte
	caFile string
	pool   *x509.CertPool
}

func newMLDSA65CA(t *testing.T, dir string) mldsaPKI {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "quasarha-pure-pq-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caFile := filepath.Join(dir, "mldsa-ca.pem")
	require.NoError(t, os.WriteFile(caFile, caPEM, 0o600))
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return mldsaPKI{cert: cert, key: key, pem: caPEM, caFile: caFile, pool: pool}
}

func (ca mldsaPKI) leaf(t *testing.T, dir, name string) (certFile, keyFile string, pair tls.Certificate) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, key.Public(), ca.key)
	require.NoError(t, err)
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	certFile = filepath.Join(dir, name+".crt")
	keyFile = filepath.Join(dir, name+".key")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600))
	pair, err = tls.LoadX509KeyPair(certFile, keyFile)
	require.NoError(t, err)
	return certFile, keyFile, pair
}

func TestQuasarHA_PurePQ_MLKEM1024_MLDSA65_SucceedsAndRejectsP256AndHybrid(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	pqCA := newMLDSA65CA(t, dir)
	_, _, pqSrvPair := pqCA.leaf(t, dir, "purepq-backend")
	pqCliCertFile, pqCliKeyFile, _ := pqCA.leaf(t, dir, "purepq-client")

	p256CA := newCA(t)
	p256CAFile := filepath.Join(dir, "p256-ca.pem")
	require.NoError(t, os.WriteFile(p256CAFile, p256CA.pem, 0o600))
	p256SrvCert, p256SrvKey := p256CA.leaf(t, dir, "p256-backend")
	p256SrvPair, err := tls.LoadX509KeyPair(p256SrvCert, p256SrvKey)
	require.NoError(t, err)
	p256CliCert, p256CliKey := p256CA.leaf(t, dir, "p256-client")

	// 1. Provider.PurePQ=true fails closed when KineTLS is missing.
	pFailMissing := &Provider{
		KineEndpoints: []string{"https://127.0.0.1:2379"},
		PurePQ:        true,
	}
	err = pFailMissing.Init()
	require.Error(t, err)
	assert.True(t, errors.Is(err, hakine.ErrPQConfigRequired))

	// 2. Provider.PurePQ=true fails closed when KineTLS presents a P-256 cert.
	pFailP256 := &Provider{
		KineEndpoints: []string{"https://127.0.0.1:2379"},
		KineTLS: &types.ClientTLS{
			CA:   p256CAFile,
			Cert: p256CliCert,
			Key:  p256CliKey,
		},
		PurePQ: true,
	}
	err = pFailP256.Init()
	require.Error(t, err)
	assert.True(t, errors.Is(err, zaptransport.ErrPurePQRequired))

	// 3. Provider.PurePQ=true with ML-DSA-65 cert pins exclusively MLKEM1024.
	pPureKine := &Provider{
		KineEndpoints: []string{"https://127.0.0.1:2379"},
		KineTLS: &types.ClientTLS{
			CA:   pqCA.caFile,
			Cert: pqCliCertFile,
			Key:  pqCliKeyFile,
		},
		PurePQ: true,
	}
	require.NoError(t, pPureKine.Init())
	kCfg := pPureKine.KineTLSConfig()
	require.NotNil(t, kCfg)
	assert.Equal(t, uint16(tls.VersionTLS13), kCfg.MinVersion)
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024}, kCfg.CurvePreferences)

	// 4. Start four backends:
	//    a) Pure-PQ (MLKEM1024 + ML-DSA-65)
	//    b) P-256 cert with MLKEM1024 KEM
	//    c) P-256 KEM with ML-DSA-65 cert
	//    d) X25519MLKEM768 hybrid KEM with ML-DSA-65 cert
	purePQServerTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCA.pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	pureAddr, purePort, pureCurve, stopPure := startTaggedTLSBackend(t, "s3-purepq", purePQServerTLS)
	defer stopPure()

	p256CertAddr, _, _, stopP256Cert := startTaggedTLSBackend(t, "p256-cert", &tls.Config{
		Certificates:     []tls.Certificate{p256SrvPair},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	})
	defer stopP256Cert()

	p256KEMAddr, _, _, stopP256KEM := startTaggedTLSBackend(t, "p256-kem", &tls.Config{
		Certificates:     []tls.Certificate{pqSrvPair},
		ClientCAs:        pqCA.pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.CurveP256},
	})
	defer stopP256KEM()

	hybridAddr, _, _, stopHybrid := startTaggedTLSBackend(t, "hybrid", &tls.Config{
		Certificates:     []tls.Certificate{pqSrvPair},
		ClientCAs:        pqCA.pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	defer stopHybrid()

	// Build single-plane QuasarHA provider with ListenerConfig.BackendPurePQ=true.
	store := lease.NewMemoryStore("s1")
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	wl := lease.WriterLease{
		Key:       CanonicalS3FilerLeaseKey,
		Node:      "s3-1",
		Addr:      "127.0.0.1:9000",
		Epoch:     1,
		TTLSec:    15,
		UpdatedAt: now,
		ExpiresAt: now.Add(15 * time.Second),
	}
	ok, _, err := store.Create(ctx, CanonicalS3FilerLeaseKey, wl)
	require.NoError(t, err)
	require.True(t, ok)

	prv := &Provider{
		Listeners: []ListenerConfig{
			{
				Name:          "s3-zap",
				Protocol:      "tcp",
				Mode:          "pinned_writer",
				LeaseKey:      CanonicalS3FilerLeaseKey,
				TargetPort:    purePort,
				Probe:         "tcp",
				BackendPurePQ: true,
				BackendTLS: &BackendTLSConfig{
					CAFile:   pqCA.caFile,
					CertFile: pqCliCertFile,
					KeyFile:  pqCliKeyFile,
				},
			},
		},
	}
	prv.SetStore(store)
	prv.SetClock(func() time.Time { return now })
	require.NoError(t, prv.Init())

	snap := prv.Dynamic().Reconcile(ctx)
	cfg := prv.BuildDynamicConfiguration(snap)

	svc := cfg.TCP.Services["s3-zap"]
	require.NotNil(t, svc)
	require.Len(t, svc.LoadBalancer.Servers, 1)
	assert.Equal(t, pureAddr, svc.LoadBalancer.Servers[0].Address)
	st := cfg.TCP.ServersTransports[svc.LoadBalancer.ServersTransport]
	require.NotNil(t, st)
	require.NotNil(t, st.TLS)
	assert.True(t, st.TLS.RequirePQ)
	assert.True(t, st.TLS.PurePQ)

	dm := tcp.NewDialerManager(nil)
	dm.Update(cfg.TCP.ServersTransports)
	dialer, err := dm.Build(svc.LoadBalancer, true)
	require.NoError(t, err)

	// Positive path: Pure-PQ MLKEM1024 + ML-DSA-65 succeeds under -race.
	conn, err := dialer.DialContext(ctx, "tcp", pureAddr, nil)
	require.NoError(t, err)
	tc := conn.(*tls.Conn)
	state := tc.ConnectionState()
	require.NoError(t, zaptransport.VerifyPurePQTLSState(&state))
	assert.Equal(t, tls.MLKEM1024, state.CurveID)
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "s3-purepq:ping", string(buf[:n]))
	_ = conn.Close()
	assert.Equal(t, uint32(tls.MLKEM1024), pureCurve.Load())

	// Negative paths: P-256 cert, P-256 KEM, and X25519MLKEM768 hybrid MUST fail closed!
	_, err = dialer.DialContext(ctx, "tcp", p256KEMAddr, nil)
	require.Error(t, err, "Pure-PQ dialer MUST reject P-256 KEM backend")

	_, err = dialer.DialContext(ctx, "tcp", hybridAddr, nil)
	require.Error(t, err, "Pure-PQ dialer MUST reject X25519MLKEM768 hybrid backend")

	// Even if client trusts the P-256 CA, Pure-PQ MUST reject a P-256 server cert over MLKEM1024!
	dmP256Trust := tcp.NewDialerManager(nil)
	stTrust := st.DeepCopy()
	stTrust.TLS.RootCAs = []types.FileOrContent{types.FileOrContent(p256CAFile)}
	dmP256Trust.Update(map[string]*dynamic.TCPServersTransport{svc.LoadBalancer.ServersTransport: stTrust})
	dialerTrustP256, err := dmP256Trust.Build(svc.LoadBalancer, true)
	require.NoError(t, err)
	_, err = dialerTrustP256.DialContext(ctx, "tcp", p256CertAddr, nil)
	require.Error(t, err, "Pure-PQ dialer MUST reject P-256 server cert even when CA is trusted and curve is MLKEM1024")
}

// TestQuasarHA_GitHTTP_PinnedWriter_NativeBinaryPQZAP verifies that an HTTP
// pinned-writer listener with BackendPurePQ=true (such as git-http on
// /hanzo/ha/git/writer -> :9999) emits a zap+native+pq:// backend URL (ZERO
// plaintext http:// between edge and git!) and optional PQ HTTP
// ServersTransport config.
func TestQuasarHA_GitHTTP_PinnedWriter_NativeBinaryPQZAP(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	pqCA := newMLDSA65CA(t, dir)
	_, _, pqSrvPair := pqCA.leaf(t, dir, "git-writer-zap")
	pqCliCertFile, pqCliKeyFile, _ := pqCA.leaf(t, dir, "edge-client")

	purePQServerTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{pqSrvPair},
		ClientCAs:    pqCA.pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	gitZAPAddr, gitZAPPort, _, stopGit := startTaggedTLSBackend(t, "git-zap", purePQServerTLS)
	defer stopGit()

	store := lease.NewMemoryStore("s1")
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	wl := lease.WriterLease{
		Key:       "/hanzo/ha/git/writer",
		Node:      "git-dgx",
		Addr:      "127.0.0.1:3030",
		Epoch:     1,
		TTLSec:    30,
		UpdatedAt: now,
		ExpiresAt: now.Add(30 * time.Second),
	}
	ok, _, err := store.Create(ctx, "/hanzo/ha/git/writer", wl)
	require.NoError(t, err)
	require.True(t, ok)

	t.Run("DefaultEnvTLS_EmitsNativeBinaryPQZAPURL", func(t *testing.T) {
		prv := &Provider{
			Listeners: []ListenerConfig{
				{
					Name:          "git-http",
					EntryPoint:    "git-http",
					Address:       "127.0.0.1:3035",
					Protocol:      "http",
					Mode:          "pinned_writer",
					LeaseKey:      "/hanzo/ha/git/writer",
					TargetPort:    gitZAPPort,
					Probe:         "tcp",
					BackendPurePQ: true,
				},
			},
		}
		prv.SetStore(store)
		prv.SetClock(func() time.Time { return now })
		require.NoError(t, prv.Init())

		snap := prv.Dynamic().Reconcile(ctx)
		cfg := prv.BuildDynamicConfiguration(snap)

		svc := cfg.HTTP.Services["git-http"]
		require.NotNil(t, svc)
		require.NotNil(t, svc.LoadBalancer)
		require.Len(t, svc.LoadBalancer.Servers, 1)
		assert.Equal(t, "zap+native+pq://"+gitZAPAddr, svc.LoadBalancer.Servers[0].URL)
		assert.Empty(t, svc.LoadBalancer.ServersTransport)
	})

	t.Run("ExplicitBackendTLS_EmitsNativeBinaryPQZAPURLAndServersTransport", func(t *testing.T) {
		prv := &Provider{
			Listeners: []ListenerConfig{
				{
					Name:          "git-http",
					EntryPoint:    "git-http",
					Address:       "127.0.0.1:3035",
					Protocol:      "http",
					Mode:          "pinned_writer",
					LeaseKey:      "/hanzo/ha/git/writer",
					TargetPort:    gitZAPPort,
					Probe:         "tcp",
					BackendPurePQ: true,
					BackendTLS: &BackendTLSConfig{
						CAFile:     pqCA.caFile,
						CertFile:   pqCliCertFile,
						KeyFile:    pqCliKeyFile,
						ServerName: "hanzo-pq-zap.internal",
					},
				},
			},
		}
		prv.SetStore(store)
		prv.SetClock(func() time.Time { return now })
		require.NoError(t, prv.Init())

		snap := prv.Dynamic().Reconcile(ctx)
		cfg := prv.BuildDynamicConfiguration(snap)

		svc := cfg.HTTP.Services["git-http"]
		require.NotNil(t, svc)
		require.Len(t, svc.LoadBalancer.Servers, 1)
		assert.Equal(t, "zap+native+pq://"+gitZAPAddr, svc.LoadBalancer.Servers[0].URL)
		assert.Equal(t, "git-http-pq", svc.LoadBalancer.ServersTransport)

		st := cfg.HTTP.ServersTransports["git-http-pq"]
		require.NotNil(t, st)
		assert.Equal(t, "hanzo-pq-zap.internal", st.ServerName)
		require.Len(t, st.RootCAs, 1)
		require.Len(t, st.Certificates, 1)
	})
}
