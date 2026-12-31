// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package staticfiles

import (
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"

	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zaptransport "zap-proto.io/go/transport"
)

func startFakeZAPS3WithPKI(t *testing.T, srvPair tls.Certificate, caPool *tls.Config, handler func(env []byte) ([]byte, error)) (addr string, closeFn func()) {
	t.Helper()
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pqLn := zaptransport.WrapPurePQListener(rawLn, caPool.Clone())
	srv := zaptransport.Serve(pqLn, handler)
	t.Cleanup(func() { _ = srv.Close() })
	return rawLn.Addr().String(), func() { _ = srv.Close() }
}

func TestZAPS3Pool_DeadPeerEvictAndRetry(t *testing.T) {
	dir := t.TempDir()
	caFile, cliCert, cliKey, caPool, srvPair := genStaticMLDSA65PKI(t, dir)
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	objsA := map[string]fakeZAPObject{
		"sites/index.html": {data: []byte("from-s3-0"), etag: "etag-a"},
	}
	objsB := map[string]fakeZAPObject{
		"sites/index.html": {data: []byte("from-s3-1"), etag: "etag-b"},
	}
	fsrvA := &fakeZAPS3Server{objects: objsA, wantAK: "ak", wantSK: "sk"}
	fsrvB := &fakeZAPS3Server{objects: objsB, wantAK: "ak", wantSK: "sk"}

	addrA, closeA := startFakeZAPS3WithPKI(t, srvPair, srvTLS, fsrvA.dispatch)
	addrB, _ := startFakeZAPS3WithPKI(t, srvPair, srvTLS, fsrvB.dispatch)

	var activeAddr atomic.Value
	activeAddr.Store(addrA)
	var dials atomic.Int32
	defer ingressfabric.SetDialerForTest(func(ctx context.Context, _ string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", activeAddr.Load().(string))
	})()

	target := zapS3Target{addr: "s3.zt:18901", ztService: "s3"}
	tlsCfg, err := loadS3ZAPTLSConfig(target, zapS3TLSFiles{
		caFile:     caFile,
		certFile:   cliCert,
		keyFile:    cliKey,
		serverName: "hanzo-pq-zap.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	client := &zapS3Client{
		target:  target,
		tlsCfg:  tlsCfg,
		authCap: encodeZAPAuthCap("ak", "sk"),
	}
	client.pool = zaptransport.NewPool(client.dialPooled)
	t.Cleanup(func() { client.pool.Close() })

	store := &zapS3Store{client: client, bucket: "sites"}

	// Warm pooled connection against s3-0 (peer A).
	info, err := store.stat(context.Background(), "index.html")
	if err != nil {
		t.Fatalf("warm stat failed: %v", err)
	}
	if info.etag != "etag-a" {
		t.Fatalf("warm etag=%q, want etag-a", info.etag)
	}

	// Simulate s3-0 drain/termination and ZT reroute to s3-1 (peer B).
	activeAddr.Store(addrB)
	closeA()

	start := time.Now()
	info2, err := store.stat(context.Background(), "index.html")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("stat failover after s3-0 close failed in %s: %v", elapsed, err)
	}
	if info2.etag != "etag-b" {
		t.Fatalf("failover etag=%q, want etag-b", info2.etag)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("s3 failover stalled for %s (>500ms)", elapsed)
	}
	if dials.Load() != 2 {
		t.Fatalf("expected 2 dials (warm + failover), got %d", dials.Load())
	}
}

func TestZAPS3Pool_BlackholedPeerEvictAndRetry(t *testing.T) {
	dir := t.TempDir()
	caFile, cliCert, cliKey, caPool, srvPair := genStaticMLDSA65PKI(t, dir)
	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	objsA := map[string]fakeZAPObject{
		"sites/index.html": {data: []byte("from-s3-0"), etag: "etag-a"},
	}
	objsB := map[string]fakeZAPObject{
		"sites/index.html": {data: []byte("from-s3-1"), etag: "etag-b"},
	}
	fsrvA := &fakeZAPS3Server{objects: objsA, wantAK: "ak", wantSK: "sk"}
	fsrvB := &fakeZAPS3Server{objects: objsB, wantAK: "ak", wantSK: "sk"}

	unblock := make(chan struct{})
	var callsA atomic.Int32

	addrA, _ := startFakeZAPS3WithPKI(t, srvPair, srvTLS, func(env []byte) ([]byte, error) {
		if callsA.Add(1) == 1 {
			return fsrvA.dispatch(env)
		}
		// Blackhole second call on the reused pooled connection.
		<-unblock
		return nil, context.DeadlineExceeded
	})
	t.Cleanup(func() { close(unblock) })
	addrB, _ := startFakeZAPS3WithPKI(t, srvPair, srvTLS, fsrvB.dispatch)

	var activeAddr atomic.Value
	activeAddr.Store(addrA)
	defer ingressfabric.SetDialerForTest(func(ctx context.Context, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", activeAddr.Load().(string))
	})()

	target := zapS3Target{addr: "s3.zt:18901", ztService: "s3"}
	tlsCfg, err := loadS3ZAPTLSConfig(target, zapS3TLSFiles{
		caFile:     caFile,
		certFile:   cliCert,
		keyFile:    cliKey,
		serverName: "hanzo-pq-zap.internal",
	})
	if err != nil {
		t.Fatal(err)
	}
	client := &zapS3Client{
		target:         target,
		tlsCfg:         tlsCfg,
		authCap:        encodeZAPAuthCap("ak", "sk"),
		attemptTimeout: 150 * time.Millisecond,
	}
	client.pool = zaptransport.NewPool(client.dialPooled)
	t.Cleanup(func() { client.pool.Close() })

	store := &zapS3Store{client: client, bucket: "sites"}

	// Warm pooled connection against s3-0.
	info, err := store.stat(context.Background(), "index.html")
	if err != nil || info.etag != "etag-a" {
		t.Fatalf("warm stat: info=%+v err=%v", info, err)
	}

	// Point new dials to healthy s3-1 while reused s3-0 socket blackholes.
	activeAddr.Store(addrB)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	info2, err := store.stat(ctx, "index.html")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("blackholed s3 failover failed after %s: %v", elapsed, err)
	}
	if info2.etag != "etag-b" {
		t.Fatalf("failover etag=%q, want etag-b", info2.etag)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("blackholed s3 failover stalled for %s (>500ms)", elapsed)
	}
}
