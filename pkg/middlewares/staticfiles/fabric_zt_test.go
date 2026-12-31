// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package staticfiles

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zap "zap-proto.io/go"
	"zap-proto.io/go/rpc"
	zaptransport "zap-proto.io/go/transport"
)

type fakeZAPObject struct {
	data         []byte
	etag         string
	cacheControl string
	modTime      time.Time
}

type fakeZAPS3Server struct {
	addr         string
	caFile       string
	cliCert      string
	cliKey       string
	mu           sync.Mutex
	objects      map[string]fakeZAPObject // "bucket/key" -> obj
	wantAK       string
	wantSK       string
	lastALPN     string
	sawHandshake bool
	closeFn      func() error
}

func genStaticMLDSA65PKI(t *testing.T, dir string) (caFile, cliCertFile, cliKeyFile string, caPool *x509.CertPool, srvPair tls.Certificate) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(ca): %v", err)
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-test-pq-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create ML-DSA-65 CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ML-DSA-65 CA: %v", err)
	}
	caFile = filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(name string, dnsNames []string) (string, string, tls.Certificate) {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("mldsa.GenerateKey(%s): %v", name, err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			DNSNames:     dnsNames,
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, k.Public(), caKey)
		if err != nil {
			t.Fatalf("create ML-DSA-65 %s: %v", name, err)
		}
		kb, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatalf("marshal ML-DSA-65 %s: %v", name, err)
		}
		cf := filepath.Join(dir, name+".crt")
		kf := filepath.Join(dir, name+".key")
		if err := os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
			t.Fatal(err)
		}
		pair, err := tls.LoadX509KeyPair(cf, kf)
		if err != nil {
			t.Fatal(err)
		}
		return cf, kf, pair
	}

	_, _, srvPair = makeLeaf("s3-server", []string{"hanzo-pq-zap.internal", "s3.zt", "localhost"})
	cliCertFile, cliKeyFile, _ = makeLeaf("tls", nil)
	return
}

func startFakePurePQZAPS3Server(t *testing.T, objs map[string]fakeZAPObject, ak, sk string) *fakeZAPS3Server {
	t.Helper()
	dir := t.TempDir()
	caFile, cliCert, cliKey, caPool, srvPair := genStaticMLDSA65PKI(t, dir)

	fsrv := &fakeZAPS3Server{
		caFile:  caFile,
		cliCert: cliCert,
		cliKey:  cliKey,
		objects: objs,
		wantAK:  ak,
		wantSK:  sk,
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	fsrv.addr = rawLn.Addr().String()

	pqLn := zaptransport.WrapPurePQListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		VerifyConnection: func(cs tls.ConnectionState) error {
			fsrv.mu.Lock()
			fsrv.sawHandshake = true
			fsrv.lastALPN = cs.NegotiatedProtocol
			fsrv.mu.Unlock()
			return nil
		},
	})

	srv := zaptransport.Serve(pqLn, fsrv.dispatch)
	fsrv.closeFn = srv.Close
	t.Cleanup(func() { _ = srv.Close() })
	return fsrv
}

func (s *fakeZAPS3Server) checkAuth(capBytes []byte) error {
	if s.wantAK == "" && s.wantSK == "" {
		return nil
	}
	m, err := zap.Parse(capBytes)
	if err != nil {
		return errors.New("[S3:AccessDenied] missing capability")
	}
	r := m.Root()
	if r.Text(zapAuthCapAccessKeyOff) != s.wantAK || r.Text(zapAuthCapSecretKeyOff) != s.wantSK {
		return errors.New("[S3:AccessDenied] invalid credentials")
	}
	return nil
}

func (s *fakeZAPS3Server) dispatch(envelope []byte) ([]byte, error) {
	call, err := rpc.ParseRequest(envelope)
	if err != nil {
		return nil, err
	}
	if err := s.checkAuth(call.Cap); err != nil {
		return rpc.BuildResponse(rpc.StatusForbidden, call.PromiseID, []byte(err.Error())), nil
	}

	m, err := zap.Parse(call.Payload)
	if err != nil {
		return rpc.BuildResponse(rpc.StatusBadRequest, call.PromiseID, []byte(err.Error())), nil
	}
	r := m.Root()

	s.mu.Lock()
	defer s.mu.Unlock()

	switch call.Method {
	case zapS3StatObjectOrdinal:
		bucket, key := r.Text(zapStatReqBucketOff), r.Text(zapStatReqKeyOff)
		obj, ok := s.objects[bucket+"/"+key]
		if !ok {
			return rpc.BuildResponse(rpc.StatusNotFound, call.PromiseID, []byte("[S3:NoSuchKey] not found")), nil
		}
		b := zap.NewBuilder(len(key) + len(obj.etag) + len(obj.cacheControl) + 128)
		ob := b.StartObject(64)
		ob.SetText(zapStatRespKeyOff, key)
		ob.SetText(zapStatRespEtagOff, obj.etag)
		ob.SetText(zapStatRespCacheControlOff, obj.cacheControl)
		ob.SetInt64(zapStatRespSizeOff, int64(len(obj.data)))
		if !obj.modTime.IsZero() {
			ob.SetInt64(zapStatRespLastModifiedUnixOff, obj.modTime.Unix())
			ob.SetInt64(zapStatRespLastModifiedUnixNsOff, obj.modTime.UnixNano())
		}
		ob.FinishAsRoot()
		return rpc.BuildResponse(rpc.StatusOK, call.PromiseID, b.Finish()), nil

	case zapS3GetObjectOrdinal:
		bucket, key := r.Text(zapGetReqBucketOff), r.Text(zapGetReqKeyOff)
		obj, ok := s.objects[bucket+"/"+key]
		if !ok {
			return rpc.BuildResponse(rpc.StatusNotFound, call.PromiseID, []byte("[S3:NoSuchKey] not found")), nil
		}
		if ifMatch := strings.Trim(r.Text(zapGetReqIfMatchOff), `"`); ifMatch != "" && ifMatch != strings.Trim(obj.etag, `"`) {
			return rpc.BuildResponse(412, call.PromiseID, []byte("[S3:PreconditionFailed] etag mismatch")), nil
		}
		total := int64(len(obj.data))
		if r.Bool(zapGetReqHasMaxBytesOff) && total > r.Int64(zapGetReqMaxBytesOff) {
			return rpc.BuildResponse(413, call.PromiseID, []byte("[S3:EntityTooLarge] exceeds max_bytes")), nil
		}
		data := obj.data
		isPartial := false
		if r.Bool(zapGetReqHasRangeOff) {
			if total == 0 {
				return rpc.BuildResponse(416, call.PromiseID, []byte("[S3:InvalidRange] empty object")), nil
			}
			start := r.Int64(zapGetReqRangeStartOff)
			end := r.Int64(zapGetReqRangeEndOff)
			if start < 0 || start >= total {
				return rpc.BuildResponse(416, call.PromiseID, []byte("[S3:InvalidRange] out of bounds")), nil
			}
			if end < 0 || end >= total {
				end = total - 1
			}
			data = obj.data[start : end+1]
			isPartial = true
		}
		b := zap.NewBuilder(len(data) + len(obj.etag) + len(obj.cacheControl) + 128)
		ob := b.StartObject(88)
		ob.SetBytes(zapGetRespDataOff, data)
		ob.SetText(zapGetRespEtagOff, obj.etag)
		ob.SetText(zapGetRespCacheControlOff, obj.cacheControl)
		ob.SetInt64(zapGetRespSizeOff, total)
		if !obj.modTime.IsZero() {
			ob.SetInt64(zapGetRespLastModifiedUnixOff, obj.modTime.Unix())
			ob.SetInt64(zapGetRespLastModifiedUnixNsOff, obj.modTime.UnixNano())
		}
		ob.SetBool(zapGetRespIsPartialOff, isPartial)
		ob.FinishAsRoot()
		return rpc.BuildResponse(rpc.StatusOK, call.PromiseID, b.Finish()), nil

	case zapS3ListObjectsOrdinal:
		bucket := r.Text(zapListReqBucketOff)
		prefix := r.Text(zapListReqPrefixOff)
		delimiter := r.Text(zapListReqDelimiterOff)
		maxKeys := int(r.Uint32(zapListReqMaxKeysOff))
		var matchedKeys []string
		seenPrefixes := map[string]bool{}
		var commonPrefixes []string
		bPrefix := bucket + "/"
		for full := range s.objects {
			if !strings.HasPrefix(full, bPrefix) {
				continue
			}
			k := strings.TrimPrefix(full, bPrefix)
			if !strings.HasPrefix(k, prefix) {
				continue
			}
			if delimiter != "" {
				rest := strings.TrimPrefix(k, prefix)
				if idx := strings.Index(rest, delimiter); idx >= 0 {
					cp := prefix + rest[:idx+len(delimiter)]
					if !seenPrefixes[cp] {
						seenPrefixes[cp] = true
						commonPrefixes = append(commonPrefixes, cp)
					}
					continue
				}
			}
			matchedKeys = append(matchedKeys, k)
		}
		if maxKeys > 0 && len(matchedKeys) > maxKeys {
			matchedKeys = matchedKeys[:maxKeys]
		}
		b := zap.NewBuilder(256 + len(matchedKeys)*128 + len(commonPrefixes)*64)
		ob := b.StartObject(32)
		if len(matchedKeys) > 0 {
			lb := b.StartList(0)
			for _, k := range matchedKeys {
				obj := s.objects[bPrefix+k]
				eb := zap.NewBuilder(len(k) + len(obj.etag) + 96)
				eob := eb.StartObject(64)
				eob.SetText(zapObjInfoKeyOff, k)
				eob.SetText(zapObjInfoEtagOff, obj.etag)
				eob.SetText(zapObjInfoCacheControlOff, obj.cacheControl)
				eob.SetInt64(zapObjInfoSizeOff, int64(len(obj.data)))
				if !obj.modTime.IsZero() {
					eob.SetInt64(zapObjInfoLastModifiedUnixOff, obj.modTime.Unix())
					eob.SetInt64(zapObjInfoLastModifiedUnixNsOff, obj.modTime.UnixNano())
				}
				eob.FinishAsRoot()
				lb.AddObjectBytes(eb.Finish())
			}
			ob.SetList(zapListRespObjectsOff, lb.FinishOffset(), len(matchedKeys))
		}
		if len(commonPrefixes) > 0 {
			lb := b.StartList(0)
			for _, cp := range commonPrefixes {
				lb.AddObjectBytes([]byte(cp))
			}
			ob.SetList(zapListRespCommonPrefixesOff, lb.FinishOffset(), len(commonPrefixes))
		}
		ob.FinishAsRoot()
		return rpc.BuildResponse(rpc.StatusOK, call.PromiseID, b.Finish()), nil

	default:
		return rpc.BuildResponse(rpc.StatusNotFound, call.PromiseID, nil), nil
	}
}

func TestS3StaticClientRoutesZTThroughFabricOverPurePQZAP(t *testing.T) {
	srv := startFakePurePQZAPS3Server(t, map[string]fakeZAPObject{
		"hanzo-sites/test-zt/index.txt": {
			data:    []byte("hello-pq-zap"),
			etag:    "abc123",
			modTime: time.Date(2026, 12, 31, 4, 0, 0, 0, time.UTC),
		},
	}, "test-ak", "test-sk")

	var (
		mu       sync.Mutex
		services []string
	)
	restore := ingressfabric.SetDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
		mu.Lock()
		services = append(services, service)
		mu.Unlock()
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", srv.addr)
	})
	defer restore()

	// Canonical zap://s3.zt:18901 and legacy s3-http.zt:9005 MUST map to ZT
	// service "s3" (:18901 Pure-PQ ZAP) with zero HTTP :9005 fallback and
	// NextProtos == nil.
	t.Setenv("AWS_ACCESS_KEY_ID", "test-ak")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-sk")
	t.Setenv("INGRESS_ZAP_TLS_CA", srv.caFile)
	t.Setenv("INGRESS_ZAP_TLS_CERT", srv.cliCert)
	t.Setenv("INGRESS_ZAP_TLS_KEY", srv.cliKey)
	t.Setenv("INGRESS_ZAP_TLS_SERVER_NAME", "hanzo-pq-zap.internal")

	for _, ep := range []string{"zap://s3.zt", "zap://s3.zt:18901", "zap+pq://s3.zt:18901", "zap+native+pq://s3.zt:18901", "s3-http.zt:9005"} {
		t.Setenv("S3_ENDPOINT", ep)
		fsys, err := newObjectFS("s3://hanzo-sites/test-zt")
		if err != nil {
			t.Fatalf("newObjectFS(%s): %v", ep, err)
		}
		f, err := fsys.Open("index.txt")
		if err != nil {
			t.Fatalf("s3FS.Open(%s): %v", ep, err)
		}
		got, err := io.ReadAll(f)
		_ = f.Close()
		if err != nil {
			t.Fatalf("read index.txt (%s): %v", ep, err)
		}
		if !bytes.Equal(got, []byte("hello-pq-zap")) {
			t.Fatalf("body (%s) = %q, want hello-pq-zap", ep, got)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	if len(services) == 0 {
		t.Fatal("expected S3 static client to dial s3 via fabric, got 0 calls")
	}
	for _, svc := range services {
		if svc != "s3" {
			t.Errorf("fabric service = %q, want s3 (mapped from s3-http.zt:9005)", svc)
		}
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()
	if !srv.sawHandshake {
		t.Fatal("expected Pure-PQ mTLS 1.3 handshake")
	}
	if srv.lastALPN != "" {
		t.Fatalf("negotiated ALPN = %q, want empty (NextProtos: nil)", srv.lastALPN)
	}
}

func TestParseS3ZAPEndpoint_PurePQOnlyNoHTTPFallback(t *testing.T) {
	valid := []struct {
		raw       string
		wantAddr  string
		wantZTSvc string
	}{
		{"zap://s3.zt", "s3.zt:9999", "s3"},
		{"zap://s3.zt:18901", "s3.zt:18901", "s3"},
		{"zap+pq://s3.zt:18901", "s3.zt:18901", "s3"},
		{"zap+purepq://s3.zt:18901", "s3.zt:18901", "s3"},
		{"zap+native+pq://s3.zt:18901", "s3.zt:18901", "s3"},
		{"zap+native://s3.zt:18901", "s3.zt:18901", "s3"},
		{"s3-http.zt:9005", "s3.zt:9999", "s3"},
		{"s3-ha.zt:9005", "s3.zt:9999", "s3"},
		{"s3.zt:9005", "s3.zt:9999", "s3"},
		{"s3.zt:18901", "s3.zt:18901", "s3"},
		{"zt://s3", "s3.zt:9999", "s3"},
		{"zt://s3-http", "s3.zt:9999", "s3"},
		{"zt://s3-archive", "s3-archive.zt:9999", "s3-archive"},
		{"zap://s3-archive.zt", "s3-archive.zt:9999", "s3-archive"},
		{"zap://s3-archive.zt:18911", "s3-archive.zt:18911", "s3-archive"},
		{"s3-ha.hanzo.svc:9005", "s3-ha.hanzo.svc:9999", ""},
		{"s3-ha.hanzo.svc.cluster.local:9005", "s3-ha.hanzo.svc.cluster.local:9999", ""},
		{"s3.hanzo.svc:9000", "s3.hanzo.svc:9999", ""},
		{"s3.hanzo.svc", "s3.hanzo.svc:9999", ""},
		{"s3-archive.hanzo.svc:9000", "s3-archive.hanzo.svc:9999", ""},
		{"zap://s3-archive.hanzo.svc:18911", "s3-archive.hanzo.svc:18911", ""},
		{"zap://s3-ha.hanzo.svc:18901", "s3-ha.hanzo.svc:18901", ""},
		{"zap://127.0.0.1:45678", "127.0.0.1:45678", ""},
		{"zap+pq://s3-ha.hanzo.svc:18901", "s3-ha.hanzo.svc:18901", ""},
		{"zap+purepq://127.0.0.1:45678", "127.0.0.1:45678", ""},
		{"zap+native+pq://s3-ha.hanzo.svc:18901", "s3-ha.hanzo.svc:18901", ""},
		{"zap+native://s3-ha.hanzo.svc:18901", "s3-ha.hanzo.svc:18901", ""},
	}
	for _, tc := range valid {
		got, err := parseS3ZAPEndpoint(tc.raw)
		if err != nil {
			t.Errorf("parseS3ZAPEndpoint(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got.addr != tc.wantAddr || got.ztService != tc.wantZTSvc {
			t.Errorf("parseS3ZAPEndpoint(%q) = %+v, want addr=%q zt=%q", tc.raw, got, tc.wantAddr, tc.wantZTSvc)
		}
	}

	forbidden := []string{
		"http://s3-ha:9005",
		"https://s3-ha:9005",
		"http://s3-http.zt:9005",
		"https://s3.zt:9005",
		"zt+http://s3-http",
		"zt+https://s3",
		"http+zt://s3",
		"https+zt://s3",
		"zap+tls://s3.hanzo.svc:18901",
		"zap-http://s3.zt:18901",
	}
	for _, raw := range forbidden {
		if _, err := parseS3ZAPEndpoint(raw); !errors.Is(err, zaptransport.ErrPurePQRequired) {
			t.Errorf("parseS3ZAPEndpoint(%q) err = %v, want ErrPurePQRequired", raw, err)
		}
	}
}
