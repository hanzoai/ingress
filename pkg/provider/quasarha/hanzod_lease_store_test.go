package quasarha

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"hanzo.ai/ha/lease"
	"hanzo.ai/ingress/pkg/types"
)

func makeIngressPurePQPKI(t *testing.T) (srvTLS, cliTLS *tls.Config) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ingress-pq-zap-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	makeLeaf := func(cn string, serial int64) tls.Certificate {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     []string{"localhost", "hanzo-pq-zap.internal"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore:    now,
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, k.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: k}
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	srvTLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{makeLeaf("hanzo-pq-zap.internal", 2)},
		ClientCAs:        roots,
		ClientAuth:       tls.RequireAndVerifyClientCert,
	}
	cliTLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{makeLeaf("ingress", 3)},
		RootCAs:          roots,
		ServerName:       "hanzo-pq-zap.internal",
	}
	return srvTLS, cliTLS
}

func encodeTestIngressLeaseResp(ok, exists bool, errCode uint8, modRev int64, val []byte, errMsg string) []byte {
	out := make([]byte, 1+1+1+8+4+len(val)+2+len(errMsg))
	if ok {
		out[0] = 1
	}
	if exists {
		out[1] = 1
	}
	out[2] = errCode
	binary.LittleEndian.PutUint64(out[3:11], uint64(modRev))
	binary.LittleEndian.PutUint32(out[11:15], uint32(len(val)))
	copy(out[15:15+len(val)], val)
	pos := 15 + len(val)
	binary.LittleEndian.PutUint16(out[pos:pos+2], uint16(len(errMsg)))
	copy(out[pos+2:], errMsg)
	return out
}

func TestHanzodLeaseStorePurePQZAP(t *testing.T) {
	if _, err := newHanzodLeaseStore([]string{"zap://127.0.0.1:9999"}, nil, "", true, true); err == nil {
		t.Fatal("expected fail-closed error when TLS config is nil")
	}
	if got := normalizeZAPLeaseEndpoint("zap://10.0.0.19"); got != "10.0.0.19:9999" {
		t.Fatalf("normalizeZAPLeaseEndpoint port-less mismatch: got %q", got)
	}
	if got := normalizeZAPLeaseEndpoint("zap://hanzod.zt"); got != "hanzod.zt:9999" {
		t.Fatalf("normalizeZAPLeaseEndpoint zt mismatch: got %q", got)
	}
	if got := normalizeZAPLeaseEndpoint("zap+pq://10.0.0.57:9999"); got != "10.0.0.57:9999" {
		t.Fatalf("normalizeZAPLeaseEndpoint mismatch: got %q", got)
	}

	srvTLS, cliTLS := makeIngressPurePQPKI(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	want := lease.WriterLease{
		Key:       "/hanzo/ha/git/writer",
		Node:      "evo",
		Addr:      "10.42.1.93:3030",
		Epoch:     176,
		TTLSec:    30,
		ExpiresAt: time.Now().UTC().Add(30 * time.Second),
		UpdatedAt: time.Now().UTC(),
	}
	wantBytes, _ := json.Marshal(want)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hs, err := readLEFrame(conn)
				if err != nil {
					return
				}
				if _, ok := decodeZAPNodeIDHandshake(hs); !ok {
					return
				}
				_ = writeLEFrame(conn, encodeZAPNodeIDHandshake("mock-hanzod"))
				raw, err := readLEFrame(conn)
				if err != nil {
					return
				}
				corrID, flag, inner, ok := unwrapZAPCorrelated(raw)
				if !ok || flag != zapReqFlagReq {
					return
				}
				op, pay, ok := decodeZAPRaw(inner)
				if !ok || op != zapOpLeaseGet {
					return
				}
				klen := int(binary.LittleEndian.Uint16(pay[0:2]))
				key := string(pay[2 : 2+klen])
				var rpay []byte
				if key == want.Key {
					rpay = encodeTestIngressLeaseResp(true, true, zapLeaseErrOK, 42, wantBytes, "")
				} else {
					rpay = encodeTestIngressLeaseResp(true, false, zapLeaseErrOK, 0, nil, "")
				}
				_ = writeLEFrame(conn, wrapZAPCorrelated(corrID, zapReqFlagResp, encodeZAPRaw(zapOpLeaseGetResp, rpay)))
			}(c)
		}
	}()

	store, err := newHanzodLeaseStore([]string{"zap+pq://127.0.0.1:1", "zap+pq://" + ln.Addr().String()}, cliTLS, "", true, true)
	if err != nil {
		t.Fatalf("newHanzodLeaseStore: %v", err)
	}

	rec, err := store.Get(context.Background(), want.Key)
	if err != nil || !rec.Exists || rec.ModRev != 42 || rec.Lease.Addr != want.Addr || rec.Lease.Epoch != want.Epoch {
		t.Fatalf("Get failed: rec=%+v err=%v", rec, err)
	}
	absent, err := store.Get(context.Background(), "/hanzo/ha/missing")
	if err != nil || absent.Exists {
		t.Fatalf("expected absent record: absent=%+v err=%v", absent, err)
	}

	gotOrder := prioritizeLocalZAPLeaseEndpoints([]string{"dgx.zt:9999", "van.zt:9999", "evo.zt:9999"}, "evo.local")
	if len(gotOrder) != 3 || gotOrder[0] != "evo.zt:9999" || gotOrder[1] != "dgx.zt:9999" || gotOrder[2] != "van.zt:9999" {
		t.Fatalf("unexpected local-first endpoint ordering: %v", gotOrder)
	}

	// Verify fast failover past a stalled TCP listener (blackholed TLS handshake) within 2s poll budget.
	blackhole, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackhole.Close()
	go func() {
		for {
			c, err := blackhole.Accept()
			if err != nil {
				return
			}
			time.AfterFunc(5*time.Second, func() { _ = c.Close() })
		}
	}()
	fastStore, err := newHanzodLeaseStore([]string{"zap+pq://" + blackhole.Addr().String(), "zap+pq://" + ln.Addr().String()}, cliTLS, "", true, true)
	if err != nil {
		t.Fatal(err)
	}
	fastStore.timeout = 250 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	rec, err = fastStore.Get(ctx, want.Key)
	if err != nil || !rec.Exists || rec.Lease.Epoch != want.Epoch {
		t.Fatalf("fast failover past blackholed peer failed: rec=%+v err=%v", rec, err)
	}
}

func TestClientTLSServerNamePreservedInHanzodLeaseStore(t *testing.T) {
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ingress-sni-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	makeLeaf := func(cn string, serial int64, dns []string) (tls.Certificate, []byte, []byte) {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     dns,
			NotBefore:    now,
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, k.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatal(err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: k}, certPEM, keyPEM
	}

	// Server leaf ONLY carries DNS:hanzo-pq-zap.internal (no 127.0.0.1 IP SAN),
	// mirroring bare-metal hanzod before .zt SANs are reloaded.
	srvLeaf, _, _ := makeLeaf("hanzo-pq-zap.internal", 2, []string{"hanzo-pq-zap.internal"})
	_, cliCertPEM, cliKeyPEM := makeLeaf("ingress", 3, []string{"ingress"})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	srvTLS := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		Certificates:     []tls.Certificate{srvLeaf},
		ClientCAs:        roots,
		ClientAuth:       tls.RequireAndVerifyClientCert,
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hs, err := readLEFrame(conn)
				if err != nil {
					return
				}
				if _, ok := decodeZAPNodeIDHandshake(hs); !ok {
					return
				}
				_ = writeLEFrame(conn, encodeZAPNodeIDHandshake("mock-hanzod"))
				raw, err := readLEFrame(conn)
				if err != nil {
					return
				}
				corrID, flag, inner, ok := unwrapZAPCorrelated(raw)
				if !ok || flag != zapReqFlagReq {
					return
				}
				op, _, ok := decodeZAPRaw(inner)
				if !ok || op != zapOpLeaseGet {
					return
				}
				rpay := encodeTestIngressLeaseResp(true, false, zapLeaseErrOK, 0, nil, "")
				_ = writeLEFrame(conn, wrapZAPCorrelated(corrID, zapReqFlagResp, encodeZAPRaw(zapOpLeaseGetResp, rpay)))
			}(c)
		}
	}()

	cliCfg, err := (&types.ClientTLS{
		CA:         string(caPEM),
		Cert:       string(cliCertPEM),
		Key:        string(cliKeyPEM),
		ServerName: "hanzo-pq-zap.internal",
	}).CreateTLSConfig(context.Background())
	if err != nil {
		t.Fatalf("CreateTLSConfig: %v", err)
	}
	if cliCfg.ServerName != "hanzo-pq-zap.internal" {
		t.Fatalf("expected ServerName hanzo-pq-zap.internal, got %q", cliCfg.ServerName)
	}
	store, err := newHanzodLeaseStore([]string{"zap+pq://" + ln.Addr().String()}, cliCfg, "", true, true)
	if err != nil {
		t.Fatalf("newHanzodLeaseStore: %v", err)
	}
	defer store.Close()

	rec, err := store.Get(context.Background(), "/hanzo/ha/git/writer")
	if err != nil {
		t.Fatalf("Get over IP addr with ClientTLS.ServerName failed: %v", err)
	}
	if rec.Exists {
		t.Fatalf("expected absent record, got %+v", rec)
	}
}
