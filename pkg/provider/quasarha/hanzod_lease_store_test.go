package quasarha

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	hakine "hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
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
		Subject:               pkix.Name{CommonName: "ingress-pq-test-ca"},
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
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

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
		Certificates:     []tls.Certificate{makeLeaf("edge-ingress", 3)},
		RootCAs:          roots,
		ServerName:       "hanzo-pq-zap.internal",
	}
	return srvTLS, cliTLS
}

func TestHanzodLeaseStorePurePQMTLSInProvider(t *testing.T) {
	// PurePQ without TLS config MUST fail closed.
	if _, err := newHanzodLeaseStore([]string{"https://127.0.0.1:9183"}, nil, "", true, true); !errors.Is(err, hakine.ErrPQConfigRequired) {
		t.Fatalf("expected ErrPQConfigRequired, got %v", err)
	}

	srvTLS, cliTLS := makeIngressPurePQPKI(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ha/leases", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"exists":  true,
			"mod_rev": 42,
			"key":     "/hanzo/ha/pg/writer",
			"value": lease.WriterLease{
				Key:       "/hanzo/ha/pg/writer",
				Node:      "dgx",
				Addr:      "sql-2.sql-headless.hanzo.svc:5432",
				Epoch:     188,
				ExpiresAt: time.Now().Add(30 * time.Second).UTC(),
				UpdatedAt: time.Now().UTC(),
			},
		})
	})

	srv := httptest.NewUnstartedServer(mux)
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	store, err := newHanzodLeaseStore([]string{"https://127.0.0.1:1", srv.URL}, cliTLS, "", true, true)
	if err != nil {
		t.Fatalf("newHanzodLeaseStore: %v", err)
	}
	rec, err := store.Get(context.Background(), "/hanzo/ha/pg/writer")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !rec.Exists || rec.ModRev != 42 || rec.Lease.Addr != "sql-2.sql-headless.hanzo.svc:5432" {
		t.Fatalf("unexpected record: %+v", rec)
	}
}
