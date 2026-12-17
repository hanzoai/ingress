package quasarha

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

type pki struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCA(t *testing.T) pki {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return pki{c, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// leaf writes a certificate for 127.0.0.1 signed by ca and returns its files.
func (ca pki) leaf(t *testing.T, dir, name string) (certFile, keyFile string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	return
}

func TestProbeEtcdOverMutualTLS(t *testing.T) {
	dir := t.TempDir()
	ca := newCA(t)
	srvCert, srvKey := ca.leaf(t, dir, "server")
	pair, err := tls.LoadX509KeyPair(srvCert, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(200)
		w.Header().Set("Grpc-Status", "0")
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")

	caFile := filepath.Join(dir, "ca.pem")
	os.WriteFile(caFile, ca.pem, 0o600)
	clientCert, clientKey := ca.leaf(t, dir, "client")
	good, err := EtcdTLS(caFile, clientCert, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	if !probeEtcd(good, "https", addr, 2*time.Second) {
		t.Fatal("a client with a CA-signed certificate probed down")
	}

	other := newCA(t)
	otherCA := filepath.Join(dir, "other.pem")
	os.WriteFile(otherCA, other.pem, 0o600)
	strangerCert, strangerKey := other.leaf(t, dir, "stranger")
	stranger, err := EtcdTLS(caFile, strangerCert, strangerKey)
	if err != nil {
		t.Fatal(err)
	}
	if probeEtcd(stranger, "https", addr, 2*time.Second) {
		t.Fatal("a certificate from another CA was accepted")
	}
	if ProbeEtcd(addr, time.Second) {
		t.Fatal("a plaintext probe reached a TLS-only port")
	}
	if _, err := EtcdTLS(otherCA, "/nonexistent", "/nonexistent"); err == nil {
		t.Fatal("missing certificate files must be an error")
	}
}

func TestEtcdTLS_PinsPQAndRejectsClassicalOnlyServer(t *testing.T) {
	dir := t.TempDir()
	ca := newCA(t)
	srvCert, srvKey := ca.leaf(t, dir, "server")
	pair, err := tls.LoadX509KeyPair(srvCert, srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.cert)

	caFile := filepath.Join(dir, "ca.pem")
	os.WriteFile(caFile, ca.pem, 0o600)
	clientCert, clientKey := ca.leaf(t, dir, "client")

	client, err := EtcdTLS(caFile, clientCert, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	// Verify TLS 1.3 + X25519MLKEM768 pinning + VerifyConnection hook on client config.
	h2t, ok := client.Transport.(*http2.Transport)
	if !ok || h2t.TLSClientConfig == nil {
		t.Fatal("EtcdTLS must configure *http2.Transport with TLSClientConfig")
	}
	if h2t.TLSClientConfig.MinVersion != tls.VersionTLS13 {
		t.Fatalf("EtcdTLS MinVersion = 0x%x, want TLS 1.3", h2t.TLSClientConfig.MinVersion)
	}
	if len(h2t.TLSClientConfig.CurvePreferences) != 2 ||
		h2t.TLSClientConfig.CurvePreferences[0] != tls.MLKEM1024 ||
		h2t.TLSClientConfig.CurvePreferences[1] != tls.X25519MLKEM768 {
		t.Fatalf("EtcdTLS CurvePreferences = %v, want [MLKEM1024 X25519MLKEM768]", h2t.TLSClientConfig.CurvePreferences)
	}
	if h2t.TLSClientConfig.VerifyConnection == nil {
		t.Fatal("EtcdTLS must install VerifyConnection hook for post-handshake curve enforcement")
	}
	// Classical-only TLS 1.3 server (X25519 only, no ML-KEM-768) MUST be rejected.
	classicalSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(200)
		w.Header().Set("Grpc-Status", "0")
	}))
	classicalSrv.EnableHTTP2 = true
	classicalSrv.TLS = &tls.Config{
		Certificates:     []tls.Certificate{pair},
		ClientCAs:        pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
	}
	classicalSrv.StartTLS()
	defer classicalSrv.Close()

	classicalAddr := strings.TrimPrefix(classicalSrv.URL, "https://")
	if probeEtcd(client, "https", classicalAddr, 2*time.Second) {
		t.Fatal("EtcdTLS probe MUST fail closed against classical-only X25519 server")
	}

	// PQ TLS 1.3 server (X25519MLKEM768) MUST succeed and negotiate X25519MLKEM768.
	var negotiatedCurve tls.CurveID
	pqSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			negotiatedCurve = r.TLS.CurveID
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		w.WriteHeader(200)
		w.Header().Set("Grpc-Status", "0")
	}))
	pqSrv.EnableHTTP2 = true
	pqSrv.TLS = &tls.Config{
		Certificates:     []tls.Certificate{pair},
		ClientCAs:        pool,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	pqSrv.StartTLS()
	defer pqSrv.Close()

	pqAddr := strings.TrimPrefix(pqSrv.URL, "https://")
	if !probeEtcd(client, "https", pqAddr, 2*time.Second) {
		t.Fatal("EtcdTLS probe MUST succeed against PQ X25519MLKEM768 server")
	}
	if negotiatedCurve != tls.X25519MLKEM768 {
		t.Fatalf("negotiated curve = %v, want X25519MLKEM768", negotiatedCurve)
	}
}
