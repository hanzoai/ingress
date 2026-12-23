package fast

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestBuildDialerSetsHTTP11ALPN(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	var gotALPN []string
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"http/1.1"},
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			gotALPN = append([]string(nil), hello.SupportedProtos...)
			return &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				NextProtos:       []string{"http/1.1"},
				CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.(*tls.Conn).Handshake()
	}()

	d := buildDialer(dialerConfig{DialTimeout: 5 * time.Second, TLS: true}, &tls.Config{InsecureSkipVerify: true}, true)
	conn, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("buildDialer dial failed: %v", err)
	}
	_ = conn.Close()
	<-done

	if len(gotALPN) != 1 || gotALPN[0] != "http/1.1" {
		t.Fatalf("client ALPN = %v, want [http/1.1]", gotALPN)
	}
}

func TestBuildDialerEnforcesPureMLKEM1024(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	var gotCurves []tls.CurveID
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:       tls.VersionTLS13,
		NextProtos:       []string{"http/1.1"},
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			gotCurves = append([]tls.CurveID(nil), hello.SupportedCurves...)
			return &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				NextProtos:       []string{"http/1.1"},
				CurvePreferences: []tls.CurveID{tls.MLKEM1024},
			}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.(*tls.Conn).Handshake()
	}()

	d := buildDialer(dialerConfig{DialTimeout: 5 * time.Second, TLS: true}, &tls.Config{InsecureSkipVerify: true}, true)
	conn, err := d.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("buildDialer dial failed: %v", err)
	}
	_ = conn.Close()
	<-done

	if len(gotCurves) != 1 || gotCurves[0] != tls.MLKEM1024 {
		t.Fatalf("client curves = %v, want [MLKEM1024]", gotCurves)
	}
}
