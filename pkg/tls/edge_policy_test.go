package tls

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"hanzo.ai/ingress/pkg/tls/generate"
)

func edgeIdentity(t *testing.T, params mldsa.Parameters) *tls.Certificate {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"edge.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{PrivateKey: key, Certificate: [][]byte{der}, Leaf: leaf}
}

func TestEdgeTLSOptions(t *testing.T) {
	for _, alias := range []string{"CurveP256", "secp256r1", "P-256", "SecP256r1MLKEM768", "secp256r1mlkem768", "X25519", "CurveP384", "CurveP521", "SecP384r1MLKEM1024", "unknown"} {
		if _, err := buildTLSConfig(Options{CurvePreferences: []string{"X25519MLKEM768", alias}}); err == nil {
			t.Fatalf("accepted %q", alias)
		}
	}
	for _, opt := range []Options{{}, {CurvePreferences: []string{}}, DefaultTLSOptions, StrictPQTLSOptions} {
		cfg, err := buildTLSConfig(opt)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.CurvePreferences) == 0 || slices.Contains(cfg.CurvePreferences, tls.CurveP256) || slices.Contains(cfg.CurvePreferences, tls.SecP256r1MLKEM768) {
			t.Fatalf("unsafe compatibility groups %v", cfg.CurvePreferences)
		}
		cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }
		if err := applyEdgePolicy(cfg, "pq-edge"); err != nil {
			t.Fatal(err)
		}
		if cfg.MinVersion != tls.VersionTLS13 || cfg.MaxVersion != tls.VersionTLS13 || !cfg.SessionTicketsDisabled || !slices.Equal(cfg.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768, tls.MLKEM1024}) {
			t.Fatalf("unexpected strict defaults: %#x %v", cfg.MinVersion, cfg.CurvePreferences)
		}
	}
	for _, config := range []Options{{MinVersion: "VersionTLS11"}, {MinVersion: "VersionTLS12"}, {MaxVersion: "VersionTLS12"}, {ClientAuth: ClientAuth{ClientAuthType: RequireAnyClientCert}}} {
		cfg, err := buildTLSConfig(config)
		if err != nil {
			// Already rejected fail-closed at buildTLSConfig time (e.g. non-PQ curve).
			continue
		}
		cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil }
		if err := applyEdgePolicy(cfg, "pq-edge"); err == nil {
			t.Fatalf("accepted downgrade %+v", config)
		}
	}
	for _, curves := range [][]tls.CurveID{{tls.X25519MLKEM768, tls.X25519}, {tls.SecP384r1MLKEM1024}} {
		cfg := &tls.Config{
			GetCertificate:   func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return nil, nil },
			CurvePreferences: curves,
		}
		if err := applyEdgePolicy(cfg, "pq-edge"); err == nil {
			t.Fatalf("accepted disallowed curves %v", curves)
		}
	}
	if err := applyEdgePolicy(&tls.Config{}, "typo"); err == nil {
		t.Fatal("accepted an unknown policy")
	}
}

func TestEdgeSigningKey(t *testing.T) {
	rsaCert, err := generate.DefaultCertificate()
	if err != nil {
		t.Fatal(err)
	}
	mixed := edgeIdentity(t, mldsa.MLDSA65())
	mixed.Certificate = append(mixed.Certificate, rsaCert.Certificate[0])
	for _, cert := range []*tls.Certificate{rsaCert, edgeIdentity(t, mldsa.MLDSA44()), mixed, {}} {
		cfg := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil }}
		if err := applyEdgePolicy(cfg, "pq-edge"); err != nil {
			t.Fatal(err)
		}
		if _, err := cfg.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
			t.Fatal("accepted an unapproved server chain")
		}
	}
}

func TestEdgeHandshake(t *testing.T) {
	for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.MLKEM1024, tls.SecP384r1MLKEM1024, tls.X25519, tls.CurveP384, tls.CurveP521, tls.CurveP256, tls.SecP256r1MLKEM768} {
		t.Run(group.String(), func(t *testing.T) {
			params := mldsa.MLDSA65()
			if group == tls.MLKEM1024 {
				params = mldsa.MLDSA87()
			}
			cert := edgeIdentity(t, params)
			roots := x509.NewCertPool()
			roots.AddCert(cert.Leaf)
			cfg, err := buildTLSConfig(Options{CurvePreferences: []string{}})
			if err != nil {
				t.Fatal(err)
			}
			cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil }
			if err := applyEdgePolicy(cfg, "pq-edge"); err != nil {
				t.Fatal(err)
			}
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()
			deadline := time.Now().Add(5 * time.Second)
			if err := server.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if err := client.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- tls.Server(server, cfg).Handshake() }()
			c := tls.Client(client, &tls.Config{
				RootCAs: roots, ServerName: "edge.test", MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{group},
			})
			clientErr := c.Handshake()
			serverErr := <-done
			if group == tls.X25519MLKEM768 || group == tls.MLKEM1024 {
				if clientErr != nil || serverErr != nil || c.ConnectionState().CurveID != group {
					t.Fatalf("wanted %v, client %v server %v", group, clientErr, serverErr)
				}
				t.Logf("negotiated %v with verified %v", group, params)
			} else if clientErr == nil || serverErr == nil || !strings.Contains(serverErr.Error(), "no key exchanges supported") {
				t.Fatalf("unexpected result for %v: client %v server %v", group, clientErr, serverErr)
			} else {
				t.Logf("rejected %v: %v", group, serverErr)
			}
		})
	}
}

// Verify the field used by the actual SNI manager. A strict deployment must
// never serve the generated fallback, even after a dynamic option update.
func TestEdgeManagerReload(t *testing.T) {
	t.Setenv("INGRESS_TLS_POLICY", "pq-edge")
	mgr := NewManager(nil)
	for _, opt := range []Options{DefaultTLSOptions, {CurvePreferences: []string{}}} {
		mgr.UpdateConfigs(t.Context(), nil, map[string]Options{"default": opt}, nil)
		cfg, err := mgr.Get("default", "default")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cfg.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768, tls.MLKEM1024}) {
			t.Fatalf("wrong reload groups %v", cfg.CurvePreferences)
		}
		if _, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "unmatched.test"}); err == nil {
			t.Fatal("served a generated fallback")
		}
	}
	t.Setenv("INGRESS_TLS_POLICY", "")
	if _, err := mgr.Get("default", "default"); err == nil {
		t.Fatal("accepted empty policy")
	}
}

func TestEdgePeerPolicy(t *testing.T) {
	cert := edgeIdentity(t, mldsa.MLDSA65())
	cfg := &tls.Config{GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil }, CurvePreferences: []tls.CurveID{tls.MLKEM1024}}
	if err := applyEdgePolicy(cfg, "pq-edge"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.CurvePreferences, []tls.CurveID{tls.MLKEM1024}) {
		t.Fatal("widened a restricted listener")
	}
	state := tls.ConnectionState{Version: tls.VersionTLS13, CurveID: tls.MLKEM1024, PeerCertificates: []*x509.Certificate{cert.Leaf}}
	if err := cfg.VerifyConnection(state); err == nil {
		t.Fatal("accepted unverified client")
	}
	state.VerifiedChains = [][]*x509.Certificate{state.PeerCertificates}
	if err := cfg.VerifyConnection(state); err != nil {
		t.Fatal(err)
	}
	state.DidResume = true
	if err := cfg.VerifyConnection(state); err == nil {
		t.Fatal("accepted a resumed session")
	}
	state.DidResume = false
	state.VerifiedChains[0] = append(state.VerifiedChains[0], edgeIdentity(t, mldsa.MLDSA44()).Leaf)
	if err := cfg.VerifyConnection(state); err == nil {
		t.Fatal("accepted a disallowed client chain")
	}
}
