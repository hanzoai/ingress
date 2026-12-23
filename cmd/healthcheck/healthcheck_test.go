package healthcheck

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"hanzo.ai/ingress/pkg/config/static"
	"hanzo.ai/ingress/pkg/ping"
)

func TestDo_RequiresPingConfig(t *testing.T) {
	if _, err := Do(static.Configuration{}); err == nil {
		t.Fatal("expected error when Ping is nil")
	}
}

func TestDo_HTTPPingSucceeds(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ping" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	cfg := static.Configuration{
		Ping: &ping.Handler{EntryPoint: "ingress"},
		EntryPoints: static.EntryPoints{
			"ingress": &static.EntryPoint{Address: u.Host},
		},
	}

	resp, err := Do(cfg)
	if err != nil {
		t.Fatalf("Do(http): %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

func TestDo_TLSPingEnforcesStrictVerification(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ping" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	cfg := static.Configuration{
		Ping: &ping.Handler{EntryPoint: "ingress"},
		EntryPoints: static.EntryPoints{
			"ingress": &static.EntryPoint{
				Address: u.Host,
				HTTP: static.HTTPConfig{
					TLS: &static.TLSConfig{},
				},
			},
		},
	}

	// Without trusting the server's CA, TLS ping MUST fail closed.
	t.Setenv("INGRESS_PING_CA_FILE", "")
	if resp, err := Do(cfg); err == nil {
		resp.Body.Close()
		t.Fatal("Do(https) accepted untrusted self-signed cert; strict TLS verification required")
	}

	// With CA explicitly configured via INGRESS_PING_CA_FILE, strict verification succeeds.
	caPath := filepath.Join(t.TempDir(), "ping-ca.pem")
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(caPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write CA file: %v", err)
	}
	t.Setenv("INGRESS_PING_CA_FILE", caPath)

	resp, err := Do(cfg)
	if err != nil {
		t.Fatalf("Do(https with INGRESS_PING_CA_FILE): %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}
