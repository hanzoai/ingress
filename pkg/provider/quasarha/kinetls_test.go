package quasarha

import (
	"strings"
	"testing"

	"hanzo.ai/ingress/pkg/types"
)

// A kineTLS that cannot be loaded stops the provider at Init: the lease reader
// must never fall back to a plaintext connection.
func TestKineTLSBadCAFailsInit(t *testing.T) {
	p := &Provider{KineEndpoints: []string{"https://127.0.0.1:2379"}, KineTLS: &types.ClientTLS{CA: "not a pem"}}
	err := p.Init()
	if err == nil || !strings.Contains(err.Error(), "kine tls config") {
		t.Fatalf("Init err=%v, want kine tls config failure", err)
	}
}

func TestKineTLSCertWithoutKeyFailsInit(t *testing.T) {
	p := &Provider{KineEndpoints: []string{"https://127.0.0.1:2379"}, KineTLS: &types.ClientTLS{Cert: "x"}}
	if err := p.Init(); err == nil {
		t.Fatal("Init accepted a client certificate with no key")
	}
}
