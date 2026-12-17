package tls

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
)

// applyEdgePolicy is for dedicated first-party TLS terminators. Its scope is
// the entire manager so an unrecognized SNI or a conflicting pair of routes
// cannot select a less restrictive default. Ordinary public Web PKI listeners
// must be served by a different deployment.
func applyEdgePolicy(cfg *tls.Config, policy string) error {
	if policy != "pq-edge" {
		return fmt.Errorf("invalid INGRESS_TLS_POLICY %q", policy)
	}
	if cfg.MaxVersion != 0 && cfg.MaxVersion < tls.VersionTLS13 {
		return errors.New("pq-edge requires TLS 1.3")
	}
	if cfg.GetCertificate == nil || cfg.GetConfigForClient != nil || len(cfg.Certificates) != 0 {
		return errors.New("pq-edge requires the ingress certificate selector")
	}
	if cfg.ClientAuth == tls.RequireAnyClientCert || cfg.ClientAuth == tls.RequestClientCert {
		return errors.New("pq-edge requires verification when accepting client certificates")
	}

	// The manager supplies the compatibility defaults even for empty options.
	// Replace those defaults, respecting any narrower explicit allowlist.
	groups := []tls.CurveID{tls.X25519MLKEM768, tls.MLKEM1024}
	if len(cfg.CurvePreferences) > 0 && !usesDefaultGroups(cfg.CurvePreferences) {
		for _, id := range cfg.CurvePreferences {
			if !slices.Contains(groups, id) {
				return fmt.Errorf("pq-edge disallows TLS group %v", id)
			}
		}
		groups = slices.Clone(cfg.CurvePreferences)
	}
	cfg.MinVersion, cfg.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	cfg.CurvePreferences = groups
	cfg.SessionTicketsDisabled = true

	selectCert := cfg.GetCertificate
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		cert, err := selectCert(hello)
		if err != nil || cert == nil {
			return nil, err
		}
		if len(cert.Certificate) == 0 {
			return nil, errors.New("pq-edge requires a server certificate")
		}
		// Check the DER that is actually sent, including intermediates.
		for i, der := range cert.Certificate {
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("pq-edge certificate %d: %w", i, err)
			}
			if !edgeCertificateAllowed(parsed) {
				return nil, fmt.Errorf("pq-edge requires ML-DSA-65 or ML-DSA-87 keys and signatures at certificate %d", i)
			}
		}
		return cert, nil
	}

	previous := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 || cs.DidResume ||
			(cs.CurveID != tls.X25519MLKEM768 && cs.CurveID != tls.MLKEM1024) {
			return errors.New("pq-edge requires a fresh TLS 1.3 connection with an approved KEM")
		}
		if len(cs.PeerCertificates) > 0 {
			if len(cs.VerifiedChains) == 0 {
				return errors.New("pq-edge requires a verified client chain")
			}
			for _, chain := range cs.VerifiedChains {
				for _, cert := range chain {
					if !edgeCertificateAllowed(cert) {
						return errors.New("pq-edge requires ML-DSA-65 or ML-DSA-87 client chains")
					}
				}
			}
		}
		if previous != nil {
			return previous(cs)
		}
		return nil
	}
	return nil
}

func usesDefaultGroups(groups []tls.CurveID) bool {
	if len(groups) != len(DefaultTLSOptions.CurvePreferences) {
		return false
	}
	for i, name := range DefaultTLSOptions.CurvePreferences {
		if groups[i] != CurveIDs[name] {
			return false
		}
	}
	return true
}

func edgeCertificateAllowed(cert *x509.Certificate) bool {
	key, ok := cert.PublicKey.(*mldsa.PublicKey)
	return ok && (key.Parameters() == mldsa.MLDSA65() || key.Parameters() == mldsa.MLDSA87()) &&
		(cert.SignatureAlgorithm == x509.MLDSA65 || cert.SignatureAlgorithm == x509.MLDSA87)
}
