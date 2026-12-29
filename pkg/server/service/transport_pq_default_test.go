package service

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/types"
)

func TestTransportDefaultStrictPQOutOfBox(t *testing.T) {
	tm := NewTransportManager(nil)
	tm.Update(map[string]*dynamic.ServersTransport{
		"default@internal": {},
	})

	defaultCfg, err := tm.GetTLSConfig("default@internal")
	require.NoError(t, err)
	require.NotNil(t, defaultCfg)
	assert.Equal(t, uint16(tls.VersionTLS13), defaultCfg.MinVersion)
	assert.Equal(t, []tls.CurveID{tls.MLKEM1024}, defaultCfg.CurvePreferences)

	cert, err := tls.X509KeyPair(LocalhostCert, LocalhostKey)
	require.NoError(t, err)

	pqSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	pqSrv.TLS = &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	}
	pqSrv.StartTLS()
	defer pqSrv.Close()

	hybridSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	hybridSrv.TLS = &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
	hybridSrv.StartTLS()
	defer hybridSrv.Close()

	classicalSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))
	classicalSrv.TLS = &tls.Config{
		Certificates:     []tls.Certificate{cert},
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	classicalSrv.StartTLS()
	defer classicalSrv.Close()

	tm.Update(map[string]*dynamic.ServersTransport{
		"unconfigured-tls": {
			ServerName: "example.com",
			RootCAs:    []types.FileOrContent{types.FileOrContent(LocalhostCert)},
		},
	})
	rt, err := tm.GetRoundTripper("unconfigured-tls")
	require.NoError(t, err)
	client := http.Client{Transport: rt}

	resp, err := client.Get(pqSrv.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, tls.MLKEM1024, resp.TLS.CurveID)

	// Hybrid-only and classical-only backends both fail closed out of the box.
	resp, err = client.Get(hybridSrv.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err)

	resp, err = client.Get(classicalSrv.URL)
	if resp != nil {
		_ = resp.Body.Close()
	}
	require.Error(t, err)
}

func TestBackendTLSBoundsPreservePureKEM(t *testing.T) {
	serverTLS, roots := backendTestTLS(t)
	serverTLS.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("classical-only backend received a request")
	}))
	srv.TLS = serverTLS
	srv.StartTLS()
	defer srv.Close()

	for _, tc := range []struct{ name, min, max string }{
		{"equal", "VersionTLS13", "VersionTLS13"},
		{"legacy", "VersionTLS11", "VersionTLS12"},
		{"reversed", "VersionTLS13", "VersionTLS12"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tm := NewTransportManager(nil)
			tm.Update(map[string]*dynamic.ServersTransport{
				"backend": {RootCAs: roots, MinVersion: tc.min, MaxVersion: tc.max},
			})
			cfg, err := tm.GetTLSConfig("backend")
			require.NoError(t, err)
			require.Equal(t, uint16(tls.VersionTLS13), cfg.MinVersion)
			require.Equal(t, uint16(tls.VersionTLS13), cfg.MaxVersion)
			require.Equal(t, []tls.CurveID{tls.MLKEM1024}, cfg.CurvePreferences)

			rt, err := tm.GetRoundTripper("backend")
			require.NoError(t, err)
			client := http.Client{Transport: rt}
			resp, err := client.Get(srv.URL)
			if resp != nil {
				_ = resp.Body.Close()
			}
			require.ErrorContains(t, err, "handshake failure")
		})
	}
}
