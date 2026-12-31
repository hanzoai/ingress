package service

import (
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"hanzo.ai/ingress/pkg/config/dynamic"
	ingresstls "hanzo.ai/ingress/pkg/tls"
	"hanzo.ai/ingress/pkg/types"
)

// LocalhostCert is a PEM-encoded TLS cert
// for host example.com, www.example.com
// expiring at Jan 29 16:00:00 2084 GMT.
// go run $GOROOT/src/crypto/tls/generate_cert.go  --rsa-bits 1024 --host example.com,www.example.com --ca --start-date "Jan 1 00:00:00 1970" --duration=1000000h
var LocalhostCert = []byte(`-----BEGIN CERTIFICATE-----
MIICDDCCAXWgAwIBAgIQH20JmcOlcRWHNuf62SYwszANBgkqhkiG9w0BAQsFADAS
MRAwDgYDVQQKEwdBY21lIENvMCAXDTcwMDEwMTAwMDAwMFoYDzIwODQwMTI5MTYw
MDAwWjASMRAwDgYDVQQKEwdBY21lIENvMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCB
iQKBgQC0qINy3F4oq6viDnlpDDE5J08iSRGggg6EylJKBKZfphEG2ufgK78Dufl3
+7b0LlEY2AeZHwviHODqC9a6ihj1ZYQk0/djAh+OeOhFEWu+9T/VP8gVFarFqT8D
Opy+hrG7YJivUIzwb4fmJQRI7FajzsnGyM6LiXLU+0qzb7ZO/QIDAQABo2EwXzAO
BgNVHQ8BAf8EBAMCAqQwEwYDVR0lBAwwCgYIKwYBBQUHAwEwDwYDVR0TAQH/BAUw
AwEB/zAnBgNVHREEIDAeggtleGFtcGxlLmNvbYIPd3d3LmV4YW1wbGUuY29tMA0G
CSqGSIb3DQEBCwUAA4GBAB+eluoQYzyyMfeEEAOtlldevx5MtDENT05NB0WI+91R
we7mX8lv763u0XuCWPxbHszhclI6FFjoQef0Z1NYLRm8ZRq58QqWDFZ3E6wdDK+B
+OWvkW+hRavo6R9LzIZPfbv8yBo4M9PK/DXw8hLqH7VkkI+Gh793iH7Ugd4A7wvT
-----END CERTIFICATE-----`)

// LocalhostKey is the private key for localhostCert.
var LocalhostKey = []byte(`-----BEGIN PRIVATE KEY-----
MIICdwIBADANBgkqhkiG9w0BAQEFAASCAmEwggJdAgEAAoGBALSog3LcXiirq+IO
eWkMMTknTyJJEaCCDoTKUkoEpl+mEQba5+ArvwO5+Xf7tvQuURjYB5kfC+Ic4OoL
1rqKGPVlhCTT92MCH4546EURa771P9U/yBUVqsWpPwM6nL6GsbtgmK9QjPBvh+Yl
BEjsVqPOycbIzouJctT7SrNvtk79AgMBAAECgYB1wMT1MBgbkFIXpXGTfAP1id61
rUTVBxCpkypx3ngHLjo46qRq5Hi72BN4FlTY8fugIudI8giP2FztkMvkiLDc4m0p
Gn+QMJzjlBjjTuNLvLy4aSmNRLIC3mtbx9PdU71DQswEpJHFj/vmsxbuSrG1I1YE
r1reuSo2ow6fOAjXLQJBANpz+RkOiPSPuvl+gi1sp2pLuynUJVDVqWZi386YRpfg
DiKCLpqwqYDkOozm/fwFALvwXKGmsyyL43HO8eI+2NsCQQDTtY32V+02GPecdsyq
msK06EPVTSaYwj9Mm+q709KsmYFHLXDqXjcKV4UgKYKRPz7my1fXodMmGmfuh1a3
/HMHAkEAmOQKN0tA90mRJwUvvvMIyRBv0fq0kzq28P3KfiF9ZtZdjjFmxMVYHOmf
QPZ6VGR7+w1jB5BQXqEZcpHQIPSzeQJBAIy9tZJ/AYNlNbcegxEnsSjy/6VdlLsY
51vWi0Yym2uC4R6gZuBnoc+OP0ISVmqY0Qg9RjhjrCs4gr9f2ZaWjSECQCxqZMq1
3viJ8BGCC0m/5jv1EHur3YgwphYCkf4Li6DKwIdMLk1WXkTcPIY3V2Jqj8rPEB5V
rqPRSAtd/h6oZbs=
-----END PRIVATE KEY-----`)

func backendTestTLS(t *testing.T) (*tls.Config, []types.FileOrContent) {
	t.Helper()
	ca, _, _, _, pair := genZapMLDSA65PKI(t, t.TempDir())
	return &tls.Config{
		Certificates:     []tls.Certificate{pair},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
	}, []types.FileOrContent{types.FileOrContent(ca)}
}

func TestKeepConnectionWhenSameConfiguration(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	connCount := pointer[int32](0)
	srv.Config.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateNew {
			atomic.AddInt32(connCount, 1)
		}
	}

	serverTLS, roots := backendTestTLS(t)
	srv.TLS = serverTLS
	srv.StartTLS()
	defer srv.Close()

	transportManager := NewTransportManager(nil)

	dynamicConf := map[string]*dynamic.ServersTransport{
		"test": {
			ServerName: "127.0.0.1",
			RootCAs:    roots,
		},
	}

	for range 10 {
		transportManager.Update(dynamicConf)

		tr, err := transportManager.GetRoundTripper("test")
		require.NoError(t, err)

		client := http.Client{Transport: tr}

		resp, err := client.Get(srv.URL)
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusOK, resp.StatusCode)
	}

	count := atomic.LoadInt32(connCount)
	require.EqualValues(t, 1, count)

	dynamicConf = map[string]*dynamic.ServersTransport{
		"test": {
			// Let net/http infer the host from the URL after reconfiguration.
			RootCAs: roots,
		},
	}

	transportManager.Update(dynamicConf)

	tr, err := transportManager.GetRoundTripper("test")
	require.NoError(t, err)

	client := http.Client{Transport: tr}

	resp, err := client.Get(srv.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	count = atomic.LoadInt32(connCount)
	assert.EqualValues(t, 2, count)
}

func TestValidCipherSuites(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	serverTLS, roots := backendTestTLS(t)
	srv.TLS = serverTLS
	srv.StartTLS()
	defer srv.Close()

	transportManager := NewTransportManager(nil)

	dynamicConf := map[string]*dynamic.ServersTransport{
		"test": {
			ServerName:   "127.0.0.1",
			RootCAs:      roots,
			CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
		},
	}

	transportManager.Update(dynamicConf)
	// Go negotiates TLS 1.3 ciphers independently of the legacy list.
	cfg, err := transportManager.GetTLSConfig("test")
	require.NoError(t, err)
	assert.Equal(t, []uint16{tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}, cfg.CipherSuites)
	tr, err := transportManager.GetRoundTripper("test")
	require.NoError(t, err)
	client := http.Client{Transport: tr}
	resp, err := client.Get(srv.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()

	assert.Equal(t, tls.MLKEM1024, resp.TLS.CurveID)
	assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestValidTLSVersions(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	cert, err := tls.X509KeyPair(LocalhostCert, LocalhostKey)
	require.NoError(t, err)

	// Negative regression: a TLS 1.2-only backend must be rejected even if legacy versions are requested.
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MaxVersion:   tls.VersionTLS12,
		MinVersion:   tls.VersionTLS11,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
	}
	srv.StartTLS()
	defer srv.Close()

	transportManager := NewTransportManager(nil)

	dynamicConf := map[string]*dynamic.ServersTransport{
		"test": {
			ServerName: "example.com",
			RootCAs:    []types.FileOrContent{types.FileOrContent(LocalhostCert)},
			MaxVersion: "VersionTLS12",
			MinVersion: "VersionTLS11",
		},
	}

	transportManager.Update(dynamicConf)
	tr, err := transportManager.GetRoundTripper("test")
	require.NoError(t, err)
	client := http.Client{Transport: tr}
	_, err = client.Get(srv.URL)
	require.Error(t, err)
	assert.ErrorContains(t, err, "protocol version not supported")
}

func TestInvalidMaxTLSVersions(t *testing.T) {
	// Init log buffer to capture zerolog output
	var logBuffer bytes.Buffer
	// Capture zerolog output
	log.Logger = log.Output(&logBuffer)
	// Restore original logger after test
	defer func() {
		log.Logger = log.Output(os.Stderr)
	}()

	// Define a function to run the test logic and gather logs
	logtest := func() {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			rw.WriteHeader(http.StatusOK)
		}))

		serverTLS, roots := backendTestTLS(t)
		srv.TLS = serverTLS
		srv.StartTLS()
		defer srv.Close()

		transportManager := NewTransportManager(nil)

		dynamicConf := map[string]*dynamic.ServersTransport{
			"test": {
				ServerName:   "127.0.0.1",
				RootCAs:      roots,
				MaxVersion:   "VersionTLS16",
				CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
			},
		}

		transportManager.Update(dynamicConf)
		tr, err := transportManager.GetRoundTripper("test")
		require.NoError(t, err)
		client := http.Client{Transport: tr}
		resp, err := client.Get(srv.URL)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}

	// Run the test
	logtest()
	// Set logs in variable as string
	logged := logBuffer.String()
	// Check logs content expected error message
	assert.Contains(t, logged, "Invalid TLS maximum version: VersionTLS16")
}

func TestInvalidMinTLSVersions(t *testing.T) {
	// Init log buffer to capture zerolog output
	var logBuffer bytes.Buffer
	// Capture zerolog output
	log.Logger = log.Output(&logBuffer)
	// Restore original logger after test
	defer func() {
		log.Logger = log.Output(os.Stderr)
	}()

	// Define a function to run the test logic and gather logs
	logtest := func() {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			rw.WriteHeader(http.StatusOK)
		}))

		serverTLS, roots := backendTestTLS(t)
		srv.TLS = serverTLS
		srv.StartTLS()
		defer srv.Close()

		transportManager := NewTransportManager(nil)

		dynamicConf := map[string]*dynamic.ServersTransport{
			"test": {
				ServerName:   "127.0.0.1",
				RootCAs:      roots,
				MinVersion:   "VersionTLS09",
				CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
			},
		}

		transportManager.Update(dynamicConf)
		tr, err := transportManager.GetRoundTripper("test")
		require.NoError(t, err)
		client := http.Client{Transport: tr}
		resp, err := client.Get(srv.URL)
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
	}

	// Run the test
	logtest()
	// Set logs in variable as string
	logged := logBuffer.String()
	// Check logs content expected error message
	assert.Contains(t, logged, "Invalid TLS minimum version: VersionTLS09")
}

func TestInvalidCipherSuites(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	serverTLS, roots := backendTestTLS(t)
	srv.TLS = serverTLS
	srv.StartTLS()
	defer srv.Close()

	transportManager := NewTransportManager(nil)

	dynamicConf := map[string]*dynamic.ServersTransport{
		"test": {
			ServerName:   "127.0.0.1",
			RootCAs:      roots,
			CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA385", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"},
		},
	}

	transportManager.Update(dynamicConf)
	tr, err := transportManager.GetRoundTripper("test")
	require.NoError(t, err)
	client := http.Client{Transport: tr}
	resp, err := client.Get(srv.URL)
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	require.NotNil(t, resp.TLS)
	assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
}

func TestMinMaxCipherSuites(t *testing.T) {
	var logBuffer bytes.Buffer
	log.Logger = log.Output(&logBuffer)
	defer func() {
		log.Logger = log.Output(os.Stderr)
	}()

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	serverTLS, roots := backendTestTLS(t)
	srv.TLS = serverTLS
	srv.StartTLS()
	defer srv.Close()

	transportManager := NewTransportManager(nil)

	dynamicConf := map[string]*dynamic.ServersTransport{
		"test": {
			ServerName:   "127.0.0.1",
			RootCAs:      roots,
			MinVersion:   "VersionTLS12",
			MaxVersion:   "VersionTLS10",
			CipherSuites: []string{"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"},
		},
	}

	transportManager.Update(dynamicConf)
	tr, err := transportManager.GetRoundTripper("test")
	require.NoError(t, err)
	client := http.Client{Transport: tr}
	resp, err := client.Get(srv.URL)
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	require.NotNil(t, resp.TLS)
	assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)

	logged := logBuffer.String()
	assert.Contains(t, logged, "Invalid TLS minimum version: VersionTLS12")
	assert.Contains(t, logged, "Invalid TLS maximum version: VersionTLS10")
}

func TestEmptyCipherSuites(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	cert, err := tls.X509KeyPair(LocalhostCert, LocalhostKey)
	require.NoError(t, err)

	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MaxVersion:   tls.VersionTLS12,
		MinVersion:   tls.VersionTLS11,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		},
	}
	srv.StartTLS()
	defer srv.Close()

	transportManager := NewTransportManager(nil)

	dynamicConf := map[string]*dynamic.ServersTransport{
		"test": {
			ServerName: "example.com",
			RootCAs:    []types.FileOrContent{types.FileOrContent(LocalhostCert)},
		},
	}

	transportManager.Update(dynamicConf)
	tr, err := transportManager.GetRoundTripper("test")
	require.NoError(t, err)
	client := http.Client{Transport: tr}
	_, err = client.Get(srv.URL)
	require.Error(t, err)

	assert.ErrorContains(t, err, "remote error: tls: protocol version not supported")
}

func TestMTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	ca, cert, key, clientPool, pair := genZapMLDSA65PKI(t, t.TempDir())
	srv.TLS = &tls.Config{
		Certificates:     []tls.Certificate{pair},
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.MLKEM1024},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        clientPool,
	}
	srv.StartTLS()
	defer srv.Close()

	transportManager := NewTransportManager(nil)

	dynamicConf := map[string]*dynamic.ServersTransport{
		"test": {
			ServerName: "127.0.0.1",
			// For TLS
			RootCAs: []types.FileOrContent{types.FileOrContent(ca)},

			// For mTLS
			Certificates: ingresstls.Certificates{
				ingresstls.Certificate{
					CertFile: types.FileOrContent(cert),
					KeyFile:  types.FileOrContent(key),
				},
			},
		},
	}

	transportManager.Update(dynamicConf)

	tr, err := transportManager.GetRoundTripper("test")
	require.NoError(t, err)

	client := http.Client{Transport: tr}

	resp, err := client.Get(srv.URL)
	require.NoError(t, err)

	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestSpiffeMTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.WriteHeader(http.StatusOK)
	}))

	trustDomain := spiffeid.RequireTrustDomainFromString("spiffe://ingress.test")

	pki, err := newFakeSpiffePKI(trustDomain)
	require.NoError(t, err)

	clientSVID, err := pki.genSVID(spiffeid.RequireFromPath(trustDomain, "/client"))
	require.NoError(t, err)

	serverSVID, err := pki.genSVID(spiffeid.RequireFromPath(trustDomain, "/server"))
	require.NoError(t, err)

	serverSource := fakeSpiffeSource{
		svid:   serverSVID,
		bundle: pki.bundle,
	}

	// go-spiffe's `tlsconfig.MTLSServerConfig` (that should be used here) does not set a certificate on
	// the returned `tls.Config` and relies instead on `GetCertificate` being always called.
	// But it turns out that `StartTLS` from `httptest.Server`, enforces a default certificate
	// if no certificate is previously set on the configured TLS config.
	// It makes the test server always serve the httptest default certificate, and not the SPIFFE certificate,
	// as GetCertificate is in that case never called (there's a default cert, and SNI is not used).
	// To bypass this issue, we're manually extracting the server ceritificate from the server SVID
	// and use another initialization method that forces serving the server SPIFFE certificate.
	serverCert, err := tlsconfig.GetCertificate(&serverSource)(nil)
	require.NoError(t, err)
	srv.TLS = tlsconfig.MTLSWebServerConfig(
		serverCert,
		&serverSource,
		tlsconfig.AuthorizeAny(),
	)
	srv.TLS.MinVersion, srv.TLS.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	srv.TLS.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	srv.StartTLS()
	defer srv.Close()

	clientSource := fakeSpiffeSource{
		svid:   clientSVID,
		bundle: pki.bundle,
	}

	testCases := []struct {
		desc           string
		config         dynamic.Spiffe
		clientSource   SpiffeX509Source
		wantStatusCode int
		wantError      bool
	}{
		{
			desc:           "supports SPIFFE mTLS",
			config:         dynamic.Spiffe{},
			clientSource:   &clientSource,
			wantStatusCode: http.StatusOK,
		},
		{
			desc: "allows expected server SPIFFE ID",
			config: dynamic.Spiffe{
				IDs: []string{"spiffe://ingress.test/server"},
			},
			clientSource:   &clientSource,
			wantStatusCode: http.StatusOK,
		},
		{
			desc: "blocks unexpected server SPIFFE ID",
			config: dynamic.Spiffe{
				IDs: []string{"spiffe://ingress.test/not-server"},
			},
			clientSource: &clientSource,
			wantError:    true,
		},
		{
			desc: "allows expected server trust domain",
			config: dynamic.Spiffe{
				TrustDomain: "spiffe://ingress.test",
			},
			clientSource:   &clientSource,
			wantStatusCode: http.StatusOK,
		},
		{
			desc: "denies unexpected server trust domain",
			config: dynamic.Spiffe{
				TrustDomain: "spiffe://not-ingress.test",
			},
			clientSource: &clientSource,
			wantError:    true,
		},
		{
			desc: "spiffe IDs allowlist takes precedence",
			config: dynamic.Spiffe{
				IDs:         []string{"spiffe://ingress.test/not-server"},
				TrustDomain: "spiffe://not-ingress.test",
			},
			clientSource: &clientSource,
			wantError:    true,
		},
		{
			desc:         "raises an error when spiffe is enabled on the transport but no workloadapi address is given",
			config:       dynamic.Spiffe{},
			clientSource: nil,
			wantError:    true,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			transportManager := NewTransportManager(test.clientSource)

			dynamicConf := map[string]*dynamic.ServersTransport{
				"test": {
					Spiffe: &test.config,
				},
			}

			transportManager.Update(dynamicConf)

			tr, err := transportManager.GetRoundTripper("test")
			require.NoError(t, err)

			client := http.Client{Transport: tr}

			resp, err := client.Get(srv.URL)
			if test.wantError {
				require.Error(t, err)
				return
			}

			require.NoError(t, err)
			defer resp.Body.Close()
			assert.Equal(t, test.wantStatusCode, resp.StatusCode)
		})
	}
}

func TestDisableHTTP2(t *testing.T) {
	testCases := []struct {
		desc          string
		disableHTTP2  bool
		serverHTTP2   bool
		expectedProto string
	}{
		{
			desc:          "HTTP1 capable client with HTTP1 server",
			disableHTTP2:  true,
			expectedProto: "HTTP/1.1",
		},
		{
			desc:          "HTTP1 capable client with HTTP2 server",
			disableHTTP2:  true,
			serverHTTP2:   true,
			expectedProto: "HTTP/1.1",
		},
		{
			desc:          "HTTP2 capable client with HTTP1 server",
			expectedProto: "HTTP/1.1",
		},
		{
			desc:          "HTTP2 capable client with HTTP2 server",
			serverHTTP2:   true,
			expectedProto: "HTTP/2.0",
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
				rw.WriteHeader(http.StatusOK)
			}))

			serverTLS, roots := backendTestTLS(t)
			srv.TLS = serverTLS
			srv.EnableHTTP2 = test.serverHTTP2
			srv.StartTLS()
			defer srv.Close()

			transportManager := NewTransportManager(nil)

			dynamicConf := map[string]*dynamic.ServersTransport{
				"test": {
					DisableHTTP2: test.disableHTTP2,
					RootCAs:      roots,
				},
			}

			transportManager.Update(dynamicConf)

			tr, err := transportManager.GetRoundTripper("test")
			require.NoError(t, err)

			client := http.Client{Transport: tr}

			resp, err := client.Get(srv.URL)
			require.NoError(t, err)

			defer resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, test.expectedProto, resp.Proto)
		})
	}
}

// fakeSpiffePKI simulates a SPIFFE aware PKI and allows generating multiple valid SVIDs.
type fakeSpiffePKI struct {
	caPrivateKey *mldsa.PrivateKey

	bundle *x509bundle.Bundle
}

func newFakeSpiffePKI(trustDomain spiffeid.TrustDomain) (fakeSpiffePKI, error) {
	caPrivateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return fakeSpiffePKI{}, err
	}

	caTemplate := x509.Certificate{
		SerialNumber: big.NewInt(2000),
		Subject: pkix.Name{
			Organization: []string{"spiffe"},
		},
		URIs:         []*url.URL{spiffeid.RequireFromPath(trustDomain, "/ca").URL()},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		SubjectKeyId: []byte("ca"),
		KeyUsage: x509.KeyUsageCertSign |
			x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		PublicKey:             caPrivateKey.Public(),
	}

	caCertDER, err := x509.CreateCertificate(
		rand.Reader,
		&caTemplate,
		&caTemplate,
		caPrivateKey.Public(),
		caPrivateKey,
	)
	if err != nil {
		return fakeSpiffePKI{}, err
	}

	bundle, err := x509bundle.ParseRaw(
		trustDomain,
		caCertDER,
	)
	if err != nil {
		return fakeSpiffePKI{}, err
	}

	return fakeSpiffePKI{
		bundle:       bundle,
		caPrivateKey: caPrivateKey,
	}, nil
}

func (f *fakeSpiffePKI) genSVID(id spiffeid.ID) (*x509svid.SVID, error) {
	privateKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(200001),
		URIs:         []*url.URL{id.URL()},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Hour),
		SubjectKeyId: []byte("svid"),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
			x509.ExtKeyUsageClientAuth,
		},
		BasicConstraintsValid: true,
		PublicKey:             privateKey.Public(),
	}

	certDER, err := x509.CreateCertificate(
		rand.Reader,
		&template,
		f.bundle.X509Authorities()[0],
		privateKey.Public(),
		f.caPrivateKey,
	)
	if err != nil {
		return nil, err
	}

	// go-spiffe v2.6.0 ParseRaw only recognizes classical private key
	// types. Verify the signed SVID and its ML-DSA key before serving it.
	leaf, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	chain := []*x509.Certificate{leaf}
	verifiedID, _, err := x509svid.Verify(chain, f.bundle)
	if err != nil {
		return nil, err
	}
	pub, ok := leaf.PublicKey.(*mldsa.PublicKey)
	if !ok || !pub.Equal(privateKey.Public()) || verifiedID != id {
		return nil, errors.New("SPIFFE fixture identity or public key mismatch")
	}
	return &x509svid.SVID{Certificates: chain, PrivateKey: privateKey, ID: verifiedID}, nil
}

// fakeSpiffeSource allows retrieving statically an SVID and its associated bundle.
type fakeSpiffeSource struct {
	bundle *x509bundle.Bundle
	svid   *x509svid.SVID
}

func (s *fakeSpiffeSource) GetX509BundleForTrustDomain(trustDomain spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	return s.bundle, nil
}

func (s *fakeSpiffeSource) GetX509SVID() (*x509svid.SVID, error) {
	return s.svid, nil
}

type roundTripperFn func(req *http.Request) (*http.Response, error)

func (r roundTripperFn) RoundTrip(request *http.Request) (*http.Response, error) {
	return r(request)
}

func TestKerberosRoundTripper(t *testing.T) {
	testCases := []struct {
		desc string

		originalRoundTripperHeaders map[string][]string

		expectedStatusCode     []int
		expectedDedicatedCount int
		expectedOriginalCount  int
	}{
		{
			desc:                  "without special header",
			expectedStatusCode:    []int{http.StatusUnauthorized, http.StatusUnauthorized, http.StatusUnauthorized},
			expectedOriginalCount: 3,
		},
		{
			desc:                        "with Negotiate (Kerberos)",
			originalRoundTripperHeaders: map[string][]string{"Www-Authenticate": {"Negotiate"}},
			expectedStatusCode:          []int{http.StatusUnauthorized, http.StatusOK, http.StatusOK},
			expectedOriginalCount:       1,
			expectedDedicatedCount:      2,
		},
		{
			desc:                        "with NTLM",
			originalRoundTripperHeaders: map[string][]string{"Www-Authenticate": {"NTLM"}},
			expectedStatusCode:          []int{http.StatusUnauthorized, http.StatusOK, http.StatusOK},
			expectedOriginalCount:       1,
			expectedDedicatedCount:      2,
		},
	}

	for _, test := range testCases {
		t.Run(test.desc, func(t *testing.T) {
			t.Parallel()

			origCount := 0
			dedicatedCount := 0
			rt := kerberosRoundTripper{
				new: func() http.RoundTripper {
					return roundTripperFn(func(req *http.Request) (*http.Response, error) {
						dedicatedCount++
						return &http.Response{
							StatusCode: http.StatusOK,
						}, nil
					})
				},
				OriginalRoundTripper: roundTripperFn(func(req *http.Request) (*http.Response, error) {
					origCount++
					return &http.Response{
						StatusCode: http.StatusUnauthorized,
						Header:     test.originalRoundTripperHeaders,
					}, nil
				}),
			}

			ctx := AddTransportOnContext(t.Context())
			for _, expected := range test.expectedStatusCode {
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1", http.NoBody)
				require.NoError(t, err)
				resp, err := rt.RoundTrip(req)
				require.NoError(t, err)
				require.Equal(t, expected, resp.StatusCode)
			}

			require.Equal(t, test.expectedOriginalCount, origCount)
			require.Equal(t, test.expectedDedicatedCount, dedicatedCount)
		})
	}
}

func TestZapTransportDefaultMaxIdleConnsPerHost(t *testing.T) {
	t.Setenv(forwardZapAddrEnv, "")
	tm := NewTransportManager(nil)

	cases := []struct {
		name       string
		configured int
		want       int
	}{
		{name: "default_when_zero", configured: 0, want: defaultMaxIdleConnsPerHost},
		{name: "explicit_positive", configured: 16, want: 16},
		{name: "explicit_negative_disables_reuse", configured: -1, want: -1},
	}

	assert.Equal(t, 64, defaultMaxIdleConnsPerHost)

	for _, tc := range cases {
		for _, disableHTTP2 := range []bool{false, true} {
			rt, err := tm.createRoundTripper(&dynamic.ServersTransport{
				DisableHTTP2:        disableHTTP2,
				MaxIdleConnsPerHost: tc.configured,
			}, nil)
			require.NoError(t, err)

			backend, ok := rt.(*zapBackendRoundTripper)
			require.True(t, ok, "expected *zapBackendRoundTripper, got %T", rt)
			kerb, ok := backend.next.(*kerberosRoundTripper)
			require.True(t, ok, "expected *kerberosRoundTripper, got %T", backend.next)

			if disableHTTP2 {
				ht, ok := kerb.OriginalRoundTripper.(*http.Transport)
				require.True(t, ok, "expected *http.Transport, got %T", kerb.OriginalRoundTripper)
				assert.Equal(t, tc.want, ht.MaxIdleConnsPerHost, "%s disableHTTP2=true", tc.name)
			} else {
				smart, ok := kerb.OriginalRoundTripper.(*smartRoundTripper)
				require.True(t, ok, "expected *smartRoundTripper, got %T", kerb.OriginalRoundTripper)
				assert.Equal(t, tc.want, smart.http2.MaxIdleConnsPerHost, "%s http2", tc.name)
				assert.Equal(t, tc.want, smart.http.MaxIdleConnsPerHost, "%s http", tc.name)
			}
		}
	}
}
