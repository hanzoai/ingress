package kms

import (
	"bufio"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zaplib "lux.network/zap"
	zaptransport "zap-proto.io/go/transport"
)

// fakeKMS answers the two calls the client makes, and records what it was
// asked, so the test can assert the URL shape rather than trusting it.
type fakeKMS struct {
	token   string
	secrets map[string]string
	gotPath string
	gotEnv  string
	gotAuth string
	logins  int
}

func (f *fakeKMS) server(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/kms/auth/login", func(w http.ResponseWriter, r *http.Request) {
		f.logins++
		var in struct {
			ClientID     string `json:"clientId"`
			ClientSecret string `json:"clientSecret"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]string{"accessToken": f.token}); err != nil {
			t.Error(err)
		}
	})
	mux.HandleFunc("/v1/kms/secrets/", func(w http.ResponseWriter, r *http.Request) {
		f.gotPath = strings.TrimPrefix(r.URL.Path, "/v1/kms/secrets/")
		f.gotEnv = r.URL.Query().Get("env")
		f.gotAuth = r.Header.Get("Authorization")
		value, ok := f.secrets[f.gotPath]
		if !ok {
			http.Error(w, `{"error":"not found"}`, http.StatusNotFound)
			return
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"secret": map[string]string{"value": value}}); err != nil {
			t.Error(err)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// configured points a client at a test server. It builds the struct rather
// than going through FromEnv because these tests are about what goes over the
// wire, and FromEnv is about what an operator configured — including that the
// endpoint is https, which a test server on loopback is not.
func configured(t *testing.T, endpoint string) *Client {
	t.Helper()
	return &Client{
		endpoint: endpoint,
		clientID: "ingress",
		secret:   "shhh",
		org:      "hanzo",
		env:      "default",
		path:     "ingress",
		http:     &http.Client{Timeout: 5 * time.Second},
	}
}

// The client secret is in the body of the login and the bearer is in a header
// of every read, so a plaintext endpoint is a configuration to fix rather than
// a degraded mode to run in.
func TestFromEnv_RequiresEncryptedTransport(t *testing.T) {
	t.Setenv(envClientID, "ingress")
	t.Setenv(envSecret, "shhh")

	t.Setenv(envEndpoint, "http://kms.hanzo.ai")
	if _, err := FromEnv(); err == nil {
		t.Error("FromEnv accepted a plaintext http:// endpoint")
	}

	t.Setenv(envEndpoint, "zt://kms")
	if _, err := FromEnv(); err == nil {
		t.Error("FromEnv accepted a plaintext zt:// endpoint")
	}

	t.Setenv(envEndpoint, "https://kms.hanzo.ai")
	c, err := FromEnv()
	if err != nil || c == nil {
		t.Errorf("FromEnv(https) = (%v, %v), want a client", c, err)
	}

	t.Setenv(envEndpoint, "zap+pq://kms.zt:9653")
	c, err = FromEnv()
	if err != nil || c == nil {
		t.Errorf("FromEnv(zap+pq) = (%v, %v), want a client", c, err)
	}
}

func TestClient_Get(t *testing.T) {
	f := &fakeKMS{token: "bearer-value", secrets: map[string]string{
		"ingress/" + AccountSeal: strings.Repeat("0f", 32),
	}}
	srv := f.server(t)
	c := configured(t, srv.URL)

	got, err := c.Get(context.Background(), AccountSeal)
	if err != nil {
		t.Fatal(err)
	}
	if got != f.secrets["ingress/"+AccountSeal] {
		t.Errorf("value = %q", got)
	}
	if f.gotPath != "ingress/"+AccountSeal {
		t.Errorf("path = %q, want %q", f.gotPath, "ingress/"+AccountSeal)
	}
	if f.gotEnv != "default" {
		t.Errorf("env = %q, want default", f.gotEnv)
	}
	if f.gotAuth != "Bearer bearer-value" {
		t.Errorf("authorization = %q", f.gotAuth)
	}
}

// A missing secret is an error, never an empty value: an empty sealing key
// would build a seal that protects nothing.
func TestClient_MissingSecretIsAnError(t *testing.T) {
	f := &fakeKMS{token: "t", secrets: map[string]string{}}
	c := configured(t, f.server(t).URL)
	if _, err := c.Get(context.Background(), AccountSeal); err == nil {
		t.Error("a missing secret returned no error")
	}
}

// Unconfigured is not an error — that deployment reads no secrets from KMS and
// the caller decides what that means.
func TestFromEnv_Unconfigured(t *testing.T) {
	t.Setenv(envEndpoint, "")
	c, err := FromEnv()
	if err != nil || c != nil {
		t.Errorf("FromEnv() = (%v, %v), want (nil, nil)", c, err)
	}
}

// Half-configured IS an error: an endpoint with no credentials is a deployment
// that meant to use KMS and would otherwise start without it.
func TestFromEnv_HalfConfiguredIsAnError(t *testing.T) {
	t.Setenv(envEndpoint, "https://kms.hanzo.ai")
	t.Setenv(envClientID, "")
	t.Setenv(envSecret, "")
	t.Setenv("IAM_CLIENT_ID", "")
	t.Setenv("IAM_CLIENT_SECRET", "")
	if _, err := FromEnv(); err == nil {
		t.Error("an endpoint with no credentials started without error")
	}
}

// One spelling for the credential. A pod that also carries another subsystem's
// IAM client must not have it picked up here.
func TestFromEnv_TakesOnlyItsOwnCredential(t *testing.T) {
	t.Setenv(envEndpoint, "https://kms.hanzo.ai")
	t.Setenv(envClientID, "")
	t.Setenv(envSecret, "")
	t.Setenv("IAM_CLIENT_ID", "someone-elses")
	t.Setenv("IAM_CLIENT_SECRET", "someone-elses")
	if _, err := FromEnv(); err == nil {
		t.Error("FromEnv used a credential that was not addressed to it")
	}

	t.Setenv(envClientID, "ingress")
	t.Setenv(envSecret, "shhh")
	t.Setenv(envOrg, "lux")
	c, err := FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c.clientID != "ingress" {
		t.Errorf("clientID = %q, want ingress", c.clientID)
	}
	if c.Org() != "lux" {
		t.Errorf("org = %q, want lux", c.Org())
	}
}

// The login body carries the client secret. It must never reach an error
// string, because that string goes to a log.
func TestClient_LoginFailureDoesNotEchoTheBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"invalid credentials","clientSecret":"shhh"}`, http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	c := configured(t, srv.URL)

	_, err := c.Get(context.Background(), AccountSeal)
	if err == nil {
		t.Fatal("a failed login returned no error")
	}
	if strings.Contains(err.Error(), "shhh") {
		t.Errorf("the login error carries the credential: %v", err)
	}
}

func genKMSMLDSA65PKI(t *testing.T, dir string) (caFile, cliCertFile, cliKeyFile string, caPool *x509.CertPool, srvPair tls.Certificate) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("mldsa.GenerateKey(CA): %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "kms-purepq-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create ML-DSA-65 CA: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ML-DSA-65 CA: %v", err)
	}
	caFile = filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(name string, dnsNames []string) (string, string, tls.Certificate) {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatalf("mldsa.GenerateKey(%s): %v", name, err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: name},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			DNSNames:     dnsNames,
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, k.Public(), caKey)
		if err != nil {
			t.Fatalf("create ML-DSA-65 %s: %v", name, err)
		}
		kb, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatalf("marshal ML-DSA-65 %s: %v", name, err)
		}
		cf := filepath.Join(dir, name+".crt")
		kf := filepath.Join(dir, name+".key")
		if err := os.WriteFile(cf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(kf, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
			t.Fatal(err)
		}
		pair, err := tls.LoadX509KeyPair(cf, kf)
		if err != nil {
			t.Fatal(err)
		}
		return cf, kf, pair
	}

	_, _, srvPair = makeLeaf("kms-server", []string{"kms.zt"})
	cliCertFile, cliKeyFile, _ = makeLeaf("tls", nil)
	return
}

func TestClient_GetOverPurePQZAPFabric(t *testing.T) {
	dir := t.TempDir()
	caFile, cliCert, cliKey, caPool, srvPair := genKMSMLDSA65PKI(t, dir)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	pqLn := zaptransport.WrapPurePQListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	t.Cleanup(func() { _ = pqLn.Close() })

	wantSeal := strings.Repeat("ab", 32)
	go func() {
		for {
			conn, aerr := pqLn.Accept()
			if aerr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				var lenHdr [4]byte
				if _, rerr := io.ReadFull(br, lenHdr[:]); rerr != nil {
					return
				}
				n := binary.BigEndian.Uint32(lenHdr[:])
				if n == 0 || n > zapMaxFrameSize {
					return
				}
				buf := make([]byte, n)
				if _, rerr := io.ReadFull(br, buf); rerr != nil {
					return
				}
				reqMsg, perr := zaplib.Parse(buf)
				if perr != nil {
					return
				}
				opReq, rerr := gwedge.ReadOpRequest(reqMsg)
				if rerr != nil {
					return
				}
				_, rawTarget, _ := strings.Cut(opReq.OpID, " ")
				reqPath, _, _ := strings.Cut(rawTarget, "?")
				var authHdr string
				for _, kv := range opReq.Headers {
					if strings.EqualFold(kv.Key, "Authorization") {
						authHdr = kv.Value
						break
					}
				}
				resp := gwedge.OpResponse{
					Headers: []gwedge.HeaderPair{{Key: "Content-Type", Value: "application/json"}},
				}
				switch reqPath {
				case "/v1/kms/auth/login":
					resp.Status = http.StatusOK
					resp.Payload = []byte(`{"accessToken":"zap-pq-token"}`)
				case "/v1/kms/secrets/ingress/" + AccountSeal:
					if authHdr != "Bearer zap-pq-token" {
						resp.Status = http.StatusUnauthorized
						break
					}
					resp.Status = http.StatusOK
					resp.Payload = []byte(`{"secret":{"value":"` + wantSeal + `"}}`)
				default:
					resp.Status = http.StatusNotFound
				}
				respMsg, berr := gwedge.BuildOpResponse(resp)
				if berr != nil {
					return
				}
				rawResp := respMsg.Bytes()
				var rh [4]byte
				binary.BigEndian.PutUint32(rh[:], uint32(len(rawResp)))
				_, _ = c.Write(rh[:])
				_, _ = c.Write(rawResp)
			}(conn)
		}
	}()

	var (
		mu       sync.Mutex
		services []string
	)
	restore := ingressfabric.SetDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
		mu.Lock()
		services = append(services, service)
		mu.Unlock()
		return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", rawLn.Addr().String())
	})
	t.Cleanup(restore)

	t.Setenv(envEndpoint, "zap+pq://kms.zt:9653")
	t.Setenv(envClientID, "ingress")
	t.Setenv(envSecret, "shhh")
	t.Setenv(envZAPTLSCA, caFile)
	t.Setenv(envZAPTLSCert, cliCert)
	t.Setenv(envZAPTLSKey, cliKey)

	c, err := FromEnv()
	if err != nil {
		t.Fatalf("FromEnv(zap+pq://kms.zt:9653): %v", err)
	}
	got, err := c.Get(context.Background(), AccountSeal)
	if err != nil {
		t.Fatalf("Get over zap+pq://kms.zt:9653: %v", err)
	}
	if got != wantSeal {
		t.Fatalf("secret = %q, want %q", got, wantSeal)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(services) < 2 {
		t.Fatalf("expected >= 2 fabric dials (login + secret), got %v", services)
	}
	for _, svc := range services {
		if svc != "kms" {
			t.Errorf("fabric service = %q, want kms", svc)
		}
	}
}
