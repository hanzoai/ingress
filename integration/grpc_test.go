package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/suite"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"hanzo.ai/ingress/integration/try"
)

var (
	LocalhostCert []byte
	LocalhostKey  []byte
)

const randCharset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890"

// GRPCSuite tests external client HTTP/2 gRPC proxy forwarding through Hanzo
// Ingress using raw HTTP/2 application/grpc framing.
type GRPCSuite struct{ BaseSuite }

func TestGRPCSuite(t *testing.T) {
	suite.Run(t, new(GRPCSuite))
}

type myserver struct {
	stopStreamExample chan bool
}

func (s *GRPCSuite) SetupSuite() {
	var err error
	LocalhostCert, err = os.ReadFile("./resources/tls/local.cert")
	assert.NoError(s.T(), err)
	LocalhostKey, err = os.ReadFile("./resources/tls/local.key")
	assert.NoError(s.T(), err)
}

func encodeGRPCFrame(payload []byte) []byte {
	frame := make([]byte, 5+len(payload))
	frame[0] = 0
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(payload)))
	copy(frame[5:], payload)
	return frame
}

func readGRPCFrame(r io.Reader) ([]byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0 {
		return nil, fmt.Errorf("unexpected gRPC compression flag %d", hdr[0])
	}
	n := binary.BigEndian.Uint32(hdr[1:5])
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (s *myserver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status")

	switch r.URL.Path {
	case "/helloworld.Greeter/SayHello":
		payload, err := readGRPCFrame(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusOK)
			w.Header().Set("Grpc-Status", "3")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(encodeGRPCFrame([]byte("Hello " + string(payload))))
		w.Header().Set("Grpc-Status", "0")

	case "/helloworld.Greeter/StreamExample":
		_, _ = io.Copy(io.Discard, r.Body)
		data := make([]byte, 512)
		for i := range data {
			data[i] = randCharset[rand.Intn(len(randCharset))]
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(encodeGRPCFrame(data))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		select {
		case <-s.stopStreamExample:
		case <-r.Context().Done():
		}
		w.Header().Set("Grpc-Status", "0")

	default:
		w.WriteHeader(http.StatusOK)
		w.Header().Set("Grpc-Status", "12")
	}
}

func startGRPCServer(lis net.Listener, server *myserver) error {
	cert, err := tls.X509KeyPair(LocalhostCert, LocalhostKey)
	if err != nil {
		return err
	}

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2"},
	}
	srv := &http.Server{
		Handler:   server,
		TLSConfig: tlsCfg,
	}
	if err := http2.ConfigureServer(srv, &http2.Server{}); err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()
	return srv.Serve(tls.NewListener(lis, tlsCfg))
}

func starth2cGRPCServer(lis net.Listener, server *myserver) error {
	srv := &http.Server{
		Handler: h2c.NewHandler(server, &http2.Server{}),
	}
	defer func() { _ = srv.Close() }()
	return srv.Serve(lis)
}

func newGRPCTestClient(secure bool) (*http.Client, string) {
	if secure {
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(LocalhostCert)
		return &http.Client{
			Transport: &http2.Transport{
				TLSClientConfig: &tls.Config{
					RootCAs:    roots,
					NextProtos: []string{"h2"},
				},
			},
		}, "https://127.0.0.1:4443"
	}
	return &http.Client{
		Transport: &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		},
	}, "http://127.0.0.1:8081"
}

func callHelloClientGRPC(t *testing.T, name string, secure bool) (string, error) {
	t.Helper()

	client, baseURL := newGRPCTestClient(secure)
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/helloworld.Greeter/SayHello", bytes.NewReader(encodeGRPCFrame([]byte(name))))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	payload, err := readGRPCFrame(resp.Body)
	if err != nil {
		return "", err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	status := resp.Trailer.Get("Grpc-Status")
	if status == "" {
		status = resp.Header.Get("Grpc-Status")
	}
	if status != "0" {
		return "", fmt.Errorf("unexpected Grpc-Status %q", status)
	}
	return string(payload), nil
}

type grpcStreamClient struct {
	resp   *http.Response
	client *http.Client
}

func (c *grpcStreamClient) Recv() ([]byte, error) {
	return readGRPCFrame(c.resp.Body)
}

func (c *grpcStreamClient) Close() error {
	err := c.resp.Body.Close()
	c.client.CloseIdleConnections()
	return err
}

func callStreamExampleClientGRPC(t *testing.T) (*grpcStreamClient, func() error, error) {
	t.Helper()

	client, baseURL := newGRPCTestClient(true)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, baseURL+"/helloworld.Greeter/StreamExample", bytes.NewReader(encodeGRPCFrame(nil)))
	if err != nil {
		return nil, func() error { return nil }, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")

	resp, err := client.Do(req)
	if err != nil {
		return nil, func() error { return nil }, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, func() error { return nil }, fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	sc := &grpcStreamClient{resp: resp, client: client}
	return sc, sc.Close, nil
}

func (s *GRPCSuite) TestGRPC() {
	lis, err := net.Listen("tcp", ":0")
	assert.NoError(s.T(), err)
	_, port, err := net.SplitHostPort(lis.Addr().String())
	assert.NoError(s.T(), err)

	go func() {
		err := startGRPCServer(lis, &myserver{})
		assert.NoError(s.T(), err)
	}()

	file := s.adaptFile("fixtures/grpc/config.toml", struct {
		CertContent    string
		KeyContent     string
		GRPCServerPort string
	}{
		CertContent:    string(LocalhostCert),
		KeyContent:     string(LocalhostKey),
		GRPCServerPort: port,
	})

	s.ingressCmd(withConfigFile(file))

	// wait for Ingress
	err = try.GetRequest("http://127.0.0.1:8080/v1/ingress/rawdata", 1*time.Second, try.BodyContains("Host(`127.0.0.1`)"))
	assert.NoError(s.T(), err)

	var response string
	err = try.Do(1*time.Second, func() error {
		response, err = callHelloClientGRPC(s.T(), "World", true)
		return err
	})
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), "Hello World", response)
}

func (s *GRPCSuite) TestGRPCh2c() {
	lis, err := net.Listen("tcp", ":0")
	assert.NoError(s.T(), err)
	_, port, err := net.SplitHostPort(lis.Addr().String())
	assert.NoError(s.T(), err)

	go func() {
		err := starth2cGRPCServer(lis, &myserver{})
		assert.NoError(s.T(), err)
	}()

	file := s.adaptFile("fixtures/grpc/config_h2c.toml", struct {
		GRPCServerPort string
	}{
		GRPCServerPort: port,
	})

	s.ingressCmd(withConfigFile(file))

	// wait for Ingress
	err = try.GetRequest("http://127.0.0.1:8080/v1/ingress/rawdata", 1*time.Second, try.BodyContains("Host(`127.0.0.1`)"))
	assert.NoError(s.T(), err)

	var response string
	err = try.Do(1*time.Second, func() error {
		response, err = callHelloClientGRPC(s.T(), "World", false)
		return err
	})
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), "Hello World", response)
}

func (s *GRPCSuite) TestGRPCh2cTermination() {
	lis, err := net.Listen("tcp", ":0")
	assert.NoError(s.T(), err)
	_, port, err := net.SplitHostPort(lis.Addr().String())
	assert.NoError(s.T(), err)

	go func() {
		err := starth2cGRPCServer(lis, &myserver{})
		assert.NoError(s.T(), err)
	}()

	file := s.adaptFile("fixtures/grpc/config_h2c_termination.toml", struct {
		CertContent    string
		KeyContent     string
		GRPCServerPort string
	}{
		CertContent:    string(LocalhostCert),
		KeyContent:     string(LocalhostKey),
		GRPCServerPort: port,
	})

	s.ingressCmd(withConfigFile(file))

	// wait for Ingress
	err = try.GetRequest("http://127.0.0.1:8080/v1/ingress/rawdata", 1*time.Second, try.BodyContains("Host(`127.0.0.1`)"))
	assert.NoError(s.T(), err)

	var response string
	err = try.Do(1*time.Second, func() error {
		response, err = callHelloClientGRPC(s.T(), "World", true)
		return err
	})
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), "Hello World", response)
}

func (s *GRPCSuite) TestGRPCInsecure() {
	lis, err := net.Listen("tcp", ":0")
	assert.NoError(s.T(), err)
	_, port, err := net.SplitHostPort(lis.Addr().String())
	assert.NoError(s.T(), err)

	go func() {
		err := startGRPCServer(lis, &myserver{})
		assert.NoError(s.T(), err)
	}()

	file := s.adaptFile("fixtures/grpc/config_insecure.toml", struct {
		CertContent    string
		KeyContent     string
		GRPCServerPort string
	}{
		CertContent:    string(LocalhostCert),
		KeyContent:     string(LocalhostKey),
		GRPCServerPort: port,
	})

	s.ingressCmd(withConfigFile(file))

	// wait for Ingress
	err = try.GetRequest("http://127.0.0.1:8080/v1/ingress/rawdata", 1*time.Second, try.BodyContains("Host(`127.0.0.1`)"))
	assert.NoError(s.T(), err)

	var response string
	err = try.Do(1*time.Second, func() error {
		response, err = callHelloClientGRPC(s.T(), "World", true)
		return err
	})
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), "Hello World", response)
}

func (s *GRPCSuite) TestGRPCBuffer() {
	stopStreamExample := make(chan bool)
	defer func() { stopStreamExample <- true }()
	lis, err := net.Listen("tcp", ":0")
	assert.NoError(s.T(), err)
	_, port, err := net.SplitHostPort(lis.Addr().String())
	assert.NoError(s.T(), err)

	go func() {
		err := startGRPCServer(lis, &myserver{
			stopStreamExample: stopStreamExample,
		})
		assert.NoError(s.T(), err)
	}()

	file := s.adaptFile("fixtures/grpc/config.toml", struct {
		CertContent    string
		KeyContent     string
		GRPCServerPort string
	}{
		CertContent:    string(LocalhostCert),
		KeyContent:     string(LocalhostKey),
		GRPCServerPort: port,
	})

	s.ingressCmd(withConfigFile(file))

	// wait for Ingress
	err = try.GetRequest("http://127.0.0.1:8080/v1/ingress/rawdata", 1*time.Second, try.BodyContains("Host(`127.0.0.1`)"))
	assert.NoError(s.T(), err)
	client, closer, err := callStreamExampleClientGRPC(s.T())
	defer func() { _ = closer() }()
	assert.NoError(s.T(), err)

	received := make(chan bool)
	go func() {
		data, err := client.Recv()
		assert.NoError(s.T(), err)
		assert.Len(s.T(), data, 512)
		received <- true
	}()

	err = try.Do(10*time.Second, func() error {
		select {
		case <-received:
			return nil
		default:
			return errors.New("failed to receive stream data")
		}
	})
	assert.NoError(s.T(), err)
}

func (s *GRPCSuite) TestGRPCBufferWithFlushInterval() {
	stopStreamExample := make(chan bool)
	lis, err := net.Listen("tcp", ":0")
	assert.NoError(s.T(), err)
	_, port, err := net.SplitHostPort(lis.Addr().String())
	assert.NoError(s.T(), err)

	go func() {
		err := startGRPCServer(lis, &myserver{
			stopStreamExample: stopStreamExample,
		})
		assert.NoError(s.T(), err)
	}()

	file := s.adaptFile("fixtures/grpc/config.toml", struct {
		CertContent    string
		KeyContent     string
		GRPCServerPort string
	}{
		CertContent:    string(LocalhostCert),
		KeyContent:     string(LocalhostKey),
		GRPCServerPort: port,
	})

	s.ingressCmd(withConfigFile(file))
	// wait for Ingress
	err = try.GetRequest("http://127.0.0.1:8080/v1/ingress/rawdata", 1*time.Second, try.BodyContains("Host(`127.0.0.1`)"))
	assert.NoError(s.T(), err)

	client, closer, err := callStreamExampleClientGRPC(s.T())
	defer func() {
		_ = closer()
		stopStreamExample <- true
	}()
	assert.NoError(s.T(), err)

	received := make(chan bool)
	go func() {
		data, err := client.Recv()
		assert.NoError(s.T(), err)
		assert.Len(s.T(), data, 512)
		received <- true
	}()

	err = try.Do(100*time.Millisecond, func() error {
		select {
		case <-received:
			return nil
		default:
			return errors.New("failed to receive stream data")
		}
	})
	assert.NoError(s.T(), err)
}

func (s *GRPCSuite) TestGRPCWithRetry() {
	lis, err := net.Listen("tcp", ":0")
	assert.NoError(s.T(), err)
	_, port, err := net.SplitHostPort(lis.Addr().String())
	assert.NoError(s.T(), err)

	go func() {
		err := startGRPCServer(lis, &myserver{})
		assert.NoError(s.T(), err)
	}()

	file := s.adaptFile("fixtures/grpc/config_retry.toml", struct {
		CertContent    string
		KeyContent     string
		GRPCServerPort string
	}{
		CertContent:    string(LocalhostCert),
		KeyContent:     string(LocalhostKey),
		GRPCServerPort: port,
	})

	s.ingressCmd(withConfigFile(file))

	// wait for Ingress
	err = try.GetRequest("http://127.0.0.1:8080/v1/ingress/rawdata", 1*time.Second, try.BodyContains("Host(`127.0.0.1`)"))
	assert.NoError(s.T(), err)

	var response string
	err = try.Do(1*time.Second, func() error {
		response, err = callHelloClientGRPC(s.T(), "World", true)
		return err
	})
	assert.NoError(s.T(), err)
	assert.Equal(s.T(), "Hello World", response)
}
