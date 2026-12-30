package healthcheck

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	gokitmetrics "github.com/go-kit/kit/metrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/testhelpers"
	zaplib "lux.network/zap"
	zaptransport "zap-proto.io/go/transport"
)

type StartTestServer interface {
	Start(t *testing.T, done func()) (*url.URL, time.Duration)
}

type Status interface {
	~int | ~int32
}

type HealthSequence[T Status] struct {
	sequenceMu sync.Mutex
	sequence   []T
}

func (s *HealthSequence[T]) Pop() T {
	s.sequenceMu.Lock()
	defer s.sequenceMu.Unlock()

	stat := s.sequence[0]

	s.sequence = s.sequence[1:]

	return stat
}

func (s *HealthSequence[T]) IsEmpty() bool {
	s.sequenceMu.Lock()
	defer s.sequenceMu.Unlock()

	return len(s.sequence) == 0
}

type GRPCServer struct {
	status HealthSequence[grpcServingStatus]
	done   func()
}

func newGRPCServer(healthSequence ...grpcServingStatus) *GRPCServer {
	return &GRPCServer{
		status: HealthSequence[grpcServingStatus]{
			sequence: healthSequence,
		},
	}
}

func encodeGRPCHealthResponse(stat grpcServingStatus) []byte {
	var msg []byte
	if stat != 0 {
		msg = append(msg, 0x08) // field 1, varint
		msg = binary.AppendUvarint(msg, uint64(stat))
	}
	frame := make([]byte, 5+len(msg))
	frame[0] = 0
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(msg)))
	copy(frame[5:], msg)
	return frame
}

func (s *GRPCServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	w.Header().Set("Content-Type", "application/grpc")
	w.Header().Set("Trailer", "Grpc-Status")
	if r.URL.Path != "/grpc.health.v1.Health/Check" {
		w.WriteHeader(http.StatusOK)
		w.Header().Set("Grpc-Status", "12")
		return
	}

	var stat grpcServingStatus
	if s.status.IsEmpty() {
		s.done()
		stat = grpcServingStatusServiceUnknown
	} else {
		stat = s.status.Pop()
	}

	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(encodeGRPCHealthResponse(stat))
	w.Header().Set("Grpc-Status", "0")
}

func (s *GRPCServer) Start(t *testing.T, done func()) (*url.URL, time.Duration) {
	t.Helper()

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	assert.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	s.done = done

	h2s := &http2.Server{}
	server := &http.Server{
		Handler: h2c.NewHandler(s, h2s),
	}
	t.Cleanup(func() { _ = server.Close() })

	go func() {
		err := server.Serve(listener)
		if err != nil && err != http.ErrServerClosed {
			assert.NoError(t, err)
		}
	}()

	// Make test timeout dependent on number of expected requests, health check interval, and a safety margin.
	return testhelpers.MustParseURL("http://" + listener.Addr().String()), time.Duration(len(s.status.sequence)*int(dynamic.DefaultHealthCheckInterval) + 500)
}

type ZAPServer struct {
	status    HealthSequence[int]
	done      func()
	clientTLS *tls.Config
}

func newZAPServer(healthSequence ...int) *ZAPServer {
	return &ZAPServer{
		status: HealthSequence[int]{
			sequence: healthSequence,
		},
	}
}

func (s *ZAPServer) Start(t *testing.T, done func()) (*url.URL, time.Duration) {
	t.Helper()

	caPool, srvPair, cliPair := genPurePQTestPKI(t)
	s.clientTLS = &tls.Config{
		RootCAs:      caPool,
		Certificates: []tls.Certificate{cliPair},
		ServerName:   "localhost",
	}

	rawLn, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	zapLn := zaptransport.WrapPurePQListener(rawLn, &tls.Config{
		Certificates: []tls.Certificate{srvPair},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	})
	t.Cleanup(func() { _ = zapLn.Close() })

	s.done = done
	go func() {
		for {
			conn, err := zapLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				var lenHdr [4]byte
				if _, err := io.ReadFull(c, lenHdr[:]); err != nil {
					return
				}
				n := binary.BigEndian.Uint32(lenHdr[:])
				if n == 0 || n > zapHealthMaxFrameSize {
					return
				}
				frame := make([]byte, n)
				if _, err := io.ReadFull(c, frame); err != nil {
					return
				}
				msg, err := zaplib.Parse(frame)
				if err != nil {
					return
				}
				if _, err := gwedge.ReadOpRequest(msg); err != nil {
					return
				}
				status := http.StatusServiceUnavailable
				if s.status.IsEmpty() {
					s.done()
				} else {
					status = s.status.Pop()
				}
				respMsg, err := gwedge.BuildOpResponse(gwedge.OpResponse{Status: uint32(status)})
				if err != nil {
					return
				}
				wire := respMsg.Bytes()
				var outHdr [4]byte
				binary.BigEndian.PutUint32(outHdr[:], uint32(len(wire)))
				_, _ = c.Write(outHdr[:])
				_, _ = c.Write(wire)
			}(conn)
		}
	}()

	return testhelpers.MustParseURL("zap+pq://" + rawLn.Addr().String()), time.Duration(len(s.status.sequence)*int(dynamic.DefaultHealthCheckInterval) + 500)
}

func genPurePQTestPKI(t *testing.T) (*x509.CertPool, tls.Certificate, tls.Certificate) {
	t.Helper()

	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-purepq-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	makeLeaf := func(serial int64, cn string, extUsage x509.ExtKeyUsage) tls.Certificate {
		k, err := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			DNSNames:     []string{"localhost"},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{extUsage},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, k.Public(), caKey)
		require.NoError(t, err)
		return tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  k,
		}
	}

	return caPool,
		makeLeaf(2, "zap-server", x509.ExtKeyUsageServerAuth),
		makeLeaf(3, "zap-client", x509.ExtKeyUsageClientAuth)
}

type HTTPServer struct {
	status HealthSequence[int]
	done   func()
}

func newHTTPServer(healthSequence ...int) *HTTPServer {
	handler := &HTTPServer{
		status: HealthSequence[int]{
			sequence: healthSequence,
		},
	}

	return handler
}

// ServeHTTP returns HTTP response codes following a status sequences.
// It calls the given 'done' function once all request health indicators have been depleted.
func (s *HTTPServer) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	if s.status.IsEmpty() {
		s.done()
		// This ensures that the health-checker will handle the context cancellation error before receiving the HTTP response.
		time.Sleep(500 * time.Millisecond)
		return
	}

	stat := s.status.Pop()

	w.WriteHeader(stat)
}

func (s *HTTPServer) Start(t *testing.T, done func()) (*url.URL, time.Duration) {
	t.Helper()

	s.done = done

	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)

	// Make test timeout dependent on number of expected requests, health check interval, and a safety margin.
	return testhelpers.MustParseURL(ts.URL), time.Duration(len(s.status.sequence)*int(dynamic.DefaultHealthCheckInterval) + 500)
}

type testLoadBalancer struct {
	// RWMutex needed due to parallel test execution: Both the system-under-test
	// and the test assertions reference the counters.
	*sync.RWMutex

	numRemovedServers  int
	numUpsertedServers int

	// eventCh is used to signal when a status change occurs, allowing tests
	// to synchronize with health check events deterministically.
	eventCh chan struct{}
}

func (lb *testLoadBalancer) SetStatus(ctx context.Context, childName string, up bool) {
	lb.Lock()
	if up {
		lb.numUpsertedServers++
	} else {
		lb.numRemovedServers++
	}
	lb.Unlock()

	// Signal the event if a listener is registered.
	if lb.eventCh != nil {
		select {
		case lb.eventCh <- struct{}{}:
		default:
			// Don't block if channel is full or no listener.
		}
	}
}

type MetricsMock struct {
	Gauge gokitmetrics.Gauge
}

func (m *MetricsMock) ServiceServerUpGauge() gokitmetrics.Gauge {
	return m.Gauge
}
