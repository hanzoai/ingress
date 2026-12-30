package kms

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/valyala/fasthttp"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	"hanzo.ai/ingress/pkg/types"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

const (
	envZAPTLSCA         = "ZAP_TLS_CA"
	envZAPTLSCert       = "ZAP_TLS_CERT"
	envZAPTLSKey        = "ZAP_TLS_KEY"
	envZAPTLSServerName = "ZAP_TLS_SERVER_NAME"
	envZAPTLSDir        = "ZAP_TLS_DIR"
	envZAPTLSInsecure   = "ZAP_TLS_INSECURE_SKIP_VERIFY"
	defaultPQTLSDIR     = "/etc/hanzo/pq-tls"

	zapStreamALPN       = "zap-stream/1"
	zapStreamMethodHTTP = uint32(1)
	zapDialTimeout      = 10 * time.Second
	zapReadBufSize      = 16 << 10
	zapMaxReqBodyBytes  = 1 << 20
)

func parseEnvBool(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func pqBundlePresent(dir string) bool {
	for _, name := range []string{"ca.crt", "tls.crt", "tls.key"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			return false
		}
	}
	return true
}

func validatePurePQCerts(cfg *tls.Config) error {
	if cfg == nil {
		return nil
	}
	for ci, cert := range cfg.Certificates {
		if len(cert.Certificate) == 0 {
			return fmt.Errorf("%w: kms zap certificate[%d] has empty chain", zaptransport.ErrPurePQRequired, ci)
		}
		for i, der := range cert.Certificate {
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return fmt.Errorf("%w: kms zap parse certificate[%d][%d]: %v", zaptransport.ErrPurePQRequired, ci, i, err)
			}
			if !zaptransport.IsPQCert(parsed) {
				return fmt.Errorf("%w: kms zap certificate[%d][%d] uses %v/%v, want FIPS 204 ML-DSA",
					zaptransport.ErrPurePQRequired, ci, i, parsed.PublicKeyAlgorithm, parsed.SignatureAlgorithm)
			}
		}
	}
	return nil
}

func validatePurePQCA(ca string) error {
	if ca == "" {
		return nil
	}
	pemBytes := []byte(ca)
	if !strings.Contains(ca, "-----BEGIN") {
		var err error
		pemBytes, err = os.ReadFile(ca)
		if err != nil {
			return fmt.Errorf("%w: kms zap read CA %s: %v", zaptransport.ErrPurePQRequired, ca, err)
		}
	}
	found := 0
	for len(pemBytes) > 0 {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		parsed, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return fmt.Errorf("%w: kms zap parse CA cert[%d]: %v", zaptransport.ErrPurePQRequired, found, err)
		}
		if !zaptransport.IsPQCert(parsed) {
			return fmt.Errorf("%w: kms zap CA cert[%d] uses %v/%v, want FIPS 204 ML-DSA",
				zaptransport.ErrPurePQRequired, found, parsed.PublicKeyAlgorithm, parsed.SignatureAlgorithm)
		}
		found++
	}
	if found == 0 {
		return fmt.Errorf("%w: kms zap CA bundle contains no certificates", zaptransport.ErrPurePQRequired)
	}
	return nil
}

func loadZAPPurePQTLSConfig() (*tls.Config, error) {
	ca := strings.TrimSpace(os.Getenv(envZAPTLSCA))
	cert := strings.TrimSpace(os.Getenv(envZAPTLSCert))
	key := strings.TrimSpace(os.Getenv(envZAPTLSKey))
	serverName := strings.TrimSpace(os.Getenv(envZAPTLSServerName))
	insecure := parseEnvBool(os.Getenv(envZAPTLSInsecure))

	if ca == "" && cert == "" && key == "" {
		if dir := strings.TrimSpace(os.Getenv(envZAPTLSDir)); dir != "" {
			ca = filepath.Join(dir, "ca.crt")
			cert = filepath.Join(dir, "tls.crt")
			key = filepath.Join(dir, "tls.key")
		} else if pqBundlePresent(defaultPQTLSDIR) {
			ca = filepath.Join(defaultPQTLSDIR, "ca.crt")
			cert = filepath.Join(defaultPQTLSDIR, "tls.crt")
			key = filepath.Join(defaultPQTLSDIR, "tls.key")
		}
	}

	if ca == "" && cert == "" && key == "" && serverName == "" && !insecure {
		return zaptransport.PurePQTLSConfig(nil), nil
	}
	if (cert == "") != (key == "") {
		return nil, errors.New("kms: ZAP_TLS_CERT and ZAP_TLS_KEY must both be set")
	}

	clientTLS := &types.ClientTLS{
		CA:                 ca,
		Cert:               cert,
		Key:                key,
		InsecureSkipVerify: insecure,
	}
	base, err := clientTLS.CreateTLSConfig(context.Background())
	if err != nil {
		return nil, fmt.Errorf("kms: load ZAP TLS config: %w", err)
	}
	if base == nil {
		base = &tls.Config{}
	}
	base.ServerName = serverName

	if err := validatePurePQCerts(base); err != nil {
		return nil, err
	}
	if err := validatePurePQCA(ca); err != nil {
		return nil, err
	}
	return zaptransport.PurePQTLSConfig(base), nil
}

// zapPQRoundTripper speaks zap-proto.io/http over Pure-PQ mTLS 1.3
// (ML-KEM-1024 + FIPS 204 ML-DSA) with Hanzo ZT fabric dialing for *.zt
// endpoints. Supports both ALPN "zap-stream/1" multiplexed streams and
// length-prefixed zaphttp frames on rolling upgrades.
type zapPQRoundTripper struct {
	tlsConfig *tls.Config
}

func (t *zapPQRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	addr := req.URL.Host
	if addr == "" {
		addr = req.Host
	}

	cfg := zaptransport.PurePQTLSConfig(t.tlsConfig)
	cfg.NextProtos = []string{zapStreamALPN}
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
			cfg.ServerName = host
		} else if host := strings.TrimSpace(addr); host != "" {
			cfg.ServerName = host
		}
	}

	raw, err := ingressfabric.DialTCP(ctx, zapDialTimeout, addr)
	if err != nil {
		return nil, fmt.Errorf("kms zap dial %s: %w", addr, err)
	}
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("kms zap pure-pq handshake %s: %w", addr, err)
	}
	defer func() { _ = tc.Close() }()

	st := tc.ConnectionState()
	if err := zaptransport.VerifyPurePQTLSState(&st); err != nil {
		return nil, fmt.Errorf("kms zap pure-pq verify %s: %w", addr, err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = tc.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = tc.Close() })
	defer stop()

	reqFrame, err := marshalKMSZapRequest(req, addr)
	if err != nil {
		return nil, err
	}

	switch st.NegotiatedProtocol {
	case zapStreamALPN:
		return roundTripKMSZapStream(tc, req, reqFrame)
	case "":
		return roundTripKMSZapFramed(ctx, tc, req, reqFrame)
	default:
		return nil, fmt.Errorf("kms zap unexpected ALPN %q from %s (want %q)", st.NegotiatedProtocol, addr, zapStreamALPN)
	}
}

func marshalKMSZapRequest(req *http.Request, addr string) ([]byte, error) {
	freq := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(freq)

	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	freq.Header.SetMethod(method)
	freq.SetRequestURI(req.URL.RequestURI())
	if req.Host != "" {
		freq.Header.SetHost(req.Host)
	} else {
		freq.Header.SetHost(addr)
	}
	for k, vals := range req.Header {
		for _, v := range vals {
			freq.Header.Add(k, v)
		}
	}
	if req.Body != nil && req.Body != http.NoBody {
		body, err := io.ReadAll(io.LimitReader(req.Body, zapMaxReqBodyBytes+1))
		_ = req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("kms zap read request body: %w", err)
		}
		if len(body) > zapMaxReqBodyBytes {
			return nil, fmt.Errorf("kms zap request body exceeds %d bytes", zapMaxReqBodyBytes)
		}
		freq.SetBodyRaw(body)
	}

	frame, err := zaphttp.AppendRequest(nil, freq)
	if err != nil {
		return nil, fmt.Errorf("kms zap marshal request: %w", err)
	}
	if len(frame) == 0 || uint64(len(frame)) > zaphttp.MaxFrameSize {
		return nil, fmt.Errorf("kms zap invalid request frame size %d", len(frame))
	}
	return frame, nil
}

func roundTripKMSZapStream(tc *tls.Conn, req *http.Request, reqFrame []byte) (*http.Response, error) {
	conn := zaptransport.NewConn(tc, nil)
	defer func() { _ = conn.Close() }()

	stream, err := conn.OpenStream(zapStreamMethodHTTP, reqFrame)
	if err != nil {
		return nil, fmt.Errorf("kms zap open stream: %w", err)
	}
	defer func() { _ = stream.CloseSend() }()

	first, err := stream.Recv()
	if err != nil {
		return nil, fmt.Errorf("kms zap read response: %w", err)
	}
	ft, err := zaphttp.FrameTypeOf(first)
	if err != nil {
		return nil, fmt.Errorf("kms zap frame type: %w", err)
	}

	fresp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(fresp)

	if ft != zaphttp.FrameResponseHead {
		if err := zaphttp.UnmarshalResponse(first, fresp); err != nil {
			return nil, fmt.Errorf("kms zap unmarshal response: %w", err)
		}
		return buildKMSHTTPResponse(fresp, fresp.Body(), req), nil
	}

	if err := zaphttp.UnmarshalResponseHead(first, fresp); err != nil {
		return nil, fmt.Errorf("kms zap unmarshal response head: %w", err)
	}
	var body bytes.Buffer
	for {
		chunk, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("kms zap read stream body: %w", err)
		}
		cft, ferr := zaphttp.FrameTypeOf(chunk)
		if ferr == nil {
			switch cft {
			case zaphttp.FrameData:
				data, derr := zaphttp.DataChunkOf(chunk)
				if derr != nil {
					return nil, derr
				}
				body.Write(data)
				continue
			case zaphttp.FrameEnd:
				return buildKMSHTTPResponse(fresp, body.Bytes(), req), nil
			}
		}
		body.Write(chunk)
	}
	return buildKMSHTTPResponse(fresp, body.Bytes(), req), nil
}

func roundTripKMSZapFramed(ctx context.Context, tc *tls.Conn, req *http.Request, reqFrame []byte) (*http.Response, error) {
	wbuf := make([]byte, 4+len(reqFrame))
	binary.BigEndian.PutUint32(wbuf[0:4], uint32(len(reqFrame)))
	copy(wbuf[4:], reqFrame)

	if _, err := tc.Write(wbuf); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("kms zap write request: %w", err)
	}

	br := bufio.NewReaderSize(tc, zapReadBufSize)
	readFrame := func() ([]byte, error) {
		var lenHdr [4]byte
		if _, err := io.ReadFull(br, lenHdr[:]); err != nil {
			return nil, err
		}
		n := binary.BigEndian.Uint32(lenHdr[:])
		if n == 0 || uint64(n) > zaphttp.MaxFrameSize {
			return nil, fmt.Errorf("kms zap invalid response frame size %d", n)
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(br, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}

	first, err := readFrame()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("kms zap read response: %w", err)
	}
	ft, err := zaphttp.FrameTypeOf(first)
	if err != nil {
		return nil, fmt.Errorf("kms zap frame type: %w", err)
	}

	fresp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(fresp)

	if ft != zaphttp.FrameResponseHead {
		if err := zaphttp.UnmarshalResponse(first, fresp); err != nil {
			return nil, fmt.Errorf("kms zap unmarshal response: %w", err)
		}
		return buildKMSHTTPResponse(fresp, fresp.Body(), req), nil
	}

	if err := zaphttp.UnmarshalResponseHead(first, fresp); err != nil {
		return nil, fmt.Errorf("kms zap unmarshal response head: %w", err)
	}
	var body bytes.Buffer
	for {
		frame, err := readFrame()
		if err != nil {
			return nil, fmt.Errorf("kms zap read stream frame: %w", err)
		}
		sft, err := zaphttp.FrameTypeOf(frame)
		if err != nil {
			return nil, err
		}
		switch sft {
		case zaphttp.FrameData:
			chunk, err := zaphttp.DataChunkOf(frame)
			if err != nil {
				return nil, err
			}
			body.Write(chunk)
		case zaphttp.FrameEnd:
			return buildKMSHTTPResponse(fresp, body.Bytes(), req), nil
		default:
			return nil, fmt.Errorf("kms zap unexpected stream frame %#x", sft)
		}
	}
}

func buildKMSHTTPResponse(fresp *fasthttp.Response, rawBody []byte, req *http.Request) *http.Response {
	statusCode := fresp.StatusCode()
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	respHeader := make(http.Header)
	fresp.Header.VisitAll(func(k, v []byte) {
		respHeader.Add(string(k), string(v))
	})
	respBody := append([]byte(nil), rawBody...)
	return &http.Response{
		StatusCode:    statusCode,
		Status:        fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode)),
		Proto:         "ZAP-HTTP/1.0",
		ProtoMajor:    1,
		ProtoMinor:    0,
		Header:        respHeader,
		Body:          io.NopCloser(bytes.NewReader(respBody)),
		ContentLength: int64(len(respBody)),
		Request:       req,
	}
}
