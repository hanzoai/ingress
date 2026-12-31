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
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	"hanzo.ai/ingress/pkg/types"
	zaplib "lux.network/zap"
	zaptransport "zap-proto.io/go/transport"
)

const (
	envZAPTLSCA         = "ZAP_TLS_CA"
	envZAPTLSCert       = "ZAP_TLS_CERT"
	envZAPTLSKey        = "ZAP_TLS_KEY"
	envZAPTLSServerName = "ZAP_TLS_SERVER_NAME"
	envZAPTLSDir        = "ZAP_TLS_DIR"
	envZAPTLSInsecure   = "ZAP_TLS_INSECURE_SKIP_VERIFY"
	defaultPQTLSDIR     = "/etc/hanzo/pq-tls"

	zapDialTimeout     = 10 * time.Second
	zapReadBufSize     = 16 << 10
	zapMaxReqBodyBytes = 1 << 20
	zapMaxFrameSize    = 64 << 20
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

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func loadZAPPurePQTLSConfig() (*tls.Config, error) {
	ca := firstNonEmptyEnv(envZAPTLSCA, "INGRESS_ZAP_TLS_CA", "HANZO_ZAP_TLS_CA")
	cert := firstNonEmptyEnv(envZAPTLSCert, "INGRESS_ZAP_TLS_CERT", "HANZO_ZAP_TLS_CERT")
	key := firstNonEmptyEnv(envZAPTLSKey, "INGRESS_ZAP_TLS_KEY", "HANZO_ZAP_TLS_KEY")
	serverName := firstNonEmptyEnv(envZAPTLSServerName, "INGRESS_ZAP_TLS_SERVER_NAME", "HANZO_ZAP_TLS_SERVER_NAME")
	insecure := parseEnvBool(firstNonEmptyEnv(envZAPTLSInsecure, "INGRESS_ZAP_TLS_INSECURE_SKIP_VERIFY"))

	if ca == "" && cert == "" && key == "" {
		if dir := firstNonEmptyEnv(envZAPTLSDir, "INGRESS_ZAP_TLS_DIR", "HANZO_PQ_TLS_DIR"); dir != "" {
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

// zapPQRoundTripper speaks Pure Native Binary PQ ZAP (0x82 OpRequest /
// 0x83 OpResponse / 0x84 StreamFrame, NextProtos nil) over Pure-PQ mTLS 1.3
// (ML-KEM-1024 + FIPS 204 ML-DSA) with Hanzo ZT fabric dialing for *.zt endpoints.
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
	cfg.NextProtos = nil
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

	reqFrame, err := marshalKMSNativeZapRequest(req, addr)
	if err != nil {
		return nil, err
	}

	return roundTripKMSNativeZap(ctx, tc, req, reqFrame)
}

func marshalKMSNativeZapRequest(req *http.Request, addr string) ([]byte, error) {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	opID := method + " " + req.URL.RequestURI()

	pairs := make([]gwedge.HeaderPair, 0, len(req.Header)+1)
	host := req.Host
	if host == "" {
		host = addr
	}
	if host != "" {
		pairs = append(pairs, gwedge.HeaderPair{Key: "Host", Value: host})
	}
	for k, vals := range req.Header {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if ck == "Host" && host != "" {
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, gwedge.HeaderPair{Key: ck, Value: v})
		}
	}

	var payload []byte
	if req.Body != nil && req.Body != http.NoBody {
		body, err := io.ReadAll(io.LimitReader(req.Body, zapMaxReqBodyBytes+1))
		_ = req.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("kms zap read request body: %w", err)
		}
		if len(body) > zapMaxReqBodyBytes {
			return nil, fmt.Errorf("kms zap request body exceeds %d bytes", zapMaxReqBodyBytes)
		}
		payload = body
	}

	msg, err := gwedge.BuildOpRequest(gwedge.OpRequest{
		OpID:    opID,
		Headers: pairs,
		Payload: payload,
	})
	if err != nil {
		return nil, fmt.Errorf("kms zap build op request: %w", err)
	}
	frame := msg.Bytes()
	if len(frame) == 0 || uint64(len(frame)) > zapMaxFrameSize {
		return nil, fmt.Errorf("kms zap invalid request frame size %d", len(frame))
	}
	return frame, nil
}

func roundTripKMSNativeZap(ctx context.Context, tc *tls.Conn, req *http.Request, reqFrame []byte) (*http.Response, error) {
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
		if n == 0 || uint64(n) > zapMaxFrameSize {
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
	respMsg, err := zaplib.Parse(first)
	if err != nil {
		return nil, fmt.Errorf("kms zap parse response: %w", err)
	}
	opResp, err := gwedge.ReadOpResponse(respMsg)
	if err != nil {
		return nil, fmt.Errorf("kms zap read op response: %w", err)
	}

	var body bytes.Buffer
	if len(opResp.Payload) > 0 {
		body.Write(opResp.Payload)
	}
	if opResp.EdgeFlags&gwedge.EdgeFlagStreaming != 0 {
		for {
			raw, err := readFrame()
			if err != nil {
				return nil, fmt.Errorf("kms zap read stream frame: %w", err)
			}
			smsg, err := zaplib.Parse(raw)
			if err != nil {
				return nil, fmt.Errorf("kms zap parse stream frame: %w", err)
			}
			sf := gwedge.ReadStreamFrame(smsg)
			if len(sf.Data) > 0 {
				body.Write(sf.Data)
			}
			if sf.Flags&gwedge.StreamFlagEnd != 0 {
				break
			}
		}
	}

	return buildKMSNativeHTTPResponse(opResp, body.Bytes(), req), nil
}

func buildKMSNativeHTTPResponse(opResp gwedge.OpResponse, rawBody []byte, req *http.Request) *http.Response {
	statusCode := int(opResp.Status)
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	respHeader := make(http.Header, len(opResp.Headers))
	for _, kv := range opResp.Headers {
		respHeader.Add(textproto.CanonicalMIMEHeaderKey(kv.Key), kv.Value)
	}
	respBody := append([]byte(nil), rawBody...)
	return &http.Response{
		StatusCode:    statusCode,
		Status:        fmt.Sprintf("%d %s", statusCode, http.StatusText(statusCode)),
		Proto:         "ZAP/1.0",
		ProtoMajor:    1,
		ProtoMinor:    0,
		Header:        respHeader,
		Body:          io.NopCloser(bytes.NewReader(respBody)),
		ContentLength: int64(len(respBody)),
		Request:       req,
	}
}
