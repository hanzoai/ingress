package healthcheck

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"strings"
	"sync"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	zaplib "lux.network/zap"
	zaptransport "zap-proto.io/go/transport"
)

const (
	zapHealthDialTimeout  = 5 * time.Second
	zapHealthReadBufSize  = 16 << 10
	zapHealthMaxFrameSize = 64 << 20
)

func isZapHealthScheme(scheme string) bool {
	s := strings.ToLower(strings.TrimSpace(scheme))
	return s == "zap" || s == "zaps" || s == "zap+pq" || s == "zap+purepq" ||
		s == "zap+tls" || s == "zap+native" || s == "zap+native+pq"
}

// NewPurePQZAPRoundTripper returns an http.RoundTripper that speaks Pure Native
// Binary PQ ZAP (gwedge.OpRequest 0x82 / gwedge.OpResponse 0x83) unconditionally
// over Strict Pure-PQ mTLS 1.3 (FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA).
func NewPurePQZAPRoundTripper(baseTLS *tls.Config) http.RoundTripper {
	cfg := zaptransport.PurePQTLSConfig(baseTLS)
	cfg.NextProtos = nil
	return &purePQZAPHealthTransport{
		tlsConfig: cfg,
		dialer:    &net.Dialer{Timeout: zapHealthDialTimeout},
	}
}

type purePQZAPHealthTransport struct {
	tlsConfig *tls.Config
	tlsByAddr sync.Map // addr -> *tls.Config
	dialer    *net.Dialer
}

func (t *purePQZAPHealthTransport) tlsConfigForAddr(addr string) *tls.Config {
	if t.tlsConfig != nil && (t.tlsConfig.ServerName != "" || t.tlsConfig.InsecureSkipVerify) {
		return t.tlsConfig
	}
	if v, ok := t.tlsByAddr.Load(addr); ok {
		return v.(*tls.Config)
	}
	var cfg *tls.Config
	if t.tlsConfig != nil {
		cfg = t.tlsConfig.Clone()
	} else {
		cfg = zaptransport.PurePQTLSConfig(nil)
	}
	cfg.NextProtos = nil
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
			cfg.ServerName = host
		} else if host := strings.TrimSpace(addr); host != "" {
			cfg.ServerName = host
		}
	}
	actual, _ := t.tlsByAddr.LoadOrStore(addr, cfg)
	return actual.(*tls.Config)
}

func (t *purePQZAPHealthTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	addr := req.URL.Host
	if addr == "" {
		addr = req.Host
	}

	cfg := t.tlsConfigForAddr(addr)

	dialer := t.dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: zapHealthDialTimeout}
	}
	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("zap health dial %s: %w", addr, err)
	}
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("zap health pq-tls handshake %s: %w", addr, err)
	}
	defer func() { _ = tc.Close() }()

	st := tc.ConnectionState()
	if err := zaptransport.VerifyPurePQTLSState(&st); err != nil {
		return nil, fmt.Errorf("zap health pure-pq verify %s: %w", addr, err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = tc.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = tc.Close() })
	defer stop()

	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	pairs := make([]gwedge.HeaderPair, 0, len(req.Header)+1)
	if req.Host != "" {
		pairs = append(pairs, gwedge.HeaderPair{Key: "Host", Value: req.Host})
	} else if addr != "" {
		pairs = append(pairs, gwedge.HeaderPair{Key: "Host", Value: addr})
	}
	for k, vals := range req.Header {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		if ck == "Host" {
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, gwedge.HeaderPair{Key: ck, Value: v})
		}
	}

	msg, err := gwedge.BuildOpRequest(gwedge.OpRequest{
		OpID:    method + " " + req.URL.RequestURI(),
		Headers: pairs,
	})
	if err != nil {
		return nil, fmt.Errorf("zap health build op request: %w", err)
	}
	wire := msg.Bytes()
	if len(wire) == 0 || uint64(len(wire)) > zapHealthMaxFrameSize {
		return nil, fmt.Errorf("zap health invalid request frame size %d", len(wire))
	}

	wbuf := make([]byte, 0, 4+len(wire))
	wbuf = binary.BigEndian.AppendUint32(wbuf, uint32(len(wire)))
	wbuf = append(wbuf, wire...)

	if _, err := tc.Write(wbuf); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("zap health write request: %w", err)
	}

	br := bufio.NewReaderSize(tc, zapHealthReadBufSize)
	var lenHdr [4]byte
	if _, err := io.ReadFull(br, lenHdr[:]); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("zap health read response length: %w", err)
	}
	frameLen := binary.BigEndian.Uint32(lenHdr[:])
	if frameLen == 0 || uint64(frameLen) > zapHealthMaxFrameSize {
		return nil, fmt.Errorf("zap health invalid response frame size %d", frameLen)
	}
	frame := make([]byte, frameLen)
	if _, err := io.ReadFull(br, frame); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("zap health read response frame: %w", err)
	}

	respMsg, err := zaplib.Parse(frame)
	if err != nil {
		return nil, fmt.Errorf("zap health parse response: %w", err)
	}
	opResp, err := gwedge.ReadOpResponse(respMsg)
	if err != nil {
		return nil, fmt.Errorf("zap health read op response: %w", err)
	}

	statusCode := int(opResp.Status)
	if statusCode == 0 {
		statusCode = http.StatusOK
	}
	respHeader := make(http.Header, len(opResp.Headers))
	for _, kv := range opResp.Headers {
		respHeader.Add(textproto.CanonicalMIMEHeaderKey(kv.Key), kv.Value)
	}
	respBody := append([]byte(nil), opResp.Payload...)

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
	}, nil
}
