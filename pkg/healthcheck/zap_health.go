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
	"strings"
	"time"

	"github.com/valyala/fasthttp"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

const (
	zapHealthDialTimeout = 5 * time.Second
	zapHealthReadBufSize = 16 << 10
)

func isZapHealthScheme(scheme string) bool {
	s := strings.ToLower(strings.TrimSpace(scheme))
	return s == "zap" || s == "zaps" || s == "zap+pq" || s == "zap+purepq" ||
		s == "zap+tls" || s == "zap+native" || s == "zap+native+pq"
}

// NewPurePQZAPRoundTripper returns an http.RoundTripper that speaks
// length-prefixed zap-proto.io/http frames unconditionally over Pure-PQ mTLS
// 1.3 (FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA) via zap-proto.io/go/transport.
func NewPurePQZAPRoundTripper(baseTLS *tls.Config) http.RoundTripper {
	return &purePQZAPHealthTransport{
		tlsConfig: zaptransport.PurePQTLSConfig(baseTLS),
	}
}

type purePQZAPHealthTransport struct {
	tlsConfig *tls.Config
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

	cfg := zaptransport.PurePQTLSConfig(t.tlsConfig)
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
			cfg.ServerName = host
		} else if host := strings.TrimSpace(addr); host != "" {
			cfg.ServerName = host
		}
	}

	dialer := &net.Dialer{Timeout: zapHealthDialTimeout}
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

	wbuf := make([]byte, 4, 256)
	wbuf, err = zaphttp.AppendRequest(wbuf, freq)
	if err != nil {
		return nil, fmt.Errorf("zap health marshal request: %w", err)
	}
	bodyLen := len(wbuf) - 4
	if bodyLen <= 0 || uint64(bodyLen) > zaphttp.MaxFrameSize {
		return nil, fmt.Errorf("zap health invalid request frame size %d", bodyLen)
	}
	binary.BigEndian.PutUint32(wbuf[0:4], uint32(bodyLen))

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
	if frameLen == 0 || uint64(frameLen) > zaphttp.MaxFrameSize {
		return nil, fmt.Errorf("zap health invalid response frame size %d", frameLen)
	}
	frame := make([]byte, frameLen)
	if _, err := io.ReadFull(br, frame); err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("zap health read response frame: %w", err)
	}

	fresp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(fresp)

	ft, err := zaphttp.FrameTypeOf(frame)
	if err != nil {
		return nil, fmt.Errorf("zap health frame type: %w", err)
	}
	switch ft {
	case zaphttp.FrameResponseHead:
		if err := zaphttp.UnmarshalResponseHead(frame, fresp); err != nil {
			return nil, fmt.Errorf("zap health unmarshal response head: %w", err)
		}
	default:
		if err := zaphttp.UnmarshalResponse(frame, fresp); err != nil {
			return nil, fmt.Errorf("zap health unmarshal response: %w", err)
		}
	}

	statusCode := fresp.StatusCode()
	respHeader := make(http.Header)
	fresp.Header.VisitAll(func(k, v []byte) {
		respHeader.Add(string(k), string(v))
	})
	respBody := append([]byte(nil), fresp.Body()...)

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
	}, nil
}
