// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hanzoai/authz"
	gwedge "github.com/hanzoai/gateway/v2/edge"
	zaplib "lux.network/zap"
	"lux.network/zap/handshake"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

const (
	// HeaderZAPOp names the canonical ZAP schema operation identifier stamped
	// by composable edge middleware or ZAP-native callers (e.g.
	// "gateway.v1.Health.Check").
	HeaderZAPOp = "X-ZAP-Op"

	// nativeZapWireHeaderLen is the 4-byte big-endian frame length prefix used
	// on native zero-JSON ZAP TCP/Pure-PQ streams.
	nativeZapWireHeaderLen = 4
)

// nativePQPooledConn holds one established Pure-PQ (TLS 1.3 MLKEM1024+ML-DSA or
// lux.network/zap v1.2.14 WrapPQ ZAP-PQ-v1 AEAD) connection with reusable
// frame buffers so steady-state unary and streaming RPCs allocate minimally.
type nativePQPooledConn struct {
	c    net.Conn
	br   *bufio.Reader
	wbuf []byte
	rbuf []byte
}

// pqNativeZapTransport speaks zero-JSON typed binary ZAP messages
// (edge.OpRequest, edge.OpResponse, edge.StreamFrame) over either:
//
//   - Pure-PQ TLS 1.3 mTLS (MLKEM1024 + ML-DSA-65 via zaptransport.PurePQTLSConfig), or
//   - lux.network/zap v1.2.14 WrapPQ (ZAP-PQ-v1 ML-KEM-768 + ML-DSA-65 + AES-256-GCM
//     with pooled 64 KiB AEAD slabs).
//
// Zero JSON is ever marshaled or parsed on the ingress->cloud wire: headers
// ride edge.EncodeHeadersBinary, edge decision flags ride OpRequest.EdgeFlags,
// and payloads ride raw typed ZAP binary bytes. Streaming responses return
// immediately on the first StreamFrame with incremental Read backpressure and
// immediate context cancellation.
type pqNativeZapTransport struct {
	addr         string
	tlsConfig    *tls.Config
	purePQ       bool
	wrapPQ       *wrapPQConfig // optional lux.network/zap v1.2.14 WrapPQ handshake config
	dialTimeout  time.Duration
	readTimeout  time.Duration
	writeTimeout time.Duration
	maxIdleConns int
	maxBody      int64

	mu        sync.Mutex
	idle      []*nativePQPooledConn
	liveConns atomic.Int64
	streamSeq atomic.Uint64
}

type wrapPQConfig struct {
	local    *handshake.Identity
	expected *handshake.Identity
}

func newPQNativeZapTransport(addr string, base *tls.Config, purePQ bool, maxBody int64) *pqNativeZapTransport {
	var cfg *tls.Config
	if purePQ {
		cfg = zaptransport.PurePQTLSConfig(base)
	} else {
		cfg = zaptransport.PQTLSConfig(base)
	}
	if maxBody <= 0 {
		maxBody = defaultMaxZapBodyBytes
	}
	return &pqNativeZapTransport{
		addr:         addr,
		tlsConfig:    cfg,
		purePQ:       purePQ,
		dialTimeout:  defaultZapDialTimeout,
		readTimeout:  defaultZapReadTimeout,
		writeTimeout: defaultZapWriteTimeout,
		maxIdleConns: defaultZapMaxIdleConns,
		maxBody:      maxBody,
	}
}

func newWrapPQNativeZapTransport(addr string, local, expected *handshake.Identity, maxBody int64) *pqNativeZapTransport {
	if maxBody <= 0 {
		maxBody = defaultMaxZapBodyBytes
	}
	return &pqNativeZapTransport{
		addr:         addr,
		purePQ:       true,
		wrapPQ:       &wrapPQConfig{local: local, expected: expected},
		dialTimeout:  defaultZapDialTimeout,
		readTimeout:  defaultZapReadTimeout,
		writeTimeout: defaultZapWriteTimeout,
		maxIdleConns: defaultZapMaxIdleConns,
		maxBody:      maxBody,
	}
}

func (t *pqNativeZapTransport) LiveConns() int64 { return t.liveConns.Load() }

func (t *pqNativeZapTransport) CloseIdle() {
	t.mu.Lock()
	conns := t.idle
	t.idle = nil
	t.mu.Unlock()
	for _, pc := range conns {
		t.closeConn(pc)
	}
}

func (t *pqNativeZapTransport) closeConn(pc *nativePQPooledConn) {
	if pc != nil && pc.c != nil {
		_ = pc.c.Close()
		t.liveConns.Add(-1)
	}
}

func (t *pqNativeZapTransport) acquireConn(ctx context.Context) (*nativePQPooledConn, error) {
	t.mu.Lock()
	if n := len(t.idle); n > 0 {
		pc := t.idle[n-1]
		t.idle = t.idle[:n-1]
		t.mu.Unlock()
		return pc, nil
	}
	t.mu.Unlock()

	if t.wrapPQ != nil {
		d := net.Dialer{Timeout: t.dialTimeout}
		raw, err := d.DialContext(ctx, "tcp", t.addr)
		if err != nil {
			return nil, err
		}
		if dl, ok := ctx.Deadline(); ok {
			_ = raw.SetDeadline(dl)
		} else if t.dialTimeout > 0 {
			_ = raw.SetDeadline(time.Now().Add(t.dialTimeout))
		}
		sess, err := (&handshake.Initiator{
			Local:    t.wrapPQ.local,
			Expected: t.wrapPQ.expected,
		}).Run(raw)
		if err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("zap-native: WrapPQ handshake %s: %w", t.addr, err)
		}
		_ = raw.SetDeadline(time.Time{})
		pqConn := gwedge.WrapPQConn(raw, sess)
		t.liveConns.Add(1)
		return &nativePQPooledConn{
			c:  pqConn,
			br: bufio.NewReaderSize(pqConn, zapConnReadBufSize),
		}, nil
	}

	var cfg *tls.Config
	if t.purePQ {
		cfg = zaptransport.PurePQTLSConfig(t.tlsConfig)
	} else {
		cfg = zaptransport.PQTLSConfig(t.tlsConfig)
	}
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		if host, _, err := net.SplitHostPort(t.addr); err == nil && host != "" {
			cfg.ServerName = host
		}
	}

	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: t.dialTimeout},
		Config:    cfg,
	}
	raw, err := d.DialContext(ctx, "tcp", t.addr)
	if err != nil {
		return nil, err
	}
	tc, ok := raw.(*tls.Conn)
	if !ok {
		_ = raw.Close()
		return nil, errors.New("zap-native: expected *tls.Conn from PQ dialer")
	}
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, err
	}
	st := tc.ConnectionState()
	if t.purePQ {
		if err := zaptransport.VerifyPurePQTLSState(&st); err != nil {
			_ = tc.Close()
			return nil, err
		}
	} else {
		if err := zaptransport.VerifyPQTLSState(&st); err != nil {
			_ = tc.Close()
			return nil, err
		}
	}
	t.liveConns.Add(1)
	return &nativePQPooledConn{
		c:  tc,
		br: bufio.NewReaderSize(tc, zapConnReadBufSize),
	}, nil
}

func (t *pqNativeZapTransport) releaseConn(pc *nativePQPooledConn) {
	t.mu.Lock()
	if len(t.idle) >= t.maxIdleConns {
		t.mu.Unlock()
		t.closeConn(pc)
		return
	}
	t.idle = append(t.idle, pc)
	t.mu.Unlock()
}

// RoundTrip sends req as a zero-JSON typed binary edge.OpRequest over Pure-PQ
// ZAP and returns either a unary *http.Response or an incremental streaming
// *http.Response (never buffering stream chunks until EOF).
func (t *pqNativeZapTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}

	pc, err := t.acquireConn(ctx)
	if err != nil {
		return nil, fmt.Errorf("zap-native: dial %s: %w", t.addr, err)
	}
	trace := httptrace.ContextClientTrace(ctx)
	opReq, err := httpRequestToNativeOp(req, t.maxBody, &t.streamSeq)
	if err != nil {
		if trace != nil && trace.WroteRequest != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
		}
		t.releaseConn(pc)
		return nil, err
	}
	msg, err := gwedge.BuildOpRequest(opReq)
	if err != nil {
		if trace != nil && trace.WroteRequest != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
		}
		t.releaseConn(pc)
		return nil, fmt.Errorf("zap-native: build op request: %w", err)
	}
	wireBytes := msg.Bytes()
	if len(wireBytes) == 0 || uint64(len(wireBytes)) > zaphttp.MaxFrameSize {
		err := fmt.Errorf("zap-native: invalid frame size %d", len(wireBytes))
		if trace != nil && trace.WroteRequest != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
		}
		t.releaseConn(pc)
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = pc.c.Close() })
	fail := func(err error) (*http.Response, error) {
		stop()
		t.closeConn(pc)
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return nil, err
	}

	pc.wbuf = pc.wbuf[:0]
	pc.wbuf = binary.BigEndian.AppendUint32(pc.wbuf, uint32(len(wireBytes)))
	pc.wbuf = append(pc.wbuf, wireBytes...)

	if t.writeTimeout > 0 {
		wd := time.Now().Add(t.writeTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(wd) {
			wd = d
		}
		_ = pc.c.SetWriteDeadline(wd)
	}
	_, err = pc.c.Write(pc.wbuf)
	if trace != nil {
		if err == nil && trace.WroteHeaders != nil {
			trace.WroteHeaders()
		}
		if trace.WroteRequest != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
		}
	}
	if err != nil {
		return fail(fmt.Errorf("zap-native: write request: %w", err))
	}

	if t.readTimeout > 0 {
		rd := time.Now().Add(t.readTimeout)
		if d, ok := ctx.Deadline(); ok && d.Before(rd) {
			rd = d
		}
		_ = pc.c.SetReadDeadline(rd)
	}

	pc.rbuf, err = readZapFrameInto(pc.br, pc.rbuf)
	if err != nil {
		return fail(fmt.Errorf("zap-native: read response: %w", err))
	}
	respMsg, err := zaplib.Parse(pc.rbuf)
	if err != nil {
		return fail(fmt.Errorf("zap-native: parse response: %w", err))
	}
	opResp, err := gwedge.ReadOpResponse(respMsg)
	if err != nil {
		return fail(fmt.Errorf("zap-native: read op response: %w", err))
	}

	status := int(opResp.Status)
	if status == 0 {
		status = http.StatusOK
	}
	hdr := make(http.Header, len(opResp.Headers))
	for _, kv := range opResp.Headers {
		hdr.Add(kv.Key, kv.Value)
	}

	// Incremental streaming path: backend set EdgeFlagStreaming on the head
	// response and will follow with zero or more MsgTypeStreamFrame frames
	// ending in StreamFlagEnd. Return *http.Response IMMEDIATELY so the caller
	// observes the first token with zero buffering-until-EOF!
	if opResp.EdgeFlags&gwedge.EdgeFlagStreaming != 0 {
		streamBody := &pqNativeStreamBody{
			t:       t,
			pc:      pc,
			ctx:     ctx,
			stop:    stop,
			pending: append([]byte(nil), opResp.Payload...),
		}
		return &http.Response{
			StatusCode:    status,
			Status:        strconv.Itoa(status) + " " + http.StatusText(status),
			Proto:         "ZAP/1.0",
			ProtoMajor:    1,
			ProtoMinor:    0,
			Header:        hdr,
			Body:          streamBody,
			ContentLength: -1,
			Request:       req,
		}, nil
	}

	// Unary path: copy payload out of pooled rbuf and recycle conn immediately.
	payload := append([]byte(nil), opResp.Payload...)
	if !stop() {
		t.closeConn(pc)
		return nil, context.Cause(ctx)
	}
	_ = pc.c.SetDeadline(time.Time{})
	t.releaseConn(pc)

	return &http.Response{
		StatusCode:    status,
		Status:        strconv.Itoa(status) + " " + http.StatusText(status),
		Proto:         "ZAP/1.0",
		ProtoMajor:    1,
		ProtoMinor:    0,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(payload)),
		ContentLength: int64(len(payload)),
		Request:       req,
	}, nil
}

// pqNativeStreamBody streams MsgTypeStreamFrame chunks incrementally directly
// from the Pure-PQ connection on each Read call, providing genuine TCP/TLS
// backpressure, immediate context cancellation, and clean connection-pool
// lifecycle (pooled only on clean StreamFlagEnd; closed on abort/error).
type pqNativeStreamBody struct {
	t       *pqNativeZapTransport
	pc      *nativePQPooledConn
	ctx     context.Context
	stop    func() bool
	pending []byte
	eof     bool
	closed  bool
	mu      sync.Mutex
}

func (b *pqNativeStreamBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(b.pending) > 0 {
		n := copy(p, b.pending)
		b.pending = b.pending[n:]
		return n, nil
	}
	if b.eof {
		return 0, io.EOF
	}
	if b.closed {
		return 0, io.ErrClosedPipe
	}
	if err := b.ctx.Err(); err != nil {
		b.abortLocked()
		return 0, context.Cause(b.ctx)
	}

	for {
		if b.t.readTimeout > 0 {
			rd := time.Now().Add(b.t.readTimeout)
			if d, ok := b.ctx.Deadline(); ok && d.Before(rd) {
				rd = d
			}
			_ = b.pc.c.SetReadDeadline(rd)
		}
		var err error
		b.pc.rbuf, err = readZapFrameInto(b.pc.br, b.pc.rbuf)
		if err != nil {
			b.abortLocked()
			if b.ctx.Err() != nil {
				return 0, context.Cause(b.ctx)
			}
			return 0, err
		}
		msg, err := zaplib.Parse(b.pc.rbuf)
		if err != nil {
			b.abortLocked()
			return 0, err
		}
		frame := gwedge.ReadStreamFrame(msg)
		if frame.Flags&gwedge.StreamFlagCancel != 0 {
			b.abortLocked()
			return 0, context.Canceled
		}
		if len(frame.Data) > 0 {
			n := copy(p, frame.Data)
			if n < len(frame.Data) {
				b.pending = append(b.pending[:0], frame.Data[n:]...)
			}
			if frame.Flags&gwedge.StreamFlagEnd != 0 {
				b.finishCleanLocked()
			}
			return n, nil
		}
		if frame.Flags&gwedge.StreamFlagEnd != 0 {
			b.finishCleanLocked()
			return 0, io.EOF
		}
	}
}

func (b *pqNativeStreamBody) finishCleanLocked() {
	if b.eof {
		return
	}
	b.eof = true
	if b.pc != nil {
		if b.stop != nil && !b.stop() {
			b.t.closeConn(b.pc)
		} else {
			_ = b.pc.c.SetDeadline(time.Time{})
			b.t.releaseConn(b.pc)
		}
		b.pc = nil
	}
}

func (b *pqNativeStreamBody) abortLocked() {
	b.closed = true
	b.eof = true
	if b.stop != nil {
		b.stop()
	}
	if b.pc != nil {
		b.t.closeConn(b.pc)
		b.pc = nil
	}
}

func (b *pqNativeStreamBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	if b.eof {
		b.closed = true
		return nil
	}
	// Caller closed mid-stream before StreamFlagEnd: close conn so unread
	// frames never poison the connection pool.
	b.abortLocked()
	return nil
}

func httpRequestToNativeOp(req *http.Request, maxBody int64, seq *atomic.Uint64) (gwedge.OpRequest, error) {
	if maxBody <= 0 {
		maxBody = defaultMaxZapBodyBytes
	}
	var payload []byte
	if req.Body != nil {
		b, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
		_ = req.Body.Close()
		if err != nil {
			return gwedge.OpRequest{}, err
		}
		if int64(len(b)) > maxBody {
			return gwedge.OpRequest{}, fmt.Errorf("zap-native: request body exceeds %d-byte cap", maxBody)
		}
		payload = b
	}

	opID := req.Header.Get(HeaderZAPOp)
	if opID == "" && req.URL != nil {
		opID = req.Method + " " + req.URL.RequestURI()
	}

	var edgeFlags uint32
	if req.Header.Get(gwedge.HeaderEdgeRateLimitCharged) == "1" {
		edgeFlags |= gwedge.EdgeFlagRateLimitCharged
	}
	if req.Header.Get(gwedge.HeaderEdgeBillingDecided) == "1" {
		edgeFlags |= gwedge.EdgeFlagBillingDecided
	}
	if strings.Contains(req.Header.Get("Accept"), "text/event-stream") || (req.URL != nil && strings.Contains(req.URL.RawQuery, "stream=true")) {
		edgeFlags |= gwedge.EdgeFlagStreaming
	}

	isAdmin := strings.EqualFold(req.Header.Get(authz.HeaderUserAdmin), "true")
	perms, _ := strconv.ParseInt(req.Header.Get(authz.HeaderUserPermissions), 10, 64)

	pairs := make([]gwedge.HeaderPair, 0, len(req.Header))
	for k, vals := range req.Header {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		// Identity and edge-decision headers travel in typed ZAP slots, not duplicated as strings.
		switch ck {
		case authz.HeaderOrg, authz.HeaderUser, authz.HeaderUserAdmin, authz.HeaderUserPermissions,
			gwedge.HeaderEdgeRateLimitCharged, gwedge.HeaderEdgeBillingDecided, HeaderZAPOp:
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, gwedge.HeaderPair{Key: ck, Value: v})
		}
	}

	var streamID string
	if edgeFlags&gwedge.EdgeFlagStreaming != 0 && seq != nil {
		streamID = "s-" + strconv.FormatUint(seq.Add(1), 10)
	}

	return gwedge.OpRequest{
		OpID:        opID,
		TenantID:    req.Header.Get(authz.HeaderOrg),
		UserID:      req.Header.Get(authz.HeaderUser),
		IsAdmin:     isAdmin,
		Permissions: perms,
		EdgeFlags:   edgeFlags,
		StreamID:    streamID,
		Headers:     pairs,
		Payload:     payload,
	}, nil
}

// isUpgradeRequest reports whether req asks for an HTTP protocol upgrade
// (WebSockets / h2c) that requires raw connection hijacking rather than
// framed request/response ZAP transport.
func isUpgradeRequest(req *http.Request) bool {
	if req == nil {
		return false
	}
	if req.Header.Get("Upgrade") != "" {
		return true
	}
	for _, v := range req.Header.Values("Connection") {
		for tok := range strings.SplitSeq(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}
