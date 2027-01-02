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
	"syscall"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	"github.com/rs/zerolog/log"
	"hanzo.ai/authz"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zaplib "lux.network/zap"
	"lux.network/zap/handshake"
)

const (
	// HeaderZAPOp names the canonical ZAP schema operation identifier stamped
	// by composable edge middleware or ZAP-native callers (e.g.
	// "gateway.v1.Health.Check").
	HeaderZAPOp = "X-ZAP-Op"

	// nativeZapWireHeaderLen is the 4-byte big-endian frame length prefix used
	// on native zero-JSON ZAP TCP/Pure-PQ streams.
	nativeZapWireHeaderLen = 4

	// maxNativeZapFrameSize bounds an inbound or outbound native binary ZAP
	// frame (64 MiB).
	maxNativeZapFrameSize = 64 << 20
)

// nativePQPooledConn holds one established Pure-PQ (TLS 1.3 MLKEM1024+ML-DSA or
// lux.network/zap WrapPQ ZAP-PQ-v1 AEAD) connection with reusable frame buffers
// so steady-state unary and streaming RPCs allocate minimally.
type nativePQPooledConn struct {
	reuseUntil time.Time
	idleSince  time.Time
	c          net.Conn
	br         *bufio.Reader
	wbuf       []byte
	rbuf       []byte
}

// pqNativeZapTransport is the ONLY ZAP backend transport in Hanzo Ingress.
// It speaks zero-JSON typed binary ZAP messages (gwedge.OpRequest 0x82,
// gwedge.OpResponse 0x83, gwedge.StreamFrame 0x84) over either:
//
//   - Strict Pure-PQ TLS 1.3 mTLS (tls.MLKEM1024 + FIPS 204 ML-DSA-65/87), or
//   - lux.network/zap WrapPQ (ZAP-PQ-v1 ML-KEM-768 + ML-DSA-65 + AES-256-GCM
//     with pooled 64 KiB AEAD slabs).
//
// Zero JSON and zero ZAP-HTTP/1.0 ever cross the ingress->backend wire:
// headers ride gwedge.EncodeHeadersBinary (preserving Host for virtual host
// routing), edge decision flags ride OpRequest.EdgeFlags, and payloads ride
// raw typed ZAP binary bytes. Streaming responses return immediately on the
// first head frame with incremental Read backpressure and immediate context
// cancellation.
type pqNativeZapTransport struct {
	addr              string
	tlsConfig         *tls.Config
	cryptoPolicy      zapCryptoPolicy
	wrapPQ            *wrapPQConfig // optional lux.network/zap WrapPQ handshake config
	dialTimeout       time.Duration
	readTimeout       time.Duration
	reusedReadTimeout time.Duration // optional test/override cap for first-frame read on a reused pooled socket
	probeTimeout      time.Duration
	writeTimeout      time.Duration
	idleConnTimeout   time.Duration
	maxIdleConns      int
	maxBody           int64

	dials     chan struct{}
	mu        sync.Mutex
	idle      []*nativePQPooledConn
	liveConns atomic.Int64
	streamSeq atomic.Uint64
}

type wrapPQConfig struct {
	local    *handshake.Identity
	expected *handshake.Identity
}

func newPQNativeZapTransport(addr string, base *tls.Config, maxBody int64) *pqNativeZapTransport {
	return newPQNativeZapTransportWithPolicy(addr, base, maxBody, zapCryptoPolicy{})
}

func bakePQNativeZapTLSConfig(addr string, base *tls.Config, pol zapCryptoPolicy) *tls.Config {
	tlsCfg := zapTLSConfigForPolicy(base, pol)
	tlsCfg.NextProtos = nil
	if tlsCfg.ServerName == "" && !tlsCfg.InsecureSkipVerify {
		if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
			tlsCfg.ServerName = host
		} else if host := strings.TrimSpace(addr); host != "" {
			tlsCfg.ServerName = host
		}
	}
	return tlsCfg
}

func newPQNativeZapTransportWithPolicy(addr string, base *tls.Config, maxBody int64, pol zapCryptoPolicy) *pqNativeZapTransport {
	if maxBody <= 0 {
		maxBody = defaultMaxZapBodyBytes
	}
	return &pqNativeZapTransport{
		addr:         addr,
		tlsConfig:    bakePQNativeZapTLSConfig(addr, base, pol),
		cryptoPolicy: pol,
		dialTimeout:  defaultZapDialTimeout,
		readTimeout:  zapReadTimeoutFromEnv(),
		probeTimeout: defaultZapProbeTimeout,
		writeTimeout: zapWriteTimeoutFromEnv(),
		maxIdleConns: defaultZapMaxIdleConns,
		dials:        make(chan struct{}, defaultZapMaxIdleConns),
		maxBody:      maxBody,
	}
}

func newWrapPQNativeZapTransport(addr string, local, expected *handshake.Identity, maxBody int64) *pqNativeZapTransport {
	if maxBody <= 0 {
		maxBody = defaultMaxZapBodyBytes
	}
	return &pqNativeZapTransport{
		addr:         addr,
		wrapPQ:       &wrapPQConfig{local: local, expected: expected},
		dialTimeout:  defaultZapDialTimeout,
		readTimeout:  zapReadTimeoutFromEnv(),
		probeTimeout: defaultZapProbeTimeout,
		writeTimeout: zapWriteTimeoutFromEnv(),
		maxIdleConns: defaultZapMaxIdleConns,
		dials:        make(chan struct{}, defaultZapMaxIdleConns),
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

func (t *pqNativeZapTransport) abortConn(pc *nativePQPooledConn) {
	if pc != nil && pc.c != nil {
		abortZapConn(pc.c)
		t.liveConns.Add(-1)
	}
}

// A ZT controller refresh can block in Authenticate without observing ctx.
// Bound outstanding refresh waiters per backend. The dialer owns the socket
// until the unbuffered handoff, even if the caller has already left.
func (t *pqNativeZapTransport) dial(ctx context.Context) (net.Conn, error) {
	if !ingressfabric.IsTarget(t.addr) {
		return ingressfabric.DialTCP(ctx, t.dialTimeout, t.addr)
	}
	select {
	case t.dials <- struct{}{}:
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
	if ctx.Err() != nil {
		<-t.dials
		return nil, context.Cause(ctx)
	}
	type result struct {
		c   net.Conn
		err error
	}
	done := make(chan result)
	go func() {
		defer func() { <-t.dials }()
		c, err := ingressfabric.DialTCP(ctx, t.dialTimeout, t.addr)
		select {
		case done <- result{c, err}:
		case <-ctx.Done():
			if c != nil {
				_ = c.Close()
			}
			if err != nil && !errors.Is(err, context.Canceled) {
				log.Warn().Err(err).Str("backend", t.addr).Msg("zap-native: background fabric dial failed after caller deadline")
			}
		}
	}()
	select {
	case r := <-done:
		if ctx.Err() != nil {
			if r.c != nil {
				_ = r.c.Close()
			}
			return nil, context.Cause(ctx)
		}
		return r.c, r.err
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

func (t *pqNativeZapTransport) acquireConn(ctx context.Context) (*nativePQPooledConn, error) {
	pc, _, err := t.acquireConnWithState(ctx)
	return pc, err
}

func (t *pqNativeZapTransport) idleExpired(idleSince time.Time) bool {
	return t.idleConnTimeout > 0 && !idleSince.IsZero() && time.Since(idleSince) >= t.idleConnTimeout
}

func (t *pqNativeZapTransport) acquireConnWithState(ctx context.Context) (*nativePQPooledConn, bool, error) {
	for {
		t.mu.Lock()
		n := len(t.idle)
		if n == 0 {
			t.mu.Unlock()
			break
		}
		pc := t.idle[n-1]
		t.idle[n-1] = nil
		t.idle = t.idle[:n-1]
		t.mu.Unlock()
		if !zapExpired(pc.reuseUntil) && !t.idleExpired(pc.idleSince) {
			return pc, true, nil
		}
		t.abortConn(pc)
	}
	pc, err := t.dialFreshConn(ctx)
	return pc, false, err
}

func (t *pqNativeZapTransport) dialFreshConn(ctx context.Context) (*nativePQPooledConn, error) {
	until := zapReuseUntil(t.addr)
	if !until.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, until)
		defer cancel()
	}
	if t.dialTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, t.dialTimeout)
		defer cancel()
	}
	raw, err := t.dial(ctx)
	if err != nil {
		return nil, err
	}
	tuneZapTCP(raw)
	if t.wrapPQ != nil {
		if dl, ok := ctx.Deadline(); ok {
			_ = raw.SetDeadline(dl)
		} else if t.dialTimeout > 0 {
			_ = raw.SetDeadline(time.Now().Add(t.dialTimeout))
		}
		sess, err := (&handshake.Initiator{
			Local:    t.wrapPQ.local,
			Expected: t.wrapPQ.expected,
			Profile:  handshake.ProfileStrictPQ,
		}).Run(raw)
		if err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("zap-native: WrapPQ handshake %s: %w", t.addr, err)
		}
		_ = raw.SetDeadline(time.Time{})
		pqConn := gwedge.WrapPQConn(raw, sess)
		t.liveConns.Add(1)
		return &nativePQPooledConn{
			reuseUntil: until,
			c:          pqConn,
			br:         bufio.NewReaderSize(pqConn, zapConnReadBufSize),
		}, nil
	}

	cfg := t.tlsConfig
	if cfg == nil {
		cfg = bakePQNativeZapTLSConfig(t.addr, nil, t.cryptoPolicy)
	}

	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, err
	}
	st := tc.ConnectionState()
	if err := verifyZapTLSState(&st, t.cryptoPolicy); err != nil {
		_ = tc.Close()
		return nil, err
	}
	t.liveConns.Add(1)
	return &nativePQPooledConn{
		reuseUntil: until,
		c:          tc,
		br:         bufio.NewReaderSize(tc, zapConnReadBufSize),
	}, nil
}

// isIdempotentZapReq reports whether req can be safely retried once on a
// fresh connection if a reused pooled socket fails before any response frame
// arrives. Only body-less GET, HEAD, and OPTIONS qualify; POST/PUT/PATCH/DELETE
// and bodied requests are never replayed after bytes touch the wire.
func isIdempotentZapReq(req *http.Request) bool {
	if req == nil {
		return false
	}
	switch req.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		return false
	}
	return req.Body == nil || req.Body == http.NoBody || req.ContentLength == 0
}

// isRetryableZapDeadPeerErr reports transport-layer errors characteristic of a
// stale/closed/reset/half-open pooled ZAP socket (e.g. rotated pod IP during a
// rolling upgrade). Caller context cancellation/expiry is never retried.
func isRetryableZapDeadPeerErr(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// reusedAttemptReadCap bounds the first-frame read on a reused pooled socket
// so a silently blackholed peer fails fast and leaves budget for a fresh retry
// without shortening slow legitimate non-probe API/SSE GETs.
func (t *pqNativeZapTransport) reusedAttemptReadCap(ctx context.Context, req *http.Request) time.Duration {
	if t.reusedReadTimeout > 0 {
		return t.reusedReadTimeout
	}
	if zapShortProbe(req) {
		capDur := defaultZapReusedProbeReadTimeout
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem <= 200*time.Millisecond {
				return 0
			}
			if half := rem / 2; half < capDur {
				capDur = half
			}
		}
		return capDur
	}
	return 0
}

func (t *pqNativeZapTransport) releaseConn(pc *nativePQPooledConn) {
	t.mu.Lock()
	if len(t.idle) >= t.maxIdleConns || zapExpired(pc.reuseUntil) {
		t.mu.Unlock()
		// The exchange is complete and this socket cannot be reused. A TLS
		// close_notify can otherwise block the response past its deadline.
		t.abortConn(pc)
		return
	}
	pc.idleSince = time.Now()
	t.idle = append(t.idle, pc)
	t.mu.Unlock()
}

// RoundTrip sends req as a zero-JSON typed binary edge.OpRequest over Pure-PQ
// ZAP and returns either a unary *http.Response or an incremental streaming
// *http.Response (never buffering stream chunks until EOF).
func (t *pqNativeZapTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return zapProbeRoundTrip(req, t.probeTimeout, t.roundTrip)
}

func (t *pqNativeZapTransport) roundTrip(ctx context.Context, req *http.Request) (*http.Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}

	start := time.Now()
	pc, reused, err := t.acquireConnWithState(ctx)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			path := ""
			if req.URL != nil {
				path = req.URL.Path
			}
			log.Warn().Err(err).Str("backend", t.addr).Str("host", req.Host).Str("path", path).Dur("elapsed", time.Since(start)).Msg("zap-native: dial failed")
		}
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
	// A slow upload can outlast a fabric connection's drain window. Re-select
	// once before any wire bytes are written, never retrying a dispatched frame.
	if zapExpired(pc.reuseUntil) {
		t.abortConn(pc)
		pc, reused, err = t.acquireConnWithState(ctx)
		if err != nil {
			if trace != nil && trace.WroteRequest != nil {
				trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
			}
			return nil, fmt.Errorf("zap-native: refresh before dispatch %s: %w", t.addr, err)
		}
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
	if len(wireBytes) == 0 || uint64(len(wireBytes)) > maxNativeZapFrameSize {
		err := fmt.Errorf("zap-native: invalid frame size %d", len(wireBytes))
		if trace != nil && trace.WroteRequest != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
		}
		t.releaseConn(pc)
		return nil, err
	}

	idempotent := isIdempotentZapReq(req)
	var stop func() bool
	fail := func(err error) (*http.Response, error) {
		if stop != nil {
			stop()
		}
		t.abortConn(pc)
		if ctx.Err() != nil {
			cause := context.Cause(ctx)
			if !errors.Is(cause, context.Canceled) {
				log.Warn().Err(cause).AnErr("io_err", err).Str("backend", t.addr).Str("host", req.Host).Dur("elapsed", time.Since(start)).Msg("zap-native: request failed")
			}
			return nil, cause
		}
		log.Warn().Err(err).Str("backend", t.addr).Str("host", req.Host).Dur("elapsed", time.Since(start)).Msg("zap-native: request failed")
		return nil, err
	}

	for attempt := 0; attempt < 2; attempt++ {
		canRetry := attempt == 0 && reused && idempotent
		conn := pc.c
		stop = context.AfterFunc(ctx, func() { abortZapConn(conn) })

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
		if err != nil {
			if canRetry && ctx.Err() == nil && isRetryableZapDeadPeerErr(err) {
				stop()
				t.abortConn(pc)
				log.Warn().Err(err).Str("backend", t.addr).Str("host", req.Host).Dur("elapsed", time.Since(start)).Msg("zap-native: dead pooled connection on write, evicting and redialing fresh")
				pc, err = t.dialFreshConn(ctx)
				if err != nil {
					if !errors.Is(err, context.Canceled) {
						log.Warn().Err(err).Str("backend", t.addr).Str("host", req.Host).Dur("elapsed", time.Since(start)).Msg("zap-native: redial after dead pooled write failed")
					}
					return nil, fmt.Errorf("zap-native: redial %s: %w", t.addr, err)
				}
				reused = false
				continue
			}
			if trace != nil && trace.WroteRequest != nil {
				trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
			}
			return fail(fmt.Errorf("zap-native: write request: %w", err))
		}
		if !canRetry && trace != nil {
			if trace.WroteHeaders != nil {
				trace.WroteHeaders()
			}
			if trace.WroteRequest != nil {
				trace.WroteRequest(httptrace.WroteRequestInfo{Err: nil})
			}
		}

		var rd time.Time
		if t.readTimeout > 0 {
			rd = time.Now().Add(t.readTimeout)
		}
		if d, ok := ctx.Deadline(); ok && (rd.IsZero() || d.Before(rd)) {
			rd = d
		}
		if canRetry {
			if capDur := t.reusedAttemptReadCap(ctx, req); capDur > 0 {
				cd := time.Now().Add(capDur)
				if rd.IsZero() || cd.Before(rd) {
					rd = cd
				}
			}
		}
		if !rd.IsZero() {
			_ = pc.c.SetReadDeadline(rd)
		}

		pc.rbuf, err = readZapFrameInto(pc.br, pc.rbuf)
		if err != nil {
			if canRetry && ctx.Err() == nil && isRetryableZapDeadPeerErr(err) {
				stop()
				t.abortConn(pc)
				log.Warn().Err(err).Str("backend", t.addr).Str("host", req.Host).Dur("elapsed", time.Since(start)).Msg("zap-native: dead pooled connection on read, evicting and redialing fresh")
				pc, err = t.dialFreshConn(ctx)
				if err != nil {
					if !errors.Is(err, context.Canceled) {
						log.Warn().Err(err).Str("backend", t.addr).Str("host", req.Host).Dur("elapsed", time.Since(start)).Msg("zap-native: redial after dead pooled read failed")
					}
					return nil, fmt.Errorf("zap-native: redial %s: %w", t.addr, err)
				}
				reused = false
				continue
			}
			if canRetry && trace != nil {
				if trace.WroteHeaders != nil {
					trace.WroteHeaders()
				}
				if trace.WroteRequest != nil {
					trace.WroteRequest(httptrace.WroteRequestInfo{Err: nil})
				}
			}
			readErr := fmt.Errorf("zap-native: read response: %w", err)
			if isTimeoutErr(err) {
				readErr = &zapTimeoutError{err: readErr}
			}
			return fail(readErr)
		}
		if canRetry && trace != nil {
			if trace.WroteHeaders != nil {
				trace.WroteHeaders()
			}
			if trace.WroteRequest != nil {
				trace.WroteRequest(httptrace.WroteRequestInfo{Err: nil})
			}
		}
		break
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
	nHdr := len(opResp.Headers)
	hdr := make(http.Header, nHdr)
	if nHdr > 0 {
		slab := make([]string, nHdr)
		si := 0
		for _, kv := range opResp.Headers {
			k := textproto.CanonicalMIMEHeaderKey(kv.Key)
			if existing, ok := hdr[k]; ok {
				hdr[k] = append(existing, kv.Value)
				continue
			}
			slab[si] = kv.Value
			hdr[k] = slab[si : si+1 : si+1]
			si++
		}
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
			Status:        httpStatusLine(status, ""),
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
	var bodyReader io.ReadCloser = http.NoBody
	payloadLen := len(opResp.Payload)
	if payloadLen > 0 {
		payload := make([]byte, payloadLen)
		copy(payload, opResp.Payload)
		bodyReader = io.NopCloser(bytes.NewReader(payload))
	}
	if !stop() {
		t.abortConn(pc)
		return nil, context.Cause(ctx)
	}
	_ = pc.c.SetDeadline(time.Time{})
	t.releaseConn(pc)

	return &http.Response{
		StatusCode:    status,
		Status:        httpStatusLine(status, ""),
		Proto:         "ZAP/1.0",
		ProtoMajor:    1,
		ProtoMinor:    0,
		Header:        hdr,
		Body:          bodyReader,
		ContentLength: int64(payloadLen),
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
			ctxErr := b.ctx.Err()
			ctxCause := context.Cause(b.ctx)
			if ctxErr == nil {
				if d, ok := b.ctx.Deadline(); ok && !time.Now().Before(d) {
					ctxErr = context.DeadlineExceeded
					ctxCause = context.DeadlineExceeded
				}
			}
			b.abortLocked()
			if ctxErr != nil {
				return 0, ctxCause
			}
			if isTimeoutErr(err) {
				return 0, &zapTimeoutError{err: fmt.Errorf("zap-native: stream read timeout: %w", err)}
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
			b.t.abortConn(b.pc)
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
		b.t.abortConn(b.pc)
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

var (
	canonHeaderZAPOp       = textproto.CanonicalMIMEHeaderKey(HeaderZAPOp)
	canonHeaderRLCharged   = textproto.CanonicalMIMEHeaderKey(gwedge.HeaderEdgeRateLimitCharged)
	canonHeaderBillDecided = textproto.CanonicalMIMEHeaderKey(gwedge.HeaderEdgeBillingDecided)
	canonHeaderOrg         = textproto.CanonicalMIMEHeaderKey(authz.HeaderOrg)
	canonHeaderUser        = textproto.CanonicalMIMEHeaderKey(authz.HeaderUser)
	canonHeaderUserAdmin   = textproto.CanonicalMIMEHeaderKey(authz.HeaderUserAdmin)
	canonHeaderUserPerms   = textproto.CanonicalMIMEHeaderKey(authz.HeaderUserPermissions)
)

func firstCanonicalHeader(h http.Header, key string) string {
	if vs := h[key]; len(vs) > 0 {
		return vs[0]
	}
	return ""
}

func httpRequestToNativeOp(req *http.Request, maxBody int64, seq *atomic.Uint64) (gwedge.OpRequest, error) {
	if maxBody <= 0 {
		maxBody = defaultMaxZapBodyBytes
	}
	var payload []byte
	if req.Body != nil && req.Body != http.NoBody {
		b, err := readBoundedBody(req.Body, req.ContentLength, maxBody, "zap-native")
		if err != nil {
			return gwedge.OpRequest{}, err
		}
		payload = b
	}

	opID := firstCanonicalHeader(req.Header, canonHeaderZAPOp)
	if opID == "" && req.URL != nil {
		method := req.Method
		if method == "" {
			method = http.MethodGet
		}
		opID = method + " " + req.URL.RequestURI()
	}

	var edgeFlags uint32
	if firstCanonicalHeader(req.Header, canonHeaderRLCharged) == "1" {
		edgeFlags |= gwedge.EdgeFlagRateLimitCharged
	}
	if firstCanonicalHeader(req.Header, canonHeaderBillDecided) == "1" {
		edgeFlags |= gwedge.EdgeFlagBillingDecided
	}
	if strings.Contains(firstCanonicalHeader(req.Header, "Accept"), "text/event-stream") || (req.URL != nil && strings.Contains(req.URL.RawQuery, "stream=true")) {
		edgeFlags |= gwedge.EdgeFlagStreaming
	}

	isAdmin := strings.EqualFold(firstCanonicalHeader(req.Header, canonHeaderUserAdmin), "true")
	var perms int64
	if ps := firstCanonicalHeader(req.Header, canonHeaderUserPerms); ps != "" {
		perms, _ = strconv.ParseInt(ps, 10, 64)
	}

	pairs := make([]gwedge.HeaderPair, 0, len(req.Header)+1)
	// Always preserve req.Host in binary Headers so virtual host routing
	// (factory.hanzo.ai, api.hanzo.ai, s3.hanzo.ai, mpc.hanzo.ai, etc.) arrives
	// intact over native binary ZAP (Go's net/http strips Host from req.Header).
	if req.Host != "" {
		pairs = append(pairs, gwedge.HeaderPair{Key: "Host", Value: req.Host})
	}
	for k, vals := range req.Header {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		// Identity and edge-decision headers travel in typed ZAP slots, not duplicated as strings.
		switch ck {
		case canonHeaderOrg, canonHeaderUser, canonHeaderUserAdmin, canonHeaderUserPerms,
			canonHeaderRLCharged, canonHeaderBillDecided, canonHeaderZAPOp:
			continue
		case "Host":
			if req.Host != "" {
				continue
			}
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
		TenantID:    firstCanonicalHeader(req.Header, canonHeaderOrg),
		UserID:      firstCanonicalHeader(req.Header, canonHeaderUser),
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
	if req == nil || len(req.Header) == 0 {
		return false
	}
	if u := req.Header["Upgrade"]; len(u) > 0 && u[0] != "" {
		return true
	}
	for _, v := range req.Header["Connection"] {
		if len(v) < 7 {
			continue
		}
		if v == "keep-alive" || v == "Keep-Alive" {
			continue
		}
		rem := v
		for len(rem) > 0 {
			var tok string
			if i := strings.IndexByte(rem, ','); i >= 0 {
				tok, rem = rem[:i], rem[i+1:]
			} else {
				tok, rem = rem, ""
			}
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}
