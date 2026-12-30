// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/valyala/fasthttp"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

const (
	// ZapStreamALPN is the ALPN protocol identifier negotiated on Pure-PQ mTLS
	// 1.3 ZAP connections carrying multiplexed HTTP-over-ZAP streams via
	// zap-proto.io/go/transport.
	ZapStreamALPN = "zap-stream/1"

	// zapStreamMethodHTTP is the RPC stream method ordinal carrying
	// zap-proto.io/http binary frames over ALPN "zap-stream/1".
	zapStreamMethodHTTP uint32 = 1

	// zapTCPBufBytes sizes SO_SNDBUF / SO_RCVBUF on striped ZAP lanes so
	// cluster-internal links reach line rate immediately.
	zapTCPBufBytes = 4 << 20
)

// zapStreamTransport dials internal Hanzo backends (e.g. hanzo-cloud:9653)
// unconditionally over Pure-PQ mTLS 1.3 (ML-KEM-1024 + FIPS 204 ML-DSA) using
// zap-proto.io/go/transport striped multiplexing on ALPN "zap-stream/1".
//
// Invariants:
//   - Pure-PQ TLS 1.3 (MLKEM1024 + ML-DSA) is unconditional: classical TLS,
//     hybrid X25519MLKEM768, non-ML-DSA certificates, and plaintext are all
//     rejected fail-closed.
//   - Singleflight dialing per backend addr bounds total TLS handshakes to the
//     stripe count (DefaultLanes = min(4, GOMAXPROCS)), never one per request.
//   - Zero mutex is ever held across network dial or RPC/stream I/O.
//   - If a Pure-PQ backend negotiates empty ALPN (legacy zaphttp.Server during
//     a rolling upgrade), the already-verified Pure-PQ *tls.Conn is handed to
//     pqZapTransport without wasting the handshake or weakening cryptography.
type zapStreamTransport struct {
	addr         string
	tlsConfig    *tls.Config
	cryptoPolicy zapCryptoPolicy
	lanes        int
	dialTimeout  time.Duration
	readTimeout  time.Duration
	probeTimeout time.Duration
	writeTimeout time.Duration
	maxBody      int64

	mu      sync.Mutex
	mux     *zapMuxGeneration
	legacy  *pqZapTransport
	dialing chan struct{}
}

func newZapStreamTransport(addr string, base *tls.Config, maxBody int64) *zapStreamTransport {
	return newZapStreamTransportWithPolicy(addr, base, maxBody, zapCryptoPolicy{})
}

func newZapStreamTransportWithPolicy(addr string, base *tls.Config, maxBody int64, pol zapCryptoPolicy) *zapStreamTransport {
	if maxBody <= 0 {
		maxBody = defaultMaxZapBodyBytes
	}
	return &zapStreamTransport{
		addr:         addr,
		tlsConfig:    zapTLSConfigForPolicy(base, pol),
		cryptoPolicy: pol,
		lanes:        zaptransport.DefaultLanes(),
		dialTimeout:  defaultZapDialTimeout,
		readTimeout:  defaultZapReadTimeout,
		probeTimeout: defaultZapProbeTimeout,
		writeTimeout: defaultZapWriteTimeout,
		maxBody:      maxBody,
	}
}

func (t *zapStreamTransport) purePQConfig(requireStreamALPN bool) *tls.Config {
	cfg := zapTLSConfigForPolicy(t.tlsConfig, t.cryptoPolicy)
	cfg.NextProtos = []string{ZapStreamALPN}
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		if host, _, err := net.SplitHostPort(t.addr); err == nil && host != "" {
			cfg.ServerName = host
		} else if host := strings.TrimSpace(t.addr); host != "" {
			cfg.ServerName = host
		}
	}
	if requireStreamALPN {
		prev := cfg.VerifyConnection
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if prev != nil {
				if err := prev(cs); err != nil {
					return err
				}
			}
			if cs.NegotiatedProtocol != ZapStreamALPN {
				return fmt.Errorf("zap-backend: negotiated ALPN %q, want %q", cs.NegotiatedProtocol, ZapStreamALPN)
			}
			return nil
		}
	}
	return cfg
}

// Count admitted requests through response body completion under t.mu.
// A stalled generation stops accepting work immediately, but live inference
// streams must be allowed to drain before closing all of its lanes.
type zapMuxGeneration struct {
	zaptransport.Conn
	reuseUntil time.Time
	users      int
}

// acquire returns either an active striped zaptransport.Conn (ALPN "zap-stream/1")
// or a legacy Pure-PQ zaphttp transport (empty ALPN). Concurrent cold-start
// callers singleflight on t.dialing so at most t.lanes TLS handshakes execute.
// No mutex is held across any network I/O.
func (t *zapStreamTransport) acquire(ctx context.Context) (*zapMuxGeneration, *pqZapTransport, error) {
	for {
		t.mu.Lock()
		if t.mux != nil && !t.mux.IsClosed() {
			c := t.mux
			if zapExpired(c.reuseUntil) {
				t.mux = nil
				idle := c.users == 0
				t.mu.Unlock()
				if idle {
					_ = c.Close()
				}
				continue
			}
			c.users++
			t.mu.Unlock()
			return c, nil, nil
		}
		if t.legacy != nil {
			leg := t.legacy
			t.mu.Unlock()
			return nil, leg, nil
		}
		if t.dialing != nil {
			wait := t.dialing
			t.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, nil, context.Cause(ctx)
			}
		}
		ch := make(chan struct{})
		t.dialing = ch
		t.mu.Unlock()

		until := zapReuseUntil(t.addr)
		muxConn, leg, err := t.dialFirstAndStripe(ctx, until)
		var active *zapMuxGeneration

		t.mu.Lock()
		if err == nil {
			if muxConn != nil {
				active = &zapMuxGeneration{Conn: muxConn, users: 1, reuseUntil: until}
				t.mux = active
			} else if leg != nil {
				t.legacy = leg
			}
		}
		t.dialing = nil
		close(ch)
		t.mu.Unlock()

		if err != nil {
			return nil, nil, err
		}
		return active, leg, nil
	}
}

func (t *zapStreamTransport) evictMux(c *zapMuxGeneration) {
	t.mu.Lock()
	idle := t.mux == c && c.users == 0
	if t.mux == c {
		t.mux = nil
	}
	t.mu.Unlock()
	if idle {
		_ = c.Close()
	}
}

func (t *zapStreamTransport) releaseMux(c *zapMuxGeneration) {
	t.mu.Lock()
	c.users--
	drained := t.mux != c && c.users == 0
	t.mu.Unlock()
	if drained {
		_ = c.Close()
	}
}

func (t *zapStreamTransport) CloseIdle() {
	t.mu.Lock()
	c := t.mux
	if c != nil && c.users != 0 {
		c = nil
	}
	t.mux = nil
	leg := t.legacy
	t.legacy = nil
	t.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
	if leg != nil {
		leg.CloseIdle()
	}
}

// TLS serializes record writes. Arm the deadline only after stream ALPN
// negotiation, leaving legacy socket deadlines and all readers untouched.
// OpenStream and CloseSend both write synchronously, outside pump.next.
type zapLaneSocket struct {
	retiring atomic.Bool
	net.Conn
	timeout time.Duration
}

// Striped Close is synchronous and walks every lane. Keep TLS close_notify
// for a responsive peer, but never spend a full data deadline per retired
// lane. Only an idle, drained or incompletely constructed mux is closed.
type zapMuxLane struct {
	zaptransport.Conn
	socket *zapLaneSocket
}

func (c *zapMuxLane) Close() error {
	c.socket.retiring.Store(true)
	return c.Conn.Close()
}

func (s *zapLaneSocket) Write(p []byte) (int, error) {
	timeout := s.timeout
	if s.retiring.Load() {
		timeout = 50 * time.Millisecond
	}
	if timeout <= 0 {
		return s.Conn.Write(p)
	}
	if err := s.Conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		_ = s.Conn.Close()
		return 0, err
	}
	n, err := s.Conn.Write(p)
	if err != nil {
		_ = s.Conn.Close()
	}
	return n, err
}

func tuneZapTCP(nc net.Conn) {
	tc, ok := nc.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetReadBuffer(zapTCPBufBytes)
	_ = tc.SetWriteBuffer(zapTCPBufBytes)
}

func (t *zapStreamTransport) dialPurePQStreamLane(ctx context.Context, cfg *tls.Config) (zaptransport.Conn, error) {
	raw, err := ingressfabric.DialTCP(ctx, t.dialTimeout, t.addr)
	if err != nil {
		return nil, err
	}
	tuneZapTCP(raw)
	lane := &zapLaneSocket{Conn: raw}
	tc := tls.Client(lane, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = tc.Close()
		return nil, err
	}
	st := tc.ConnectionState()
	if err := verifyZapTLSState(&st, t.cryptoPolicy); err != nil {
		_ = tc.Close()
		return nil, err
	}
	if st.NegotiatedProtocol != ZapStreamALPN {
		_ = tc.Close()
		return nil, fmt.Errorf("zap-backend: negotiated ALPN %q, want %q", st.NegotiatedProtocol, ZapStreamALPN)
	}
	lane.timeout = min(t.writeTimeout, 2*time.Second)
	return &zapMuxLane{Conn: zaptransport.NewConn(tc, nil), socket: lane}, nil
}

func (t *zapStreamTransport) dialFirstAndStripe(ctx context.Context, until time.Time) (zaptransport.Conn, *pqZapTransport, error) {
	if !until.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, until)
		defer cancel()
	}
	dialCtx := ctx
	var cancel context.CancelFunc
	if t.dialTimeout > 0 {
		dialCtx, cancel = context.WithTimeout(ctx, t.dialTimeout)
		defer cancel()
	}

	cfg := t.purePQConfig(false)
	raw0, err := ingressfabric.DialTCP(dialCtx, t.dialTimeout, t.addr)
	if err != nil {
		return nil, nil, fmt.Errorf("zap-backend: pure-pq dial %s: %w", t.addr, err)
	}
	tuneZapTCP(raw0)

	firstLane := &zapLaneSocket{Conn: raw0}
	tc0 := tls.Client(firstLane, cfg)
	if err := tc0.HandshakeContext(dialCtx); err != nil {
		_ = tc0.Close()
		return nil, nil, fmt.Errorf("zap-backend: pure-pq handshake %s: %w", t.addr, err)
	}
	st := tc0.ConnectionState()
	if err := verifyZapTLSState(&st, t.cryptoPolicy); err != nil {
		_ = tc0.Close()
		return nil, nil, fmt.Errorf("zap-backend: pure-pq verify %s: %w", t.addr, err)
	}

	switch st.NegotiatedProtocol {
	case ZapStreamALPN:
		firstLane.timeout = min(t.writeTimeout, 2*time.Second)
		lane0 := &zapMuxLane{Conn: zaptransport.NewConn(tc0, nil), socket: firstLane}
		n := t.lanes
		if n <= 1 {
			return lane0, nil, nil
		}
		conns := make([]zaptransport.Conn, n)
		conns[0] = lane0
		errs := make([]error, n)
		strictCfg := t.purePQConfig(true)
		var wg sync.WaitGroup
		for i := 1; i < n; i++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				conns[idx], errs[idx] = t.dialPurePQStreamLane(dialCtx, strictCfg)
			}(i)
		}
		wg.Wait()
		for i := 1; i < n; i++ {
			if errs[i] != nil {
				for _, c := range conns {
					if c != nil {
						_ = c.Close()
					}
				}
				return nil, nil, fmt.Errorf("zap-backend: pure-pq stripe lane %d %s: %w", i, t.addr, errs[i])
			}
		}
		return zaptransport.NewStripedConn(conns...), nil, nil

	case "":
		// Rolling-upgrade compatibility: backend verified 100% Pure-PQ
		// (MLKEM1024 + ML-DSA) but did not advertise zap-stream/1 yet.
		// Reuse tc0 directly inside pqZapTransport without wasting a handshake.
		leg := newPQZapTransportWithPolicy(t.addr, t.tlsConfig, t.maxBody, t.cryptoPolicy)
		leg.dialTimeout = t.dialTimeout
		leg.readTimeout = t.readTimeout
		leg.writeTimeout = t.writeTimeout
		leg.releaseConn(&pqPooledConn{
			reuseUntil: until,
			c:          tc0,
			br:         bufio.NewReaderSize(tc0, zapConnReadBufSize),
		})
		return nil, leg, nil

	default:
		_ = tc0.Close()
		return nil, nil, fmt.Errorf("zap-backend: unexpected ALPN %q from %s (want %q)", st.NegotiatedProtocol, t.addr, ZapStreamALPN)
	}
}

// Limit the full exchange for cheap probes only. Inference and SSE keep their
// existing first-token and inter-frame budgets.
func zapShortProbe(req *http.Request) bool {
	if (req.Method != http.MethodGet && req.Method != http.MethodHead) || (req.Body != nil && req.Body != http.NoBody) {
		return false
	}
	switch req.URL.Path {
	case "/readyz", "/livez", "/health", "/healthz", "/v1/health", "/v1/version",
		"/.well-known/jwks.json", "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server",
		"/v1/iam/.well-known/jwks", "/v1/iam/.well-known/jwks.json", "/v1/iam/.well-known/openid-configuration":
		return true
	}
	return false
}

// RoundTrip executes req over Pure-PQ mTLS 1.3 ZAP.
//
// Connection acquisition happens BEFORE draining req.Body so that dial or
// handshake failures never trigger httptrace WroteHeaders/WroteRequest and
// leave POST bodies intact for retry middleware.
func (t *zapStreamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return zapProbeRoundTrip(req, t.probeTimeout, t.roundTrip)
}

const defaultZapProbeTimeout = 2 * time.Second

// Ownership of the probe budget follows the response. A deferred cancel in
// RoundTrip would abort a valid chunked response on return. Keep each concrete
// body's stop/release hook so that EOF or Close retires the timer promptly.
func zapProbeRoundTrip(req *http.Request, budget time.Duration, dispatch func(context.Context, *http.Request) (*http.Response, error)) (*http.Response, error) {
	ctx := req.Context()
	if budget <= 0 || !zapShortProbe(req) {
		return dispatch(ctx, req)
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	resp, err := dispatch(ctx, req)
	if err != nil || resp == nil {
		cancel()
		return resp, err
	}
	ownStop := func(stop func() bool) func() bool {
		return func() bool {
			stopped := stop()
			cancel()
			return stopped
		}
	}
	switch body := resp.Body.(type) {
	case *zapMuxStreamBody:
		release := body.pump.release
		body.pump.release = func() { defer cancel(); release() }
	case *pqZapStreamBody:
		body.stop = ownStop(body.stop)
	case *pqNativeStreamBody:
		body.stop = ownStop(body.stop)
	default:
		cancel()
	}
	return resp, nil
}

func (t *zapStreamTransport) roundTrip(ctx context.Context, req *http.Request) (*http.Response, error) {
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}
	muxConn, leg, err := t.acquire(ctx)
	if err != nil {
		return nil, err
	}
	if leg != nil {
		return leg.DoStream(ctx, req, nil)
	}
	freq := fasthttp.AcquireRequest()
	if err := httpToFastRequest(req, freq, t.maxBody); err != nil {
		t.releaseMux(muxConn)
		fasthttp.ReleaseRequest(freq)
		if trace := httptrace.ContextClientTrace(ctx); trace != nil && trace.WroteRequest != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
		}
		return nil, err
	}
	// A slow upload can outlast preStop. Re-select only before OpenStream,
	// passing the buffered request once, never retrying a dispatched frame.
	if zapExpired(muxConn.reuseUntil) {
		t.releaseMux(muxConn)
		muxConn, leg, err = t.acquire(ctx)
		if err != nil {
			fasthttp.ReleaseRequest(freq)
			if trace := httptrace.ContextClientTrace(ctx); trace != nil && trace.WroteRequest != nil {
				trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
			}
			return nil, err
		}
		if leg != nil {
			defer fasthttp.ReleaseRequest(freq)
			return leg.DoStream(ctx, req, freq)
		}
	}
	resp, err := t.doMux(ctx, muxConn, req, freq)
	if resp != nil {
		if body, ok := resp.Body.(*zapMuxStreamBody); ok {
			body.pump.release = func() {
				if errors.Is(ctx.Err(), context.DeadlineExceeded) {
					t.evictMux(muxConn)
				}
				t.releaseMux(muxConn)
			}
			return resp, err
		}
	}
	t.releaseMux(muxConn)
	return resp, err
}

// zapReqBufPool recycles request wire frame buffers across doMux calls.
// OpenStream writes the init payload synchronously before returning, so buffers
// can be safely recycled immediately after OpenStream returns.
var zapReqBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 2048)
		return &b
	},
}

const maxPooledZapReqBuf = 256 << 10

func (t *zapStreamTransport) doMux(ctx context.Context, conn *zapMuxGeneration, req *http.Request, freq *fasthttp.Request) (*http.Response, error) {
	trace := httptrace.ContextClientTrace(ctx)

	bufp := zapReqBufPool.Get().(*[]byte)
	reqFrame, err := zaphttp.AppendRequest((*bufp)[:0], freq)
	fasthttp.ReleaseRequest(freq)
	putReqBuf := func() {
		if cap(reqFrame) <= maxPooledZapReqBuf {
			*bufp = reqFrame[:0]
			zapReqBufPool.Put(bufp)
		}
	}
	if err != nil {
		putReqBuf()
		if trace != nil && trace.WroteRequest != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
		}
		return nil, fmt.Errorf("zap-backend: marshal request: %w", err)
	}
	if len(reqFrame) == 0 || uint64(len(reqFrame)) > zaphttp.MaxFrameSize {
		n := len(reqFrame)
		putReqBuf()
		err := fmt.Errorf("zap-backend: invalid request frame size %d", n)
		if trace != nil && trace.WroteRequest != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
		}
		return nil, err
	}

	if ctx.Err() != nil {
		putReqBuf()
		return nil, context.Cause(ctx)
	}
	stream, err := conn.OpenStream(zapStreamMethodHTTP, reqFrame)
	putReqBuf()
	if trace != nil {
		if err == nil && trace.WroteHeaders != nil {
			trace.WroteHeaders()
		}
		if trace.WroteRequest != nil {
			trace.WroteRequest(httptrace.WroteRequestInfo{Err: err})
		}
	}
	if err != nil {
		t.evictMux(conn)
		return nil, fmt.Errorf("zap-backend: open stream: %w", err)
	}

	pump := newStreamPump(stream)
	// CloseSend is a half-close. A lost peer can otherwise strand Recv on
	// this cached connection even after the client has closed the body.
	pump.onAbort = func() {
		if stream.Context().Err() == nil {
			guard := time.AfterFunc(t.readTimeout, func() {
				if stream.Context().Err() == nil {
					t.evictMux(conn)
				}
			})
			context.AfterFunc(stream.Context(), func() { guard.Stop() })
		}
	}
	first, err := pump.next(ctx, t.readTimeout)
	if err != nil {
		pump.cancel()
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.evictMux(conn)
		}
		if ctx.Err() != nil {
			return nil, context.Cause(ctx)
		}
		return nil, fmt.Errorf("zap-backend: read response: %w", err)
	}

	ft, err := zaphttp.FrameTypeOf(first)
	if err != nil {
		pump.cancel()
		return nil, fmt.Errorf("zap-backend: inspect response frame: %w", err)
	}

	fresp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(fresp)

	if ft == zaphttp.FrameResponseHead {
		if err := zaphttp.UnmarshalResponseHead(first, fresp); err != nil {
			pump.cancel()
			return nil, fmt.Errorf("zap-backend: unmarshal response head: %w", err)
		}
		resp := fastToHTTPResponseHead(fresp, req)
		resp.ContentLength = -1
		resp.Body = &zapMuxStreamBody{
			pump:        pump,
			ctx:         ctx,
			readTimeout: t.readTimeout,
		}
		return resp, nil
	}

	if err := zaphttp.UnmarshalResponse(first, fresp); err != nil {
		pump.cancel()
		return nil, fmt.Errorf("zap-backend: unmarshal response: %w", err)
	}
	resp := fastToHTTPResponse(fresp, req)
	// Signal completion and let pump drain trailing EOF so muxConn deletes
	// this stream entry cleanly without leaking map slots.
	pump.releaseTimer()
	pump.cancel()
	return resp, nil
}

type streamRecvResult struct {
	data []byte
	err  error
}

// zapTimerPool recycles stopped timers across stream reads so streaming chunks
// never allocate a new time.Timer per frame.
var zapTimerPool sync.Pool

func acquireZapTimer(d time.Duration) *time.Timer {
	if v := zapTimerPool.Get(); v != nil {
		t := v.(*time.Timer)
		t.Reset(d)
		return t
	}
	return time.NewTimer(d)
}

func releaseZapTimer(t *time.Timer) {
	if t == nil {
		return
	}
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	zapTimerPool.Put(t)
}

// streamPump adapts blocking zaptransport.Stream.Recv onto a channel so callers
// can select on ctx.Done(), Close(), and read deadlines without ever blocking
// indefinitely or tearing down the shared striped muxConn.
type streamPump struct {
	stream    zaptransport.Stream
	ch        chan streamRecvResult
	abort     chan struct{}
	abortOnce sync.Once
	release   func()
	onAbort   func()
	timer     *time.Timer
}

func newStreamPump(s zaptransport.Stream) *streamPump {
	p := &streamPump{
		stream: s,
		ch:     make(chan streamRecvResult, 8),
		abort:  make(chan struct{}),
	}
	go p.run()
	return p
}

func (p *streamPump) run() {
	defer close(p.ch)
	for {
		b, err := p.stream.Recv()
		if err != nil {
			select {
			case p.ch <- streamRecvResult{err: err}:
			case <-p.abort:
			}
			return
		}
		select {
		case p.ch <- streamRecvResult{data: b}:
		case <-p.abort:
			for {
				if _, derr := p.stream.Recv(); derr != nil {
					return
				}
			}
		}
	}
}

func (p *streamPump) cancel() {
	p.abortOnce.Do(func() {
		close(p.abort)
		_ = p.stream.CloseSend()
		if p.onAbort != nil {
			p.onAbort()
		}
		if p.release != nil {
			p.release()
		}
	})
}

func (p *streamPump) stopTimer() {
	if p.timer == nil {
		return
	}
	if !p.timer.Stop() {
		select {
		case <-p.timer.C:
		default:
		}
	}
}

func (p *streamPump) releaseTimer() {
	if p.timer != nil {
		releaseZapTimer(p.timer)
		p.timer = nil
	}
}

func (p *streamPump) next(ctx context.Context, readTimeout time.Duration) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, context.Cause(ctx)
	}
	// Fast path: avoid arming/disarming the read timer when a chunk is already buffered.
	select {
	case res, ok := <-p.ch:
		if !ok {
			p.releaseTimer()
			return nil, io.EOF
		}
		if res.err != nil {
			p.releaseTimer()
		}
		return res.data, res.err
	case <-p.abort:
		p.releaseTimer()
		if err := ctx.Err(); err != nil {
			return nil, context.Cause(ctx)
		}
		return nil, io.ErrClosedPipe
	default:
	}

	var timerCh <-chan time.Time
	if readTimeout > 0 {
		if p.timer == nil {
			p.timer = acquireZapTimer(readTimeout)
		} else {
			p.timer.Reset(readTimeout)
		}
		timerCh = p.timer.C
		defer p.stopTimer()
	}
	select {
	case res, ok := <-p.ch:
		if !ok {
			return nil, io.EOF
		}
		return res.data, res.err
	case <-p.abort:
		if err := ctx.Err(); err != nil {
			return nil, context.Cause(ctx)
		}
		return nil, io.ErrClosedPipe
	case <-ctx.Done():
		p.cancel()
		return nil, context.Cause(ctx)
	case <-timerCh:
		p.cancel()
		return nil, fmt.Errorf("zap-backend: stream read timeout after %s", readTimeout)
	}
}

type zapMuxBodyMode uint8

const (
	zapMuxBodyUnknown zapMuxBodyMode = iota
	zapMuxBodyFramed                 // zaphttp.FrameData + zaphttp.FrameEnd (e.g. cloud, git)
	zapMuxBodyRaw                    // raw chunk payloads until stream EOF (e.g. zen, egress)
)

// isValidFrameEnd validates a ZAP FrameEnd envelope (header + length match) so
// raw binary payloads that happen to start with ZAP magic are not misclassified.
func isValidFrameEnd(frame []byte) bool {
	// ZAP header (16 bytes) + chunk slot (8 bytes) = 24 bytes minimum.
	if len(frame) < 24 {
		return false
	}
	if binary.LittleEndian.Uint16(frame[4:6]) != 1 {
		return false
	}
	return int(binary.LittleEndian.Uint32(frame[12:16])) == len(frame)
}

// zapMuxStreamBody streams response body chunks off a multiplexed
// zap-proto.io/go/transport Stream incrementally with zero buffering-until-EOF,
// genuine backpressure, immediate ctx/Close cancellation, and clean termination
// that keeps the underlying striped Pure-PQ muxConn alive.
//
// Supports both ALPN "zap-stream/1" body wire conventions transparently:
//   - Framed mode (cloud, git): zaphttp.FrameData chunks terminated by zaphttp.FrameEnd.
//   - Raw mode (zen, egress): raw body chunks terminated by stream EOF.
type zapMuxStreamBody struct {
	pump        *streamPump
	ctx         context.Context
	readTimeout time.Duration

	mode    zapMuxBodyMode
	pending []byte
	eof     bool
}

func (b *zapMuxStreamBody) emit(p, chunk []byte) int {
	n := copy(p, chunk)
	if n < len(chunk) {
		b.pending = append(b.pending[:0], chunk[n:]...)
	}
	return n
}

func (b *zapMuxStreamBody) Read(p []byte) (int, error) {
	if len(b.pending) > 0 {
		n := copy(p, b.pending)
		b.pending = b.pending[n:]
		return n, nil
	}
	if b.eof {
		return 0, io.EOF
	}
	for {
		frame, err := b.pump.next(b.ctx, b.readTimeout)
		if err != nil {
			b.eof = true
			b.pump.releaseTimer()
			b.pump.cancel()
			if errors.Is(err, io.EOF) {
				if b.mode == zapMuxBodyFramed {
					// Framed peer closed stream without sending FrameEnd.
					return 0, io.ErrUnexpectedEOF
				}
				// Raw-chunk peer (or empty raw stream) completed cleanly at EOF.
				return 0, io.EOF
			}
			return 0, err
		}

		if b.mode == zapMuxBodyRaw {
			if len(frame) == 0 {
				continue
			}
			return b.emit(p, frame), nil
		}

		ft, ferr := zaphttp.FrameTypeOf(frame)
		if b.mode == zapMuxBodyUnknown {
			if ferr == nil && ft == zaphttp.FrameData {
				if chunk, cerr := zaphttp.DataChunkOf(frame); cerr == nil {
					b.mode = zapMuxBodyFramed
					if len(chunk) == 0 {
						continue
					}
					return b.emit(p, chunk), nil
				}
			} else if ferr == nil && ft == zaphttp.FrameEnd && isValidFrameEnd(frame) {
				b.mode = zapMuxBodyFramed
				b.eof = true
				b.pump.cancel()
				return 0, io.EOF
			}
			if len(frame) == 0 {
				continue
			}
			b.mode = zapMuxBodyRaw
			return b.emit(p, frame), nil
		}

		// b.mode == zapMuxBodyFramed
		if ferr != nil {
			b.eof = true
			b.pump.cancel()
			return 0, fmt.Errorf("zap-backend: inspect stream frame: %w", ferr)
		}
		switch ft {
		case zaphttp.FrameData:
			chunk, err := zaphttp.DataChunkOf(frame)
			if err != nil {
				b.eof = true
				b.pump.cancel()
				return 0, err
			}
			if len(chunk) == 0 {
				continue
			}
			return b.emit(p, chunk), nil
		case zaphttp.FrameEnd:
			b.eof = true
			b.pump.cancel()
			return 0, io.EOF
		default:
			b.eof = true
			b.pump.cancel()
			return 0, fmt.Errorf("zap-backend: unexpected frame %#x mid-stream", ft)
		}
	}
}

func (b *zapMuxStreamBody) Close() error {
	b.pump.cancel()
	return nil
}
