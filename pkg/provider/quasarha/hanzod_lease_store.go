package quasarha

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	hakine "hanzo.ai/ha/kine"
	"hanzo.ai/ha/lease"
)

// Native hanzod Pure-PQ binary ZAP wire constants (1-to-1 with daemon/src/ha/quasar_zap.rs).
const (
	zapOpLeaseGet     uint16 = 0x40
	zapOpLeaseGetResp uint16 = 0x41

	zapLeaseErrOK          uint8 = 0
	zapLeaseErrUnavailable uint8 = 4

	zapWireVersion2      uint16 = 2
	zapHeaderSize               = 16
	zapMaxNodeIDLen             = 60
	zapCorrelatedHdrSize        = 8
	zapReqFlagReq        uint32 = 1
	zapReqFlagResp       uint32 = 2
	zapMaxFrameSize             = 4 * 1024 * 1024

	// Bound per-endpoint Pure-PQ ZAP lease RPCs below the 2s QuasarHA poll
	// interval so a single stalled node fails over to a healthy peer within
	// the same poll cycle without dropping active TCP writer sessions.
	defaultZAPLeaseTimeout = 1200 * time.Millisecond
	defaultZAPLeasePort    = "9999"
)

// hanzodLeaseStore implements read-only lease.Store directly over hanzod's
// native Pure-PQ mTLS 1.3 binary ZAP port (:9999, opcode 0x40->0x41) with
// zero HTTP, zero JSON RPC framing, and zero :2379 access.
type hanzodLeaseStore struct {
	endpoints []string
	nodeID    string
	tlsCfg    *tls.Config
	timeout   time.Duration

	mu     sync.Mutex
	idx    int
	corrID atomic.Uint32

	connMu   sync.Mutex
	conn     net.Conn
	connBr   *bufio.Reader
	connAddr string
	wbuf     []byte
	rbuf     []byte
}

var _ lease.Store = (*hanzodLeaseStore)(nil)

func normalizeZAPLeaseEndpoint(raw string) string {
	ep := strings.TrimSpace(raw)
	if ep == "" {
		return ""
	}
	for _, pfx := range []string{"zap+purepq://", "zap+pq://", "zap://", "https://", "http://"} {
		if strings.HasPrefix(strings.ToLower(ep), pfx) {
			ep = ep[len(pfx):]
			break
		}
	}
	if i := strings.IndexByte(ep, '/'); i >= 0 {
		ep = ep[:i]
	}
	ep = strings.TrimSpace(ep)
	if ep == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(ep)
	if err != nil {
		return net.JoinHostPort(ep, defaultZAPLeasePort)
	}
	if port == "" {
		port = defaultZAPLeasePort
	}
	return net.JoinHostPort(host, port)
}

func prioritizeLocalZAPLeaseEndpoints(eps []string, localNode string) []string {
	node := strings.ToLower(strings.TrimSpace(localNode))
	if node == "" || len(eps) <= 1 {
		return eps
	}
	if i := strings.IndexByte(node, '.'); i > 0 {
		node = node[:i]
	}
	matchIdx := -1
	for i, ep := range eps {
		host, _, err := net.SplitHostPort(ep)
		if err != nil {
			host = ep
		}
		h := strings.ToLower(strings.TrimSpace(host))
		if h == node || strings.HasPrefix(h, node+".") {
			matchIdx = i
			break
		}
	}
	if matchIdx <= 0 {
		return eps
	}
	out := make([]string, 0, len(eps))
	out = append(out, eps[matchIdx])
	out = append(out, eps[:matchIdx]...)
	out = append(out, eps[matchIdx+1:]...)
	return out
}

func newHanzodLeaseStore(endpoints []string, tlsCfg *tls.Config, _ string, requirePQ, purePQ bool) (*hanzodLeaseStore, error) {
	eps := make([]string, 0, len(endpoints))
	for _, raw := range endpoints {
		if ep := normalizeZAPLeaseEndpoint(raw); ep != "" {
			eps = append(eps, ep)
		}
	}
	if len(eps) == 0 {
		return nil, errors.New("quasarha: leaseEndpoints requires at least one endpoint")
	}
	if tlsCfg == nil {
		return nil, hakine.ErrPQConfigRequired
	}
	var resolvedTLS *tls.Config
	if purePQ || requirePQ {
		resolvedTLS = hakine.PurePQTLSConfig(tlsCfg)
	} else {
		resolvedTLS = hakine.PurePQTLSConfig(tlsCfg)
	}
	host, _ := os.Hostname()
	localHint := strings.TrimSpace(os.Getenv("NODE_NAME"))
	if localHint == "" {
		localHint = strings.TrimSpace(host)
	}
	eps = prioritizeLocalZAPLeaseEndpoints(eps, localHint)
	nodeID := "ingress-quasarha"
	if strings.TrimSpace(host) != "" {
		nodeID = "ingress-" + strings.TrimSpace(host)
	}
	return &hanzodLeaseStore{
		endpoints: eps,
		nodeID:    nodeID,
		tlsCfg:    resolvedTLS,
		timeout:   defaultZAPLeaseTimeout,
	}, nil
}

func (s *hanzodLeaseStore) advance() {
	s.mu.Lock()
	s.idx = (s.idx + 1) % len(s.endpoints)
	s.mu.Unlock()
}

type zapLeaseWireResp struct {
	OK      bool
	Exists  bool
	ErrCode uint8
	ModRev  int64
	Value   []byte
	Err     string
}

func (s *hanzodLeaseStore) Get(ctx context.Context, key string) (lease.Record, error) {
	n := len(s.endpoints)
	start := 0
	if n > 1 {
		s.mu.Lock()
		start = s.idx % n
		s.mu.Unlock()
	}
	var lastErr error
	for i := 0; i < n; i++ {
		addr := s.endpoints[(start+i)%n]
		if ctx.Err() != nil {
			return lease.Record{}, ctx.Err()
		}
		rec, unavailable, errMsg, err := s.doSingleGet(ctx, addr, key)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", addr, err)
			if n > 1 {
				s.advance()
			}
			continue
		}
		if unavailable {
			lastErr = fmt.Errorf("%s: unavailable: %s", addr, errMsg)
			if n > 1 {
				s.advance()
			}
			continue
		}
		return rec, nil
	}
	if lastErr == nil {
		lastErr = lease.ErrQuorumLost
	}
	return lease.Record{}, fmt.Errorf("%w: %v", lease.ErrQuorumLost, lastErr)
}

func (s *hanzodLeaseStore) closeConnLocked() {
	if s.conn != nil {
		_ = s.conn.Close()
		s.conn = nil
		s.connBr = nil
		s.connAddr = ""
	}
}

func (s *hanzodLeaseStore) Close() error {
	s.connMu.Lock()
	s.closeConnLocked()
	s.connMu.Unlock()
	return nil
}

func (s *hanzodLeaseStore) dialConnLocked(ctx context.Context, addr string) (net.Conn, *bufio.Reader, error) {
	deadline := time.Now().Add(s.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: s.timeout, KeepAlive: 30 * time.Second},
		Config:    s.tlsCfg.Clone(),
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("dial Pure-PQ ZAP: %w", err)
	}
	if tc, ok := conn.(*tls.Conn); ok {
		if nc, ok := tc.NetConn().(*net.TCPConn); ok {
			_ = nc.SetNoDelay(true)
		}
	}
	br := bufio.NewReaderSize(conn, 4096)
	_ = conn.SetDeadline(deadline)
	hs := encodeZAPNodeIDHandshake(s.nodeID)
	s.wbuf = appendLEFrame(s.wbuf[:0], hs)
	if _, err := conn.Write(s.wbuf); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("write ZAP handshake: %w", err)
	}
	var peerHS []byte
	peerHS, s.rbuf, err = readLEFrameInto(br, s.rbuf)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("read ZAP handshake: %w", err)
	}
	if _, ok := decodeZAPNodeIDHandshake(peerHS); !ok {
		_ = conn.Close()
		return nil, nil, errors.New("invalid ZAP peer handshake")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, nil
}

func (s *hanzodLeaseStore) exchangeGetLocked(ctx context.Context, conn net.Conn, br *bufio.Reader, key string) (lease.Record, bool, string, error) {
	deadline := time.Now().Add(s.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	corrID := s.corrID.Add(1)
	// Coalesce [4B frameLen][8B corr+flag][16B ZAP hdr][8B root][2B keyLen][key]
	// into a single TLS 1.3 record write with zero intermediate allocations.
	payLen := 2 + len(key)
	zapTotal := zapHeaderSize + 8 + payLen
	frameLen := zapCorrelatedHdrSize + zapTotal
	totalLen := 4 + frameLen
	if cap(s.wbuf) < totalLen {
		s.wbuf = make([]byte, totalLen)
	} else {
		s.wbuf = s.wbuf[:totalLen]
	}
	buf := s.wbuf
	binary.LittleEndian.PutUint32(buf[0:4], uint32(frameLen))
	binary.LittleEndian.PutUint32(buf[4:8], corrID)
	binary.LittleEndian.PutUint32(buf[8:12], zapReqFlagReq)
	// ZAP header at offset 12..28
	buf[12], buf[13], buf[14], buf[15] = 'Z', 'A', 'P', 0
	binary.LittleEndian.PutUint16(buf[16:18], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[18:20], zapOpLeaseGet<<8)
	binary.LittleEndian.PutUint32(buf[20:24], zapHeaderSize)
	binary.LittleEndian.PutUint32(buf[24:28], uint32(zapTotal))
	// ZAP root at offset 28..36
	binary.LittleEndian.PutUint32(buf[28:32], 8)
	binary.LittleEndian.PutUint32(buf[32:36], uint32(payLen))
	// Lease get payload at offset 36..
	binary.LittleEndian.PutUint16(buf[36:38], uint16(len(key)))
	copy(buf[38:], key)

	if _, err := conn.Write(buf); err != nil {
		return lease.Record{}, false, "", fmt.Errorf("write ZAP lease get: %w", err)
	}
	for {
		var raw []byte
		var err error
		raw, s.rbuf, err = readLEFrameInto(br, s.rbuf)
		if err != nil {
			return lease.Record{}, false, "", fmt.Errorf("read ZAP lease resp: %w", err)
		}
		gotCorr, flag, inner, ok := unwrapZAPCorrelated(raw)
		if !ok || flag != zapReqFlagResp || gotCorr != corrID {
			continue
		}
		op, rpay, ok := decodeZAPRaw(inner)
		if !ok {
			return lease.Record{}, false, "", errors.New("malformed ZAP frame")
		}
		if op != zapOpLeaseGetResp {
			return lease.Record{}, false, "", fmt.Errorf("unexpected ZAP resp op 0x%x (want 0x%x)", op, zapOpLeaseGetResp)
		}
		parsed, ok := decodeZAPLeaseRespNoCopy(rpay)
		if !ok {
			return lease.Record{}, false, "", errors.New("malformed binary lease resp")
		}
		if !parsed.OK && parsed.ErrCode == zapLeaseErrUnavailable {
			return lease.Record{}, true, parsed.Err, nil
		}
		if !parsed.OK {
			return lease.Record{}, false, "", fmt.Errorf("quasarha: zap lease get %s failed (code=%d): %s", key, parsed.ErrCode, parsed.Err)
		}
		if !parsed.Exists || len(parsed.Value) == 0 {
			return lease.Record{Exists: false, ModRev: parsed.ModRev}, false, "", nil
		}
		var wl lease.WriterLease
		if err := json.Unmarshal(parsed.Value, &wl); err != nil {
			return lease.Record{}, false, "", fmt.Errorf("quasarha: decode lease %s: %w", key, err)
		}
		return lease.Record{Lease: wl, ModRev: parsed.ModRev, Exists: true}, false, "", nil
	}
}

func (s *hanzodLeaseStore) doSingleGet(ctx context.Context, addr, key string) (lease.Record, bool, string, error) {
	s.connMu.Lock()
	defer s.connMu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		reused := false
		if s.conn == nil || s.connAddr != addr {
			s.closeConnLocked()
			conn, br, err := s.dialConnLocked(ctx, addr)
			if err != nil {
				return lease.Record{}, false, "", err
			}
			s.conn = conn
			s.connBr = br
			s.connAddr = addr
		} else {
			reused = true
		}
		rec, unavail, errMsg, err := s.exchangeGetLocked(ctx, s.conn, s.connBr, key)
		if err == nil {
			return rec, unavail, errMsg, nil
		}
		s.closeConnLocked()
		if !reused || ctx.Err() != nil {
			return lease.Record{}, false, "", err
		}
	}
	return lease.Record{}, false, "", errors.New("zap lease get failed after reconnect")
}

func (s *hanzodLeaseStore) Create(context.Context, string, lease.WriterLease) (bool, lease.Record, error) {
	return false, lease.Record{}, errors.New("quasarha: hanzodLeaseStore is read-only")
}

func (s *hanzodLeaseStore) CompareAndSwap(context.Context, string, int64, lease.WriterLease) (bool, lease.Record, error) {
	return false, lease.Record{}, errors.New("quasarha: hanzodLeaseStore is read-only")
}

func encodeZAPLeaseGetReq(key string) []byte {
	out := make([]byte, 2+len(key))
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(key)))
	copy(out[2:], key)
	return out
}

func decodeZAPLeaseResp(raw []byte) (zapLeaseWireResp, bool) {
	resp, ok := decodeZAPLeaseRespNoCopy(raw)
	if !ok {
		return zapLeaseWireResp{}, false
	}
	if len(resp.Value) > 0 {
		val := make([]byte, len(resp.Value))
		copy(val, resp.Value)
		resp.Value = val
	}
	return resp, true
}

func decodeZAPLeaseRespNoCopy(raw []byte) (zapLeaseWireResp, bool) {
	if len(raw) < 15 {
		return zapLeaseWireResp{}, false
	}
	okVal := raw[0] != 0
	exists := raw[1] != 0
	errCode := raw[2]
	modRev := int64(binary.LittleEndian.Uint64(raw[3:11]))
	vlen := int(binary.LittleEndian.Uint32(raw[11:15]))
	pos := 15
	if vlen < 0 || len(raw) < pos+vlen+2 {
		return zapLeaseWireResp{}, false
	}
	val := raw[pos : pos+vlen]
	pos += vlen
	elen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if len(raw) < pos+elen {
		return zapLeaseWireResp{}, false
	}
	var errStr string
	if elen > 0 {
		errStr = string(raw[pos : pos+elen])
	}
	return zapLeaseWireResp{
		OK:      okVal,
		Exists:  exists,
		ErrCode: errCode,
		ModRev:  modRev,
		Value:   val,
		Err:     errStr,
	}, true
}

func appendLEFrame(dst, frame []byte) []byte {
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(frame)))
	return append(dst, frame...)
}

func writeLEFrame(w io.Writer, frame []byte) error {
	var stack [512]byte
	if len(frame)+4 <= len(stack) {
		binary.LittleEndian.PutUint32(stack[0:4], uint32(len(frame)))
		copy(stack[4:], frame)
		_, err := w.Write(stack[:4+len(frame)])
		return err
	}
	buf := make([]byte, 4+len(frame))
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(frame)))
	copy(buf[4:], frame)
	_, err := w.Write(buf)
	return err
}

func readLEFrameInto(r *bufio.Reader, buf []byte) ([]byte, []byte, error) {
	hdr, err := r.Peek(4)
	if err != nil {
		return nil, buf, err
	}
	n := binary.LittleEndian.Uint32(hdr)
	if _, err := r.Discard(4); err != nil {
		return nil, buf, err
	}
	if n == 0 || int(n) > zapMaxFrameSize {
		return nil, buf, fmt.Errorf("invalid ZAP frame length %d", n)
	}
	if uint32(cap(buf)) < n {
		buf = make([]byte, n)
	} else {
		buf = buf[:n]
	}
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, buf, err
	}
	return buf, buf, nil
}

func readLEFrame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.LittleEndian.Uint32(hdr[:])
	if n == 0 || int(n) > zapMaxFrameSize {
		return nil, fmt.Errorf("invalid ZAP frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func encodeZAPNodeIDHandshake(nodeID string) []byte {
	n := len(nodeID)
	if n > zapMaxNodeIDLen {
		n = zapMaxNodeIDLen
	}
	buf := make([]byte, zapHeaderSize+64)
	copy(buf[0:4], "ZAP\x00")
	binary.LittleEndian.PutUint16(buf[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[6:8], 0)
	binary.LittleEndian.PutUint32(buf[8:12], zapHeaderSize)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(buf)))
	copy(buf[zapHeaderSize:zapHeaderSize+n], nodeID[:n])
	binary.LittleEndian.PutUint32(buf[zapHeaderSize+zapMaxNodeIDLen:zapHeaderSize+64], uint32(n))
	return buf
}

func decodeZAPNodeIDHandshake(raw []byte) (string, bool) {
	if len(raw) < zapHeaderSize+64 || string(raw[0:4]) != "ZAP\x00" {
		return "", false
	}
	ver := binary.LittleEndian.Uint16(raw[4:6])
	if ver != 1 && ver != zapWireVersion2 {
		return "", false
	}
	rootOff := int(binary.LittleEndian.Uint32(raw[8:12]))
	totalSz := int(binary.LittleEndian.Uint32(raw[12:16]))
	if totalSz < zapHeaderSize || totalSz > len(raw) || rootOff+64 > totalSz {
		return "", false
	}
	idLen := int(binary.LittleEndian.Uint32(raw[rootOff+zapMaxNodeIDLen : rootOff+64]))
	if idLen == 0 || idLen > zapMaxNodeIDLen {
		return "", false
	}
	return string(raw[rootOff : rootOff+idLen]), true
}

func encodeZAPRaw(op uint16, payload []byte) []byte {
	total := zapHeaderSize + 8 + len(payload)
	buf := make([]byte, total)
	copy(buf[0:4], "ZAP\x00")
	binary.LittleEndian.PutUint16(buf[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[6:8], op<<8)
	binary.LittleEndian.PutUint32(buf[8:12], zapHeaderSize)
	binary.LittleEndian.PutUint32(buf[12:16], uint32(total))
	if len(payload) > 0 {
		binary.LittleEndian.PutUint32(buf[zapHeaderSize:zapHeaderSize+4], 8)
		binary.LittleEndian.PutUint32(buf[zapHeaderSize+4:zapHeaderSize+8], uint32(len(payload)))
		copy(buf[zapHeaderSize+8:], payload)
	}
	return buf
}

func decodeZAPRaw(raw []byte) (uint16, []byte, bool) {
	if len(raw) < zapHeaderSize+8 || string(raw[0:4]) != "ZAP\x00" {
		return 0, nil, false
	}
	ver := binary.LittleEndian.Uint16(raw[4:6])
	if ver != 1 && ver != zapWireVersion2 {
		return 0, nil, false
	}
	flags := binary.LittleEndian.Uint16(raw[6:8])
	rootOff := int(binary.LittleEndian.Uint32(raw[8:12]))
	totalSz := int(binary.LittleEndian.Uint32(raw[12:16]))
	if totalSz < zapHeaderSize+8 || totalSz > len(raw) || rootOff+8 > totalSz {
		return 0, nil, false
	}
	op := flags >> 8
	relOff := int(int32(binary.LittleEndian.Uint32(raw[rootOff : rootOff+4])))
	length := int(binary.LittleEndian.Uint32(raw[rootOff+4 : rootOff+8]))
	if length == 0 {
		return op, nil, true
	}
	start := rootOff + relOff
	end := start + length
	if start < zapHeaderSize || end > totalSz {
		return 0, nil, false
	}
	return op, raw[start:end], true
}

func wrapZAPCorrelated(corrID, flag uint32, zapMsg []byte) []byte {
	out := make([]byte, zapCorrelatedHdrSize+len(zapMsg))
	binary.LittleEndian.PutUint32(out[0:4], corrID)
	binary.LittleEndian.PutUint32(out[4:8], flag)
	copy(out[zapCorrelatedHdrSize:], zapMsg)
	return out
}

func unwrapZAPCorrelated(frame []byte) (uint32, uint32, []byte, bool) {
	if len(frame) < zapCorrelatedHdrSize+zapHeaderSize {
		return 0, 0, nil, false
	}
	flag := binary.LittleEndian.Uint32(frame[4:8])
	if flag != zapReqFlagReq && flag != zapReqFlagResp {
		return 0, 0, nil, false
	}
	if string(frame[8:12]) != "ZAP\x00" {
		return 0, 0, nil, false
	}
	corrID := binary.LittleEndian.Uint32(frame[0:4])
	return corrID, flag, frame[zapCorrelatedHdrSize:], true
}
