package quasarha

import (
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
)

// hanzodLeaseStore implements read-only lease.Store directly over hanzod's
// native Pure-PQ mTLS 1.3 binary ZAP port (:9182, opcode 0x40->0x41) with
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
	connAddr string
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
		return net.JoinHostPort(ep, "9182")
	}
	if port == "9183" || port == "2379" {
		port = "9182"
	}
	return net.JoinHostPort(host, port)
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
	nodeID := "ingress-quasarha"
	if strings.TrimSpace(host) != "" {
		nodeID = "ingress-" + strings.TrimSpace(host)
	}
	return &hanzodLeaseStore{
		endpoints: eps,
		nodeID:    nodeID,
		tlsCfg:    resolvedTLS,
		timeout:   3 * time.Second,
	}, nil
}

func (s *hanzodLeaseStore) orderedEndpoints() []string {
	s.mu.Lock()
	start := s.idx % len(s.endpoints)
	s.mu.Unlock()
	out := make([]string, len(s.endpoints))
	for i := range s.endpoints {
		out[i] = s.endpoints[(start+i)%len(s.endpoints)]
	}
	return out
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
	payload := encodeZAPLeaseGetReq(key)
	var lastErr error
	for _, addr := range s.orderedEndpoints() {
		if ctx.Err() != nil {
			return lease.Record{}, ctx.Err()
		}
		resp, err := s.doSingleGet(ctx, addr, payload)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", addr, err)
			s.advance()
			continue
		}
		if !resp.OK && resp.ErrCode == zapLeaseErrUnavailable {
			lastErr = fmt.Errorf("%s: unavailable: %s", addr, resp.Err)
			s.advance()
			continue
		}
		if !resp.OK {
			return lease.Record{}, fmt.Errorf("quasarha: zap lease get %s failed (code=%d): %s", key, resp.ErrCode, resp.Err)
		}
		if !resp.Exists || len(resp.Value) == 0 {
			return lease.Record{Exists: false, ModRev: resp.ModRev}, nil
		}
		var wl lease.WriterLease
		if err := json.Unmarshal(resp.Value, &wl); err != nil {
			return lease.Record{}, fmt.Errorf("quasarha: decode lease %s: %w", key, err)
		}
		return lease.Record{Lease: wl, ModRev: resp.ModRev, Exists: true}, nil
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
		s.connAddr = ""
	}
}

func (s *hanzodLeaseStore) Close() error {
	s.connMu.Lock()
	s.closeConnLocked()
	s.connMu.Unlock()
	return nil
}

func (s *hanzodLeaseStore) dialConnLocked(ctx context.Context, addr string) (net.Conn, error) {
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
		return nil, fmt.Errorf("dial Pure-PQ ZAP: %w", err)
	}
	_ = conn.SetDeadline(deadline)
	if err := writeLEFrame(conn, encodeZAPNodeIDHandshake(s.nodeID)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write ZAP handshake: %w", err)
	}
	peerHS, err := readLEFrame(conn)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read ZAP handshake: %w", err)
	}
	if _, ok := decodeZAPNodeIDHandshake(peerHS); !ok {
		_ = conn.Close()
		return nil, errors.New("invalid ZAP peer handshake")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func (s *hanzodLeaseStore) exchangeGetLocked(ctx context.Context, conn net.Conn, payload []byte) (zapLeaseWireResp, error) {
	deadline := time.Now().Add(s.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	corrID := s.corrID.Add(1)
	frame := wrapZAPCorrelated(corrID, zapReqFlagReq, encodeZAPRaw(zapOpLeaseGet, payload))
	if err := writeLEFrame(conn, frame); err != nil {
		return zapLeaseWireResp{}, fmt.Errorf("write ZAP lease get: %w", err)
	}
	for {
		raw, err := readLEFrame(conn)
		if err != nil {
			return zapLeaseWireResp{}, fmt.Errorf("read ZAP lease resp: %w", err)
		}
		gotCorr, flag, inner, ok := unwrapZAPCorrelated(raw)
		if !ok || flag != zapReqFlagResp || gotCorr != corrID {
			continue
		}
		op, rpay, ok := decodeZAPRaw(inner)
		if !ok {
			return zapLeaseWireResp{}, errors.New("malformed ZAP frame")
		}
		if op != zapOpLeaseGetResp {
			return zapLeaseWireResp{}, fmt.Errorf("unexpected ZAP resp op 0x%x (want 0x%x)", op, zapOpLeaseGetResp)
		}
		parsed, ok := decodeZAPLeaseResp(rpay)
		if !ok {
			return zapLeaseWireResp{}, errors.New("malformed binary lease resp")
		}
		return parsed, nil
	}
}

func (s *hanzodLeaseStore) doSingleGet(ctx context.Context, addr string, payload []byte) (zapLeaseWireResp, error) {
	s.connMu.Lock()
	defer s.connMu.Unlock()

	for attempt := 0; attempt < 2; attempt++ {
		reused := false
		if s.conn == nil || s.connAddr != addr {
			s.closeConnLocked()
			conn, err := s.dialConnLocked(ctx, addr)
			if err != nil {
				return zapLeaseWireResp{}, err
			}
			s.conn = conn
			s.connAddr = addr
		} else {
			reused = true
		}
		resp, err := s.exchangeGetLocked(ctx, s.conn, payload)
		if err == nil {
			return resp, nil
		}
		s.closeConnLocked()
		if !reused || ctx.Err() != nil {
			return zapLeaseWireResp{}, err
		}
	}
	return zapLeaseWireResp{}, errors.New("zap lease get failed after reconnect")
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
	val := make([]byte, vlen)
	copy(val, raw[pos:pos+vlen])
	pos += vlen
	elen := int(binary.LittleEndian.Uint16(raw[pos : pos+2]))
	pos += 2
	if len(raw) < pos+elen {
		return zapLeaseWireResp{}, false
	}
	return zapLeaseWireResp{
		OK:      okVal,
		Exists:  exists,
		ErrCode: errCode,
		ModRev:  modRev,
		Value:   val,
		Err:     string(raw[pos : pos+elen]),
	}, true
}

func writeLEFrame(w io.Writer, frame []byte) error {
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(frame)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(frame)
	return err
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
	out := make([]byte, length)
	copy(out, raw[start:end])
	return op, out, true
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
