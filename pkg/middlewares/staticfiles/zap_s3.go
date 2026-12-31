// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package staticfiles

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zap "zap-proto.io/go"
	"zap-proto.io/go/rpc"
	zaptransport "zap-proto.io/go/transport"
)

const (
	defaultZAPPort            = "9999"
	defaultZAPS3ServerName    = "hanzo-pq-zap.internal"
	zapS3DialTimeout          = 15 * time.Second
	zapS3ReusedAttemptTimeout = 2500 * time.Millisecond
	zapReadChunkSize          = 4 << 20 // 4 MiB per ranged GetObject RPC

	// HanzoS3Object ZAP RPC method ordinals (hanzo.ai/s3 s3/wire/object/service_zap.go).
	zapS3GetObjectOrdinal   uint32 = 1
	zapS3StatObjectOrdinal  uint32 = 7
	zapS3ListObjectsOrdinal uint32 = 9

	// Zero-copy ZAP message layouts (byte-identical to hanzo.ai/s3 s3/wire/object/messages_zap.go).
	zapAuthCapAccessKeyOff    = 0
	zapAuthCapSecretKeyOff    = 8
	zapAuthCapSessionTokenOff = 16
	zapAuthCapSize            = 24

	zapMetaKeyOff   = 0
	zapMetaValueOff = 8

	zapObjInfoKeyOff                = 0
	zapObjInfoEtagOff               = 8
	zapObjInfoContentTypeOff        = 16
	zapObjInfoCacheControlOff       = 24
	zapObjInfoSizeOff               = 32
	zapObjInfoLastModifiedUnixOff   = 40
	zapObjInfoMetadataOff           = 48
	zapObjInfoLastModifiedUnixNsOff = 56

	zapGetReqBucketOff      = 0
	zapGetReqKeyOff         = 8
	zapGetReqRangeStartOff  = 16
	zapGetReqRangeEndOff    = 24
	zapGetReqHasRangeOff    = 32
	zapGetReqIfMatchOff     = 40
	zapGetReqIfNoneMatchOff = 48
	zapGetReqMaxBytesOff    = 56
	zapGetReqHasMaxBytesOff = 64
	zapGetReqExactRangeOff  = 65
	zapGetReqSize           = 72

	zapGetRespDataOff               = 0
	zapGetRespEtagOff               = 16
	zapGetRespCacheControlOff       = 24
	zapGetRespSizeOff               = 32
	zapGetRespLastModifiedUnixOff   = 40
	zapGetRespMetadataOff           = 48
	zapGetRespIsPartialOff          = 72
	zapGetRespLastModifiedUnixNsOff = 80

	zapStatReqBucketOff = 0
	zapStatReqKeyOff    = 8
	zapStatReqSize      = 16

	zapStatRespKeyOff                = 0
	zapStatRespEtagOff               = 8
	zapStatRespCacheControlOff       = 24
	zapStatRespSizeOff               = 32
	zapStatRespLastModifiedUnixOff   = 40
	zapStatRespMetadataOff           = 48
	zapStatRespLastModifiedUnixNsOff = 56

	zapListReqBucketOff    = 0
	zapListReqPrefixOff    = 8
	zapListReqDelimiterOff = 16
	zapListReqMarkerOff    = 24
	zapListReqMaxKeysOff   = 32
	zapListReqSize         = 40

	zapListRespObjectsOff        = 0
	zapListRespCommonPrefixesOff = 8
	zapListRespNextMarkerOff     = 16
	zapListRespIsTruncatedOff    = 24
)

var defaultZAPPQTLSDirs = []string{
	"/certs/hanzo-pq-zap",
	"/etc/hanzo/pq-zap-tls",
	"/etc/hanzo/pq-tls",
}

// zapS3Target is a normalized Pure-PQ ZAP (:9999 default) S3 endpoint.
type zapS3Target struct {
	addr      string // canonical host:port ("s3.zt:9999", "s3.zt:18901", or "host:port")
	ztService string // non-empty when dialed over hanzo.ai/fabric
}

// parseS3ZAPEndpoint validates and normalizes an S3_ENDPOINT / S3_ZAP_ENDPOINT
// entry exclusively to Pure-PQ mTLS 1.3 ZAP (defaulting port-less endpoints
// and legacy HTTP ports :9000/:9005 to :9999 while preserving explicit ports
// such as :18901/:18911 verbatim). Canonical zap:// and cutover aliases
// (zap+pq://, zap+purepq://, zap+native+pq://, zap+native://) all dial
// Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65) fail-closed. Explicit HTTP,
// HTTPS, legacy ZAP-HTTP, and non-Pure-PQ zap+tls:// schemes are refused
// fail-closed. Legacy HTTP ZT names (s3-http.zt, s3-ha.zt) map to ZT service
// "s3" (s3.zt:9999).
func parseS3ZAPEndpoint(raw string) (zapS3Target, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return zapS3Target{}, errors.New("s3 zap: empty endpoint")
	}
	lower := strings.ToLower(s)
	var addr string
	if idx := strings.Index(lower, "://"); idx >= 0 {
		scheme := lower[:idx]
		switch scheme {
		case "http", "https", "zt+http", "zt+https", "http+zt", "https+zt":
			return zapS3Target{}, fmt.Errorf("s3 zap: HTTP S3 endpoint %q forbidden; use Pure-PQ ZAP (zap://<host>): %w", s, zaptransport.ErrPurePQRequired)
		case "zap+tls":
			return zapS3Target{}, fmt.Errorf("s3 zap: non-pure-PQ endpoint %q forbidden; use Pure-PQ ZAP (zap://<host>): %w", s, zaptransport.ErrPurePQRequired)
		case "zap", "zap+pq", "zap+purepq", "zap+native+pq", "zap+native",
			"zt", "zap+zt", "zt+zap", "zap+pq+zt", "zt+zap+pq",
			"zap+purepq+zt", "zt+zap+purepq", "zap+native+pq+zt", "zt+zap+native+pq",
			"zap+native+zt", "zt+zap+native":
			addr = strings.TrimRight(s[idx+3:], "/")
		default:
			return zapS3Target{}, fmt.Errorf("s3 zap: unsupported endpoint scheme %q; use Pure-PQ ZAP (zap://<host>): %w", s, zaptransport.ErrPurePQRequired)
		}
	} else {
		addr = strings.TrimRight(s, "/")
	}

	if addr == "" {
		return zapS3Target{}, fmt.Errorf("s3 zap: missing host:port in %q", raw)
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, port = strings.TrimPrefix(strings.TrimSuffix(addr, "]"), "["), ""
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return zapS3Target{}, fmt.Errorf("s3 zap: missing host in %q", raw)
	}
	if port == "" || port == "9000" || port == "9005" {
		port = defaultZAPPort
	}

	if svc, ok := ingressfabric.ServiceName(s); ok {
		normSvc := strings.ToLower(strings.TrimSpace(svc))
		switch normSvc {
		case "s3", "s3-http", "s3-ha":
			normSvc = "s3"
		case "s3-archive":
			normSvc = "s3-archive"
		}
		return zapS3Target{addr: net.JoinHostPort(normSvc+".zt", port), ztService: normSvc}, nil
	}
	return zapS3Target{addr: net.JoinHostPort(host, port)}, nil
}

type zapS3TLSFiles struct {
	certFile   string
	keyFile    string
	caFile     string
	serverName string
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func pqBundlePresent(dir string) bool {
	if dir == "" {
		return false
	}
	for _, name := range []string{"ca.crt", "tls.crt", "tls.key"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			return false
		}
	}
	return true
}

func resolveS3ZAPTLSFiles() zapS3TLSFiles {
	cert := firstNonEmptyEnv("S3_ZAP_TLS_CERT", "INGRESS_ZAP_TLS_CERT", "ZAP_TLS_CERT", "HANZO_ZAP_TLS_CERT")
	key := firstNonEmptyEnv("S3_ZAP_TLS_KEY", "INGRESS_ZAP_TLS_KEY", "ZAP_TLS_KEY", "HANZO_ZAP_TLS_KEY")
	ca := firstNonEmptyEnv("S3_ZAP_TLS_CA", "INGRESS_ZAP_TLS_CA", "ZAP_TLS_CA", "HANZO_ZAP_TLS_CA")
	serverName := firstNonEmptyEnv("S3_ZAP_TLS_SERVER_NAME", "INGRESS_ZAP_TLS_SERVER_NAME", "ZAP_TLS_SERVER_NAME", "HANZO_ZAP_TLS_SERVER_NAME")

	if cert == "" && key == "" && ca == "" {
		dir := firstNonEmptyEnv("S3_ZAP_TLS_DIR", "INGRESS_ZAP_TLS_DIR", "ZAP_TLS_DIR", "HANZO_PQ_TLS_DIR", "HA_QUASAR_TLS_DIR")
		if dir == "" {
			for _, candidate := range defaultZAPPQTLSDirs {
				if pqBundlePresent(candidate) {
					dir = candidate
					break
				}
			}
		}
		if dir != "" {
			ca = filepath.Join(dir, "ca.crt")
			cert = filepath.Join(dir, "tls.crt")
			key = filepath.Join(dir, "tls.key")
		}
	}

	return zapS3TLSFiles{
		certFile:   cert,
		keyFile:    key,
		caFile:     ca,
		serverName: serverName,
	}
}

func loadS3ZAPTLSConfig(target zapS3Target, files zapS3TLSFiles) (*tls.Config, error) {
	if (files.certFile == "") != (files.keyFile == "") {
		return nil, fmt.Errorf("%w: s3 zap TLS cert and key must both be set", zaptransport.ErrPurePQRequired)
	}

	base := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}

	if files.caFile != "" {
		pemBytes, err := os.ReadFile(files.caFile)
		if err != nil {
			return nil, fmt.Errorf("%w: s3 zap read CA %s: %v", zaptransport.ErrPurePQRequired, files.caFile, err)
		}
		pool := x509.NewCertPool()
		rest := pemBytes
		caCount := 0
		for len(bytes.TrimSpace(rest)) > 0 {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				return nil, fmt.Errorf("%w: s3 zap invalid PEM in CA %s", zaptransport.ErrPurePQRequired, files.caFile)
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			parsed, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("%w: s3 zap parse CA cert[%d] in %s: %v", zaptransport.ErrPurePQRequired, caCount, files.caFile, err)
			}
			if !zaptransport.IsPQCert(parsed) {
				return nil, fmt.Errorf("%w: s3 zap CA cert[%d] uses %v/%v, want FIPS 204 ML-DSA",
					zaptransport.ErrPurePQRequired, caCount, parsed.PublicKeyAlgorithm, parsed.SignatureAlgorithm)
			}
			pool.AddCert(parsed)
			caCount++
		}
		if caCount == 0 {
			return nil, fmt.Errorf("%w: s3 zap CA bundle %s contains no certificates", zaptransport.ErrPurePQRequired, files.caFile)
		}
		base.RootCAs = pool
	}

	if files.certFile != "" {
		pair, err := tls.LoadX509KeyPair(files.certFile, files.keyFile)
		if err != nil {
			return nil, fmt.Errorf("%w: s3 zap load client keypair (%s, %s): %v", zaptransport.ErrPurePQRequired, files.certFile, files.keyFile, err)
		}
		if len(pair.Certificate) == 0 {
			return nil, fmt.Errorf("%w: s3 zap empty client cert chain in %s", zaptransport.ErrPurePQRequired, files.certFile)
		}
		for i, der := range pair.Certificate {
			parsed, err := x509.ParseCertificate(der)
			if err != nil {
				return nil, fmt.Errorf("%w: s3 zap parse client cert[%d]: %v", zaptransport.ErrPurePQRequired, i, err)
			}
			if !zaptransport.IsPQCert(parsed) {
				return nil, fmt.Errorf("%w: s3 zap client cert[%d] uses %v/%v, want FIPS 204 ML-DSA",
					zaptransport.ErrPurePQRequired, i, parsed.PublicKeyAlgorithm, parsed.SignatureAlgorithm)
			}
		}
		base.Certificates = []tls.Certificate{pair}
	}

	serverName := files.serverName
	if serverName == "" {
		if target.ztService != "" {
			serverName = defaultZAPS3ServerName
		} else if host, _, err := net.SplitHostPort(target.addr); err == nil && host != "" {
			serverName = host
		}
	}
	base.ServerName = serverName

	cfg := zaptransport.PurePQTLSConfig(base)
	cfg.MinVersion = tls.VersionTLS13
	cfg.MaxVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{tls.MLKEM1024}
	cfg.NextProtos = nil
	cfg.SessionTicketsDisabled = true
	return cfg, nil
}

// zapS3Client pools a Pure-PQ mTLS 1.3 HanzoS3Object ZAP (:18901) connection
// shared across every static site backed by the same endpoint and credentials.
type zapS3Client struct {
	target         zapS3Target
	tlsCfg         *tls.Config
	authCap        []byte
	pool           *zaptransport.Pool
	attemptTimeout time.Duration // optional test override; defaults to zapS3ReusedAttemptTimeout
}

var (
	zapClientsMu sync.Mutex
	zapClients   = map[string]*zapS3Client{}
)

func zapS3ClientFor(target zapS3Target, accessKey, secretKey string) (*zapS3Client, error) {
	files := resolveS3ZAPTLSFiles()
	id := strings.Join([]string{
		target.addr, target.ztService,
		accessKey, secretKey,
		files.certFile, files.keyFile, files.caFile, files.serverName,
	}, "\x00")

	zapClientsMu.Lock()
	defer zapClientsMu.Unlock()
	if c, ok := zapClients[id]; ok {
		return c, nil
	}

	tlsCfg, err := loadS3ZAPTLSConfig(target, files)
	if err != nil {
		return nil, err
	}
	c := &zapS3Client{
		target:  target,
		tlsCfg:  tlsCfg,
		authCap: encodeZAPAuthCap(accessKey, secretKey),
	}
	c.pool = zaptransport.NewPool(c.dialPooled)
	zapClients[id] = c
	return c, nil
}

func (c *zapS3Client) dialPooled(_ string) (zaptransport.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), zapS3DialTimeout)
	defer cancel()

	var (
		raw net.Conn
		err error
	)
	if c.target.ztService != "" {
		raw, err = ingressfabric.DialTCP(ctx, zapS3DialTimeout, "zt://"+c.target.ztService)
	} else {
		raw, err = (&net.Dialer{
			Timeout:   zapS3DialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext(ctx, "tcp", c.target.addr)
	}
	if err != nil {
		return nil, fmt.Errorf("s3 zap dial %s: %w", c.target.addr, err)
	}

	cfg := c.tlsCfg.Clone()
	cfg.NextProtos = nil
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("s3 zap pure-pq handshake %s: %w", c.target.addr, err)
	}
	st := tc.ConnectionState()
	if err := zaptransport.VerifyPurePQTLSState(&st); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("s3 zap pure-pq verify %s: %w", c.target.addr, err)
	}
	return zaptransport.NewConn(tc, nil), nil
}

// isRetryableZAPS3Err reports transport errors typical of a stale, closed,
// reset, or half-open pooled S3 ZAP socket (e.g. rotated S3 pod IP).
func isRetryableZAPS3Err(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, zaptransport.ErrClosed) ||
		errors.Is(err, io.EOF) ||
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

func (c *zapS3Client) firstAttemptTimeout(ctx context.Context) time.Duration {
	at := c.attemptTimeout
	if at <= 0 {
		at = zapS3ReusedAttemptTimeout
	}
	if dl, ok := ctx.Deadline(); ok {
		rem := time.Until(dl)
		if rem <= 200*time.Millisecond {
			return 0
		}
		if half := rem / 2; half < at {
			at = half
		}
	}
	return at
}

func (c *zapS3Client) call(ctx context.Context, method uint32, name string, payload []byte) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", errObjectStoreUnavailable, err)
	}

	for attempt := range 2 {
		conn, err := c.pool.Get(c.target.addr)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errObjectStoreUnavailable, err)
		}
		callCtx := ctx
		var cancel context.CancelFunc
		if attempt == 0 {
			if budget := c.firstAttemptTimeout(ctx); budget > 0 {
				callCtx, cancel = context.WithTimeout(ctx, budget)
			}
		}
		env := rpc.BuildRequest(rpc.Call{
			Method:    method,
			PromiseID: conn.NextPromiseID(),
			Target:    rpc.NoTarget,
			Cap:       c.authCap,
			Payload:   payload,
		})
		resp, err := conn.CallContext(callCtx, env)
		if cancel != nil {
			cancel()
		}
		if err != nil {
			attemptTimedOut := attempt == 0 && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded)
			if conn.IsClosed() || isRetryableZAPS3Err(err) || attemptTimedOut {
				c.pool.Evict(c.target.addr, conn)
				_ = conn.Close()
				if attempt == 0 && ctx.Err() == nil {
					continue
				}
			}
			return nil, fmt.Errorf("%w: HanzoS3Object.%s: %w", errObjectStoreUnavailable, name, err)
		}
		if resp.Status == rpc.StatusOK {
			return resp.Body, nil
		}
		return nil, classifyZAPStatus(name, resp.Status, resp.Body)
	}
	return nil, fmt.Errorf("%w: HanzoS3Object.%s: connection closed", errObjectStoreUnavailable, name)
}

type zapS3RPCError struct {
	method string
	status uint32
	code   string
	msg    string
}

func (e *zapS3RPCError) Error() string {
	if e.code != "" {
		if e.msg != "" {
			return fmt.Sprintf("HanzoS3Object.%s: [S3:%s] %s", e.method, e.code, e.msg)
		}
		return fmt.Sprintf("HanzoS3Object.%s: [S3:%s]", e.method, e.code)
	}
	if e.msg != "" {
		return fmt.Sprintf("HanzoS3Object.%s: status %d: %s", e.method, e.status, e.msg)
	}
	return fmt.Sprintf("HanzoS3Object.%s: status %d", e.method, e.status)
}

func classifyZAPStatus(method string, status uint32, body []byte) error {
	raw := strings.TrimSpace(string(body))
	var code, msg string
	if strings.HasPrefix(raw, "[S3:") {
		if end := strings.IndexByte(raw, ']'); end > 4 {
			code = raw[4:end]
			msg = strings.TrimSpace(raw[end+1:])
		}
	} else {
		msg = raw
	}
	rpcErr := &zapS3RPCError{method: method, status: status, code: code, msg: msg}
	switch {
	case status == rpc.StatusNotFound || code == "NoSuchKey" || code == "NoSuchBucket":
		return fs.ErrNotExist
	case status == rpc.StatusForbidden || code == "AccessDenied":
		return fs.ErrPermission
	default:
		return fmt.Errorf("%w: %w", errObjectStoreUnavailable, rpcErr)
	}
}

// zapS3Store implements objectStore and prefixChecker natively over Pure-PQ
// mTLS 1.3 HanzoS3Object ZAP (:18901).
type zapS3Store struct {
	client *zapS3Client
	bucket string
}

func (z *zapS3Store) stat(ctx context.Context, key string) (objectInfo, error) {
	body, err := z.client.call(ctx, zapS3StatObjectOrdinal, "StatObject", encodeZAPStatReq(z.bucket, key))
	if err != nil {
		return objectInfo{}, err
	}
	m, err := zap.Parse(body)
	if err != nil {
		return objectInfo{}, fmt.Errorf("%w: decode StatObjectResponse: %w", errObjectStoreUnavailable, err)
	}
	r := m.Root()
	cc := strings.TrimSpace(r.Text(zapStatRespCacheControlOff))
	if cc == "" {
		cc = metadataCacheControl(r.List(zapStatRespMetadataOff))
	}
	return objectInfo{
		key:          key,
		size:         r.Int64(zapStatRespSizeOff),
		modTime:      zapModTime(r.Int64(zapStatRespLastModifiedUnixOff), r.Int64(zapStatRespLastModifiedUnixNsOff)),
		etag:         strings.Trim(strings.Clone(r.Text(zapStatRespEtagOff)), `"`),
		cacheControl: cc,
	}, nil
}

func (z *zapS3Store) open(ctx context.Context, key, etag string) (readSeekCloser, error) {
	return &zapObjectReader{
		store: z,
		ctx:   ctx,
		key:   key,
		etag:  strings.Trim(etag, `"`),
		size:  -1,
	}, nil
}

func (z *zapS3Store) hasPrefix(ctx context.Context, prefix string) (bool, error) {
	req := encodeZAPListReq(z.bucket, prefix, "", "", 1)
	body, err := z.client.call(ctx, zapS3ListObjectsOrdinal, "ListObjects", req)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	m, err := zap.Parse(body)
	if err != nil {
		return false, fmt.Errorf("%w: decode ListObjectsResponse: %w", errObjectStoreUnavailable, err)
	}
	r := m.Root()
	return r.List(zapListRespObjectsOff).Length() > 0 || r.List(zapListRespCommonPrefixesOff).Length() > 0, nil
}

func (z *zapS3Store) list(ctx context.Context, prefix string) ([]objectInfo, error) {
	self := strings.TrimSuffix(prefix, "/")
	seenDirs := map[string]bool{}
	var out []objectInfo
	marker := ""
	for {
		req := encodeZAPListReq(z.bucket, prefix, "/", marker, 1000)
		body, err := z.client.call(ctx, zapS3ListObjectsOrdinal, "ListObjects", req)
		if err != nil {
			return nil, err
		}
		m, err := zap.Parse(body)
		if err != nil {
			return nil, fmt.Errorf("%w: decode ListObjectsResponse: %w", errObjectStoreUnavailable, err)
		}
		r := m.Root()
		ol := r.List(zapListRespObjectsOff)
		for i := 0; i < ol.Length(); i++ {
			o := ol.ObjectAt(i)
			rawKey := strings.Clone(o.Text(zapObjInfoKeyOff))
			isDir := strings.HasSuffix(rawKey, "/")
			key := strings.TrimSuffix(rawKey, "/")
			if key == self {
				continue
			}
			if isDir {
				if seenDirs[key] {
					continue
				}
				seenDirs[key] = true
			}
			out = append(out, objectInfo{
				key:          key,
				size:         o.Int64(zapObjInfoSizeOff),
				modTime:      zapModTime(o.Int64(zapObjInfoLastModifiedUnixOff), o.Int64(zapObjInfoLastModifiedUnixNsOff)),
				etag:         strings.Trim(strings.Clone(o.Text(zapObjInfoEtagOff)), `"`),
				cacheControl: strings.TrimSpace(strings.Clone(o.Text(zapObjInfoCacheControlOff))),
				isDir:        isDir,
			})
		}
		cpl := r.List(zapListRespCommonPrefixesOff)
		for i := 0; i < cpl.Length(); i++ {
			cp := strings.TrimSuffix(string(cpl.BytesAt(i)), "/")
			if cp == "" || cp == self || seenDirs[cp] {
				continue
			}
			seenDirs[cp] = true
			out = append(out, objectInfo{key: cp, isDir: true})
		}
		if !r.Bool(zapListRespIsTruncatedOff) {
			break
		}
		next := strings.Clone(r.Text(zapListRespNextMarkerOff))
		if next == "" || next == marker {
			break
		}
		marker = next
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out, nil
}

// zapObjectReader streams an S3 object over Pure-PQ ZAP (:18901) without
// buffering objects larger than zapReadChunkSize. Small objects (<= 4 MiB,
// including 0-byte objects) finish in a single GetObject RPC.
type zapObjectReader struct {
	store    *zapS3Store
	ctx      context.Context
	key      string
	etag     string
	size     int64 // -1 until first GetObject or StatObject
	pos      int64
	buf      []byte
	bufStart int64
	closed   bool
}

func (r *zapObjectReader) ETag() string { return r.etag }

func (r *zapObjectReader) Close() error {
	r.closed = true
	r.buf = nil
	return nil
}

func (r *zapObjectReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, fs.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	if r.size >= 0 && r.pos >= r.size {
		return 0, io.EOF
	}
	if r.buf == nil || r.pos < r.bufStart || r.pos >= r.bufStart+int64(len(r.buf)) {
		if err := r.fill(); err != nil {
			return 0, err
		}
		if len(r.buf) == 0 || (r.size >= 0 && r.pos >= r.size) {
			return 0, io.EOF
		}
	}
	n := copy(p, r.buf[r.pos-r.bufStart:])
	r.pos += int64(n)
	return n, nil
}

func (r *zapObjectReader) Seek(offset int64, whence int) (int64, error) {
	if r.closed {
		return 0, fs.ErrClosed
	}
	var base int64
	switch whence {
	case io.SeekStart:
		base = 0
	case io.SeekCurrent:
		base = r.pos
	case io.SeekEnd:
		if r.size < 0 {
			info, err := r.store.stat(r.ctx, r.key)
			if err != nil {
				return 0, err
			}
			r.size = info.size
			if r.etag == "" {
				r.etag = info.etag
			}
		}
		base = r.size
	default:
		return 0, errors.New("s3 zap: invalid whence")
	}
	next := base + offset
	if next < 0 {
		return 0, errors.New("s3 zap: negative seek position")
	}
	r.pos = next
	return r.pos, nil
}

func (r *zapObjectReader) fill() error {
	// At offset 0 with unknown (or small) size, issue a bounded full GetObject
	// so objects <= 4 MiB — including 0-byte objects — complete in one RPC.
	if r.pos == 0 && (r.size < 0 || r.size <= zapReadChunkSize) {
		body, err := r.store.client.call(r.ctx, zapS3GetObjectOrdinal, "GetObject", encodeZAPGetReq(
			r.store.bucket, r.key, false, 0, 0, r.etag, true, zapReadChunkSize,
		))
		if err == nil {
			return r.applyGetResponse(0, body)
		}
		var rpcErr *zapS3RPCError
		if !(errors.As(err, &rpcErr) && rpcErr.code == "EntityTooLarge") {
			return err
		}
		// Object is larger than zapReadChunkSize; fall through to ranged fetch.
	}

	end := r.pos + zapReadChunkSize - 1
	if r.size >= 0 && end >= r.size {
		end = r.size - 1
	}
	body, err := r.store.client.call(r.ctx, zapS3GetObjectOrdinal, "GetObject", encodeZAPGetReq(
		r.store.bucket, r.key, true, r.pos, end, r.etag, false, 0,
	))
	if err != nil {
		var rpcErr *zapS3RPCError
		if errors.As(err, &rpcErr) && rpcErr.code == "InvalidRange" {
			return io.EOF
		}
		return err
	}
	return r.applyGetResponse(r.pos, body)
}

func (r *zapObjectReader) applyGetResponse(start int64, body []byte) error {
	m, err := zap.Parse(body)
	if err != nil {
		return fmt.Errorf("%w: decode GetObjectResponse: %w", errObjectStoreUnavailable, err)
	}
	root := m.Root()
	r.size = root.Int64(zapGetRespSizeOff)
	if r.etag == "" {
		r.etag = strings.Trim(strings.Clone(root.Text(zapGetRespEtagOff)), `"`)
	}
	data := root.Bytes(zapGetRespDataOff)
	r.bufStart = start
	r.buf = append(r.buf[:0], data...)
	return nil
}

// --- Zero-copy ZAP wire codecs ---

func encodeZAPAuthCap(accessKey, secretKey string) []byte {
	if accessKey == "" && secretKey == "" {
		return nil
	}
	b := zap.NewBuilder(len(accessKey) + len(secretKey) + 64)
	ob := b.StartObject(zapAuthCapSize)
	ob.SetText(zapAuthCapAccessKeyOff, accessKey)
	ob.SetText(zapAuthCapSecretKeyOff, secretKey)
	ob.FinishAsRoot()
	return b.Finish()
}

func encodeZAPStatReq(bucket, key string) []byte {
	b := zap.NewBuilder(len(bucket) + len(key) + 64)
	ob := b.StartObject(zapStatReqSize)
	ob.SetText(zapStatReqBucketOff, bucket)
	ob.SetText(zapStatReqKeyOff, key)
	ob.FinishAsRoot()
	return b.Finish()
}

func encodeZAPGetReq(bucket, key string, hasRange bool, rangeStart, rangeEnd int64, ifMatch string, hasMaxBytes bool, maxBytes int64) []byte {
	b := zap.NewBuilder(len(bucket) + len(key) + len(ifMatch) + 128)
	ob := b.StartObject(zapGetReqSize)
	ob.SetText(zapGetReqBucketOff, bucket)
	ob.SetText(zapGetReqKeyOff, key)
	ob.SetInt64(zapGetReqRangeStartOff, rangeStart)
	ob.SetInt64(zapGetReqRangeEndOff, rangeEnd)
	ob.SetBool(zapGetReqHasRangeOff, hasRange)
	ob.SetText(zapGetReqIfMatchOff, ifMatch)
	ob.SetInt64(zapGetReqMaxBytesOff, maxBytes)
	ob.SetBool(zapGetReqHasMaxBytesOff, hasMaxBytes)
	ob.FinishAsRoot()
	return b.Finish()
}

func encodeZAPListReq(bucket, prefix, delimiter, marker string, maxKeys uint32) []byte {
	b := zap.NewBuilder(len(bucket) + len(prefix) + len(delimiter) + len(marker) + 128)
	ob := b.StartObject(zapListReqSize)
	ob.SetText(zapListReqBucketOff, bucket)
	ob.SetText(zapListReqPrefixOff, prefix)
	ob.SetText(zapListReqDelimiterOff, delimiter)
	ob.SetText(zapListReqMarkerOff, marker)
	ob.SetUint32(zapListReqMaxKeysOff, maxKeys)
	ob.FinishAsRoot()
	return b.Finish()
}

func zapModTime(sec, ns int64) time.Time {
	if ns > 0 {
		return time.Unix(0, ns).UTC()
	}
	if sec > 0 {
		return time.Unix(sec, 0).UTC()
	}
	return time.Time{}
}

func metadataCacheControl(ml zap.List) string {
	for i := 0; i < ml.Length(); i++ {
		o := ml.ObjectAt(i)
		if strings.EqualFold(strings.TrimSpace(o.Text(zapMetaKeyOff)), "cache-control") {
			return strings.TrimSpace(strings.Clone(o.Text(zapMetaValueOff)))
		}
	}
	return ""
}
