// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
	zaplib "lux.network/zap"
	zaptransport "zap-proto.io/go/transport"
)

type expireOnUpload struct {
	io.ReadCloser
	until *time.Time
}

func (b expireOnUpload) Close() error {
	*b.until = time.Now().Add(-time.Second)
	return b.ReadCloser.Close()
}

// TestZapFabricPostExpiry verifies that pqNativeZapTransport enforces a bounded
// 5-minute (defaultZapFabricReuseTTL) fabric connection reuse window (so
// rolling pods never pin stale connections indefinitely) while leaving direct
// non-fabric backends unbounded, and refreshes an expired connection before
// dispatching any frame bytes when a slow POST upload outlasts the reuse window.
func TestZapFabricPostExpiry(t *testing.T) {
	if !zapReuseUntil("127.0.0.1:9653").IsZero() {
		t.Fatal("direct backend given a fabric lifetime")
	}
	_, cert, key, roots, serverCert := genZapMLDSA65PKI(t, t.TempDir())
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}

	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pureLn := zaptransport.WrapPurePQListener(raw, cfg)
	defer pureLn.Close()
	addr := raw.Addr().String()

	var posts, dials atomic.Int32
	go func() {
		for {
			c, err := pureLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				var rbuf []byte
				for {
					var err error
					rbuf, err = readZapFrameInto(br, rbuf)
					if err != nil {
						return
					}
					msg, err := zaplib.Parse(rbuf)
					if err != nil {
						return
					}
					opReq, err := gwedge.ReadOpRequest(msg)
					if err != nil {
						return
					}
					if strings.HasPrefix(opReq.OpID, "POST ") {
						posts.Add(1)
					}
					respMsg, err := gwedge.BuildOpResponse(gwedge.OpResponse{
						Status:  http.StatusOK,
						Payload: append([]byte(nil), opReq.Payload...),
					})
					if err != nil {
						return
					}
					wire := respMsg.Bytes()
					var hdr [4]byte
					binary.BigEndian.PutUint32(hdr[:], uint32(len(wire)))
					if _, err := conn.Write(hdr[:]); err != nil {
						return
					}
					if _, err := conn.Write(wire); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	defer ingressfabric.SetDialerForTest(func(ctx context.Context, _ string) (net.Conn, error) {
		dials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	})()

	tr := newPQNativeZapTransport("cloud.zt:9653", &tls.Config{
		ServerName:   "127.0.0.1",
		RootCAs:      roots,
		Certificates: []tls.Certificate{pair},
	}, 0)
	defer tr.CloseIdle()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var until *time.Time
	for i, want := range []int32{1, 1, 2, 3, 4} {
		req, _ := http.NewRequestWithContext(ctx, "POST", "zap+pq://cloud.zt:9653/submit", io.NopCloser(bytes.NewReader([]byte("payload"))))
		if i == 4 {
			req.Body = expireOnUpload{req.Body, until}
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(data) != "payload" || posts.Load() != int32(i+1) || dials.Load() != want {
			t.Fatalf("step %d: response %q err=%v posts=%d dials=%d (want dials=%d)", i, data, err, posts.Load(), dials.Load(), want)
		}
		tr.mu.Lock()
		if len(tr.idle) != 1 {
			tr.mu.Unlock()
			t.Fatalf("step %d: expected 1 pooled native connection, got %d", i, len(tr.idle))
		}
		until = &tr.idle[0].reuseUntil
		left := time.Until(*until)
		if left <= defaultZapFabricReuseTTL-30*time.Second || left > defaultZapFabricReuseTTL {
			tr.mu.Unlock()
			t.Fatalf("step %d: unexpected pooled lifetime %v (want within (%v, %v])", i, left, defaultZapFabricReuseTTL-30*time.Second, defaultZapFabricReuseTTL)
		}
		if i == 1 || i == 2 {
			*until = time.Now().Add(-time.Second)
		}
		tr.mu.Unlock()
	}
}

func TestZapPoolAndTTLDefaults(t *testing.T) {
	if defaultZapFabricReuseTTL != 5*time.Minute {
		t.Fatalf("defaultZapFabricReuseTTL = %v, want 5m", defaultZapFabricReuseTTL)
	}
	if defaultZapMaxIdleConns != 128 {
		t.Fatalf("defaultZapMaxIdleConns = %d, want 128", defaultZapMaxIdleConns)
	}
	if !zapReuseUntil("127.0.0.1:9653").IsZero() {
		t.Fatal("direct backend must not receive a fabric reuse deadline")
	}
	until := zapReuseUntil("cloud.zt:9653")
	if left := time.Until(until); left <= 4*time.Minute+30*time.Second || left > 5*time.Minute {
		t.Fatalf("zapReuseUntil(cloud.zt:9653) remaining = %v, want within (4m30s, 5m]", left)
	}

	tr := newPQNativeZapTransport("cloud.zt:9653", &tls.Config{NextProtos: []string{"h2"}}, 0)
	if tr.maxIdleConns != 128 {
		t.Fatalf("maxIdleConns = %d, want 128", tr.maxIdleConns)
	}
	if cap(tr.dials) != 128 {
		t.Fatalf("cap(dials) = %d, want 128", cap(tr.dials))
	}
	if tr.tlsConfig == nil {
		t.Fatal("expected pre-baked tlsConfig on pqNativeZapTransport")
	}
	if tr.tlsConfig.NextProtos != nil {
		t.Fatalf("pre-baked NextProtos = %v, want nil", tr.tlsConfig.NextProtos)
	}
	if tr.tlsConfig.ServerName != "cloud.zt" {
		t.Fatalf("pre-baked ServerName = %q, want cloud.zt", tr.tlsConfig.ServerName)
	}
	if tr.tlsConfig.MinVersion != tls.VersionTLS13 || len(tr.tlsConfig.CurvePreferences) != 1 || tr.tlsConfig.CurvePreferences[0] != tls.MLKEM1024 {
		t.Fatalf("pre-baked TLS policy mismatch: min=0x%x curves=%v", tr.tlsConfig.MinVersion, tr.tlsConfig.CurvePreferences)
	}

	trOverride := newPQNativeZapTransport("cloud.zt:9653", &tls.Config{ServerName: "override.internal"}, 0)
	if trOverride.tlsConfig.ServerName != "override.internal" {
		t.Fatalf("explicit ServerName overwritten: got %q, want override.internal", trOverride.tlsConfig.ServerName)
	}

	trInsecure := newPQNativeZapTransport("cloud.zt:9653", &tls.Config{InsecureSkipVerify: true}, 0)
	if trInsecure.tlsConfig.ServerName != "" {
		t.Fatalf("InsecureSkipVerify ServerName = %q, want empty", trInsecure.tlsConfig.ServerName)
	}

	trWrap := newWrapPQNativeZapTransport("cloud.zt:9653", nil, nil, 0)
	if trWrap.maxIdleConns != 128 || cap(trWrap.dials) != 128 {
		t.Fatalf("WrapPQ transport pool caps = (%d, %d), want (128, 128)", trWrap.maxIdleConns, cap(trWrap.dials))
	}
}
