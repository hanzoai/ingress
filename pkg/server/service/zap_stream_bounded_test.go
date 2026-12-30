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
// 10-second fabric connection reuse window (so rolling pods never pin stale
// connections) while leaving direct non-fabric backends unbounded, and
// refreshes an expired connection before dispatching any frame bytes when a
// slow POST upload outlasts the reuse window.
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
		if left <= 0 || left > 10*time.Second {
			tr.mu.Unlock()
			t.Fatalf("step %d: unexpected pooled lifetime %v", i, left)
		}
		if i == 1 || i == 2 {
			*until = time.Now().Add(-time.Second)
		}
		tr.mu.Unlock()
	}
}
