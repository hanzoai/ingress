package fabric_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hanzozt/channel/v4"
	"hanzo.ai/ingress/pkg/fabric"
	proxy "hanzo.ai/ingress/pkg/proxy/httputil"
)

// An unanswered SDK control-channel connect, using the real timeout wrapper.
type silentRouter struct{}

func (silentRouter) Send(channel.Sendable) error            { return nil }
func (silentRouter) TrySend(channel.Sendable) (bool, error) { return true, nil }
func (silentRouter) CloseNotify() <-chan struct{}           { return nil }
func unanswered(ctx context.Context) error {
	d, _ := ctx.Deadline()
	_, err := channel.NewMessage(1, nil).WithTimeout(time.Until(d)).SendForReply(silentRouter{})
	return fmt.Errorf("unable to dial service: %w", err)
}

func TestHTTPFabricDialBudget(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		caller, configured, want time.Duration
		tries                    int
	}{
		{"default", 0, 0, 5 * time.Second, 2},
		{"caller", 2 * time.Second, 0, 2 * time.Second, 1},
		{"transport", 0, 3 * time.Second, 3 * time.Second, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				if tc.caller != 0 {
					var cancel context.CancelFunc
					ctx, cancel = context.WithTimeout(ctx, tc.caller)
					defer cancel()
				}
				start := time.Now()
				n := 0
				defer fabric.SetDialerForTest(func(ctx context.Context, svc string) (net.Conn, error) {
					n++
					if svc != "lux-bridge" {
						t.Fatalf("wrong service %q", svc)
					}
					if n == 2 && time.Since(start) != 4*time.Second {
						t.Fatal("retry did not reserve one second")
					}
					return nil, unanswered(ctx)
				})()
				_, err := fabric.HTTPDialer(&net.Dialer{Timeout: tc.configured})(ctx, "tcp", "lux-bridge.zt:8080")
				if n != tc.tries || time.Since(start) != tc.want || proxy.ComputeStatusCode(err) != 504 {
					t.Fatalf("tries=%d elapsed=%s err=%v", n, time.Since(start), err)
				}
			})
		})
	}
}

func TestHTTPFabricNoRequestReplay(t *testing.T) {
	for _, stall := range []bool{false, true} {
		t.Run(fmt.Sprint("responseStall=", stall), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var calls, sends atomic.Int32
				defer fabric.SetDialerForTest(func(ctx context.Context, svc string) (net.Conn, error) {
					if svc != "lux-safe-cgw" {
						return nil, errors.New("unexpected service")
					}
					if calls.Add(1) == 1 {
						return nil, unanswered(ctx)
					}
					a, b := net.Pipe()
					go func() {
						defer b.Close()
						r, err := http.ReadRequest(bufio.NewReader(b))
						if err != nil {
							t.Error(err)
							return
						}
						body, err := io.ReadAll(r.Body)
						r.Body.Close()
						if err != nil || string(body) != "synthetic" || r.Method != "POST" {
							t.Errorf("request changed: %v", err)
						}
						sends.Add(1)
						if stall {
							_, _ = io.Copy(io.Discard, b)
							return
						}
						_, _ = io.WriteString(b, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
					}()
					return a, nil
				})()
				tr := &http.Transport{DialContext: fabric.HTTPDialer(&net.Dialer{}), ResponseHeaderTimeout: time.Second}
				defer tr.CloseIdleConnections()
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://lux-safe-cgw.zt:80/fixture", strings.NewReader("synthetic"))
				if err != nil {
					t.Fatal(err)
				}
				resp, err := tr.RoundTrip(req)
				if resp != nil {
					resp.Body.Close()
				}
				if stall {
					if proxy.ComputeStatusCode(err) != 504 {
						t.Fatalf("response failure: %v", err)
					}
				} else if err != nil || resp.StatusCode != 200 {
					t.Fatalf("dial recovery: %v", err)
				}
				if calls.Load() != 2 || sends.Load() != 1 {
					t.Fatalf("dials=%d requests=%d", calls.Load(), sends.Load())
				}
			})
		})
	}
}

func TestHTTPFabricNoRetryOnOtherErrors(t *testing.T) {
	for _, want := range []error{context.Canceled, context.DeadlineExceeded, errors.New("denied"), io.EOF} {
		n := 0
		restore := fabric.SetDialerForTest(func(context.Context, string) (net.Conn, error) { n++; return nil, want })
		_, err := fabric.HTTPDialer(&net.Dialer{})(t.Context(), "tcp", "lux-safe-cgw.zt:80")
		restore()
		if n != 1 || err != want {
			t.Fatalf("calls=%d err=%v", n, err)
		}
	}
}

func TestHTTPFabricCanceledHandoffClosesConnection(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	a, b := net.Pipe()
	defer b.Close()
	defer fabric.SetDialerForTest(func(context.Context, string) (net.Conn, error) { cancel(); return a, nil })()
	conn, err := fabric.HTTPDialer(&net.Dialer{})(ctx, "tcp", "lux-bridge.zt:8080")
	if conn != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("late result %v", err)
	}
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("late connection not closed: %v", err)
	}
}
