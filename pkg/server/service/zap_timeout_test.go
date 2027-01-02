// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	ptypes "github.com/hanzoai/ingress-parser/types"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/proxy/httputil"
)

func TestZapForwardingTimeoutsPropagation(t *testing.T) {
	t.Setenv(forwardZapAddrEnv, "")
	t.Setenv(ingressZapReadTimeoutEnv, "")
	t.Setenv(ingressZapWriteTimeoutEnv, "")

	manager := NewTransportManager(nil)

	for _, tc := range []struct {
		name      string
		timeouts  *dynamic.ForwardingTimeouts
		wantDial  time.Duration
		wantRead  time.Duration
		wantWrite time.Duration
		wantIdle  time.Duration
	}{
		{
			name:      "defaults_raised_to_120s_read_30s_write",
			timeouts:  nil,
			wantDial:  defaultZapDialTimeout,
			wantRead:  120 * time.Second,
			wantWrite: 30 * time.Second,
			wantIdle:  0,
		},
		{
			name: "factory_git_300s_response_header_timeout_raises_read_timeout",
			timeouts: &dynamic.ForwardingTimeouts{
				DialTimeout:           ptypes.Duration(5 * time.Second),
				ResponseHeaderTimeout: ptypes.Duration(300 * time.Second),
				IdleConnTimeout:       ptypes.Duration(90 * time.Second),
			},
			wantDial:  5 * time.Second,
			wantRead:  300 * time.Second,
			wantWrite: 30 * time.Second,
			wantIdle:  90 * time.Second,
		},
		{
			name: "shorter_response_header_timeout_lowers_read_timeout",
			timeouts: &dynamic.ForwardingTimeouts{
				DialTimeout:           ptypes.Duration(5 * time.Second),
				ResponseHeaderTimeout: ptypes.Duration(7 * time.Second),
				IdleConnTimeout:       ptypes.Duration(45 * time.Second),
			},
			wantDial:  5 * time.Second,
			wantRead:  7 * time.Second,
			wantWrite: 30 * time.Second,
			wantIdle:  45 * time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, disableHTTP2 := range []bool{false, true} {
				cfg := &dynamic.ServersTransport{
					DisableHTTP2:       disableHTTP2,
					ForwardingTimeouts: tc.timeouts,
				}
				rt, err := manager.createRoundTripper(cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				backend := rt.(*zapBackendRoundTripper)
				nt := backend.nativeTransportFor("git-zap.zt:9999")
				if nt.dialTimeout != tc.wantDial {
					t.Fatalf("disableHTTP2=%t: dialTimeout=%s, want %s", disableHTTP2, nt.dialTimeout, tc.wantDial)
				}
				if nt.readTimeout != tc.wantRead {
					t.Fatalf("disableHTTP2=%t: readTimeout=%s, want %s", disableHTTP2, nt.readTimeout, tc.wantRead)
				}
				if nt.writeTimeout != tc.wantWrite {
					t.Fatalf("disableHTTP2=%t: writeTimeout=%s, want %s", disableHTTP2, nt.writeTimeout, tc.wantWrite)
				}
				if nt.idleConnTimeout != tc.wantIdle {
					t.Fatalf("disableHTTP2=%t: idleConnTimeout=%s, want %s", disableHTTP2, nt.idleConnTimeout, tc.wantIdle)
				}
			}
		})
	}
}

func TestZapTimeoutEnvOverrides(t *testing.T) {
	t.Setenv(forwardZapAddrEnv, "")

	t.Run("valid_env_overrides", func(t *testing.T) {
		t.Setenv(ingressZapReadTimeoutEnv, "180s")
		t.Setenv(ingressZapWriteTimeoutEnv, "45s")

		manager := NewTransportManager(nil)
		rt, err := manager.createRoundTripper(&dynamic.ServersTransport{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		nt := rt.(*zapBackendRoundTripper).nativeTransportFor("git-zap.zt:9999")
		if nt.readTimeout != 180*time.Second {
			t.Fatalf("readTimeout=%s, want 180s", nt.readTimeout)
		}
		if nt.writeTimeout != 45*time.Second {
			t.Fatalf("writeTimeout=%s, want 45s", nt.writeTimeout)
		}

		// Per-service ForwardingTimeouts.ResponseHeaderTimeout still wins over env default.
		rtSvc, err := manager.createRoundTripper(&dynamic.ServersTransport{
			ForwardingTimeouts: &dynamic.ForwardingTimeouts{
				ResponseHeaderTimeout: ptypes.Duration(300 * time.Second),
			},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		ntSvc := rtSvc.(*zapBackendRoundTripper).nativeTransportFor("git-zap.zt:9999")
		if ntSvc.readTimeout != 300*time.Second {
			t.Fatalf("per-service readTimeout=%s, want 300s", ntSvc.readTimeout)
		}
	})

	t.Run("invalid_or_nonpositive_env_falls_back_to_default", func(t *testing.T) {
		t.Setenv(ingressZapReadTimeoutEnv, "not-a-duration")
		t.Setenv(ingressZapWriteTimeoutEnv, "-5s")

		if got := zapReadTimeoutFromEnv(); got != defaultZapReadTimeout {
			t.Fatalf("zapReadTimeoutFromEnv()=%s, want %s", got, defaultZapReadTimeout)
		}
		if got := zapWriteTimeoutFromEnv(); got != defaultZapWriteTimeout {
			t.Fatalf("zapWriteTimeoutFromEnv()=%s, want %s", got, defaultZapWriteTimeout)
		}
	})
}

func TestZapTimeoutErrorImplementsNetErrorAndMaps504(t *testing.T) {
	inner := fmt.Errorf("read frame: %w", os.ErrDeadlineExceeded)
	err := &zapTimeoutError{err: inner}

	var netErr net.Error
	if !errors.As(err, &netErr) {
		t.Fatalf("zapTimeoutError does not satisfy net.Error")
	}
	if !netErr.Timeout() {
		t.Fatalf("zapTimeoutError.Timeout() = false, want true")
	}
	if !netErr.Temporary() {
		t.Fatalf("zapTimeoutError.Temporary() = false, want true")
	}
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("errors.Is(zapTimeoutError, os.ErrDeadlineExceeded) = false, want true")
	}
	if got := httputil.ComputeStatusCode(err); got != http.StatusGatewayTimeout {
		t.Fatalf("ComputeStatusCode(zapTimeoutError) = %d, want %d", got, http.StatusGatewayTimeout)
	}
	wrapped := fmt.Errorf("upstream failed: %w", err)
	if got := httputil.ComputeStatusCode(wrapped); got != http.StatusGatewayTimeout {
		t.Fatalf("ComputeStatusCode(wrapped zapTimeoutError) = %d, want %d", got, http.StatusGatewayTimeout)
	}
	if !isTimeoutErr(os.ErrDeadlineExceeded) || !isTimeoutErr(context.DeadlineExceeded) {
		t.Fatalf("isTimeoutErr must recognize deadline errors")
	}
	if isTimeoutErr(errors.New("plain error")) {
		t.Fatalf("isTimeoutErr must return false for non-timeout error")
	}
}
