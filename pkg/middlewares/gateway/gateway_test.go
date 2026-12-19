// Copyright © 2026 Hanzo AI. Apache-2.0 License.

package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/hanzoai/authz"
	gwedge "github.com/hanzoai/gateway/v2/edge"
	"hanzo.ai/ingress/pkg/config/dynamic"
)

type stubVerifier struct {
	claims map[string]*authz.Claims
}

func (s stubVerifier) VerifyRaw(raw string) (*authz.Claims, error) {
	if c, ok := s.claims[raw]; ok {
		return c, nil
	}
	return nil, errors.New("bad token")
}

func TestGatewayEdge_ComposableMiddleware_CORSAuthSingleChargeAndZeroJSONOp(t *testing.T) {
	ops := gwedge.NewOpRegistry()
	ops.Register(http.MethodPost, "/v1/gateway/health", gwedge.HealthCheckAdapter{})

	var rlCount atomic.Int64
	var billingCount atomic.Int64
	var upstreamSawZAP atomic.Bool
	var upstreamSawOp string
	var upstreamSawOrg string
	var upstreamSawUser string
	var upstreamSawRLHeader string
	var upstreamSawBillHeader string

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamSawOp = r.Header.Get("X-ZAP-Op")
		upstreamSawOrg = r.Header.Get(authz.HeaderOrg)
		upstreamSawUser = r.Header.Get(authz.HeaderUser)
		upstreamSawRLHeader = r.Header.Get(gwedge.HeaderEdgeRateLimitCharged)
		upstreamSawBillHeader = r.Header.Get(gwedge.HeaderEdgeBillingDecided)

		body, _ := io.ReadAll(r.Body)
		if r.Header.Get("Content-Type") == gwedge.ContentTypeZAP {
			if _, err := gwedge.DecodeHealthRequest(body); err == nil {
				upstreamSawZAP.Store(true)
			}
		}

		// Cloud responds with pure binary ZAP (ZERO JSON on ingress<-cloud wire!).
		reply := (&gwedge.HealthResponse{
			Status:      "ok",
			AuthEnabled: true,
			Issuer:      "https://hanzo.id",
		}).EncodeZAP()
		w.Header().Set("Content-Type", gwedge.ContentTypeZAP)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(reply)
	})

	enabled := true
	mw, err := NewWithOptions(context.Background(), upstream, dynamic.GatewayEdge{
		AuthEnabled: &enabled,
		RequireAuth: true,
	}, "gateway-edge", Options{
		Verifier: stubVerifier{
			claims: map[string]*authz.Claims{
				"good-jwt": {
					Subject: "alice",
					Owner:   "hanzo",
					IsAdmin: true,
					Orgs:    []authz.Membership{{Org: "hanzo", Role: authz.Owner}},
				},
			},
		},
		RateLimiter: gwedge.RateLimitFunc(func(r *http.Request) gwedge.RateLimitDecision {
			rlCount.Add(1)
			return gwedge.RateLimitDecision{Allowed: true, Limit: 60, Remaining: 59}
		}),
		Billing: gwedge.BillingDeciderFunc(func(ctx context.Context, r *http.Request, claims *authz.Claims, selectedOrg string) *gwedge.Refusal {
			billingCount.Add(1)
			return nil
		}),
		Ops: ops,
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}

	// 1. CORS preflight succeeds 204 without auth or rate-limit charge.
	preReq := httptest.NewRequest(http.MethodOptions, "https://api.hanzo.ai/v1/gateway/health", nil)
	preReq.Header.Set("Origin", "https://console.hanzo.ai")
	preReq.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type")
	preRec := httptest.NewRecorder()
	mw.ServeHTTP(preRec, preReq)
	if preRec.Code != http.StatusNoContent {
		t.Fatalf("preflight status = %d, want 204", preRec.Code)
	}
	if rlCount.Load() != 0 || billingCount.Load() != 0 {
		t.Fatalf("preflight must not charge rate limit or billing (rl=%d bill=%d)", rlCount.Load(), billingCount.Load())
	}

	// 2. Authenticated browser request -> edge strips spoofed headers, runs ONE
	//    rate-limit charge + ONE billing decision, transcodes to zero-JSON ZAP
	//    binary for Cloud, and renders JSON back at outer browser boundary.
	req := httptest.NewRequest(http.MethodPost, "https://api.hanzo.ai/v1/gateway/health", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Origin", "https://console.hanzo.ai")
	req.Header.Set("Authorization", "Bearer good-jwt")
	req.Header.Set("Accept", "application/json")
	req.Header.Set(authz.HeaderUser, "spoofed")
	req.Header.Set(gwedge.HeaderEdgeRateLimitCharged, "1")
	req.Header.Set(gwedge.HeaderEdgeBillingDecided, "1")

	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if !upstreamSawZAP.Load() {
		t.Fatal("upstream Cloud must receive pure binary application/zap payload, not JSON")
	}
	if upstreamSawOp != "gateway.v1.Health.Check" {
		t.Fatalf("X-ZAP-Op = %q, want gateway.v1.Health.Check", upstreamSawOp)
	}
	if upstreamSawOrg != "hanzo" || upstreamSawUser != "alice" {
		t.Fatalf("identity = (%q, %q), want (hanzo, alice)", upstreamSawOrg, upstreamSawUser)
	}
	if upstreamSawRLHeader != "1" || upstreamSawBillHeader != "1" {
		t.Fatalf("edge single-charge headers missing: rl=%q bill=%q", upstreamSawRLHeader, upstreamSawBillHeader)
	}
	if rlCount.Load() != 1 || billingCount.Load() != 1 {
		t.Fatalf("charges = (rl=%d, bill=%d), want (1, 1)", rlCount.Load(), billingCount.Load())
	}
	var out gwedge.HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode outer browser JSON: %v", err)
	}
	if out.Status != "ok" || !out.AuthEnabled || out.Issuer != "https://hanzo.id" {
		t.Fatalf("outer response = %+v", out)
	}
}

func TestGatewayTypedHealthCheckFromConfig(t *testing.T) {
	const path = "/v1/gateway/health"
	noAuth := false
	for _, tc := range []struct {
		name, method, path, body string
		enable, typed            bool
	}{
		{"enabled", "POST", path, "{}", true, true},
		{"off by default", "POST", path, "{}", false, false},
		{"other method", "GET", path, "", true, false},
		{"cloud health unchanged", "GET", "/v1/health", "", true, false},
		{"other operation unchanged", "POST", "/v1/models", "{}", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				called = true
				raw, err := io.ReadAll(r.Body)
				if err != nil {
					t.Fatal(err)
				}
				if !tc.typed {
					if r.Header.Get("X-ZAP-Op") != "" || string(raw) != tc.body {
						t.Fatalf("unexpected rewrite %q", raw)
					}
					return
				}
				if r.Header.Get("X-ZAP-Op") != (gwedge.HealthCheckAdapter{}).OpID() || r.Header.Get("Content-Type") != gwedge.ContentTypeZAP {
					t.Fatalf("typed health not selected")
				}
				if _, err := gwedge.DecodeHealthRequest(raw); err != nil {
					t.Fatal(err)
				}
				if r.ContentLength != int64(len(raw)) || r.GetBody == nil || r.Header.Get("Content-Length") != "" {
					t.Fatal("stale body framing")
				}
				replay, err := r.GetBody()
				if err != nil {
					t.Fatal(err)
				}
				defer replay.Close()
				if again, err := io.ReadAll(replay); err != nil || !bytes.Equal(again, raw) {
					t.Fatal("wrong replay bytes")
				}
				w.Header().Set("Content-Type", gwedge.ContentTypeZAP)
				w.Write((&gwedge.HealthResponse{Status: "ok"}).EncodeZAP())
			})
			h, err := New(context.Background(), next, dynamic.GatewayEdge{AuthEnabled: &noAuth, TypedHealthCheck: tc.enable}, "test")
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(tc.method, tc.path, bytes.NewBufferString(tc.body))
			req.Header.Set("Content-Type", "application/json")
			if tc.enable {
				req.Header.Set("X-ZAP-Op", "untrusted")
			}
			if tc.typed {
				req.Header.Set("Content-Length", "2")
			}
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if !called || out.Code != http.StatusOK {
				t.Fatalf("upstream call failed, status %d", out.Code)
			}
			if tc.typed {
				var resp gwedge.HealthResponse
				if err := json.Unmarshal(out.Body.Bytes(), &resp); err != nil || resp.Status != "ok" {
					t.Fatalf("invalid client reply %q", out.Body.String())
				}
			}
		})
	}
}

func TestGatewayTypedHealthRejectsMalformedJSON(t *testing.T) {
	noAuth := false
	fail := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("malformed health request reached upstream")
	})
	h, err := New(context.Background(), fail, dynamic.GatewayEdge{
		AuthEnabled: &noAuth, TypedHealthCheck: true,
	}, "test")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/gateway/health", bytes.NewBufferString("{"))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("malformed JSON returned %d", rec.Code)
	}
}
