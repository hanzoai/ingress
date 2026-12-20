// Copyright © 2026 Hanzo AI. Apache-2.0 License.

// Package gateway composes the stateless Hanzo Gateway API boundary
// (github.com/hanzoai/gateway/v2/edge) directly inside Hanzo Ingress with zero
// extra network hop and zero duplicated policy logic.
//
// When attached to a route (e.g. api.hanzo.ai -> cloud.hanzo.svc:9653 over
// Pure-PQ ZAP), GatewayEdge executes:
//
//  1. Credentialed CORS allowlist & 204 preflight negotiation
//  2. Request body cap (http.MaxBytesReader)
//  3. Single-charge edge rate limiting (stamping X-Edge-RateLimit-Charged: 1)
//  4. IAM JWT/JWKS validation, unconditional stripping of client-supplied
//     identity & X-Edge-* headers, and canonical X-* identity minting
//  5. Optional typed ZAP schema adaptation (OpRegistry) so browser JSON is
//     transcoded at the outer edge into zero-JSON application/zap binary before
//     crossing ingress -> cloud.
package gateway

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	gwedge "github.com/hanzoai/gateway/v2/edge"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/middlewares"
)

const typeName = "GatewayEdge"

// Options allows programmatic callers (tests, embedded hosts) to inject an
// in-process TokenVerifier, RateLimiter, BillingDecider, or OpRegistry without
// network dependencies.
type Options struct {
	Verifier    gwedge.TokenVerifier
	RateLimiter gwedge.RateLimiter
	Billing     gwedge.BillingDecider
	Ops         *gwedge.OpRegistry
}

type gatewayEdge struct {
	name    string
	handler http.Handler
}

// New builds a GatewayEdge middleware from dynamic configuration.
func New(ctx context.Context, next http.Handler, cfg dynamic.GatewayEdge, name string) (http.Handler, error) {
	return NewWithOptions(ctx, next, cfg, name, Options{})
}

// NewWithOptions builds a GatewayEdge middleware with optional programmatic
// hooks (in-process verifier, custom rate limiter, single billing decider, and
// generated ZAP schema OpRegistry).
func NewWithOptions(ctx context.Context, next http.Handler, cfg dynamic.GatewayEdge, name string, opts Options) (http.Handler, error) {
	middlewares.GetLogger(ctx, name, typeName).Debug().Msg("Creating middleware")

	if cfg.MaxBodyBytes < 0 {
		return nil, fmt.Errorf("gatewayEdge: maxBodyBytes must be non-negative (got %d)", cfg.MaxBodyBytes)
	}

	authEnabled := true
	if cfg.AuthEnabled != nil {
		authEnabled = *cfg.AuthEnabled
	}

	var jwksTTL time.Duration
	if s := strings.TrimSpace(cfg.JWKSTTL); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return nil, fmt.Errorf("gatewayEdge: invalid jwksTTL %q", cfg.JWKSTTL)
		}
		jwksTTL = d
	}

	rl := opts.RateLimiter
	if rl == nil && (cfg.RateLimitPerIP > 0 || cfg.RateLimitGlobal > 0) {
		win := time.Minute
		if s := strings.TrimSpace(cfg.RateLimitWindow); s != "" {
			d, err := time.ParseDuration(s)
			if err != nil || d <= 0 {
				return nil, fmt.Errorf("gatewayEdge: invalid rateLimitWindow %q", cfg.RateLimitWindow)
			}
			win = d
		}
		maxPerIP := cfg.RateLimitPerIP
		if maxPerIP <= 0 {
			maxPerIP = cfg.RateLimitGlobal
		}
		rl = gwedge.NewWindowLimiter(gwedge.WindowLimiterConfig{
			MaxRequests: maxPerIP,
			GlobalMax:   cfg.RateLimitGlobal,
			Window:      win,
		})
	}

	boundary, err := gwedge.NewBoundary(gwedge.BoundaryConfig{
		CORS: gwedge.CORSConfig{
			ExactOrigins:  cfg.CORSOrigins,
			ExposeHeaders: cfg.CORSExposeHeaders,
		},
		DisableCORS: cfg.DisableCORS,
		Auth: gwedge.AuthConfig{
			Enabled:     authEnabled,
			ForwardOrg:  cfg.ForwardOrg,
			JWKSURL:     cfg.JWKSURL,
			Issuers:     cfg.Issuers,
			Audiences:   cfg.Audiences,
			JWKSTTL:     jwksTTL,
			PublicPaths: cfg.PublicPaths,
			PublicHosts: cfg.PublicHosts,
			RequireAuth: cfg.RequireAuth,
			Verifier:    opts.Verifier,
		},
		RateLimiter:  rl,
		Billing:      opts.Billing,
		MaxBodyBytes: cfg.MaxBodyBytes,
	})
	if err != nil {
		return nil, fmt.Errorf("gatewayEdge: %w", err)
	}

	inner := next
	if cfg.TypedHealthCheck && opts.Ops == nil {
		// Caller-provided registries keep full control of their route bindings.
		opts.Ops = gwedge.NewOpRegistry()
		opts.Ops.Register(http.MethodPost, "/v1/gateway/health", gwedge.HealthCheckAdapter{})
	}
	if opts.Ops != nil {
		inner = wrapOpAdapter(opts.Ops, cfg.MaxBodyBytes, next)
	}

	return &gatewayEdge{
		name:    name,
		handler: boundary.Wrap(inner),
	}, nil
}

func (g *gatewayEdge) GetTracingInformation() (string, string) {
	return g.name, typeName
}

func (g *gatewayEdge) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	g.handler.ServeHTTP(rw, req)
}

// wrapOpAdapter translates matched edge HTTP requests into zero-JSON typed
// binary ZAP payloads (Content-Type: application/zap, X-ZAP-Op: <opID>) so no
// JSON ever crosses ingress -> cloud for schema-registered operations, and
// decodes the binary ZAP reply back to the client's negotiated Accept format.
func wrapOpAdapter(ops *gwedge.OpRegistry, maxBody int64, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only the registry can select an operation, including on a route miss.
		r.Header.Del("X-ZAP-Op")
		path := "/"
		if r.URL != nil && r.URL.Path != "" {
			path = r.URL.Path
		}
		adapter, ok := ops.LookupRoute(r.Method, path)
		if !ok {
			next.ServeHTTP(w, r)
			return
		}

		zapPayload, err := adapter.EncodeRequest(r, maxBody)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		clientAccept := r.Header.Get("Accept")
		r2 := r.Clone(r.Context())
		r2.Header.Set("Content-Type", gwedge.ContentTypeZAP)
		r2.Header.Set("Accept", gwedge.ContentTypeZAP)
		r2.Header.Set("X-ZAP-Op", adapter.OpID())
		// The client body and its framing no longer describe the outgoing bytes.
		// Retrying a converted operation must also replay the binary body.
		r2.Header.Del("Content-Length")
		r2.Header.Del("Transfer-Encoding")
		r2.TransferEncoding = nil
		r2.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(zapPayload)), nil
		}
		r2.Body, _ = r2.GetBody()
		r2.ContentLength = int64(len(zapPayload))

		// If the caller already speaks application/zap, stream/write straight through.
		if strings.Contains(clientAccept, gwedge.ContentTypeZAP) {
			next.ServeHTTP(w, r2)
			return
		}

		// Capture typed binary ZAP reply from Cloud and render JSON only at the
		// outer browser boundary.
		capW := &zapReplyCapture{header: make(http.Header)}
		next.ServeHTTP(capW, r2)

		for k, vals := range capW.header {
			if strings.EqualFold(k, "Content-Type") || strings.EqualFold(k, "Content-Length") {
				continue
			}
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		status := capW.status
		if status == 0 {
			status = http.StatusOK
		}
		if strings.HasPrefix(capW.header.Get("Content-Type"), gwedge.ContentTypeZAP) {
			if err := adapter.DecodeResponse(w, clientAccept, status, capW.buf.Bytes()); err == nil {
				return
			}
		}
		if ct := capW.header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		}
		w.WriteHeader(status)
		_, _ = w.Write(capW.buf.Bytes())
	})
}

type zapReplyCapture struct {
	header http.Header
	status int
	buf    bytes.Buffer
}

func (c *zapReplyCapture) Header() http.Header         { return c.header }
func (c *zapReplyCapture) WriteHeader(code int)        { c.status = code }
func (c *zapReplyCapture) Write(b []byte) (int, error) { return c.buf.Write(b) }
