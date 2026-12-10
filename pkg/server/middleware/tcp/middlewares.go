package tcpmiddleware

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/rs/zerolog/log"
	"hanzo.ai/ingress/pkg/config/runtime"
	"hanzo.ai/ingress/pkg/middlewares/tcp/inflightconn"
	"hanzo.ai/ingress/pkg/middlewares/tcp/ipallowlist"
	"hanzo.ai/ingress/pkg/middlewares/tcp/ipwhitelist"
	"hanzo.ai/ingress/pkg/server/provider"
	"hanzo.ai/ingress/pkg/tcp"
)

type middlewareStackType int

const (
	middlewareStackKey middlewareStackType = iota
)

// EpochFenceWrapper wraps a TCP handler with a Quasar-backed monotonic epoch
// fence and active connection drainer (implemented by *quasarha.Provider).
type EpochFenceWrapper interface {
	WrapTCPHandler(routeName string, next tcp.Handler) (tcp.Handler, error)
}

// Builder the middleware builder.
type Builder struct {
	configs     map[string]*runtime.TCPMiddlewareInfo
	epochFencer EpochFenceWrapper
}

// NewBuilder creates a new Builder.
func NewBuilder(configs map[string]*runtime.TCPMiddlewareInfo) *Builder {
	return &Builder{configs: configs}
}

// SetEpochFenceWrapper registers the Quasar HA provider used to wrap TCP
// services with live epoch-fenced proxies and active connection draining.
func (b *Builder) SetEpochFenceWrapper(w EpochFenceWrapper) {
	b.epochFencer = w
}

// BuildChain creates a middleware chain.
func (b *Builder) BuildChain(ctx context.Context, middlewares []string) *tcp.Chain {
	chain := tcp.NewChain()

	for _, name := range middlewares {
		middlewareName := provider.GetQualifiedName(ctx, name)

		chain = chain.Append(func(next tcp.Handler) (tcp.Handler, error) {
			constructorContext := provider.AddInContext(ctx, middlewareName)
			if midInf, ok := b.configs[middlewareName]; !ok || midInf.TCPMiddleware == nil {
				return nil, fmt.Errorf("middleware %q does not exist", middlewareName)
			}

			var err error
			if constructorContext, err = checkRecursion(constructorContext, middlewareName); err != nil {
				b.configs[middlewareName].AddError(err, true)
				return nil, err
			}

			constructor, err := b.buildConstructor(constructorContext, middlewareName)
			if err != nil {
				b.configs[middlewareName].AddError(err, true)
				return nil, err
			}

			handler, err := constructor(next)
			if err != nil {
				b.configs[middlewareName].AddError(err, true)
				return nil, err
			}

			return handler, nil
		})
	}

	return &chain
}

func checkRecursion(ctx context.Context, middlewareName string) (context.Context, error) {
	currentStack, ok := ctx.Value(middlewareStackKey).([]string)
	if !ok {
		currentStack = []string{}
	}

	if slices.Contains(currentStack, middlewareName) {
		return ctx, fmt.Errorf("could not instantiate middleware %s: recursion detected in %s", middlewareName, strings.Join(append(currentStack, middlewareName), "->"))
	}

	return context.WithValue(ctx, middlewareStackKey, append(currentStack, middlewareName)), nil
}

func (b *Builder) buildConstructor(ctx context.Context, middlewareName string) (tcp.Constructor, error) {
	config := b.configs[middlewareName]
	if config == nil || config.TCPMiddleware == nil {
		return nil, fmt.Errorf("invalid middleware %q configuration", middlewareName)
	}

	var middleware tcp.Constructor

	// InFlightConn
	if config.InFlightConn != nil {
		middleware = func(next tcp.Handler) (tcp.Handler, error) {
			return inflightconn.New(ctx, next, *config.InFlightConn, middlewareName)
		}
	}

	// IPWhiteList
	if config.IPWhiteList != nil {
		log.Warn().Msg("IPWhiteList is deprecated, please use IPAllowList instead.")

		middleware = func(next tcp.Handler) (tcp.Handler, error) {
			return ipwhitelist.New(ctx, next, *config.IPWhiteList, middlewareName)
		}
	}

	// IPAllowList
	if config.IPAllowList != nil {
		middleware = func(next tcp.Handler) (tcp.Handler, error) {
			return ipallowlist.New(ctx, next, *config.IPAllowList, middlewareName)
		}
	}

	// EpochFence (Quasar HA pinned-writer fencing + active connection draining)
	if config.EpochFence != nil {
		ef := config.EpochFence
		failClosedHandler := tcp.HandlerFunc(func(conn tcp.WriteCloser) {
			_ = conn.Close()
		})
		middleware = func(next tcp.Handler) (tcp.Handler, error) {
			if ef.FencedClosed || ef.Epoch == 0 || b.epochFencer == nil {
				return failClosedHandler, nil
			}
			fenced, err := b.epochFencer.WrapTCPHandler(ef.Route, next)
			if err != nil {
				// Return a fail-closed closing handler rather than dropping the
				// TCP route (dropping the route would let Router.ServeTCP fall
				// through to TLS ClientHello sniffing on non-TLS entrypoints).
				log.Ctx(ctx).Warn().Err(err).Str("route", ef.Route).Msg("TCP writer route fenced closed")
				return failClosedHandler, nil
			}
			return fenced, nil
		}
	}

	if middleware == nil {
		return nil, fmt.Errorf("invalid middleware %q configuration: invalid middleware type or middleware does not exist", middlewareName)
	}

	return middleware, nil
}
