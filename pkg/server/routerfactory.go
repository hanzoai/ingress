package server

import (
	"context"
	"fmt"

	"github.com/rs/zerolog/log"
	"hanzo.ai/ingress/pkg/config/runtime"
	"hanzo.ai/ingress/pkg/config/static"
	httpmuxer "hanzo.ai/ingress/pkg/muxer/http"
	"hanzo.ai/ingress/pkg/server/middleware"
	tcpmiddleware "hanzo.ai/ingress/pkg/server/middleware/tcp"
	"hanzo.ai/ingress/pkg/server/router"
	tcprouter "hanzo.ai/ingress/pkg/server/router/tcp"
	udprouter "hanzo.ai/ingress/pkg/server/router/udp"
	"hanzo.ai/ingress/pkg/server/service"
	tcpsvc "hanzo.ai/ingress/pkg/server/service/tcp"
	udpsvc "hanzo.ai/ingress/pkg/server/service/udp"
	"hanzo.ai/ingress/pkg/tcp"
	"hanzo.ai/ingress/pkg/tls"
	"hanzo.ai/ingress/pkg/udp"
)

// RouterFactory the factory of TCP/UDP routers.
type RouterFactory struct {
	entryPointsTCP []string
	entryPointsUDP []string

	allowACMEByPass map[string]bool

	managerFactory *service.ManagerFactory

	pluginBuilder middleware.PluginsBuilder

	observabilityMgr *middleware.ObservabilityMgr
	tlsManager       *tls.Manager

	dialerManager *tcp.DialerManager

	quasarFencer tcpmiddleware.EpochFenceWrapper
	gitReads     *gitReadGate

	cancelPrevState func()

	parser httpmuxer.SyntaxParser
}

// NewRouterFactory creates a new RouterFactory.
func NewRouterFactory(staticConfiguration static.Configuration, managerFactory *service.ManagerFactory, tlsManager *tls.Manager,
	observabilityMgr *middleware.ObservabilityMgr, pluginBuilder middleware.PluginsBuilder, dialerManager *tcp.DialerManager,
) (*RouterFactory, error) {
	handlesTLSChallenge := false
	for _, resolver := range staticConfiguration.CertificatesResolvers {
		if resolver.ACME != nil && resolver.ACME.TLSChallenge != nil {
			handlesTLSChallenge = true
			break
		}
	}

	allowACMEByPass := map[string]bool{}
	var entryPointsTCP, entryPointsUDP []string
	for name, ep := range staticConfiguration.EntryPoints {
		allowACMEByPass[name] = ep.AllowACMEByPass || !handlesTLSChallenge

		protocol, err := ep.GetProtocol()
		if err != nil {
			// Should never happen because Ingress should not start if protocol is invalid.
			log.Error().Err(err).Msg("Invalid protocol")
		}

		if protocol == "udp" {
			entryPointsUDP = append(entryPointsUDP, name)
		} else {
			entryPointsTCP = append(entryPointsTCP, name)
		}
	}

	parser, err := httpmuxer.NewSyntaxParser()
	if err != nil {
		return nil, fmt.Errorf("creating parser: %w", err)
	}

	var quasarFencer tcpmiddleware.EpochFenceWrapper
	if staticConfiguration.Providers != nil && staticConfiguration.Providers.QuasarHA != nil {
		quasarFencer = staticConfiguration.Providers.QuasarHA
	}

	return &RouterFactory{
		entryPointsTCP:   entryPointsTCP,
		entryPointsUDP:   entryPointsUDP,
		managerFactory:   managerFactory,
		observabilityMgr: observabilityMgr,
		tlsManager:       tlsManager,
		pluginBuilder:    pluginBuilder,
		dialerManager:    dialerManager,
		quasarFencer:     quasarFencer,
		gitReads:         newGitReadGate(staticConfiguration),
		allowACMEByPass:  allowACMEByPass,
		parser:           parser,
	}, nil
}

// CreateRouters creates new TCPRouters and UDPRouters.
func (f *RouterFactory) CreateRouters(rtConf *runtime.Configuration) (map[string]*tcprouter.Router, map[string]udp.Handler) {
	if f.cancelPrevState != nil {
		f.cancelPrevState()
	}

	var ctx context.Context
	ctx, f.cancelPrevState = context.WithCancel(context.Background())

	// HTTP
	serviceManager := f.managerFactory.Build(rtConf)

	middlewaresBuilder := middleware.NewBuilder(rtConf.Middlewares, serviceManager, f.pluginBuilder)

	serviceManager.SetMiddlewareChainBuilder(middlewaresBuilder)

	routerManager := router.NewManager(rtConf, serviceManager, middlewaresBuilder, f.observabilityMgr, f.tlsManager, f.parser)

	routerManager.ParseRouterTree()

	handlersNonTLS := routerManager.BuildHandlers(ctx, f.entryPointsTCP, false)
	f.gitReads.mark(ctx, rtConf, handlersNonTLS)
	handlersTLS := routerManager.BuildHandlers(ctx, f.entryPointsTCP, true)

	serviceManager.LaunchHealthCheck(ctx)

	// TCP
	svcTCPManager := tcpsvc.NewManager(rtConf, f.dialerManager)

	middlewaresTCPBuilder := tcpmiddleware.NewBuilder(rtConf.TCPMiddlewares)
	if f.quasarFencer != nil {
		middlewaresTCPBuilder.SetEpochFenceWrapper(f.quasarFencer)
	}

	rtTCPManager := tcprouter.NewManager(rtConf, svcTCPManager, middlewaresTCPBuilder, handlersNonTLS, handlersTLS, f.tlsManager)
	routersTCP := rtTCPManager.BuildHandlers(ctx, f.entryPointsTCP)

	for ep, r := range routersTCP {
		if allowACMEByPass, ok := f.allowACMEByPass[ep]; ok && allowACMEByPass {
			r.EnableACMETLSPassthrough()
		}
	}

	svcTCPManager.LaunchHealthCheck(ctx)

	// UDP
	svcUDPManager := udpsvc.NewManager(rtConf)
	rtUDPManager := udprouter.NewManager(rtConf, svcUDPManager)
	routersUDP := rtUDPManager.BuildHandlers(ctx, f.entryPointsUDP)

	rtConf.PopulateUsedBy()

	return routersTCP, routersUDP
}
