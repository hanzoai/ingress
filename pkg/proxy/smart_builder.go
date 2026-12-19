package proxy

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/config/static"
	"hanzo.ai/ingress/pkg/proxy/fast"
	"hanzo.ai/ingress/pkg/proxy/httputil"
	"hanzo.ai/ingress/pkg/server/service"
)

// TransportManager manages transport used for backend communications.
type TransportManager interface {
	Get(name string) (*dynamic.ServersTransport, error)
	GetRoundTripper(name string) (http.RoundTripper, error)
	GetTLSConfig(name string) (*tls.Config, error)
}

// SmartBuilder is a proxy builder which returns a fast proxy or httputil proxy corresponding
// to the ServersTransport configuration.
type SmartBuilder struct {
	fastProxyBuilder *fast.ProxyBuilder
	proxyBuilder     service.ProxyBuilder

	transportManager httputil.TransportManager
}

// NewSmartBuilder creates and returns a new SmartBuilder instance.
func NewSmartBuilder(transportManager TransportManager, proxyBuilder service.ProxyBuilder, fastProxyConfig static.FastProxyConfig) *SmartBuilder {
	return &SmartBuilder{
		fastProxyBuilder: fast.NewProxyBuilder(transportManager, fastProxyConfig),
		proxyBuilder:     proxyBuilder,
		transportManager: transportManager,
	}
}

// Update is the handler called when the dynamic configuration is updated.
func (b *SmartBuilder) Update(newConfigs map[string]*dynamic.ServersTransport) {
	b.fastProxyBuilder.Update(newConfigs)
}

// Build builds an HTTP proxy for the given URL using the ServersTransport with the given name.
func (b *SmartBuilder) Build(configName string, targetURL *url.URL, passHostHeader, preservePath bool, flushInterval time.Duration) (http.Handler, error) {
	serversTransport, err := b.transportManager.Get(configName)
	if err != nil {
		return nil, fmt.Errorf("getting ServersTransport: %w", err)
	}

	// The fast proxy implementation cannot handle HTTP/2 or ZAP requests.
	// Route h2c, zap/zap+pq (Pure-PQ mTLS 1.3 ZAP), and HTTP/2-capable https
	// through the httputil proxyBuilder which wraps TransportManager's ZAP-aware
	// RoundTripper.
	if targetURL.Scheme == "h2c" || service.IsZapScheme(targetURL.Scheme) || (targetURL.Scheme == "https" && !serversTransport.DisableHTTP2) {
		return b.proxyBuilder.Build(configName, targetURL, passHostHeader, preservePath, flushInterval)
	}
	return b.fastProxyBuilder.Build(configName, targetURL, passHostHeader, preservePath)
}
