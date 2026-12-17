// Package store provides routing configuration from a shared etcd-API store
// (Hanzo kine). Every ingress node reads the same keys, so nodes are
// interchangeable and hold no routing state of their own.
package store

import (
	"fmt"
	"sort"
	"strings"

	"github.com/hanzoai/ingress-parser/file"
	"hanzo.ai/ingress/pkg/config/dynamic"
	"hanzo.ai/ingress/pkg/tls"
)

// MaxFragmentBytes caps one stored fragment. The store is shared with other
// control-plane data, so one key may not grow without bound.
const MaxFragmentBytes = 1 << 20

// Entry is one stored configuration fragment.
type Entry struct {
	Name    string
	Content []byte
}

// Decode parses one fragment. Content is YAML or JSON in the dynamic
// configuration schema.
func Decode(content []byte) (*dynamic.Configuration, error) {
	c := &dynamic.Configuration{
		HTTP: &dynamic.HTTPConfiguration{
			Routers:           map[string]*dynamic.Router{},
			Middlewares:       map[string]*dynamic.Middleware{},
			Services:          map[string]*dynamic.Service{},
			ServersTransports: map[string]*dynamic.ServersTransport{},
		},
		TCP: &dynamic.TCPConfiguration{
			Routers:           map[string]*dynamic.TCPRouter{},
			Services:          map[string]*dynamic.TCPService{},
			Middlewares:       map[string]*dynamic.TCPMiddleware{},
			ServersTransports: map[string]*dynamic.TCPServersTransport{},
		},
		TLS: &dynamic.TLSConfiguration{
			Stores:  map[string]tls.Store{},
			Options: map[string]tls.Options{},
		},
		UDP: &dynamic.UDPConfiguration{
			Routers:  map[string]*dynamic.UDPRouter{},
			Services: map[string]*dynamic.UDPService{},
		},
	}
	if err := file.DecodeContent(string(content), ".yml", c); err != nil {
		return nil, err
	}
	return c, nil
}

// Resource names one routable object, for collision reporting.
type Resource struct{ Kind, Name string }

func (r Resource) String() string { return r.Kind + "/" + r.Name }

// Resources lists every named object in c.
func Resources(c *dynamic.Configuration) []Resource {
	var out []Resource
	add := func(kind string, names []string) {
		for _, n := range names {
			out = append(out, Resource{kind, n})
		}
	}
	if c.HTTP != nil {
		add("http.router", keys(c.HTTP.Routers))
		add("http.service", keys(c.HTTP.Services))
		add("http.middleware", keys(c.HTTP.Middlewares))
		add("http.serversTransport", keys(c.HTTP.ServersTransports))
	}
	if c.TCP != nil {
		add("tcp.router", keys(c.TCP.Routers))
		add("tcp.service", keys(c.TCP.Services))
		add("tcp.middleware", keys(c.TCP.Middlewares))
		add("tcp.serversTransport", keys(c.TCP.ServersTransports))
	}
	if c.UDP != nil {
		add("udp.router", keys(c.UDP.Routers))
		add("udp.service", keys(c.UDP.Services))
	}
	if c.TLS != nil {
		add("tls.store", keys(c.TLS.Stores))
		add("tls.options", keys(c.TLS.Options))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Assemble decodes every entry and merges them into one configuration. A
// resource defined by two fragments is an error naming both: the store keeps
// one definition per name, so no node can resolve a collision differently.
func Assemble(entries []Entry) (*dynamic.Configuration, error) {
	sorted := append([]Entry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })

	merged, err := Decode(nil)
	if err != nil {
		return nil, err
	}
	owner := map[Resource]string{}
	var problems []string
	for _, e := range sorted {
		if len(e.Content) > MaxFragmentBytes {
			return nil, fmt.Errorf("fragment %q is %d bytes, over the %d cap", e.Name, len(e.Content), MaxFragmentBytes)
		}
		c, err := Decode(e.Content)
		if err != nil {
			return nil, fmt.Errorf("fragment %q: %w", e.Name, err)
		}
		for _, r := range Resources(c) {
			if prev, dup := owner[r]; dup {
				problems = append(problems, fmt.Sprintf("%s defined in %q and %q", r, prev, e.Name))
				continue
			}
			owner[r] = e.Name
		}
		mergeInto(merged, c)
	}
	if len(problems) > 0 {
		return nil, fmt.Errorf("duplicate resources: %s", strings.Join(problems, "; "))
	}
	return merged, nil
}

func mergeInto(dst, src *dynamic.Configuration) {
	if src.HTTP != nil {
		for k, v := range src.HTTP.Routers {
			dst.HTTP.Routers[k] = v
		}
		for k, v := range src.HTTP.Services {
			dst.HTTP.Services[k] = v
		}
		for k, v := range src.HTTP.Middlewares {
			dst.HTTP.Middlewares[k] = v
		}
		for k, v := range src.HTTP.ServersTransports {
			dst.HTTP.ServersTransports[k] = v
		}
	}
	if src.TCP != nil {
		for k, v := range src.TCP.Routers {
			dst.TCP.Routers[k] = v
		}
		for k, v := range src.TCP.Services {
			dst.TCP.Services[k] = v
		}
		for k, v := range src.TCP.Middlewares {
			dst.TCP.Middlewares[k] = v
		}
		for k, v := range src.TCP.ServersTransports {
			dst.TCP.ServersTransports[k] = v
		}
	}
	if src.UDP != nil {
		for k, v := range src.UDP.Routers {
			dst.UDP.Routers[k] = v
		}
		for k, v := range src.UDP.Services {
			dst.UDP.Services[k] = v
		}
	}
	if src.TLS != nil {
		for k, v := range src.TLS.Stores {
			dst.TLS.Stores[k] = v
		}
		for k, v := range src.TLS.Options {
			dst.TLS.Options[k] = v
		}
		dst.TLS.Certificates = append(dst.TLS.Certificates, src.TLS.Certificates...)
	}
}
