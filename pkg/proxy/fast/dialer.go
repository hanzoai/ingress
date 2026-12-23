package fast

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
	ingressfabric "hanzo.ai/ingress/pkg/fabric"
)

const (
	schemeHTTP   = "http"
	schemeHTTPS  = "https"
	schemeSocks5 = "socks5"
)

type dialer interface {
	Dial(network, addr string) (c net.Conn, err error)
}

type dialerFunc func(network, addr string) (net.Conn, error)

func (d dialerFunc) Dial(network, addr string) (net.Conn, error) {
	return d(network, addr)
}

type dialerConfig struct {
	DialKeepAlive time.Duration
	DialTimeout   time.Duration
	ProxyURL      *url.URL
	HTTP          bool
	TLS           bool
}

func newDialer(cfg dialerConfig, tlsConfig *tls.Config) dialer {
	if cfg.ProxyURL == nil {
		return buildDialer(cfg, tlsConfig, cfg.TLS)
	}

	proxyDialer := buildDialer(cfg, tlsConfig, cfg.ProxyURL.Scheme == "https")
	proxyAddr := addrFromURL(cfg.ProxyURL)

	switch {
	case cfg.ProxyURL.Scheme == schemeSocks5:
		var auth *proxy.Auth
		if u := cfg.ProxyURL.User; u != nil {
			auth = &proxy.Auth{User: u.Username()}
			auth.Password, _ = u.Password()
		}

		// SOCKS5 implementation do not return errors.
		socksDialer, _ := proxy.SOCKS5("tcp", proxyAddr, auth, proxyDialer)
		return dialerFunc(func(network, targetAddr string) (net.Conn, error) {
			co, err := socksDialer.Dial("tcp", targetAddr)
			if err != nil {
				return nil, err
			}

			if cfg.TLS {
				c := &tls.Config{
					MinVersion:       tls.VersionTLS13,
					MaxVersion:       tls.VersionTLS13,
					NextProtos:       []string{"http/1.1"},
					CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768},
				}
				if tlsConfig != nil {
					c = tlsConfig.Clone()
					c.MinVersion = tls.VersionTLS13
					c.MaxVersion = tls.VersionTLS13
					c.CipherSuites = nil
					if len(c.NextProtos) == 0 {
						c.NextProtos = []string{"http/1.1"}
					}
					if len(c.CurvePreferences) == 0 {
						c.CurvePreferences = []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}
					}
				}

				if c.ServerName == "" {
					host, _, _ := net.SplitHostPort(targetAddr)
					c.ServerName = host
				}

				return tls.Client(co, c), nil
			}

			return co, nil
		})
	case cfg.HTTP && !cfg.TLS:
		// Nothing to do the Proxy-Authorization header will be added by the ReverseProxy.

	default:
		hdr := make(http.Header)
		if u := cfg.ProxyURL.User; u != nil {
			username := u.Username()
			password, _ := u.Password()
			auth := username + ":" + password
			hdr.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(auth)))
		}

		return dialerFunc(func(network, targetAddr string) (net.Conn, error) {
			conn, err := proxyDialer.Dial("tcp", proxyAddr)
			if err != nil {
				return nil, err
			}

			connectReq := &http.Request{
				Method: http.MethodConnect,
				URL:    &url.URL{Opaque: targetAddr},
				Host:   targetAddr,
				Header: hdr,
			}

			connectCtx, cancel := context.WithTimeout(context.Background(), 1*time.Minute)
			defer cancel()

			didReadResponse := make(chan struct{}) // closed after CONNECT write+read is done or fails
			var resp *http.Response

			// Write the CONNECT request & read the response.
			go func() {
				defer close(didReadResponse)
				err = connectReq.Write(conn)
				if err != nil {
					return
				}
				// Okay to use and discard buffered reader here, because
				// TLS server will not speak until spoken to.
				br := bufio.NewReader(conn)
				resp, err = http.ReadResponse(br, connectReq)
			}()

			select {
			case <-connectCtx.Done():
				conn.Close()
				<-didReadResponse
				return nil, connectCtx.Err()
			case <-didReadResponse:
				// resp or err now set
			}
			if err != nil {
				conn.Close()
				return nil, err
			}

			if resp.StatusCode != http.StatusOK {
				_, statusText, ok := strings.Cut(resp.Status, " ")
				conn.Close()
				if !ok {
					return nil, errors.New("unknown status code")
				}

				return nil, errors.New(statusText)
			}

			c := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				MaxVersion:       tls.VersionTLS13,
				NextProtos:       []string{"http/1.1"},
				CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768},
			}
			if tlsConfig != nil {
				c = tlsConfig.Clone()
				c.MinVersion = tls.VersionTLS13
				c.MaxVersion = tls.VersionTLS13
				c.CipherSuites = nil
				if len(c.NextProtos) == 0 {
					c.NextProtos = []string{"http/1.1"}
				}
				if len(c.CurvePreferences) == 0 {
					c.CurvePreferences = []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}
				}
			}
			if c.ServerName == "" {
				host, _, _ := net.SplitHostPort(targetAddr)
				c.ServerName = host
			}

			return tls.Client(conn, c), nil
		})
	}
	return dialerFunc(func(network, addr string) (net.Conn, error) {
		return proxyDialer.Dial("tcp", proxyAddr)
	})
}

func buildDialer(cfg dialerConfig, tlsConfig *tls.Config, isTLS bool) dialer {
	netDialer := &net.Dialer{
		Timeout:   cfg.DialTimeout,
		KeepAlive: cfg.DialKeepAlive,
	}

	base := dialerFunc(func(network, addr string) (net.Conn, error) {
		ctx := context.Background()
		var cancel context.CancelFunc
		if cfg.DialTimeout > 0 {
			ctx, cancel = context.WithTimeout(ctx, cfg.DialTimeout)
			defer cancel()
		}
		return ingressfabric.DialContext(ctx, network, addr, netDialer.DialContext)
	})

	if !isTLS {
		return base
	}

	return dialerFunc(func(network, addr string) (net.Conn, error) {
		raw, err := base.Dial(network, addr)
		if err != nil {
			return nil, err
		}
		c := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			NextProtos:       []string{"http/1.1"},
			CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768},
		}
		if tlsConfig != nil {
			c = tlsConfig.Clone()
			c.MinVersion = tls.VersionTLS13
			c.MaxVersion = tls.VersionTLS13
			c.CipherSuites = nil
			if len(c.NextProtos) == 0 {
				c.NextProtos = []string{"http/1.1"}
			}
			if len(c.CurvePreferences) == 0 {
				c.CurvePreferences = []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768}
			}
		}
		if c.ServerName == "" && !c.InsecureSkipVerify {
			if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
				c.ServerName = host
			}
		}
		tc := tls.Client(raw, c)
		ctx := context.Background()
		var cancel context.CancelFunc
		if cfg.DialTimeout > 0 {
			ctx, cancel = context.WithTimeout(ctx, cfg.DialTimeout)
			defer cancel()
		}
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return tc, nil
	})
}

func addrFromURL(u *url.URL) string {
	addr := u.Host

	if u.Port() == "" {
		switch u.Scheme {
		case schemeHTTP:
			return addr + ":80"
		case schemeHTTPS:
			return addr + ":443"
		}
	}

	return addr
}
