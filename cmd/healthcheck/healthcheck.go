package healthcheck

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/hanzoai/ingress-parser/cli"
	"hanzo.ai/ingress/pkg/config/static"
)

// NewCmd builds a new HealthCheck command.
func NewCmd(ingressConfiguration *static.Configuration, loaders []cli.ResourceLoader) *cli.Command {
	return &cli.Command{
		Name:          "healthcheck",
		Description:   `Calls Ingress /ping endpoint (disabled by default) to check the health of Ingress.`,
		Configuration: ingressConfiguration,
		Run:           runCmd(ingressConfiguration),
		Resources:     loaders,
	}
}

func runCmd(ingressConfiguration *static.Configuration) func(_ []string) error {
	return func(_ []string) error {
		ingressConfiguration.SetEffectiveConfiguration()

		resp, errPing := Do(*ingressConfiguration)
		if resp != nil {
			resp.Body.Close()
		}
		if errPing != nil {
			fmt.Printf("Error calling healthcheck: %s\n", errPing)
			os.Exit(1)
		}

		if resp.StatusCode != http.StatusOK {
			fmt.Printf("Bad healthcheck status: %s\n", resp.Status)
			os.Exit(1)
		}
		fmt.Printf("OK: %s\n", resp.Request.URL)
		os.Exit(0)
		return nil
	}
}

// Do try to do a healthcheck.
func Do(staticConfiguration static.Configuration) (*http.Response, error) {
	if staticConfiguration.Ping == nil {
		return nil, errors.New("please enable `ping` to use health check")
	}

	ep := staticConfiguration.Ping.EntryPoint
	if ep == "" {
		ep = "ingress"
	}

	pingEntryPoint, ok := staticConfiguration.EntryPoints[ep]
	if !ok {
		return nil, fmt.Errorf("ping: missing %s entry point", ep)
	}

	tr := &http.Transport{
		Proxy: nil,
	}
	protocol := "http"

	if pingEntryPoint.HTTP.TLS != nil {
		protocol = "https"
		tlsCfg := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.MLKEM1024, tls.X25519MLKEM768},
		}
		if caFile := strings.TrimSpace(os.Getenv("INGRESS_PING_CA_FILE")); caFile != "" {
			pemBytes, err := os.ReadFile(caFile)
			if err != nil {
				return nil, fmt.Errorf("ping: read INGRESS_PING_CA_FILE: %w", err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				return nil, errors.New("ping: INGRESS_PING_CA_FILE contains no valid PEM certificates")
			}
			tlsCfg.RootCAs = pool
		}
		tr.TLSClientConfig = tlsCfg
	}

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
	}

	path := "/"

	return client.Head(protocol + "://" + pingEntryPoint.GetAddress() + path + "ping")
}
