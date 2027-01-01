<p align="center"><img src=".github/hero.svg" alt="ingress" width="880"></p>

# Hanzo Ingress

[![Open in Hanzo](https://hanzo.app/badges/open-in-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/ingress&ref=main&action=open) [![Edit with Hanzo](https://hanzo.app/badges/edit-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/ingress&ref=main&action=edit) [![Deploy with Hanzo](https://hanzo.app/badges/deploy-with-hanzo.svg)](https://hanzo.app/dev/open?repo=github.com/hanzoai/ingress&ref=main&action=deploy)

[![Go](https://img.shields.io/badge/go-1.27.1-00ADD8.svg)](https://go.dev/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)
[![OCI](https://img.shields.io/badge/oci-hanzoai%2Fingress-blue)](https://oci.hanzo.ai/hanzoai/ingress)

Cloud-native L4/L7 reverse proxy, Pure-PQ TLS 1.3 (`MLKEM1024` + `ML-DSA-65`) terminator, and native binary ZAP traffic plane for Hanzo AI infrastructure. Kubernetes-native with automatic TLS, `.zt` Zero-Trust backend routing, dynamic configuration, and zero-downtime reloads.

[hanzo.ai/ingress](https://hanzo.ai/ingress) · [docs.hanzo.ai/docs/ingress](https://docs.hanzo.ai/docs/ingress) · [platform.hanzo.ai](https://platform.hanzo.ai)

## Build dependency: `GOEXPERIMENT=jsonv2`

The HIP-0106 in-process ingress mount runs on the `hanzoai/zip` web
framework, which routes every JSON path through stdlib
`encoding/json/v2` when the binary is compiled with
`GOEXPERIMENT=jsonv2`. The shipped Dockerfile and CI workflow set the
flag; manual builds should do the same:

```bash
GOEXPERIMENT=jsonv2 CGO_ENABLED=0 go build ./cmd/ingress
```

Without the experiment the binary still compiles and runs — zip falls
back to `encoding/json` v1. v2 is preferred for production: ~10%
faster on the edge, ~25% fewer allocations per request. The startup
log line `json_variant=encoding/json/v2` confirms it's active.

No third-party JSON library is allowed in the Hanzo Go stack — stdlib
only (HIP-0106 canonical Hanzo Go stack).

## Overview

Hanzo Ingress is the front door for all Hanzo production traffic. It watches Kubernetes Ingress resources, automatically provisions TLS certificates via Let's Encrypt, and routes traffic to internal services -- including [Hanzo Gateway](https://github.com/hanzoai/gateway) for API endpoints and direct service routing for web applications.

Deployed on the `hanzo-k8s` cluster as the default IngressClass (`ingress`), it handles all `*.hanzo.ai` traffic with 2 replicas in host-network mode for direct port 80/443 binding.

## Features

- **Kubernetes-native** -- watches Ingress resources, auto-configures routes
- **Automatic TLS** -- Let's Encrypt certificate provisioning and renewal (wildcard support)
- **Dynamic configuration** -- zero-restart config updates as Ingress resources change
- **HTTP/2, gRPC, WebSocket** -- full protocol support for all backend types
- **Circuit breakers** -- automatic failure isolation with configurable thresholds
- **Retry logic** -- built-in retry with exponential backoff
- **Access logging** -- JSON and Common Log Format output
- **Metrics export** -- Prometheus, Datadog, StatsD, InfluxDB, OTLP
- **Web dashboard** -- built-in UI for route visualization and health monitoring
- **Single static binary** -- no runtime dependencies, minimal attack surface
- **Host-network mode** -- direct port binding for minimal latency

## Container Images

Published by `hanzo.yml` (`.hanzo/workflows/cicd.yml`) to `ghcr.io/hanzoai/ingress` and mirrored to `oci.hanzo.ai/hanzoai/ingress`. Pin an immutable digest in `hanzoai/universe` (`infra/k8s/ingress/deployment.yaml`) — never deploy floating tags.

| Tag | Description |
|-----|-------------|
| `oci.hanzo.ai/hanzoai/ingress:vX.Y.Z` | Pinned semver release (pin by `@sha256:...` in universe) |
| `oci.hanzo.ai/hanzoai/ingress:sha-<sha7>-amd64` | Commit-pinned main build |

## Quick Start

### Kubernetes

The workload is declared in `hanzoai/universe`
(`infra/k8s/ingress/`) and reconciled by the operator, so it is not applied
from here. What this repository carries is the cluster-level objects the
workload uses:

```bash
# RBAC, IngressClass, middlewares
kubectl apply -f k8s/hanzo/

# Verify
kubectl -n hanzo get pods -l app.kubernetes.io/name=ingress
```

The manifests are not fetchable by URL: this repository is private, so
`raw.githubusercontent.com` returns 404 without credentials. Clone first.

### Binary

Download a pre-built binary from [GitHub Releases](https://github.com/hanzoai/ingress/releases):

Asset names carry the version, so pin the tag you want:

```bash
# Linux amd64, v1.7.36
curl -sL https://github.com/hanzoai/ingress/releases/download/v1.7.36/hanzo-ingress_v1.7.36_linux_amd64.tar.gz | tar xz

# Run
./hanzo-ingress \
  --entrypoints.web.address=:80 \
  --entrypoints.websecure.address=:443 \
  --providers.kubernetesingress=true
```

### Build & Run Locally (Zero Mandatory Env Vars)

```bash
git clone https://git.hanzo.ai/hanzoai/ingress.git   # canonical Factory (mirror: github.com/hanzoai/ingress)
cd ingress

make build       # GOEXPERIMENT=jsonv2 CGO_ENABLED=0 -> ./dist/<os>/<arch>/hanzo-ingress
make test        # fast Go unit tests (matches hanzo.yml CI)
make check       # go vet on core packages
make fmt         # gofmt -s -l -w
```

Run locally on an unprivileged loopback port with zero environment variables,
no Kubernetes cluster, and no KMS required:

```bash
./dist/$(go env GOOS)/$(go env GOARCH)/hanzo-ingress \
  --entrypoints.web.address=127.0.0.1:8080 \
  --ping=true \
  --ping.entryPoint=web

curl http://127.0.0.1:8080/ping   # -> OK
```

Or with a config file:

```bash
./dist/$(go env GOOS)/$(go env GOARCH)/hanzo-ingress --configFile=config.toml
```

To also bundle the React dashboard into `webui/static/` before compiling the
binary, run `make build-with-webui` (uses local `pnpm` if installed, or Docker).

## Architecture

```
              Internet
                 |
        +--------+--------+
        | Cloudflare CDN  |
        | DNS, WAF, DDoS  |
        +--------+--------+
                 |
        +--------+--------+
        | Hanzo Ingress   |   L7 reverse proxy
        | (ports 80/443)  |   TLS termination
        | IngressClass:   |   Route matching
        |   "ingress"     |   Load balancing
        +--+-+-+-+-+--+---+
           | | | | |  |
     +-----+ | | | |  +--------+
     |   +---+ | | +-----+     |
     |   |  +--+ +--+    |     |
     v   v  v       v    v     v
  +-----+-----+  +----+ +---+ +-------+  +-----+
  | Hanzo     |  | IAM| |KMS| | Cloud |  | PaaS|
  | Gateway   |  +----+ +---+ +-------+  +-----+
  | (API)     |
  +--+--+--+--+
     |  |  |
     v  v  v
  +------+------+------+
  |Engine|Search|  LLM |    Backend services
  +------+------+------+
```

### Request Flow

1. DNS resolves `*.hanzo.ai` to the edge CDN
2. Edge CDN proxies to the cluster load balancer
3. Hanzo Ingress terminates Pure-PQ TLS 1.3 (`MLKEM1024` + `ML-DSA-65`), matches host/path rules
4. Request is forwarded over the `.zt` Zero-Trust fabric (with `/etc/hanzo/pki/ca.crt` mTLS or native binary ZAP) to the matching backend service (`iam.zt`, `kms.zt`, `sql.zt:5432`, `datastore.zt`, `s3.zt:18901`)
5. For API traffic (`api.hanzo.ai`), Ingress routes to Hanzo Gateway for endpoint-level routing

## Middleware Reference

Hanzo Ingress ships with a full suite of built-in middlewares that can be composed via annotations or configuration.

| Middleware | Description |
|------------|-------------|
| **auth** | Forward authentication, basic auth, digest auth |
| **ratelimiter** | Token-bucket rate limiting per client or route |
| **circuitbreaker** | Automatic failure isolation with configurable thresholds |
| **retry** | Automatic retry with exponential backoff |
| **compress** | Gzip/Brotli response compression |
| **headers** | Add, remove, or override request/response headers |
| **ipallowlist** | Restrict access by client IP CIDR ranges |
| **buffering** | Request/response buffering with size limits |
| **inflightreq** | Limit concurrent in-flight requests per source |
| **redirect** | HTTP-to-HTTPS and regex-based URL redirects |
| **stripprefix** | Remove path prefix before forwarding to backend |
| **stripprefixregex** | Remove path prefix by regex pattern |
| **addprefix** | Prepend a path prefix to the forwarded request |
| **replacepath** | Replace the entire request path |
| **replacepathregex** | Replace request path by regex pattern |
| **chain** | Compose multiple middlewares into a named pipeline |
| **passtlsclientcert** | Forward client TLS certificate info as headers |
| **grpcweb** | Translate gRPC-Web requests to native gRPC |
| **contenttype** | Auto-detect and set `Content-Type` headers |
| **customerrors** | Serve custom error pages by status code |
| **recovery** | Recover from panics and return 500 instead of crashing |
| **forwardedheaders** | Trust and propagate `X-Forwarded-*` headers |
| **observability** | Distributed tracing spans (OpenTelemetry, Jaeger, Zipkin) |
| **metrics** | Prometheus, Datadog, StatsD, InfluxDB, OTLP metrics |
| **accesslog** | Structured access logging (JSON, CLF) |
| **capture** | Capture request/response sizes for metrics |
| **snicheck** | Validate TLS SNI against allowed hostnames |
| **tcp** | TCP-level middlewares (IP allowlist, in-flight limit) |

Middlewares are applied via Kubernetes Ingress annotations:

```yaml
metadata:
  annotations:
    hanzo.ai/ingress-ratelimit-average: "100"
    hanzo.ai/ingress-ratelimit-burst: "200"
```

Or via TOML/YAML configuration for non-Kubernetes providers.

## Kubernetes Deployment

### IngressClass

Hanzo Ingress registers as the default IngressClass on the cluster:

```yaml
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata:
  name: ingress
  annotations:
    ingressclass.kubernetes.io/is-default-class: "true"
spec:
  controller: ingress.k8s.io/ingress-controller
```

Any Ingress resource without an explicit `ingressClassName` is automatically picked up.

### K8s Manifests

```
k8s/hanzo/
  rbac.yaml             # ServiceAccount, ClusterRole, ClusterRoleBinding
  ingressclass.yaml     # IngressClass "ingress" (default)
  middlewares.yaml      # security-headers Middleware CRD
```

The Deployment and its Service are declared in `hanzoai/universe`
(`infra/k8s/ingress/`), which is the one place that says what runs. A copy
here would be a second answer to that question, and the copy that was here
described a different workload than the one the cluster runs.

### Creating Ingress Resources

Once deployed, create standard Kubernetes Ingress resources to route traffic:

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: my-service
  namespace: hanzo
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt
spec:
  ingressClassName: ingress
  tls:
  - hosts:
    - my-service.hanzo.ai
    secretName: my-service-tls
  rules:
  - host: my-service.hanzo.ai
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: my-service
            port:
              number: 8080
```

## Production Deployment

The workload Deployment and Service are declared in `hanzoai/universe` (`infra/k8s/ingress/`, pinned by immutable image digest) and reconciled by `cd.hanzo.ai`. Cluster-level prerequisites live in `k8s/hanzo/` (RBAC, default `IngressClass`, `security-headers` Middleware).

TLS defaults enforce strict post-quantum TLS 1.3 (`MLKEM1024` + `ML-DSA-65`, CA `/etc/hanzo/pki/ca.crt`; zero classical EC curves) with native Pure-PQ binary ZAP healthchecks and Quasar HA lease observation (`:9999`).

### Deploy / Verify

```bash
kubectl apply -f k8s/hanzo/
kubectl -n hanzo get pods -l app.kubernetes.io/name=ingress
kubectl -n hanzo logs -l app.kubernetes.io/name=ingress --tail=100 -f
```

### Routed Domains

| Domain | Backend Service |
|--------|-----------------|
| `hanzo.ai` | hanzo-app |
| `api.hanzo.ai`, `llm.hanzo.ai` | Hanzo Gateway |
| `hanzo.id` | IAM |
| `kms.hanzo.ai` | KMS |
| `platform.hanzo.ai` | Platform |
| `console.hanzo.ai` | Console |
| `cloud.hanzo.ai` | Cloud |

## Service Discovery

Hanzo Ingress supports multiple provider backends:

| Provider | Description |
|----------|-------------|
| **Kubernetes Ingress** | Watches `networking.k8s.io/v1` Ingress resources (primary) |
| **Kubernetes CRD** | Watches IngressRoute and related custom resources |
| **Kubernetes Gateway API** | Watches Gateway API resources |
| **File** | Static TOML/YAML configuration files |

Production runs with the Kubernetes Ingress, Kubernetes CRD and File providers.

## Configuration

### CLI Flags (Production)

```bash
./hanzo-ingress \
  --providers.kubernetesingress=true \
  --providers.kubernetesingress.ingressendpoint.publishedservice=hanzo/hanzo-ingress \
  --providers.kubernetesingress.allowemptyservices=true \
  --entrypoints.web.address=:80 \
  --entrypoints.websecure.address=:443 \
  --entrypoints.websecure.http.tls=true \
  --ping=true \
  --ping.entryPoint=web \
  --api.dashboard=false \
  --log.level=INFO \
  --accesslog=true
```

### Configuration File

```toml
[entryPoints]
  [entryPoints.web]
    address = ":80"
  [entryPoints.websecure]
    address = ":443"
    [entryPoints.websecure.http.tls]

[providers]
  [providers.kubernetesIngress]
    [providers.kubernetesIngress.ingressEndpoint]
      publishedService = "hanzo/hanzo-ingress"

[ping]
  entryPoint = "web"

[log]
  level = "INFO"

[accessLog]
```

See the sample configuration files in the repository root for full examples.

## Repository Structure

```
cmd/                    # Binary entry point
internal/               # Core routing, middleware, provider logic
pkg/                    # Public packages and configuration types
webui/                  # Built-in dashboard (React)
k8s/
  hanzo/                # Cluster-level K8s manifests (Deployment lives in hanzoai/universe)
    rbac.yaml           # ServiceAccount + ClusterRole
    ingressclass.yaml   # IngressClass "ingress" (default)
    middlewares.yaml    # security-headers Middleware CRD
integration/            # Integration test suite
contrib/                # Community contributed configs
docs/                   # Extended documentation
Dockerfile              # Multi-stage build (Node webui + Go binary)
Makefile                # Build, test, Docker targets
```

## PaaS Integration

Hanzo Ingress serves as the ingress layer for [Hanzo Platform](https://github.com/hanzoai/platform) (PaaS). Applications deployed through the platform automatically get:

- Ingress resource creation with proper host rules
- TLS certificate provisioning
- Load balancing across application replicas
- Access logging and metrics

## Documentation & Links

- [hanzo.ai/ingress](https://hanzo.ai/ingress) — Hanzo Ingress product page
- [docs.hanzo.ai/docs/ingress](https://docs.hanzo.ai/docs/ingress) — Hanzo Ingress documentation
- [platform.hanzo.ai](https://platform.hanzo.ai) — Hanzo Platform console

## Related Projects

Hanzo Ingress is part of the Hanzo AI infrastructure stack:

| Project | Role | Repository |
|---------|------|------------|
| [**Hanzo Ingress**](https://github.com/hanzoai/ingress) | L7 reverse proxy, TLS termination, load balancing | `hanzoai/ingress` |
| [**Hanzo Gateway**](https://github.com/hanzoai/gateway) | Trust boundary for the API — identity, rate limiting, circuit breaking | `hanzoai/gateway` |
| [**Hanzo Engine**](https://github.com/hanzoai/engine) | GPU inference engine, model serving | `hanzoai/engine` |
| [**Hanzo Edge**](https://github.com/hanzoai/edge) | On-device inference runtime (mobile, web, embedded) | `hanzoai/edge` |

```
Internet -> Ingress (TLS/L7) -> Gateway (identity) -> Cloud API -> Engine (inference) / Services
                                                          Edge (on-device, client-side)
```

## License

MIT — see [LICENSE.md](LICENSE.md) and [NOTICE](NOTICE) for full license terms and
third-party copyright notices.

## Hanzo HA & Quasar Consensus architecture

Hanzo Ingress (`hanzoai/ingress`) is the unified L4/L7 traffic plane with native Quasar consensus-backed writer pinning and protocol-aware failover coordinated by Hanzo HA (`hanzo.ai/ha`, backed by `lux.network/consensus/protocol/quasar`). The standalone `hanzo-ha-proxy` is transitional and is being retired and absorbed into `hanzoai/ingress` once parity tests pass. Rendezvous hashing in `hanzo.ai/ha` proposes placement preferences only; Quasar/Kine coordination provides fenced writer ownership. Routing and health checks never grant writer authority; the storage mutation boundary enforces fencing. See [HIP-0125](https://github.com/hanzoai/hips/blob/main/HIPs/hip-0125-consensus-plugin-placement-platform.md) and [HIP-0520](https://github.com/hanzoai/hips/blob/main/HIPs/hip-0520-serving-topology.md).
