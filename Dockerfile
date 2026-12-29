# syntax=docker/dockerfile:1

# ---- Stage 1: Build WebUI dashboard ----
FROM --platform=$BUILDPLATFORM node:24-alpine3.22@sha256:191c9f0080fcbbc6547a85dc0ff7988072214a355aabdc1d2ec55a7dae5eea8a AS webui

RUN corepack enable && corepack prepare pnpm@9.15.0 --activate

WORKDIR /src/webui
COPY webui/package.json webui/pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY webui/ ./
RUN pnpm build

# ---- Stage 2: Build Go binary ----
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
ENV GOTOOLCHAIN=local

RUN apk add --no-cache git tzdata ca-certificates

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=v1.10.37

WORKDIR /src
# Public source on Factory includes revisions absent from the GitHub mirror.
# The checked-in module sums pin the same bytes in CI and the image build.
ENV GOPRIVATE=hanzo.ai/*,zap-proto.io/*,github.com/hanzoai/*,github.com/hanzozt/*,github.com/luxfi/* \
    GIT_CONFIG_COUNT=2 \
    GIT_CONFIG_KEY_0=url.https://factory.hanzo.ai/hanzoai/.insteadOf \
    GIT_CONFIG_VALUE_0=https://github.com/hanzoai/ \
    GIT_CONFIG_KEY_1=url.https://factory.hanzo.ai/hanzozt/.insteadOf \
    GIT_CONFIG_VALUE_1=https://github.com/hanzozt/ \
    GIT_TERMINAL_PROMPT=0
# Copy go.mod, go.sum, and the local replace target first for layer caching.
COPY go.mod go.sum ./
COPY pkg/config/dynamic/ext/ ./pkg/config/dynamic/ext/
RUN --mount=type=cache,target=/go/pkg/mod \
    go mod download

# Copy full source.
COPY . .
# Overlay built webui assets.
COPY --from=webui /src/webui/static ./webui/static

RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    GOEXPERIMENT=jsonv2 CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -mod=readonly \
    -ldflags="-w -s \
      -X hanzo.ai/ingress/pkg/version.Version=${VERSION} \
      -X hanzo.ai/ingress/pkg/version.Codename=hanzo \
      -X hanzo.ai/ingress/pkg/version.BuildDate=$(date -u '+%Y-%m-%d_%I:%M:%S%p')" \
    -o /hanzo-ingress ./cmd/ingress && \
    em=$(od -An -tx1 -j18 -N1 /hanzo-ingress | tr -d ' \n') && \
    case "${TARGETARCH}" in \
      amd64) [ "$em" = "3e" ] || { echo "FATAL: expected x86-64 (0x3e) for amd64, got 0x$em" >&2; exit 1; } ;; \
      arm64) [ "$em" = "b7" ] || { echo "FATAL: expected aarch64 (0xb7) for arm64, got 0x$em" >&2; exit 1; } ;; \
    esac

# ---- Stage 3: Runtime ----

# What the scratch stage copies in place of adduser and mkdir, which it lacks.
RUN printf 'ingress:x:1000:1000::/:/sbin/nologin\n' > /etc/passwd.ingress && \
    printf 'ingress:x:1000:\n' > /etc/group.ingress && \
    mkdir -p /emptytmp && chmod 1777 /emptytmp

# THE IMAGE IS THE BINARY.
#
# hanzo-ingress is CGO_ENABLED=0 and statically linked, so it takes nothing from
# a host. Alpine was supplying three things and none of them survives inspection:
#
#   ca-certificates and tzdata are DATA the binary reads, and they copy.
#   The account is two files the kernel reads to name a uid it already enforces.
#   libcap-utils existed for ONE line, `setcap cap_net_bind_service=+ep`.
#
# THE FILE CAPABILITY IS REDUNDANT AND THAT IS MEASURED, not assumed. The live
# deployment runs with securityContext capabilities `add: [NET_BIND_SERVICE],
# drop: [ALL]` — the orchestrator grants the capability to the process, so a
# capability baked into the file grants nothing it does not already have. The
# image's own ports are unprivileged anyway (8080/8443, mapped by the Service),
# which is the arrangement the line below the EXPOSE has always described.
#
# The one posture this changes is `docker run` as a non-root user binding :80
# directly, with no --cap-add. That is not how this is deployed, and the remedy
# there is --cap-add=NET_BIND_SERVICE rather than a capability in the artifact.
FROM scratch

LABEL org.opencontainers.image.source="https://github.com/hanzoai/ingress"
LABEL org.opencontainers.image.title="Hanzo Ingress"
LABEL org.opencontainers.image.description="Cloud-native reverse proxy and load balancer for Hanzo infrastructure"

# Data, read by the binary, executed by nothing.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo

# The account. scratch has no adduser, so the two files it would have written are
# written in the builder and copied.
COPY --from=builder /etc/passwd.ingress /etc/passwd
COPY --from=builder /etc/group.ingress /etc/group

# /tmp, owned by the account. The VOLUME below replaces it at run time; this is
# what the image holds when nothing is mounted, and scratch has no mkdir.
COPY --from=builder --chown=1000:1000 /emptytmp /tmp

COPY --from=builder /hanzo-ingress /hanzo-ingress

# Bind to unprivileged ports; K8s Service/DaemonSet maps 80->8080, 443->8443
EXPOSE 8080 8443
VOLUME ["/tmp"]
USER 1000:1000
ENTRYPOINT ["/hanzo-ingress"]
