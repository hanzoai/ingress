---
title: "Pure-PQ ZAP Backend Transport"
description: "Route internal Hanzo backends over unconditional Pure-PQ mTLS 1.3 ZAP (ALPN zap-stream/1)."
---

# Pure-PQ ZAP Backend Transport

The ingress controller dials internal Hanzo backends (such as `hanzo-cloud:9653`)
unconditionally over **Pure-PQ mTLS 1.3 ZAP** (`ML-KEM-1024` + FIPS 204 `ML-DSA`
certificates) using `zap-proto.io/go` striped multiplexing on ALPN `"zap-stream/1"`.
External client-facing HTTPS/TLS 1.3 (`X25519MLKEM768` / `MLKEM1024`) is unchanged.

## Route configuration (first-class URL schemes)

Point any backend service URL at `zap+pq://` or `zap://` (no `INGRESS_ZAP_BACKENDS`
environment variable required):

```yaml
http:
  services:
    cloud:
      loadBalancer:
        passHostHeader: true
        responseForwarding:
          flushInterval: "-1"
        servers:
          - url: "zap+pq://cloud.hanzo.svc.cluster.local:9653"
```

Legacy host:port allowlisting via `INGRESS_ZAP_BACKENDS` continues to work and
likewise dials unconditionally over Pure-PQ mTLS 1.3.

## Pure-PQ mTLS credentials

Credentials are resolved in order:

1. `INGRESS_ZAP_TLS_CA`, `INGRESS_ZAP_TLS_CERT`, `INGRESS_ZAP_TLS_KEY` (and optional `INGRESS_ZAP_TLS_SERVER_NAME`)
2. `HANZO_ZAP_TLS_CA`, `HANZO_ZAP_TLS_CERT`, `HANZO_ZAP_TLS_KEY` (and optional `HANZO_ZAP_TLS_SERVER_NAME`)
3. `HANZO_PQ_TLS_DIR` (or `/etc/hanzo/pq-tls` when `ca.crt`, `tls.crt`, and `tls.key` are mounted)
4. `ServersTransport` TLS certificates / RootCAs

## Security invariants

- Pure-PQ TLS 1.3 (`MLKEM1024` + `ML-DSA`) is unconditional with zero opt-in toggles.
- Classical TLS (`X25519`, `P-256`, RSA/ECDSA/Ed25519 certs), hybrid `X25519MLKEM768`,
  and plaintext backends are rejected fail-closed.
- Connections are multiplexed across `zap-proto.io/go/transport.DefaultLanes()`
  striped lanes with singleflight dialing (bounded to stripe count, zero per-request
  re-handshakes).
- SSE / chunked streams deliver `FrameResponseHead` + incremental `FrameData` chunks
  immediately with `FrameEnd` drain and per-stream context cancellation.
- WebSocket / HTTP protocol upgrades bypass ZAP framing via the wrapped transport.
