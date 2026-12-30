---
title: "Pure-PQ ZAP Backend Transport"
description: "Route internal Hanzo backends over unconditional Pure Native Binary PQ mTLS 1.3 ZAP (0x82/0x83/0x84)."
---

# Pure-PQ ZAP Backend Transport

The ingress controller dials internal Hanzo backends (such as `cloud.zt:9653`)
unconditionally over **Pure Native Binary PQ mTLS 1.3 ZAP** (`ML-KEM-1024` +
FIPS 204 `ML-DSA` certificates, `NextProtos: nil`) carrying typed zero-JSON
binary ZAP frames (`OpRequest 0x82`, `OpResponse 0x83`, `StreamFrame 0x84`).
External client-facing HTTPS/TLS 1.3 (`X25519MLKEM768` / `MLKEM1024`) is unchanged.

## Route configuration (first-class URL schemes)

Point any backend service URL at `zap+pq://` or `zap://` (no `ZAP_BACKENDS`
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
          - url: "zap+pq://cloud.zt:9653"
```

Host:port allowlisting via `ZAP_BACKENDS` continues to work and
likewise dials unconditionally over Pure-PQ mTLS 1.3.

## Pure-PQ mTLS credentials

Credentials are resolved in order:

1. `ZAP_TLS_CA`, `ZAP_TLS_CERT`, `ZAP_TLS_KEY` (and optional `ZAP_TLS_SERVER_NAME`, `ZAP_TLS_INSECURE_SKIP_VERIFY`)
2. `ZAP_TLS_DIR` (or `/etc/hanzo/pq-tls` when `ca.crt`, `tls.crt`, and `tls.key` are mounted)
3. `ServersTransport` TLS certificates / RootCAs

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
