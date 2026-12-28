# VeilBreak Deployment & Upstream Handoff Reference

## Express Middleware Integration

```javascript
const express = require("express");
const { createVeilBreakMiddleware } = require("veilbreak/middleware");

const app = express();
app.use(
  createVeilBreakMiddleware({
    mode: "balanced",
    hardness: "hardened",
    protectedPaths: ["/api"],
    trustProxy: ["127.0.0.1", "10.0.0.0/8"],
    stealthMode: true,
    enablePlayground: false,
    exposeDebugHeaders: false,
  })
);
```

## Signed Upstream Handoff (`VB_VERIFIED_V1`)

1. Generate one shared `>= 32`-byte UTF-8 secret (for example `openssl rand -hex 32`) and export it to `VEILBREAK_UPSTREAM_SIGN_KEY` on VeilBreak.
2. When forwarding to `vibe-slayer serve` or `serve-3d`, export the same secret to `VS_VEILBREAK_KEY` (which automatically enables `X-VeilBreak-Verified` enforcement without passing `--require-veilbreak-key <KEY>` on CLI argv) and pass explicit `--trust-proxy` CIDRs (for example `--trust-proxy "127.0.0.1/32"`).
3. VeilBreak strips any client-supplied `X-VeilBreak-Verified` header and attaches a fresh 30-second HMAC-signed `VB_VERIFIED_V1` header only after browser verification passes.

## Scaling & Companion Pairing

- **Multi-worker / clustered Node.js**: Back single-use ticket and ban state with sticky sessions or a shared `store` adapter (such as Redis) so tickets issued by worker A verify cleanly on worker B.
- **Replay & flood defense**: Pair VeilBreak with ProxySnare (`proxysnare/unified`) for per-request `PS_ECDH_V2` payload signing and blind server telemetry (`evaluateBlindTelemetry`), alongside standard server-side auth and rate limiting.
