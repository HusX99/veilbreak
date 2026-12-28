---
name: veilbreak-protect
description: >-
  Deployment playbook for VeilBreak reverse proxy (veilbreak protect), Express
  middleware (veilbreak/middleware), standalone SRI gate/snippet emission,
  <veil-break> custom elements, and signed VB_VERIFIED_V1 upstream handoff
  headers. Use when putting VeilBreak in front of web apps or APIs with silent
  human UX, explicit proxy trust, stealth hardening, and isolated ban files.
compatibility: Requires Node.js 20+ (zero external runtime dependencies).
license: Apache-2.0
---

# VeilBreak Production Deployment & Handoff

Deploy VeilBreak as a standalone reverse proxy, Express middleware, or `<veil-break>` widget gate while preserving silent zero-FP browsing for real users.

## Verified Commands

Every command and flag below matches live `veilbreak --help` output:

```bash
# Protect an upstream app (auto-injects /__veilbreak/gate.js into HTML responses)
veilbreak protect \
  --target "http://127.0.0.1:3000" \
  --port "8080" \
  --mode "balanced" \
  --hardness "hardened" \
  --paths "/api" \
  --trust-proxy "127.0.0.1,10.0.0.0/8" \
  --ban-file "/var/lib/veilbreak/veilbreak-bans.json" \
  --stealth \
  --no-playground \
  --no-debug-headers

# Emit standalone browser gate script + SRI digest or pasteable HTML snippet
veilbreak gate --mode "balanced" --paths "/api" --sri --out "./veilbreak-gate.js"
veilbreak snippet --mode "balanced"
```

## Express Middleware & `<veil-break>` Note

When mounting `createVeilBreakMiddleware` from `"veilbreak/middleware"`, direct middleware does **not** auto-inject HTML. Include `<script src="/__veilbreak/gate.js" data-mode="balanced" data-block-page="false"></script>` in your templates (and optionally wrap non-secret widgets in `<veil-break mode="balanced">...</veil-break>` only when `--stealth` is off).

## Non-Negotiable Production Guardrails

- **Stealth & zero debug leaks**: Always pass `--stealth` (hides `window.VeilBreak` globals and disables `<veil-break>`), `--no-debug-headers`, and `--no-playground` in production.
- **Silent human UX**: Never add blocking cursor/tap modals on page loads; use `--mode "balanced"` on public consumer sites so Safari zoom, Brave Shields, Firefox RFP, screen readers, and iOS/Android social in-app browsers pass silently.
- **Zero production Playwright bypasses**: Restrict Playwright UI verification strictly to loopback (`127.0.0.1`) dev servers; never leave dev bypass flags in production.
- **Explicit proxy trust & isolated bans**: Always pass explicit IP/CIDR allowlists to `--trust-proxy` behind Nginx/Caddy/Cloudflare/ALB, and keep `--ban-file` separate from any `proxysnare` daemon.
- **Signed upstream handoff (`VB_VERIFIED_V1`)**: Supply a `>= 32`-byte UTF-8 secret via the `VEILBREAK_UPSTREAM_SIGN_KEY` environment variable (never CLI argv) so verified requests carry signed `X-VeilBreak-Verified` headers and client-forged headers are stripped.
- **Honest security boundary**: VeilBreak gates browser `fetch()` and async XHR routes against automated, headless, and stealth browsers. It does not stop manual request edits in an intercepting proxy, high-volume unique-request floods, or real-OS manual input — pair with ProxySnare (`proxysnare/unified`), server-side auth, and rate limiting.

See [references/deployment-guardrails.md](references/deployment-guardrails.md) for Express middleware integration, multi-worker store scaling, and `VB_VERIFIED_V1` upstream verification.
