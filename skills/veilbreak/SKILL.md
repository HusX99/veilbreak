---
name: veilbreak
description: >-
  Operator playbook for VeilBreak, a zero-dependency browser integrity gate
  that blocks Playwright, Puppeteer, Firecrawl, headless clouds, driverless CDP
  forks, and stealth anti-detect browsers across 20 cross-engine consistency
  checks. Use when protecting web apps, public pages, APIs, or UI widgets
  against automated scrapers and stealth forks while keeping real Chrome,
  Firefox, Safari, Brave, mobile, and social in-app browser visitors working
  with silent UX.
compatibility: Requires Node.js 20+ (zero external runtime dependencies).
license: Apache-2.0
---

# VeilBreak Skill

Deploy VeilBreak as a standalone reverse proxy, Express middleware, or `<veil-break>` web component to block stealth automation while preserving zero false positives for real browsers.

## Choosing Mode & Hardness

| Mode / Hardness | Best For | Behavior |
|---|---|---|
| `--mode monitor` (alias `observe`) | Safe initial rollout | Scores telemetry and logs detections without blocking |
| `--mode balanced` | Public consumer sites, mobile & social in-app browsers | Blocks Firecrawl, headless clouds, and stealth forks; Brave, Safari, and DevTools safe |
| `--mode strict` *(default)* | Protected APIs & anti-scraping endpoints | Tighter detection thresholds and active debugger checks |
| `--mode paranoid` | Maximum hardening on high-value flows | Strictest thresholds and stronger challenge enforcement |
| `--hardness hardened --stealth` | Production deployments | Progressive IP/subnet ban escalation (`--hardness`) plus hidden client globals and silent block handling (`--stealth`; disables `<veil-break>` custom elements) |

## Verified Commands

Every command and flag below matches live `veilbreak --help` output:

```bash
# Preview plain-English intent safely without starting a server
veilbreak explain "block stealth browsers on http://localhost:3000 on port 8080" --json

# Launch local interactive playground at http://127.0.0.1:8089/__veilbreak/playground
veilbreak demo --port 8089 --mode strict

# Protect an upstream app (auto-injects /__veilbreak/gate.js into HTML)
veilbreak protect \
  --target http://127.0.0.1:3000 \
  --port 8080 \
  --mode balanced \
  --hardness hardened \
  --paths /api \
  --trust-proxy 127.0.0.1,10.0.0.0/8 \
  --ban-file /var/lib/veilbreak/veilbreak-bans.json \
  --stealth \
  --no-playground \
  --no-debug-headers

# Emit standalone browser gate script + SRI digest or HTML snippet
veilbreak gate --mode balanced --paths /api --sri --out ./veilbreak-gate.js
veilbreak snippet --mode balanced
```

When mounting directly in Express (`const { createVeilBreakMiddleware } = require("veilbreak/middleware")`), direct middleware does **not** auto-inject HTML — include `<script src="/__veilbreak/gate.js" data-mode="balanced" data-block-page="false"></script>` (and optionally wrap individual UI widgets in `<veil-break mode="balanced">...</veil-break>` when `--stealth` is off).

## Non-Negotiable Security & UX Guardrails

- **Stealth client posture & no debug leaks**: Enable `--stealth` (hides `window.VeilBreak` globals and renders silent blocks) and `--no-debug-headers` in production; disable `/__veilbreak/playground` with `--no-playground`. For 100% server-side blind telemetry judging (`evaluateBlindTelemetry`), pair with `proxysnare/polymorphic`.
- **Silent human UX**: Never add blocking cursor/tap interstitial modals on page loads or route switches; keep `balanced` mode for public traffic so Safari zoom, Brave Shields, screen readers, and iOS/Android social in-app browsers pass without friction.
- **Zero production Playwright bypasses**: Never leave dev bypass flags or tokens in production deployments; restrict Playwright UI checks strictly to loopback (`127.0.0.1`) local dev servers.
- **Explicit proxy trust & isolated bans**: Pass explicit IP/CIDR allowlists to `--trust-proxy` behind reverse proxies, and keep `--ban-file` separate from any `proxysnare` daemon.
- **Pair for replay defense**: Browser checks run client-side; pair VeilBreak with server-side authentication, rate limiting, and ProxySnare (`proxysnare/unified`) to stop HTTP Repeater replay. When forwarding to a verifying upstream, pass a >= 32-byte shared HMAC secret via the `VEILBREAK_UPSTREAM_SIGN_KEY` environment variable (avoid passing secrets on the command line) so verified requests carry signed `X-VeilBreak-Verified` (`VB_VERIFIED_V1`) handoff headers and client-forged headers are stripped.

## MCP Server (Read-Only Rust Stdio)

Build the standalone `#![forbid(unsafe_code)]`, Apache-2.0 Rust stdio MCP server (`2025-11-25` stateful + `2026-07-28` `server/discover` & `_meta` stateless parity) from a source checkout via `cargo build --locked --release --manifest-path mcp/Cargo.toml` (produces `mcp/target/release/veilbreak-mcp`; excluded from the zero-dependency npm tarball).

- **Strictly read-only tools**: `veilbreak_audit_workspace`, `veilbreak_inspect_bans`, `veilbreak_plan_config`, and `veilbreak_evaluate_signals`.
- **MCP vs CLI boundary**: Use `veilbreak-mcp` for workspace posture audits, persistent ban inspection (opt in to out-of-workspace files via `--allow-ban-file <ABS_PATH>`), config planning, and offline signal triage; keep long-running proxies (`protect`, `demo`) in CLI workflows and never pass `VEILBREAK_UPSTREAM_SIGN_KEY` in MCP arguments.

```json
{
  "mcpServers": {
    "veilbreak": {
      "command": "/path/to/veilbreak/mcp/target/release/veilbreak-mcp",
      "args": ["--root", "/absolute/path/to/project"]
    }
  }
}
```

## Verification

```bash
# Verify CLI and plain-English dry-run output
veilbreak --help
veilbreak explain "block stealth browsers on http://localhost:3000" --json

# Run full test suite from a source checkout
npm test
```
