<div id="top" align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-hero-light.svg" />
  <img src="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-hero-light.svg" alt="VeilBreak" width="260" />
</picture>

<h1>VeilBreak</h1>

<p><strong>Zero-dependency browser integrity gate that blocks Playwright, Puppeteer, Firecrawl, and stealth browsers.</strong></p>

<p>
  <a href="https://github.com/HusX99/veilbreak/releases"><img src="https://img.shields.io/github/v/release/HusX99/veilbreak?style=for-the-badge&color=0284c7&label=Release" alt="Release" /></a>
  <a href="https://github.com/HusX99/veilbreak/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/HusX99/veilbreak/ci.yml?branch=main&style=for-the-badge&label=CI" alt="CI" /></a>
  <a href="#quickstart"><img src="https://img.shields.io/badge/Dependencies-0-0f766e?style=for-the-badge" alt="0 Dependencies" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/HusX99/veilbreak?style=for-the-badge&color=334155&label=License" alt="Apache-2.0 License" /></a>
</p>

<p>
  <a href="#quickstart">Quickstart</a> &nbsp;&bull;&nbsp;
  <a href="#how-it-works">How it works</a> &nbsp;&bull;&nbsp;
  <a href="#capabilities">Capabilities</a> &nbsp;&bull;&nbsp;
  <a href="#modes">Modes</a> &nbsp;&bull;&nbsp;
  <a href="#documentation">Docs</a>
</p>

<hr />

</div>

Stealth Playwright, driverless CDP forks, and Firecrawl hide standard bot flags and spoof User-Agents, so naive checks either miss them or break Brave, Safari, and screen-reader users. VeilBreak checks 20 cross-engine browser consistency signals in ~20 ms and gates API calls with short-lived tickets. In our 19-browser test suite, it let **2 / 2** clean desktop browsers through and blocked **17 / 17** automation tools.

## Quickstart

Needs Node.js 20+ and installs with zero external dependencies. Install via npm/npx (OIDC provenance), multi-arch GHCR container, Homebrew, Scoop, Arch AUR, or standalone GitHub Release bundles (Cosign + SLSA + CycloneDX SBOM):

```bash
# Install via npm (or run directly with npx)
npm install veilbreak

# Or run the multi-arch OCI container (linux/amd64 & linux/arm64)
docker run --rm ghcr.io/husx99/veilbreak:latest --help

# Package managers (macOS/Linux Homebrew, Windows Scoop, Arch AUR)
brew install HusX99/tap/veilbreak      # or: scoop install husx99/veilbreak | yay -S veilbreak-bin
```

See [Packaging & Distribution Guide](docs/PACKAGING.md) for standalone release bundles, Cosign/SLSA verification, and container paths.

The `protect` reverse proxy auto-injects `/__veilbreak/gate.js` into HTML pages:

```bash
# Try the local playground at http://127.0.0.1:8089/__veilbreak/playground
npx veilbreak demo --port 8089 --mode strict

# Protect any upstream app with persistent bans
npx veilbreak protect \
  --target http://127.0.0.1:3000 \
  --port 8080 \
  --mode balanced \
  --ban-file ./bans.json
```

> [!TIP]
> Preview any setup in plain English without starting a server: `node bin/veilbreak.js explain "block stealth browsers on http://localhost:3000 on port 8080"`. For production, add `--hardness hardened --no-debug-headers`.

Or mount in Express (direct middleware does not auto-inject HTML, so include the `<script>` tag in your templates):

```js
const express = require("express");
const { createVeilBreakMiddleware } = require("veilbreak/middleware");

const app = express();
app.use(createVeilBreakMiddleware({
  mode: "balanced",
  hardness: "hardened",
  protectedPaths: ["/api"],
  trustProxy: ["127.0.0.1", "10.0.0.0/8"],
  trialRateLimit: { persistPath: "./bans.json" },
}));
```

```html
<script src="/__veilbreak/gate.js" data-mode="balanced" data-block-page="false"></script>
<!-- Optional: gate a single UI widget -->
<veil-break mode="balanced"><my-pricing-widget></my-pricing-widget></veil-break>
```

### Upstream verification (`X-VeilBreak-Verified`)

When `protect` proxies to a backend app, set a shared >=32-byte UTF-8 HMAC secret via `VEILBREAK_UPSTREAM_SIGN_KEY` (prefer the environment variable over `--upstream-sign-key` so secrets never appear in process `argv` listings) or `createVeilBreakServer({ upstreamSignKey })`. VeilBreak unconditionally strips client-supplied `X-VeilBreak-Verified` headers on every proxied request and signs only verified requests in enforcing modes (`balanced`, `strict`, `paranoid`) using `VB_VERIFIED_V1`:

```bash
VEILBREAK_UPSTREAM_SIGN_KEY="$(openssl rand -hex 32)" \
  node bin/veilbreak.js protect --target http://127.0.0.1:3000 --port 8080 --mode strict
```

Verify the signed handoff header on your upstream server with `UPSTREAM_VERIFIED_HEADER`, `signUpstreamVerifiedHeader`, and `verifyUpstreamVerifiedHeader` (exported from `veilbreak` and `veilbreak/middleware`):

```js
const { UPSTREAM_VERIFIED_HEADER, verifyUpstreamVerifiedHeader } = require("veilbreak");

const check = verifyUpstreamVerifiedHeader(
  process.env.VEILBREAK_UPSTREAM_SIGN_KEY,
  req.headers[UPSTREAM_VERIFIED_HEADER.toLowerCase()],
  req.method,
  req.url
);
if (!check.ok) return res.status(403).end();
```

## How it works

```mermaid
flowchart LR
    H["Real Visitors (Chrome / Firefox / Safari / Mobile)"] --> V["VeilBreak Gate (~20 ms)"]
    B["Playwright / Firecrawl / Stealth Forks"] --> V
    V -- "Consistent browser + ticket" --> A["Your App & API"]
    V -- "Automation mismatch" --> X["403 + Escalating IP Ban"]
```

## Capabilities

<table>
  <tr>
    <td width="50%" valign="top">
      <strong>20 cross-engine browser checks</strong><br />
      Catches headless clouds, driverless CDP forks, JS/Zig headless engines, stealth plugins, and patched anti-detect browsers across Chromium, Firefox, and WebKit (17 / 17 blocked in our live test suite).
    </td>
    <td width="50%" valign="top">
      <strong>Built to avoid false positives</strong><br />
      Designed for real Chrome, Firefox, Safari zoom, Brave Shields, mobile roaming, and screen readers (2 / 2 clean desktop controls allowed).
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <strong>Flexible drop-in setup</strong><br />
      Run as a standalone reverse proxy with auto-injection, mount as Express middleware, or wrap individual UI widgets with <code>&lt;veil-break&gt;</code>.
    </td>
    <td width="50%" valign="top">
      <strong>Persistent IP and subnet bans</strong><br />
      Five ban strictness presets (<code>relaxed</code> to <code>fortress</code>) store escalating IP and subnet lockouts on disk across restarts.
    </td>
  </tr>
</table>

## Modes

| Mode | Recommended for | Summary |
| :--- | :--- | :--- |
| **`monitor`** | First rollout | Logs detections without blocking |
| **`balanced`** | Public consumer sites | Blocks Firecrawl, headless clouds, and stealth forks; mobile, Brave, and DevTools safe |
| **`strict`** *(default)* | Protected APIs & anti-scraping | Tighter detection threshold and active debugger checks |
| **`paranoid`** | Maximum hardening | Strictest thresholds and stronger anti-bot challenge |
| **`off`** | Local tests | Turns all checks off |

<details>
  <summary><strong>Full architecture diagram &amp; 19-browser benchmark</strong></summary>
  <br />
  <p align="center">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-arch-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-arch-light.svg" />
      <img src="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-arch-light.svg" alt="VeilBreak Architecture" width="100%" />
    </picture>
  </p>

| Live 19-browser test (`strict`, `benchmarks/results.json`) | Result |
| :--- | :--- |
| Clean desktop Chrome & Firefox controls | **2 / 2 allowed** (`~20 ms` median check) |
| Passive check alone (zero clicks) | **15 / 17 blocked** |
| Passive check + click behavior | **17 / 17 blocked** |

</details>

> [!NOTE]
> Because browser checks execute on the client, always pair VeilBreak with server-side auth, rate limiting, and [ProxySnare](https://github.com/HusX99/proxysnare) for replay defense.

## Ecosystem

Part of the VibeSlayer suite alongside [VibeSlayer](https://github.com/HusX99/vibe-slayer) (web, AI, 3D, and binary encryption) and [ProxySnare](https://github.com/HusX99/proxysnare) (API anti-repeater shield).

## AI Agent Skill

Install the VeilBreak skill for Claude Code, Cursor, Codex, Copilot, or Antigravity:

```bash
npx skills add HusX99/veilbreak
```

[View on skills.sh](https://skills.sh/husx99/veilbreak/veilbreak) &nbsp;&bull;&nbsp; [Skill Source](skills/veilbreak/SKILL.md) &nbsp;&bull;&nbsp; Full ecosystem skill: `npx skills add HusX99/vibe-slayer`

### MCP Server

Build the optional read-only Rust stdio MCP server from a git source checkout with Rust 1.88+ (`cargo build --locked --release --manifest-path mcp/Cargo.toml` -> `mcp/target/release/veilbreak-mcp`; `mcp/` is excluded from npm and package-manager releases) and register it in any MCP-compatible IDE or agent:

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

## Documentation

All 20 browser checks, scoring rules, ban strictness tiers, browser edge cases, and known limits live in `docs/`:

- [Beginner's Guide](docs/getting-started-beginners.md) | [Browser Checks & Threat Model](docs/invariants-and-threat-model.md) | [Packaging Guide](docs/PACKAGING.md) | [Benchmark Data](benchmarks/results.json)

## License

Apache License 2.0. See [LICENSE](LICENSE).

<p align="right"><a href="#top">Back to top</a></p>
