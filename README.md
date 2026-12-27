<div id="top" align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-hero-light.svg" />
  <img src="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-hero-light.svg" alt="VeilBreak" width="260" />
</picture>

<h1>VeilBreak</h1>

<p><strong>Silent anti-bot gate for Node.js that blocks AI reverse-engineering agents, headless scrapers, and stealth browsers without CAPTCHAs.</strong></p>

<p>
  <a href="https://github.com/HusX99/veilbreak/releases"><img src="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/badges/version.svg" alt="Release" /></a>
  <a href="https://github.com/HusX99/veilbreak/actions/workflows/ci.yml"><img src="https://github.com/HusX99/veilbreak/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI" /></a>
  <a href="#quickstart"><img src="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/badges/deps.svg" alt="0 Dependencies" /></a>
  <a href="LICENSE"><img src="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/badges/license.svg" alt="Apache-2.0 License" /></a>
</p>

<p>
  <a href="#why-veilbreak">Why VeilBreak</a> &nbsp;&bull;&nbsp;
  <a href="#quickstart">Quickstart</a> &nbsp;&bull;&nbsp;
  <a href="#how-it-works">How it works</a> &nbsp;&bull;&nbsp;
  <a href="#modes">Modes</a> &nbsp;&bull;&nbsp;
  <a href="#benchmarks">Benchmarks</a> &nbsp;&bull;&nbsp;
  <a href="#documentation">Docs</a>
</p>

<hr />

</div>

<details open>
<summary>

## Why VeilBreak

</summary>

Modern scrapers and **vibe reverse engineering** agents (such as [`reverse-engineer-anything`](https://github.com/morluto/rea)) no longer just curl your HTML—they launch automated browsers or attach a remote debugger to a real Chrome window to copy your site and live API responses. Traditional defenses either miss stealth tools or throw annoying CAPTCHAs and popups at legitimate visitors.

**Think of VeilBreak as a silent bouncer who watches how guests walk instead of demanding a puzzle.** In ~20 ms, it checks whether a visitor is a genuine browser or an automated imitation. Real visitors on Chrome, Firefox, Safari, Brave, mobile devices, and screen readers walk straight in with zero popups, while automated scrapers and remote-controlled browsers receive a `403`.

</details>

<details open>
<summary>

## Quickstart

</summary>

Requires **Node.js 20+** and installs with **zero external dependencies**.

```bash
# Launch the interactive local playground
npx veilbreak demo --port 8089
```

Open `http://127.0.0.1:8089/__veilbreak/playground` in a regular browser with DevTools closed (or pass `--allow-devtools` while inspecting).

Put VeilBreak in front of any existing backend app (automatically injects the browser gate into HTML pages):

```bash
npx veilbreak protect --target "http://127.0.0.1:3000" --port 8080 --mode "balanced"
```

> **Tip:** Preview a configuration in plain English without starting a server: `npx veilbreak explain "block stealth browsers on http://localhost:3000 on port 8080"`.

Need Express middleware, the `<veil-break>` Web Component, Docker, Homebrew, Scoop, AUR, or signed upstream headers (`X-VeilBreak-Verified`)? See [Beginner's Guide](docs/getting-started-beginners.md) and [Packaging Guide](docs/PACKAGING.md).

</details>

<details>
<summary>

## How it works

</summary>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-flow-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-flow-light.svg" />
    <img src="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-flow-light.svg" alt="How VeilBreak works: web traffic passes through VeilBreak's 20 browser checks, single-use tickets and click proofs, and repeat-IP lockouts so real visitors pass silently in ~20 ms while bots receive 403 blocks and 429 IP lockouts" width="100%" />
  </picture>
</p>

- **Silent for humans:** No CAPTCHAs, puzzles, or interstitial screens—built to respect Brave Shields, Safari, mobile roaming, keyboard navigation, and screen readers.
- **20 cross-engine browser checks:** Catches headless clouds, stealth plugins, active remote debuggers, and patched anti-detect browsers across passive probes and click behavior.
- **Drop-in deployment:** Run as a zero-code reverse proxy in front of any backend, mount as Express middleware, or gate a single widget with `<veil-break>`.
- **Escalating IP and subnet bans:** Five ban-escalation levels (`relaxed` to `fortress`) persist repeat-offender lockouts to disk across restarts.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-arch-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-arch-light.svg" />
    <img src="https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/veilbreak-arch-light.svg" alt="VeilBreak Architecture: untrusted browsers cross the trust boundary into VeilBreak Gate, which issues single-use PoW tickets back to clients, verifies 20 browser checks, click physics, request headers, and unified VB_HS_V3/V4 proofs, forwards real users to upstream apps with optional VB_VERIFIED_V1 HMAC, and blocks bots with 403 denies or 429 IP and /24 /48 lockouts" width="100%" />
  </picture>
</p>

</details>

<details>
<summary>

## Modes

</summary>

| Mode | Recommended for | Summary |
| :--- | :--- | :--- |
| **`monitor`** | First rollout | Logs detections without blocking |
| **`balanced`** | Public consumer sites | Blocks headless clouds and multi-signal stealth tools; mobile, Brave, and DevTools safe |
| **`strict`** *(default)* | Protected APIs & anti-scraping | Tighter block threshold (`>= 2`), active debugger checks, and auto-block |
| **`paranoid`** | Maximum hardening | Heavier 14-bit proof-of-work challenge, immediate debugger block, and headless virtual-GPU denial |
| **`off`** | Local tests | Turns all checks off |

</details>

<details>
<summary>

## Benchmarks

</summary>

### Live `reverse-engineer-anything` (REA) capture test (`v2.6.1`, `strict` mode, `rea-agents` v6.9.0, 2026-12-27)

Tested against a local web app serving a protected JSON API (`strict` blocks at score `>= 2`):

| Attack Vector | Unprotected App | With VeilBreak (`strict`) | Secrets Leaked |
| :--- | :--- | :--- | :-: |
| Automated headless capture (REA Launch) | `200 OK` — full page, JS & API captured | **`403` on `GET /`** — HTML, JS & API never served | **`0`** |
| Stealth desktop Chrome + remote debugger (REA Connect) | `200 OK` — full page, JS & API captured | **`403` on API request** — caught by live browser & debugger checks | **`0`** |
| Direct HTTP request (`curl`) | `200 OK` — full API response | **`403`** — blocked before upstream | **`0`** |

### Multi-browser matrix ([`benchmarks/results.json`](benchmarks/results.json), `v2.0.0` Linux desktop `strict` baseline)

- **Clean desktop browsers:** **`2 / 2` allowed** (`0` false positives; `10.1 ms` Chrome, `53.0 ms` Firefox)
- **Automated & stealth engines (Playwright, Puppeteer, CloakBrowser, Camoufox, Patchright, Rebrowser, Nodriver, SeleniumBase, `curl`):** **`15 / 17` blocked passively** (`19.7 ms` median across 14 JS-evaluated runs), **`17 / 17` blocked with click checks**

*Honest boundary: both benchmarks above ran in **`strict` mode** (`threshold >= 2`). In **`balanced` mode** (`threshold >= 4`), open-DevTools checks score `+1` so developer tools stay usable, passive click-teleport penalties are off, and single-signal headed forks (like Patchright/Rebrowser at score `2`) are not blocked passively—use `strict` when blocking stealth or remote-debugger capture.*

Full signal tables, `strict` vs `balanced` reconciliation, and reproduction steps live in [`docs/invariants-and-threat-model.md`](docs/invariants-and-threat-model.md).

> **Note:** Because browser checks execute in client JavaScript, a determined attacker driving a real OS browser with human-like input or forging attestations sits at the client-side limit—always pair VeilBreak with server-side auth, rate limiting, and [ProxySnare](https://github.com/HusX99/proxysnare) for replay defense.

</details>

<details>
<summary>

## Ecosystem

</summary>

Use VeilBreak standalone, or pair it with [VibeSlayer](https://github.com/HusX99/vibe-slayer) (encrypts shipped apps, models, and files at rest) and [ProxySnare](https://github.com/HusX99/proxysnare) (stops API replay and request tampering).

</details>

<details>
<summary>

## AI Agent Skill

</summary>

Install the VeilBreak skill for Claude Code, Cursor, Codex, Copilot, or Antigravity:

```bash
npx skills add HusX99/veilbreak
```

[View on skills.sh](https://skills.sh/husx99/veilbreak/veilbreak) &nbsp;&bull;&nbsp; [Skill Source](skills/veilbreak/SKILL.md) &nbsp;&bull;&nbsp; Optional read-only MCP server: [Packaging Guide](docs/PACKAGING.md#rust-mcp-server-veilbreak-mcp)

</details>

<details>
<summary>

## Documentation

</summary>

- [Beginner's Guide](docs/getting-started-beginners.md) — Plain-English commands, CLI reference, Express middleware, `<veil-break>`, and production rollout checklist
- [Browser Checks & Threat Model](docs/invariants-and-threat-model.md) — All 20 checks, scoring weights, ban presets, `X-VeilBreak-Verified` handoff, full benchmarks, and limits
- [Packaging & Distribution](docs/PACKAGING.md) — Docker, Homebrew, Scoop, AUR, release signature verification, and optional MCP server
- [Security Policy](https://github.com/HusX99/veilbreak/blob/main/SECURITY.md) — Architecture boundaries, known limits, and vulnerability reporting
- [Benchmark Data](benchmarks/results.json) — Raw archived 19-browser suite results

</details>

<details>
<summary>

## License

</summary>

Apache License 2.0. See [LICENSE](LICENSE).

</details>

<p align="right"><a href="#top">Back to top</a></p>
