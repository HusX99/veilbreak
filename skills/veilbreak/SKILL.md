---
name: veilbreak
description: >-
  Router and quickstart playbook for VeilBreak, a zero-dependency browser
  integrity gate that blocks Playwright, Puppeteer, Firecrawl, headless clouds,
  driverless CDP forks, and stealth anti-detect browsers across 20 cross-engine
  consistency checks. Use when choosing VeilBreak modes or hardness presets,
  running explain/demo checks, or routing to veilbreak-protect or
  veilbreak-mcp-triage.
compatibility: Requires Node.js 20+ (zero external runtime dependencies).
license: Apache-2.0
---

# VeilBreak Skill Router & Mode Selector

Pick the right VeilBreak mode and hardness posture, preview commands safely, and load only the focused module needed for deployment or read-only MCP triage.

## Choosing Mode & Hardness

| Mode / Hardness | Threshold / Scope | Best For |
| :--- | :--- | :--- |
| `--mode monitor` *(alias `observe`)* | Logs only (never blocks) | Safe staging and initial rollout |
| `--mode balanced` | Blocks at score `>= 4` | Public consumer sites, Brave, Safari, mobile & social in-app browsers |
| `--mode strict` *(default)* | Blocks at score `>= 2` | Protected APIs, active CDP detection, anti-scraping endpoints |
| `--mode paranoid` | Blocks at score `>= 2` + stricter checks | High-value flows requiring maximum hardening |
| `--hardness hardened --stealth` | Progressive IP/subnet lockout + hidden globals | Production deployments (`--stealth` disables `<veil-break>` tags) |

Full mode thresholds, adaptive PoW defaults, and ban schedules live in [references/modes-and-thresholds.md](references/modes-and-thresholds.md).

## Modular Skill Routing

Install all VeilBreak modules together (`npx skills add "HusX99/veilbreak"`) or pick one module with `--skill "<name>"`:

| Task | Focused Skill Module |
| :--- | :--- |
| Production `veilbreak protect` proxy, Express middleware, `<veil-break>`, SRI `gate`/`snippet`, `VB_VERIFIED_V1` handoff | `veilbreak-protect` |
| Read-only Rust `veilbreak-mcp` server, 21-bit signal scoring (`DEFINED_FLAG_MASK = 0x1fffff`), false-positive & ban triage | `veilbreak-mcp-triage` |

## Fast Dry-Run & Local Playground

```bash
# Preview plain-English intent safely without starting a server
veilbreak explain "block stealth browsers on http://localhost:3000 on port 8080" --json

# Launch local interactive playground at http://127.0.0.1:8089/__veilbreak/playground
veilbreak demo --port "8089" --mode "strict"

# Verify CLI flags and source test suite
veilbreak --help
npm test
```
