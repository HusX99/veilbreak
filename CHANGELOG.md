# Changelog

All notable changes to **VeilBreak** are documented in this file.
This project adheres to strict `MAJOR.MINOR.PATCH` Semantic Versioning and is licensed under the **Apache License 2.0**.

## [2.6.2] - 2026-12-28

### Changed
- **CI Pipeline Speed Optimization:** Added fast non-LTO CI release profile (`CARGO_INCREMENTAL=0`, `CARGO_PROFILE_RELEASE_LTO=off`, `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`) for `rust-mcp` CI checks and explicit `timeout-minutes` across CI/Security workflows.
- **Repository Root Cleanup:** Consolidated GitHub/tooling metadata (`SECURITY.md`, `renovate.json`, `.gitleaks.toml`) into `.github/`, moved `scripts/build-release.js` into `packaging/build-release.js`, removed unused badge assets (`assets/badges/{engines,invariants}.svg`), synced `packaging/{homebrew,scoop,aur}` templates, and pruned obsolete `.dockerignore` entries.
- **Modular Agent Skills & Metadata Alignment:** Shipped 3 self-contained `agentskills.io` skills (`veilbreak`, `veilbreak-protect`, `veilbreak-mcp-triage`), aligned `package.json` keywords with VeilBreak's non-fingerprinting consistency checks, and updated sibling links to `HusX99/VibeSlayer`.

## [2.6.1] - 2026-12-27

### Fixed
- **Reliable README Badges (`README.md`, `test/ci-contracts.test.js`):** Replaced external `img.shields.io` README badges (which intermittently failed with GitHub `camo` `504 Gateway Timeout`) with self-hosted `assets/badges/{version,deps,license}.svg` raw URLs and GitHub's native Actions CI workflow badge, backed by contract assertions in `test/ci-contracts.test.js`.
- **Plain-English README, Live `reverse-engineer-anything` Benchmarks & Docs Accuracy (`README.md`, `SECURITY.md`, `docs/*.md`, `assets/veilbreak-arch-*.svg`, `package.json`):** Rewrote `README.md` for clarity and quickstart-first onboarding with a real-world analogy and verified live `reverse-engineer-anything` (REA) capture benchmarks (`0` secrets leaked in Launch and stealth-UA Connect CDP modes under `strict`), synced architecture SVGs (`15` -> `20` invariants), corrected signal weights and passive click gating in `docs/invariants-and-threat-model.md`, documented all 6 CLI subcommands (`gate`, `snippet`, `--stealth`) in `docs/getting-started-beginners.md`, fixed PowerShell syntax highlighting in `docs/PACKAGING.md`, and added root `SECURITY.md`.

## [2.6.0] - 2026-12-22

### Added
- **Read-Only Rust MCP Server (`mcp/` -> `veilbreak-mcp`):** Added an Apache-2.0, `#![forbid(unsafe_code)]`, 100% read-only Model Context Protocol stdio server supporting `MCP 2025-11-25` stateful sessions plus `2026-07-28` `server/discover` and stateless `_meta` parity with 4 workspace-jailed tools (`veilbreak_audit_workspace`, `veilbreak_inspect_bans`, `veilbreak_plan_config`, `veilbreak_evaluate_signals`), live JS parity verification (`mcp/tests/js-parity.mjs`), end-to-end Rust integration tests (`mcp/tests/mcp_e2e.rs`), and `--allow-ban-file <ABS_PATH>` opt-in pinning for off-workspace ban ledgers.
- **MCP CI, Security & Release Automation:** Added Rust MCP fmt/clippy/test/JS-parity checks in `.github/workflows/ci.yml`, `cargo-deny` audit in `.github/workflows/security.yml`, and cross-platform `veilbreak-mcp` release binaries in `.github/workflows/release.yml`, while keeping the Node.js npm package 100% zero-dependency and tarball-clean (excluding `mcp/` and `skills/`).
- **Docs & Agent Skill Sync:** Documented `veilbreak-mcp` setup, JSON IDE config, and build prerequisites in `README.md`, `docs/PACKAGING.md`, and `skills/veilbreak/SKILL.md`.

## [2.5.1] - 2026-12-20

### Changed
- **Streamlined CI & Distribution Packaging:** Removed redundant duplicate CI (`.circleci/config.yml`), native Linux distro packaging (`packaging/nfpm.yaml`, `.deb`/`.rpm`/`.apk` build and `verify-packages` smoke matrix), and `flake.nix`, focusing distribution on npm/npx (OIDC `--provenance`), multi-arch GHCR OCI images (dual-arch Trivy + SLSA), GitHub Releases standalone bundles (CycloneDX SBOM + `SHA256SUMS.txt` + keyless Cosign + SLSA), and auto-synced Homebrew, Scoop, and Arch AUR packages.
- **Direct Lockstep Parity Checks in CI & Release:** Replaced `packaging/nfpm.yaml` parity checks in `.github/workflows/ci.yml` and `.github/workflows/release.yml` with lockstep version verification across `package.json`, `Dockerfile`, `assets/badges/version.svg`, `bin/veilbreak.js`, `src/browser-sdk.js`, and `CHANGELOG.md`, with matching contract assertions in `test/ci-contracts.test.js`.

## [2.5.0] - 2026-12-20

### Added
- **Cryptographic Upstream Handoff (`VB_VERIFIED_V1` / `X-VeilBreak-Verified`):** Added `UPSTREAM_VERIFIED_HEADER`, `signUpstreamVerifiedHeader`, and `verifyUpstreamVerifiedHeader` (`src/middleware.js`, `src/index.js`, and `.d.ts` declarations) plus `upstreamSignKey` / `--upstream-sign-key` / `VEILBREAK_UPSTREAM_SIGN_KEY` (`>= 32` UTF-8 bytes) on `veilbreak protect`, unconditionally stripping client-supplied `x-veilbreak-verified` headers (inside `stripHopByHop`), signing only verified enforcing requests, and zeroizing key buffers on `close()`.
- **Real Headless Browser CI Smoke Test (`test/browser-smoke.mjs`):** Added a dedicated Chromium smoke job in `.github/workflows/ci.yml` verifying `/__veilbreak/gate.js` loads and executes cleanly with zero unexpected console/page/CSP errors and blocks automated Playwright (`403 VEILBREAK_DENIED`).
- **Node ESM Runtime & Scoped Coverage Gates:** Added runtime `node --input-type=module` verification across root and all 6 subpath exports plus scoped `src/**/*.js` built-in coverage enforcement (`npm run coverage`, `>= 88%` lines).

### Changed
- **79% Smaller npm Tarball:** Excluded `assets/` from `package.json` `"files"` (switching `README.md` hero/architecture URLs to absolute GitHub raw links) and tightened tarball allowlists across CI, Security, Release, and CircleCI workflows.
- **Parallel Modular Test Suite:** Split the 22.8k-line `test/veilbreak.test.js` monolith into `test/helpers.js` + 9 domain-focused parallel test files (`~2.8x` faster `npm test` and `npm run coverage`), hardened flaky fixed-timeout waits, and expanded Windows/macOS CI test coverage.
- **Hardened Supply-Chain CI (`.github/workflows/security.yml`):** Upgraded single-pass Trivy SARIF gating to `HIGH,CRITICAL` (with `level === "error"` fallback) and replaced temp-lockfile `npm audit` with strict zero-dependency/no-lockfile assertions.

### Fixed
- **Monotonic PoW Escalation (`src/rate-limit.js`):** Fixed `effLevel = Math.max(uaStrikes, uaTier, ipTier)` so a soft UA strike cannot lower `extraPowBits` below a higher `ipTier`.

## [2.4.0] - 2026-12-15

### Added
- Expanded VeilBreak from 15 to **20 cross-engine browser consistency invariants** (`DEFINED_FLAG_MASK = 0x1fffff`), covering driverless CDP forks (Patchright, Rebrowser, Nodriver, Zendriver), C++/anti-detect forks (CloakBrowser, Camoufox), non-Chromium/Zig/JS headless engines (Lightpanda, Linkedom, Happy-DOM), AI-agent browser runners (Stagehand, Browser-Use, Steel), and TLS impersonators:
  - `ENGINE_IDENTITY_CONTRADICTION` (bit 16): cross-verifies claimed Blink/Gecko/WebKit UA against real CSS engine support (`-webkit-app-region`, `-moz-appearance`), `eval` native formatting, `Error.stack` dialect, `mozInnerScreenX`/`oscpu`, and SVG cubic Bezier geometry.
  - `UA_DATA_LIE` (bit 17): cross-verifies main-realm vs. fresh-iframe `navigator.userAgentData` brands, GREASE, Chromium major version parity, OS/platform consistency, and mobile signals (exempting unfolded Android foldables and `; wv` WebViews).
  - `MEDIA_GEOMETRY_CONTRADICTION` (bit 18): cross-verifies CSS `matchMedia` viewport width, `dppx` resolution, and pointer/hover capabilities against JS geometry (exempting pinch/browser zoom, DeX/desktop-mode, and Firefox overrides).
  - `RUNTIME_INJECTION_LEAK` (bit 19): detects driverless/AI-agent/stealth globals, hex-patched ChromeDriver `$cdc_`/`$wdc_` keys, and webdriver DOM attributes without flagging legitimate Electron/CEF apps.
  - `HARDWARE_SPEC_LIE` (bit 20): validates `deviceMemory` buckets, `hardwareConcurrency`, UTC `Intl` vs. `getTimezoneOffset()` parity, and cross-vendor/cross-OS WebGL GPU coherence (exempting Windows ARM Adreno, Intel Mac NVIDIA, and Android Shield Tegra).
- Expanded Web Worker cross-realm consistency (`WORKER_REALM_CONTRADICTION`) to compare `deviceMemory`, primary language, IANA timezone, `userAgentData.platform`, JS engine stack format, and Worker-only CDP (`Runtime.enable`), while preserving 0-FP on Android Desktop-Site and iPadOS Desktop-Mode.
- Added `LINEAR_ROBOTIC_TRAJECTORY` to Stage-2 click kinematics using a zero-allocation `Float64Array` 48-point trusted-event ring buffer with horizontal, vertical, and 45-degree accessibility Mouse Keys exemptions.
- Added server-side `SEC_CH_UA_VERSION_LIE` (`+4`) and word-bounded stealth/AI-crawler UA & `x-steel-browser-` header detection (`src/probes.js`, `src/middleware.js`).

### Changed
- Upgraded `compactGeneratedJs()` to a whole-source JS tokenizer, added intrinsic tampering verification for `Math.sqrt`, `RegExp.prototype[Symbol.split]`, `matchMedia`, `CSS.supports`, and `SVGPathElement`, parallelized `OfflineAudioContext` and `permissions.query` probes, and upgraded startup precomputed `gate.js` Brotli compression to quality 10 text mode (`>3x` ratio).

## [2.3.7] - 2026-12-11

### Added
- Added standards-compliant `agentskills.io` AI Agent Skill (`skills/veilbreak/SKILL.md`, Apache-2.0 `skills/veilbreak/LICENSE`), concise one-command install section in `README.md` (`npx skills add HusX99/veilbreak` + `skills.sh` registry link), and automated skill & live CLI flag parity contract tests.

## [2.3.6] - 2026-12-11

### Changed
- Updated `Dockerfile` builder stage to `FROM --platform=$BUILDPLATFORM node:22-alpine AS builder` so pure-JS release builds run natively instead of under QEMU ARM64 emulation during multi-arch OCI publishing.
- Skipped redundant `tsc` subprocess runs on Linux Node 20 CI while keeping full `CI_REQUIRE_TSC=1` enforcement on Linux Node 22, Windows, macOS, and Release, and cached npm downloads (`--prefer-offline`) across TypeScript jobs.
- Upgraded all GitHub Actions workflows to Node 24 native pinned releases, shared the Trivy DB cache (`skip-setup-trivy` + `cache: "false"` on the second OCI arch scan, preserving `ignore-unfixed: false`), switched CircleCI Ubuntu 24.04 NodeSource verification to native `.asc` APT keyrings without `gnupg`, and trimmed redundant apt/dnf metadata overhead.
- Added automated CI/CD, Dockerfile, and SemVer lockstep contract regression tests (`test/ci-contracts.test.js`).

## [2.3.5] - 2026-12-10

### Changed
- Eliminated CI/CD duplication between GitHub Actions and CircleCI: GitHub Actions owns cross-platform Node 20/22 Linux, Windows, and macOS tests with `concurrency` guards and pinned `typescript@5.9.3` / `@types/node@22.20.8`, while CircleCI runs fast Docker-executor native packaging (`cimg/node:22.14`) and verifies installed CLI, gate assets, and probe exports across all 5 Linux distros.
- Parallelized `test` and `build` in `release.yml`, enforced strict SemVer tag validation and `prerelease` flags, gated `publish-oci` on `release` with symmetric `no-cache` dual-arch Trivy scans, pinned 100% of GitHub Actions to commit SHAs, switched `security.yml` to a single-pass Trivy FS SARIF CRITICAL gate (`vuln,secret,misconfig`) and full-history Gitleaks fallback, and pinned the official Arch AUR Ed25519 host key.

## [2.3.4] - 2026-12-10

### Changed
- Updated the repository hero emblem (`assets/veilbreak-hero-{light,dark}.svg`) with the isolated VeilBreak mark tuned for both light and dark backgrounds.

## [2.3.3] - 2026-12-10

### Changed
- Removed decorative ordinal numbers from architecture diagrams (`assets/veilbreak-arch-{light,dark}.svg`).
- Cleaned up `.gitignore` to retain only project build and runtime ignore patterns.

## [2.3.2] - 2026-12-10

### Changed
- Updated packaging and AUR release workflow maintainer metadata to `HusX <95679389+HusX99@users.noreply.github.com>`.

## [2.3.1] - 2026-12-10

### Security
- Hardened Web Worker User-Agent coherence checks, HTML comment scanning, and multi-trial rate-limiter bounds.
- Added deterministic invariant and fuzz tests (`test/fuzz-invariants.test.js`).

### Changed
- Switched repository, manifests, and packaging metadata to **Apache License 2.0**.
- Simplified `README.md` and technical documentation across `docs/`.

## [2.3.0] - 2026-12-09

### Added
- Parameterized **Hardness Profiles** (`relaxed`, `standard`, `strict`, `hardened`, `fortress`) with CLI flags (`--hardness`, `--ban-file`, `--ban-schedule`, `--ip-hard-threshold`, `--subnet-threshold`, `--tarpit-ms`) and progressive multi-trial rate limiting (`veilbreak/rate-limit`).
- Persistent atomic (`0600`) disk-backed IP and `/24` / `/48` subnet ban ledger with anti-hammering ban extension and bounded-backoff persistence retry.
- Keyed `VB_HS_V4` hardware witnesses (Canvas2D, WebGL, Audio, DOMRect), `stealthMode`, `silentReject`, `blockSoftwareWebgl`, and sandboxed fresh-realm iframe isolation.

### Security
- Fixed double-escaped native `SubtleCrypto.prototype.decrypt` regex inside the generated Web Worker probe (eliminating false `WORKER_REALM_CONTRADICTION` blocks in clean browsers).
- Eliminated CWE-352 cross-site strike poisoning by rejecting cross-site/cross-origin denials without penalizing legitimate browser strike counters.
- Added RFC 5952 IPv6 canonicalization for exact-IP and `/48` subnet keys, protected live IP bans from soft-failure eviction, separated trial-window expiry from ban-tier memory, and capped adaptive PoW escalation to match client/server solver budgets.
- Applied `blockSoftwareWebgl` consistently in balanced mode, enforced case-insensitive `Sec-CH-UA-Platform` lookup across all verifier paths, and canonicalized V4 witnesses before signing.

### Fixed
- Added strict TypeScript `.d.ts` declarations for `blockSoftwareWebgl`, `silentReject`, `hardness`, string lockout schedules, and instance `verifyHandshakeProof` options.
- Preserved `X-VB-Retry-Ticket` and `X-VB-Redirect-Get` headers on silent denials and required revalidation on `/gate.js` when the trial rate limiter is active.
- Included all new hardness/rate-limit flags in CLI `explain` / `--dry-run` natural-language previews.

## [2.2.0] - 2026-12-08

### Added
- 15 cross-engine browser invariants, Stage-2 biomechanical click kinematics, `<veil-break>` closed Shadow DOM component, `VB_HS_V3` proofs, and cross-distro packaging.
