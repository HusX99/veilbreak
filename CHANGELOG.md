# Changelog

All notable changes to **VeilBreak** are documented in this file.
This project adheres to strict `MAJOR.MINOR.PATCH` Semantic Versioning and is licensed under the **Apache License 2.0**.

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
