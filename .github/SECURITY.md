# Security Policy

[Back to README](../README.md)

## Supported versions

Security fixes are released on the latest `2.x` version (`v2.6.2`) under Apache License 2.0.

## Scope and known boundaries

- **In scope:** Bypasses in `VB_ATTEST_V2` ticket/PoW/binding verification, `VB_VERIFIED_V1` (`X-VeilBreak-Verified`) HMAC handoff or header-stripping invariants, HTTP smuggling/path-normalization bypasses, trial rate-limiter/ban persistence vulnerabilities, and MCP workspace-jail (`mcp/`) escapes.
- **Out of scope (client-side limits):** Because browser probes run in client JavaScript, an attacker who reverse-engineers `gate.js`, forges attestations with valid PoW, or drives a genuine OS browser with human-like input sits at the fundamental client-side boundary. Always enforce authentication, authorization, and rate limiting on your server, and pair with [ProxySnare](https://github.com/HusX99/proxysnare) for replay defense. See [Browser Checks & Threat Model](../docs/invariants-and-threat-model.md#7-honest-boundaries-and-operational-caveats).

## Verifying official releases

Every release publishes `SHA256SUMS.txt`, a keyless Cosign signature (`SHA256SUMS.txt.sigstore.json`), a CycloneDX SBOM, and GitHub SLSA provenance attestations. See [Packaging & Distribution](../docs/PACKAGING.md#verifying-release-integrity-cosign-slsa--sbom).

## Reporting a vulnerability

Report suspected vulnerabilities privately via [GitHub Security Advisories](https://github.com/HusX99/veilbreak/security/advisories/new) with reproduction steps and the affected version. Reports are acknowledged within 72 hours.
