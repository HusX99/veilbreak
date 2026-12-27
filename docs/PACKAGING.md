# Packaging & Distribution Guide

[Back to README](../README.md) | [Beginner's Guide](./getting-started-beginners.md) | [Browser Checks & Threat Model](./invariants-and-threat-model.md)

VeilBreak ships as a zero-dependency Node.js 20+ CLI, reverse-proxy middleware, and browser integrity SDK across four distribution channels:

- **npm / npx** — published via OIDC Trusted Publishing with `--provenance` (`veilbreak`, strict allowlist tarball excluding tests, benchmarks, assets, and packaging templates)
- **Multi-Arch OCI Container (GHCR)** — `ghcr.io/husx99/veilbreak` (`linux/amd64` & `linux/arm64`), non-root hardened runtime with dual-arch Trivy CRITICAL CVE scans and SLSA build provenance
- **GitHub Releases Standalone Bundles** — single-file executable CLI (`veilbreak-cli.cjs`), strict & balanced browser gate bundles (`veilbreak-gate.js`, `veilbreak-gate.balanced.js`, each under 145 KB), `SRI.txt`, CycloneDX SBOM (`veilbreak-sbom.cdx.json`), npm tarball (`veilbreak-<version>.tgz`), unified `SHA256SUMS.txt`, keyless Cosign signature (`SHA256SUMS.txt.sigstore.json`), and SLSA build provenance
- **Package Managers** — Homebrew (`HusX99/homebrew-tap`), Scoop (`HusX99/scoop-bucket`), and Arch Linux AUR (`veilbreak-bin`), all automatically synced on release tag publish from verified GitHub Release assets

All release files are published on [GitHub Releases](https://github.com/HusX99/veilbreak/releases).

## Installing VeilBreak

### npm / npx (Node.js 20+)

```bash
npm install veilbreak
npx veilbreak explain "block stealth browsers on http://localhost:3000" --json
```

### Multi-Arch OCI Container (GHCR)

Published for `linux/amd64` and `linux/arm64` as a non-root (`USER node`) image with unused package managers stripped:

```bash
docker run --rm "ghcr.io/husx99/veilbreak:latest" --help

# Protect an upstream app reachable from the container on port 3000
docker run --rm --add-host=host.docker.internal:host-gateway -p 8080:8080 \
  "ghcr.io/husx99/veilbreak:latest" \
  protect --host 0.0.0.0 --target "http://host.docker.internal:3000" --port 8080 --mode balanced
```

Inside the container, standalone browser gate assets and license files live at:

| Path | Mode | Contents |
| :--- | :-: | :--- |
| `/usr/local/bin/veilbreak` | `0755` | Standalone zero-dependency CLI (`veilbreak-cli.cjs`) |
| `/usr/share/veilbreak/veilbreak-gate.js` | `0644` | Strict standalone browser gate (< 145 KB) |
| `/usr/share/veilbreak/veilbreak-gate.balanced.js` | `0644` | Balanced standalone browser gate (< 145 KB) |
| `/usr/share/veilbreak/SRI.txt` | `0644` | SHA-384 Subresource Integrity hashes and `<script>` tags |
| `/usr/share/licenses/veilbreak/LICENSE` | `0644` | Apache License 2.0 |

### Standalone Release Bundle (GitHub Releases)

Download the single-file CLI directly on any OS with Node.js 20+:

```bash
VER="2.6.1"
BASE="https://github.com/HusX99/veilbreak/releases/download/v${VER}"
curl -fsSLO "${BASE}/veilbreak-cli.cjs"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
sha256sum -c --ignore-missing SHA256SUMS.txt
chmod +x ./veilbreak-cli.cjs
./veilbreak-cli.cjs --help
```

### Homebrew (macOS & Linux)

Formula template: `packaging/homebrew/veilbreak.rb` (auto-synced to `HusX99/homebrew-tap` on release):

```bash
brew tap HusX99/tap
brew install HusX99/tap/veilbreak
veilbreak --help
```

### Scoop (Windows)

Manifest template: `packaging/scoop/veilbreak.json` (auto-synced to `HusX99/scoop-bucket` on release):

```powershell
scoop bucket add husx99 "https://github.com/HusX99/scoop-bucket"
scoop install "husx99/veilbreak"
veilbreak --help
```

### Arch Linux (AUR)

Template: `packaging/aur/PKGBUILD` (`veilbreak-bin`, `depends=('nodejs>=20')`, auto-synced to `aur.archlinux.org/veilbreak-bin.git` on release):

```bash
yay -S veilbreak-bin
```

Or build directly from the synced AUR repository:

```bash
git clone "https://aur.archlinux.org/veilbreak-bin.git"
cd veilbreak-bin && makepkg -si
```

## Verifying Release Integrity (Cosign, SLSA & SBOM)

Every tagged release includes `SHA256SUMS.txt`, a keyless Sigstore Cosign bundle (`SHA256SUMS.txt.sigstore.json`), a CycloneDX SBOM (`veilbreak-sbom.cdx.json`), and GitHub SLSA build provenance attestations:

```bash
VER="2.6.1"
BASE="https://github.com/HusX99/veilbreak/releases/download/v${VER}"
curl -fsSLO "${BASE}/SHA256SUMS.txt"
curl -fsSLO "${BASE}/SHA256SUMS.txt.sigstore.json"
curl -fsSLO "${BASE}/veilbreak-cli.cjs"

# Verify keyless Cosign signature on SHA256SUMS.txt
cosign verify-blob \
  --bundle SHA256SUMS.txt.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/HusX99/veilbreak/\.github/workflows/release\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$' \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  SHA256SUMS.txt

# Verify file digest & GitHub SLSA provenance attestation
sha256sum -c --ignore-missing SHA256SUMS.txt
gh attestation verify veilbreak-cli.cjs --repo HusX99/veilbreak
```

Verify the multi-arch GHCR container provenance before deployment:

```bash
VER="2.6.1"
gh attestation verify "oci://ghcr.io/husx99/veilbreak:v${VER}" --repo HusX99/veilbreak
```

## Building Standalone Bundles Locally

```bash
npm run build:release
(cd dist && sha256sum -c SHA256SUMS.txt)
```

Outputs `dist/veilbreak-cli.cjs`, `dist/veilbreak-gate.js`, `dist/veilbreak-gate.balanced.js`, `dist/SRI.txt`, and `dist/SHA256SUMS.txt`.

## Rust MCP Server (`veilbreak-mcp`)

The optional read-only Rust stdio MCP server lives in `mcp/` (excluded from the zero-dependency npm tarball and package-manager releases). Build and verify it from a git checkout with Rust 1.88+:

```bash
cargo build --locked --release --manifest-path mcp/Cargo.toml
cargo test --locked --manifest-path mcp/Cargo.toml
node mcp/tests/js-parity.mjs
```

Register `veilbreak-mcp` in any MCP-compatible IDE or agent (scoped to `--root` / `VB_MCP_ROOT`; add `--allow-ban-file <path>` to opt in to inspecting a ban file outside the workspace):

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

Exposed read-only tools: `veilbreak_audit_workspace`, `veilbreak_inspect_bans`, `veilbreak_plan_config`, and `veilbreak_evaluate_signals`.
