# VeilBreak Packaging & Multi-Distro Distribution Guide

VeilBreak is a zero-dependency Node.js (`>= 20.0.0`) CLI, reverse-proxy middleware, and browser integrity SDK distributed as:

- **Linux native packages** (`.deb`, `.rpm`, `.apk`) built declaratively with [`nFPM`](https://nfpm.goreleaser.com) (`packaging/nfpm.yaml`)
- **Single-file standalone CLI** (`veilbreak-cli.cjs`) + **byte-capped browser gate bundles** (`veilbreak-gate.js`, `veilbreak-gate.balanced.js`, each `< 145,000 B`) + **SHA-384 `SRI.txt`**
- **npm tarball** (`veilbreak-<version>.tgz`, strict allowlist excluding `dist/`, `packaging/`, `benchmarks/`, and `flake.nix`)
- **Cross-OS package manager manifests** for **Arch AUR**, **Homebrew Tap**, **Scoop**, and **Nix Flakes**

Every release asset is published on [GitHub Releases](https://github.com/HusX99/veilbreak/releases) alongside a unified `SHA256SUMS.txt`.

---

## 1. Installed File Layout (Linux Packages)

All native Linux packages (`arch: all` / `noarch`) install the identical, self-contained layout:

| Path | Mode | Contents |
| :--- | :-: | :--- |
| `/usr/bin/veilbreak` | `0755` | Standalone zero-dependency `veilbreak-cli.cjs` (`#!/usr/bin/env node`) |
| `/usr/share/veilbreak/veilbreak-gate.js` | `0644` | Strict standalone browser gate bundle (`< 145 KB`) |
| `/usr/share/veilbreak/veilbreak-gate.balanced.js` | `0644` | Balanced standalone browser gate bundle (`< 145 KB`) |
| `/usr/share/veilbreak/SRI.txt` | `0644` | Exact SHA-384 Subresource Integrity hashes and HTML `<script>` tags |
| `/usr/share/doc/veilbreak/LICENSE` | `0644` | MIT License |
| `/usr/share/doc/veilbreak/README.md` | `0644` | Quickstart, presets, and honest boundaries |

---

## 2. Installing on Linux, macOS & Windows

### Debian 13 (Trixie) — `.deb` (Native Node.js 20+)

```bash
VER=2.2.0
curl -fsSLO "https://github.com/HusX99/veilbreak/releases/download/v${VER}/veilbreak_${VER}-1_all.deb"
curl -fsSLO "https://github.com/HusX99/veilbreak/releases/download/v${VER}/SHA256SUMS.txt"
sha256sum -c --ignore-missing SHA256SUMS.txt
sudo apt-get update && sudo apt-get install -y "./veilbreak_${VER}-1_all.deb"
veilbreak --help
```

### Ubuntu 24.04 LTS (Noble) — `.deb` (Requires Node.js >= 20)

Ubuntu 24.04's default `universe` archive ships Node.js `18.19.x` (EOL), while VeilBreak requires Node.js `>= 20`. Configure NodeSource Node 22 LTS first, then install the `.deb`:

```bash
sudo apt-get update && sudo apt-get install -y --no-install-recommends ca-certificates curl gnupg
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
  | sudo gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg
echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" \
  | sudo tee /etc/apt/sources.list.d/nodesource.list >/dev/null
sudo apt-get update
VER=2.2.0
curl -fsSLO "https://github.com/HusX99/veilbreak/releases/download/v${VER}/veilbreak_${VER}-1_all.deb"
sudo apt-get install -y "./veilbreak_${VER}-1_all.deb"
veilbreak --help
```

### Fedora 42+ — `.rpm` (Native Node.js 22)

```bash
VER=2.2.0
curl -fsSLO "https://github.com/HusX99/veilbreak/releases/download/v${VER}/veilbreak-${VER}-1.noarch.rpm"
sudo dnf install -y "./veilbreak-${VER}-1.noarch.rpm"
veilbreak --help
```

### Rocky Linux 9 / RHEL 9 / AlmaLinux 9 — `.rpm`

Enable the official `nodejs:22` AppStream module before installing:

```bash
sudo dnf module enable -y nodejs:22
VER=2.2.0
curl -fsSLO "https://github.com/HusX99/veilbreak/releases/download/v${VER}/veilbreak-${VER}-1.noarch.rpm"
sudo dnf install -y "./veilbreak-${VER}-1.noarch.rpm"
veilbreak --help
```

### Alpine Linux 3.21+ — `.apk` (Native Node.js 22)

```bash
VER=2.2.0
curl -fsSLO "https://github.com/HusX99/veilbreak/releases/download/v${VER}/veilbreak_${VER}-r1_noarch.apk"
sudo apk add --allow-untrusted "./veilbreak_${VER}-r1_noarch.apk"
veilbreak --help
```

### Arch Linux (AUR)

Template: `packaging/aur/PKGBUILD` (`veilbreak-bin`, `depends=('nodejs>=20')`).

```bash
# Build & install locally from the repository template
mkdir -p /tmp/veilbreak-aur && cp packaging/aur/PKGBUILD /tmp/veilbreak-aur/
(cd /tmp/veilbreak-aur && makepkg -si)
```

### Nix / NixOS (Flakes — Linux & macOS)

Root `flake.nix` builds VeilBreak hermetically with `nodejs_22`:

```bash
# Run immediately without installing
nix run github:HusX99/veilbreak -- --help

# Install into your user profile
nix profile install github:HusX99/veilbreak
```

### macOS & Linux — Homebrew Tap

Formula template: `packaging/homebrew/veilbreak.rb` (for `HusX99/homebrew-tap`):

```bash
brew tap HusX99/tap
brew install HusX99/tap/veilbreak
```

### Windows — Scoop & WinGet

Scoop manifest template: `packaging/scoop/veilbreak.json` (for `HusX99/scoop-bucket`):

```powershell
scoop bucket add husx99 https://github.com/HusX99/scoop-bucket
scoop install husx99/veilbreak
veilbreak --help
```

For **WinGet** (`microsoft/winget-pkgs`), publish a `Portable` manifest wrapping `veilbreak-cli.cjs` or an npm-backed command shim referencing the versioned GitHub Release URLs and `SHA256SUMS.txt`.

### npm (Node.js Library, Middleware & CLI)

```bash
# Install directly from a release tarball or registry
npm install veilbreak
npx veilbreak explain "block stealth browsers on http://localhost:3000" --json
```

---

## 3. Building Linux Packages Locally (`nFPM v2.49.0`)

```bash
# 1. Build standalone CLI, gate bundles, SRI.txt, and SHA256SUMS.txt
npm run build:release

# 2. Download & verify pinned nFPM v2.49.0 (Linux x86_64)
NFPM_VER="2.49.0"
curl -fsSLO "https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VER}/nfpm_${NFPM_VER}_Linux_x86_64.tar.gz"
echo "2afaa5ffb5e3493402e31e7c67a5a1fb42133e3f66fc315ca0051934125561c7  nfpm_${NFPM_VER}_Linux_x86_64.tar.gz" | sha256sum -c -
tar -xzf "nfpm_${NFPM_VER}_Linux_x86_64.tar.gz" nfpm

# 3. Generate .deb, .rpm, and .apk packages
./nfpm package -f packaging/nfpm.yaml -p deb -t dist/
./nfpm package -f packaging/nfpm.yaml -p rpm -t dist/
./nfpm package -f packaging/nfpm.yaml -p apk -t dist/
```

---

## 4. Maintainer Registry Publishing Guide

1. **GitHub Releases (Automated):** Pushing a `v*` tag triggers `.github/workflows/release.yml`, which runs the full Linux cgroup v2 + strict TypeScript suite, builds standalone bundles + npm `.tgz` + `.deb`/`.rpm`/`.apk`, smoke-tests all three Linux packages inside `debian:13-slim`, `fedora:42`, and `alpine:3.21` containers, generates `SHA256SUMS.txt`, and publishes every asset via `softprops/action-gh-release@v2`.
2. **APT / RPM Repositories:** Push the release `.deb` and `.rpm` artifacts to **Cloudsmith**, **openSUSE OBS**, or a GPG-signed GitHub Pages `reprepro` / `createrepo_c` repository so users can upgrade via `apt upgrade` / `dnf upgrade`.
3. **AUR (`veilbreak-bin`):** Sync `packaging/aur/PKGBUILD` with the new `pkgver` and `SHA256SUMS.txt` hashes, regenerate `.SRCINFO` via `makepkg --printsrcinfo > .SRCINFO`, and push to `ssh://aur@aur.archlinux.org/veilbreak-bin.git`.
4. **Homebrew Tap (`HusX99/homebrew-tap`):** Copy `packaging/homebrew/veilbreak.rb` to `Formula/veilbreak.rb` after updating `url` and `sha256` digests from `SHA256SUMS.txt`.
5. **Scoop (`HusX99/scoop-bucket`):** Copy `packaging/scoop/veilbreak.json` to `bucket/veilbreak.json`; Scoop's built-in `checkver` + `autoupdate` tracks new GitHub Releases and verifies hashes directly against `SHA256SUMS.txt`.
6. **npm Trusted Publishing (OIDC):** Configure Trusted Publishing on `npmjs.com` for `HusX99/veilbreak` (`.github/workflows/release.yml`, `id-token: write`) and publish with `npm publish --provenance --access public` (no long-lived `NPM_TOKEN` secrets required).
7. **GHCR (OCI Container):** Optionally publish a minimal distroless/Node 22 Alpine container image to `ghcr.io/husx99/veilbreak` installing `/usr/bin/veilbreak` from `veilbreak_<ver>-r1_noarch.apk` for Kubernetes sidecar deployments.
