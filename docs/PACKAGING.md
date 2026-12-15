# Packaging & Distribution Guide

[Back to README](../README.md) | [Beginner's Guide](./getting-started-beginners.md) | [Browser Checks & Threat Model](./invariants-and-threat-model.md)

VeilBreak ships as a zero-dependency Node.js 20+ CLI, reverse-proxy middleware, and browser integrity SDK distributed as:

- Native Linux packages (`.deb`, `.rpm`, `.apk`) built with [nFPM](https://nfpm.goreleaser.com) (`packaging/nfpm.yaml`)
- Single-file standalone CLI (`veilbreak-cli.cjs`), browser gate bundles (`veilbreak-gate.js`, `veilbreak-gate.balanced.js`, each under 145 KB), and `SRI.txt`
- npm tarball (`veilbreak-<version>.tgz`, excluding `dist/`, `packaging/`, `benchmarks/`, and `flake.nix`)
- Package manager templates for Arch AUR, Homebrew, Scoop, and Nix Flakes

All release files are published on [GitHub Releases](https://github.com/HusX99/veilbreak/releases) with `SHA256SUMS.txt`.

## 1. Installing VeilBreak

### Debian 13 (Trixie) (`.deb`)

```bash
VER=2.4.0
curl -fsSLO "https://github.com/HusX99/veilbreak/releases/download/v${VER}/veilbreak_${VER}-1_all.deb"
curl -fsSLO "https://github.com/HusX99/veilbreak/releases/download/v${VER}/SHA256SUMS.txt"
sha256sum -c --ignore-missing SHA256SUMS.txt
sudo apt-get update && sudo apt-get install -y "./veilbreak_${VER}-1_all.deb"
veilbreak --help
```

### Ubuntu 24.04 LTS (Noble) (`.deb`)

Ubuntu 24.04 ships Node.js 18 by default, so add NodeSource Node 22 first:

```bash
sudo apt-get update && sudo apt-get install -y --no-install-recommends ca-certificates curl gnupg
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
  | sudo gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg
echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" \
  | sudo tee /etc/apt/sources.list.d/nodesource.list >/dev/null
sudo apt-get update
VER=2.4.0
curl -fsSLO "https://github.com/HusX99/veilbreak/releases/download/v${VER}/veilbreak_${VER}-1_all.deb"
sudo apt-get install -y "./veilbreak_${VER}-1_all.deb"
veilbreak --help
```

### Fedora 42+ & Rocky Linux 9 / RHEL 9 (`.rpm`)

```bash
# Fedora 42+ (Node.js 22 included):
VER=2.4.0
curl -fsSLO "https://github.com/HusX99/veilbreak/releases/download/v${VER}/veilbreak-${VER}-1.noarch.rpm"
sudo dnf install -y "./veilbreak-${VER}-1.noarch.rpm"
veilbreak --help

# On Rocky Linux 9 / AlmaLinux 9 / RHEL 9, enable Node 22 first:
# sudo dnf module enable -y nodejs:22
```

### Alpine Linux 3.21+ (`.apk`)

```bash
VER=2.4.0
curl -fsSLO "https://github.com/HusX99/veilbreak/releases/download/v${VER}/veilbreak_${VER}-r1_noarch.apk"
sudo apk add --allow-untrusted "./veilbreak_${VER}-r1_noarch.apk"
veilbreak --help
```

### Arch Linux (AUR)

Template: `packaging/aur/PKGBUILD` (`veilbreak-bin`, `depends=('nodejs>=20')`). Note: `release.yml` automatically updates `pkgver` and release checksums on the AUR `veilbreak-bin` package when each tag is published; a local checkout of `packaging/aur/PKGBUILD` tracks the last tagged release until tag publish:

```bash
mkdir -p /tmp/veilbreak-aur && cp packaging/aur/PKGBUILD /tmp/veilbreak-aur/
(cd /tmp/veilbreak-aur && makepkg -si)
```

### Nix / NixOS (Linux & macOS)

```bash
nix run github:HusX99/veilbreak -- --help
# Or install into your profile:
nix profile install github:HusX99/veilbreak
```

### Homebrew (macOS & Linux)

Formula template: `packaging/homebrew/veilbreak.rb` (for `HusX99/homebrew-tap`):

```bash
brew tap HusX99/tap
brew install HusX99/tap/veilbreak
```

### Scoop (Windows)

Manifest template: `packaging/scoop/veilbreak.json` (for `HusX99/scoop-bucket`):

```powershell
scoop bucket add husx99 https://github.com/HusX99/scoop-bucket
scoop install husx99/veilbreak
veilbreak --help
```

### npm

```bash
npm install veilbreak
npx veilbreak explain "block stealth browsers on http://localhost:3000" --json
```

## 2. Installed Linux package layout

All `.deb`, `.rpm`, and `.apk` packages are architecture-independent (`all` / `noarch`):

| Path | Mode | Contents |
| :--- | :-: | :--- |
| `/usr/bin/veilbreak` | `0755` | Standalone zero-dependency CLI (`veilbreak-cli.cjs`) |
| `/usr/share/veilbreak/veilbreak-gate.js` | `0644` | Strict standalone browser gate (< 145 KB) |
| `/usr/share/veilbreak/veilbreak-gate.balanced.js` | `0644` | Balanced standalone browser gate (< 145 KB) |
| `/usr/share/veilbreak/SRI.txt` | `0644` | SHA-384 Subresource Integrity hashes and `<script>` tags |
| `/usr/share/doc/veilbreak/LICENSE` | `0644` | Apache License 2.0 |
| `/usr/share/doc/veilbreak/README.md` | `0644` | Project documentation |

## 3. Building Linux packages locally (`nFPM v2.49.0`)

```bash
npm run build:release

NFPM_VER="2.49.0"
curl -fsSLO "https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VER}/nfpm_${NFPM_VER}_Linux_x86_64.tar.gz"
echo "2afaa5ffb5e3493402e31e7c67a5a1fb42133e3f66fc315ca0051934125561c7  nfpm_${NFPM_VER}_Linux_x86_64.tar.gz" | sha256sum -c -
tar -xzf "nfpm_${NFPM_VER}_Linux_x86_64.tar.gz" nfpm

./nfpm package -f packaging/nfpm.yaml -p deb -t dist/
./nfpm package -f packaging/nfpm.yaml -p rpm -t dist/
./nfpm package -f packaging/nfpm.yaml -p apk -t dist/
```
