# Homebrew Tap formula template for HusX99/homebrew-tap (macOS & Linux)
# Deterministic asset checksums match https://github.com/HusX99/veilbreak/releases/download/v2.2.0/SHA256SUMS.txt
class Veilbreak < Formula
  desc "Zero-dependency anti-stealth, Firecrawl/AI-crawler & multi-engine browser integrity gate"
  homepage "https://github.com/HusX99/veilbreak"
  url "https://github.com/HusX99/veilbreak/releases/download/v2.2.0/veilbreak-cli.cjs"
  version "2.2.0"
  sha256 "bf79e672bed00b09d56aa629e8308bdcb90b951602b01165b3d0a51cdf34ed09"
  license "MIT"

  depends_on "node"

  resource "gate_strict" do
    url "https://github.com/HusX99/veilbreak/releases/download/v2.2.0/veilbreak-gate.js"
    sha256 "70eb60d68a9a817e379292d240133a4abd2f06381f192391caef312742bd51bf"
  end

  resource "gate_balanced" do
    url "https://github.com/HusX99/veilbreak/releases/download/v2.2.0/veilbreak-gate.balanced.js"
    sha256 "28936b16a383bc1b19d33b23f48d4ce9f2a79fb1ee3641bf907ea621bed32750"
  end

  resource "sri" do
    url "https://github.com/HusX99/veilbreak/releases/download/v2.2.0/SRI.txt"
    sha256 "adaea2dc399763f6fe1852b47c1509369bf0ea97cd80f4a3f244f85bf2dd2ed1"
  end

  def install
    libexec.install "veilbreak-cli.cjs"
    chmod 0755, libexec/"veilbreak-cli.cjs"

    (bin/"veilbreak").write <<~SH
      #!/bin/sh
      exec "#{Formula["node"].opt_bin}/node" "#{libexec}/veilbreak-cli.cjs" "$@"
    SH
    chmod 0755, bin/"veilbreak"

    resource("gate_strict").stage { pkgshare.install "veilbreak-gate.js" }
    resource("gate_balanced").stage { pkgshare.install "veilbreak-gate.balanced.js" }
    resource("sri").stage { pkgshare.install "SRI.txt" }
  end

  test do
    assert_match "VeilBreak v#{version}", shell_output("#{bin}/veilbreak --help")
    plan = shell_output("#{bin}/veilbreak explain 'block stealth browsers on http://localhost:3000' --json")
    assert_match '"intent":', plan
    assert_predicate pkgshare/"veilbreak-gate.js", :exist?
    assert_predicate pkgshare/"veilbreak-gate.balanced.js", :exist?
    assert_predicate pkgshare/"SRI.txt", :exist?
  end
end
