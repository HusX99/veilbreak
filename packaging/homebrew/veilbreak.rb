# Homebrew Tap formula template for HusX99/homebrew-tap (macOS & Linux)
# Deterministic asset checksums match https://github.com/HusX99/veilbreak/releases/download/v2.6.2/SHA256SUMS.txt
class Veilbreak < Formula
  desc "Silent anti-bot gate for Node.js that blocks AI reverse-engineering agents, headless scrapers, and stealth browsers without CAPTCHAs."
  homepage "https://github.com/HusX99/veilbreak"
  url "https://github.com/HusX99/veilbreak/releases/download/v2.6.2/veilbreak-cli.cjs"
  version "2.6.2"
  sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
  license "Apache-2.0"

  depends_on "node"

  resource "gate_strict" do
    url "https://github.com/HusX99/veilbreak/releases/download/v2.6.2/veilbreak-gate.js"
    sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
  end

  resource "gate_balanced" do
    url "https://github.com/HusX99/veilbreak/releases/download/v2.6.2/veilbreak-gate.balanced.js"
    sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
  end

  resource "sri" do
    url "https://github.com/HusX99/veilbreak/releases/download/v2.6.2/SRI.txt"
    sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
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
