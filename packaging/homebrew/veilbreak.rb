# Homebrew Tap formula template for HusX99/homebrew-tap (macOS & Linux)
# Deterministic asset checksums match https://github.com/HusX99/veilbreak/releases/download/v2.3.0/SHA256SUMS.txt
class Veilbreak < Formula
  desc "Zero-dependency anti-stealth, Firecrawl/AI-crawler & multi-engine browser integrity gate"
  homepage "https://github.com/HusX99/veilbreak"
  url "https://github.com/HusX99/veilbreak/releases/download/v2.3.0/veilbreak-cli.cjs"
  version "2.3.0"
  sha256 "5506416d847df9f54bd90c6096fbcfe14adfa1019583d8e13b5c377b5bda2a11"
  license "Apache-2.0"

  depends_on "node"

  resource "gate_strict" do
    url "https://github.com/HusX99/veilbreak/releases/download/v2.3.0/veilbreak-gate.js"
    sha256 "a0a5f41691dcfef2d449713779dc8371f033b31ffa2908ed443d1acbe24ea507"
  end

  resource "gate_balanced" do
    url "https://github.com/HusX99/veilbreak/releases/download/v2.3.0/veilbreak-gate.balanced.js"
    sha256 "6e60be90fba9c058d1424d8b581a3a3e4d8d3aca77712fae7cf24f22c6ab4fe2"
  end

  resource "sri" do
    url "https://github.com/HusX99/veilbreak/releases/download/v2.3.0/SRI.txt"
    sha256 "973002fd2d8a706eab872ae0f05d72c3faf97c13910fcb5e1f4bf1e79193bd49"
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
