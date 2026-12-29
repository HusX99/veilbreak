"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");

function read(rel) {
  return fs.readFileSync(path.join(ROOT, rel), "utf8");
}

function listWorkflows() {
  const dir = path.join(ROOT, ".github", "workflows");
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .sort()
    .map((f) => ({ name: f, text: read(path.join(".github", "workflows", f)) }));
}

function indentOf(line) {
  return line.length - line.trimStart().length;
}

function extractJob(yaml, jobId) {
  const lines = yaml.split(/\r?\n/);
  const header = `  ${jobId}:`;
  const start = lines.findIndex((l) => l === header);
  assert.ok(start !== -1, `Missing job '${jobId}'`);
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    const l = lines[i];
    if (/^  [A-Za-z0-9_-]+:/.test(l) || /^[A-Za-z0-9_-]+:/.test(l)) {
      end = i;
      break;
    }
  }
  const body = lines.slice(start + 1, end).join("\n");
  assert.ok(body.length > 50, `Job '${jobId}' body unexpectedly empty`);
  return body;
}

function extractOnHeader(yaml) {
  const m = yaml.match(/^on:\r?\n([\s\S]*?)(?=^[a-zA-Z0-9_-]+:)/m);
  assert.ok(m, "Workflow must contain top-level on: block");
  return m[1];
}

function extractStepsUsing(section, actionPrefix) {
  const lines = section.split(/\r?\n/);
  const steps = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(\s*)(?:-\s*)?uses:\s*['"]?([^\s'"#]+)['"]?/);
    if (!m || !m[2].startsWith(actionPrefix)) continue;
    const isListItem = /^\s*-\s+uses:/.test(lines[i]);
    const stepIndent = isListItem ? m[1].length : Math.max(0, m[1].length - 2);
    let end = lines.length;
    for (let j = i + 1; j < lines.length; j++) {
      const l = lines[j];
      const trimmed = l.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      if (indentOf(l) <= stepIndent) {
        end = j;
        break;
      }
    }
    steps.push(lines.slice(i, end).join("\n"));
  }
  return steps;
}

test("GitHub Actions workflows enforce SHA pinning, persist-credentials:false, permissions, concurrency, and safe expressions", () => {
  const workflows = listWorkflows();
  assert.ok(workflows.length >= 3, "Expected ci.yml, security.yml, release.yml");

  for (const { name, text } of workflows) {
    assert.match(text, /^permissions:\r?\n\s+contents:\s*read\b/m, `${name} must declare least-privilege top-level permissions`);
    assert.doesNotMatch(text, /\bwrite-all\b/, `${name} must never grant write-all permissions`);
    assert.match(text, /^concurrency:/m, `${name} must declare a concurrency block`);

    const lines = text.split(/\r?\n/);
    let inRunBlock = false;
    let runIndent = 0;

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const trimmed = line.trim();
      const ind = indentOf(line);

      if (inRunBlock) {
        if (trimmed && ind <= runIndent) {
          inRunBlock = false;
        } else {
          assert.doesNotMatch(
            line,
            /\$\{\{\s*(?:github\.event\.|github\.head_ref\b)/,
            `${name}:${i + 1} must not interpolate untrusted GitHub context directly inside run:`
          );
        }
      }

      if (!inRunBlock && /^\s*(?:-\s*)?run:\s*[|>][-+]?\s*(?:#.*)?$/.test(line)) {
        inRunBlock = true;
        runIndent = /^\s*-\s+run:/.test(line) ? ind + 2 : ind;
      } else if (!inRunBlock && /^\s*(?:-\s*)?run:\s*\S/.test(line)) {
        assert.doesNotMatch(
          line,
          /\$\{\{\s*(?:github\.event\.|github\.head_ref\b)/,
          `${name}:${i + 1} must not interpolate untrusted GitHub context directly inside run:`
        );
      }

      if (!inRunBlock) {
        const usesMatch = line.match(/^(\s*)(?:-\s*)?uses:\s*['"]?([^\s'"#]+)['"]?/);
        if (usesMatch) {
          const ref = usesMatch[2];
          assert.match(
            ref,
            /@[0-9a-f]{40}$/,
            `${name}:${i + 1} must pin action to a 40-char lowercase commit SHA: ${ref}`
          );
          if (ref.startsWith("actions/checkout@")) {
            const isListItem = /^\s*-\s+uses:/.test(line);
            const stepIndent = isListItem ? usesMatch[1].length : Math.max(0, usesMatch[1].length - 2);
            let found = false;
            for (let j = i + 1; j < lines.length; j++) {
              const nextTrim = lines[j].trim();
              if (!nextTrim || nextTrim.startsWith("#")) continue;
              if (indentOf(lines[j]) <= stepIndent) break;
              if (/^\s+persist-credentials:\s*false(?:\s*#.*)?$/.test(lines[j])) {
                found = true;
                break;
              }
            }
            assert.ok(found, `${name}:${i + 1} actions/checkout must set persist-credentials: false within its own step`);
          }
        }

        if (/^\s*if:/.test(line)) {
          let ifExpr = line;
          for (let j = i + 1; j < lines.length; j++) {
            const nextTrim = lines[j].trim();
            if (!nextTrim || nextTrim.startsWith("#")) continue;
            if (indentOf(lines[j]) <= ind) break;
            ifExpr += "\n" + lines[j];
          }
          assert.doesNotMatch(
            ifExpr,
            /\bsecrets\./,
            `${name}:${i + 1} must never reference secrets.* inside if:`
          );
        }
      }

      assert.doesNotMatch(
        line,
        /\b(?:python3(?:\b|$)|python\s+-|pip3?\s+install|actions\/setup-python|pytest\b|virtualenv\b)/i,
        `${name}:${i + 1} must not depend on Python tooling`
      );
    }
  }
});

test("Dockerfile builds pure-JS release natively on $BUILDPLATFORM and ships hardened non-root runtime", () => {
  const df = read("Dockerfile");
  assert.match(df, /^FROM --platform=\$BUILDPLATFORM node:22-alpine AS builder$/m);
  assert.match(df, /^FROM node:22-alpine AS runtime$/m);
  assert.match(df, /apk upgrade --no-cache/);
  assert.match(
    df,
    /rm -rf\s+\/usr\/local\/lib\/node_modules[\s\S]*\/usr\/local\/bin\/npm[\s\S]*\/usr\/local\/bin\/npx[\s\S]*\/usr\/local\/bin\/corepack[\s\S]*\/opt\/yarn\*/
  );
  assert.match(df, /^USER node$/m);
});

test("ci.yml avoids tag trigger storms and runs strict TypeScript on Linux Node 22, Windows, and macOS", () => {
  const ci = read(".github/workflows/ci.yml");
  assert.doesNotMatch(extractOnHeader(ci), /^\s*tags:/m, "ci.yml must not trigger on release tags");
  assert.match(ci, /node:\s*\["20",\s*"22"\]/);
  assert.match(ci, /windows-2025/);
  assert.match(ci, /macos-15/);
  assert.match(ci, /CI_REQUIRE_TSC:\s*\$\{\{\s*matrix\.node == '22' && '1' \|\| ''\s*\}\}/);
  assert.match(ci, /--prefer-offline/);
  const tscMatches = ci.match(/CI_REQUIRE_TSC:/g) || [];
  assert.equal(tscMatches.length, 3, "Expected CI_REQUIRE_TSC on Linux Node 22, Windows, and macOS");

  for (const jobName of ["windows-check", "macos-check"]) {
    const osJob = extractJob(ci, jobName);
    for (const tf of ["test/upstream-handoff.test.js", "test/fuzz-invariants.test.js", "test/ci-contracts.test.js"]) {
      assert.ok(osJob.includes(tf), `${jobName} must run ${tf}`);
    }
  }

  const testJob = extractJob(ci, "test");
  for (const sym of ["UPSTREAM_VERIFIED_HEADER", "signUpstreamVerifiedHeader", "verifyUpstreamVerifiedHeader", "upstreamSignKey"]) {
    assert.ok(testJob.includes(sym), `ci.yml test job must cover ${sym}`);
  }
});

test("ci.yml runs real headless Chromium smoke job in $RUNNER_TEMP/pw without npm tarball or dependency leaks", () => {
  const ci = read(".github/workflows/ci.yml");
  const job = extractJob(ci, "browser-smoke");
  assert.match(job, /^\s+runs-on:\s*ubuntu-latest\b/m);
  assert.match(job, /^\s+timeout-minutes:\s*\d+/m);

  const checkoutSteps = extractStepsUsing(job, "actions/checkout@");
  assert.equal(checkoutSteps.length, 1, "browser-smoke must checkout repo with SHA-pinned actions/checkout");
  assert.match(checkoutSteps[0], /persist-credentials:\s*false/);

  const nodeSteps = extractStepsUsing(job, "actions/setup-node@");
  assert.equal(nodeSteps.length, 1, "browser-smoke must setup Node via SHA-pinned actions/setup-node");

  const cacheSteps = extractStepsUsing(job, "actions/cache@");
  assert.equal(cacheSteps.length, 1, "browser-smoke must cache Playwright binaries via SHA-pinned actions/cache");
  assert.match(job, /^\s+id:\s*pw_cache\b/m, "browser-smoke cache step must declare id: pw_cache");

  assert.match(job, /--prefix\s+"\$RUNNER_TEMP\/pw"/, "Playwright must install outside the repo in $RUNNER_TEMP/pw");
  assert.match(job, /--ignore-scripts/, "Playwright npm install must pass --ignore-scripts");
  assert.match(job, /playwright@[0-9]+\.[0-9]+\.[0-9]+/, "Playwright version in CI must be pinned");
  assert.match(job, /steps\.pw_cache\.outputs\.cache-hit\s*!=\s*'true'/, "browser-smoke must skip Chromium download on cache hit");
  assert.match(job, /playwright"\s+install\s+--only-shell\s+chromium/);
  assert.match(job, /playwright"\s+install-deps\s+chromium-headless-shell/);
  assert.match(job, /NODE_PATH="\$RUNNER_TEMP\/pw\/node_modules"\s+node\s+test\/browser-smoke\.mjs/);

  const smokePath = path.join(ROOT, "test", "browser-smoke.mjs");
  assert.ok(fs.existsSync(smokePath), "test/browser-smoke.mjs must exist");
  const smokeSrc = read("test/browser-smoke.mjs");
  assert.match(smokeSrc, /\bHARD_TIMEOUT_MS\s*=\s*60_000\b/, "browser-smoke.mjs must enforce a 60s hard watchdog");
  assert.match(smokeSrc, /\.kill\("SIGKILL"\)/, "browser-smoke.mjs watchdog must SIGKILL hung demo server");

  const pkg = JSON.parse(read("package.json"));
  assert.ok(
    !pkg.files.some((f) => String(f).replace(/\/+$/, "") === "test"),
    "test/ must remain excluded from npm tarball files allowlist"
  );
  for (const field of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
    assert.equal(Object.keys(pkg[field] || {}).length, 0, `package.json must keep zero ${field}`);
  }
});

test("release.yml gates publish-oci on release, keeps ignore-unfixed:false on both ordered Trivy scans, and shares Trivy cache", () => {
  const rel = read(".github/workflows/release.yml");
  const oci = extractJob(rel, "publish-oci");
  assert.match(oci, /^\s+needs:\s*\[release\]/m, "publish-oci must depend strictly on release");
  assert.match(oci, /Attest SLSA build provenance for staged OCI index digest BEFORE promoting tags/);
  assert.doesNotMatch(oci, /--skip-db-update|TRIVY_SKIP_DB_UPDATE|offline-scan/i);

  const trivySteps = extractStepsUsing(oci, "aquasecurity/trivy-action@");
  assert.equal(trivySteps.length, 2, "publish-oci must run exactly two Trivy image scans (amd64 + arm64)");
  assert.match(trivySteps[0], /image-ref:\s*"ghcr\.io\/husx99\/veilbreak@\$\{\{\s*steps\.digests\.outputs\.amd64\s*\}\}"/);
  assert.match(trivySteps[1], /image-ref:\s*"ghcr\.io\/husx99\/veilbreak@\$\{\{\s*steps\.digests\.outputs\.arm64\s*\}\}"/);
  for (const step of trivySteps) {
    assert.match(step, /exit-code:\s*"1"/);
    assert.match(step, /severity:\s*"CRITICAL"/);
    assert.match(step, /ignore-unfixed:\s*false/);
    assert.match(step, /cache-dir:\s*"\$\{\{\s*runner\.temp\s*\}\}\/trivy-cache"/);
  }
  assert.doesNotMatch(trivySteps[0], /skip-setup-trivy:\s*"true"|cache:\s*"false"/);
  assert.match(trivySteps[1], /cache:\s*"false"/);
  assert.match(trivySteps[1], /skip-setup-trivy:\s*"true"/);
});

test("Redundant CI & native-Linux distro configs are absent while active release channels stay intact", () => {
  for (const removed of [".circleci", ".circleci/config.yml", "packaging/nfpm.yaml", "flake.nix", "SECURITY.md", "renovate.json", ".gitleaks.toml", "scripts"]) {
    assert.equal(fs.existsSync(path.join(ROOT, removed)), false, `${removed} must remain removed`);
  }
  for (const kept of [".github/SECURITY.md", ".github/renovate.json", ".github/gitleaks.toml", "packaging/build-release.js", "packaging/homebrew/veilbreak.rb", "packaging/scoop/veilbreak.json", "packaging/aur/PKGBUILD"]) {
    assert.equal(fs.existsSync(path.join(ROOT, kept)), true, `${kept} must stay intact`);
  }

  const rel = read(".github/workflows/release.yml");
  assert.doesNotMatch(rel, /\bnfpm\b|verify-packages|\.(?:deb|rpm|apk)\b/i, "release.yml must omit nFPM and native Linux distro jobs");

  const testJob = extractJob(rel, "test");
  for (const target of ["Dockerfile", "assets/badges/version.svg", "bin/veilbreak.js", "src/browser-sdk.js", "CHANGELOG.md"]) {
    assert.ok(testJob.includes(target), `release.yml test job must verify version parity for ${target}`);
  }

  const buildJob = extractJob(rel, "build");
  assert.match(buildJob, /npm run build:release/);
  assert.match(buildJob, /veilbreak-sbom\.cdx\.json/);
  assert.match(buildJob, /SHA256SUMS\.txt/);

  const releaseJob = extractJob(rel, "release");
  assert.match(releaseJob, /^\s+needs:\s*\[test,\s*build\]/m, "release job must depend strictly on [test, build]");
  assert.match(releaseJob, /cosign sign-blob/);
  assert.match(releaseJob, /actions\/attest-build-provenance@/);
  assert.match(releaseJob, /softprops\/action-gh-release@/);
  assert.match(releaseJob, /veilbreak-sbom\.cdx\.json/);

  for (const jobId of ["publish-oci", "sync-taps", "publish-aur", "publish-npm"]) {
    extractJob(rel, jobId);
  }
  assert.match(extractJob(rel, "publish-npm"), /npm publish --provenance --access public/);

  const ci = read(".github/workflows/ci.yml");
  assert.doesNotMatch(ci, /\bnfpm\b/i, "ci.yml must omit nFPM version checks");
  for (const target of ["Dockerfile", "assets/badges/version.svg", "bin/veilbreak.js", "src/browser-sdk.js", "CHANGELOG.md"]) {
    assert.ok(ci.includes(target), `ci.yml must verify version parity for ${target}`);
  }
});

test("Manifests, Dockerfile, badge, runtime fallbacks, and CHANGELOG stay in 100% SemVer lockstep", () => {
  const pkg = JSON.parse(read("package.json"));
  const ver = pkg.version;
  assert.match(ver, /^[0-9]+\.[0-9]+\.[0-9]+$/, "package.json version must be strict MAJOR.MINOR.PATCH");

  assert.ok(read("Dockerfile").includes(`ARG VERSION="${ver}"`), "Dockerfile VERSION drift");
  assert.ok(read("assets/badges/version.svg").includes(ver), "assets/badges/version.svg version drift");
  assert.ok(read("bin/veilbreak.js").includes(`"${ver}"`), "bin/veilbreak.js fallback version drift");
  assert.ok(read("src/browser-sdk.js").includes(`"${ver}"`), "src/browser-sdk.js fallback version drift");
  assert.ok(read("benchmarks/run_live_benchmark.js").includes(`"${ver}"`), "benchmarks/run_live_benchmark.js fallback version drift");
  assert.ok(read("CHANGELOG.md").includes(`## [${ver}] - `), "CHANGELOG.md missing version section");
  const escapedVer = ver.replace(/\./g, "\\.");
  const secVerRe = new RegExp(`\\(\`v${escapedVer}\`\\)`);
  assert.match(read(".github/SECURITY.md"), secVerRe, ".github/SECURITY.md version drift");
  assert.doesNotMatch(`(\`v${ver}0\`)`, secVerRe, ".github/SECURITY.md version matcher must reject prefix-only matches");
  const pkgDoc = read("docs/PACKAGING.md");
  const pkgVerMatches = [...pkgDoc.matchAll(/^VER="([0-9]+\.[0-9]+\.[0-9]+)"$/gm)];
  assert.ok(pkgVerMatches.length >= 2, "docs/PACKAGING.md must pin VER in all download/attestation snippets");
  for (const m of pkgVerMatches) {
    assert.equal(m[1], ver, `docs/PACKAGING.md VER="${m[1]}" drifts from ${ver}`);
  }
  for (const m of pkgDoc.matchAll(/releases\/download\/v([0-9]+\.[0-9]+\.[0-9]+)\//g)) {
    assert.equal(m[1], ver, `docs/PACKAGING.md hardcoded release URL version ${m[1]} drifts from ${ver}`);
  }
  assert.ok(read("mcp/Cargo.toml").includes(`version = "${ver}"`), "mcp/Cargo.toml version drift");
  assert.ok(read("mcp/Cargo.lock").includes(`version = "${ver}"`), "mcp/Cargo.lock version drift");
  assert.ok(read("packaging/homebrew/veilbreak.rb").includes(`version "${ver}"`), "packaging/homebrew/veilbreak.rb version drift");
  const scoopPkg = JSON.parse(read("packaging/scoop/veilbreak.json"));
  assert.equal(scoopPkg.version, ver, "packaging/scoop/veilbreak.json version drift");
  assert.ok(read("packaging/aur/PKGBUILD").includes(`pkgver=${ver}`), "packaging/aur/PKGBUILD version drift");
});

test("Agent Skills conform to agentskills.io, stay modular, match live CLI/MCP contracts, and README exposes one-command install", () => {
  const expectedSkills = ["veilbreak", "veilbreak-protect", "veilbreak-mcp-triage"];
  const skillsRoot = path.join(ROOT, "skills");
  const actualSkills = fs
    .readdirSync(skillsRoot, { withFileTypes: true })
    .filter((e) => e.isDirectory())
    .map((e) => e.name)
    .sort();
  assert.deepEqual(actualSkills, [...expectedSkills].sort(), "Modular skills directory set drift");

  const pkg = JSON.parse(read("package.json"));
  assert.ok(
    !pkg.files.some((f) => String(f).replace(/\/+$/, "") === "skills"),
    "skills/ must remain excluded from npm tarball files allowlist"
  );

  const helpOut = execFileSync(process.execPath, [path.join(ROOT, "bin", "veilbreak.js"), "--help"], { encoding: "utf8" });
  const subcommandFlags = new Map();
  const cmdSection = helpOut.split(/^Commands:\n/m)[1]?.split(/^Environment:\n/m)[0] || "";
  let currentSubs = [];
  for (const rawLine of cmdSection.split("\n")) {
    const startMatch = rawLine.match(/^\s+node bin\/veilbreak\.js\s+([a-z|]+)(.*)$/);
    if (startMatch) {
      currentSubs = startMatch[1].split("|");
      for (const s of currentSubs) {
        if (!subcommandFlags.has(s)) subcommandFlags.set(s, new Set());
      }
    }
    const lineFlags = rawLine.match(/--[a-z][a-z0-9-]*/g) || [];
    for (const s of currentSubs) {
      for (const fl of lineFlags) subcommandFlags.get(s).add(fl);
    }
  }
  const middlewareDts = read("src/middleware.d.ts");
  const validMiddlewareKeys = new Set(
    [...middlewareDts.matchAll(/^\s{2}([A-Za-z][A-Za-z0-9]*)\??:/gm)].map((m) => m[1])
  );
  const forbiddenMiddlewareKeys = new Set(["paths", "stealth", "playground", "debugHeaders"]);
  const assertCleanFencedCodeBlocks = (relPath, md) => {
    let fenceChar = null;
    let fenceLen = 0;
    const lines = md.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!fenceChar) {
        const open = line.match(/^\s*(`{3,}|~{3,})(.*)$/);
        if (!open) continue;
        const ch = open[1][0];
        const info = open[2];
        if (ch === "`" && info.includes("`")) continue;
        const lang = info.trim().split(/\s+/)[0] || "";
        assert.match(lang, /^[a-z0-9][a-z0-9_+-]*$/i, `${relPath}:${i + 1} opening fenced code block must declare a valid language`);
        fenceChar = ch;
        fenceLen = open[1].length;
      } else {
        const close = line.match(/^\s*(`{3,}|~{3,})\s*$/);
        if (close && close[1][0] === fenceChar && close[1].length >= fenceLen) {
          fenceChar = null;
          fenceLen = 0;
        }
      }
    }
    assert.equal(fenceChar, null, `${relPath} has an unclosed fenced code block`);
  };

  for (const name of expectedSkills) {
    const skillDir = path.join(skillsRoot, name);
    const md = read(`skills/${name}/SKILL.md`).replace(/\r\n/g, "\n");
    const fm = md.match(/^---\n([\s\S]*?)\n---\n/);
    assert.ok(fm, `skills/${name}/SKILL.md must have YAML frontmatter`);
    const header = fm[1];
    assert.match(header, new RegExp(`^name:\\s*${name}$`, "m"));
    assert.match(header, /^license:\s*Apache-2\.0$/m);
    const descMatch = header.match(/^description:\s*>-?\n((?:  .+\n?)+)/m);
    assert.ok(descMatch, `skills/${name}/SKILL.md must declare a non-empty description`);
    const descText = descMatch[1].replace(/^  /gm, "").trim();
    assert.ok(descText.length >= 40 && descText.length <= 1024, `${name} description length ${descText.length} out of bounds`);
    const compatMatch = header.match(/^compatibility:\s*(.+)$/m);
    const compatText = compatMatch ? compatMatch[1].trim() : "";
    assert.ok(compatText.length > 0 && compatText.length <= 500, `${name} compatibility must be 1..500 chars`);
    assert.ok(md.split("\n").length <= 140, `skills/${name}/SKILL.md must stay modular and concise`);

    const lic = read(`skills/${name}/LICENSE`);
    assert.ok(lic.includes("Apache License") && lic.includes("Version 2.0"), `skills/${name}/LICENSE must be Apache-2.0`);

    const refDir = path.join(skillDir, "references");
    const refFiles = fs.existsSync(refDir)
      ? fs.readdirSync(refDir).filter((f) => f.endsWith(".md")).map((f) => `skills/${name}/references/${f}`)
      : [];
    for (const relPath of [`skills/${name}/SKILL.md`, ...refFiles]) {
      const content = read(relPath).replace(/\r\n/g, "\n");
      assertCleanFencedCodeBlocks(relPath, content);
      const bashBlocks = [...content.matchAll(/```bash\n([\s\S]*?)```/g)].map((m) => m[1]);
      for (const block of bashBlocks) {
        const joined = block.replace(/\\\n/g, " ");
        for (const rawLine of joined.split("\n")) {
          const line = rawLine.trim();
          if (!line || line.startsWith("#")) continue;
          assert.doesNotMatch(line, /(?:^|\s)--(?:secret|token|key|upstream-sign-key)(?=$|\s|=)/, `${relPath} must never pass secrets via CLI argv flags`);
          assert.doesNotMatch(line, /\bALLOW_PLAYWRIGHT\b/, `${relPath} must never enable ALLOW_PLAYWRIGHT in commands`);
          if (/\bveilbreak\b/.test(line)) {
            const tokens = line.match(/"[^"]*"|'[^']*'|\S+/g) || [];
            const vbIdx = tokens.indexOf("veilbreak");
            const sub = vbIdx >= 0 ? tokens[vbIdx + 1] : null;
            for (const flag of new Set(line.match(/--[a-z][a-z0-9-]*/g) || [])) {
              if (flag === "--help") continue;
              const allowed = sub && !sub.startsWith("-") ? subcommandFlags.get(sub) : null;
              assert.ok(allowed, `${relPath}: unknown veilbreak subcommand '${sub}' in '${line}'`);
              assert.ok(allowed.has(flag), `${relPath}: flag '${flag}' invalid for 'veilbreak ${sub}'`);
            }
          }
        }
      }
      for (const jsMatch of content.matchAll(/```(?:javascript|js)\n([\s\S]*?)```/g)) {
        const jsBlock = jsMatch[1];
        for (const call of jsBlock.matchAll(/createVeilBreakMiddleware\s*\(\s*\{([\s\S]*?)\}\s*\)/g)) {
          for (const keyMatch of call[1].matchAll(/^\s*([A-Za-z][A-Za-z0-9]*)\s*:/gm)) {
            const key = keyMatch[1];
            assert.ok(!forbiddenMiddlewareKeys.has(key), `${relPath}: invalid ignored middleware option '${key}'`);
            assert.ok(validMiddlewareKeys.has(key), `${relPath}: middleware option '${key}' not found in src/middleware.d.ts`);
          }
        }
      }
      const canonSkillDir = fs.realpathSync(skillDir);
      for (const m of content.matchAll(/\]\(([^)\s]+)\)/g)) {
        const target = m[1].split("#")[0];
        if (!target || /^(?:https?:|mailto:)/i.test(target)) continue;
        assert.ok(!target.split("/").includes(".."), `${relPath} must stay self-contained without parent '..' segments`);
        const resolved = path.resolve(path.dirname(path.join(ROOT, relPath)), target);
        assert.ok(fs.existsSync(resolved), `${relPath} broken link '${target}'`);
        assert.ok(fs.realpathSync(resolved).startsWith(canonSkillDir + path.sep), `${relPath} escaping link '${target}'`);
      }
    }
  }

  const mcpToolsSrc = read("mcp/src/tools.rs");
  const mcpToolNames = [...new Set([...mcpToolsSrc.matchAll(/name:\s*"(veilbreak_[a-z_]+)"/g)].map((m) => m[1]))];
  assert.ok(mcpToolNames.length >= 4, "Expected >= 4 MCP tools in mcp/src/tools.rs");
  const mcpSkill = read("skills/veilbreak-mcp-triage/SKILL.md");
  for (const toolName of mcpToolNames) {
    assert.ok(mcpSkill.includes(`\`${toolName}\``), `skills/veilbreak-mcp-triage/SKILL.md missing live MCP tool \`${toolName}\``);
  }

  const readme = read("README.md");
  assert.match(readme, /^## AI Agent Skill$/m);
  assert.match(readme, /npx skills add (?:"HusX99\/veilbreak"|HusX99\/veilbreak)(?:\s|$)/);
  for (const name of expectedSkills) {
    assert.ok(readme.includes(`\`${name}\``), `README.md AI Agent Skill section must list modular skill '${name}'`);
  }
  const docFiles = fs.readdirSync(path.join(ROOT, "docs")).filter((f) => f.endsWith(".md")).map((f) => path.join("docs", f));
  for (const relPath of ["README.md", ...docFiles]) {
    assertCleanFencedCodeBlocks(relPath, read(relPath));
  }
  assert.ok(readme.includes("https://skills.sh/husx99/veilbreak/veilbreak"));
  assert.ok(readme.includes("(skills/veilbreak/SKILL.md)"));
});

test("npm tarball excludes assets/, CI allowlists reject assets/, and README uses absolute GitHub raw asset URLs", () => {
  const pkg = JSON.parse(read("package.json"));
  assert.ok(
    !pkg.files.some((f) => {
      const norm = String(f).replace(/^\.\//, "").replace(/\/+$/, "");
      return norm === "assets" || norm.startsWith("assets/");
    }),
    "assets/ must remain excluded from npm tarball files allowlist"
  );

  const allowlistFiles = [
    { rel: ".github/workflows/ci.yml", expectedCount: 1 },
    { rel: ".github/workflows/security.yml", expectedCount: 1 },
    { rel: ".github/workflows/release.yml", expectedCount: 2 },
  ];
  const forbiddenTarballPaths = [
    "assets/veilbreak-hero-dark.svg",
    "assets/veilbreak-flow-dark.svg",
    "assets/veilbreak-arch-light.svg",
    "package/assets/veilbreak-hero-dark.svg",
    "test/veilbreak.test.js",
    "skills/veilbreak/SKILL.md",
    "mcp/Cargo.toml",
    "mcp/src/main.rs",
    ".env",
  ];
  const permittedTarballPaths = [
    "package.json",
    "README.md",
    "LICENSE",
    "bin/veilbreak.js",
    "src/index.js",
    "src/middleware.d.ts",
    "docs/PACKAGING.md",
  ];
  for (const { rel, expectedCount } of allowlistFiles) {
    const matches = [...read(rel).matchAll(/const allowRe = \/([^\n]+)\/([gimsuy]*);/g)];
    assert.equal(matches.length, expectedCount, `${rel} must define ${expectedCount} allowRe tarball regex(es)`);
    for (const m of matches) {
      const re = new RegExp(m[1], m[2]);
      for (const bad of forbiddenTarballPaths) {
        assert.equal(re.test(bad), false, `${rel} allowRe must reject forbidden tarball entry ${bad}: ${m[0]}`);
      }
      for (const good of permittedTarballPaths) {
        assert.equal(re.test(good), true, `${rel} allowRe must accept permitted tarball entry ${good}: ${m[0]}`);
      }
    }
  }

  const readme = read("README.md");
  assert.doesNotMatch(readme, /\b(?:src|srcset)=["'](?:\.\/)?assets\//, "README.md must not use relative assets/ image URLs");
  assert.doesNotMatch(readme, /!\[[^\]]*\]\((?:\.\/)?assets\//, "README.md must not use relative Markdown assets/ links");
  assert.doesNotMatch(readme, /```mermaid/i, "README.md must use standalone light/dark SVGs instead of raw Mermaid blocks");
  assert.doesNotMatch(readme, /img\.shields\.io/i, "README.md must not rely on external img.shields.io badges");
  assert.ok(
    readme.includes("https://github.com/HusX99/veilbreak/actions/workflows/ci.yml/badge.svg?branch=main"),
    "README.md must use native GitHub Actions CI badge"
  );
  for (const asset of [
    "veilbreak-hero-dark.svg",
    "veilbreak-hero-light.svg",
    "veilbreak-flow-dark.svg",
    "veilbreak-flow-light.svg",
    "veilbreak-arch-dark.svg",
    "veilbreak-arch-light.svg",
    "badges/version.svg",
    "badges/deps.svg",
    "badges/license.svg",
  ]) {
    assert.ok(
      fs.existsSync(path.join(ROOT, "assets", asset)),
      `Missing repository asset assets/${asset}`
    );
    assert.ok(
      readme.includes(`https://raw.githubusercontent.com/HusX99/veilbreak/main/assets/${asset}`),
      `README.md must reference absolute raw GitHub URL for ${asset}`
    );
  }
  const externalSvgRefRe = /(?:https?:\/\/|\b(?:(?:xlink:)?href|src)\s*=\s*["']\s*\/\/|\burl\(\s*["']?\s*\/\/)/i;
  assert.equal(externalSvgRefRe.test('<image href="//example.org/pixel.png"/>'), true, "must reject scheme-relative href");
  assert.equal(externalSvgRefRe.test('<rect style="fill:url(//example.org/grad)"/>'), true, "must reject scheme-relative CSS url()");
  assert.equal(externalSvgRefRe.test('<rect filter="url(#vba-light-shadow)"/><use href="#local-id"/>'), false, "must allow local fragment references");
  for (const diag of [
    "veilbreak-flow-dark.svg",
    "veilbreak-flow-light.svg",
    "veilbreak-arch-dark.svg",
    "veilbreak-arch-light.svg",
  ]) {
    const svg = read(`assets/${diag}`);
    const cleaned = svg.replace(/\bxmlns="http:\/\/www\.w3\.org\/2000\/svg"/, "");
    assert.match(svg, /role="img"/, `${diag} must set role="img"`);
    assert.match(svg, /<title>[^<]+<\/title>/, `${diag} must declare <title>`);
    assert.match(svg, /aria-label="[^"]+"/, `${diag} must declare aria-label`);
    assert.match(svg, /prefers-reduced-motion:\s*reduce/, `${diag} must include reduced-motion fallback`);
    assert.doesNotMatch(svg, /<script|<foreignObject|@import/i, `${diag} must not contain scripts, foreignObject, or @import`);
    assert.doesNotMatch(cleaned, externalSvgRefRe, `${diag} must not reference external or scheme-relative URLs`);
  }
});

test("security.yml enforces single-pass Trivy HIGH,CRITICAL SARIF gate and zero-dep supply-chain assertion without npm audit", () => {
  const sec = read(".github/workflows/security.yml");
  const trivyJob = extractJob(sec, "trivy-fs");
  const trivySteps = extractStepsUsing(trivyJob, "aquasecurity/trivy-action@");
  assert.equal(trivySteps.length, 1, "trivy-fs must keep single-pass Trivy scan");
  assert.match(trivySteps[0], /format:\s*"sarif"/);
  assert.match(trivySteps[0], /ignore-unfixed:\s*true/);
  assert.match(trivyJob, /new Set\(\["HIGH",\s*"CRITICAL"\]\)/, "Trivy SARIF gate must enforce both HIGH and CRITICAL");
  assert.match(trivyJob, /Severity:\[ \\t\]\*\(HIGH\|CRITICAL\)\\b/i, "Trivy SARIF gate must match HIGH and CRITICAL message severities");
  assert.match(trivyJob, /!Array\.isArray\(sarif\.runs\) \|\| sarif\.runs\.length === 0/, "Trivy SARIF gate must fail closed on empty runs");
  assert.match(trivyJob, /String\(res\?\.level \|\| rules\.get\(rid\)\?\.defaultConfiguration\?\.level \|\| ""\)\.toLowerCase\(\) === "error"/, "Trivy SARIF gate must reject error-level findings via res.level or rule defaultConfiguration.level");

  const gitleaksJob = extractJob(sec, "gitleaks");
  const glCalls = [...gitleaksJob.matchAll(/"\$GL"\s+(?:dir|git)\b[^\n]*/g)].map((m) => m[0]);
  assert.equal(glCalls.length, 4, "security.yml gitleaks must run 1 dir + 3 git branches");
  for (const call of glCalls) {
    assert.ok(call.includes("--config .github/gitleaks.toml"), `gitleaks command missing --config .github/gitleaks.toml: ${call}`);
  }

  const supplyJob = extractJob(sec, "node-supply-chain");
  for (const field of ["dependencies", "optionalDependencies", "peerDependencies"]) {
    assert.ok(supplyJob.includes(`"${field}"`), `node-supply-chain must check ${field}`);
  }
  for (const artifact of ["node_modules", "package-lock.json", "npm-shrinkwrap.json"]) {
    assert.ok(supplyJob.includes(`"${artifact}"`), `node-supply-chain must reject ${artifact} bloat`);
  }
  assert.doesNotMatch(supplyJob, /\bnpm audit\b|--package-lock-only/, "node-supply-chain must not run redundant temp-lockfile npm audit");
});

test("package.json and ci.yml enforce Node ESM consumer smoke for all exports and built-in coverage threshold", () => {
  const pkg = JSON.parse(read("package.json"));
  const covScript = String(pkg.scripts?.coverage || "");
  assert.match(covScript, /\bnode --test --experimental-test-coverage\b/);
  assert.match(covScript, /--test-coverage-include="src\/\*\*\/\*\.js"/, "coverage script must scope coverage to src/**/*.js");
  const linesMatch = covScript.match(/--test-coverage-lines=(\d+)\b/);
  assert.ok(linesMatch, "coverage script must enforce --test-coverage-lines=<floor>");
  const threshold = Number(linesMatch[1]);
  assert.ok(threshold >= 80 && threshold <= 95, `Coverage line threshold ${threshold} must be realistic (80..95)`);
  const testScript = String(pkg.scripts?.test || "");
  const testFiles = fs
    .readdirSync(path.join(ROOT, "test"))
    .filter((f) => f.endsWith(".test.js"))
    .sort()
    .map((f) => `test/${f}`);
  assert.ok(testFiles.length >= 9, `Expected modular test files under test/, found ${testFiles.length}`);
  for (const tf of testFiles) {
    assert.ok(testScript.includes(tf), `test script must include ${tf}`);
    assert.ok(covScript.includes(tf), `coverage script must include ${tf}`);
  }

  const ci = read(".github/workflows/ci.yml");
  const testJob = extractJob(ci, "test");
  assert.match(testJob, /\bnpm run coverage\b/, "ci.yml Node 22 test job must enforce npm run coverage");
  assert.match(testJob, /node --input-type=module\b/, "ci.yml must run Node ESM consumer smoke test");
  assert.ok(testJob.includes('from "./src/index.js"'), "ESM smoke must import ./src/index.js");
  for (const sub of Object.keys(pkg.exports || {})) {
    if (sub === "./package.json") continue;
    const spec = sub === "." ? "veilbreak" : `veilbreak/${sub.slice(2)}`;
    assert.ok(testJob.includes(`from "${spec}"`), `ESM smoke must import subpath export '${spec}'`);
  }

  const rustJob = extractJob(ci, "rust-mcp");
  assert.match(rustJob, /cargo clippy --manifest-path mcp\/Cargo\.toml --locked --all-targets -- -D warnings/);
  assert.match(rustJob, /node mcp\/tests\/js-parity\.mjs/);

  const sec = read(".github/workflows/security.yml");
  const rustSupply = extractJob(sec, "rust-supply-chain");
  assert.match(rustSupply, /EmbarkStudios\/cargo-deny-action@/);
  assert.match(rustSupply, /manifest-path:\s*mcp\/Cargo\.toml/);
  assert.match(rustSupply, /arguments:\s*--locked --config mcp\/deny\.toml/);
  assert.match(rustSupply, /command-arguments:\s*advisories bans licenses sources/);

  assert.ok(
    !pkg.files.some((f) => String(f).replace(/\/+$/, "") === "mcp"),
    "mcp/ must remain excluded from npm tarball files allowlist"
  );
});
