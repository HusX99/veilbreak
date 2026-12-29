#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const ROOT_DIR = path.resolve(__dirname, "..");
const STANDALONE_BYTE_CAP = 145_000;
const UNIFIED_EMBEDDED_BYTE_CAP = 110_000;

function resolveReleaseOutDir(argv = process.argv.slice(2), env = process.env) {
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--out-dir") {
      const val = argv[++i];
      if (!val || !val.trim() || val.startsWith("--")) {
        throw new Error("Flag '--out-dir' requires a directory path");
      }
      return path.resolve(val.trim());
    }
    if (a.startsWith("--out-dir=")) {
      const val = a.slice("--out-dir=".length).trim();
      if (!val) throw new Error("Flag '--out-dir' requires a directory path");
      return path.resolve(val);
    }
    throw new Error(`Unknown argument '${a}' (supported: --out-dir <dir>)`);
  }
  if (env.VEILBREAK_RELEASE_OUT_DIR && env.VEILBREAK_RELEASE_OUT_DIR.trim()) {
    return path.resolve(env.VEILBREAK_RELEASE_OUT_DIR.trim());
  }
  return path.join(ROOT_DIR, "dist");
}

function stripShebang(src) {
  return src.startsWith("#!") ? src.replace(/^#![^\r\n]*\r?\n/, "") : src;
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function sha384Sri(buf) {
  return `sha384-${crypto.createHash("sha384").update(buf).digest("base64")}`;
}

function buildSingleFileCli() {
  const pkgJson = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, "package.json"), "utf8"));
  const srcFiles = fs
    .readdirSync(path.join(ROOT_DIR, "src"))
    .filter((f) => f.endsWith(".js"))
    .sort();

  const entries = [];
  entries.push(
    `  "package.json": function (_exports, _require, module) {\n    module.exports = ${JSON.stringify(
      { name: pkgJson.name, version: pkgJson.version, description: pkgJson.description, license: pkgJson.license },
      null,
      2
    ).replace(/\n/g, "\n    ")};\n  }`
  );

  for (const file of srcFiles) {
    const relId = `src/${file}`;
    const raw = stripShebang(fs.readFileSync(path.join(ROOT_DIR, "src", file), "utf8"));
    entries.push(
      `  ${JSON.stringify(relId)}: function (exports, require, module, __filename, __dirname) {\n${raw}\n  }`
    );
  }

  const binRaw = stripShebang(fs.readFileSync(path.join(ROOT_DIR, "bin", "veilbreak.js"), "utf8"));
  entries.push(
    `  "bin/veilbreak.js": function (exports, require, module, __filename, __dirname) {\n${binRaw}\n  }`
  );

  const bundleSource = `#!/usr/bin/env node
"use strict";
/* VeilBreak v${pkgJson.version} — Self-Contained Zero-Dependency Single-File CLI & Library */
const path = require("node:path");
const nativeRequire = require;

const MODULES = {
${entries.join(",\n")}
};

const CACHE = Object.create(null);

function loadInternal(id) {
  if (Object.prototype.hasOwnProperty.call(CACHE, id)) {
    return CACHE[id].exports;
  }
  const factory = MODULES[id];
  if (typeof factory !== "function") {
    throw new Error("VeilBreak bundle missing internal module: " + id);
  }
  const mod = { id, exports: {} };
  CACHE[id] = mod;
  const virtFile = path.resolve(__dirname, id);
  const virtDir = path.dirname(virtFile);
  const scopedRequire = (spec) => {
    if (typeof spec === "string" && (spec.startsWith("./") || spec.startsWith("../"))) {
      const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(id), spec));
      if (Object.prototype.hasOwnProperty.call(MODULES, resolved)) return loadInternal(resolved);
      if (Object.prototype.hasOwnProperty.call(MODULES, resolved + ".js")) return loadInternal(resolved + ".js");
    }
    if (spec === "veilbreak") return loadInternal("src/index.js");
    return nativeRequire(spec);
  };
  factory(mod.exports, scopedRequire, mod, virtFile, virtDir);
  return mod.exports;
}

if (require.main === module) {
  loadInternal("bin/veilbreak.js");
} else {
  module.exports = loadInternal("src/index.js");
}
`;

  // Verify syntax before writing
  new vm.Script(stripShebang(bundleSource), { filename: "veilbreak-cli.cjs" });
  return Buffer.from(bundleSource, "utf8");
}

function main() {
  const distDir = resolveReleaseOutDir();
  if (distDir === ROOT_DIR || distDir === path.parse(distDir).root) {
    throw new Error(`Refusing unsafe release output directory '${distDir}'`);
  }
  const { buildBrowserGateScript, resolvePreset } = require(path.join(ROOT_DIR, "src", "index.js"));
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, "package.json"), "utf8"));

  fs.rmSync(distDir, { recursive: true, force: true });
  fs.mkdirSync(distDir, { recursive: true });

  // 1. Verify embedded unified gate.js cap (< 110,000 bytes)
  const unifiedJs = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true });
  const unifiedBytes = Buffer.byteLength(unifiedJs, "utf8");
  if (unifiedBytes >= UNIFIED_EMBEDDED_BYTE_CAP) {
    throw new Error(
      `Embedded unified gate.js exceeded byte cap: ${unifiedBytes} >= ${UNIFIED_EMBEDDED_BYTE_CAP}`
    );
  }

  // 2. Build standalone strict & balanced gate.js bundles and verify < 145,000 bytes
  const strictPreset = resolvePreset("strict", { sri: true });
  const strictJs = `${buildBrowserGateScript({
    defaultMode: "strict",
    autoBlockPage: strictPreset.autoBlockPage,
    antiCdp: strictPreset.antiCdp,
    allowDevTools: strictPreset.allowDevTools,
    sri: true,
  })}\n`;
  const strictBuf = Buffer.from(strictJs, "utf8");
  if (strictBuf.length >= STANDALONE_BYTE_CAP) {
    throw new Error(
      `Standalone strict veilbreak-gate.js exceeded byte cap: ${strictBuf.length} >= ${STANDALONE_BYTE_CAP}`
    );
  }

  const balancedPreset = resolvePreset("balanced", { sri: true });
  const balancedJs = `${buildBrowserGateScript({
    defaultMode: "balanced",
    autoBlockPage: balancedPreset.autoBlockPage,
    antiCdp: balancedPreset.antiCdp,
    allowDevTools: balancedPreset.allowDevTools,
    sri: true,
  })}\n`;
  const balancedBuf = Buffer.from(balancedJs, "utf8");
  if (balancedBuf.length >= STANDALONE_BYTE_CAP) {
    throw new Error(
      `Standalone balanced veilbreak-gate.balanced.js exceeded byte cap: ${balancedBuf.length} >= ${STANDALONE_BYTE_CAP}`
    );
  }

  // Verify generated browser bundles parse as valid JS
  new vm.Script(strictJs, { filename: "veilbreak-gate.js" });
  new vm.Script(balancedJs, { filename: "veilbreak-gate.balanced.js" });

  // 3. Build single-file executable CLI
  const cliBuf = buildSingleFileCli();
  const cliPath = path.join(distDir, "veilbreak-cli.cjs");
  fs.writeFileSync(cliPath, cliBuf, { mode: 0o755 });
  fs.chmodSync(cliPath, 0o755);

  const strictPath = path.join(distDir, "veilbreak-gate.js");
  const balancedPath = path.join(distDir, "veilbreak-gate.balanced.js");
  fs.writeFileSync(strictPath, strictBuf);
  fs.writeFileSync(balancedPath, balancedBuf);

  // 4. Write SRI.txt
  const strictSri = sha384Sri(strictBuf);
  const balancedSri = sha384Sri(balancedBuf);
  const sriText = [
    `# VeilBreak v${pkg.version} Subresource Integrity (SHA-384)`,
    "# IMPORTANT: Your web server or CDN must serve veilbreak-gate.js and veilbreak-gate.balanced.js",
    "# byte-for-byte unchanged (no re-minification, banner injection, or newline conversion)",
    "# for browser Subresource Integrity checks to match these SHA-384 digests.",
    `veilbreak-gate.js: ${strictSri}`,
    `veilbreak-gate.balanced.js: ${balancedSri}`,
    "",
    "# Drop-in HTML tags (when serving the standalone release files byte-for-byte unchanged):",
    `<script src="/veilbreak-gate.js" integrity="${strictSri}" crossorigin="anonymous" data-mode="strict" data-block-page="true"></script>`,
    `<script src="/veilbreak-gate.balanced.js" integrity="${balancedSri}" crossorigin="anonymous" data-mode="balanced" data-block-page="false"></script>`,
    "",
  ].join("\n");
  const sriBuf = Buffer.from(sriText, "utf8");
  fs.writeFileSync(path.join(distDir, "SRI.txt"), sriBuf);

  // 5. Write SHA256SUMS.txt
  const artifactRecords = [
    ["veilbreak-cli.cjs", cliBuf],
    ["veilbreak-gate.js", strictBuf],
    ["veilbreak-gate.balanced.js", balancedBuf],
    ["SRI.txt", sriBuf],
  ];
  const sha256Text =
    artifactRecords.map(([name, buf]) => `${sha256Hex(buf)}  ${name}`).join("\n") + "\n";
  fs.writeFileSync(path.join(distDir, "SHA256SUMS.txt"), sha256Text, "utf8");

  console.log(`[build:release] Built VeilBreak v${pkg.version} artifacts in ${distDir}:`);
  console.log(`  - veilbreak-cli.cjs (${cliBuf.length} bytes, executable)`);
  console.log(`  - veilbreak-gate.js (${strictBuf.length} bytes < ${STANDALONE_BYTE_CAP}, ${strictSri})`);
  console.log(`  - veilbreak-gate.balanced.js (${balancedBuf.length} bytes < ${STANDALONE_BYTE_CAP}, ${balancedSri})`);
  console.log(`  - unified embedded gate.js verified (${unifiedBytes} bytes < ${UNIFIED_EMBEDDED_BYTE_CAP})`);
  console.log("  - SRI.txt & SHA256SUMS.txt");
}

main();
