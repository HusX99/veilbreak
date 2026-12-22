#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const path = require("node:path");
const {
  createVeilBreakServer,
  compileNaturalLanguage,
  normalizeMode,
  resolvePreset,
  buildBrowserGateScript,
  VALID_HARDNESS_LEVELS,
  normalizeHardnessLevel,
  parseScheduleMs,
} = require("../src/index.js");

const pkgVersion = (() => {
  try {
    return require("../package.json").version || "2.6.0";
  } catch {
    return "2.6.0";
  }
})();

function shellQuote(arg) {
  const s = String(arg);
  if (/^[a-zA-Z0-9_./:@=,-]+$/.test(s)) return s;
  return `'${s.replace(/'/g, "'\\''")}'`;
}

function escapeHtmlAttr(s) {
  return String(s).replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function printHelp() {
  console.log(`VeilBreak v${pkgVersion} — Universal Anti-Stealth & Browser Integrity Gate

Natural-Language Mode:
  node bin/veilbreak.js ask "block stealth browsers on http://localhost:3000 on port 8080"
  node bin/veilbreak.js ask "protect http://localhost:3000 while keeping privacy browsers working"
  node bin/veilbreak.js explain "watch for anti-detect browsers without blocking on http://localhost:3000"

Commands:
  node bin/veilbreak.js protect --target <url> [--port 8080] [--host 127.0.0.1]
                        [--mode strict|paranoid|balanced|monitor|observe|off] [--paths /api]
                        [--trust-proxy 127.0.0.1,10.0.0.0/8] [--pow-bits 12] [--allow-devtools]
                        [--trial-rate-limit] [--hardness relaxed|standard|strict|hardened|fortress]
                        [--max-trials 12] [--lockout-ms 60000] [--ban-schedule 15m,2h,24h,7d]
                        [--ban-file <path>] [--ip-hard-threshold <n>] [--subnet-threshold <n>] [--tarpit-ms <ms>] [--stealth]
                        [--upstream-sign-key <secret>]
                        [--no-playground] [--no-debug-headers] [--no-inject] [--no-anti-cdp]
  node bin/veilbreak.js gate [--mode strict|paranoid|balanced|monitor|observe|off] [--paths /api]
                        [--base-path /__veilbreak] [--allow-devtools] [--no-anti-cdp] [--sri] [--out <file>]
  node bin/veilbreak.js demo [--port 8089] [--host 127.0.0.1]
                        [--mode strict|paranoid|balanced|monitor|observe|off] [--allow-devtools] [--no-anti-cdp]
  node bin/veilbreak.js snippet [--mode strict|paranoid|balanced|monitor|observe|off] [--allow-devtools]
  node bin/veilbreak.js ask|do "<natural language>" [--dry-run] [--json]
  node bin/veilbreak.js explain "<natural language>" [--json]

Environment:
  VEILBREAK_UPSTREAM_SIGN_KEY  Shared >=32-byte UTF-8 HMAC secret for X-VeilBreak-Verified upstream handoff (fallback when --upstream-sign-key is omitted)
`);
}

function buildSnippetsText(rawMode = "strict", allowDevTools = false) {
  const mode = normalizeMode(rawMode);
  const devAttr = allowDevTools ? ' data-allow-devtools="true"' : "";
  const devOpt = allowDevTools ? ", allowDevTools: true" : "";
  return `<!-- 1. One-line HTML drop-in (blocks stealth & automated browsers across the page) -->
<script src="/__veilbreak/gate.js" data-mode="${mode}" data-block-page="true"${devAttr}></script>

<!-- 2. Protect any specific Web Component / section with <veil-break> -->
<script src="/__veilbreak/gate.js" data-mode="${mode}" data-block-page="false"${devAttr}></script>
<veil-break mode="${mode}">
  <my-pricing-widget></my-pricing-widget>
</veil-break>

// 3. Express / Node.js server middleware (remember to include <script src="/__veilbreak/gate.js"> in your HTML!)
const { createVeilBreakMiddleware } = require("veilbreak");
app.use(createVeilBreakMiddleware({ mode: "${mode}", protectedPaths: ["/api"]${devOpt} }));
`;
}

function parseTargetStrict(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) throw new Error("Flag '--target' cannot be empty");
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid --target URL '${trimmed}': expected http:// or https:// URL`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported --target URL scheme '${parsed.protocol}': expected http:// or https://`);
  }
  return parsed.toString().replace(/\/$/, "");
}

function parseBasePathStrict(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) throw new Error("Flag '--base-path' cannot be empty");
  if (!trimmed.startsWith("/") || trimmed.startsWith("//")) {
    throw new Error(`Invalid --base-path '${trimmed}': expected a root-relative pathname starting with '/'`);
  }
  if (trimmed.includes("?") || trimmed.includes("#") || /[\r\n\0\s]/.test(trimmed)) {
    throw new Error(`Invalid --base-path '${trimmed}': query ('?'), fragment ('#'), and whitespace are not allowed`);
  }
  const clean = trimmed.replace(/\/+$/, "");
  if (!clean) {
    throw new Error("Invalid --base-path '/': expected a non-root prefix such as '/__veilbreak' or '/guard'");
  }
  return clean;
}

function parsePortStrict(raw) {
  const s = String(raw ?? "").trim();
  if (!/^\d{1,5}$/.test(s)) {
    throw new Error(`Invalid --port value '${raw}': expected decimal integer 0-65535`);
  }
  const n = Number(s);
  if (!Number.isInteger(n) || n < 0 || n > 65535) {
    throw new Error(`Invalid --port value '${raw}': expected integer 0-65535`);
  }
  return n;
}

function parseNonNegIntFlag(flag, raw, maxVal = 22) {
  const s = String(raw ?? "").trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`Invalid ${flag} value '${raw}': expected an integer 0-${maxVal}`);
  }
  const n = Number(s);
  if (!Number.isInteger(n) || n < 0 || n > maxVal) {
    throw new Error(`Invalid ${flag} value '${raw}': expected an integer 0-${maxVal}`);
  }
  return n;
}

function parsePositiveIntFlag(flag, raw, minVal = 1) {
  const s = String(raw ?? "").trim();
  if (!/^\d+$/.test(s)) {
    throw new Error(`Invalid ${flag} value '${raw}': expected an integer >= ${minVal}`);
  }
  const n = Number(s);
  if (!Number.isSafeInteger(n) || n < minVal) {
    throw new Error(`Invalid ${flag} value '${raw}': expected an integer >= ${minVal}`);
  }
  return n;
}

function parseFlags(args, { allowPositional = false, allowedFlags = null } = {}) {
  const opts = { positionals: [] };
  const valueFlags = new Set([
    "--target",
    "--port",
    "--host",
    "--mode",
    "--paths",
    "--trust-proxy",
    "--pow-bits",
    "--out",
    "--base-path",
    "--max-trials",
    "--lockout-ms",
    "--hardness",
    "--ban-file",
    "--ban-schedule",
    "--ip-hard-threshold",
    "--subnet-threshold",
    "--tarpit-ms",
    "--upstream-sign-key",
  ]);
  const boolFlags = new Set([
    "--dry-run",
    "--json",
    "--sri",
    "--allow-devtools",
    "--no-playground",
    "--no-debug-headers",
    "--no-inject",
    "--no-anti-cdp",
    "--trial-rate-limit",
    "--stealth",
  ]);
  let endOfFlags = false;

  for (let i = 0; i < args.length; i++) {
    let a = args[i];
    if (!endOfFlags && a === "--") {
      endOfFlags = true;
      continue;
    }
    if (!endOfFlags && (a === "--help" || a === "-h")) {
      opts.help = true;
      return opts;
    }
    if (endOfFlags) {
      if (!allowPositional) throw new Error(`Unexpected argument '${a}'. Run with --help for usage.`);
      opts.positionals.push(a);
      continue;
    }

    let inlineVal = null;
    if (a.startsWith("--") && a.includes("=")) {
      const eq = a.indexOf("=");
      inlineVal = a.slice(eq + 1);
      a = a.slice(0, eq);
    }

    if (boolFlags.has(a)) {
      if (allowedFlags && !allowedFlags.has(a)) {
        throw new Error(`Flag '${a}' is not supported for this command. Run with --help for usage.`);
      }
      if (inlineVal !== null) {
        throw new Error(`Flag '${a}' does not accept a value`);
      }
      if (a === "--dry-run") opts.dryRun = true;
      else if (a === "--json") opts.json = true;
      else if (a === "--sri") opts.sri = true;
      else if (a === "--allow-devtools") opts.allowDevTools = true;
      else if (a === "--no-playground") opts.enablePlayground = false;
      else if (a === "--no-debug-headers") opts.exposeDebugHeaders = false;
      else if (a === "--no-inject") opts.injectGate = false;
      else if (a === "--no-anti-cdp") opts.antiCdp = false;
      else if (a === "--trial-rate-limit") opts.trialRateLimit = true;
      else if (a === "--stealth") opts.stealthMode = true;
      continue;
    }

    if (valueFlags.has(a)) {
      if (allowedFlags && !allowedFlags.has(a)) {
        throw new Error(`Flag '${a}' is not supported for this command. Run with --help for usage.`);
      }
      const val = inlineVal !== null ? inlineVal : args[++i];
      if (val === undefined || (inlineVal === null && val.startsWith("--"))) {
        throw new Error(`Flag '${a}' requires a value`);
      }
      if (a === "--target") {
        opts.target = parseTargetStrict(val);
      } else if (a === "--port") {
        opts.port = parsePortStrict(val);
      } else if (a === "--host") {
        if (!val.trim()) throw new Error("Flag '--host' cannot be empty");
        opts.host = val.trim();
      } else if (a === "--mode") {
        opts.mode = normalizeMode(val);
      } else if (a === "--paths") {
        const list = val.split(",").map((s) => s.trim()).filter(Boolean);
        if (list.length === 0) throw new Error("Flag '--paths' must include at least one route prefix");
        opts.protectedPaths = list;
      } else if (a === "--trust-proxy") {
        const list = val.split(",").map((s) => s.trim()).filter(Boolean);
        if (list.length === 0) throw new Error("Flag '--trust-proxy' cannot be empty");
        opts.trustProxy = list;
      } else if (a === "--pow-bits") {
        opts.ticketPowBits = parseNonNegIntFlag("--pow-bits", val, 22);
      } else if (a === "--out") {
        if (!val.trim()) throw new Error("Flag '--out' cannot be empty");
        opts.out = val.trim();
      } else if (a === "--base-path") {
        opts.basePath = parseBasePathStrict(val);
      } else if (a === "--max-trials") {
        opts.maxTrialsPerWindow = parsePositiveIntFlag("--max-trials", val, 1);
      } else if (a === "--lockout-ms") {
        opts.baseLockoutMs = parsePositiveIntFlag("--lockout-ms", val, 1000);
      } else if (a === "--hardness") {
        const lvl = String(val || "").trim().toLowerCase();
        if (!VALID_HARDNESS_LEVELS.includes(lvl)) {
          throw new Error(`Invalid --hardness value '${val}': expected one of ${VALID_HARDNESS_LEVELS.join("|")}`);
        }
        opts.hardness = normalizeHardnessLevel(lvl);
      } else if (a === "--ban-file") {
        if (!val.trim()) throw new Error("Flag '--ban-file' cannot be empty");
        opts.banStorePath = val.trim();
      } else if (a === "--ban-schedule") {
        const parsed = parseScheduleMs(val);
        if (!parsed) throw new Error(`Invalid --ban-schedule '${val}': expected comma-separated durations like 15m,2h,24h,7d`);
        opts.lockoutScheduleMs = parsed;
      } else if (a === "--ip-hard-threshold") {
        opts.ipHardThreshold = parsePositiveIntFlag("--ip-hard-threshold", val, 1);
      } else if (a === "--subnet-threshold") {
        opts.subnetHardThreshold = parseNonNegIntFlag("--subnet-threshold", val, 1000);
      } else if (a === "--tarpit-ms") {
        opts.tarpitMs = parseNonNegIntFlag("--tarpit-ms", val, 10000);
      } else if (a === "--upstream-sign-key") {
        const keyBytes = Buffer.byteLength(val, "utf8");
        if (keyBytes < 32) {
          throw new Error(`Invalid --upstream-sign-key: key must be at least 32 UTF-8 bytes (got ${keyBytes})`);
        }
        opts.upstreamSignKey = val;
      }
      continue;
    }

    if (a.startsWith("-")) {
      throw new Error(`Unknown flag '${a}'. Run with --help to see supported flags.`);
    }
    if (!allowPositional) {
      throw new Error(`Unexpected argument '${a}'. Run with --help for usage.`);
    }
    opts.positionals.push(a);
  }
  return opts;
}

function formatHostForUrl(rawHost) {
  const h = String(rawHost || "127.0.0.1").trim() || "127.0.0.1";
  const bare = h.startsWith("[") && h.endsWith("]") ? h.slice(1, -1) : h;
  return bare.includes(":") ? `[${bare}]` : bare;
}

function applyCliOverridesToPlan(plan, flags) {
  const hasCliOverride =
    flags.port !== undefined ||
    flags.mode !== undefined ||
    flags.target !== undefined ||
    flags.protectedPaths !== undefined ||
    flags.basePath !== undefined ||
    flags.trustProxy !== undefined ||
    flags.host !== undefined ||
    flags.ticketPowBits !== undefined ||
    flags.allowDevTools !== undefined ||
    flags.antiCdp !== undefined ||
    flags.injectGate !== undefined ||
    flags.enablePlayground !== undefined ||
    flags.exposeDebugHeaders !== undefined ||
    flags.trialRateLimit !== undefined ||
    flags.hardness !== undefined ||
    flags.maxTrialsPerWindow !== undefined ||
    flags.baseLockoutMs !== undefined ||
    flags.banStorePath !== undefined ||
    flags.lockoutScheduleMs !== undefined ||
    flags.ipHardThreshold !== undefined ||
    flags.subnetHardThreshold !== undefined ||
    flags.tarpitMs !== undefined ||
    flags.stealthMode !== undefined;

  if (flags.port !== undefined && plan.intent !== "snippet") plan.options.port = flags.port;
  if (flags.mode !== undefined) plan.options.mode = flags.mode;
  if (plan.intent === "protect") {
    if (flags.target !== undefined) plan.options.target = flags.target;
    if (flags.protectedPaths !== undefined) plan.options.protectedPaths = flags.protectedPaths;
    if (flags.basePath !== undefined) plan.options.basePath = flags.basePath;
    if (flags.trustProxy !== undefined) plan.options.trustProxy = flags.trustProxy.join(",");
    if (flags.hardness !== undefined) plan.options.hardness = flags.hardness;
    if (flags.stealthMode !== undefined) plan.options.stealthMode = flags.stealthMode;
    if (flags.banStorePath !== undefined) plan.options.banStorePath = flags.banStorePath;
    if (flags.lockoutScheduleMs !== undefined) plan.options.lockoutScheduleMs = flags.lockoutScheduleMs;
    if (flags.maxTrialsPerWindow !== undefined) plan.options.maxTrialsPerWindow = flags.maxTrialsPerWindow;
    if (flags.baseLockoutMs !== undefined) plan.options.baseLockoutMs = flags.baseLockoutMs;
    if (flags.ipHardThreshold !== undefined) plan.options.ipHardThreshold = flags.ipHardThreshold;
    if (flags.subnetHardThreshold !== undefined) plan.options.subnetHardThreshold = flags.subnetHardThreshold;
    if (flags.tarpitMs !== undefined) plan.options.tarpitMs = flags.tarpitMs;
    if (flags.trialRateLimit !== undefined) plan.options.trialRateLimit = flags.trialRateLimit;
  }

  if (!hasCliOverride) return plan;

  if (plan.intent === "snippet") {
    plan.goal = `Print ready-to-paste HTML, <veil-break> Web Component, and Express integration snippets (${plan.options.mode})`;
    const parts = [`node bin/veilbreak.js snippet --mode ${plan.options.mode}`];
    if (flags.allowDevTools) parts.push("--allow-devtools");
    plan.command = parts.join(" ");
    return plan;
  }

  if (plan.intent === "demo") {
    plan.goal = `Launch live VeilBreak 15-invariant diagnostic playground & <veil-break> demo (${plan.options.mode})`;
    const parts = ["node bin/veilbreak.js demo", `--port ${plan.options.port}`, `--mode ${plan.options.mode}`];
    if (flags.host) parts.push(`--host ${shellQuote(flags.host)}`);
    if (flags.allowDevTools) parts.push("--allow-devtools");
    if (flags.antiCdp === false) parts.push("--no-anti-cdp");
    plan.command = parts.join(" ");
    return plan;
  }

  const hostUrl = formatHostForUrl(flags.host || "127.0.0.1");
  plan.goal = `Protect ${plan.options.target} against stealth & automated browsers on http://${hostUrl}:${plan.options.port} (${plan.options.mode})`;
  const cmdParts = [
    "node bin/veilbreak.js protect",
    `--target ${shellQuote(plan.options.target)}`,
    `--port ${plan.options.port}`,
  ];
  if (flags.host) cmdParts.push(`--host ${shellQuote(flags.host)}`);
  cmdParts.push(`--mode ${plan.options.mode}`, `--paths ${shellQuote(plan.options.protectedPaths.join(","))}`);
  if (flags.basePath) cmdParts.push(`--base-path ${shellQuote(flags.basePath)}`);
  if (plan.options.trustProxy) cmdParts.push(`--trust-proxy ${shellQuote(plan.options.trustProxy)}`);
  if (flags.ticketPowBits !== undefined) cmdParts.push(`--pow-bits ${flags.ticketPowBits}`);
  if (flags.hardness !== undefined) cmdParts.push(`--hardness ${shellQuote(flags.hardness)}`);
  if (flags.trialRateLimit) cmdParts.push("--trial-rate-limit");
  if (flags.maxTrialsPerWindow !== undefined) cmdParts.push(`--max-trials ${flags.maxTrialsPerWindow}`);
  if (flags.baseLockoutMs !== undefined) cmdParts.push(`--lockout-ms ${flags.baseLockoutMs}`);
  if (flags.banStorePath !== undefined) cmdParts.push(`--ban-file ${shellQuote(flags.banStorePath)}`);
  if (flags.lockoutScheduleMs !== undefined) cmdParts.push(`--ban-schedule ${shellQuote(flags.lockoutScheduleMs)}`);
  if (flags.ipHardThreshold !== undefined) cmdParts.push(`--ip-hard-threshold ${flags.ipHardThreshold}`);
  if (flags.subnetHardThreshold !== undefined) cmdParts.push(`--subnet-threshold ${flags.subnetHardThreshold}`);
  if (flags.tarpitMs !== undefined) cmdParts.push(`--tarpit-ms ${flags.tarpitMs}`);
  if (flags.stealthMode) cmdParts.push("--stealth");
  if (flags.allowDevTools) cmdParts.push("--allow-devtools");
  if (flags.enablePlayground === false) cmdParts.push("--no-playground");
  if (flags.exposeDebugHeaders === false) cmdParts.push("--no-debug-headers");
  if (flags.injectGate === false) cmdParts.push("--no-inject");
  if (flags.antiCdp === false) cmdParts.push("--no-anti-cdp");
  plan.command = cmdParts.join(" ");
  return plan;
}

function attachGracefulShutdown(closers) {
  let closing = false;
  const shutdown = () => {
    if (closing) process.exit(130);
    closing = true;
    const deadline = setTimeout(() => process.exit(0), 3000);
    if (typeof deadline.unref === "function") deadline.unref();
    Promise.all(closers.map((fn) => Promise.resolve().then(fn).catch(() => {}))).finally(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

async function runDemo(port = 8089, mode = "strict", host = "127.0.0.1", quietStdout = false, { allowDevTools, antiCdp } = {}) {
  const safeMode = normalizeMode(mode);
  const backend = http.createServer((req, res) => {
    const pathname = String(req.url || "/").split("?")[0];
    if (pathname === "/api/secret") {
      const payload = JSON.stringify({ ok: true, secret: "REAL_BROWSER_ONLY_API_DATA" });
      res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(payload) });
      res.end(payload);
      return;
    }
    const html = `<!doctype html><html><head><meta charset="utf-8"><title>VeilBreak Protected App</title></head>
<body style="background:#0b0f19;color:#e2e8f0;font-family:system-ui;padding:32px;">
  <h1>VeilBreak Protected Page (${safeMode})</h1>
  <p id="page-secret">REAL_BROWSER_CONTENT_MOUNTED</p>
  <veil-break id="wc-demo" mode="${safeMode}"><div id="wc-inner">WC_SECRET_VISIBLE</div></veil-break>
  <p><a href="/__veilbreak/playground" style="color:#38bdf8;">Open Live 15-Invariant Diagnostic Playground →</a></p>
</body></html>`;
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Content-Length": Buffer.byteLength(html) });
    res.end(html);
  });
  await new Promise((resolve, reject) => {
    backend.once("error", reject);
    backend.listen(0, "127.0.0.1", () => {
      backend.removeListener("error", reject);
      resolve();
    });
  });
  const bPort = backend.address().port;
  const closeBackend = () =>
    new Promise((r) => {
      if (typeof backend.closeAllConnections === "function") backend.closeAllConnections();
      backend.close(r);
    });

  let shield;
  let url;
  try {
    shield = createVeilBreakServer({
      target: `http://127.0.0.1:${bPort}`,
      mode: safeMode,
      protectedPaths: ["/api"],
      autoBlockPage: true,
      allowDevTools,
      antiCdp,
      onDetect: (ev) => {
        console.error(
          `[veilbreak] ${ev.blocked ? "BLOCKED" : "FLAGGED"} ${ev.method} ${ev.path} score=${ev.score}/${ev.threshold} reasons=${ev.reasons.join(",")}`
        );
      },
    });
    url = await shield.listen(port, host);
  } catch (err) {
    await closeBackend();
    throw err;
  }
  attachGracefulShutdown([() => shield.close(), closeBackend]);
  if (!quietStdout) {
    console.log(`[veilbreak] Demo active at ${url} (mode=${safeMode})`);
    console.log(`[veilbreak] Diagnostic playground: ${url}/__veilbreak/playground`);
  }
}

const PROTECT_FLAGS = new Set([
  "--target",
  "--port",
  "--host",
  "--mode",
  "--paths",
  "--base-path",
  "--trust-proxy",
  "--pow-bits",
  "--allow-devtools",
  "--trial-rate-limit",
  "--hardness",
  "--max-trials",
  "--lockout-ms",
  "--ban-file",
  "--ban-schedule",
  "--ip-hard-threshold",
  "--subnet-threshold",
  "--tarpit-ms",
  "--stealth",
  "--upstream-sign-key",
  "--no-playground",
  "--no-debug-headers",
  "--no-inject",
  "--no-anti-cdp",
]);
const GATE_FLAGS = new Set([
  "--mode",
  "--paths",
  "--base-path",
  "--sri",
  "--out",
  "--allow-devtools",
  "--no-anti-cdp",
  "--json",
]);
const DEMO_FLAGS = new Set(["--port", "--host", "--mode", "--allow-devtools", "--no-anti-cdp"]);
const SNIPPET_FLAGS = new Set(["--mode", "--allow-devtools"]);
const ASK_FLAGS = new Set([...PROTECT_FLAGS, "--dry-run", "--json"]);
const EXPLAIN_FLAGS = new Set([...PROTECT_FLAGS, "--json"]);

async function main() {
  const [, , cmd, ...rest] = process.argv;
  if (!cmd || cmd === "help" || cmd === "--help" || cmd === "-h") {
    printHelp();
    return;
  }

  if (cmd === "snippet") {
    const f = parseFlags(rest, { allowedFlags: SNIPPET_FLAGS });
    if (f.help) {
      printHelp();
      return;
    }
    console.log(buildSnippetsText(f.mode || "strict", Boolean(f.allowDevTools)));
    return;
  }

  if (cmd === "gate") {
    const f = parseFlags(rest, { allowedFlags: GATE_FLAGS });
    if (f.help) {
      printHelp();
      return;
    }
    const mode = normalizeMode(f.mode || "strict");
    const preset = resolvePreset(mode, {
      ...(f.antiCdp !== undefined ? { antiCdp: f.antiCdp } : {}),
      ...(f.allowDevTools !== undefined ? { allowDevTools: f.allowDevTools } : {}),
      ...(f.sri ? { sri: true } : {}),
    });
    const basePath = String(f.basePath || "/__veilbreak").replace(/\/+$/, "") || "/__veilbreak";
    const js = buildBrowserGateScript({
      basePath,
      defaultMode: mode,
      protectedPaths: f.protectedPaths || ["/api"],
      autoBlockPage: preset.autoBlockPage,
      antiCdp: preset.antiCdp,
      allowDevTools: preset.allowDevTools,
      sri: Boolean(f.sri),
    });
    const outJs = `${js}\n`;
    const buf = Buffer.from(outJs, "utf8");
    const sriVal = `sha384-${crypto.createHash("sha384").update(buf).digest("base64")}`;
    const ver = crypto.createHash("sha256").update(buf).digest("hex").slice(0, 12);
    const blockAttr = preset.autoBlockPage ? "true" : "false";
    const cdpAttr = preset.antiCdp === false ? ' data-anti-cdp="false"' : "";
    const devAttr = f.allowDevTools === true ? ' data-allow-devtools="true"' : "";
    const tag = `<script src="${escapeHtmlAttr(`${basePath}/gate.js?v=${ver}`)}" integrity="${sriVal}" data-mode="${mode}" data-block-page="${blockAttr}"${cdpAttr}${devAttr}></script>`;

    if (f.out) {
      const outPath = path.resolve(f.out);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, buf);
      if (f.json) {
        console.log(JSON.stringify({ ok: true, out: outPath, bytes: buf.length, mode, version: ver, sri: sriVal, tag }, null, 2));
      } else {
        console.log(`Wrote ${outPath} (${buf.length} bytes, mode=${mode})`);
        console.log(`SRI: ${sriVal}`);
        console.log(`Tag: ${tag}`);
      }
      return;
    }

    if (f.json) {
      console.log(JSON.stringify({ ok: true, bytes: buf.length, mode, version: ver, sri: sriVal, tag, script: outJs }, null, 2));
      return;
    }
    process.stdout.write(buf);
    process.stderr.write(`SRI: ${sriVal}\nTag: ${tag}\n`);
    return;
  }

  if (cmd === "ask" || cmd === "do" || cmd === "explain") {
    const forceDry = cmd === "explain";
    const flags = parseFlags(rest, {
      allowPositional: true,
      allowedFlags: forceDry ? EXPLAIN_FLAGS : ASK_FLAGS,
    });
    if (flags.help) {
      printHelp();
      return;
    }
    const rawPlan = compileNaturalLanguage(flags.positionals.join(" "));
    if (rawPlan.intent === "demo" && flags.enablePlayground === false) {
      throw new Error("Flag '--no-playground' cannot be used with demo/playground intent");
    }
    const plan = applyCliOverridesToPlan(rawPlan, flags);

    const dryRun = forceDry || Boolean(flags.dryRun);
    if (flags.json) {
      const payload = { ok: true, dryRun, ...plan };
      if (!dryRun && plan.intent === "snippet") {
        payload.snippet = buildSnippetsText(plan.options.mode, Boolean(flags.allowDevTools));
      }
      console.log(JSON.stringify(payload, null, 2));
      if (dryRun || plan.intent === "snippet") return;
    } else {
      console.log("[veilbreak natural language]");
      console.log(`  You asked: "${plan.input}"`);
      console.log(`  Goal:      ${plan.goal}`);
      console.log(`  Command:   ${plan.command}`);
      console.log("  Why:");
      for (const r of plan.reasons) console.log(`    - ${r}`);
      if (dryRun) {
        console.log('  Mode:      DRY-RUN (run with "node bin/veilbreak.js ask ..." to execute)');
        return;
      }
    }
    if (plan.intent === "snippet") {
      console.log(buildSnippetsText(plan.options.mode, Boolean(flags.allowDevTools)));
      return;
    }
    if (plan.intent === "demo") {
      await runDemo(plan.options.port, plan.options.mode, flags.host || "127.0.0.1", Boolean(flags.json), {
        allowDevTools: flags.allowDevTools,
        antiCdp: flags.antiCdp,
      });
      return;
    }
    const trialRateLimitOpt =
      flags.trialRateLimit ||
      flags.hardness !== undefined ||
      flags.maxTrialsPerWindow !== undefined ||
      flags.baseLockoutMs !== undefined ||
      flags.lockoutScheduleMs !== undefined ||
      flags.banStorePath !== undefined ||
      flags.ipHardThreshold !== undefined ||
      flags.subnetHardThreshold !== undefined ||
      flags.tarpitMs !== undefined
        ? {
            ...(flags.hardness !== undefined ? { hardness: flags.hardness } : {}),
            ...(flags.maxTrialsPerWindow !== undefined ? { maxTrialsPerWindow: flags.maxTrialsPerWindow } : {}),
            ...(flags.baseLockoutMs !== undefined ? { baseLockoutMs: flags.baseLockoutMs } : {}),
            ...(flags.lockoutScheduleMs !== undefined ? { lockoutScheduleMs: flags.lockoutScheduleMs } : {}),
            ...(flags.banStorePath !== undefined ? { banStorePath: flags.banStorePath } : {}),
            ...(flags.ipHardThreshold !== undefined ? { ipHardThreshold: flags.ipHardThreshold } : {}),
            ...(flags.subnetHardThreshold !== undefined ? { subnetHardThreshold: flags.subnetHardThreshold } : {}),
            ...(flags.tarpitMs !== undefined ? { tarpitMs: flags.tarpitMs } : {}),
          }
        : undefined;
    const envUpstreamSignKey = process.env.VEILBREAK_UPSTREAM_SIGN_KEY;
    const upstreamSignKey =
      flags.upstreamSignKey !== undefined
        ? flags.upstreamSignKey
        : envUpstreamSignKey !== undefined && envUpstreamSignKey !== ""
          ? envUpstreamSignKey
          : undefined;
    const shield = createVeilBreakServer({
      ...plan.options,
      basePath: flags.basePath,
      ticketPowBits: flags.ticketPowBits,
      enablePlayground: flags.enablePlayground,
      exposeDebugHeaders: flags.exposeDebugHeaders,
      injectGate: flags.injectGate,
      antiCdp: flags.antiCdp,
      allowDevTools: flags.allowDevTools,
      stealthMode: flags.stealthMode,
      upstreamSignKey,
      trialRateLimit: trialRateLimitOpt,
      onDetect: (ev) =>
        console.error(
          `[veilbreak] ${ev.blocked ? "BLOCKED" : "FLAGGED"} ${ev.method} ${ev.path} score=${ev.score}/${ev.threshold} reasons=${ev.reasons.join(",")}`
        ),
    });
    const url = await shield.listen(plan.options.port, flags.host || "127.0.0.1");
    attachGracefulShutdown([() => shield.close()]);
    if (!flags.json) {
      console.log(`[veilbreak] Gate listening at ${url} -> ${plan.options.target} (mode=${shield.mode})`);
    }
    return;
  }

  if (cmd === "demo") {
    const f = parseFlags(rest, { allowedFlags: DEMO_FLAGS });
    if (f.help) {
      printHelp();
      return;
    }
    await runDemo(f.port ?? 8089, f.mode || "strict", f.host || "127.0.0.1", false, {
      allowDevTools: f.allowDevTools,
      antiCdp: f.antiCdp,
    });
    return;
  }

  if (cmd === "protect") {
    const f = parseFlags(rest, { allowedFlags: PROTECT_FLAGS });
    if (f.help) {
      printHelp();
      return;
    }
    if (!f.target) {
      console.error("Missing --target <url> (example: node bin/veilbreak.js protect --target http://127.0.0.1:3000 --port 8080)");
      process.exit(1);
    }
    const trialRateLimitOpt =
      f.trialRateLimit ||
      f.hardness !== undefined ||
      f.maxTrialsPerWindow !== undefined ||
      f.baseLockoutMs !== undefined ||
      f.lockoutScheduleMs !== undefined ||
      f.banStorePath !== undefined ||
      f.ipHardThreshold !== undefined ||
      f.subnetHardThreshold !== undefined ||
      f.tarpitMs !== undefined
        ? {
            ...(f.hardness !== undefined ? { hardness: f.hardness } : {}),
            ...(f.maxTrialsPerWindow !== undefined ? { maxTrialsPerWindow: f.maxTrialsPerWindow } : {}),
            ...(f.baseLockoutMs !== undefined ? { baseLockoutMs: f.baseLockoutMs } : {}),
            ...(f.lockoutScheduleMs !== undefined ? { lockoutScheduleMs: f.lockoutScheduleMs } : {}),
            ...(f.banStorePath !== undefined ? { banStorePath: f.banStorePath } : {}),
            ...(f.ipHardThreshold !== undefined ? { ipHardThreshold: f.ipHardThreshold } : {}),
            ...(f.subnetHardThreshold !== undefined ? { subnetHardThreshold: f.subnetHardThreshold } : {}),
            ...(f.tarpitMs !== undefined ? { tarpitMs: f.tarpitMs } : {}),
          }
        : undefined;
    const envUpstreamSignKey = process.env.VEILBREAK_UPSTREAM_SIGN_KEY;
    const upstreamSignKey =
      f.upstreamSignKey !== undefined
        ? f.upstreamSignKey
        : envUpstreamSignKey !== undefined && envUpstreamSignKey !== ""
          ? envUpstreamSignKey
          : undefined;
    const shield = createVeilBreakServer({
      target: f.target,
      mode: f.mode || "strict",
      basePath: f.basePath,
      protectedPaths: f.protectedPaths || ["/api"],
      trustProxy: f.trustProxy,
      ticketPowBits: f.ticketPowBits,
      enablePlayground: f.enablePlayground,
      exposeDebugHeaders: f.exposeDebugHeaders,
      injectGate: f.injectGate,
      antiCdp: f.antiCdp,
      allowDevTools: f.allowDevTools,
      stealthMode: f.stealthMode,
      upstreamSignKey,
      trialRateLimit: trialRateLimitOpt,
      onDetect: (ev) => {
        console.error(
          `[veilbreak] ${ev.blocked ? "BLOCKED" : "FLAGGED"} ${ev.method} ${ev.path} score=${ev.score}/${ev.threshold} reasons=${ev.reasons.join(",")}`
        );
      },
    });
    const url = await shield.listen(f.port ?? 8080, f.host || "127.0.0.1");
    attachGracefulShutdown([() => shield.close()]);
    console.log(`[veilbreak] Gate active at ${url} -> ${f.target} (mode=${shield.mode})`);
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
