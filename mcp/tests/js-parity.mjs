// SPDX-License-Identifier: Apache-2.0
// Verifies 100% live JS <-> Rust MCP parity for VeilBreak SECURITY_PRESETS,
// HARDNESS_PROFILES, all 21 FLAG bits, and request-header + telemetry scoring.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { resolvePreset } = require("../../src/presets.js");
const {
  createTrialRateLimiter,
  resolveHardnessProfile,
  VALID_HARDNESS_LEVELS,
} = require("../../src/rate-limit.js");
const {
  FLAG,
  DEFINED_FLAG_MASK,
  decodeFlags,
  evaluateTelemetry,
  evaluateRequestHeaders,
} = require("../../src/probes.js");

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MCP_DIR = path.resolve(HERE, "..");
const BIN =
  process.env.VEILBREAK_MCP_BIN ||
  path.join(
    MCP_DIR,
    "target",
    "release",
    process.platform === "win32" ? "veilbreak-mcp.exe" : "veilbreak-mcp"
  );

function callMcp(requests, extraArgs = []) {
  const BATCH_SIZE = 24;
  const byId = new Map();
  for (let i = 0; i < requests.length; i += BATCH_SIZE) {
    const chunk = requests.slice(i, i + BATCH_SIZE);
    const init =
      [
        JSON.stringify({
          jsonrpc: "2.0",
          id: 0,
          method: "initialize",
          params: { protocolVersion: "2025-11-25" },
        }),
        JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
        ...chunk.map((r) => JSON.stringify(r)),
      ].join("\n") + "\n";

    const res = spawnSync(BIN, ["--root", MCP_DIR, ...extraArgs], {
      input: init,
      encoding: "utf8",
    });
    assert.equal(res.status, 0, `veilbreak-mcp failed: ${res.stderr}`);
    for (const line of res.stdout.trim().split("\n")) {
      const msg = JSON.parse(line);
      if (msg.id !== undefined) byId.set(msg.id, msg);
    }
  }
  return byId;
}

const reqs = [];
let id = 1;
const modes = ["off", "monitor", "balanced", "strict", "paranoid"];

for (const mode of modes) {
  reqs.push({
    jsonrpc: "2.0",
    id: id++,
    method: "tools/call",
    params: { name: "veilbreak_plan_config", arguments: { mode, hardness: "none" } },
  });
}

for (const level of VALID_HARDNESS_LEVELS) {
  reqs.push({
    jsonrpc: "2.0",
    id: id++,
    method: "tools/call",
    params: { name: "veilbreak_plan_config", arguments: { mode: "balanced", hardness: level } },
  });
}

// Verify every single one of the 21 defined FLAG bits decodes to the exact JS reason name.
for (let bit = 0; bit < 21; bit++) {
  reqs.push({
    jsonrpc: "2.0",
    id: id++,
    method: "tools/call",
    params: {
      name: "veilbreak_evaluate_signals",
      arguments: { mode: "strict", flags: 1 << bit },
    },
  });
}

// Verify combined telemetry + HTTP header scoring parity across modes.
const combinedCases = [
  {
    label: "webdriver",
    jsTelemetry: { webdriver: true },
    jsHeaders: null,
    mcpArgs: { flags: FLAG.WEBDRIVER_FLAG },
  },
  {
    label: "webdriver+cdp",
    jsTelemetry: { webdriver: true, cdpRuntimeEnable: true },
    jsHeaders: null,
    mcpArgs: { flags: FLAG.WEBDRIVER_FLAG | FLAG.CDP_RUNTIME_ENABLE },
  },
  {
    label: "automation-ua",
    jsTelemetry: {},
    jsHeaders: { "user-agent": "Playwright/1.50" },
    mcpArgs: { user_agent: "Playwright/1.50" },
  },
  {
    label: "ai-crawler-ua",
    jsTelemetry: {},
    jsHeaders: { "user-agent": "FirecrawlAgent/1.0" },
    mcpArgs: { user_agent: "FirecrawlAgent/1.0" },
  },
  {
    label: "os-header-contradiction",
    jsTelemetry: {},
    jsHeaders: {
      "user-agent":
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      "sec-ch-ua-platform": '"Linux"',
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
    },
    mcpArgs: {
      user_agent:
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      sec_ch_ua_platform: '"Linux"',
      sec_fetch_site: "same-origin",
      sec_fetch_mode: "cors",
    },
  },
  {
    label: "clean-chrome",
    jsTelemetry: { webdriver: false, platform: "Linux x86_64" },
    jsHeaders: {
      "user-agent":
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
    },
    mcpArgs: {
      flags: 0,
      platform: "Linux x86_64",
      user_agent:
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      sec_fetch_site: "same-origin",
      sec_fetch_mode: "cors",
    },
  },
  {
    label: "chrome-missing-fetch-metadata",
    jsTelemetry: { webdriver: false, platform: "Linux x86_64" },
    jsHeaders: {
      "user-agent":
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
    },
    mcpArgs: {
      flags: 0,
      platform: "Linux x86_64",
      user_agent:
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
    },
  },
  {
    label: "sec-ch-ua-grease-and-version-lie",
    jsTelemetry: {},
    jsHeaders: {
      "user-agent":
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      "sec-ch-ua": '" Not A;Brand";v="99", "Chromium";v="120"',
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
    },
    mcpArgs: {
      user_agent:
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      sec_ch_ua: '" Not A;Brand";v="99", "Chromium";v="120"',
      sec_fetch_site: "same-origin",
      sec_fetch_mode: "cors",
    },
  },
  {
    label: "darwin-macos-clean",
    jsTelemetry: { webdriver: false, platform: "MacIntel" },
    jsHeaders: {
      "user-agent":
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      "sec-ch-ua-platform": '"Darwin"',
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
    },
    mcpArgs: {
      flags: 0,
      platform: "MacIntel",
      user_agent:
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      sec_ch_ua_platform: '"Darwin"',
      sec_fetch_site: "same-origin",
      sec_fetch_mode: "cors",
    },
  },
  {
    label: "android-tegra-gpu-clean",
    jsTelemetry: { webdriver: false, platform: "Linux armv8l" },
    jsHeaders: {
      "user-agent":
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/135.0.0.0 Mobile Safari/537.36",
      "sec-ch-ua-platform": '"Android"',
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
    },
    mcpArgs: {
      flags: 0,
      platform: "Linux armv8l",
      webgl_renderer: "NVIDIA Tegra",
      user_agent:
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 Chrome/135.0.0.0 Mobile Safari/537.36",
      sec_ch_ua_platform: '"Android"',
      sec_fetch_site: "same-origin",
      sec_fetch_mode: "cors",
    },
  },
  {
    label: "sec-ch-ua-lightpanda",
    jsTelemetry: {},
    jsHeaders: {
      "user-agent":
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      "sec-ch-ua": '"Lightpanda";v="135"',
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
    },
    mcpArgs: {
      user_agent:
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/135.0.0.0 Safari/537.36",
      sec_ch_ua: '"Lightpanda";v="135"',
      sec_fetch_site: "same-origin",
      sec_fetch_mode: "cors",
    },
  },
];

for (const mode of ["monitor", "balanced", "strict", "paranoid"]) {
  for (const tc of combinedCases) {
    reqs.push({
      jsonrpc: "2.0",
      id: id++,
      method: "tools/call",
      params: { name: "veilbreak_evaluate_signals", arguments: { mode, ...tc.mcpArgs } },
    });
  }
}

const byId = callMcp(reqs);
let cursor = 1;

// 1. SECURITY_PRESETS parity
for (const mode of modes) {
  const js = resolvePreset(mode);
  const rust = byId.get(cursor++).result.structuredContent.preset;
  assert.equal(rust.mode, js.mode);
  assert.equal(rust.threshold, Number.isFinite(js.threshold) ? js.threshold : null);
  assert.equal(rust.ticket_pow_bits, js.ticketPowBits);
  assert.equal(rust.bind_ip, js.bindIp);
  assert.equal(rust.require_fetch_metadata, js.requireFetchMetadata);
  assert.equal(rust.block_ai_crawlers, js.blockAiCrawlers);
  assert.equal(rust.anti_cdp, js.antiCdp);
  assert.equal(rust.allow_devtools, js.allowDevTools);
  assert.equal(rust.cdp_runtime_weight, js.cdpRuntimeWeight);
  assert.equal(rust.auto_block_page, js.autoBlockPage);
  assert.equal(rust.sri, js.sri);
}

// 2. HARDNESS_PROFILES parity
for (const level of VALID_HARDNESS_LEVELS) {
  const js = resolveHardnessProfile(level);
  const rust = byId.get(cursor++).result.structuredContent.hardness;
  assert.equal(rust.level, js.level);
  assert.equal(rust.pow_bits, js.powBits);
  assert.equal(rust.pow_step_bits, js.powStepBits);
  assert.equal(rust.max_pow_bits, js.maxPowBits);
  assert.equal(rust.window_ms, js.windowMs);
  assert.equal(rust.ban_memory_ms, js.banMemoryMs);
  assert.equal(rust.ua_lockout_threshold, js.uaLockoutThreshold);
  assert.equal(rust.ip_hard_threshold, js.ipHardThreshold);
  assert.equal(rust.max_trials_per_window, js.maxTrialsPerWindow);
  assert.equal(rust.subnet_hard_threshold, js.subnetHardThreshold);
  assert.deepEqual(rust.lockout_schedule_ms, [...js.lockoutScheduleMs]);
  assert.equal(rust.penalize_banned_hits, js.penalizeBannedHits);
  assert.equal(rust.ban_hit_extend_ms, js.banHitExtendMs);
  assert.equal(rust.tarpit_ms, js.tarpitMs);
}

// 3. All 21 FLAG bit reasons parity
assert.equal(DEFINED_FLAG_MASK, 0x1fffff);
for (let bit = 0; bit < 21; bit++) {
  const expectedReasons = decodeFlags(1 << bit);
  const rust = byId.get(cursor++).result.structuredContent;
  assert.deepEqual(rust.reasons, expectedReasons, `FLAG bit ${bit} reason mismatch`);
}

// 4. Combined telemetry + HTTP request-header parity
for (const mode of ["monitor", "balanced", "strict", "paranoid"]) {
  const jsPreset = resolvePreset(mode);
  const enforcing = mode === "balanced" || mode === "strict" || mode === "paranoid";
  for (const tc of combinedCases) {
    const rust = byId.get(cursor++).result.structuredContent;
    const jsTel = evaluateTelemetry(tc.jsTelemetry, { mode });
    const jsHdr = tc.jsHeaders
      ? evaluateRequestHeaders(tc.jsHeaders, {
          enforcing,
          requireFetchMetadata: jsPreset.requireFetchMetadata,
          blockAiCrawlers: jsPreset.blockAiCrawlers,
        })
      : { score: 0, reasons: [] };
    const combinedReasons = [...new Set([...jsTel.reasons, ...jsHdr.reasons])];
    const hasParanoidCdp =
      mode === "paranoid" &&
      jsPreset.antiCdp &&
      ((tc.mcpArgs.flags & ((1 << 6) | (1 << 8) | (1 << 19))) !== 0 ||
        (!jsPreset.allowDevTools && (tc.mcpArgs.flags & (1 << 7)) !== 0));
    if (hasParanoidCdp && !combinedReasons.includes("CDP_ACTIVE_DENIED")) {
      combinedReasons.push("CDP_ACTIVE_DENIED");
    }
    const combinedScore = jsTel.score + jsHdr.score + (hasParanoidCdp ? 6 : 0);
    const jsBlocked =
      mode !== "monitor" &&
      (combinedScore >= jsPreset.threshold ||
        combinedReasons.includes("AUTOMATION_UA_DENIED") ||
        combinedReasons.includes("AI_CRAWLER_OR_SCRAPER_DENIED") ||
        combinedReasons.includes("CDP_ACTIVE_DENIED"));

    assert.equal(
      rust.threshold,
      Number.isFinite(jsPreset.threshold) ? jsPreset.threshold : null
    );
    assert.equal(
      rust.score,
      combinedScore,
      `score mismatch mode=${mode} case=${tc.label} (rust=${rust.score} ${JSON.stringify(rust.reasons)} vs js=${combinedScore} ${JSON.stringify(combinedReasons)})`
    );
    assert.deepEqual(
      [...rust.reasons].sort(),
      [...combinedReasons].sort(),
      `reasons mismatch mode=${mode} case=${tc.label}`
    );
    assert.equal(
      rust.blocked,
      jsBlocked,
      `blocked mismatch mode=${mode} case=${tc.label} (rust=${rust.blocked} score=${rust.score} vs js=${jsBlocked} score=${combinedScore})`
    );
  }
}

// 5. Live createTrialRateLimiter({ persistPath }) -> bans.json v2 disk format parity!
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vb-mcp-parity-"));
const banPath = path.join(tmpDir, "bans.json");
try {
  const baseNow = Date.now();
  const rl = createTrialRateLimiter({
    hardness: "hardened",
    persistPath: banPath,
  });
  rl.recordFailure({ ip: "203.0.113.10", userAgent: "bot-a", hard: true, reason: "WEBDRIVER_FLAG", now: baseNow });
  rl.recordFailure({ ip: "203.0.113.11", userAgent: "bot-b", hard: true, reason: "WEBDRIVER_FLAG", now: baseNow });
  rl.recordFailure({ ip: "203.0.113.12", userAgent: "bot-c", hard: true, reason: "WEBDRIVER_FLAG", now: baseNow });
  assert.equal(rl.flush(baseNow), true, "rate limiter must flush v2 bans.json");

  const banResps = callMcp(
    [
      {
        jsonrpc: "2.0",
        id: 500,
        method: "tools/call",
        params: {
          name: "veilbreak_inspect_bans",
          arguments: { path: banPath, filter_ip: "::ffff:203.0.113.10", now_ms: baseNow + 1000 },
        },
      },
    ],
    ["--allow-ban-file", banPath]
  );
  const banOut = banResps.get(500).result.structuredContent;
  assert.equal(banOut.ok, true);
  assert.equal(banOut.schema_version, 2);
  assert.equal(banOut.active_ip_bans, 3);
  assert.equal(banOut.active_subnet_bans, 1);
  assert.equal(banOut.tracked_subnet_offenders, 1);
  assert.equal(banOut.malformed_entries, 0);
  assert.equal(banOut.ip_lookup.ip, "203.0.113.x");
  assert.equal(banOut.ip_lookup.ip_banned, true);
  assert.equal(banOut.ip_lookup.subnet_banned, true);
  assert.equal(banOut.perms_ok_0600, process.platform === "win32" ? null : true);

  // 6. Verify every flag emitted in veilbreak_plan_config cli_command exists in live `veilbreak --help`!
  const helpRes = spawnSync(process.execPath, [path.resolve(MCP_DIR, "../bin/veilbreak.js"), "--help"], {
    encoding: "utf8",
  });
  assert.equal(helpRes.status, 0);
  const validCliFlags = new Set(helpRes.stdout.match(/--[a-z][a-z0-9-]*/g) || []);
  const planResps = callMcp([
    {
      jsonrpc: "2.0",
      id: 600,
      method: "tools/call",
      params: {
        name: "veilbreak_plan_config",
        arguments: {
          mode: "strict",
          hardness: "hardened",
          base_path: "/__vb",
          paths: ["/api"],
          trust_proxy: ["127.0.0.1"],
          ban_file: "./vb-bans.json",
          pow_bits: 14,
          allow_devtools: true,
          anti_cdp: false,
          stealth: true,
          upstream_handoff: true,
        },
      },
    },
  ]);
  const emittedCli = planResps.get(600).result.structuredContent.cli_command;
  for (const fl of new Set(emittedCli.match(/--[a-z][a-z0-9-]*/g) || [])) {
    assert.ok(validCliFlags.has(fl), `emitted cli_command flag '${fl}' missing from live veilbreak --help`);
  }
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}

console.log(
  `[veilbreak-mcp js-parity] PASS (${reqs.length + 2} live JS <-> Rust parity checks including real v2 bans.json + CLI flags verified)`
);
