#!/usr/bin/env node
"use strict";

/**
 * VeilBreak Live Multi-Browser & Anti-Scraper Benchmark Runner (Zero-Dependency Node.js).
 *
 * Tests clean desktop control browsers (Chrome, Firefox via xvfb-run + xdotool),
 * Tier-1 HTTP/scripted clients (Node HTTP client with curl UA, spoofed-UA client), and any locally
 * installed Node.js automation frameworks against `benchmarks/bench_server.js`.
 *
 * Pass `--write` (writes `benchmarks/local-results.json`) or `--out <path>`
 * to save JSON results without modifying tracked `benchmarks/results.json`.
 */

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { spawn, spawnSync, execFileSync } = require("node:child_process");

const REPO_ROOT = path.resolve(__dirname, "..");
const PKG_VERSION = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8")).version || "2.3.6";
const PORT = Number(process.env.VB_BENCH_PORT || "18995");
const MODE = process.env.VB_BENCH_MODE || "strict";
const BASE = `http://127.0.0.1:${PORT}/`;

// WHATWG Fetch / Chromium / Firefox bad ports rejected by Node 22 fetch() and browsers.
const BAD_FETCH_PORTS = new Set([
  1, 7, 9, 11, 13, 15, 17, 19, 20, 21, 22, 23, 25, 37, 42, 43, 53, 69, 77, 79, 87, 95,
  101, 102, 103, 104, 109, 110, 111, 113, 115, 117, 119, 123, 135, 137, 139, 143, 161, 179,
  389, 427, 465, 512, 513, 514, 515, 526, 530, 531, 532, 540, 548, 554, 556, 563, 587, 601,
  636, 989, 990, 993, 995, 1719, 1720, 1723, 2049, 3659, 4045, 4190, 5060, 5061, 6000, 6566,
  6665, 6666, 6667, 6668, 6669, 6679, 6697, 10080,
]);

function validateBenchPort(port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid VB_BENCH_PORT=${port}: expected an integer TCP port in 1..65535`);
  }
  if (BAD_FETCH_PORTS.has(port)) {
    throw new Error(
      `Unsupported VB_BENCH_PORT=${port}: blocked by WHATWG Fetch/browser bad-port list (choose another port such as 18995)`
    );
  }
  return port;
}

function isExecutableFile(p, platform = process.platform) {
  try {
    if (!fs.statSync(p).isFile()) return false;
    if (platform !== "win32") fs.accessSync(p, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function whichBin(names, env = process.env, platform = process.platform, { skipWinBatch = false } = {}) {
  const pathDirs = String((env && env.PATH) || "").split(path.delimiter).filter(Boolean);
  const rawWinExts = platform === "win32"
    ? String((env && env.PATHEXT) || ".EXE;.CMD;.BAT;.COM").split(";").filter(Boolean)
    : [""];
  const winExts = skipWinBatch && platform === "win32"
    ? rawWinExts.filter((ext) => !/^\.(?:cmd|bat)$/i.test(ext.trim()))
    : rawWinExts;
  const extsToTry = winExts.length > 0 ? winExts : [""];
  for (const raw of names) {
    const name = raw ? String(raw).trim() : "";
    if (!name) continue;
    if (skipWinBatch && platform === "win32" && /\.(?:cmd|bat)$/i.test(name)) continue;
    if (path.isAbsolute(name) || name.includes("/") || name.includes("\\")) {
      if (isExecutableFile(name, platform)) return path.resolve(name);
      continue;
    }
    for (const dir of pathDirs) {
      for (const ext of extsToTry) {
        const cand = path.join(dir, ext && !name.toLowerCase().endsWith(ext.toLowerCase()) ? name + ext : name);
        if (skipWinBatch && platform === "win32" && /\.(?:cmd|bat)$/i.test(cand)) continue;
        if (isExecutableFile(cand, platform)) return cand;
      }
    }
  }
  return null;
}

function resolveBrowserBin(envVarName, fallbackNames = [], { env = process.env, throwOnInvalid = true, platform = process.platform } = {}) {
  const rawOverride = env && env[envVarName];
  const override = rawOverride !== undefined && rawOverride !== null ? String(rawOverride).trim() : "";
  if (override) {
    if (platform === "win32" && /\.(?:cmd|bat)$/i.test(override)) {
      const err = new Error(
        `Invalid explicit ${envVarName}=${override}: Windows .cmd/.bat batch launchers are not supported for browser overrides; provide the native .exe path`
      );
      if (throwOnInvalid) throw err;
      return { bin: null, error: err };
    }
    const resolved = whichBin([override], env, platform, { skipWinBatch: true });
    if (!resolved) {
      const err = new Error(`Invalid explicit ${envVarName}=${override}: executable not found or not executable`);
      if (throwOnInvalid) throw err;
      return { bin: null, error: err };
    }
    if (platform === "win32" && /\.(?:cmd|bat)$/i.test(resolved)) {
      const err = new Error(
        `Invalid explicit ${envVarName}=${override} (resolved to ${resolved}): Windows .cmd/.bat batch launchers are not supported for browser overrides; provide the native .exe path`
      );
      if (throwOnInvalid) throw err;
      return { bin: null, error: err };
    }
    return throwOnInvalid ? resolved : { bin: resolved, error: null };
  }
  const found = whichBin(fallbackNames, env, platform, { skipWinBatch: true });
  return throwOnInvalid ? found : { bin: found, error: null };
}

function getChromeFallbackNames(platform = process.platform) {
  return platform === "win32"
    ? ["chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]
    : ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"];
}

const CHROME_RES = resolveBrowserBin("VB_CHROME_BIN", getChromeFallbackNames(), { throwOnInvalid: false });
const FIREFOX_RES = resolveBrowserBin("VB_FIREFOX_BIN", ["firefox"], { throwOnInvalid: false });
const CHROME_BIN = CHROME_RES.bin;
const FIREFOX_BIN = FIREFOX_RES.bin;
const XVFB_BIN = whichBin(["xvfb-run"]);
const XDOTOOL_BIN = whichBin(["xdotool"]);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function clearOut(outDir, label) {
  const p = path.join(outDir, `${label}.json`);
  try {
    fs.unlinkSync(p);
  } catch (err) {
    if (!err || err.code !== "ENOENT") {
      throw new Error(`Failed clearing prior case report at ${p}: ${(err && err.message) || err}`);
    }
  }
}

async function readOut(outDir, label, timeoutMs = 15000) {
  const p = path.join(outDir, `${label}.json`);
  const deadline = Date.now() + Math.max(0, timeoutMs);
  for (;;) {
    try {
      const st = fs.statSync(p);
      if (st.size > 20) return JSON.parse(fs.readFileSync(p, "utf8"));
    } catch {}
    if (Date.now() >= deadline) break;
    await sleep(200);
  }
  return null;
}

async function httpJson(url, headers, timeoutMs = 5000) {
  const parsed = new URL(url);
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(val);
    };
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || 80,
        path: `${parsed.pathname}${parsed.search}`,
        method: "GET",
        headers: headers || {},
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          const raw = Buffer.concat(chunks).toString("utf8");
          try {
            finish(null, { status: res.statusCode || 0, body: JSON.parse(raw) });
          } catch {
            finish(null, { status: res.statusCode || 0, body: { raw } });
          }
        });
        res.on("error", (err) => finish(err));
      }
    );
    const timer = setTimeout(() => {
      const err = new Error(`HTTP request timed out after ${timeoutMs}ms`);
      err.name = "TimeoutError";
      req.destroy(err);
      finish(err);
    }, timeoutMs);
    req.on("error", (err) => finish(err));
    req.end();
  });
}

function hasVeilBreakDecision(res) {
  if (!res || !res.body || res.status === 429 || res.status >= 500) return false;
  if (res.status === 200) {
    return (res.body.ok === true && typeof res.body.secret === "string") || typeof res.body.score === "number";
  }
  if (res.status === 403) {
    return res.body.error === "VEILBREAK_DENIED" || typeof res.body.score === "number";
  }
  return false;
}

async function testHttpScrapers(checkServerAlive = null) {
  const out = [];
  const runCase = async (label, category, name, fn) => {
    if (checkServerAlive) checkServerAlive();
    try {
      const res = await fn();
      if (checkServerAlive) checkServerAlive();
      return res;
    } catch (err) {
      if (checkServerAlive) checkServerAlive();
      return {
        label,
        status: "ERROR",
        category,
        name,
        note: String(err?.message || err || "HTTP request failed"),
      };
    }
  };

  out.push(
    await runCase("curl_http_scraper", "Tier 1: HTTP Scraper", "Node HTTP client (curl UA)", async () => {
      const r1 = await httpJson(`${BASE}api/secret`, { "User-Agent": "curl/8.5.0" });
      if (r1.status === 429) {
        return {
          label: "curl_http_scraper",
          status: "THROTTLED",
          category: "Tier 1: HTTP Scraper",
          name: "Node HTTP client (curl UA)",
          note: "Rate-limited (HTTP 429); inconclusive",
        };
      }
      if (!hasVeilBreakDecision(r1)) {
        return {
          label: "curl_http_scraper",
          status: "ERROR",
          category: "Tier 1: HTTP Scraper",
          name: "Node HTTP client (curl UA)",
          note: `HTTP ${r1.status} without VeilBreak enforcement decision`,
        };
      }
      const blocked1 = Boolean(r1.body.error === "VEILBREAK_DENIED" || r1.status === 401 || r1.status === 403);
      return {
        label: "curl_http_scraper",
        status: "OK",
        category: "Tier 1: HTTP Scraper",
        name: "Node HTTP client (curl UA)",
        stage1: {
          blocked: blocked1,
          score: typeof r1.body.score === "number" ? r1.body.score : null,
          threshold: typeof r1.body.threshold === "number" ? r1.body.threshold : null,
          reasons: r1.body.reasons || (r1.body.error ? [r1.body.error] : (blocked1 ? ["BLOCKED"] : [])),
          wcStatus: "n/a",
          apiPassiveStatus: r1.status,
          apiPassiveOk: r1.status === 200,
        },
        stage2: null,
        probeMs: 0.0,
      };
    })
  );

  out.push(
    await runCase("curl_spoofed_ua", "Tier 1b: Spoofed HTTP Client", "Spoofed-UA HTTP (/ticket + forged V2)", async () => {
      const spoofUa = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36";
      const t = await httpJson(`${BASE}__veilbreak/ticket`, { "User-Agent": spoofUa });
      let apiRes = null;
      if (t.status === 200 && t.body.ticket) {
        const tk = t.body.ticket;
        const d = crypto.createHash("sha256").update(`VB_ATTEST_V2|${tk}|nonce1234|0|0|Linux x86_64`).digest("hex");
        apiRes = await httpJson(`${BASE}api/secret`, {
          "User-Agent": spoofUa,
          "X-VB-Ticket": tk,
          "X-VB-Nonce": "nonce1234",
          "X-VB-Attest": JSON.stringify({ v: 2, s: 0, f: 0, p: "Linux x86_64", d }),
        });
      }
      const decisionRes = apiRes || t;
      if (decisionRes.status === 429) {
        return {
          label: "curl_spoofed_ua",
          status: "THROTTLED",
          category: "Tier 1b: Spoofed HTTP Client",
          name: "Spoofed-UA HTTP (/ticket + forged V2)",
          note: "Ticket/API rate-limited (HTTP 429); inconclusive",
        };
      }
      if (!hasVeilBreakDecision(decisionRes)) {
        return {
          label: "curl_spoofed_ua",
          status: "ERROR",
          category: "Tier 1b: Spoofed HTTP Client",
          name: "Spoofed-UA HTTP (/ticket + forged V2)",
          note: `HTTP ${decisionRes.status} without VeilBreak enforcement decision`,
        };
      }
      const blocked2 = Boolean(decisionRes.body.error === "VEILBREAK_DENIED" || decisionRes.status === 401 || decisionRes.status === 403);
      return {
        label: "curl_spoofed_ua",
        status: "OK",
        category: "Tier 1b: Spoofed HTTP Client",
        name: "Spoofed-UA HTTP (/ticket + forged V2)",
        stage1: {
          blocked: blocked2,
          score: typeof decisionRes.body.score === "number" ? decisionRes.body.score : null,
          threshold: typeof decisionRes.body.threshold === "number" ? decisionRes.body.threshold : null,
          reasons: decisionRes.body.reasons || (decisionRes.body.error ? [decisionRes.body.error] : (blocked2 ? ["BLOCKED"] : [])),
          wcStatus: "n/a",
          ticketStatus: t.status,
          apiPassiveStatus: apiRes ? apiRes.status : null,
          apiPassiveOk: apiRes ? apiRes.status === 200 : null,
        },
        stage2: null,
        probeMs: 0.0,
      };
    })
  );
  return out;
}

function formatBenchResult(res, label, category, name) {
  if (!res) return { label, status: "ERROR", category, name, note: "No benchmark output recorded" };
  const isValidReasonsList = (v) => v === undefined || (Array.isArray(v) && v.every((x) => typeof x === "string"));
  if (
    !isValidReasonsList(res.stage1?.reasons) ||
    !isValidReasonsList(res.stage2?.reasons) ||
    !isValidReasonsList(res.stage2?.clickReasons)
  ) {
    return {
      label,
      status: "ERROR",
      category,
      name,
      note: `Malformed benchmark reason list (stage1.reasons=${typeof res.stage1?.reasons}, stage2.reasons=${typeof res.stage2?.reasons}, stage2.clickReasons=${typeof res.stage2?.clickReasons})`,
    };
  }
  const blockedOnPageLoad = res.stage1?.wcStatus === "blocked_http_403";
  if (blockedOnPageLoad) {
    if (res.stage1?.blocked !== true) {
      return {
        label,
        status: "ERROR",
        category,
        name,
        note: "Incomplete page-load denial verdict (stage1.blocked must be explicitly true)",
      };
    }
    return { ...res, status: "OK", category, name };
  }
  const s1Code = res.stage1?.apiPassiveStatus;
  const s2Code = res.stage2?.apiActiveStatus;
  if (s1Code === 429 || s2Code === 429) {
    return {
      label,
      status: "THROTTLED",
      category,
      name,
      note: `Ticket/API rate-limited (HTTP 429: passive=${s1Code ?? "missing"}, active=${s2Code ?? "missing"}); inconclusive`,
    };
  }
  if (!res.stage2) {
    return { label, status: "ERROR", category, name, note: "Interactive Stage-2 click measurement did not complete (stage2=null)" };
  }
  const isValidApiDecision = (code) => Number.isInteger(code) && (code === 200 || code === 401 || code === 403);
  if (!isValidApiDecision(s1Code) || !isValidApiDecision(s2Code)) {
    return {
      label,
      status: "ERROR",
      category,
      name,
      note: `API request failed with non-enforcement status (passive=${s1Code ?? "missing"}, active=${s2Code ?? "missing"})`,
    };
  }
  if (typeof res.stage1?.blocked !== "boolean" || typeof res.stage2?.combinedBlocked !== "boolean") {
    return {
      label,
      status: "ERROR",
      category,
      name,
      note: `Incomplete benchmark verdict (stage1.blocked=${typeof res.stage1?.blocked}, stage2.combinedBlocked=${typeof res.stage2?.combinedBlocked})`,
    };
  }
  return { ...res, status: "OK", category, name };
}

const activeChildGroups = new Set();
const processGroupChildren = new WeakSet();
const posixCaseTags = new WeakMap();
const winTreeKillPending = new WeakMap();
const winTrackedTrees = new WeakMap();
let runnerCancelled = false;
let _cachedSelfPgid = null;

function getSelfPgid(platform = process.platform) {
  if (platform === "win32") return null;
  if (_cachedSelfPgid !== null) return _cachedSelfPgid;
  if (platform === "linux") {
    try {
      const raw = fs.readFileSync("/proc/self/stat", "utf8");
      const rp = raw.lastIndexOf(")");
      if (rp >= 0) {
        const pg = Number(raw.slice(rp + 2).split(" ")[2]);
        if (Number.isInteger(pg) && pg > 0) { _cachedSelfPgid = pg; return pg; }
      }
    } catch {}
  }
  try {
    const out = execFileSync("ps", ["-o", "pgid=", "-p", String(process.pid)], { encoding: "utf8", timeout: 1000 }).trim();
    const pg = Number(out);
    if (Number.isInteger(pg) && pg > 0) { _cachedSelfPgid = pg; return pg; }
  } catch {}
  return null;
}

function scanPosixProcTable(platform = process.platform) {
  if (platform === "win32") return new Map();
  const table = new Map();
  if (platform === "linux") {
    let entries = [];
    try { entries = fs.readdirSync("/proc"); } catch { return null; }
    for (const name of entries) {
      if (!/^\d+$/.test(name)) continue;
      const pid = Number(name);
      try {
        const raw = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
        const rp = raw.lastIndexOf(")");
        if (rp < 0) continue;
        const f = raw.slice(rp + 2).split(" ");
        const state = f[0] || "";
        const ppid = Number(f[1]);
        const pgid = Number(f[2]);
        const startKey = f[19] || "";
        if (Number.isInteger(ppid) && Number.isInteger(pgid)) {
          table.set(pid, { pid, state, ppid, pgid, startKey });
        }
      } catch {}
    }
    return table.size > 0 ? table : null;
  }
  try {
    const out = execFileSync("ps", ["-axo", "pid=,ppid=,pgid=,stat=,lstart="], { encoding: "utf8", timeout: 1500 });
    for (const line of out.split(/\r?\n/)) {
      const m = /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\S+)\s+(.+?)\s*$/.exec(line);
      if (!m) continue;
      const pid = Number(m[1]), ppid = Number(m[2]), pgid = Number(m[3]), state = m[4][0] || "", startKey = m[5].trim();
      table.set(pid, { pid, state, ppid, pgid, startKey });
    }
  } catch {
    return null;
  }
  return table.size > 0 ? table : null;
}

function readPosixProcStartKey(pid, platform = process.platform) {
  if (!pid || platform === "win32") return "";
  if (platform === "linux") {
    try {
      const raw = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
      const rp = raw.lastIndexOf(")");
      if (rp < 0) return "";
      return raw.slice(rp + 2).split(" ")[19] || "";
    } catch {
      return "";
    }
  }
  try {
    return execFileSync("ps", ["-o", "lstart=", "-p", String(pid)], { encoding: "utf8", timeout: 1000 }).trim();
  } catch {
    return "";
  }
}

function procHasEnvTag(pid, tag) {
  if (!tag) return false;
  try {
    const raw = fs.readFileSync(`/proc/${pid}/environ`, "utf8");
    const kv = `VB_BENCH_CASE_TAG=${tag}`;
    return raw === kv || raw.startsWith(`${kv}\0`) || raw.includes(`\0${kv}\0`) || raw.endsWith(`\0${kv}`);
  } catch {
    return false;
  }
}

function refreshPosixDescendants(child, platform = process.platform, cachedTable = undefined, procTableScanner = scanPosixProcTable) {
  if (platform === "win32" || !child?.pid) return { alivePids: [], detachedPgids: [], scanFailed: false, groupOwned: false };
  const meta = posixCaseTags.get(child);
  const wrapperGone = child.exitCode !== null || child.signalCode !== null;
  if (!meta) return { alivePids: [], detachedPgids: [], scanFailed: false, groupOwned: !wrapperGone };
  const table = cachedTable !== undefined ? cachedTable : procTableScanner(platform);
  const selfPgid = getSelfPgid(platform);
  // Distinguish an unavailable/failed scan from a successful scan with no live processes:
  // keep trackedPids intact and report scanFailed so cleanup/publication remains fail-closed.
  if (!table || table.size === 0) {
    const preservedPids = [...meta.trackedPids.keys()];
    const preservedPgids = [...new Set(
      [...meta.trackedPids.values()]
        .map((v) => v.pgid)
        .filter((g) => g > 0 && g !== child.pid && g !== selfPgid)
    )];
    return { alivePids: preservedPids, detachedPgids: preservedPgids, scanFailed: true, groupOwned: !wrapperGone };
  }
  const matched = new Set();
  const rootInfo = table.get(child.pid);
  const leaderReused = Boolean(
    wrapperGone &&
    rootInfo &&
    rootInfo.state !== "Z" &&
    (!meta.rootStartKey || !rootInfo.startKey || rootInfo.startKey !== meta.rootStartKey)
  );
  if (!wrapperGone && rootInfo && rootInfo.state !== "Z") {
    matched.add(child.pid);
    if (!meta.rootStartKey && rootInfo.startKey) meta.rootStartKey = rootInfo.startKey;
  } else if (wrapperGone && rootInfo && rootInfo.state !== "Z" && !leaderReused) {
    matched.add(child.pid);
  }
  for (const [pid, prev] of [...meta.trackedPids.entries()]) {
    const cur = table.get(pid);
    // Never treat a missing startKey as proof of ownership across PID reuse.
    if (!cur || cur.state === "Z" || !prev.startKey || !cur.startKey || cur.startKey !== prev.startKey) {
      meta.trackedPids.delete(pid);
      continue;
    }
    matched.add(pid);
  }
  const myUid = typeof process.getuid === "function" ? process.getuid() : null;
  for (const [pid, info] of table.entries()) {
    if (pid === process.pid || info.state === "Z") continue;
    // Only trust pgid===child.pid membership automatically while wrapper has not yet been reaped;
    // after wrapper exit, child.pid may have been reused by an unrelated process-group leader.
    if (!wrapperGone && info.pgid === child.pid) { matched.add(pid); continue; }
    if (platform === "linux" && meta.tag && !matched.has(pid)) {
      let ownProc = true;
      if (myUid !== null) {
        try { ownProc = fs.statSync(`/proc/${pid}`).uid === myUid; } catch { ownProc = false; }
      }
      if (ownProc && procHasEnvTag(pid, meta.tag)) matched.add(pid);
    }
  }
  // Transitive closure over parent-child links and detached descendant process groups.
  let grew = true;
  while (grew) {
    grew = false;
    const detachedGroups = new Set();
    for (const pid of matched) {
      const info = table.get(pid);
      if (info && info.pgid > 0 && info.pgid !== child.pid && info.pgid !== selfPgid) {
        detachedGroups.add(info.pgid);
      }
    }
    for (const [pid, info] of table.entries()) {
      if (pid === process.pid || info.state === "Z" || matched.has(pid)) continue;
      if (leaderReused && pid === child.pid) continue;
      if (matched.has(info.ppid) || detachedGroups.has(info.pgid)) {
        matched.add(pid);
        grew = true;
      }
    }
  }
  const alivePids = [];
  const detachedPgidsSet = new Set();
  let provenInOriginalGroup = false;
  for (const pid of matched) {
    const info = table.get(pid);
    if (!info || info.state === "Z") continue;
    if (info.pgid === child.pid) provenInOriginalGroup = true;
    if (pid === child.pid || pid === process.pid) continue;
    if (info.startKey) {
      meta.trackedPids.set(pid, { pgid: info.pgid, startKey: info.startKey });
    }
    // Only return PIDs/groups for signaling when process identity (startKey) is known,
    // or when the process belongs to our still-owned original group.
    if (info.startKey || (!wrapperGone && info.pgid === child.pid)) {
      alivePids.push(pid);
      if (info.startKey && info.pgid > 0 && info.pgid !== child.pid && info.pgid !== selfPgid) {
        detachedPgidsSet.add(info.pgid);
      }
    }
  }
  const groupOwned = !wrapperGone || (provenInOriginalGroup && !leaderReused);
  return { alivePids, detachedPgids: [...detachedPgidsSet], scanFailed: false, groupOwned };
}

function isWinPidAlive(pid) {
  if (!pid) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return Boolean(err && err.code === "EPERM");
  }
}

function buildBenchChildEnv(extraEnv = null, { includeCloakLicense = false, baseEnv = process.env, platform = process.platform } = {}) {
  const env = { ...baseEnv };
  if (extraEnv && typeof extraEnv === "object") {
    Object.assign(env, extraEnv);
  }
  if (!includeCloakLicense) {
    if (platform === "win32") {
      for (const k of Object.keys(env)) {
        if (k.toLowerCase() === "cloakbrowser_license_key") delete env[k];
      }
    } else {
      delete env.CLOAKBROWSER_LICENSE_KEY;
    }
  }
  return env;
}

function readLinuxCgroupPids(cgDir) {
  try {
    const raw = fs.readFileSync(path.join(cgDir, "cgroup.procs"), "utf8");
    const pids = [];
    for (const line of raw.split("\n")) {
      const n = Number(line.trim());
      if (Number.isInteger(n) && n > 0) pids.push(n);
    }
    return pids;
  } catch {
    return null;
  }
}

function isLinuxCgroupPopulated(cg) {
  if (!cg || !cg.dir) return true;
  if (cg.removed) return false;
  const pids = readLinuxCgroupPids(cg.dir);
  if (pids === null || pids.length > 0) return true;
  try {
    const ev = fs.readFileSync(path.join(cg.dir, "cgroup.events"), "utf8");
    if (!/(?:^|\n)populated 0(?:\n|$)/.test(ev)) return true;
  } catch {
    return true;
  }
  return false;
}

function createLinuxCaseCgroup(caseTag, { baseDir = null } = {}) {
  const candidates = [];
  if (typeof baseDir === "string" && baseDir.length > 0) {
    candidates.push({ parentDir: baseDir, parentRel: null });
  } else {
    try {
      const selfCg = fs.readFileSync("/proc/self/cgroup", "utf8");
      const m = /^0::(.+)$/m.exec(selfCg);
      if (m) {
        const rel = m[1].trim() || "/";
        const full = path.join("/sys/fs/cgroup", rel);
        candidates.push({ parentDir: full, parentRel: rel === "/" ? "" : rel });
        const parent = path.dirname(full);
        if (parent && parent.startsWith("/sys/fs/cgroup") && parent !== full) {
          const pRel = parent.slice("/sys/fs/cgroup".length) || "";
          candidates.push({ parentDir: parent, parentRel: pRel });
        }
      }
    } catch {
      return null;
    }
  }
  const name = `vb_bench_${process.pid}_${caseTag}`;
  for (const cand of candidates) {
    const dir = path.join(cand.parentDir, name);
    try {
      fs.mkdirSync(dir);
      return {
        dir,
        relPath: cand.parentRel === null ? null : `${cand.parentRel}/${name}`,
        verified: false,
        removed: false,
      };
    } catch {}
  }
  return null;
}

function attachPidToLinuxCgroup(cg, pid) {
  if (!cg || !cg.dir || !Number.isInteger(pid) || pid <= 0) return false;
  cg.wroteProcs = false;
  try {
    fs.writeFileSync(path.join(cg.dir, "cgroup.procs"), `${pid}\n`);
    cg.wroteProcs = true;
    const pids = readLinuxCgroupPids(cg.dir);
    if (!pids || !pids.includes(pid)) return false;
    if (cg.relPath) {
      const procCg = fs.readFileSync(`/proc/${pid}/cgroup`, "utf8");
      const m = /^0::(.+)$/m.exec(procCg);
      if (!m || m[1].trim() !== cg.relPath) return false;
    }
    cg.verified = true;
    return true;
  } catch {
    return false;
  }
}

function isLinuxCgroupHardKillUsable(cg) {
  if (!cg || !cg.dir || cg.removed) return false;
  try {
    fs.accessSync(path.join(cg.dir, "cgroup.kill"), fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function removeEmptyLinuxCgroupTree(dirPath) {
  try {
    const entries = fs.readdirSync(dirPath, { withFileTypes: true });
    for (const ent of entries) {
      if (ent.isDirectory()) {
        const sub = removeEmptyLinuxCgroupTree(path.join(dirPath, ent.name));
        if (!sub.ok) return sub;
      }
    }
    fs.rmdirSync(dirPath);
    return { ok: true, error: null };
  } catch (err) {
    if (err && err.code === "ENOENT") return { ok: true, error: null };
    return { ok: false, error: err instanceof Error ? err : new Error(String(err)) };
  }
}

function assertLinuxContainmentReady({ platform = process.platform, baseDir = null, probeAttachFn = null, removeCgroupTreeFn = removeEmptyLinuxCgroupTree } = {}) {
  if (platform !== "linux") return { ok: true };
  const probeTag = `probe_${crypto.randomBytes(6).toString("hex")}`;
  const cg = createLinuxCaseCgroup(probeTag, { baseDir });
  if (!cg) {
    throw new Error(
      "Linux benchmark setup failed: writable delegated cgroup v2 is required before starting browser cases (run inside a delegated systemd user slice, e.g. systemd-run --user --scope -p Delegate=yes ...)"
    );
  }
  let probeErr = null;
  try {
    try {
      fs.accessSync(path.join(cg.dir, "cgroup.procs"), fs.constants.W_OK);
      fs.accessSync(path.join(cg.dir, "cgroup.kill"), fs.constants.W_OK);
    } catch (err) {
      throw new Error(
        `Linux benchmark setup failed: delegated cgroup v2 at ${cg.dir} lacks writable cgroup.procs/cgroup.kill (${err?.message || err}); Linux >= 5.14 with delegated cgroup v2 is required`
      );
    }
    let attached = false;
    let attachDetail = "";
    if (typeof probeAttachFn === "function") {
      attached = Boolean(probeAttachFn(cg));
    } else {
      // Spawn a short-lived disposable child to verify real kernel cgroup migration permission
      // (including common-ancestor cgroup.procs write access) and reap it synchronously.
      const probeScript = [
        'const fs = require("node:fs");',
        'const cgDir = process.env.VB_PROBE_CG_DIR;',
        'const cgRel = process.env.VB_PROBE_CG_REL || "";',
        'try {',
        '  fs.writeFileSync(cgDir + "/cgroup.procs", String(process.pid) + "\\n");',
        '  const procs = fs.readFileSync(cgDir + "/cgroup.procs", "utf8").split(/\\s+/).filter(Boolean).map(Number);',
        '  if (!procs.includes(process.pid)) { process.stderr.write("pid not found in probe cgroup.procs"); process.exit(2); }',
        '  if (cgRel) {',
        '    const selfCg = fs.readFileSync("/proc/self/cgroup", "utf8");',
        '    const m = /^0::(.+)$/m.exec(selfCg);',
        '    if (!m || m[1].trim() !== cgRel) { process.stderr.write("proc cgroup mismatch: " + (m ? m[1].trim() : "none") + " != " + cgRel); process.exit(3); }',
        '  }',
        '  process.exit(0);',
        '} catch (e) {',
        '  process.stderr.write(String(e && e.message ? e.message : e));',
        '  process.exit(4);',
        '}',
      ].join("\n");
      const r = spawnSync(process.execPath, ["-e", probeScript], {
        env: {
          PATH: process.env.PATH || "/usr/bin:/bin",
          VB_PROBE_CG_DIR: cg.dir,
          VB_PROBE_CG_REL: cg.relPath || "",
        },
        encoding: "utf8",
        timeout: 5000,
      });
      attached = !r.error && r.status === 0;
      if (!attached) {
        attachDetail = (r.stderr || (r.error && r.error.message) || `exit ${r.status}`).trim();
      }
    }
    if (!attached) {
      throw new Error(
        `Linux benchmark setup failed: could not attach disposable child to delegated cgroup v2 at ${cg.dir} (verify write permission on common-ancestor cgroup.procs${attachDetail ? `: ${attachDetail}` : ""})`
      );
    }
  } catch (err) {
    probeErr = err instanceof Error ? err : new Error(String(err));
  }
  const rmRes = removeCgroupTreeFn(cg.dir);
  if (rmRes && rmRes.ok === false) {
    const rmMsg = rmRes.error?.message || String(rmRes.error || "unknown error");
    if (probeErr) {
      throw new Error(`${probeErr.message}; additionally failed removing startup probe cgroup ${cg.dir}: ${rmMsg}`);
    }
    throw new Error(`Linux benchmark setup failed: could not remove startup probe cgroup ${cg.dir}: ${rmMsg}`);
  }
  if (probeErr) throw probeErr;
  return { ok: true };
}

function killLinuxCgroup(cg, sig) {
  if (!cg || !cg.dir || cg.removed) return false;
  if (sig === "SIGKILL") {
    const killFile = path.join(cg.dir, "cgroup.kill");
    let fd = null;
    try {
      fd = fs.openSync(killFile, fs.constants.O_WRONLY);
      fs.writeSync(fd, "1\n");
      cg.lastKillError = null;
      return true;
    } catch (err) {
      cg.lastKillError = err instanceof Error ? err : new Error(String(err));
      return false;
    } finally {
      if (fd !== null) {
        try { fs.closeSync(fd); } catch {}
      }
    }
  }
  return false;
}

function removeLinuxCgroupIfEmpty(cg, { isPopulatedFn = isLinuxCgroupPopulated } = {}) {
  if (!cg || !cg.dir || cg.removed) return true;
  if (isPopulatedFn(cg)) return false;
  const res = removeEmptyLinuxCgroupTree(cg.dir);
  if (res.ok) {
    cg.removed = true;
    cg.lastRemoveError = null;
    return true;
  }
  cg.lastRemoveError = res.error;
  return false;
}

function isProcessGroupAlive(child, platform = process.platform, { procTableScanner = scanPosixProcTable, killFn = process.kill, winPidAliveFn = isWinPidAlive } = {}) {
  if (!child?.pid) return false;
  if (platform === "win32") {
    const pendingKill = winTreeKillPending.get(child);
    if (pendingKill && !pendingKill.done) return true;
    const treeState = winTrackedTrees.get(child);
    // On Windows, a wrapper exiting does not guarantee browser descendants exited; keep ownership until tree cleanup finishes!
    if (treeState && !treeState.cleaned) return true;
    if (treeState && treeState.jobCleanupConfirmed && treeState.hostClosed) {
      return child.exitCode === null && child.signalCode === null;
    }
    return (child.exitCode === null && child.signalCode === null) || winPidAliveFn(child.pid);
  }
  const meta = posixCaseTags.get(child);
  if (meta?.linuxCgroup?.verified) {
    if (child.exitCode === null && child.signalCode === null) return true;
    const pop = isLinuxCgroupPopulated(meta.linuxCgroup);
    if (pop) return true;
    return !removeLinuxCgroupIfEmpty(meta.linuxCgroup);
  }
  if (child.exitCode === null && child.signalCode === null) {
    return true;
  }
  let cachedTable = null;
  if (processGroupChildren.has(child)) {
    let groupSignalAlive = false;
    try {
      killFn(-child.pid, 0);
      groupSignalAlive = true;
    } catch (err) {
      groupSignalAlive = Boolean(err && err.code === "EPERM");
    }
    if (groupSignalAlive) {
      // After the wrapper exits, kill(-pgid, 0) can still succeed for a zombie-only group on Linux.
      // Distinguish zombie-only groups from live members via process scan; keep cleanup unconfirmed if the scan fails.
      cachedTable = procTableScanner(platform);
      if (!cachedTable || cachedTable.size === 0) return true;
      let sawGroupMember = false;
      for (const info of cachedTable.values()) {
        if (info.pgid === child.pid) {
          sawGroupMember = true;
          if (info.state !== "Z" && info.state !== "X") return true;
        }
      }
      if (!sawGroupMember) {
        try {
          killFn(-child.pid, 0);
          return true;
        } catch (err) {
          if (err && err.code === "EPERM") return true;
        }
      }
    }
  }
  const desc = refreshPosixDescendants(
    child,
    platform,
    cachedTable === null ? undefined : cachedTable,
    procTableScanner
  );
  return desc.scanFailed || desc.alivePids.length > 0 || desc.detachedPgids.length > 0;
}

function buildPosixGroupSupervisorScript() {
  return [
    'const { spawn } = require("node:child_process");',
    'const cmd = process.env.VB_POSIX_SUP_CMD;',
    'const args = JSON.parse(process.env.VB_POSIX_SUP_ARGS || "[]");',
    'const waitGo = process.env.VB_POSIX_WAIT_GO === "1";',
    'const env = { ...process.env };',
    'delete env.VB_POSIX_SUP_CMD;',
    'delete env.VB_POSIX_SUP_ARGS;',
    'delete env.VB_POSIX_WAIT_GO;',
    'if (process.env.VB_POSIX_SUP_NODE_OPTIONS !== undefined) env.NODE_OPTIONS = process.env.VB_POSIX_SUP_NODE_OPTIONS;',
    'delete env.VB_POSIX_SUP_NODE_OPTIONS;',
    'let inner = null, innerDone = false, shuttingDown = false, started = false;',
    'const writeMsg = (obj) => { try { process.stdout.write("VB_SUP:" + JSON.stringify(obj) + "\\n"); } catch {} };',
    'process.on("SIGTERM", () => { if (inner && !innerDone) { try { inner.kill("SIGTERM"); } catch {} } else if (!started) { process.exit(0); } });',
    'process.on("SIGINT", () => { if (inner && !innerDone) { try { inner.kill("SIGINT"); } catch {} } else if (!started) { process.exit(0); } });',
    'const release = () => { if (shuttingDown) return; shuttingDown = true; if (inner && !innerDone) { try { inner.kill("SIGKILL"); } catch {} } process.exit(0); };',
    'const startInner = () => {',
    '  if (started || shuttingDown) return;',
    '  started = true;',
    '  try {',
    '    inner = spawn(cmd, args, { env, stdio: ["ignore", "ignore", "inherit"] });',
    '  } catch (err) {',
    '    writeMsg({ kind: "error", message: err && err.message ? err.message : String(err), code: err && err.code ? err.code : undefined });',
    '    process.exit(1);',
    '  }',
    '  inner.once("error", (err) => {',
    '    innerDone = true;',
    '    writeMsg({ kind: "error", message: err && err.message ? err.message : String(err), code: err && err.code ? err.code : undefined });',
    '  });',
    '  inner.once("exit", (code, signal) => {',
    '    innerDone = true;',
    '    writeMsg({ kind: "exit", code, signal });',
    '  });',
    '  inner.once("close", (code, signal) => {',
    '    innerDone = true;',
    '    writeMsg({ kind: "close", code, signal });',
    '  });',
    '};',
    'process.stdin.resume();',
    'if (waitGo) {',
    '  let ctlBuf = "";',
    '  process.stdin.on("data", (chunk) => {',
    '    if (started) return;',
    '    ctlBuf += chunk.toString("utf8");',
    '    if (ctlBuf.includes("GO\\n")) startInner();',
    '  });',
    '} else {',
    '  startInner();',
    '}',
    'process.stdin.on("end", release);',
    'process.stdin.on("close", release);',
  ].join("\n");
}

function buildWinJobLauncherScript() {
  return [
    "$ErrorActionPreference = 'Stop'",
    "$src = @'",
    "using System;",
    "using System.Diagnostics;",
    "using System.Runtime.InteropServices;",
    "using System.Text;",
    "using System.Threading;",
    "public static class VbWinJobHost {",
    "  [StructLayout(LayoutKind.Sequential)] struct IO_COUNTERS { public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount, ReadTransferCount, WriteTransferCount, OtherTransferCount; }",
    "  [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_BASIC_LIMIT_INFORMATION { public long PerProcessUserTimeLimit, PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass, SchedulingClass; }",
    "  [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION { public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation; public IO_COUNTERS IoInfo; public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed; }",
    "  [StructLayout(LayoutKind.Sequential)] struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION { public long TotalUserTime, TotalKernelTime, ThisPeriodTotalUserTime, ThisPeriodTotalKernelTime; public uint TotalPageFaultCount, TotalProcesses, ActiveProcesses, TotalTerminatedProcesses; }",
    "  [StructLayout(LayoutKind.Sequential)] struct SECURITY_ATTRIBUTES { public int nLength; public IntPtr lpSecurityDescriptor; public bool bInheritHandle; }",
    "  [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)] struct STARTUPINFO { public int cb; public string lpReserved, lpDesktop, lpTitle; public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags; public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }",
    "  [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }",
    "  [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public uint dwProcessId, dwThreadId; }",
    "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateJobObjectW(IntPtr attr, string name);",
    "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr CreateFileW(string name, uint access, uint share, ref SECURITY_ATTRIBUTES sa, uint disp, uint flags, IntPtr tmpl);",
    "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool SetInformationJobObject(IntPtr hJob, int infoClass, ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION info, int len);",
    "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool QueryInformationJobObject(IntPtr hJob, int infoClass, out JOBOBJECT_BASIC_ACCOUNTING_INFORMATION info, int len, out int retLen);",
    "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool TerminateJobObject(IntPtr hJob, uint exitCode);",
    "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);",
    "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr lpAttributeList, uint dwFlags, IntPtr Attribute, IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);",
    "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);",
    "  [DllImport(\"kernel32.dll\", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = \"CreateProcessW\")] static extern bool CreateProcessExW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string cwd, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);",
    "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern uint WaitForSingleObject(IntPtr h, uint ms);",
    "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool GetExitCodeProcess(IntPtr h, out uint code);",
    "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern bool CloseHandle(IntPtr h);",
    "  [DllImport(\"kernel32.dll\", SetLastError = true)] static extern IntPtr GetStdHandle(int n);",
    "  static string QuoteArg(string a) {",
    "    if (a == null) return \"\\\"\\\"\";",
    "    if (a.Length > 0 && a.IndexOfAny(new[] { ' ', '\\t', '\\n', '\\v', '\"' }) < 0) return a;",
    "    var sb = new StringBuilder(); sb.Append('\"'); int bs = 0;",
    "    for (int i = 0; i < a.Length; i++) {",
    "      char c = a[i];",
    "      if (c == '\\\\') { bs++; }",
    "      else if (c == '\"') { sb.Append('\\\\', bs * 2 + 1); sb.Append('\"'); bs = 0; }",
    "      else { if (bs > 0) { sb.Append('\\\\', bs); bs = 0; } sb.Append(c); }",
    "    }",
    "    if (bs > 0) sb.Append('\\\\', bs * 2); sb.Append('\"'); return sb.ToString();",
    "  }",
    "  static void EmitNoChild(string code) { try { Console.Out.WriteLine(\"VB_JOB_CLEANUP=NO_CHILD_CREATED:\" + code); Console.Out.Flush(); } catch {} }",
    "  public static int Run(string exe, string[] args) {",
    "    IntPtr hJob = CreateJobObjectW(IntPtr.Zero, null);",
    "    if (hJob == IntPtr.Zero) { EmitNoChild(Marshal.GetLastWin32Error().ToString()); return 1; }",
    "    var lim = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION();",
    "    lim.BasicLimitInformation.LimitFlags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE",
    "    if (!SetInformationJobObject(hJob, 9, ref lim, Marshal.SizeOf(lim))) { int le = Marshal.GetLastWin32Error(); CloseHandle(hJob); EmitNoChild(le.ToString()); return 1; }",
    "    var sb = new StringBuilder(); sb.Append(QuoteArg(exe));",
    "    if (args != null) foreach (var a in args) { sb.Append(' '); sb.Append(QuoteArg(a)); }",
    "    string cmdLine = sb.ToString();",
    "    var sa = new SECURITY_ATTRIBUTES { nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES)), lpSecurityDescriptor = IntPtr.Zero, bInheritHandle = true };",
    "    IntPtr hNulIn = CreateFileW(\"NUL\", 0x80000000u, 3u, ref sa, 3u, 0x80u, IntPtr.Zero);",
    "    IntPtr hNulOut = CreateFileW(\"NUL\", 0x40000000u, 3u, ref sa, 3u, 0x80u, IntPtr.Zero);",
    "    IntPtr inv = new IntPtr(-1);",
    "    if (hNulIn == inv || hNulIn == IntPtr.Zero || hNulOut == inv || hNulOut == IntPtr.Zero) { int le = Marshal.GetLastWin32Error(); if (hNulIn != inv && hNulIn != IntPtr.Zero) CloseHandle(hNulIn); if (hNulOut != inv && hNulOut != IntPtr.Zero) CloseHandle(hNulOut); CloseHandle(hJob); EmitNoChild(le.ToString()); return 1; }",
    "    var si = new STARTUPINFO(); si.cb = Marshal.SizeOf(si); si.dwFlags = 0x100; si.hStdInput = hNulIn; si.hStdOutput = hNulOut; si.hStdError = GetStdHandle(-12);",
    "    PROCESS_INFORMATION pi = new PROCESS_INFORMATION();",
    "    bool created = false; int createErr = 0;",
    "    // Require creation-time job assignment (PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D) so no target",
    "    // process can ever exist outside the Job Object (never fall back to post-create assignment).",
    "    IntPtr attrSize = IntPtr.Zero; IntPtr attrList = IntPtr.Zero; IntPtr hJobBuf = IntPtr.Zero; bool attrInit = false;",
    "    try {",
    "      InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref attrSize);",
    "      if (attrSize != IntPtr.Zero) {",
    "        attrList = Marshal.AllocHGlobal(attrSize);",
    "        if (InitializeProcThreadAttributeList(attrList, 1, 0, ref attrSize)) {",
    "          attrInit = true;",
    "          hJobBuf = Marshal.AllocHGlobal(IntPtr.Size);",
    "          Marshal.WriteIntPtr(hJobBuf, hJob);",
    "          if (UpdateProcThreadAttribute(attrList, 0u, (IntPtr)0x0002000D, hJobBuf, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) {",
    "            var siEx = new STARTUPINFOEX(); siEx.StartupInfo = si; siEx.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX)); siEx.lpAttributeList = attrList;",
    "            created = CreateProcessExW(null, new StringBuilder(cmdLine), IntPtr.Zero, IntPtr.Zero, true, 0x08080000u, IntPtr.Zero, null, ref siEx, out pi);",
    "            if (!created) createErr = Marshal.GetLastWin32Error();",
    "          } else { createErr = Marshal.GetLastWin32Error(); }",
    "        } else { createErr = Marshal.GetLastWin32Error(); }",
    "      } else { createErr = Marshal.GetLastWin32Error(); }",
    "    } finally {",
    "      if (attrInit) DeleteProcThreadAttributeList(attrList);",
    "      if (attrList != IntPtr.Zero) Marshal.FreeHGlobal(attrList);",
    "      if (hJobBuf != IntPtr.Zero) Marshal.FreeHGlobal(hJobBuf);",
    "    }",
    "    CloseHandle(hNulIn); CloseHandle(hNulOut);",
    "    if (!created) { CloseHandle(hJob); EmitNoChild(createErr > 0 ? createErr.ToString() : \"JOB_LIST_UNAVAILABLE\"); return 1; }",
    "    bool cancelReq = false; uint exitCode = 1; bool anyAlive = true;",
    "    try {",
    "      CloseHandle(pi.hThread); pi.hThread = IntPtr.Zero;",
    "      var doneEv = new ManualResetEventSlim(false);",
    "      var stdinThread = new Thread(() => { try { while (Console.In.Read() >= 0) {} } catch {} cancelReq = true; doneEv.Set(); });",
    "      stdinThread.IsBackground = true; stdinThread.Start();",
    "      while (!doneEv.IsSet) {",
    "        uint w = WaitForSingleObject(pi.hProcess, 50);",
    "        if (w == 0) { GetExitCodeProcess(pi.hProcess, out exitCode); break; }",
    "      }",
    "    } finally {",
    "      TerminateJobObject(hJob, 1);",
    "      var dl = DateTime.UtcNow.AddMilliseconds(1500);",
    "      while (anyAlive && DateTime.UtcNow < dl) {",
    "        JOBOBJECT_BASIC_ACCOUNTING_INFORMATION acct; int ret;",
    "        if (QueryInformationJobObject(hJob, 1, out acct, Marshal.SizeOf(typeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION)), out ret) && acct.ActiveProcesses == 0) { anyAlive = false; break; }",
    "        Thread.Sleep(25);",
    "      }",
    "      if (pi.hThread != IntPtr.Zero) CloseHandle(pi.hThread);",
    "      if (pi.hProcess != IntPtr.Zero) CloseHandle(pi.hProcess);",
    "      CloseHandle(hJob);",
    "      try { Console.Out.WriteLine(anyAlive ? \"VB_JOB_CLEANUP=UNCONFIRMED\" : \"VB_JOB_CLEANUP=CONFIRMED\"); Console.Out.Flush(); } catch {}",
    "    }",
    "    return cancelReq ? (anyAlive ? 1 : 0) : unchecked((int)exitCode);",
    "  }",
    "}",
    "'@",
    "try {",
    "  Add-Type -TypeDefinition $src -Language CSharp",
    "} catch {",
    "  [Console]::Error.WriteLine($_.Exception.Message)",
    "  [Console]::Out.WriteLine('VB_JOB_CLEANUP=NO_CHILD_CREATED:ADD_TYPE')",
    "  [Console]::Out.Flush()",
    "  exit 1",
    "}",
    "$exe = $env:VB_WIN_JOB_EXE",
    "$rawArgs = $env:VB_WIN_JOB_ARGS_JSON",
    "$argList = @()",
    "try {",
    "  if ($rawArgs) { $parsed = ConvertFrom-Json -InputObject $rawArgs; if ($null -ne $parsed) { foreach ($a in @($parsed)) { $argList += [string]$a } } }",
    "} catch {",
    "  [Console]::Error.WriteLine($_.Exception.Message)",
    "  [Console]::Out.WriteLine('VB_JOB_CLEANUP=NO_CHILD_CREATED:ARGS_PARSE')",
    "  [Console]::Out.Flush()",
    "  exit 1",
    "}",
    "exit ([VbWinJobHost]::Run($exe, [string[]]$argList))",
  ].join("\n");
}

function runWinCleanupCommand(child, sig, { taskkillRunner = null, fallback = false, cmdTimeoutMs = 3000 } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    let killer = null;
    let cmdTimer = null;
    const done = (ok, error = null) => {
      if (settled) return;
      settled = true;
      if (cmdTimer) clearTimeout(cmdTimer);
      resolve({ ok, error });
    };
    try {
      if (typeof taskkillRunner !== "function") {
        // Real Windows launch-time Job Object host: closing stdin requests TerminateJobObject(hJob, 1) + ActiveProcesses==0;
        // cleanup confirmation is reported separately via VB_JOB_CLEANUP=CONFIRMED on the host's stdout (never inferred from host exit alone).
        const treeState = winTrackedTrees.get(child);
        const evaluateHostClose = () => {
          if (treeState && (treeState.jobCleanupConfirmed || treeState.noChildCreated)) {
            done(true, null);
          } else {
            done(
              false,
              new Error(
                fallback
                  ? "Windows Job Object fallback SIGKILL exited without confirmed zero active processes"
                  : "Windows Job Object cleanup unconfirmed after host exit"
              )
            );
          }
        };
        if (treeState && treeState.hostClosed) {
          evaluateHostClose();
          return;
        }
        const onHostClose = () => {
          child.off("close", onHostClose);
          child.off("error", onHostErr);
          if (treeState) treeState.hostClosed = true;
          evaluateHostClose();
        };
        const onHostErr = (err) => {
          child.off("close", onHostClose);
          child.off("error", onHostErr);
          done(false, err instanceof Error ? err : new Error(String(err)));
        };
        child.once("close", onHostClose);
        child.once("error", onHostErr);
        if (Number.isFinite(cmdTimeoutMs) && cmdTimeoutMs > 0) {
          cmdTimer = setTimeout(() => {
            child.off("close", onHostClose);
            child.off("error", onHostErr);
            done(false, new Error(`Windows Job Object cleanup timed out after ${cmdTimeoutMs}ms`));
          }, cmdTimeoutMs);
        }
        if (child.exitCode !== null || child.signalCode !== null) {
          // Host already exited; wait briefly for close event (or fall back to evaluateHostClose if already closed).
          if (!child.stdout || child.stdout.readableEnded || child.stdout.destroyed) {
            child.off("close", onHostClose);
            child.off("error", onHostErr);
            evaluateHostClose();
          }
          return;
        }
        if (!fallback && child.stdin && !child.stdin.destroyed) {
          try { child.stdin.end(); } catch { try { child.kill(sig); } catch {} }
        } else {
          try { child.kill("SIGKILL"); } catch {}
        }
        return;
      }
      killer = taskkillRunner(child.pid, sig, { fallback });
      if (Number.isFinite(cmdTimeoutMs) && cmdTimeoutMs > 0) {
        cmdTimer = setTimeout(() => {
          try { if (killer && typeof killer.kill === "function") killer.kill("SIGKILL"); } catch {}
          done(false, new Error(`Windows process-tree cleanup timed out after ${cmdTimeoutMs}ms`));
        }, cmdTimeoutMs);
      }
      if (!killer || typeof killer.once !== "function") {
        Promise.resolve(killer).then(
          (v) => done(v !== false, v === false ? new Error("Windows process-tree cleanup returned false") : null),
          (err) => done(false, err instanceof Error ? err : new Error(String(err)))
        );
        return;
      }
      killer.once("error", (err) => {
        if (child.exitCode === null && child.signalCode === null) {
          try { child.kill(sig); } catch {}
        }
        done(false, err instanceof Error ? err : new Error(String(err)));
      });
      killer.once("close", (code, signal) => {
        if (code === 0 && !signal) {
          if (child.exitCode === null && child.signalCode === null) {
            try { child.kill(sig); } catch {}
          }
          done(true, null);
        } else {
          if (child.exitCode === null && child.signalCode === null) {
            try { child.kill(sig); } catch {}
          }
          done(false, new Error(`Windows process-tree cleanup failed (code=${code}, signal=${signal || "none"})`));
        }
      });
    } catch (err) {
      if (child.exitCode === null && child.signalCode === null) {
        try { child.kill(sig); } catch {}
      }
      done(false, err instanceof Error ? err : new Error(String(err)));
    }
  });
}

function startWinTreeKill(child, sig, taskkillRunner = null, cmdTimeoutMs = 3000) {
  if (!child?.pid) return;
  const existing = winTreeKillPending.get(child);
  if (existing && !existing.done) return existing.promise;
  const treeState = winTrackedTrees.get(child) || { cleaned: false, lastError: null };
  winTrackedTrees.set(child, treeState);
  const state = { done: false, promise: null };
  winTreeKillPending.set(child, state);
  state.promise = (async () => {
    const primary = await runWinCleanupCommand(child, sig, { taskkillRunner, fallback: false, cmdTimeoutMs });
    if (primary.ok) {
      treeState.cleaned = true;
      treeState.lastError = null;
      state.done = true;
      return { ok: true, error: null };
    }
    // Cleanup command failed or timed out: retain ownership and run ONE bounded fallback attempt.
    const fbTimeoutMs = Number.isFinite(cmdTimeoutMs) && cmdTimeoutMs > 0 ? Math.min(cmdTimeoutMs, 1500) : 1500;
    const fb = await runWinCleanupCommand(child, "SIGKILL", { taskkillRunner, fallback: true, cmdTimeoutMs: fbTimeoutMs });
    if (fb.ok) {
      treeState.cleaned = true;
      treeState.lastError = null;
      state.done = true;
      return { ok: true, error: null };
    }
    treeState.cleaned = false;
    treeState.lastError = fb.error || primary.error || new Error("Windows process-tree cleanup failed");
    state.done = true;
    return { ok: false, error: treeState.lastError };
  })();
  return state.promise;
}

function signalProcessGroup(child, sig, { platform = process.platform, winTreeKiller = null, cmdTimeoutMs = 3000, procTableScanner = scanPosixProcTable, killFn = process.kill } = {}) {
  if (!child?.pid) return;
  if (platform === "win32") {
    return startWinTreeKill(child, sig, winTreeKiller, cmdTimeoutMs);
  }
  const wrapperGone = child.exitCode !== null || child.signalCode !== null;
  const supMeta = posixCaseTags.get(child);
  if (supMeta?.linuxCgroup?.verified) {
    const innerDone = Boolean(supMeta.isSupervisor && supMeta.innerExited);
    let cgroupKilled = false;
    if (sig === "SIGKILL" || wrapperGone || innerDone) {
      cgroupKilled = killLinuxCgroup(supMeta.linuxCgroup, sig);
    }
    // Use kernel-owned un-reaped wrapper PGID fallback only when cgroup hard-kill did not succeed
    // (or for non-SIGKILL graceful termination); never signal unverified numeric PIDs from a stale snapshot.
    if (!wrapperGone && (sig !== "SIGKILL" || !cgroupKilled)) {
      try {
        killFn(-child.pid, sig);
      } catch {
        if (typeof child.kill === "function") {
          try { child.kill(sig); } catch {}
        }
      }
    }
    return;
  }
  // Without a verified kernel cgroup boundary, only signal the un-reaped wrapper process group
  // (whose PID/PGID cannot be reassigned while un-reaped). Never signal numeric PIDs from a stale proc snapshot.
  if (!wrapperGone) {
    try {
      killFn(-child.pid, sig);
    } catch {
      if (typeof child.kill === "function") {
        try { child.kill(sig); } catch {}
      }
    }
  } else {
    refreshPosixDescendants(child, platform, undefined, procTableScanner);
  }
}

function waitChildExit(child, timeoutMs, platform = process.platform) {
  if (!child || (!isProcessGroupAlive(child, platform) && (child.exitCode !== null || child.signalCode !== null))) {
    return Promise.resolve();
  }
  return new Promise((resolve) => {
    let done = false;
    let poll = null;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (poll) clearInterval(poll);
      child.off("exit", onExit);
      child.off("error", onExit);
      resolve();
    };
    const onExit = () => {
      if (!isProcessGroupAlive(child, platform)) finish();
    };
    const timer = setTimeout(finish, timeoutMs);
    poll = setInterval(() => {
      if (!isProcessGroupAlive(child, platform) && (child.exitCode !== null || child.signalCode !== null)) {
        finish();
      }
    }, 50);
    poll.unref();
    child.once("exit", onExit);
    child.once("error", onExit);
  });
}

async function terminateTrackedChildren({
  children = null,
  platform = process.platform,
  winTreeKiller = null,
  cmdTimeoutMs = 3500,
  graceMs = 600,
  hardGraceMs = 400,
  onCleanupError = null,
} = {}) {
  const list = Array.isArray(children) ? [...children] : [...activeChildGroups];
  const failures = [];
  await Promise.all(list.map(async (child) => {
    let lastKillRes = null;
    const killP = signalProcessGroup(child, "SIGTERM", { platform, winTreeKiller, cmdTimeoutMs });
    if (killP) lastKillRes = await killP;
    await waitChildExit(child, graceMs, platform);
    if (isProcessGroupAlive(child, platform) || (child.exitCode === null && child.signalCode === null)) {
      const hardP = signalProcessGroup(child, "SIGKILL", { platform, winTreeKiller, cmdTimeoutMs });
      if (hardP) lastKillRes = await hardP;
      await waitChildExit(child, hardGraceMs, platform);
    }
    const meta = platform !== "win32" ? posixCaseTags.get(child) : null;
    const unconfirmedContainment = Boolean(meta && meta.containmentGuaranteed === false);
    const stillAlive = isProcessGroupAlive(child, platform) || (child.exitCode === null && child.signalCode === null);
    const failed = Boolean((lastKillRes && lastKillRes.ok === false) || stillAlive || unconfirmedContainment);
    if (failed) {
      const treeState = platform === "win32" ? winTrackedTrees.get(child) : null;
      const err = (lastKillRes && lastKillRes.error)
        || (treeState && treeState.lastError)
        || (unconfirmedContainment
          ? new Error(`Process-tree cleanup unconfirmed on ${platform}: platform lacks launch-time containment after reparenting`)
          : new Error(`Child process group (pid=${child?.pid ?? "unknown"}) survived shutdown cleanup`));
      failures.push({ pid: child?.pid ?? null, error: err, stillAlive, unconfirmedContainment });
      if (typeof onCleanupError === "function") {
        try { onCleanupError(err, child); } catch {}
      } else {
        try { console.error(`[VeilBreak benchmark] Shutdown cleanup failed for pid=${child?.pid ?? "unknown"}: ${err.message}`); } catch {}
      }
      return;
    }
    activeChildGroups.delete(child);
  }));
  return { ok: failures.length === 0, failures };
}

const MISSING_TOOL_SENTINEL = "VB_MISSING_INTEGRATION:";
const BROKEN_TOOL_SENTINEL = "VB_BROKEN_INTEGRATION:";
const MISSING_BROWSER_MARKERS = [
  "Executable doesn't exist",
  "Could not find Chrome",
  "Please run the following command to download",
  "CamoufoxNotInstalled",
];
const MISSING_TOOL_MARKERS = [
  MISSING_TOOL_SENTINEL,
  ...MISSING_BROWSER_MARKERS,
];
const MAX_STDERR_HEAD = 4096;
const MAX_STDERR_TAIL = 16384;
const MARKER_OVERLAP = 96;

function classifyMissingToolStderr(stderrText, requiredPackages = null) {
  const text = String(stderrText || "");
  if (!text) return false;
  if (text.includes(BROKEN_TOOL_SENTINEL)) return false;
  if (text.includes(MISSING_TOOL_SENTINEL)) return true;
  if (MISSING_BROWSER_MARKERS.some((m) => text.includes(m))) return true;
  const modMatch = /Cannot find (?:module|package) '([^']+)'/.exec(text);
  if (!modMatch) return false;
  const missingName = modMatch[1];
  if (missingName.startsWith("/") || missingName.startsWith("\\") || missingName.startsWith(".")) return false;
  if (Array.isArray(requiredPackages) && requiredPackages.length > 0 && !requiredPackages.includes(missingName)) {
    return false;
  }
  // CJS: only top-level [eval] require misses count as an absent integration; any resolved file ahead of [eval] is a transitive dep error!
  const reqStackMatch = /Require stack:\r?\n-\s+([^\r\n]+)/.exec(text);
  if (reqStackMatch) {
    const topFrame = reqStackMatch[1].trim();
    return topFrame.endsWith("[eval]") || topFrame === "[eval]";
  }
  // ESM: only direct [eval] imports count; imports originating from a resolved module file are transitive dependency errors!
  const esmImporterMatch = /Cannot find (?:module|package) '[^']+' imported from ([^\r\n]+)/.exec(text);
  if (esmImporterMatch) {
    const importer = esmImporterMatch[1].trim();
    return importer.endsWith("[eval]") || importer === "[eval]";
  }
  return false;
}

async function spawnWithProcessGroupTimeout(
  cmd,
  args,
  { timeout = 45000, env = buildBenchChildEnv(), captureStderr = false, requiredPackages = null, platform = process.platform, winTreeKiller = null, cmdTimeoutMs = 3000, posixContainmentConfirmed = false, disableLinuxCgroup = false, linuxCgroupBaseDir = null, trackedGroupSet = activeChildGroups, spawnImpl = spawn } = {}
) {
  if (runnerCancelled) {
    return { status: null, error: new Error("Cancelled by termination signal"), stderr: "", missingToolMatched: false };
  }
  return new Promise((resolve) => {
    let settled = false;
    let timedOut = false;
    let killTimer = null;
    let hardKillTimer = null;
    let wrapperExited = false;
    let exitCode = null;
    let exitSig = null;
    let stderrHead = "";
    let stderrBuf = "";
    let markerWindow = "";
    let brokenWindow = "";
    let missingToolMatched = false;
    let brokenToolMatched = false;
    const useWinJobHost = platform === "win32" && typeof winTreeKiller !== "function";
    const usePosixSupervisor = platform !== "win32";
    const spawnCmd = useWinJobHost ? "powershell.exe" : (usePosixSupervisor ? process.execPath : cmd);
    const spawnArgs = useWinJobHost
      ? ["-NoProfile", "-NonInteractive", "-EncodedCommand", Buffer.from(buildWinJobLauncherScript(), "utf16le").toString("base64")]
      : (usePosixSupervisor ? ["-e", buildPosixGroupSupervisorScript()] : args);
    const caseTag = platform !== "win32" ? crypto.randomBytes(12).toString("hex") : null;
    const requireLinuxCgroup = platform === "linux" && usePosixSupervisor && !posixContainmentConfirmed;
    let linuxCgroup = (platform === "linux" && !disableLinuxCgroup && usePosixSupervisor && caseTag)
      ? createLinuxCaseCgroup(caseTag, { baseDir: linuxCgroupBaseDir })
      : null;
    if (requireLinuxCgroup && !linuxCgroup) {
      resolve({
        status: null,
        error: new Error("Process-tree cleanup unconfirmed on linux: delegated cgroup v2 containment could not be created before launch"),
        stderr: "",
        missingToolMatched: false,
        cleanupConfirmed: false,
      });
      return;
    }
    const waitCgroupGo = Boolean(usePosixSupervisor && linuxCgroup);
    const supEnv = (() => {
      if (!usePosixSupervisor) return null;
      const { NODE_OPTIONS: origNodeOpts, ...restEnv } = env;
      return {
        ...restEnv,
        VB_BENCH_CASE_TAG: caseTag,
        VB_POSIX_SUP_CMD: cmd,
        VB_POSIX_SUP_ARGS: JSON.stringify(args),
        ...(waitCgroupGo ? { VB_POSIX_WAIT_GO: "1" } : {}),
        ...(origNodeOpts !== undefined ? { VB_POSIX_SUP_NODE_OPTIONS: origNodeOpts } : {}),
      };
    })();
    const spawnEnv = useWinJobHost
      ? { ...env, VB_WIN_JOB_EXE: cmd, VB_WIN_JOB_ARGS_JSON: JSON.stringify(args) }
      : (usePosixSupervisor
        ? supEnv
        : (caseTag ? { ...env, VB_BENCH_CASE_TAG: caseTag } : env));
    let child;
    try {
      child = spawnImpl(spawnCmd, spawnArgs, {
        env: spawnEnv,
        detached: platform !== "win32",
        windowsHide: platform === "win32",
        stdio: [
          useWinJobHost || usePosixSupervisor ? "pipe" : "ignore",
          useWinJobHost || usePosixSupervisor ? "pipe" : "ignore",
          captureStderr ? "pipe" : "ignore",
        ],
      });
    } catch (syncErr) {
      const errObj = syncErr instanceof Error ? syncErr : new Error(String(syncErr));
      let cleanupConfirmed = true;
      let finalErr = errObj;
      if (linuxCgroup) {
        const rmRes = removeEmptyLinuxCgroupTree(linuxCgroup.dir);
        if (rmRes.ok) {
          linuxCgroup.removed = true;
          linuxCgroup.lastRemoveError = null;
        } else {
          linuxCgroup.lastRemoveError = rmRes.error;
          cleanupConfirmed = false;
          const rmDetail = rmRes.error?.message || "cgroup removal failed";
          finalErr = new Error(`${errObj.message}; failed disposing case cgroup ${linuxCgroup.dir}: ${rmDetail}`);
        }
      }
      resolve({
        status: null,
        error: finalErr,
        stderr: "",
        missingToolMatched: false,
        cleanupConfirmed,
      });
      return;
    }
    let attachFailedBeforeLaunch = false;
    let attachFailureMessage = null;
    let noChildCgroupDisposed = !linuxCgroup;
    if (linuxCgroup && child.pid) {
      if (!isLinuxCgroupHardKillUsable(linuxCgroup)) {
        attachFailedBeforeLaunch = true;
        attachFailureMessage = "Process-tree cleanup unconfirmed on linux: delegated cgroup v2 lacks writable cgroup.kill before launch";
        removeLinuxCgroupIfEmpty(linuxCgroup);
        if (linuxCgroup.removed) linuxCgroup = null;
      } else if (!attachPidToLinuxCgroup(linuxCgroup, child.pid)) {
        attachFailedBeforeLaunch = true;
        if (!linuxCgroup.wroteProcs) {
          removeLinuxCgroupIfEmpty(linuxCgroup);
          if (linuxCgroup.removed) linuxCgroup = null;
        }
      }
    } else if (linuxCgroup) {
      // No child PID means Node's async spawn failed and will emit `error` shortly;
      // dispose the unused case cgroup now without masking the upcoming spawn error.
      const rmRes = removeEmptyLinuxCgroupTree(linuxCgroup.dir);
      if (rmRes.ok) {
        linuxCgroup.removed = true;
        linuxCgroup.lastRemoveError = null;
        linuxCgroup = null;
        noChildCgroupDisposed = true;
      } else {
        linuxCgroup.lastRemoveError = rmRes.error;
      }
    }
    const hasLaunchContainment = platform === "win32" || Boolean(linuxCgroup?.verified) || Boolean(posixContainmentConfirmed);
    let descPollTimer = null;
    if (child.pid) {
      trackedGroupSet.add(child);
      processGroupChildren.add(child);
      if (platform !== "win32") {
        const rootStartKey = readPosixProcStartKey(child.pid, platform);
        posixCaseTags.set(child, {
          tag: caseTag,
          rootStartKey,
          trackedPids: new Map(),
          isSupervisor: usePosixSupervisor,
          innerExited: false,
          containmentGuaranteed: hasLaunchContainment,
          linuxCgroup,
        });
        if (platform !== "linux" || !linuxCgroup?.verified) {
          descPollTimer = setInterval(() => { refreshPosixDescendants(child, platform); }, 200);
          descPollTimer.unref();
        }
      } else {
        const ts = { cleaned: false, lastError: null, jobCleanupConfirmed: false, noChildCreated: false, noChildErrorCode: null, hostClosed: false };
        winTrackedTrees.set(child, ts);
        if (useWinJobHost && child.stdout) {
          let jobCtlBuf = "";
          child.stdout.on("data", (chunk) => {
            jobCtlBuf += chunk.toString("utf8");
            if (jobCtlBuf.includes("VB_JOB_CLEANUP=CONFIRMED")) {
              ts.jobCleanupConfirmed = true;
            }
            const noChildMatch = /VB_JOB_CLEANUP=NO_CHILD_CREATED(?::([A-Za-z0-9_]+))?/.exec(jobCtlBuf);
            if (noChildMatch) {
              ts.noChildCreated = true;
              ts.cleaned = true;
              if (noChildMatch[1]) ts.noChildErrorCode = noChildMatch[1];
            }
            if (jobCtlBuf.length > 256) jobCtlBuf = jobCtlBuf.slice(-128);
          });
          child.once("close", () => { ts.hostClosed = true; });
        }
      }
    }
    if (runnerCancelled) {
      signalProcessGroup(child, "SIGTERM", { platform, winTreeKiller, cmdTimeoutMs });
    }
    if (captureStderr && child.stderr) {
      child.stderr.on("data", (chunk) => {
        const text = chunk.toString("utf8");
        if (stderrHead.length < MAX_STDERR_HEAD) {
          stderrHead += text.slice(0, MAX_STDERR_HEAD - stderrHead.length);
        }
        stderrBuf += text;
        if (stderrBuf.length > MAX_STDERR_TAIL) {
          stderrBuf = stderrBuf.slice(-MAX_STDERR_TAIL);
        }
        if (!brokenToolMatched) {
          brokenWindow += text;
          if (brokenWindow.includes(BROKEN_TOOL_SENTINEL)) {
            brokenToolMatched = true;
            brokenWindow = "";
          } else if (brokenWindow.length > MARKER_OVERLAP) {
            brokenWindow = brokenWindow.slice(-MARKER_OVERLAP);
          }
        }
        if (!missingToolMatched) {
          markerWindow += text;
          if (MISSING_TOOL_MARKERS.some((m) => markerWindow.includes(m))) {
            missingToolMatched = true;
            markerWindow = "";
          } else if (markerWindow.length > MARKER_OVERLAP) {
            markerWindow = markerWindow.slice(-MARKER_OVERLAP);
          }
        }
      });
    }
    let closeGraceTimer = null;
    let outerClosed = false;
    let groupPollTimer = null;
    let postPollTimer = null;
    let cleaningGroup = false;
    let spawnError = null;
    let pendingPayloadBuilder = null;
    const releaseSupervisorIfEmpty = () => {
      if (!usePosixSupervisor || child.exitCode !== null || child.signalCode !== null) return false;
      const meta = posixCaseTags.get(child);
      if (meta?.linuxCgroup?.verified) {
        const pids = readLinuxCgroupPids(meta.linuxCgroup.dir);
        if (pids !== null && pids.every((p) => p === child.pid)) {
          try { child.stdin?.end(); } catch {}
          return true;
        }
        return false;
      }
      const desc = refreshPosixDescendants(child, platform);
      if (!desc.scanFailed && desc.alivePids.length === 0 && desc.detachedPgids.length === 0) {
        try { child.stdin?.end(); } catch {}
        return true;
      }
      return false;
    };
    const buildFinalPayload = () => {
      if (spawnError) {
        return { status: null, error: spawnError, stderr: stderrBuf };
      }
      if (timedOut) {
        return {
          status: wrapperExited ? exitCode : null,
          error: new Error(`ETIMEDOUT after ${timeout}ms`),
          stderr: stderrBuf,
        };
      }
      if (typeof pendingPayloadBuilder === "function") return pendingPayloadBuilder();
      return { status: wrapperExited ? exitCode : null, error: null, stderr: stderrBuf };
    };
    const finish = (payload) => {
      if (settled) return;
      settled = true;
      clearTimeout(killTimer);
      clearTimeout(hardKillTimer);
      clearTimeout(closeGraceTimer);
      if (groupPollTimer) clearInterval(groupPollTimer);
      if (postPollTimer) clearInterval(postPollTimer);
      if (descPollTimer) clearInterval(descPollTimer);
      const combinedStderr = `${stderrHead}\n${stderrBuf}`;
      const isBrokenTool = brokenToolMatched || combinedStderr.includes(BROKEN_TOOL_SENTINEL);
      const fullMissing = !isBrokenTool
        && (missingToolMatched || classifyMissingToolStderr(combinedStderr, requiredPackages));
      let finalErr = payload.error || null;
      const ts = platform === "win32" ? winTrackedTrees.get(child) : null;
      if (platform === "win32" && ts && ts.noChildCreated && !finalErr) {
        const codeNote = ts.noChildErrorCode !== null
          ? (/^\d+$/.test(String(ts.noChildErrorCode)) ? ` (Win32 error ${ts.noChildErrorCode})` : ` (${ts.noChildErrorCode})`)
          : "";
        finalErr = new Error(`Windows Job Object host failed to launch child process${codeNote}`);
      } else if (platform === "win32" && ts && !ts.cleaned && !finalErr) {
        finalErr = ts.lastError || new Error("Windows process-tree cleanup failed");
      }
      const meta = platform !== "win32" ? posixCaseTags.get(child) : null;
      const confirmedNoChildSpawnFailure = !child?.pid && Boolean(spawnError) && noChildCgroupDisposed;
      const cleanupConfirmed = platform === "win32"
        ? Boolean(!ts || ts.cleaned || ts.noChildCreated)
        : (confirmedNoChildSpawnFailure || (hasLaunchContainment && !isProcessGroupAlive(child, platform)));
      if (meta?.linuxCgroup) {
        removeLinuxCgroupIfEmpty(meta.linuxCgroup);
      }
      if (!cleanupConfirmed && !finalErr) {
        if (meta?.linuxCgroup?.lastKillError) {
          finalErr = new Error(
            `Linux cgroup hard-kill failed (${meta.linuxCgroup.lastKillError.message}); process group (pid=${child?.pid ?? "unknown"}) remained alive`
          );
        } else if (meta?.linuxCgroup?.lastRemoveError) {
          finalErr = new Error(
            `Linux cgroup directory disposal failed (${meta.linuxCgroup.lastRemoveError.message}); retaining ownership of ${meta.linuxCgroup.dir}`
          );
        } else {
          finalErr = !hasLaunchContainment
            ? new Error(`Process-tree cleanup unconfirmed on ${platform}: no verified launch-time containment boundary (delegated cgroup v2 required on Linux)`)
            : new Error(`Child process group or detached descendant (pid=${child?.pid ?? "unknown"}) remained alive after cleanup`);
        }
      }
      if (cleanupConfirmed) {
        trackedGroupSet.delete(child);
      }
      resolve({ ...payload, error: finalErr, missingToolMatched: fullMissing, cleanupConfirmed });
    };
    const watchGroupUntilDead = () => {
      if (groupPollTimer) return;
      groupPollTimer = setInterval(() => {
        if (usePosixSupervisor) releaseSupervisorIfEmpty();
        if (!isProcessGroupAlive(child, platform) && (child.exitCode !== null || child.signalCode !== null) && (!captureStderr || outerClosed || timedOut)) {
          finish(buildFinalPayload());
        }
      }, 50);
    };
    const settleOrReapGroup = (buildPayload, escalateSig = "SIGTERM") => {
      if (settled) return;
      if (typeof buildPayload === "function" && (!pendingPayloadBuilder || (!timedOut && !spawnError))) {
        pendingPayloadBuilder = buildPayload;
      }
      if (usePosixSupervisor && !timedOut && releaseSupervisorIfEmpty()) {
        // Zero non-supervisor processes remain; supervisor stdin was closed so it exits cleanly.
        if (!cleaningGroup) {
          cleaningGroup = true;
          watchGroupUntilDead();
          if (!hardKillTimer) {
            hardKillTimer = setTimeout(() => {
              if (isProcessGroupAlive(child, platform)) {
                signalProcessGroup(child, "SIGKILL", { platform, winTreeKiller, cmdTimeoutMs });
              }
              const postKillDeadline = Date.now() + 400;
              postPollTimer = setInterval(() => {
                if (!isProcessGroupAlive(child, platform) || Date.now() >= postKillDeadline) {
                  clearInterval(postPollTimer);
                  postPollTimer = null;
                  finish(buildFinalPayload());
                }
              }, 25);
            }, 600);
          }
        }
        return;
      }
      if (!isProcessGroupAlive(child, platform)) {
        if (usePosixSupervisor && Boolean(child.pid) && captureStderr && !outerClosed && !timedOut) {
          if (!closeGraceTimer) {
            closeGraceTimer = setTimeout(() => {
              finish(buildFinalPayload());
            }, 600);
            closeGraceTimer.unref();
          }
          return;
        }
        finish(buildFinalPayload());
        return;
      }
      if (cleaningGroup) return;
      cleaningGroup = true;
      const killP = signalProcessGroup(child, escalateSig, { platform, winTreeKiller, cmdTimeoutMs });
      if (platform === "win32") {
        Promise.resolve(killP).then(() => {
          if (settled) return;
          if (!isProcessGroupAlive(child, platform)) {
            finish(buildFinalPayload());
            return;
          }
          const postKillDeadline = Date.now() + 400;
          postPollTimer = setInterval(() => {
            if (!isProcessGroupAlive(child, platform) || Date.now() >= postKillDeadline) {
              clearInterval(postPollTimer);
              postPollTimer = null;
              finish(buildFinalPayload());
            }
          }, 25);
        });
        return;
      }
      watchGroupUntilDead();
      if (!hardKillTimer) {
        hardKillTimer = setTimeout(() => {
          if (isProcessGroupAlive(child, platform)) {
            signalProcessGroup(child, "SIGKILL", { platform, winTreeKiller, cmdTimeoutMs });
          }
          // Keep activeChildGroups ownership and event loop alive until the killed group exits or hard deadline expires.
          const postKillDeadline = Date.now() + 400;
          postPollTimer = setInterval(() => {
            if (!isProcessGroupAlive(child, platform) || Date.now() >= postKillDeadline) {
              clearInterval(postPollTimer);
              postPollTimer = null;
              finish(buildFinalPayload());
            }
          }, 25);
        }, 600);
      }
    };
    const handleInnerExit = (code, sig, isCloseEvent = false) => {
      const meta = posixCaseTags.get(child);
      if (meta && meta.isSupervisor) meta.innerExited = true;
      if (!wrapperExited) {
        wrapperExited = true;
        exitCode = code;
        exitSig = sig;
      }
      const fCode = exitCode;
      const fSig = exitSig;
      if (timedOut) {
        settleOrReapGroup(
          () => ({ status: fCode, error: new Error(`ETIMEDOUT after ${timeout}ms`), stderr: stderrBuf }),
          "SIGKILL"
        );
        return;
      }
      if (isCloseEvent) {
        settleOrReapGroup(
          () => ({ status: fCode, error: fSig ? new Error(`Terminated by signal ${fSig}`) : null, stderr: stderrBuf }),
          "SIGTERM"
        );
        return;
      }
      if (fSig && isProcessGroupAlive(child, platform)) {
        settleOrReapGroup(
          () => ({ status: fCode, error: new Error(`Terminated by signal ${fSig}`), stderr: stderrBuf }),
          "SIGTERM"
        );
        return;
      }
      if (!captureStderr) {
        settleOrReapGroup(
          () => ({ status: fCode, error: fSig ? new Error(`Terminated by signal ${fSig}`) : null, stderr: stderrBuf }),
          "SIGTERM"
        );
        return;
      }
      if (!closeGraceTimer) {
        closeGraceTimer = setTimeout(() => {
          settleOrReapGroup(
            () => ({ status: fCode, error: fSig ? new Error(`Terminated by signal ${fSig}`) : null, stderr: stderrBuf }),
            "SIGTERM"
          );
        }, 600);
        closeGraceTimer.unref();
      }
    };
    if (usePosixSupervisor && child.stdout) {
      let supBuf = "";
      child.stdout.on("data", (chunk) => {
        supBuf += chunk.toString("utf8");
        let nl;
        while ((nl = supBuf.indexOf("\n")) >= 0) {
          const line = supBuf.slice(0, nl).trim();
          supBuf = supBuf.slice(nl + 1);
          if (!line.startsWith("VB_SUP:")) continue;
          try {
            const ev = JSON.parse(line.slice(7));
            if (ev.kind === "error") {
              const err = new Error(ev.message || "Failed to spawn benchmark child");
              if (ev.code) err.code = ev.code;
              if (!spawnError) spawnError = err;
              const meta = posixCaseTags.get(child);
              if (meta && meta.isSupervisor) meta.innerExited = true;
              settleOrReapGroup(() => ({ status: null, error: spawnError, stderr: stderrBuf }), "SIGKILL");
            } else if (ev.kind === "exit") {
              handleInnerExit(ev.code ?? null, ev.signal ?? null, false);
            } else if (ev.kind === "close") {
              handleInnerExit(ev.code ?? null, ev.signal ?? null, true);
            }
          } catch {}
        }
      });
    }
    killTimer = setTimeout(() => {
      timedOut = true;
      settleOrReapGroup(
        () => ({ status: wrapperExited ? exitCode : null, error: new Error(`ETIMEDOUT after ${timeout}ms`), stderr: stderrBuf }),
        "SIGTERM"
      );
    }, timeout);
    killTimer.unref();
    child.once("error", (error) => {
      if (!spawnError) spawnError = error;
      settleOrReapGroup(() => ({ status: null, error: spawnError, stderr: stderrBuf }), "SIGKILL");
    });
    child.once("exit", (code, sig) => {
      if (usePosixSupervisor) {
        if (!wrapperExited) {
          wrapperExited = true;
          exitCode = code;
          exitSig = sig;
        }
        if (cleaningGroup && !isProcessGroupAlive(child, platform)) {
          if (captureStderr && !outerClosed && !timedOut) {
            if (!closeGraceTimer) {
              closeGraceTimer = setTimeout(() => {
                finish(buildFinalPayload());
              }, 600);
              closeGraceTimer.unref();
            }
            return;
          }
          finish(buildFinalPayload());
        }
        return;
      }
      handleInnerExit(code, sig, false);
    });
    child.once("close", (code, sig) => {
      outerClosed = true;
      clearTimeout(closeGraceTimer);
      closeGraceTimer = null;
      if (usePosixSupervisor) {
        const meta = posixCaseTags.get(child);
        if (meta && meta.isSupervisor) meta.innerExited = true;
        if (!wrapperExited) {
          wrapperExited = true;
          exitCode = code;
          exitSig = sig;
        }
        settleOrReapGroup(
          () => ({ status: exitCode, error: exitSig ? new Error(`Terminated by signal ${exitSig}`) : null, stderr: stderrBuf }),
          timedOut ? "SIGKILL" : "SIGTERM"
        );
        return;
      }
      handleInnerExit(code, sig, true);
    });
    let goHandshakePending = Boolean(waitCgroupGo && !attachFailedBeforeLaunch);
    if (child.stdin) {
      child.stdin.on("error", (err) => {
        if (goHandshakePending) {
          goHandshakePending = false;
          if (!spawnError) spawnError = err;
          settleOrReapGroup(() => ({ status: null, error: spawnError, stderr: stderrBuf }), "SIGKILL");
        }
      });
    }
    if (attachFailedBeforeLaunch) {
      if (!spawnError) {
        spawnError = new Error(
          attachFailureMessage || "Process-tree cleanup unconfirmed on linux: failed to verify delegated cgroup v2 attachment before launch"
        );
      }
      if (child.stdin) {
        try { child.stdin.end(); } catch {}
      }
      settleOrReapGroup(() => ({ status: null, error: spawnError, stderr: stderrBuf }), "SIGKILL");
    } else if (waitCgroupGo && child.stdin) {
      try {
        child.stdin.write("GO\n", (err) => {
          if (err && goHandshakePending) {
            goHandshakePending = false;
            if (!spawnError) spawnError = err;
            settleOrReapGroup(() => ({ status: null, error: spawnError, stderr: stderrBuf }), "SIGKILL");
          } else {
            goHandshakePending = false;
          }
        });
      } catch (err) {
        goHandshakePending = false;
        if (!spawnError) spawnError = err;
        settleOrReapGroup(() => ({ status: null, error: spawnError, stderr: stderrBuf }), "SIGKILL");
      }
    }
  });
}

const activeCaseCleanups = new Set();

function trackCaseCleanup(promise) {
  activeCaseCleanups.add(promise);
  const done = () => { activeCaseCleanups.delete(promise); };
  promise.then(done, done);
  return promise;
}

async function waitForActiveCaseCleanups(timeoutMs = 3000) {
  const pending = [...activeCaseCleanups];
  if (pending.length === 0) return { ok: true, timedOut: false };
  let timedOut = false;
  let tm = null;
  try {
    await Promise.race([
      Promise.allSettled(pending),
      new Promise((resolve) => {
        tm = setTimeout(() => { timedOut = true; resolve(); }, timeoutMs);
        if (typeof tm.unref === "function") tm.unref();
      }),
    ]);
  } finally {
    if (tm !== null) clearTimeout(tm);
  }
  return { ok: !timedOut, timedOut };
}

async function runHumanControlBrowser(outDir, label, name, isFirefox, { spawnFn = spawnWithProcessGroupTimeout, browserBinOverride = null, xvfbBinOverride = null, xdotoolBinOverride = null } = {}) {
  const browserRes = browserBinOverride ? { bin: browserBinOverride, error: null } : (isFirefox ? FIREFOX_RES : CHROME_RES);
  if (browserRes.error) {
    return {
      label,
      status: "ERROR",
      category: "Control (Clean Desktop Browser)",
      name,
      note: browserRes.error.message,
    };
  }
  const browserBin = browserRes.bin;
  const xvfbBin = xvfbBinOverride || XVFB_BIN;
  const xdotoolBin = xdotoolBinOverride || XDOTOOL_BIN;
  if (!browserBin || !xvfbBin || !xdotoolBin) {
    return {
      label,
      status: "SKIPPED_MISSING_TOOL",
      category: "Control (Clean Desktop Browser)",
      name,
      note: "Requires browser binary + xvfb-run + xdotool in PATH",
    };
  }
  clearOut(outDir, label);
  const prof = fs.mkdtempSync(path.join(os.tmpdir(), `vb_ctrl_${label}_`));
  let browserArgs;
  let targetX;
  let targetY;
  if (isFirefox) {
    fs.writeFileSync(
      path.join(prof, "user.js"),
      'user_pref("browser.shell.checkDefaultBrowser", false);\n' +
        'user_pref("datareporting.policy.firstRunURL", "");\n' +
        'user_pref("trailhead.firstrun.didSeeAboutWelcome", true);\n',
      "utf8"
    );
    browserArgs = ["-profile", prof, "-new-instance", "-width", "1280", "-height", "720", `${BASE}?label=${label}`];
    targetX = 352;
    targetY = 315;
  } else {
    browserArgs = [`--user-data-dir=${prof}`, "--no-first-run", "--no-default-browser-check", "--window-size=1280,720", "--window-position=40,40", "--no-sandbox", `${BASE}?label=${label}`];
    targetX = 395;
    targetY = 413;
  }

  const outJsonPath = path.join(outDir, `${label}.json`);
  const script = [
    'OUT_FILE="$1"',
    'TX="$2"',
    'TY="$3"',
    'BROWSER_BIN="$4"',
    'XDOTOOL_BIN="$5"',
    "shift 5",
    '"$BROWSER_BIN" "$@" >/dev/null 2>&1 &',
    "BPID=$!",
    "for i in $(seq 1 50); do",
    '  if [ -s "$OUT_FILE" ]; then break; fi',
    "  sleep 0.3",
    "done",
    "sleep 0.5",
    "MOVE_ERR=0",
    '"$XDOTOOL_BIN" mousemove 80 120 || MOVE_ERR=1',
    "sleep 0.04",
    "for step in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do",
    "  nx=$(( 80 + (TX - 80) * step / 16 + (step % 3) ))",
    "  ny=$(( 120 + (TY - 120) * step / 16 - (step % 2) ))",
    '  "$XDOTOOL_BIN" mousemove $nx $ny || MOVE_ERR=1',
    "  sleep 0.015",
    "done",
    '"$XDOTOOL_BIN" mousedown 1 || MOVE_ERR=1',
    "sleep 0.085",
    '"$XDOTOOL_BIN" mouseup 1 || MOVE_ERR=1',
    "for i in $(seq 1 20); do",
    '  if grep -q \'"stage2":{\' "$OUT_FILE" 2>/dev/null; then break; fi',
    "  sleep 0.25",
    "done",
    "kill $BPID 2>/dev/null || true",
    "wait $BPID 2>/dev/null || true",
    'if [ "$MOVE_ERR" -ne 0 ]; then exit 1; fi',
  ].join("\n");
  let procRes;
  let resolveCleanupDone;
  const cleanupDoneP = trackCaseCleanup(new Promise((r) => { resolveCleanupDone = r; }));
  try {
    procRes = await spawnFn(
      xvfbBin,
      ["-a", "-s", "-screen 0 1366x768x24", "bash", "-c", script, "_", outJsonPath, String(targetX), String(targetY), browserBin, xdotoolBin, ...browserArgs],
      { timeout: 45000, env: buildBenchChildEnv(), captureStderr: false }
    );
  } finally {
    try {
      fs.rmSync(prof, { recursive: true, force: true });
    } finally {
      resolveCleanupDone();
    }
  }
  void cleanupDoneP;
  const res = await readOut(outDir, label, procRes.error || procRes.status !== 0 ? 300 : 2000);
  const cleanupConfirmed = procRes.cleanupConfirmed !== false;
  if (!cleanupConfirmed || procRes.error || procRes.status !== 0) {
    return {
      label,
      status: "ERROR",
      category: "Control (Clean Desktop Browser)",
      name,
      note: procRes.error
        ? `Process error (${procRes.error.message})`
        : (!cleanupConfirmed ? "Process-tree cleanup unconfirmed" : `Process exited rc=${procRes.status}`),
      ...(cleanupConfirmed ? {} : { cleanupConfirmed: false }),
      ...(res ? { diagnostics: res } : {}),
    };
  }
  return formatBenchResult(res, label, "Control (Clean Desktop Browser)", name);
}

function resolveCaseNodePath(primaryNodePath, fallbackNodePath = "", delimiter = path.delimiter) {
  const seen = new Set();
  const out = [];
  for (const raw of [primaryNodePath, fallbackNodePath]) {
    if (typeof raw !== "string" || !raw) continue;
    for (const seg of raw.split(delimiter)) {
      const trimmed = seg.trim();
      if (!trimmed || seen.has(trimmed)) continue;
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out.length > 0 ? out.join(delimiter) : null;
}

async function runNodeBrowserCase(outDir, label, category, name, nodeCode, { xvfb = false, timeout = 55000, requiredPackages = null, nodePath = undefined, allowCloakLicenseKey = false, spawnOpts = null, spawnFn = spawnWithProcessGroupTimeout } = {}) {
  if (xvfb && !XVFB_BIN) {
    return { label, status: "SKIPPED_MISSING_TOOL", category, name, note: "xvfb-run not installed" };
  }
  clearOut(outDir, label);
  const cmd = xvfb ? XVFB_BIN : process.execPath;
  const args = xvfb ? ["-a", "-s", "-screen 0 1366x768x24", process.execPath, "-e", nodeCode] : ["-e", nodeCode];
  const baseNodePath = typeof process.env.NODE_PATH === "string" ? process.env.NODE_PATH : "";
  const sharedPuppPath = typeof process.env.VB_PUPPETEER_NODE_PATH === "string" ? process.env.VB_PUPPETEER_NODE_PATH : "";
  const effectiveNodePath = nodePath !== undefined
    ? nodePath
    : resolveCaseNodePath(baseNodePath, sharedPuppPath);
  const env = buildBenchChildEnv(
    typeof effectiveNodePath === "string" && effectiveNodePath.length > 0 ? { NODE_PATH: effectiveNodePath } : null,
    { includeCloakLicense: Boolean(allowCloakLicenseKey) }
  );
  const r = await spawnFn(cmd, args, { ...(spawnOpts || {}), timeout, env, captureStderr: true, requiredPackages });
  const err = (r.stderr || "").trim();
  const isMissingTool = Boolean(r.missingToolMatched);
  const cleanupConfirmed = r.cleanupConfirmed !== false;
  const res = await readOut(outDir, label, isMissingTool ? 0 : (r.error || r.status !== 0 ? 300 : 2500));
  if (!cleanupConfirmed) {
    return {
      label,
      status: "ERROR",
      category,
      name,
      note: r.error
        ? `Process error (${r.error.message})${err ? `: ${err.slice(-200)}` : ""}`
        : `Process-tree cleanup unconfirmed${err ? `: ${err.slice(-200)}` : ""}`,
      cleanupConfirmed: false,
      ...(res ? { diagnostics: res } : {}),
    };
  }
  if (r.error) {
    return {
      label,
      status: "ERROR",
      category,
      name,
      note: `Process error (${r.error.message})${err ? `: ${err.slice(-200)}` : ""}`,
      ...(res ? { diagnostics: res } : {}),
    };
  }
  if (r.status !== 0) {
    if (isMissingTool) {
      return {
        label,
        status: "SKIPPED_MISSING_TOOL",
        category,
        name,
        note: err.slice(-240),
        ...(res ? { diagnostics: res } : {}),
      };
    }
    return {
      label,
      status: "ERROR",
      category,
      name,
      note: `Process exited rc=${r.status}: ${err.slice(-500)}`,
      ...(res ? { diagnostics: res } : {}),
    };
  }
  if (res) {
    return formatBenchResult(res, label, category, name);
  }
  if (isMissingTool) {
    return { label, status: "SKIPPED_MISSING_TOOL", category, name, note: err.slice(-240) };
  }
  return { label, status: "ERROR", category, name, note: `Process exited rc=${r.status} without report${err ? `: ${err.slice(-500)}` : ""}` };
}

async function waitServerReady(proc, timeoutMs = 10000, getStderrTail = null) {
  return new Promise((resolve, reject) => {
    let buf = "";
    let settled = false;
    const withTail = (msg) => {
      const tail = typeof getStderrTail === "function" ? (getStderrTail() || "").trim() : "";
      return tail ? `${msg}: ${tail.slice(-400)}` : msg;
    };
    const onData = (chunk) => {
      buf += chunk.toString("utf8");
      if (buf.includes("VB_BENCH_READY")) finish();
    };
    const onError = (err) => finish(err);
    const onClose = (code, sig) => finish(new Error(withTail(`bench_server.js exited early with rc=${code}${sig ? ` sig=${sig}` : ""}`)));
    const finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(tm);
      if (proc.stdout) proc.stdout.off("data", onData);
      proc.off("error", onError);
      proc.off("close", onClose);
      if (err) reject(err);
      else resolve();
    };
    const tm = setTimeout(() => finish(new Error(withTail("Timed out waiting for bench_server.js VB_BENCH_READY"))), timeoutMs);
    if (proc.stdout) proc.stdout.on("data", onData);
    proc.once("error", onError);
    proc.once("close", onClose);
  });
}

const CJS_REQUIRE_HELPER = `
const _cjsFs = require("node:fs");
const _cjsPath = require("node:path");
function _cjsPkgInstalled(pkgName) {
  try { require.resolve(pkgName + "/package.json"); return true; } catch {}
  const fromPaths = typeof require.resolve.paths === "function" ? (require.resolve.paths(pkgName) || []) : [];
  const roots = [
    ...fromPaths,
    ...(process.env.NODE_PATH ? process.env.NODE_PATH.split(_cjsPath.delimiter).filter(Boolean) : []),
    ...(Array.isArray(module.paths) ? module.paths : []),
  ];
  for (const r of roots) {
    if (_cjsFs.existsSync(_cjsPath.join(r, pkgName, "package.json"))) return true;
  }
  return false;
}
function requireRequestedPkg(pkgName) {
  let resolved;
  try { resolved = require.resolve(pkgName); }
  catch (err) {
    if (err && err.code === "MODULE_NOT_FOUND") {
      if (_cjsPkgInstalled(pkgName)) {
        throw new Error("VB_BROKEN_INTEGRATION: Installed package '" + pkgName + "' entry missing: " + err.message);
      }
      throw new Error("VB_MISSING_INTEGRATION: Cannot find module '" + pkgName + "'");
    }
    throw new Error("VB_BROKEN_INTEGRATION: Failed resolving package '" + pkgName + "': " + ((err && err.message) || err));
  }
  try {
    return require(resolved);
  } catch (err) {
    throw new Error("VB_BROKEN_INTEGRATION: Failed loading package '" + pkgName + "': " + ((err && err.message) || err));
  }
}
function requireAnyRequestedPkg(pkgNames) {
  let installedBroken = null;
  for (const pkgName of pkgNames) {
    let resolved = null;
    try {
      resolved = require.resolve(pkgName);
    } catch (err) {
      if (err && err.code === "MODULE_NOT_FOUND") {
        if (_cjsPkgInstalled(pkgName)) {
          installedBroken = new Error("VB_BROKEN_INTEGRATION: Installed package '" + pkgName + "' entry missing: " + err.message);
          break;
        }
        continue;
      }
      throw new Error("VB_BROKEN_INTEGRATION: Failed resolving package '" + pkgName + "': " + ((err && err.message) || err));
    }
    try {
      return require(resolved);
    } catch (err) {
      throw new Error("VB_BROKEN_INTEGRATION: Failed loading package '" + pkgName + "': " + ((err && err.message) || err));
    }
  }
  if (installedBroken) throw installedBroken;
  throw new Error("VB_MISSING_INTEGRATION: Cannot find any of [" + pkgNames.join(", ") + "]");
}
function _cjsPkgInstalledFrom(reqFn, pkgName) {
  try { reqFn.resolve(pkgName + "/package.json"); return true; } catch {}
  const fromPaths = typeof reqFn.resolve.paths === "function" ? (reqFn.resolve.paths(pkgName) || []) : [];
  const roots = [
    ...fromPaths,
    ...(process.env.NODE_PATH ? process.env.NODE_PATH.split(_cjsPath.delimiter).filter(Boolean) : []),
  ];
  for (const r of roots) {
    if (_cjsFs.existsSync(_cjsPath.join(r, pkgName, "package.json"))) return true;
  }
  return false;
}
function requireAnyPeerOfPkg(ownerPkg, peerNames) {
  const ownerEntry = require.resolve(ownerPkg);
  const ownerReq = require("node:module").createRequire(ownerEntry);
  const extraPaths = process.env.NODE_PATH ? process.env.NODE_PATH.split(_cjsPath.delimiter).filter(Boolean) : [];
  let installedBroken = null;
  for (const peerName of peerNames) {
    let resolved = null;
    try {
      const lookupPaths = [...(typeof ownerReq.resolve.paths === "function" ? (ownerReq.resolve.paths(peerName) || []) : []), ...extraPaths];
      resolved = lookupPaths.length ? ownerReq.resolve(peerName, { paths: lookupPaths }) : ownerReq.resolve(peerName);
    } catch (err) {
      if (err && err.code === "MODULE_NOT_FOUND") {
        if (_cjsPkgInstalledFrom(ownerReq, peerName)) {
          installedBroken = new Error("VB_BROKEN_INTEGRATION: Installed peer package '" + peerName + "' entry missing: " + err.message);
          break;
        }
        continue;
      }
      throw err;
    }
    try {
      return ownerReq(resolved);
    } catch (err) {
      throw new Error("VB_BROKEN_INTEGRATION: Failed loading peer '" + peerName + "': " + ((err && err.message) || err));
    }
  }
  if (installedBroken) throw installedBroken;
  throw new Error("VB_MISSING_INTEGRATION: Cannot find any peer of '" + ownerPkg + "' in [" + peerNames.join(", ") + "]");
}
`.trim();

function buildInteractiveBrowserSnippet({ loaderBlock, launchBlock, label, preEnv = {} }) {
  const envLines = Object.entries(preEnv)
    .map(([k, v]) => `process.env[${JSON.stringify(k)}] = ${JSON.stringify(v)};`)
    .join("\n");
  return `
${envLines}
${loaderBlock}
(async () => {
  ${launchBlock}
  const ctx = typeof b.newContext === "function" ? await b.newContext() : null;
  const p = ctx ? await ctx.newPage() : await b.newPage();
  const r = await p.goto(${JSON.stringify(`${BASE}?label=${label}`)}, { waitUntil: "domcontentloaded", timeout: 25000 });
  if (r && r.status() === 200) {
    try { await p.waitForFunction(() => document.getElementById("state")?.textContent === "STAGE1_DONE", null, { timeout: 15000 }); } catch {}
    try { await p.click("#vb-btn", { timeout: 4000 }); } catch {}
    try { await p.waitForFunction(() => document.getElementById("state")?.textContent === "STAGE2_DONE", null, { timeout: 10000 }); } catch {}
  }
  await b.close();
})();
`;
}

function buildPlaywrightSnippet({ pkg, browserKind = "chromium", headed = false, label, stealth = false, executablePath = null, preEnv = {} }) {
  const launchOpts = { headless: !headed };
  if (executablePath) launchOpts.executablePath = executablePath;
  if (browserKind === "chromium") launchOpts.args = ["--no-sandbox"];
  const peerCheck = pkg === "playwright-extra"
    ? `\nrequireAnyPeerOfPkg(${JSON.stringify(pkg)}, ["playwright", "playwright-core"]);`
    : "";
  const loaderBlock = stealth
    ? `${CJS_REQUIRE_HELPER}\nconst { ${browserKind} } = requireRequestedPkg(${JSON.stringify(pkg)});${peerCheck}\nconst Stealth = requireRequestedPkg("puppeteer-extra-plugin-stealth");\ntry { ${browserKind}.use(Stealth()); } catch (err) { throw new Error("VB_BROKEN_INTEGRATION: Stealth plugin init failed: " + ((err && err.message) || err)); }`
    : `${CJS_REQUIRE_HELPER}\nconst { ${browserKind} } = requireRequestedPkg(${JSON.stringify(pkg)});${peerCheck}`;
  return buildInteractiveBrowserSnippet({
    preEnv,
    loaderBlock,
    launchBlock: `const b = await ${browserKind}.launch(${JSON.stringify(launchOpts)});`,
    label,
  });
}

const ESM_IMPORT_HELPER = `
const _fsMod = require("node:fs");
const _pathMod = require("node:path");
const _modMod = require("node:module");
const { pathToFileURL: _pathToFileURL } = require("node:url");
function _isRequestedPkgResolveMiss(err, pkgName) {
  const c = err && err.code;
  if (c !== "MODULE_NOT_FOUND" && c !== "ERR_MODULE_NOT_FOUND") return false;
  const msg = String((err && err.message) || "");
  const m = /Cannot find (?:package|module) '([^']+)'/.exec(msg);
  return Boolean(m && m[1] === pkgName);
}
const _ESM_CONDS = new Set(["node", "node-addons", "import", "module-sync", "default"]);
function _resolveExportsTarget(v, pkgName) {
  if (typeof v === "string") {
    if (!v.startsWith("./") || v.includes("*")) {
      throw new Error("VB_BROKEN_INTEGRATION: Unsupported ESM export target for '" + pkgName + "': " + v);
    }
    return v;
  }
  if (v === null) {
    throw new Error("VB_BROKEN_INTEGRATION: Package '" + pkgName + "' blocks root export '.'");
  }
  if (Array.isArray(v)) {
    for (const item of v) {
      try {
        const picked = _resolveExportsTarget(item, pkgName);
        if (picked) return picked;
      } catch {}
    }
    throw new Error("VB_BROKEN_INTEGRATION: Package '" + pkgName + "' has no resolvable ESM export fallback");
  }
  if (v && typeof v === "object") {
    for (const key of Object.keys(v)) {
      if (key.startsWith(".")) {
        throw new Error("VB_BROKEN_INTEGRATION: Invalid mixed subpath export key '" + key + "' in '" + pkgName + "'");
      }
      if (_ESM_CONDS.has(key)) {
        const sub = v[key];
        if (sub === null) {
          throw new Error("VB_BROKEN_INTEGRATION: Package '" + pkgName + "' blocks ESM condition '" + key + "'");
        }
        const picked = _resolveExportsTarget(sub, pkgName);
        if (picked) return picked;
      }
    }
    return null;
  }
  throw new Error("VB_BROKEN_INTEGRATION: Unsupported ESM exports shape in '" + pkgName + "'");
}
function _pickPkgEntry(pkgDir, pkgName) {
  const pkgJsonPath = _pathMod.join(pkgDir, "package.json");
  if (!_fsMod.existsSync(pkgJsonPath)) return null;
  const meta = JSON.parse(_fsMod.readFileSync(pkgJsonPath, "utf8"));
  let rel = null;
  if (Object.prototype.hasOwnProperty.call(meta, "exports")) {
    const exp = meta.exports;
    let rootExp = exp;
    if (exp && typeof exp === "object" && !Array.isArray(exp)) {
      const keys = Object.keys(exp);
      const hasSubpaths = keys.some((k) => k.startsWith("."));
      if (hasSubpaths) {
        if (!Object.prototype.hasOwnProperty.call(exp, ".")) {
          throw new Error("VB_BROKEN_INTEGRATION: Package '" + pkgName + "' does not export root '.'");
        }
        rootExp = exp["."];
      }
    }
    rel = _resolveExportsTarget(rootExp, pkgName);
    if (!rel) {
      throw new Error("VB_BROKEN_INTEGRATION: Package '" + pkgName + "' has no matching Node ESM export condition");
    }
    const entry = _pathMod.resolve(pkgDir, rel);
    if (!_fsMod.existsSync(entry)) {
      throw new Error("VB_BROKEN_INTEGRATION: Installed package '" + pkgName + "' missing entry file " + entry);
    }
    return entry;
  }
  try {
    const pkgReq = _modMod.createRequire(pkgJsonPath);
    return pkgReq.resolve(_pathMod.resolve(pkgDir));
  } catch (err) {
    throw new Error("VB_BROKEN_INTEGRATION: Installed package '" + pkgName + "' legacy entry unresolved: " + ((err && err.message) || err));
  }
}
function _resolveConfiguredPkgEntry(pkgName) {
  const searchRoots = [
    ...(process.env.NODE_PATH ? process.env.NODE_PATH.split(_pathMod.delimiter).filter(Boolean) : []),
    ...(Array.isArray(module.paths) ? module.paths : []),
  ];
  for (const root of searchRoots) {
    const entry = _pickPkgEntry(_pathMod.join(root, pkgName), pkgName);
    if (entry) return entry;
  }
  try {
    const pkgJson = require.resolve(pkgName + "/package.json");
    const entry = _pickPkgEntry(_pathMod.dirname(pkgJson), pkgName);
    if (entry) return entry;
  } catch {}
  try {
    return require.resolve(pkgName);
  } catch {}
  return null;
}
const _loadedConfiguredEntries = Object.create(null);
function _resolveNativePkgEntry(pkgName) {
  const localRoots = Array.isArray(module.paths) ? module.paths : [];
  for (const root of localRoots) {
    const entry = _pickPkgEntry(_pathMod.join(root, pkgName), pkgName);
    if (entry) return entry;
  }
  try {
    const localReq = _modMod.createRequire(_pathMod.join(process.cwd(), "package.json"));
    try {
      const pkgJson = localReq.resolve(pkgName + "/package.json");
      const entry = _pickPkgEntry(_pathMod.dirname(pkgJson), pkgName);
      if (entry) return entry;
    } catch {}
    return localReq.resolve(pkgName);
  } catch {}
  return null;
}
async function importConfiguredPkg(pkgName) {
  try {
    const mod = await import(pkgName);
    try {
      let nativeEntry = null;
      if (typeof _modMod.findPackageJSON === "function") {
        try {
          const foundPkg = _modMod.findPackageJSON(pkgName, _pathToFileURL(_pathMod.join(process.cwd(), "package.json")));
          if (foundPkg) nativeEntry = foundPkg;
        } catch {}
      }
      if (!nativeEntry) nativeEntry = _resolveNativePkgEntry(pkgName);
      if (nativeEntry) _loadedConfiguredEntries[pkgName] = nativeEntry;
    } catch {}
    return mod;
  } catch (err) {
    if (!_isRequestedPkgResolveMiss(err, pkgName)) {
      throw new Error("VB_BROKEN_INTEGRATION: Failed loading package '" + pkgName + "': " + ((err && err.message) || err));
    }
  }
  const entry = _resolveConfiguredPkgEntry(pkgName);
  if (entry) {
    try {
      const mod = await import(_pathToFileURL(entry).href);
      _loadedConfiguredEntries[pkgName] = entry;
      return mod;
    } catch (err) {
      throw new Error("VB_BROKEN_INTEGRATION: Failed loading package '" + pkgName + "': " + ((err && err.message) || err));
    }
  }
  throw new Error("VB_MISSING_INTEGRATION: Cannot find package '" + pkgName + "'");
}
async function importPeerOfConfiguredPkg(ownerPkg, peerPkg) {
  const ownerEntry = _loadedConfiguredEntries[ownerPkg] || _resolveConfiguredPkgEntry(ownerPkg);
  if (!ownerEntry) {
    throw new Error("VB_MISSING_INTEGRATION: Cannot find package '" + ownerPkg + "'");
  }
  const realOwner = (() => { try { return _fsMod.realpathSync(ownerEntry); } catch { return ownerEntry; } })();
  let peerEntry = null;
  let dir = _pathMod.dirname(realOwner);
  while (true) {
    const cand = _pickPkgEntry(_pathMod.join(dir, "node_modules", peerPkg), peerPkg);
    if (cand) { peerEntry = cand; break; }
    const parent = _pathMod.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  if (!peerEntry) {
    try {
      const ownerReq = _modMod.createRequire(realOwner);
      peerEntry = ownerReq.resolve(peerPkg);
    } catch (err) {
      if (err && err.code === "MODULE_NOT_FOUND") {
        throw new Error("VB_MISSING_INTEGRATION: Cannot find peer package '" + peerPkg + "' from '" + ownerPkg + "'");
      }
      throw new Error("VB_BROKEN_INTEGRATION: Failed resolving peer '" + peerPkg + "' from '" + ownerPkg + "': " + ((err && err.message) || err));
    }
  }
  try {
    return await import(_pathToFileURL(peerEntry).href);
  } catch (err) {
    throw new Error("VB_BROKEN_INTEGRATION: Failed loading peer '" + peerPkg + "' from '" + ownerPkg + "': " + ((err && err.message) || err));
  }
}
`.trim();

function buildCloakBrowserSnippet({ headed = false, label, executablePath = null }) {
  const preEnv = executablePath ? { CLOAKBROWSER_BINARY_PATH: executablePath } : {};
  return buildInteractiveBrowserSnippet({
    preEnv,
    loaderBlock: ESM_IMPORT_HELPER,
    launchBlock: `const cloakMod = await importConfiguredPkg("cloakbrowser");\nawait importPeerOfConfiguredPkg("cloakbrowser", "playwright-core");\nconst cloak = cloakMod.default && cloakMod.default.launch ? cloakMod.default : cloakMod;\nconst launchFn = cloak.launch || cloakMod.launch;\nif (typeof launchFn !== "function") throw new Error("VB_BROKEN_INTEGRATION: cloakbrowser.launch unavailable");\nconst b = await launchFn(${JSON.stringify({ headless: !headed, args: ["--no-sandbox"] })});`,
    label,
  });
}

function buildCamoufoxSnippet({ headed = false, label, executablePath = null }) {
  const camOpts = { headless: !headed };
  if (executablePath) camOpts.executable_path = executablePath;
  return buildInteractiveBrowserSnippet({
    loaderBlock: `${CJS_REQUIRE_HELPER}\n${ESM_IMPORT_HELPER}`,
    launchBlock: `const camMod = await importConfiguredPkg("camoufox-js");\nconst cam = camMod.default && (camMod.default.Camoufox || camMod.default.launchOptions) ? camMod.default : camMod;\nlet b;\nif (typeof cam.Camoufox === "function") {\n  b = await cam.Camoufox(${JSON.stringify(camOpts)});\n} else if (typeof cam.launchOptions === "function") {\n  const { firefox } = requireRequestedPkg("playwright");\n  b = await firefox.launch(await cam.launchOptions(${JSON.stringify(camOpts)}));\n} else {\n  throw new Error("VB_BROKEN_INTEGRATION: camoufox-js Camoufox/launchOptions unavailable");\n}`,
    label,
  });
}

const BENCH_CLI_USAGE = [
  "Usage: node benchmarks/run_live_benchmark.js [options]",
  "",
  "Options:",
  "  --write          Write JSON report to benchmarks/local-results.json",
  "  --out <path>     Write JSON report to a custom file path",
  "  -h, --help       Show this help message and exit",
].join("\n");

function parseBenchCliArgs(argv) {
  let writeDefault = false;
  let customOut = null;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      return { writeDefault: false, customOut: null, help: true };
    } else if (arg === "--write") {
      writeDefault = true;
    } else if (arg === "--out") {
      const next = argv[++i];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing output file path after --out");
      }
      customOut = next;
    } else if (arg.startsWith("--out=")) {
      const val = arg.slice("--out=".length);
      if (!val || val.startsWith("-")) {
        throw new Error("Missing output file path after --out=");
      }
      customOut = val;
    } else {
      throw new Error(`Unknown option or argument: ${arg}`);
    }
  }
  return { writeDefault, customOut };
}

function formatScoreCell(blocked, score, prefix = "") {
  const verdict = blocked ? "BLOCK" : "ALLOW";
  const s = score === null || score === undefined ? "n/a" : `${prefix}${score}`;
  return `${verdict} (${s})`;
}

const DEFAULT_LOCAL_RESULTS_PATH = path.join(REPO_ROOT, "benchmarks", "local-results.json");
const ARCHIVED_RESULTS_PATH = path.resolve(REPO_ROOT, "benchmarks", "results.json");

function resolveBenchOutPath({ writeDefault, customOut }) {
  return customOut || (writeDefault ? DEFAULT_LOCAL_RESULTS_PATH : null);
}

function sameFilesystemPath(a, b) {
  if (!a || !b) return false;
  return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
}

function resolveCanonicalFsPath(targetPath) {
  const realpathNative = typeof fs.realpathSync.native === "function" ? fs.realpathSync.native : fs.realpathSync;
  const sepRe = process.platform === "win32" ? /[\\/]+/ : /\/+/;
  const splitRawSegs = (rawP) => {
    const parsed = path.parse(rawP);
    const tail = rawP.slice(parsed.root.length);
    const segs = tail.split(sepRe).filter((s) => s.length > 0 && s !== ".");
    return { root: parsed.root, segs };
  };
  const cwd = process.cwd();
  const rawAbs = path.isAbsolute(targetPath)
    ? targetPath
    : (cwd.endsWith(path.sep) ? cwd + targetPath : cwd + path.sep + targetPath);
  try {
    return realpathNative(rawAbs);
  } catch {}
  // Resolve symlink components left-to-right BEFORE applying `..` (matching OS kernel namei semantics)
  // so e.g. `/tmp/run/selected.json -> slot/../report.json` with `/tmp/run/slot -> /tmp/other/sub`
  // resolves to `/tmp/other/report.json` even when the final target does not exist yet!
  const initParsed = splitRawSegs(rawAbs);
  let acc = initParsed.root || path.parse(path.resolve(rawAbs)).root;
  const queue = initParsed.segs.slice();
  let hops = 0;
  let missingPrefix = false;
  while (queue.length > 0) {
    const seg = queue.shift();
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      if (missingPrefix) {
        throw new Error(`Invalid --out path '${targetPath}': cannot resolve '..' through non-existent path component`);
      }
      acc = path.dirname(acc);
      continue;
    }
    const next = path.join(acc, seg);
    if (missingPrefix) {
      acc = next;
      continue;
    }
    try {
      const lst = fs.lstatSync(next);
      if (lst.isSymbolicLink()) {
        hops += 1;
        if (hops > 40) {
          throw new Error(`Too many symbolic links while resolving output path '${targetPath}'`);
        }
        const linkTarget = fs.readlinkSync(next);
        if (path.isAbsolute(linkTarget)) {
          const lp = splitRawSegs(linkTarget);
          acc = lp.root || acc;
          queue.unshift(...lp.segs);
        } else {
          const relSegs = linkTarget.split(sepRe).filter((s) => s.length > 0 && s !== ".");
          queue.unshift(...relSegs);
        }
        continue;
      }
      acc = next;
    } catch (err) {
      if (err && (err.code === "ENOENT" || err.code === "ENOTDIR")) {
        missingPrefix = true;
        acc = next;
        continue;
      }
      throw err;
    }
  }
  try {
    return realpathNative(acc);
  } catch {
    return acc;
  }
}

function getArchivedResultsCanonicalPath() {
  return resolveCanonicalFsPath(ARCHIVED_RESULTS_PATH);
}

function isSameFileIdentity(a, b) {
  try {
    const sa = fs.statSync(a, { bigint: true });
    const sb = fs.statSync(b, { bigint: true });
    if (sa.dev === sb.dev && sa.ino === sb.ino && (sa.ino !== 0n || process.platform !== "win32")) {
      return true;
    }
  } catch {}
  return false;
}

function isArchivedBaselinePath(candidatePath) {
  const archivedReal = getArchivedResultsCanonicalPath();
  const candCanonical = resolveCanonicalFsPath(candidatePath);
  const candResolved = path.resolve(candidatePath);
  return (
    sameFilesystemPath(candCanonical, ARCHIVED_RESULTS_PATH) ||
    sameFilesystemPath(candCanonical, archivedReal) ||
    sameFilesystemPath(candResolved, ARCHIVED_RESULTS_PATH) ||
    sameFilesystemPath(candResolved, archivedReal) ||
    isSameFileIdentity(candidatePath, ARCHIVED_RESULTS_PATH) ||
    isSameFileIdentity(candCanonical, archivedReal)
  );
}

function assertValidBenchOutTarget(candidatePath, label = candidatePath) {
  let lst;
  try {
    lst = fs.lstatSync(candidatePath);
  } catch (err) {
    if (err && err.code === "ENOENT") return;
    throw err;
  }
  if (lst.isDirectory()) {
    throw new Error(`Invalid --out path: ${label} is a directory`);
  }
  if (lst.isSymbolicLink()) {
    let st;
    try {
      st = fs.statSync(candidatePath);
    } catch (err) {
      if (err && err.code === "ENOENT") return;
      throw err;
    }
    if (st.isDirectory()) throw new Error(`Invalid --out path: ${label} is a directory`);
    if (!st.isFile()) throw new Error(`Invalid --out path: ${label} is a non-regular special file`);
    return;
  }
  if (!lst.isFile()) {
    throw new Error(`Invalid --out path: ${label} is a non-regular special file`);
  }
}

function prepareBenchOutPath(outPath) {
  if (!outPath) return null;
  const realpathNative = typeof fs.realpathSync.native === "function" ? fs.realpathSync.native : fs.realpathSync;
  const hasParentTraversal = /(?:^|[\\/])\.\.(?:$|[\\/])/.test(outPath);
  // Follow any accepted symlink to its canonical destination target BEFORE normalizing `..`
  // so symlinked parents and `slot/../report.json` targets follow OS kernel semantics.
  const publishTarget = resolveCanonicalFsPath(outPath);
  const resolved = hasParentTraversal ? publishTarget : path.resolve(outPath);
  if (isArchivedBaselinePath(outPath) || isArchivedBaselinePath(publishTarget)) {
    throw new Error(
      `Refusing to overwrite tracked historical baseline ${ARCHIVED_RESULTS_PATH} via ${resolved}; write to benchmarks/local-results.json (or another --out path) instead`
    );
  }
  assertValidBenchOutTarget(outPath, resolved);
  assertValidBenchOutTarget(publishTarget, resolved);
  const parentDir = path.dirname(publishTarget);
  fs.mkdirSync(parentDir, { recursive: true });
  const realParent = realpathNative(parentDir);
  const realFinal = path.join(realParent, path.basename(publishTarget));
  if (isArchivedBaselinePath(realFinal)) {
    throw new Error(
      `Refusing to overwrite tracked historical baseline ${ARCHIVED_RESULTS_PATH} via parent alias ${resolved}; write to benchmarks/local-results.json (or another --out path) instead`
    );
  }
  assertValidBenchOutTarget(realFinal, resolved);
  fs.accessSync(realParent, fs.constants.W_OK);
  return resolved;
}

function writeBenchResultsFile(outPath, payload, { writeSyncImpl = fs.writeSync } = {}) {
  const realpathNative = typeof fs.realpathSync.native === "function" ? fs.realpathSync.native : fs.realpathSync;
  // Resolve symlinks to the validated target BEFORE normalizing `..` so atomic rename updates the true destination.
  const publishTarget = resolveCanonicalFsPath(outPath);
  if (isArchivedBaselinePath(outPath) || isArchivedBaselinePath(publishTarget)) {
    throw new Error(`Refusing to overwrite tracked historical baseline ${ARCHIVED_RESULTS_PATH} via ${outPath}`);
  }
  assertValidBenchOutTarget(outPath, outPath);
  assertValidBenchOutTarget(publishTarget, outPath);
  const parentDir = path.dirname(publishTarget);
  fs.mkdirSync(parentDir, { recursive: true });
  const realParent = realpathNative(parentDir);
  const canonicalDest = path.join(realParent, path.basename(publishTarget));
  if (isArchivedBaselinePath(canonicalDest)) {
    throw new Error(`Refusing to overwrite tracked historical baseline ${ARCHIVED_RESULTS_PATH} via ${outPath}`);
  }
  assertValidBenchOutTarget(canonicalDest, outPath);
  const tmpName = `.vb-results-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.tmp`;
  const tmpPath = path.join(realParent, tmpName);
  const buf = Buffer.from(payload, "utf8");
  let tmpFd = null;
  let published = false;
  try {
    let existingMode = null;
    try {
      const st = fs.statSync(canonicalDest);
      if (st.isFile()) existingMode = st.mode & 0o7777;
    } catch (e) {
      if (!e || e.code !== "ENOENT") throw e;
    }
    tmpFd = fs.openSync(tmpPath, fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY, 0o666);
    if (existingMode !== null) {
      fs.fchmodSync(tmpFd, existingMode);
    }
    let offset = 0;
    while (offset < buf.length) {
      const written = writeSyncImpl(tmpFd, buf, offset, buf.length - offset, offset);
      if (written <= 0) throw new Error(`Short write while saving benchmark results to ${outPath}`);
      offset += written;
    }
    fs.fsyncSync(tmpFd);
    fs.closeSync(tmpFd);
    tmpFd = null;
    if (isArchivedBaselinePath(canonicalDest)) {
      throw new Error(`Refusing to overwrite tracked historical baseline ${ARCHIVED_RESULTS_PATH} via ${outPath}`);
    }
    assertValidBenchOutTarget(canonicalDest, outPath);
    fs.renameSync(tmpPath, canonicalDest);
    published = true;
  } finally {
    if (tmpFd !== null) {
      try { fs.closeSync(tmpFd); } catch {}
    }
    if (!published) {
      try { fs.rmSync(tmpPath, { force: true }); } catch {}
    }
  }
}

function assertSupportedBenchPlatform(platform = process.platform) {
  if (platform !== "linux" && platform !== "win32") {
    throw new Error(
      `Unsupported benchmark platform '${platform}': benchmarks/run_live_benchmark.js requires kernel-level process-tree containment (supported on Linux and Windows only).`
    );
  }
}

async function main() {
  const cliOpts = parseBenchCliArgs(process.argv.slice(2));
  if (cliOpts.help) {
    console.log(BENCH_CLI_USAGE);
    return;
  }
  assertSupportedBenchPlatform();
  assertLinuxContainmentReady();
  const outPath = prepareBenchOutPath(resolveBenchOutPath(cliOpts));
  validateBenchPort(PORT);
  if (CHROME_RES.error) throw CHROME_RES.error;
  if (FIREFOX_RES.error) throw FIREFOX_RES.error;
  const cloakBin = resolveBrowserBin("VB_CLOAKBROWSER_BIN");
  const camoufoxBin = resolveBrowserBin("VB_CAMOUFOX_BIN");

  const outDir = fs.mkdtempSync(path.join(os.tmpdir(), "veilbreak_bench_runs_"));
  const srv = spawn(process.execPath, [path.join(REPO_ROOT, "benchmarks", "bench_server.js")], {
    env: buildBenchChildEnv({ VB_BENCH_PORT: String(PORT), VB_BENCH_OUT: outDir, VB_BENCH_MODE: MODE }),
    stdio: ["ignore", "pipe", "pipe"],
  });
  let srvStderrTail = "";
  if (srv.stderr) {
    srv.stderr.on("data", (chunk) => {
      srvStderrTail += chunk.toString("utf8");
      if (srvStderrTail.length > MAX_STDERR_TAIL) {
        srvStderrTail = srvStderrTail.slice(-MAX_STDERR_TAIL);
      }
    });
  }
  const formatSrvExit = (code, sig) => {
    const tail = srvStderrTail.trim();
    const base = `bench_server.js exited unexpectedly (code=${code}, sig=${sig})`;
    return tail ? `${base}: ${tail.slice(-400)}` : base;
  };

  let stoppingServer = false;
  let serverExitError = null;
  let cleanupPromise = null;
  const cleanup = () => {
    stoppingServer = true;
    if (!cleanupPromise) {
      cleanupPromise = (async () => {
        const childCleanup = await terminateTrackedChildren();
        const serverCleanup = await stopBenchmarkServer(srv, { termGraceMs: 1000, killGraceMs: 400 });
        await waitForActiveCaseCleanups(3000);
        try { fs.rmSync(outDir, { recursive: true, force: true }); } catch {}
        const failures = [
          ...(Array.isArray(childCleanup?.failures) ? childCleanup.failures : []),
          ...(Array.isArray(serverCleanup?.failures) ? serverCleanup.failures : []),
        ];
        return { ok: Boolean(childCleanup?.ok) && Boolean(serverCleanup?.ok) && failures.length === 0, failures };
      })();
    }
    return cleanupPromise;
  };
  let signalHandled = false;
  const cancelled = () => runnerCancelled || signalHandled;
  const onSignal = (sig) => {
    if (signalHandled) return;
    signalHandled = true;
    runnerCancelled = true;
    const code = sig === "SIGINT" ? 130 : 143;
    cleanup().then(
      () => process.exit(code),
      (err) => {
        try { console.error(`[VeilBreak benchmark] Shutdown cleanup error: ${err?.message || err}`); } catch {}
        process.exit(code);
      }
    );
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  const assertServerAlive = () => {
    if (serverExitError) throw serverExitError;
    if (!stoppingServer && (srv.exitCode !== null || srv.signalCode !== null)) {
      serverExitError = new Error(formatSrvExit(srv.exitCode, srv.signalCode));
      throw serverExitError;
    }
  };

  try {
    await waitServerReady(srv, 10000, () => srvStderrTail);
    if (cancelled()) return;
    srv.once("exit", (code, sig) => {
      if (!stoppingServer && !cancelled() && !serverExitError) {
        serverExitError = new Error(formatSrvExit(code, sig));
      }
    });
    srv.once("error", (err) => {
      if (!stoppingServer && !cancelled() && !serverExitError) {
        serverExitError = err;
      }
    });
    const results = [];
    const runAndPush = createBenchCaseScheduler({ results, isCancelled: cancelled, assertServerAlive });
    await runAndPush(() => runHumanControlBrowser(outDir, "ctrl_chrome", "Google Chrome (Clean Desktop)", false));
    await runAndPush(() => runHumanControlBrowser(outDir, "ctrl_firefox", "Mozilla Firefox (Clean Desktop)", true));
    if (!cancelled()) {
      const scraperRes = await testHttpScrapers(assertServerAlive);
      if (!cancelled()) {
        assertServerAlive();
        results.push(...scraperRes);
      }
    }

    for (const [label, name, browserKind, headed, executablePath] of [
      ["pw_chromium_headless", "Playwright Chromium (Headless)", "chromium", false, CHROME_BIN],
      ["pw_chromium_headed", "Playwright Chromium (Headed)", "chromium", true, CHROME_BIN],
      ["pw_firefox_headless", "Playwright Firefox (Headless)", "firefox", false, null],
      ["pw_firefox_headed", "Playwright Firefox (Headed)", "firefox", true, null],
    ]) {
      if (!(await runAndPush(() =>
        runNodeBrowserCase(
          outDir,
          label,
          "Tier 2: Standard Automation",
          name,
          buildPlaywrightSnippet({ pkg: "playwright", browserKind, headed, label, executablePath }),
          { xvfb: headed }
        )
      ))) break;
    }

    await runAndPush(() =>
      runNodeBrowserCase(
        outDir,
        "pw_stealth",
        "Tier 3: JS Stealth Plugin",
        "Playwright + playwright-extra stealth",
        buildPlaywrightSnippet({ pkg: "playwright-extra", browserKind: "chromium", headed: false, label: "pw_stealth", stealth: true, executablePath: CHROME_BIN })
      )
    );

    await runAndPush(() =>
      runNodeBrowserCase(
        outDir,
        "puppeteer_stealth",
        "Tier 3: JS Stealth Plugin",
        "Puppeteer + puppeteer-extra-plugin-stealth",
        `
${CJS_REQUIRE_HELPER}
const puppeteer = requireRequestedPkg("puppeteer-extra");
requireAnyPeerOfPkg("puppeteer-extra", ["puppeteer", "puppeteer-core"]);
const Stealth = requireRequestedPkg("puppeteer-extra-plugin-stealth");
try { puppeteer.use(Stealth()); } catch (err) { throw new Error("VB_BROKEN_INTEGRATION: Stealth plugin init failed: " + ((err && err.message) || err)); }
(async () => {
  const opts = { headless: "new", args: ["--no-sandbox"] };
  if (${JSON.stringify(CHROME_BIN)}) opts.executablePath = ${JSON.stringify(CHROME_BIN)};
  const b = await puppeteer.launch(opts);
  const p = await b.newPage();
  const r = await p.goto(${JSON.stringify(`${BASE}?label=puppeteer_stealth`)}, { waitUntil: "domcontentloaded" });
  if (r && r.status() === 200) {
    try { await p.waitForFunction(() => document.getElementById("state")?.textContent === "STAGE1_DONE", { timeout: 15000 }); } catch {}
    try { await p.click("#vb-btn"); } catch {}
    try { await p.waitForFunction(() => document.getElementById("state")?.textContent === "STAGE2_DONE", { timeout: 10000 }); } catch {}
  }
  await b.close();
})();
`,
        // VB_PUPPETEER_NODE_PATH takes explicit precedence over shared NODE_PATH while keeping shared NODE_PATH available for peers.
        { nodePath: resolveCaseNodePath(process.env.VB_PUPPETEER_NODE_PATH, process.env.NODE_PATH) }
      )
    );

    for (const headed of [false, true]) {
      const label = `cloakbrowser_${headed ? "headed" : "headless"}`;
      const name = `CloakBrowser (${headed ? "Headed" : "Headless"})`;
      if (!(await runAndPush(() =>
        runNodeBrowserCase(
          outDir,
          label,
          "Tier 4a: C++-Patched Chromium",
          name,
          buildCloakBrowserSnippet({ headed, label, executablePath: cloakBin }),
          { xvfb: headed, allowCloakLicenseKey: true }
        )
      ))) break;
    }

    for (const headed of [false, true]) {
      const label = `camoufox_${headed ? "headed" : "headless"}`;
      const name = `Camoufox (${headed ? "Headed" : "Headless"})`;
      if (!(await runAndPush(() =>
        runNodeBrowserCase(
          outDir,
          label,
          "Tier 4a: C++-Patched Firefox",
          name,
          buildCamoufoxSnippet({ headed, label, executablePath: camoufoxBin }),
          { xvfb: headed }
        )
      ))) break;
    }

    for (const headed of [false, true]) {
      const label = `patchright_${headed ? "headed" : "headless"}`;
      const name = `Patchright (${headed ? "Headed" : "Headless"})`;
      if (!(await runAndPush(() =>
        runNodeBrowserCase(
          outDir,
          label,
          "Tier 4b: CDP-Patched Stealth",
          name,
          buildPlaywrightSnippet({ pkg: "patchright", browserKind: "chromium", headed, label, executablePath: CHROME_BIN }),
          { xvfb: headed }
        )
      ))) break;
    }

    for (const headed of [false, true]) {
      const label = `rebrowser_${headed ? "headed" : "headless"}`;
      const name = `Rebrowser-Playwright (${headed ? "Headed" : "Headless"})`;
      if (!(await runAndPush(() =>
        runNodeBrowserCase(
          outDir,
          label,
          "Tier 4b: CDP-Patched Stealth",
          name,
          buildPlaywrightSnippet({
            pkg: "rebrowser-playwright",
            browserKind: "chromium",
            headed,
            label,
            executablePath: CHROME_BIN,
            preEnv: { REBROWSER_PATCHES_RUNTIME_FIX_MODE: "addBinding" },
          }),
          { xvfb: headed }
        )
      ))) break;
    }

    if (cancelled()) return;
    assertServerAlive();

    console.log("\n" + "=".repeat(116));
    console.log(`${"Browser / Tool".padEnd(42)} | ${"Status".padEnd(12)} | ${"Stage-1".padEnd(12)} | ${"Stage-2 Click".padEnd(14)} | Reasons`);
    console.log("-".repeat(116));
    for (const r of results) {
      if (r.status !== "OK") {
        console.log(`${r.name.padEnd(42)} | ${String(r.status || "ERR").padEnd(12)} | ${"-".padEnd(12)} | ${"-".padEnd(14)} | ${String(r.note || "").slice(0, 40)}`);
        continue;
      }
      const s1 = r.stage1 || {};
      const s2 = r.stage2;
      const s1Str = formatScoreCell(Boolean(s1.blocked), s1.score);
      const s2Str = s2 ? formatScoreCell(Boolean(s2.combinedBlocked), s2.clickScore, "+") : "n/a";
      const reasons = [...new Set([...(s1.reasons || []), ...(s2?.clickReasons || [])])].sort();
      console.log(`${r.name.padEnd(42)} | ${"OK".padEnd(12)} | ${s1Str.padEnd(12)} | ${s2Str.padEnd(14)} | ${reasons.join(", ") || "CLEAN"}`);
    }
    console.log("=".repeat(116));

    await finalizeBenchmarkRun({
      cleanupFn: cleanup,
      isCancelledFn: cancelled,
      publishFn: outPath
        ? () => writeBenchResultsFile(
            outPath,
            JSON.stringify({ version: PKG_VERSION, mode: MODE, timestamp: new Date().toISOString(), results }, null, 2) + "\n"
          )
        : null,
    });
  } finally {
    try {
      await cleanup();
    } finally {
      process.off("SIGINT", onSignal);
      process.off("SIGTERM", onSignal);
    }
  }
}

async function stopBenchmarkServer(srv, { termGraceMs = 1000, killGraceMs = 400, platform = process.platform } = {}) {
  if (!srv || srv.exitCode !== null || srv.signalCode !== null) {
    return { ok: true, failures: [] };
  }
  try { srv.kill("SIGTERM"); } catch {}
  await waitChildExit(srv, termGraceMs, platform);
  if (srv.exitCode === null && srv.signalCode === null) {
    try { srv.kill("SIGKILL"); } catch {}
    await waitChildExit(srv, killGraceMs, platform);
  }
  if (srv.exitCode === null && srv.signalCode === null) {
    return {
      ok: false,
      failures: [{
        pid: srv.pid ?? null,
        error: new Error(`bench_server.js (pid=${srv.pid ?? "unknown"}) survived shutdown SIGKILL`),
        stillAlive: true,
      }],
    };
  }
  return { ok: true, failures: [] };
}

async function finalizeBenchmarkRun({ cleanupFn, publishFn, isCancelledFn = null }) {
  const shutdownRes = await cleanupFn();
  if (typeof isCancelledFn === "function" && isCancelledFn()) {
    return { published: false, cancelled: true, shutdownRes };
  }
  if (!shutdownRes || !shutdownRes.ok) {
    const fails = shutdownRes && Array.isArray(shutdownRes.failures)
      ? shutdownRes.failures.map((f) => `pid=${f.pid}: ${f.error?.message || f.error}`).join("; ")
      : "unknown cleanup failure";
    throw new Error(`Benchmark process cleanup failed; report was not published (${fails})`);
  }
  if (typeof publishFn === "function") return publishFn();
  return null;
}

function createBenchCaseScheduler({ results, isCancelled = () => false, assertServerAlive = () => {} }) {
  return async function runAndPush(fn) {
    if (isCancelled()) return false;
    assertServerAlive();
    const item = await fn();
    if (isCancelled()) return false;
    assertServerAlive();
    results.push(item);
    if (item && item.cleanupConfirmed === false) {
      throw new Error(
        `Benchmark case '${item.label || item.name || "unknown"}' failed to confirm process-tree cleanup; aborting remaining cases (${item.note || "cleanup unconfirmed"})`
      );
    }
    return true;
  };
}

module.exports = {
  isExecutableFile,
  whichBin,
  getChromeFallbackNames,
  resolveBrowserBin,
  resolveCaseNodePath,
  createBenchCaseScheduler,
  validateBenchPort,
  parseBenchCliArgs,
  resolveBenchOutPath,
  DEFAULT_LOCAL_RESULTS_PATH,
  prepareBenchOutPath,
  writeBenchResultsFile,
  formatScoreCell,
  hasVeilBreakDecision,
  runHumanControlBrowser,
  waitForActiveCaseCleanups,
  runNodeBrowserCase,
  buildPlaywrightSnippet,
  ESM_IMPORT_HELPER,
  CJS_REQUIRE_HELPER,
  MISSING_TOOL_MARKERS,
  classifyMissingToolStderr,
  formatBenchResult,
  buildWinJobLauncherScript,
  runWinCleanupCommand,
  stopBenchmarkServer,
  finalizeBenchmarkRun,
  spawnWithProcessGroupTimeout,
  buildBenchChildEnv,
  signalProcessGroup,
  terminateTrackedChildren,
  getTrackedChildGroupCount: () => activeChildGroups.size,
  registerProcessGroupChild: (ch, metaOpts = null) => {
    if (!ch) return;
    processGroupChildren.add(ch);
    if (metaOpts && metaOpts.winTreeState) {
      winTrackedTrees.set(ch, { ...metaOpts.winTreeState });
    }
    if (metaOpts) {
      posixCaseTags.set(ch, {
        tag: metaOpts.tag || null,
        rootStartKey: metaOpts.rootStartKey || "",
        trackedPids: new Map(metaOpts.trackedPids || []),
        isSupervisor: Boolean(metaOpts.isSupervisor),
        innerExited: Boolean(metaOpts.innerExited),
        linuxCgroup: metaOpts.linuxCgroup || null,
      });
    }
  },
  createLinuxCaseCgroup,
  attachPidToLinuxCgroup,
  isLinuxCgroupHardKillUsable,
  assertLinuxContainmentReady,
  killLinuxCgroup,
  removeLinuxCgroupIfEmpty,
  BENCH_CLI_USAGE,
  assertSupportedBenchPlatform,
  buildCloakBrowserSnippet,
  isProcessGroupAlive,
  clearOut,
  resolveCanonicalFsPath,
  waitServerReady,
  httpJson,
  testHttpScrapers,
};

if (require.main === module) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
