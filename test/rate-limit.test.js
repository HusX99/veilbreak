"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const path = require("node:path");

const {
  createVeilBreakMiddleware,
  createVeilBreakServer,
} = require("../src/index.js");

test("78. Progressive multi-trial rate limiter utility (veilbreak/rate-limit), dynamic PoW escalation, middleware 429 lockouts & CLI flags", async () => {
  const { createTrialRateLimiter, computeDynamicPowBits, DEFAULT_LOCKOUT_SCHEDULE_MS } = require("../src/rate-limit.js");
  const rootMod = require("../src/index.js");
  assert.strictEqual(rootMod.createTrialRateLimiter, createTrialRateLimiter);
  assert.strictEqual(rootMod.computeDynamicPowBits, computeDynamicPowBits);
  assert.strictEqual(rootMod.DEFAULT_LOCKOUT_SCHEDULE_MS, DEFAULT_LOCKOUT_SCHEDULE_MS);
  assert.equal(computeDynamicPowBits(12, 0), 12);
  assert.equal(computeDynamicPowBits(12, 2, { stepBits: 2, maxBits: 18 }), 16);
  assert.equal(computeDynamicPowBits(12, 10, { stepBits: 2, maxBits: 18 }), 18);

  const lockouts = [];
  const rl = createTrialRateLimiter({
    windowMs: 60_000,
    uaLockoutThreshold: 2,
    ipHardThreshold: 3,
    maxTrialsPerWindow: 6,
    lockoutScheduleMs: [5_000, 15_000, 60_000],
    powStepBits: 2,
    maxPowBits: 18,
    onLockout: (ev) => lockouts.push(ev),
  });
  let t = 1_000_000;
  const uaA = "Chrome/146 A";
  const uaB = "Chrome/145 B";

  // Soft failure 1 escalates PoW without locking out yet
  const f1 = rl.recordFailure({ ip: "198.51.100.10", userAgent: uaA, hard: false, reason: "BAD_TICKET", now: t });
  assert.equal(f1.blocked, false);
  assert.equal(rl.computePowBits(12, { ip: "198.51.100.10", userAgent: uaA, now: t }), 14);
  assert.equal(rl.check({ ip: "198.51.100.10", userAgent: uaB, now: t }).allowed, true);

  // Soft failure 2 triggers Tier-1 UA-scoped lockout (5s) without harming uaB on shared NAT
  const f2 = rl.recordFailure({ ip: "198.51.100.10", userAgent: uaA, hard: false, reason: "BAD_TICKET", now: t + 100 });
  assert.equal(f2.blocked, true);
  assert.equal(f2.scope, "ua");
  assert.equal(f2.tier, 1);
  assert.equal(f2.lockoutMs, 5_000);
  assert.equal(rl.check({ ip: "198.51.100.10", userAgent: uaA, now: t + 500 }).blocked, true);
  assert.equal(rl.check({ ip: "198.51.100.10", userAgent: uaB, now: t + 500 }).allowed, true);

  // After Tier-1 expires, next failure escalates to Tier-2 (15s)
  const f3 = rl.recordFailure({ ip: "198.51.100.10", userAgent: uaA, hard: false, reason: "BAD_TICKET", now: t + 6_000 });
  assert.equal(f3.blocked, true);
  assert.equal(f3.tier, 2);
  assert.equal(f3.lockoutMs, 15_000);

  // 3 hard failures across distinct UAs trigger IP-wide lockout
  rl.recordFailure({ ip: "203.0.113.55", userAgent: "rot-1", hard: true, reason: "WITNESS_FAIL", now: t });
  rl.recordFailure({ ip: "203.0.113.55", userAgent: "rot-2", hard: true, reason: "WITNESS_FAIL", now: t + 100 });
  const fIp = rl.recordFailure({ ip: "203.0.113.55", userAgent: "rot-3", hard: true, reason: "WITNESS_FAIL", now: t + 200 });
  assert.equal(fIp.blocked, true);
  assert.equal(fIp.scope, "ip");
  assert.equal(rl.check({ ip: "203.0.113.55", userAgent: "brand-new-ua", now: t + 300 }).blocked, true);
  assert.ok(rl.stats().totalLockouts >= 3);

  // Manual ban / unban / recordSuccess / reset
  rl.ban({ ip: "192.0.2.77", durationMs: 30_000, reason: "ADMIN_BAN", now: t });
  assert.equal(rl.check({ ip: "192.0.2.77", userAgent: uaA, now: t + 100 }).blocked, true);
  rl.unban({ ip: "192.0.2.77" });
  assert.equal(rl.check({ ip: "192.0.2.77", userAgent: uaA, now: t + 100 }).allowed, true);
  assert.ok(lockouts.length >= 3);

  // Middleware integration: trialRateLimit locks out repeat failed /ticket + /api trials with 429 + Retry-After
  const origin = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => origin.listen(0, "127.0.0.1", r));
  const closeOrigin = () =>
    new Promise((resolve) => {
      if (typeof origin.closeAllConnections === "function") origin.closeAllConnections();
      origin.close(() => resolve());
    });
  let srv = null;
  try {
    srv = createVeilBreakServer({
      target: `http://127.0.0.1:${origin.address().port}`,
      mode: "strict",
      protectedPaths: ["/api"],
      trialRateLimit: { uaLockoutThreshold: 2, ipHardThreshold: 3, maxTrialsPerWindow: 4, lockoutScheduleMs: [10_000, 30_000] },
    });
    await srv.listen(0, "127.0.0.1");
    const port = srv.server.address().port;
    const reqHttp = (p, headers, timeoutMs = 5_000) =>
      new Promise((resolve, reject) => {
        let settled = false;
        const done = (err, val) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (err) reject(err);
          else resolve(val);
        };
        const r = http.request({ host: "127.0.0.1", port, path: p, method: "GET", headers }, (res) => {
          const ch = [];
          res.on("data", (c) => ch.push(c));
          res.on("end", () => done(null, { status: res.statusCode, headers: res.headers, body: Buffer.concat(ch).toString("utf8") }));
          res.on("error", (e) => done(e));
        });
        const timer = setTimeout(() => {
          r.destroy(new Error(`HTTP fixture timeout after ${timeoutMs}ms for ${p}`));
        }, timeoutMs);
        r.on("error", (e) => done(e));
        r.end();
      });
    assert.ok(srv.rateLimiter, "createVeilBreakServer MUST expose rateLimiter when trialRateLimit is configured");
    const badHdrs = { "User-Agent": "curl/8.5.0" };
    const r1 = await reqHttp("/__veilbreak/ticket", badHdrs);
    assert.equal(r1.status, 403);
    // Hard violation (weight 2) immediately triggers UA lockout -> next request MUST return 429 + Retry-After!
    const r2 = await reqHttp("/__veilbreak/ticket", badHdrs);
    assert.equal(r2.status, 429);
    assert.ok(Number(r2.headers["retry-after"]) >= 1, "429 MUST include Retry-After header");
    const rGate = await reqHttp("/__veilbreak/gate.js", badHdrs);
    assert.equal(rGate.status, 429, "Locked-out attacker MUST also receive 429 on /gate.js");
  } finally {
    if (srv) await srv.close().catch(() => {});
    await closeOrigin();
  }
});

test("Hardness Profiles, Persistent Disk IP/Subnet Ban Ledger & CLI Hardness Flags", async () => {
  const fs = require("node:fs");
  const os = require("node:os");
  const { execFileSync } = require("node:child_process");
  const {
    HARDNESS_PROFILES,
    VALID_HARDNESS_LEVELS,
    resolveHardnessProfile,
    parseScheduleMs,
    createTrialRateLimiter,
  } = require("../src/index.js");

  assert.deepEqual(VALID_HARDNESS_LEVELS, ["relaxed", "standard", "strict", "hardened", "fortress"]);
  assert.equal(HARDNESS_PROFILES.fortress.tarpitMs, 650);
  assert.deepEqual(parseScheduleMs("1h,24h,7d,30d"), [3_600_000, 86_400_000, 604_800_000, 2_592_000_000]);

  const prof = resolveHardnessProfile("hardened", { subnetHardThreshold: 2 });
  assert.equal(prof.level, "hardened");
  assert.equal(prof.subnetHardThreshold, 2);
  assert.deepEqual(prof.lockoutScheduleMs, [900_000, 7_200_000, 86_400_000, 604_800_000]);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vb-ban-test-"));
  const banFile = path.join(tmpDir, "bans.json");
  try {
    const now = Date.now();
    const rl = createTrialRateLimiter({
      hardness: "hardened",
      subnetHardThreshold: 2,
      persistPath: banFile,
      persistDebounceMs: 0,
    });
    const f1 = rl.recordFailure({ ip: "198.51.100.41", userAgent: "bot-1", hard: true, reason: "CDP", now });
    assert.equal(f1.blocked, true);
    assert.equal(f1.lockoutMs, 900_000);
    const hit = rl.check({ ip: "198.51.100.41", userAgent: "bot-2", now: now + 1000, recordHit: true });
    assert.equal(hit.blocked, true);
    assert.equal(hit.extendedByMs, 120_000);
    rl.flush();

    // Reload from disk across restart and verify persisted 120s extension past the original 900s expiry!
    const rl2 = createTrialRateLimiter({ hardness: "hardened", subnetHardThreshold: 2, persistPath: banFile, persistDebounceMs: 0 });
    assert.equal(rl2.check({ ip: "198.51.100.41", userAgent: "bot-3", now: now + 900_000 + 60_000, recordHit: false }).blocked, true);
    assert.equal(rl2.check({ ip: "198.51.100.41", userAgent: "bot-3", now: now + 900_000 + 120_000, recordHit: false }).allowed, true);

    // 2nd distinct offender in same /24 triggers subnet quarantine; reload fresh limiter to prove subnet ban persisted to disk
    const f2 = rl2.recordFailure({ ip: "198.51.100.42", userAgent: "bot-4", hard: true, reason: "CDP", now: now + 3000 });
    assert.equal(f2.subnetBlocked, true);
    rl2.flush();
    const rl3 = createTrialRateLimiter({ hardness: "hardened", subnetHardThreshold: 2, persistPath: banFile, persistDebounceMs: 0 });
    assert.equal(rl3.check({ ip: "198.51.100.200", userAgent: "fresh-ua", now: now + 4000 }).scope, "subnet");

    // IPv6 canonicalization: compressed & expanded forms share exact IP + /48 subnet key
    const { extractSubnetKey } = require("../src/rate-limit.js");
    assert.equal(extractSubnetKey("2001:db8::1"), "2001:db8:0::/48");
    assert.equal(extractSubnetKey("2001:0db8:0000:0000:0000:0000:0000:0002"), "2001:db8:0::/48");
    assert.equal(extractSubnetKey("2001:db8:1::5"), "2001:db8:1::/48");
    assert.equal(extractSubnetKey("::2"), "0:0:0::/48");
    assert.equal(extractSubnetKey("192.168.1.50"), "");
    assert.equal(extractSubnetKey("172.16.4.9"), "");
    assert.equal(extractSubnetKey("169.254.1.2"), "");

    // Middleware accepts hardness option directly
    const mw = createVeilBreakMiddleware({ mode: "strict", hardness: "fortress" });
    assert.ok(mw.rateLimiter);
    assert.equal(mw.rateLimiter.profile.level, "fortress");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  const helpOut = execFileSync(process.execPath, [path.resolve(__dirname, "../bin/veilbreak.js"), "--help"], { encoding: "utf8" });
  assert.ok(helpOut.includes("--hardness"));
  assert.ok(helpOut.includes("--ban-file"));
  assert.ok(helpOut.includes("--ban-schedule"));
  assert.ok(helpOut.includes("--subnet-threshold"));
  assert.ok(helpOut.includes("--tarpit-ms"));
});

test("Monotonic PoW escalation: soft UA strike cannot lower extraPowBits below higher ipTier", () => {
  const { createTrialRateLimiter } = require("../src/rate-limit.js");
  const powStepBits = 2;
  const rl = createTrialRateLimiter({
    windowMs: 60_000,
    uaLockoutThreshold: 3,
    ipHardThreshold: 1,
    maxTrialsPerWindow: 10,
    lockoutScheduleMs: [1_000, 2_000, 3_000],
    powStepBits,
    maxPowBits: 20,
  });

  const ip = "198.51.100.201";
  let t = 5_000_000;

  // Escalate IP to ipTier=3 via three hard failures separated by ban expiry
  const b1 = rl.recordFailure({ ip, userAgent: "bot-1", hard: true, reason: "CDP", now: t });
  assert.equal(b1.blocked, true);
  assert.equal(b1.scope, "ip");
  assert.equal(b1.tier, 1);

  t += 2_000;
  const b2 = rl.recordFailure({ ip, userAgent: "bot-2", hard: true, reason: "CDP", now: t });
  assert.equal(b2.blocked, true);
  assert.equal(b2.scope, "ip");
  assert.equal(b2.tier, 2);

  t += 3_000;
  const b3 = rl.recordFailure({ ip, userAgent: "bot-3", hard: true, reason: "CDP", now: t });
  assert.equal(b3.blocked, true);
  assert.equal(b3.scope, "ip");
  assert.equal(b3.tier, 3);

  // After Tier-3 IP lockout expires, baseline extraPowBits is 3 * powStepBits
  t += 4_000;
  const freshUa = "Mozilla/5.0 FreshAfterIpTier3/1.0";
  const beforeSoft = rl.check({ ip, userAgent: freshUa, now: t });
  assert.equal(beforeSoft.allowed, true);
  assert.equal(beforeSoft.tier, 3);
  assert.equal(beforeSoft.uaStrikes, 0);
  assert.equal(beforeSoft.extraPowBits, 3 * powStepBits);

  // 1 soft UA strike (uaStrikes=1 < ipTier=3) must NOT lower extraPowBits below 3 * powStepBits
  const soft = rl.recordFailure({ ip, userAgent: freshUa, hard: false, weight: 1, reason: "SOFT_STRIKE", now: t + 100 });
  assert.equal(soft.blocked, false);
  assert.equal(soft.uaStrikes, 1);

  const afterSoft = rl.check({ ip, userAgent: freshUa, now: t + 200 });
  assert.equal(afterSoft.allowed, true);
  assert.equal(afterSoft.uaStrikes, 1);
  assert.equal(afterSoft.tier, 3);
  assert.ok(
    afterSoft.extraPowBits >= 3 * powStepBits,
    `Expected extraPowBits >= ${3 * powStepBits} for ipTier=3 + 1 soft UA strike, got ${afterSoft.extraPowBits}`
  );
  assert.equal(afterSoft.extraPowBits, 3 * powStepBits);
  assert.equal(rl.computePowBits(10, { ip, userAgent: freshUa, now: t + 200 }), 10 + 3 * powStepBits);
});
