"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const http = require("node:http");
const path = require("node:path");
const { execFileSync, spawn } = require("node:child_process");

const root = require("../src/index.js");
const mwMod = require("../src/middleware.js");
const {
  UPSTREAM_VERIFIED_HEADER,
  signUpstreamVerifiedHeader,
  verifyUpstreamVerifiedHeader,
  createVeilBreakServer,
  buildAttestation,
} = root;

const BIN_PATH = path.resolve(__dirname, "..", "bin", "veilbreak.js");
const CHROME_UA =
  "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";
const VALID_KEY = "veilbreak-e19-upstream-handoff-secret-key-0123456789abcdef";
const ALT_KEY = "veilbreak-e19-different-upstream-secret-key-fedcba9876543210";

function makeBrowserHeaders(extra = {}) {
  return {
    "User-Agent": CHROME_UA,
    Accept: "*/*",
    "Accept-Language": "en-US,en;q=0.9",
    "Sec-Fetch-Site": "same-origin",
    "Sec-Fetch-Mode": "cors",
    "Sec-Fetch-Dest": "empty",
    ...extra,
  };
}

async function mintAndAttest(baseUrl, { method = "GET", path: reqPath = "/api/secret", headers = {} } = {}) {
  const tkRes = await fetch(`${baseUrl}/__veilbreak/ticket`, {
    headers: makeBrowserHeaders(headers),
  });
  assert.equal(tkRes.status, 200, "ticket endpoint must issue a ticket for clean browser headers");
  const tk = await tkRes.json();
  const nonce = crypto.randomBytes(8).toString("hex");
  const att = buildAttestation({
    mode: "strict",
    ticket: tk.ticket,
    nonce,
    challenge: tk.challenge,
    difficulty: tk.difficulty,
    method,
    path: reqPath,
    telemetry: { platform: "Linux x86_64" },
  });
  return makeBrowserHeaders({
    "X-VB-Ticket": tk.ticket,
    "X-VB-Nonce": nonce,
    "X-VB-Attest": JSON.stringify(att),
    ...headers,
  });
}

function createRecordingUpstream() {
  const seen = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      seen.push({
        method: req.method,
        url: req.url,
        headers: { ...req.headers },
        rawHeaders: req.rawHeaders.slice(),
        body: Buffer.concat(chunks).toString("utf8"),
      });
      if (req.url.startsWith("/app.js")) {
        res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8" });
        res.end("console.log('ok');");
        return;
      }
      if (req.url === "/" || req.url.startsWith("/public")) {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end("<!doctype html><html><head><title>App</title></head><body>ok</body></html>");
        return;
      }
      const hdrs = { "Content-Type": "application/json; charset=utf-8" };
      if (req.method === "OPTIONS") {
        hdrs["Access-Control-Allow-Origin"] = "https://partner.example";
        hdrs["Access-Control-Allow-Methods"] = "GET, POST";
      }
      res.writeHead(200, hdrs);
      res.end(JSON.stringify({ ok: true, url: req.url, method: req.method }));
    });
  });
  return {
    server,
    seen,
    listen() {
      return new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", () => {
          server.removeListener("error", reject);
          resolve(server.address().port);
        });
      });
    },
    close() {
      return new Promise((resolve) => {
        if (typeof server.closeAllConnections === "function") server.closeAllConnections();
        server.close(() => resolve());
      });
    },
  };
}

function countRawHeader(rawHeaders, targetLower) {
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (String(rawHeaders[i]).toLowerCase() === targetLower) count++;
  }
  return count;
}

function startCliProtect(args, envExtra = {}) {
  return new Promise((resolve, reject) => {
    const env = { ...process.env };
    delete env.VEILBREAK_UPSTREAM_SIGN_KEY;
    for (const [k, v] of Object.entries(envExtra)) {
      if (v === undefined) delete env[k];
      else env[k] = v;
    }
    const child = spawn(process.execPath, [BIN_PATH, "protect", ...args], {
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill("SIGKILL");
        reject(new Error(`CLI protect timed out (stdout=${stdout}, stderr=${stderr})`));
      }
    }, 10_000);
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
      const m = stdout.match(/Gate active at (http:\/\/[^\s]+)/);
      if (m && !settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ child, url: m[1], getOutput: () => ({ stdout, stderr }) });
      }
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("exit", (code) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(new Error(`CLI protect exited early (code=${code}, stdout=${stdout}, stderr=${stderr})`));
      }
    });
  });
}

function stopChild(child) {
  return new Promise((resolve) => {
    if (!child || child.exitCode !== null || child.signalCode !== null) {
      resolve();
      return;
    }
    const killTimer = setTimeout(() => {
      try { child.kill("SIGKILL"); } catch {}
    }, 3000);
    child.once("exit", () => {
      clearTimeout(killTimer);
      resolve();
    });
    try { child.kill("SIGTERM"); } catch {
      clearTimeout(killTimer);
      resolve();
    }
  });
}

test("E19.1: Exports parity and minimum 32-byte key fail-closed validation", () => {
  assert.equal(UPSTREAM_VERIFIED_HEADER, "X-VeilBreak-Verified");
  assert.strictEqual(root.UPSTREAM_VERIFIED_HEADER, mwMod.UPSTREAM_VERIFIED_HEADER);
  assert.strictEqual(root.signUpstreamVerifiedHeader, mwMod.signUpstreamVerifiedHeader);
  assert.strictEqual(root.verifyUpstreamVerifiedHeader, mwMod.verifyUpstreamVerifiedHeader);

  const shortKeys = [
    "",
    "short",
    "a".repeat(31),
    "é".repeat(15) + "a", // 31 UTF-8 bytes
    Buffer.alloc(31, 0x61),
    new Uint8Array(31).fill(0x61),
    null,
    undefined,
    12345,
    {},
  ];

  for (const badKey of shortKeys) {
    assert.throws(
      () => signUpstreamVerifiedHeader(badKey, "GET", "/api/secret", 1_700_000_000),
      /upstreamSignKey/,
      `signUpstreamVerifiedHeader must reject invalid/short key: ${String(badKey)}`
    );
    assert.throws(
      () => verifyUpstreamVerifiedHeader(badKey, `v1.1700000000.${"a".repeat(64)}`, "GET", "/api/secret", { nowSec: 1_700_000_000 }),
      /upstreamSignKey/,
      `verifyUpstreamVerifiedHeader must reject invalid/short key: ${String(badKey)}`
    );
  }

  for (const badServerKey of ["", "short", "a".repeat(31), "é".repeat(15) + "a", Buffer.alloc(31), 42]) {
    assert.throws(
      () => createVeilBreakServer({ target: "http://127.0.0.1:3000", upstreamSignKey: badServerKey }),
      /upstreamSignKey/,
      `createVeilBreakServer must fail-closed on short/invalid upstreamSignKey`
    );
  }

  // Exact 32-byte keys (ASCII string, multi-byte UTF-8 string, Buffer, Uint8Array) must succeed
  const exactKeys = [
    "k".repeat(32),
    "é".repeat(16), // 16 chars * 2 UTF-8 bytes = 32 bytes
    Buffer.alloc(32, 0x7a),
    new Uint8Array(32).fill(0x55),
  ];
  for (const okKey of exactKeys) {
    const signed = signUpstreamVerifiedHeader(okKey, "GET", "/api/ok", 1_700_000_000);
    const verified = verifyUpstreamVerifiedHeader(okKey, signed, "GET", "/api/ok", { nowSec: 1_700_000_000 });
    assert.deepEqual(verified, { ok: true, ts: 1_700_000_000 });
  }
});

test("E19.2: VB_VERIFIED_V1 wire spec, roundtrip, tamper rejection, clock skew & malformed headers", () => {
  const ts = 1_700_000_123;
  const hdr = signUpstreamVerifiedHeader(VALID_KEY, "post", "/api/v1/orders?limit=10&offset=20", ts);

  // Exact independent wire-contract check: HMAC-SHA256(key, "VB_VERIFIED_V1|" + ts + "|" + METHOD + "|" + pathOnly)
  const expectedMac = crypto
    .createHmac("sha256", Buffer.from(VALID_KEY, "utf8"))
    .update(Buffer.from(`VB_VERIFIED_V1|${ts}|POST|/api/v1/orders`, "utf8"))
    .digest("hex");
  assert.equal(hdr, `v1.${ts}.${expectedMac}`);
  assert.match(hdr, /^v1\.\d+\.[0-9a-f]{64}$/);

  // Roundtrip (ignoring query string differences & method casing)
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "POST", "/api/v1/orders", { nowSec: ts }),
    { ok: true, ts }
  );
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "post", "/api/v1/orders?other=1", { nowSec: ts }),
    { ok: true, ts }
  );

  // Default method ("GET") and default path ("/")
  const defaultHdr = signUpstreamVerifiedHeader(VALID_KEY, "", "?onlyQuery=1", ts);
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, defaultHdr, undefined, "", { nowSec: ts }),
    { ok: true, ts }
  );

  // Wrong key, tampered path, tampered method, flipped MAC bit
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(ALT_KEY, hdr, "POST", "/api/v1/orders", { nowSec: ts }),
    { ok: false, reason: "MAC_MISMATCH" }
  );
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "POST", "/api/v1/orders/admin", { nowSec: ts }),
    { ok: false, reason: "MAC_MISMATCH" }
  );
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "GET", "/api/v1/orders", { nowSec: ts }),
    { ok: false, reason: "MAC_MISMATCH" }
  );
  const lastChar = hdr.slice(-1) === "a" ? "b" : "a";
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, hdr.slice(0, -1) + lastChar, "POST", "/api/v1/orders", { nowSec: ts }),
    { ok: false, reason: "MAC_MISMATCH" }
  );

  // Skew boundaries: exact +-30s allowed, +-31s rejected
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "POST", "/api/v1/orders", { nowSec: ts + 30 }),
    { ok: true, ts }
  );
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "POST", "/api/v1/orders", { nowSec: ts - 30 }),
    { ok: true, ts }
  );
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "POST", "/api/v1/orders", { nowSec: ts + 31 }),
    { ok: false, reason: "TIMESTAMP_EXPIRED", ts }
  );
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "POST", "/api/v1/orders", { nowSec: ts - 31 }),
    { ok: false, reason: "TIMESTAMP_FUTURE", ts }
  );

  // Custom maxSkewSec
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "POST", "/api/v1/orders", { nowSec: ts + 5, maxSkewSec: 5 }),
    { ok: true, ts }
  );
  assert.deepEqual(
    verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "POST", "/api/v1/orders", { nowSec: ts + 6, maxSkewSec: 5 }),
    { ok: false, reason: "TIMESTAMP_EXPIRED", ts }
  );

  // Missing header
  for (const missing of [undefined, null, ""]) {
    assert.deepEqual(
      verifyUpstreamVerifiedHeader(VALID_KEY, missing, "POST", "/api/v1/orders", { nowSec: ts }),
      { ok: false, reason: "MISSING_HEADER" }
    );
  }

  // Malformed headers (strict v1.<digits>.<64-lower-hex>)
  const malformedList = [
    `v2.${ts}.${expectedMac}`,
    `v1.${ts}.${expectedMac.toUpperCase()}`,
    `v1.${ts}.${expectedMac.slice(0, 63)}`,
    `v1.${ts}.${expectedMac}0`,
    `v1.0${ts}.${expectedMac}`,
    `v1.-${ts}.${expectedMac}`,
    `v1.abc.${expectedMac}`,
    `v1.${ts}.${expectedMac}.extra`,
    ` ${hdr}`,
    `${hdr}\n`,
    `v1.9999999999999999.${expectedMac}`, // > MAX_SAFE_INTEGER
    [hdr, hdr],
    12345,
    {},
  ];
  for (const bad of malformedList) {
    assert.deepEqual(
      verifyUpstreamVerifiedHeader(VALID_KEY, bad, "POST", "/api/v1/orders", { nowSec: ts }),
      { ok: false, reason: "MALFORMED_HEADER" },
      `Expected MALFORMED_HEADER for ${JSON.stringify(bad)}`
    );
  }

  // Invalid numeric timing options fail closed
  assert.throws(() => signUpstreamVerifiedHeader(VALID_KEY, "GET", "/", -1), /nowSec/);
  assert.throws(() => signUpstreamVerifiedHeader(VALID_KEY, "GET", "/", Number.NaN), /nowSec/);
  assert.throws(() => verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "POST", "/api/v1/orders", { nowSec: -5 }), /nowSec/);
  assert.throws(() => verifyUpstreamVerifiedHeader(VALID_KEY, hdr, "POST", "/api/v1/orders", { nowSec: ts, maxSkewSec: -1 }), /maxSkewSec/);
});

test("E19.3: Live protect proxy strips forged headers and signs ONLY verified requests matching VB_VERIFIED_V1", async () => {
  const upstream = createRecordingUpstream();
  const upPort = await upstream.listen();
  const mutableKeyBuf = Buffer.from(VALID_KEY, "utf8");
  const gate = createVeilBreakServer({
    target: `http://127.0.0.1:${upPort}`,
    mode: "strict",
    protectedPaths: ["/api"],
    upstreamSignKey: mutableKeyBuf,
  });
  // Mutating caller's Buffer after init must NOT affect server signing key
  mutableKeyBuf.fill(0);
  const baseUrl = await gate.listen(0, "127.0.0.1");

  try {
    const forgedValue = `v1.1700000000.${"f".repeat(64)}`;

    // 1) Verified GET /api/secret?foo=1&bar=2 WITH client-forged X-VeilBreak-Verified:
    //    client header MUST be replaced with a single fresh HMAC matching VB_VERIFIED_V1|ts|GET|/api/secret
    const getHeaders = await mintAndAttest(baseUrl, {
      method: "GET",
      path: "/api/secret",
      headers: { "X-VeilBreak-Verified": forgedValue },
    });
    const getRes = await fetch(`${baseUrl}/api/secret?foo=1&bar=2`, { headers: getHeaders });
    assert.equal(getRes.status, 200);
    assert.equal(upstream.seen.length, 1);
    const req1 = upstream.seen[0];
    assert.equal(req1.method, "GET");
    assert.equal(req1.url, "/api/secret?foo=1&bar=2");
    assert.equal(countRawHeader(req1.rawHeaders, "x-veilbreak-verified"), 1, "Must forward exactly one X-VeilBreak-Verified header");
    const signed1 = req1.headers["x-veilbreak-verified"];
    assert.notEqual(signed1, forgedValue, "Forged client header must never reach upstream");
    const ver1 = verifyUpstreamVerifiedHeader(VALID_KEY, signed1, req1.method, req1.url);
    assert.equal(ver1.ok, true, `Upstream signature must verify: ${JSON.stringify(ver1)}`);
    const manualMac1 = crypto
      .createHmac("sha256", Buffer.from(VALID_KEY, "utf8"))
      .update(Buffer.from(`VB_VERIFIED_V1|${ver1.ts}|GET|/api/secret`, "utf8"))
      .digest("hex");
    assert.equal(signed1, `v1.${ver1.ts}.${manualMac1}`);

    // 2) Verified POST /api/submit?mode=fast
    const postHeaders = await mintAndAttest(baseUrl, {
      method: "POST",
      path: "/api/submit",
      headers: { "Content-Type": "application/json", "X-VeilBreak-Verified": forgedValue },
    });
    const postRes = await fetch(`${baseUrl}/api/submit?mode=fast`, {
      method: "POST",
      headers: postHeaders,
      body: JSON.stringify({ hello: "world" }),
    });
    assert.equal(postRes.status, 200);
    assert.equal(upstream.seen.length, 2);
    const req2 = upstream.seen[1];
    assert.equal(req2.method, "POST");
    assert.equal(req2.url, "/api/submit?mode=fast");
    const ver2 = verifyUpstreamVerifiedHeader(VALID_KEY, req2.headers["x-veilbreak-verified"], req2.method, req2.url);
    assert.equal(ver2.ok, true);

    // 3) Unprotected path (/public) with forged X-VeilBreak-Verified -> stripped and NOT signed!
    const pubRes = await fetch(`${baseUrl}/public`, {
      headers: makeBrowserHeaders({ "X-VeilBreak-Verified": forgedValue }),
    });
    assert.equal(pubRes.status, 200);
    assert.equal(upstream.seen.length, 3);
    assert.equal(upstream.seen[2].headers["x-veilbreak-verified"], undefined, "Unprotected route must strip forged header and not sign");
    assert.equal(countRawHeader(upstream.seen[2].rawHeaders, "x-veilbreak-verified"), 0);

    // 4) Unattested protected route with forged X-VeilBreak-Verified -> blocked (403), never reaches upstream
    const unauthRes = await fetch(`${baseUrl}/api/secret`, {
      headers: makeBrowserHeaders({ "X-VeilBreak-Verified": forgedValue }),
    });
    assert.equal(unauthRes.status, 403);
    assert.equal(upstream.seen.length, 3);

    // 5) CORS preflight OPTIONS /api/secret with forged X-VeilBreak-Verified -> stripped and NOT signed!
    const preRes = await fetch(`${baseUrl}/api/secret`, {
      method: "OPTIONS",
      headers: makeBrowserHeaders({
        Origin: "https://partner.example",
        "Access-Control-Request-Method": "POST",
        "Sec-Fetch-Site": "cross-site",
        "Sec-Fetch-Mode": "cors",
        "X-VeilBreak-Verified": forgedValue,
      }),
    });
    assert.equal(preRes.status, 200);
    assert.equal(upstream.seen.length, 4);
    assert.equal(upstream.seen[3].headers["x-veilbreak-verified"], undefined, "CORS preflight bypass must not carry X-VeilBreak-Verified");
  } finally {
    await gate.close();
    await gate.close();
    await upstream.close();
  }
});

test("E19.4: Wildcard bootstrap/static probes, monitor mode, unsigned server & target base-path signing", async () => {
  const upstream = createRecordingUpstream();
  const upPort = await upstream.listen();
  const forgedValue = `v1.1700000000.${"e".repeat(64)}`;

  try {
  // A) Wildcard protectedPaths: ["*"] HTML bootstrap & static subresource probes MUST NOT carry X-VeilBreak-Verified
  const starGate = createVeilBreakServer({
    target: `http://127.0.0.1:${upPort}`,
    mode: "strict",
    protectedPaths: ["*"],
    upstreamSignKey: VALID_KEY,
  });
  const starUrl = await starGate.listen(0, "127.0.0.1");
  const starPort = starGate.server.address().port;
  const rawGet = (reqPath, headers) =>
    new Promise((resolve, reject) => {
      const req = http.request(
        { host: "127.0.0.1", port: starPort, method: "GET", path: reqPath, headers },
        (r) => {
          r.resume();
          r.on("end", () => resolve({ status: r.statusCode, headers: r.headers }));
        }
      );
      req.on("error", reject);
      req.end();
    });
  try {
    const htmlRes = await rawGet("/", {
      "User-Agent": CHROME_UA,
      Accept: "text/html,application/xhtml+xml",
      "Accept-Language": "en-US,en;q=0.9",
      "Sec-Fetch-Site": "none",
      "Sec-Fetch-Mode": "navigate",
      "Sec-Fetch-Dest": "document",
      "X-VeilBreak-Verified": forgedValue,
    });
    assert.equal(htmlRes.status, 200);
    assert.equal(upstream.seen[0].headers["x-veilbreak-verified"], undefined, "HTML bootstrap probe must not be signed or forward spoofed header");

    const jsRes = await rawGet("/app.js", {
      "User-Agent": CHROME_UA,
      Accept: "*/*",
      "Accept-Language": "en-US,en;q=0.9",
      "Sec-Fetch-Site": "same-origin",
      "Sec-Fetch-Mode": "no-cors",
      "Sec-Fetch-Dest": "script",
      "X-VeilBreak-Verified": forgedValue,
    });
    assert.equal(jsRes.status, 200);
    assert.equal(upstream.seen[1].headers["x-veilbreak-verified"], undefined, "Static subresource probe must not be signed or forward spoofed header");
    void starUrl;
  } finally {
    await starGate.close();
  }

  // B) Monitor mode MUST strip forged header and NEVER sign unverified requests
  const monGate = createVeilBreakServer({
    target: `http://127.0.0.1:${upPort}`,
    mode: "monitor",
    protectedPaths: ["/api"],
    upstreamSignKey: VALID_KEY,
  });
  const monUrl = await monGate.listen(0, "127.0.0.1");
  try {
    const monRes = await fetch(`${monUrl}/api/secret`, {
      headers: makeBrowserHeaders({ "X-VeilBreak-Verified": forgedValue }),
    });
    assert.equal(monRes.status, 200);
    const monSeen = upstream.seen[upstream.seen.length - 1];
    assert.equal(monSeen.headers["x-veilbreak-verified"], undefined, "Monitor mode must not sign or forward spoofed header");
  } finally {
    await monGate.close();
  }

  // C) Proxy without upstreamSignKey MUST still unconditionally strip forged X-VeilBreak-Verified (any casing)
  const unsignedGate = createVeilBreakServer({
    target: `http://127.0.0.1:${upPort}`,
    mode: "strict",
    protectedPaths: ["/api"],
  });
  const unsignedUrl = await unsignedGate.listen(0, "127.0.0.1");
  try {
    const hdrs = await mintAndAttest(unsignedUrl, {
      method: "GET",
      path: "/api/secret",
      headers: { "X-VEILBREAK-VERIFIED": forgedValue },
    });
    const r = await fetch(`${unsignedUrl}/api/secret`, { headers: hdrs });
    assert.equal(r.status, 200);
    const last = upstream.seen[upstream.seen.length - 1];
    assert.equal(last.headers["x-veilbreak-verified"], undefined, "Unsigned proxy must still strip forged X-VeilBreak-Verified");
    assert.equal(countRawHeader(last.rawHeaders, "x-veilbreak-verified"), 0);
  } finally {
    await unsignedGate.close();
  }

  // D) Target URL with base path (/v2) signs the exact forwarded path (/v2/api/secret) received by upstream
  const baseGate = createVeilBreakServer({
    target: `http://127.0.0.1:${upPort}/v2`,
    mode: "strict",
    protectedPaths: ["/api"],
    upstreamSignKey: VALID_KEY,
  });
  const baseGateUrl = await baseGate.listen(0, "127.0.0.1");
  try {
    const hdrs = await mintAndAttest(baseGateUrl, {
      method: "GET",
      path: "/api/secret",
    });
    const r = await fetch(`${baseGateUrl}/api/secret?k=1`, { headers: hdrs });
    assert.equal(r.status, 200);
    const last = upstream.seen[upstream.seen.length - 1];
    assert.equal(last.url, "/v2/api/secret?k=1");
    const ver = verifyUpstreamVerifiedHeader(VALID_KEY, last.headers["x-veilbreak-verified"], last.method, last.url);
    assert.equal(ver.ok, true, "Base-path target must sign the exact forwarded upstream path");
  } finally {
    await baseGate.close();
  }
  } finally {
    await upstream.close();
  }
});

test("E19.5: CLI --help, --upstream-sign-key validation, VEILBREAK_UPSTREAM_SIGN_KEY fallback & precedence", async () => {
  const helpOut = execFileSync(process.execPath, [BIN_PATH, "--help"], { encoding: "utf8" });
  assert.ok(helpOut.includes("--upstream-sign-key"), "--help must document --upstream-sign-key");
  assert.ok(helpOut.includes("VEILBREAK_UPSTREAM_SIGN_KEY"), "--help must document VEILBREAK_UPSTREAM_SIGN_KEY");

  // Short CLI flag rejected fail-closed
  assert.throws(
    () =>
      execFileSync(process.execPath, [BIN_PATH, "protect", "--target", "http://127.0.0.1:3000", "--upstream-sign-key", "too-short"], {
        encoding: "utf8",
        stdio: "pipe",
      }),
    (err) => err.status !== 0 && /at least 32 UTF-8 bytes/.test(String(err.stderr || ""))
  );

  // Short env fallback rejected fail-closed
  assert.throws(
    () =>
      execFileSync(process.execPath, [BIN_PATH, "protect", "--target", "http://127.0.0.1:3000"], {
        encoding: "utf8",
        stdio: "pipe",
        env: { ...process.env, VEILBREAK_UPSTREAM_SIGN_KEY: "too-short-env" },
      }),
    (err) => err.status !== 0 && /at least 32 UTF-8 bytes/.test(String(err.stderr || ""))
  );

  // Live CLI protect with VEILBREAK_UPSTREAM_SIGN_KEY env fallback
  const upstream = createRecordingUpstream();
  const upPort = await upstream.listen();
  let procEnv = null;
  let procFlag = null;
  try {
    procEnv = await startCliProtect(
      ["--target", `http://127.0.0.1:${upPort}`, "--port", "0", "--mode", "strict", "--paths", "/api"],
      { VEILBREAK_UPSTREAM_SIGN_KEY: VALID_KEY }
    );
    const hdrs1 = await mintAndAttest(procEnv.url, {
      method: "GET",
      path: "/api/env-check",
      headers: { "X-VeilBreak-Verified": `v1.1700000000.${"0".repeat(64)}` },
    });
    const res1 = await fetch(`${procEnv.url}/api/env-check?x=1`, { headers: hdrs1 });
    assert.equal(res1.status, 200);
    const seen1 = upstream.seen[0];
    const ver1 = verifyUpstreamVerifiedHeader(VALID_KEY, seen1.headers["x-veilbreak-verified"], seen1.method, seen1.url);
    assert.equal(ver1.ok, true, "CLI protect must sign using VEILBREAK_UPSTREAM_SIGN_KEY env fallback");
    await stopChild(procEnv.child);
    procEnv = null;

    // CLI --upstream-sign-key takes precedence over VEILBREAK_UPSTREAM_SIGN_KEY
    procFlag = await startCliProtect(
      [
        "--target",
        `http://127.0.0.1:${upPort}`,
        "--port",
        "0",
        "--mode",
        "strict",
        "--paths",
        "/api",
        "--upstream-sign-key",
        ALT_KEY,
      ],
      { VEILBREAK_UPSTREAM_SIGN_KEY: VALID_KEY }
    );
    const hdrs2 = await mintAndAttest(procFlag.url, { method: "GET", path: "/api/flag-check" });
    const res2 = await fetch(`${procFlag.url}/api/flag-check`, { headers: hdrs2 });
    assert.equal(res2.status, 200);
    const seen2 = upstream.seen[1];
    assert.equal(
      verifyUpstreamVerifiedHeader(ALT_KEY, seen2.headers["x-veilbreak-verified"], seen2.method, seen2.url).ok,
      true,
      "--upstream-sign-key must override VEILBREAK_UPSTREAM_SIGN_KEY"
    );
    assert.equal(
      verifyUpstreamVerifiedHeader(VALID_KEY, seen2.headers["x-veilbreak-verified"], seen2.method, seen2.url).ok,
      false
    );
  } finally {
    if (procEnv) await stopChild(procEnv.child);
    if (procFlag) await stopChild(procFlag.child);
    await upstream.close();
  }
});

test("E19.6: closed signing server refuses listen() after key zeroization & --upstream-sign-key overrides invalid env", async () => {
  const proxy = createVeilBreakServer({
    target: "http://127.0.0.1:9",
    mode: "strict",
    protectedPaths: ["/api"],
    upstreamSignKey: VALID_KEY,
  });
  await proxy.listen(0, "127.0.0.1");
  await proxy.close();
  await assert.rejects(
    () => proxy.listen(0, "127.0.0.1"),
    /zeroized/i,
    "Reopening a closed signing server must fail closed instead of silently disabling upstream signing"
  );

  // Valid --upstream-sign-key overrides an invalid (too-short) VEILBREAK_UPSTREAM_SIGN_KEY
  const upstream = createRecordingUpstream();
  const upPort = await upstream.listen();
  let procOverride = null;
  try {
    procOverride = await startCliProtect(
      [
        "--target",
        `http://127.0.0.1:${upPort}`,
        "--port",
        "0",
        "--mode",
        "strict",
        "--paths",
        "/api",
        "--upstream-sign-key",
        VALID_KEY,
      ],
      { VEILBREAK_UPSTREAM_SIGN_KEY: "too-short" }
    );
    const hdrs = await mintAndAttest(procOverride.url, { method: "GET", path: "/api/override-ok" });
    const res = await fetch(`${procOverride.url}/api/override-ok`, { headers: hdrs });
    assert.equal(res.status, 200);
    assert.equal(
      verifyUpstreamVerifiedHeader(VALID_KEY, upstream.seen[0].headers["x-veilbreak-verified"], "GET", "/api/override-ok").ok,
      true
    );
  } finally {
    if (procOverride) await stopChild(procOverride.child);
    await upstream.close();
  }
});
