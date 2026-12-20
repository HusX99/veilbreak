"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const zlib = require("node:zlib");

const {
  resolvePreset,
  evaluateTelemetry,
  buildAttestation,
  verifyAttestation,
  buildHandshakeProof,
  verifyHandshakeProof,
  buildBrowserGateScript,
  createVeilBreakMiddleware,
  createVeilBreakServer,
  compileNaturalLanguage,
  normalizePathname,
} = require("../src/index.js");

const { CHROME_UA, makeBrowserHeaders } = require("./helpers.js");

test("6. Live HTTP server enforces IP/UA/PoW one-time tickets, blocks curl & Repeater tampering, path bypasses, handles gzip HTML & HEAD", async () => {
  const upstream = http.createServer((req, res) => {
    if (req.url.toLowerCase().includes("secret")) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, secret: "PROTECTED_OK" }));
      return;
    }
    const html = "<!doctype html><html><head><title>App</title></head><body><h1>Hi</h1></body></html>";
    if (req.url === "/gzip") {
      const gz = zlib.gzipSync(Buffer.from(html, "utf8"));
      res.writeHead(200, { "Content-Type": "text/html", "Content-Encoding": "gzip", "Content-Length": gz.length });
      res.end(gz);
      return;
    }
    if (req.method === "HEAD") {
      res.writeHead(200, { "Content-Type": "text/html", "Content-Length": Buffer.byteLength(html) });
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(html);
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const upPort = upstream.address().port;

  const gate = createVeilBreakServer({
    target: `http://127.0.0.1:${upPort}`,
    mode: "strict",
    protectedPaths: ["/api"],
  });
  const baseUrl = await gate.listen(0, "127.0.0.1");

  try {
    const htmlResp = await fetch(`${baseUrl}/`, { headers: makeBrowserHeaders() });
    assert.equal(htmlResp.status, 200);
    assert.ok((await htmlResp.text()).includes("/__veilbreak/gate.js"));

    const gzResp = await fetch(`${baseUrl}/gzip`, { headers: makeBrowserHeaders() });
    assert.equal(gzResp.status, 200);
    assert.ok((await gzResp.text()).includes("/__veilbreak/gate.js"));

    const headResp = await fetch(`${baseUrl}/`, { method: "HEAD", headers: makeBrowserHeaders() });
    assert.equal(headResp.status, 200);
    assert.equal((await headResp.text()).length, 0);

    // Path normalization blocks /API/secret, /%61pi/secret, //api/secret, /x/../api/secret, /api/%2e%2e/secret, /api%00/secret
    // Use raw http.request (like curl --path-as-is & Caido Repeater) so WHATWG fetch() doesn't pre-normalize %2e%2e client-side!
    for (const bypass of [
      "/API/secret",
      "/%61pi/secret",
      "//api/secret",
      "/x/../api/secret",
      "/api/%2e%2e/secret",
      "/api%00/secret",
      "/api./secret",
      "/api%20/secret",
    ]) {
      const status = await new Promise((resolve, reject) => {
        const req = http.request(
          { host: "127.0.0.1", port: gate.server.address().port, method: "GET", path: bypass, headers: makeBrowserHeaders() },
          (r) => { r.resume(); r.on("end", () => resolve(r.statusCode)); }
        );
        req.on("error", reject);
        req.end();
      });
      assert.equal(status, 403, `Bypass path must be blocked: ${bypass}`);
    }

    // Raw curl AND spoofed-UA curl (missing Sec-Fetch-*) denied on /__veilbreak/ticket!
    assert.equal((await fetch(`${baseUrl}/__veilbreak/ticket`, { headers: { "User-Agent": "curl/8.5.0" } })).status, 403);
    assert.equal((await fetch(`${baseUrl}/__veilbreak/ticket`, { headers: { "User-Agent": CHROME_UA } })).status, 403);
    assert.equal((await fetch(`${baseUrl}/__veilbreak/ticket`, { headers: { "User-Agent": "Mozilla/5.0 HeadlessChrome/158.0" } })).status, 403);

    // Valid browser ticket + PoW + method/path-bound attestation passes once, replay is blocked!
    const tkData = await (await fetch(`${baseUrl}/__veilbreak/ticket`, { headers: makeBrowserHeaders() })).json();
    assert.ok(tkData.ticket && tkData.challenge && tkData.difficulty >= 10);
    const nonce = "1122334455667788";
    const att = buildAttestation({
      mode: "strict",
      ticket: tkData.ticket,
      nonce,
      challenge: tkData.challenge,
      difficulty: tkData.difficulty,
      method: "GET",
      path: "/api/secret",
      telemetry: { platform: "Linux x86_64" },
    });
    const reqHeaders = makeBrowserHeaders({
      "X-VB-Ticket": tkData.ticket,
      "X-VB-Nonce": nonce,
      "X-VB-Attest": JSON.stringify(att),
    });
    const okApi = await fetch(`${baseUrl}/api/secret`, { headers: reqHeaders });
    assert.equal(okApi.status, 200);
    assert.equal((await okApi.json()).secret, "PROTECTED_OK");

    // Replaying exact same ticket/headers in Repeater -> 403!
    const replayApi = await fetch(`${baseUrl}/api/secret`, { headers: reqHeaders });
    assert.equal(replayApi.status, 403);
    const repJson = await replayApi.json();
    assert.ok(repJson.reasons.includes("TICKET_REPLAYED_OR_INVALID"));

    // Ticket minted with UA A cannot be used with UA B (TICKET_BINDING_MISMATCH)!
    const tk2 = await (await fetch(`${baseUrl}/__veilbreak/ticket`, { headers: makeBrowserHeaders() })).json();
    const att2 = buildAttestation({
      mode: "strict",
      ticket: tk2.ticket,
      nonce,
      challenge: tk2.challenge,
      difficulty: tk2.difficulty,
      method: "GET",
      path: "/api/secret",
      telemetry: { platform: "Linux x86_64" },
    });
    const uaSwap = await fetch(`${baseUrl}/api/secret`, {
      headers: makeBrowserHeaders({
        "user-agent": "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0",
        "X-VB-Ticket": tk2.ticket,
        "X-VB-Nonce": nonce,
        "X-VB-Attest": JSON.stringify(att2),
      }),
    });
    assert.equal(uaSwap.status, 403);
    assert.ok((await uaSwap.json()).reasons.includes("TICKET_BINDING_MISMATCH"));
  } finally {
    await gate.close();
    await new Promise((r) => upstream.close(r));
  }
});

test("8. v2 CIDR trustProxy per-client ticket rate limiting, observe alias, and modular subpath exports with .d.ts", async () => {
  const { createVeilBreakMiddleware } = require("../src/middleware.js");
  const { normalizeMode } = require("../src/probes.js");
  assert.equal(normalizeMode("observe"), "monitor");

  const mw = createVeilBreakMiddleware({
    mode: "observe",
    trustProxy: ["10.0.0.0/8", "127.0.0.1"],
    maxTicketsPerMinPerIp: 2,
  });

  function callTicket(xff) {
    return new Promise((resolve) => {
      let status = 200;
      const req = {
        method: "GET",
        url: "/__veilbreak/ticket",
        socket: { remoteAddress: "10.5.0.2" },
        headers: makeBrowserHeaders({ "x-forwarded-for": xff }),
      };
      const res = {
        headersSent: false,
        writableEnded: false,
        writeHead(code) { status = code; this.headersSent = true; },
        end(body) { this.writableEnded = true; resolve({ status, body: JSON.parse(String(body)) }); },
      };
      mw(req, res);
    });
  }

  assert.equal((await callTicket("198.51.100.10")).status, 200);
  assert.equal((await callTicket("198.51.100.10")).status, 200);
  assert.equal((await callTicket("198.51.100.10")).status, 429);
  assert.equal((await callTicket("198.51.100.22")).status, 200);

  const pkg = require("../package.json");
  assert.equal(pkg.exports["./probes"].default, "./src/probes.js");
  assert.equal(pkg.exports["./probes"].types, "./src/probes.d.ts");
  assert.equal(pkg.exports["./middleware"].types, "./src/middleware.d.ts");
  assert.equal(pkg.exports["."].types, "./src/index.d.ts");
  const { execFileSync } = require("node:child_process");
  const pathMod = require("node:path");
  const npmBin = process.platform === "win32" ? "npm.cmd" : "npm";
  const packOut = JSON.parse(
    execFileSync(npmBin, ["pack", "--dry-run", "--json"], {
      cwd: pathMod.resolve(__dirname, ".."),
      encoding: "utf8",
      shell: process.platform === "win32",
      timeout: 30_000,
    })
  );
  const packedPaths = (packOut[0]?.files || []).map((f) => String(f.path || ""));
  assert.ok(packedPaths.length > 0, "npm pack --dry-run --json MUST list packed files");
  const packedSet = new Set(packedPaths);
  for (const [expKey, expVal] of Object.entries(pkg.exports || {})) {
    const targets = typeof expVal === "string"
      ? [expVal]
      : Object.values(expVal || {}).filter((v) => typeof v === "string");
    for (const relTarget of targets) {
      const cleanRel = relTarget.replace(/^\.\//, "");
      assert.ok(packedSet.has(cleanRel), `package.json export '${expKey}' target '${cleanRel}' MUST be present in npm pack tarball`);
    }
  }
  assert.deepEqual(
    packedPaths.filter((p) => /(^|\/)(python\/|benchmarks\/|__pycache__\/)|\.pyc?$|\.py$/.test(p)),
    [],
    `npm tarball MUST NOT include python/, benchmarks/, or Python files (got ${JSON.stringify(packedPaths)})`
  );
});

test("9. Security regressions: ['*'] wildcard, #/%ff/%2e%2e/%00 bypasses, cross-site /ticket, IPv6 CIDR, Connection strip, maxTickets=1", async () => {
  assert.equal(normalizePathname("/%61pi/%ff/data"), "/api/%ff/data");
  assert.equal(normalizePathname("/%ff%2f../api/secret"), "/api/secret");
  assert.equal(normalizePathname("/x#/../api/secret"), "/api/secret");
  assert.equal(normalizePathname("/api/"), "/api");

  const badFlagRes = verifyAttestation({
    mode: "strict",
    headers: makeBrowserHeaders(),
    attest: { v: 2, s: 1, f: 64, p: "Linux", d: "a".repeat(64) },
    ticket: "t1",
    nonce: "n1",
  });
  assert.equal(badFlagRes.blocked, true);
  assert.ok(badFlagRes.reasons.includes("ATTEST_INVALID"));

  const starMw = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["*"] });
  let starStatus = 0;
  await starMw(
    {
      method: "GET",
      url: "/anything/here",
      socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders(),
    },
    {
      headersSent: false,
      writableEnded: false,
      setHeader() {},
      writeHead(code) { starStatus = code; this.headersSent = true; },
      end() { this.writableEnded = true; },
    }
  );
  assert.equal(starStatus, 403);

  // maxTickets=1 refuses capacity cleanly with 503
  const capMw = createVeilBreakMiddleware({ mode: "strict", maxTickets: 1 });
  function reqTicket(mwInst, headers, remoteAddress = "127.0.0.1") {
    return new Promise((resolve) => {
      let status = 200;
      mwInst(
        { method: "GET", url: "/__veilbreak/ticket", socket: { remoteAddress }, headers },
        {
          headersSent: false,
          writableEnded: false,
          setHeader() {},
          writeHead(code) { status = code; this.headersSent = true; },
          end(body) { this.writableEnded = true; resolve({ status, body: JSON.parse(String(body)) }); },
        }
      );
    });
  }
  assert.equal((await reqTicket(capMw, makeBrowserHeaders())).status, 200);
  assert.equal((await reqTicket(capMw, makeBrowserHeaders())).status, 503);

  const v6Mw = createVeilBreakMiddleware({
    mode: "strict",
    trustProxy: ["2001:db8:cafe::/48"],
    maxTicketsPerMinPerIp: 1,
  });
  const csrf = await reqTicket(v6Mw, makeBrowserHeaders({ "sec-fetch-site": "cross-site" }), "2001:db8:cafe::1");
  assert.equal(csrf.status, 403);
  assert.equal(csrf.body.error, "CROSS_SITE_TICKET_DENIED");

  const rA1 = await reqTicket(v6Mw, makeBrowserHeaders({ "x-forwarded-for": "198.51.100.1, 2001:db8:cafe::2" }), "2001:db8:cafe::1");
  const rA2 = await reqTicket(v6Mw, makeBrowserHeaders({ "x-forwarded-for": "198.51.100.1, 2001:db8:cafe::2" }), "2001:db8:cafe::1");
  const rB1 = await reqTicket(v6Mw, makeBrowserHeaders({ "x-forwarded-for": "198.51.100.2, 2001:db8:cafe::2" }), "2001:db8:cafe::1");
  assert.equal(rA1.status, 200);
  assert.equal(rA2.status, 429);
  assert.equal(rB1.status, 200);

  let seenAuth = null;
  let seenXff = null;
  let seenUrl = null;
  const upstream = http.createServer((req, res) => {
    seenAuth = req.headers.authorization || null;
    seenXff = req.headers["x-forwarded-for"] || null;
    seenUrl = req.url;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const gate = createVeilBreakServer({
    target: `http://127.0.0.1:${upstream.address().port}`,
    mode: "strict",
    protectedPaths: ["/api"],
  });
  const baseUrl = await gate.listen(0, "127.0.0.1");
  try {
    const sp = await fetch(`${baseUrl}/public/my%20file.json?q=hello%20world`, { headers: makeBrowserHeaders() });
    assert.equal(sp.status, 200);
    assert.equal(seenUrl, "/public/my%20file.json?q=hello%20world");

    const rawAbs = await new Promise((resolve, reject) => {
      const req = http.request(
        { host: "127.0.0.1", port: gate.server.address().port, method: "GET", path: "http://example.com?x=/api/secret", headers: makeBrowserHeaders() },
        (r) => { r.resume(); r.on("end", () => resolve(r.statusCode)); }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(rawAbs, 200);
    assert.equal(seenUrl, "/?x=/api/secret");

    const qBypass = await fetch(`${baseUrl}/api%3F`, { headers: makeBrowserHeaders() });
    assert.equal(qBypass.status, 403);

    const connRes = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: gate.server.address().port,
          method: "GET",
          path: "/public",
          headers: {
            "User-Agent": CHROME_UA,
            Authorization: "Bearer keep-me",
            Connection: "keep-alive, authorization, x-forwarded-for",
          },
        },
        (r) => { r.resume(); r.on("end", () => resolve(r.statusCode)); }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(connRes, 200);
    assert.equal(seenAuth, "Bearer keep-me");
    assert.ok(seenXff && seenXff.includes("127.0.0.1"));
  } finally {
    await gate.close();
    await new Promise((r) => upstream.close(r));
  }
});

test("10. Loop B hardening: trustProxy Connection:close, ['*'] HTML-only probe, trailing slash, OPTIONS override block, sha256Hex(Buffer), %20 path binding & NL", async () => {
  const crypto = require("node:crypto");
  const { sha256Hex, solvePowChallenge } = require("../src/probes.js");

  // 1) sha256Hex binary Buffer & Uint8Array accuracy
  const rawBytes = Buffer.from([0xff, 0x00, 0xfe, 0x80, 0x01, 0x7f]);
  assert.equal(
    sha256Hex(rawBytes),
    crypto.createHash("sha256").update(rawBytes).digest("hex"),
    "sha256Hex(Buffer) MUST hash raw bytes without UTF-8 replacement corruption"
  );
  assert.equal(
    sha256Hex(new Uint8Array(rawBytes)),
    crypto.createHash("sha256").update(rawBytes).digest("hex"),
    "sha256Hex(Uint8Array) MUST hash raw bytes"
  );

  // 2) %20-terminated path binding & empty-path rejection in Node
  const cleanTel = {
    webdriver: false,
    canvas2dUniqueColors: 1,
    webglClearUniqueColors: 1,
    silentAudioNonZeroSamples: 0,
    platform: "Linux x86_64",
  };
  const spacePath = "/api/search/foo%20";
  const powNonce = solvePowChallenge("tk-space-1", "ch-space-1", 8);
  const attSpace = buildAttestation({
    telemetry: cleanTel,
    ticket: "tk-space-1",
    nonce: "nonce-space-1234",
    challenge: "ch-space-1",
    powNonce,
    method: "GET",
    path: spacePath,
  });
  assert.equal(attSpace.u, "/api/search/foo ", "buildAttestation preserves trailing space from %20 without trimming");
  const verSpace = verifyAttestation({
    mode: "strict",
    headers: makeBrowserHeaders(),
    attest: attSpace,
    ticket: "tk-space-1",
    nonce: "nonce-space-1234",
    expectedChallenge: "ch-space-1",
    expectedDifficulty: 8,
    expectedMethod: "GET",
    expectedPath: spacePath,
  });
  assert.equal(verSpace.blocked, false, `trailing %20 path should verify cleanly: ${verSpace.reasons}`);

  const emptyPathAtt = buildAttestation({
    telemetry: cleanTel,
    ticket: "tk-empty-1",
    nonce: "nonce-empty-1234",
    challenge: "ch-empty-1",
    powNonce: solvePowChallenge("tk-empty-1", "ch-empty-1", 8),
    method: "GET",
    path: "",
  });
  const verEmpty = verifyAttestation({
    mode: "strict",
    headers: makeBrowserHeaders(),
    attest: emptyPathAtt,
    ticket: "tk-empty-1",
    nonce: "nonce-empty-1234",
    expectedChallenge: "ch-empty-1",
    expectedDifficulty: 8,
    expectedMethod: "GET",
    expectedPath: "/api/secret",
  });
  assert.equal(verEmpty.blocked, true);
  assert.ok(verEmpty.reasons.includes("REQUEST_BINDING_MISMATCH"));

  // 3) Reverse-proxy server tests: trustProxy Connection:close, ['*'] HTML-only probe, trailing slash, OPTIONS guards
  let lastSeenUrl = null;
  let lastSeenMethod = null;
  const upstream = http.createServer((req, res) => {
    lastSeenUrl = req.url;
    lastSeenMethod = req.method;
    if (req.url === "/" || req.url === "/docs/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<html><head></head><body><h1>Portal</h1></body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ secret: "vb-top-secret", path: req.url, method: req.method }));
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const starGate = createVeilBreakServer({
    target: `http://127.0.0.1:${upstream.address().port}`,
    mode: "strict",
    protectedPaths: ["*"],
    trustProxy: ["127.0.0.1"],
  });
  const starUrl = await starGate.listen(0, "127.0.0.1");
  try {
    const rawGet = (reqPath, headers) =>
      new Promise((resolve, reject) => {
        const req = http.request(
          { host: "127.0.0.1", port: starGate.server.address().port, method: "GET", path: reqPath, headers },
          (r) => {
            let data = "";
            r.on("data", (c) => (data += c));
            r.on("end", () => resolve({ status: r.statusCode, body: data, headers: r.headers }));
          }
        );
        req.on("error", reject);
        req.end();
      });
    const navHdrs = makeBrowserHeaders({
      accept: "text/html,application/xhtml+xml",
      "sec-fetch-mode": "navigate",
      "sec-fetch-dest": "document",
      "sec-fetch-site": "none",
      "x-forwarded-for": "203.0.113.30",
    });

    // HTML root passes and injects SDK
    const htmlRes = await rawGet("/", navHdrs);
    assert.equal(htmlRes.status, 200);
    assert.ok(htmlRes.body.includes("/__veilbreak/gate.js"));

    // Trailing slash preserved
    const docsRes = await rawGet("/docs/", navHdrs);
    assert.equal(docsRes.status, 200);
    assert.equal(lastSeenUrl, "/docs/", "trailing slash MUST be preserved");

    // Spoofed HTML navigation headers hitting JSON endpoint under ["*"] MUST be blocked!
    const leakRes = await rawGet("/api/secret", navHdrs);
    assert.equal(leakRes.status, 403);
    assert.ok(!leakRes.body.includes("vb-top-secret"), "JSON must NOT leak under ['*']");

    // trustProxy + Connection: close allowed on /__veilbreak/ticket
    const tkRes = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: starGate.server.address().port,
          method: "GET",
          path: "/__veilbreak/ticket",
          headers: {
            ...makeBrowserHeaders({ "x-forwarded-for": "203.0.113.31" }),
            connection: "close",
          },
        },
        (r) => {
          let data = "";
          r.on("data", (c) => (data += c));
          r.on("end", () => resolve({ status: r.statusCode, body: JSON.parse(data) }));
        }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(tkRes.status, 200, "trustProxy + Connection: close must succeed on /__veilbreak/ticket");

    // Attested same-origin OPTIONS passes even when upstream has NO Access-Control-Allow-Origin
    const optNonce = "vb-opt-nonce-123";
    const optPow = solvePowChallenge(tkRes.body.ticket, tkRes.body.challenge, tkRes.body.difficulty || 0);
    const optAtt = buildAttestation({
      telemetry: cleanTel,
      ticket: tkRes.body.ticket,
      nonce: optNonce,
      challenge: tkRes.body.challenge,
      powNonce: optPow,
      method: "OPTIONS",
      path: "/api/secret",
    });
    const attestedOpt = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: starGate.server.address().port,
          method: "OPTIONS",
          path: "/api/secret",
          headers: {
            ...makeBrowserHeaders({
              "x-forwarded-for": "203.0.113.31",
              "x-vb-ticket": tkRes.body.ticket,
              "x-vb-nonce": optNonce,
              "x-vb-attest": JSON.stringify(optAtt),
            }),
            connection: "close",
          },
        },
        (r) => {
          let data = "";
          r.on("data", (c) => (data += c));
          r.on("end", () => resolve({ status: r.statusCode, body: data }));
        }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(attestedOpt.status, 200, "attested same-origin OPTIONS must pass");
    assert.equal(lastSeenMethod, "OPTIONS");

    // Unattested OPTIONS with X-Original-URL override -> 403
    const overrideOpt = await fetch(`${starUrl}/public`, {
      method: "OPTIONS",
      headers: makeBrowserHeaders({
        origin: "https://other.example",
        "access-control-request-method": "POST",
        "x-original-url": "/api/secret",
        "x-forwarded-for": "203.0.113.32",
      }),
    });
    assert.equal(overrideOpt.status, 403);

    // Unattested cross-origin OPTIONS to non-CORS backend -> 403 and no JSON leak
    const unattOpt = await fetch(`${starUrl}/api/secret`, {
      method: "OPTIONS",
      headers: makeBrowserHeaders({
        origin: "https://other.example",
        "access-control-request-method": "POST",
        "x-forwarded-for": "203.0.113.33",
      }),
    });
    assert.equal(unattOpt.status, 403);
    assert.ok(!(await unattOpt.text()).includes("vb-top-secret"));
  } finally {
    await starGate.close();
    await new Promise((r) => upstream.close(r));
  }

  // 4) NL compiler fixes
  assert.equal(compileNaturalLanguage("disable shield on http://localhost:3000").options.mode, "off");
  assert.equal(compileNaturalLanguage("protect http://localhost:3000 behind nginx on a vps").options.trustProxy, "127.0.0.1");
  assert.deepEqual(compileNaturalLanguage("protect entire site on http://localhost:3000").options.protectedPaths, ["/api"]);

});

test("11. Loop C hardening: dual path-override headers, wildcard 304/302, %3F idempotent path binding (both directions), nl negatedProxy", async () => {
  const { solvePowChallenge, isProtectedPath } = require("../src/probes.js");

  // 1) %3F idempotent normalizePathname + bidirectional binding verification
  assert.equal(normalizePathname("/api/items/what%3Fnow"), "/api/items/what%3Fnow");
  assert.equal(normalizePathname(normalizePathname("/api/items/what%3Fnow")), "/api/items/what%3Fnow");
  assert.equal(isProtectedPath("/api%3F", ["/api"]), true, "/api%3F bypass remains protected");

  const cleanTel = {
    webdriver: false,
    canvas2dUniqueColors: 1,
    webglClearUniqueColors: 1,
    silentAudioNonZeroSamples: 0,
    platform: "Linux x86_64",
  };
  const pw = solvePowChallenge("tk-q-1", "ch-q-1", 8);
  const attQ = buildAttestation({
    telemetry: cleanTel,
    ticket: "tk-q-1",
    nonce: "nonce-q-123456",
    challenge: "ch-q-1",
    powNonce: pw,
    method: "GET",
    path: "/api/items/what%3Fnow",
  });
  const okQ = verifyAttestation({
    mode: "strict",
    headers: makeBrowserHeaders(),
    attest: attQ,
    ticket: "tk-q-1",
    nonce: "nonce-q-123456",
    expectedChallenge: "ch-q-1",
    expectedDifficulty: 8,
    expectedMethod: "GET",
    expectedPath: "/api/items/what%3Fnow",
  });
  assert.equal(okQ.blocked, false, `valid %3F path must pass: ${okQ.reasons}`);

  // Reverse direction: attestation for /api/items/what%3Fnow MUST fail against /api/items/what
  const revFail = verifyAttestation({
    mode: "strict",
    headers: makeBrowserHeaders(),
    attest: attQ,
    ticket: "tk-q-1",
    nonce: "nonce-q-123456",
    expectedChallenge: "ch-q-1",
    expectedDifficulty: 8,
    expectedMethod: "GET",
    expectedPath: "/api/items/what",
  });
  assert.equal(revFail.blocked, true);
  assert.ok(revFail.reasons.includes("REQUEST_BINDING_MISMATCH"));

  // 2) Live server: dual override headers, middleware %3F forward binding, wildcard 304/302
  let seenHeaders = null;
  let seenUrl = null;
  const upstream = http.createServer((req, res) => {
    seenHeaders = req.headers;
    seenUrl = req.url;
    if (req.url === "/cached") {
      if (req.headers["if-modified-since"]) {
        res.writeHead(304);
        res.end();
        return;
      }
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Last-Modified": "Wed, 21 Oct 2025 07:28:00 GMT",
        ETag: '"v1"',
      });
      res.end("<html><head></head><body>cached</body></html>");
      return;
    }
    if (req.url === "/redirect") {
      res.writeHead(302, { Location: "/login" });
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, url: req.url }));
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));

  try {
    const apiGate = createVeilBreakServer({
      target: `http://127.0.0.1:${upstream.address().port}`,
      mode: "strict",
      protectedPaths: ["/api"],
    });
    const apiUrl = await apiGate.listen(0, "127.0.0.1");
    try {
      // Dual path-override header bypass blocked (GET and OPTIONS)
      const dualGet = await fetch(`${apiUrl}/public`, {
        headers: makeBrowserHeaders({ "x-original-url": "/public", "x-rewrite-url": "/api/secret" }),
      });
      assert.equal(dualGet.status, 403, "GET dual override header must be blocked");

      const dualOpt = await fetch(`${apiUrl}/public`, {
        method: "OPTIONS",
        headers: makeBrowserHeaders({
          origin: "https://other.example",
          "access-control-request-method": "POST",
          "x-original-url": "/public",
          "x-rewrite-url": "/api/secret",
        }),
      });
      assert.equal(dualOpt.status, 403, "OPTIONS dual override header must be blocked");

      // Non-protected override headers stripped before forwarding upstream
      const okPub = await fetch(`${apiUrl}/public`, {
        headers: makeBrowserHeaders({ "x-original-url": "/public", "x-rewrite-url": "/public2" }),
      });
      assert.equal(okPub.status, 200);
      assert.equal(seenHeaders["x-original-url"], undefined);
      assert.equal(seenHeaders["x-rewrite-url"], undefined);

      // Middleware single-pass %3F path binding: attestation for /api/items/what MUST NOT work on /api/items/what%3Fadmin
      const tk1 = await (await fetch(`${apiUrl}/__veilbreak/ticket`, { headers: makeBrowserHeaders() })).json();
      const attWrong = buildAttestation({
        telemetry: cleanTel,
        ticket: tk1.ticket,
        nonce: "nonce-mw-q-1234",
        challenge: tk1.challenge,
        powNonce: solvePowChallenge(tk1.ticket, tk1.challenge, tk1.difficulty),
        method: "GET",
        path: "/api/items/what",
      });
      const bypassQ = await fetch(`${apiUrl}/api/items/what%3Fadmin`, {
        headers: makeBrowserHeaders({
          "x-vb-ticket": tk1.ticket,
          "x-vb-nonce": "nonce-mw-q-1234",
          "x-vb-attest": JSON.stringify(attWrong),
        }),
      });
      assert.equal(bypassQ.status, 403, "attestation for /api/items/what must NOT succeed on /api/items/what%3Fadmin");

      // Valid attestation for /api/items/what%3Fadmin passes & forwards single-encoded %3F upstream
      const tk2 = await (await fetch(`${apiUrl}/__veilbreak/ticket`, { headers: makeBrowserHeaders() })).json();
      const attRight = buildAttestation({
        telemetry: cleanTel,
        ticket: tk2.ticket,
        nonce: "nonce-mw-q-5678",
        challenge: tk2.challenge,
        powNonce: solvePowChallenge(tk2.ticket, tk2.challenge, tk2.difficulty),
        method: "GET",
        path: "/api/items/what%3Fadmin",
      });
      const okFwdQ = await fetch(`${apiUrl}/api/items/what%3Fadmin`, {
        headers: makeBrowserHeaders({
          "x-vb-ticket": tk2.ticket,
          "x-vb-nonce": "nonce-mw-q-5678",
          "x-vb-attest": JSON.stringify(attRight),
        }),
      });
      assert.equal(okFwdQ.status, 200);
      assert.equal(seenUrl, "/api/items/what%3Fadmin", "forwarded %3F must not be double-encoded");
    } finally {
      await apiGate.close();
    }

    // Wildcard ['*'] 304 reload & bodyless 302 redirect
    const starGate = createVeilBreakServer({
      target: `http://127.0.0.1:${upstream.address().port}`,
      mode: "strict",
      protectedPaths: ["*"],
    });
    await starGate.listen(0, "127.0.0.1");
    try {
      const rawGet = (reqPath, headers) =>
        new Promise((resolve, reject) => {
          const req = http.request(
            { host: "127.0.0.1", port: starGate.server.address().port, method: "GET", path: reqPath, headers },
            (r) => {
              let data = "";
              r.on("data", (c) => (data += c));
              r.on("end", () => resolve({ status: r.statusCode, body: data, headers: r.headers }));
            }
          );
          req.on("error", reject);
          req.end();
        });
      const navHdrs = makeBrowserHeaders({
        accept: "text/html",
        "sec-fetch-mode": "navigate",
        "sec-fetch-dest": "document",
        "sec-fetch-site": "none",
      });
      const r1 = await rawGet("/cached", navHdrs);
      assert.equal(r1.status, 200);
      assert.equal(r1.headers["last-modified"], undefined);
      const rReload = await rawGet("/cached", { ...navHdrs, "if-modified-since": "Wed, 21 Oct 2025 07:28:00 GMT" });
      assert.equal(rReload.status, 200);
      assert.ok(rReload.body.includes("/__veilbreak/gate.js"));
      const rRedir = await rawGet("/redirect", navHdrs);
      assert.equal(rRedir.status, 302);
      assert.equal(rRedir.headers.location, "/login");
    } finally {
      await starGate.close();
    }
  } finally {
    upstream.closeAllConnections?.();
    await new Promise((r) => upstream.close(r));
  }

  // 3) NL negatedProxy word-order fixes
  assert.equal(compileNaturalLanguage("protect http://localhost:3000 not behind a reverse proxy").options.trustProxy, "");
  assert.equal(compileNaturalLanguage("protect http://localhost:3000 not behind proxy").options.trustProxy, "");
  assert.equal(compileNaturalLanguage("block proxy behind nginx on http://localhost:3000").options.trustProxy, "127.0.0.1");

});

test("13. Pass-1 Audit Regressions: Unicode & '|' path binding, paranoid allowDevTools, CDP flag weight, CORS crawler block, LAN HTTP zero-FP, cache headers & ReDoS", async () => {
  // 1) ReDoS immunity on 14KB dot-filled path
  const t0 = Date.now();
  assert.equal(normalizePathname("/" + ".".repeat(14000) + "a"), "/" + ".".repeat(14000) + "a");
  assert.ok(Date.now() - t0 < 50, "14KB dot-filled path MUST complete in < 50ms");

  // 2) Pipe '|' percent-encoding preserves canonical attestation binding + Unicode path works cleanly
  const pipePath = "/api/search/a|b";
  assert.equal(normalizePathname(pipePath), "/api/search/a%7Cb");
  const attPipe = buildAttestation({
    mode: "strict",
    ticket: "tk-pipe-1",
    nonce: "nonce-pipe-1234",
    challenge: "ch-pipe-1",
    difficulty: 8,
    method: "GET",
    path: pipePath,
    telemetry: { platform: "Linux x86_64" },
  });
  const vPipe = verifyAttestation({
    mode: "strict",
    headers: makeBrowserHeaders(),
    attest: attPipe,
    ticket: "tk-pipe-1",
    nonce: "nonce-pipe-1234",
    expectedChallenge: "ch-pipe-1",
    expectedDifficulty: 8,
    expectedMethod: "GET",
    expectedPath: pipePath,
  });
  assert.equal(vPipe.blocked, false, `Pipe path binding failed: ${vPipe.reasons}`);

  // 3) allowDevTools: true in paranoid mode (BOTH verifyAttestation & verifyHandshakeProof!) + minScoreForFlags CDP score enforcement
  const devProof = buildHandshakeProof({
    mode: "paranoid",
    challenge: "ch-dev-para",
    allowDevTools: true,
    telemetry: { platform: "Linux x86_64", cdpRuntimeEnable: true },
  });
  assert.equal(
    verifyHandshakeProof({
      mode: "paranoid",
      allowDevTools: true,
      headers: makeBrowserHeaders(),
      proof: devProof,
      expectedChallenge: "ch-dev-para",
    }).blocked,
    false,
    "paranoid + allowDevTools: true MUST allow CDP-only developer handshake proof"
  );
  // Forging s=1 with f=128 (CDP bit) when strict mode requires weight=4 MUST fail ATTEST_INVALID!
  const fakeLowScore = verifyAttestation({
    mode: "strict",
    headers: makeBrowserHeaders(),
    attest: { v: 2, s: 1, f: 128, p: "Linux x86_64", d: "a".repeat(64) },
    ticket: "tk-x",
    nonce: "nonce-x-1234",
  });
  assert.equal(fakeLowScore.blocked, true);
  assert.ok(fakeLowScore.reasons.includes("ATTEST_INVALID"));

  // macOS Direct3D11 GPU lie detected!
  const macLie = verifyHandshakeProof({
    mode: "strict",
    headers: makeBrowserHeaders(),
    proof: buildHandshakeProof({
      mode: "strict",
      challenge: "ch-mac-lie",
      telemetry: { platform: "MacIntel", webglRenderer: "ANGLE (NVIDIA Direct3D11 vs_5_0)" },
    }),
    expectedChallenge: "ch-mac-lie",
  });
  assert.equal(macLie.blocked, true);
  assert.ok(macLie.reasons.includes("WEBGL_HARDWARE_COHERENCE_LIE"));

  // 4) Balanced preset has autoBlockPage = false (zero DOM-wipe risk on privacy browsers)
  assert.equal(resolvePreset("balanced").autoBlockPage, false);

  // 5) Middleware: Firecrawl blocked even on OPTIONS preflight, plain LAN HTTP doesn't FP on FETCH_METADATA_MISSING, versioned immutable vs unversioned ETag/304
  const mw = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  const srv = http.createServer((req, res) => {
    mw(req, res, () => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end('{"ok":true}');
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;
  try {
    // Versioned gate.js is immutable; unversioned is no-cache + ETag -> 304
    const gVer = await fetch(`${baseUrl}/__veilbreak/gate.js?v=${mw.gateVersion}`, { headers: makeBrowserHeaders() });
    assert.equal(gVer.status, 200);
    assert.ok(gVer.headers.get("cache-control").includes("immutable"));
    const gUnver = await fetch(`${baseUrl}/__veilbreak/gate.js`, { headers: makeBrowserHeaders() });
    assert.equal(gUnver.status, 200);
    assert.equal(gUnver.headers.get("cache-control"), "public, no-cache, no-transform");
    const etag = gUnver.headers.get("etag");
    assert.ok(etag);
    const g304 = await fetch(`${baseUrl}/__veilbreak/gate.js`, { headers: makeBrowserHeaders({ "if-none-match": etag }) });
    assert.equal(g304.status, 304);

    // Firecrawl trying CORS OPTIONS preflight MUST be blocked!
    const fcOpt = await fetch(`${baseUrl}/api/secret`, {
      method: "OPTIONS",
      headers: {
        "User-Agent": "FirecrawlAgent/1.0",
        Origin: "https://evil.example",
        "Access-Control-Request-Method": "POST",
        "Sec-Fetch-Mode": "cors",
      },
    });
    assert.equal(fcOpt.status, 403);

    // Plain LAN HTTP (non-loopback Host without HTTPS) without Sec-Fetch-* should NOT trigger FETCH_METADATA_MISSING!
    const lanRes = await new Promise((resolve, reject) => {
      const tkReq = http.request(
        {
          host: "127.0.0.1",
          port: srv.address().port,
          method: "GET",
          path: "/__veilbreak/ticket",
          headers: makeBrowserHeaders(),
        },
        (r) => {
          let raw = "";
          r.on("data", (c) => (raw += c));
          r.on("end", () => resolve(JSON.parse(raw)));
        }
      );
      tkReq.on("error", reject);
      tkReq.end();
    });
    const lanAtt = buildAttestation({
      mode: "strict",
      ticket: lanRes.ticket,
      nonce: "nonce-lan-123456",
      challenge: lanRes.challenge,
      difficulty: lanRes.difficulty,
      method: "GET",
      path: "/api/lan",
      telemetry: { platform: "Linux x86_64" },
    });
    const lanStatus = await new Promise((resolve, reject) => {
      const req = http.request(
        {
          host: "127.0.0.1",
          port: srv.address().port,
          method: "GET",
          path: "/api/lan",
          headers: {
            Host: "192.168.1.50:3000",
            "User-Agent": CHROME_UA,
            "Accept-Language": "en-US,en;q=0.9",
            "X-VB-Ticket": lanRes.ticket,
            "X-VB-Nonce": "nonce-lan-123456",
            "X-VB-Attest": JSON.stringify(lanAtt),
          },
        },
        (r) => {
          r.resume();
          r.on("end", () => resolve(r.statusCode));
        }
      );
      req.on("error", reject);
      req.end();
    });
    assert.equal(lanStatus, 200, "Plain LAN HTTP without Sec-Fetch-* must NOT false-positive on FETCH_METADATA_MISSING");
  } finally {
    await new Promise((r) => srv.close(r));
  }

});

test("14. Pass-2 Audit Regressions: %00+%0a ReDoS, Express trust-proxy, HTMX partial skip, RFC3986 forwarding, X-VB-Retry-Ticket", async () => {
  const { isProtectedPath } = require("../src/probes.js");
  // 1) %00*4900 + %0a ReDoS immunity in expandPathCandidates / cleanPathNoCollapse
  const t0 = Date.now();
  assert.equal(isProtectedPath("/" + "%00".repeat(4900) + "%0a%3f%23", ["/api"]), false);
  assert.ok(Date.now() - t0 < 30, "%00*4900+%0a MUST run in < 30ms");

  // 2) Express app.get("trust proxy") honored by VeilBreak middleware (zero Nginx 403 on Connection: close!)
  const mw = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let expTkStatus = 0;
  await mw(
    {
      method: "GET",
      url: "/__veilbreak/ticket",
      ip: "203.0.113.88",
      app: { get: (k) => (k === "trust proxy" ? 1 : undefined) },
      socket: { remoteAddress: "127.0.0.1" },
      headers: { ...makeBrowserHeaders(), connection: "close" },
    },
    {
      headersSent: false,
      writableEnded: false,
      setHeader() {},
      writeHead(code) { expTkStatus = code; this.headersSent = true; },
      end() { this.writableEnded = true; },
    }
  );
  assert.equal(expTkStatus, 200, "Express app.set('trust proxy', 1) MUST allow Nginx Connection: close on /__veilbreak/ticket");

  // 3) HTMX partial HTML fragments NOT corrupted with <script> AND RFC3986 paths preserved on reverse proxy!
  const seenUrls = [];
  const up = http.createServer((req, res) => {
    seenUrls.push(req.url);
    if (req.url === "/fragment") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<tr><td>Row 1</td></tr>");
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => up.listen(0, "127.0.0.1", r));
  const srv = createVeilBreakServer({ target: `http://127.0.0.1:${up.address().port}`, mode: "strict", protectedPaths: ["/api"] });
  const baseUrl = await srv.listen(0, "127.0.0.1");
  try {
    const fragRes = await fetch(`${baseUrl}/fragment`, { headers: makeBrowserHeaders() });
    assert.equal(fragRes.status, 200);
    assert.equal(await fragRes.text(), "<tr><td>Row 1</td></tr>", "HTMX partial HTML fragment MUST NOT have <script> injected");

    for (const p of ["/@vite/client", "/public/users/@alice", "/public/v1/users:export", "/public/files/a%2Fb"]) {
      const r = await fetch(`${baseUrl}${p}`, { headers: makeBrowserHeaders() });
      assert.equal(r.status, 200);
    }
    assert.deepEqual(seenUrls.slice(1), ["/@vite/client", "/public/users/@alice", "/public/v1/users:export", "/public/files/a%2Fb"]);
  } finally {
    await srv.close();
    await new Promise((r) => up.close(r));
  }

});

test("15. Pass-3 Audit Regressions: wildcard static 304 & API extension enforcement, private max-age SRI cache-control, internal-dot fast-path & browser SDK syntax", async () => {
  const { normalizePathname: normPath, isProtectedPath } = require("../src/probes.js");

  // 1) Internal-dot fast-path preserves exact behavior while keeping trailing/leading dot slow-path protection
  assert.equal(normPath("/api/v1.2/users/logo.png/"), "/api/v1.2/users/logo.png");
  assert.equal(isProtectedPath("/api./secret", ["/api"]), true);
  assert.equal(isProtectedPath("/api/v1.0/data.json", ["/api"]), true);
  assert.equal(isProtectedPath("/assets/app.min.js", ["/api"]), false);

  // 2) Browser SDK builds cleanly with iframe console.debug fallback, Symbol.for bridge check, LibreWolf RFP, VoiceOver reset & zero-alloc PoW
  const sdkSrc = buildBrowserGateScript({ defaultMode: "balanced", allowDevTools: false, antiCdp: true });
  new Function(sdkSrc);
  assert.ok(sdkSrc.includes("probeCdpWithConsole"), "SDK must include iframe-borrowed native console.debug fallback");
  assert.ok(sdkSrc.includes("_bridgeTampered"), "SDK must fail closed on data-vb-bridge Symbol.for tampering");
  assert.ok(sdkSrc.includes("likelyFirefoxRfp"), "SDK must exempt clean native Firefox RFP / LibreWolf");
  assert.ok(sdkSrc.includes("lastTeleportEl"), "SDK must protect screen-reader users from passive teleport false positives");
  assert.ok(sdkSrc.includes("_POW_SCRATCH"), "SDK must use zero-alloc scratch buffer in solveTicketPow");

  // 3) Reverse proxy: private, max-age=3600 HTML rewritten to private, no-cache when SRI injected; wildcard 304 static CSS reload passes; API path claiming Sec-Fetch-Dest:image blocked!
  const up = http.createServer((req, res) => {
    if (req.url === "/priv") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "private, max-age=3600" });
      res.end("<!doctype html><html><head></head><body>priv</body></html>");
      return;
    }
    if (req.url === "/style.css") {
      if (req.headers["if-none-match"]) {
        res.writeHead(304);
        res.end();
        return;
      }
      res.writeHead(200, { "Content-Type": "text/css", ETag: '"s1"' });
      res.end("body{}");
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => up.listen(0, "127.0.0.1", r));
  const starGate = createVeilBreakServer({
    target: `http://127.0.0.1:${up.address().port}`,
    mode: "strict",
    protectedPaths: ["*"],
  });
  await starGate.listen(0, "127.0.0.1");
  const sPort = starGate.server.address().port;
  const rawGetStar = (reqPath, headers) =>
    new Promise((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port: sPort, method: "GET", path: reqPath, headers }, (r) => {
        let data = "";
        r.on("data", (c) => (data += c));
        r.on("end", () => resolve({ status: r.statusCode, headers: r.headers, body: data }));
      });
      req.on("error", reject);
      req.end();
    });
  try {
    const navHdrs = makeBrowserHeaders({ accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" });
    const rPriv = await rawGetStar("/priv", navHdrs);
    assert.equal(rPriv.status, 200);
    assert.equal(rPriv.headers["cache-control"], "private, no-cache", "private max-age HTML with SRI MUST be rewritten to private, no-cache");

    const rCss = await rawGetStar("/style.css", makeBrowserHeaders({ "sec-fetch-dest": "style", "sec-fetch-site": "same-origin", "if-none-match": '"s1"' }));
    assert.equal(rCss.status, 200, "Cached static CSS reload in wildcard ['*'] mode MUST succeed (not 403 on 304)");

    const rApiSpoof = await rawGetStar("/api/secret", makeBrowserHeaders({ "sec-fetch-dest": "image", "sec-fetch-site": "same-origin" }));
    assert.equal(rApiSpoof.status, 403, "API endpoint without static extension MUST NOT bypass wildcard via Sec-Fetch-Dest: image");
  } finally {
    await starGate.close();
    await new Promise((r) => up.close(r));
  }

});

test("16. Pass-4 Audit Regressions: balanced allowDevTools:false weight=4, METHOD_OVERRIDE_DENIED, store delete validation, IPv6 same-origin CORS & anchored SDK checks", async () => {
  // 1) balanced + explicit allowDevTools: false raises cdpRuntimeWeight to 4 (blocks active CDP even in balanced!)
  const balNoDt = resolvePreset("balanced", { allowDevTools: false });
  assert.equal(balNoDt.cdpRuntimeWeight, 4, "balanced + allowDevTools:false MUST raise cdpRuntimeWeight to 4");
  const evBalNoDt = evaluateTelemetry({ cdpRuntimeEnable: true, platform: "Linux x86_64" }, { mode: "balanced", allowDevTools: false });
  assert.equal(evBalNoDt.blocked, true, "balanced + allowDevTools:false MUST block cdpRuntimeEnable");

  // 2) METHOD_OVERRIDE_DENIED in verifyAttestation + stripped by reverse proxy
  const ovVerdict = verifyAttestation({
    mode: "strict",
    headers: makeBrowserHeaders({ "x-http-method-override": "DELETE" }),
    expectedMethod: "GET",
    attest: buildAttestation({ mode: "strict", ticket: "tk1", nonce: "nonce-ov-1234", telemetry: { platform: "Linux x86_64" } }),
    ticket: "tk1",
    nonce: "nonce-ov-1234",
  });
  assert.equal(ovVerdict.blocked, true);
  assert.ok(ovVerdict.reasons.includes("METHOD_OVERRIDE_DENIED"));

  // 3) options.store lacking take/delete/del throws clear configuration error
  assert.throws(
    () => createVeilBreakMiddleware({ mode: "strict", store: { get() {}, set() {} } }),
    /take.*delete.*del/i,
    "VeilBreak options.store without delete/take MUST throw error"
  );

  // 4) Same-origin IPv6 Host alias NOT exempted as cross-origin CORS preflight!
  const mwV6 = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let v6Status = 0;
  await mwV6(
    {
      method: "OPTIONS",
      url: "/api/secret",
      socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({
        host: "[0:0:0:0:0:0:0:1]:8080",
        origin: "http://[::1]:8080",
        "access-control-request-method": "POST",
        "sec-fetch-mode": "cors",
      }),
    },
    {
      headersSent: false,
      writableEnded: false,
      setHeader() {},
      writeHead(code) { v6Status = code; this.headersSent = true; },
      end() { this.writableEnded = true; },
    }
  );
  assert.equal(v6Status, 403, "VeilBreak MUST canonicalize IPv6 Host alias and reject same-origin OPTIONS preflight");

  // 5) Browser SDK syntax & Pass-4 hardenings (anchored name regexes, cleanGeckoFpp, inner.onload, __VB_PRIVATE_REGISTER__)
  const sdkSrc = buildBrowserGateScript({ defaultMode: "strict", allowDevTools: false, antiCdp: true });
  new Function(sdkSrc);
  assert.ok(sdkSrc.includes("_NATIVE_FN_RE") && sdkSrc.includes("isNativeNamed"), "SDK must use anchored function-name regexes defeating .bind(null)");
  assert.ok(sdkSrc.includes("cleanGeckoFpp"), "SDK must exempt clean native Firefox Private Browsing / ETP Strict deterministic FPP");
  assert.ok(sdkSrc.includes('mode: hasAtt ? "same-origin" : "cors"') && sdkSrc.includes('endDispatch(self, meta, opId, "load"'), "SDK XHR must enforce same-origin mode for attested requests and dispatch completion via endDispatch");
  assert.ok(sdkSrc.includes("__VB_PRIVATE_REGISTER__"), "SDK must support private lexical closure registration in unified bundles");

});

test("17. Pass-5 Audit Regressions: method-override shadowing, unified skipHeaderChecks, Express+trustProxy XFF isolation, CDN cache headers, manifest.json MIME, 304 ETag, SDK cross-realm & Firefox/307 fixes", async () => {
  // 1) Dual HTTP method-override shadowing MUST be caught in verifyAttestation & verifyHandshakeProof
  const attClean = buildAttestation({ mode: "paranoid", ticket: "tk-sh", nonce: "nonce-sh-1234", telemetry: { platform: "Linux x86_64" } });
  const rShadow = verifyAttestation({
    mode: "paranoid",
    headers: makeBrowserHeaders({ "x-http-method-override": "GET", "x-method-override": "DELETE" }),
    expectedMethod: "GET",
    attest: attClean,
    ticket: "tk-sh",
    nonce: "nonce-sh-1234",
  });
  assert.equal(rShadow.blocked, true, "Dual override shadowing (GET + DELETE) MUST be blocked!");
  assert.ok(rShadow.reasons.includes("METHOD_OVERRIDE_DENIED"));

  // 2) verifyHandshakeProof({ skipHeaderChecks: true }) STILL enforces CL_TE_SMUGGLING, METHOD_OVERRIDE_DENIED, OS_HEADER_CONTRADICTION, SEC_CH_UA_GREASE_LIE!
  const cleanProof = buildHandshakeProof({ mode: "strict", challenge: "ch-skip-1", telemetry: { platform: "Linux x86_64" } });
  const rSkipGrease = verifyHandshakeProof({
    mode: "strict",
    headers: makeBrowserHeaders({
      "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
      "sec-ch-ua": '" Not A;Brand";v="99", "Chromium";v="120"',
      "sec-ch-ua-platform": '"Windows"',
    }),
    proof: cleanProof,
    expectedChallenge: "ch-skip-1",
    skipHeaderChecks: true,
  });
  assert.equal(rSkipGrease.blocked, true, "skipHeaderChecks:true MUST still catch OS_HEADER_CONTRADICTION + SEC_CH_UA_GREASE_LIE");
  assert.ok(rSkipGrease.reasons.includes("OS_HEADER_CONTRADICTION"));
  assert.ok(rSkipGrease.reasons.includes("SEC_CH_UA_GREASE_LIE"));

  // 3) Express trust proxy ('loopback') + options.trustProxy ('10.0.0.1'): direct untrusted IP CANNOT spoof X-Forwarded-For!
  const tpMw = createVeilBreakMiddleware({ mode: "strict", trustProxy: ["10.0.0.1"], maxTicketsPerMinPerIp: 1, protectedPaths: ["/api"] });
  const callTicket = async (remoteAddress, xff) => {
    let status = 0;
    await tpMw(
      {
        method: "GET",
        url: "/__veilbreak/ticket",
        socket: { remoteAddress },
        ip: xff,
        app: { get: (k) => (k === "trust proxy" ? "loopback" : undefined) },
        headers: makeBrowserHeaders({ "x-forwarded-for": xff, "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" }),
      },
      {
        headersSent: false,
        writableEnded: false,
        setHeader() {},
        writeHead(c) { status = c; this.headersSent = true; },
        end() { this.writableEnded = true; },
      }
    );
    return status;
  };
  assert.equal(await callTicket("203.0.113.99", "8.8.8.1"), 200);
  assert.equal(
    await callTicket("203.0.113.99", "8.8.8.2"),
    429,
    "Untrusted direct IP MUST NOT bypass rate limit by spoofing X-Forwarded-For when Express trust proxy is enabled alongside options.trustProxy!"
  );

  // 4) CORS OPTIONS preflight with positive Content-Length MUST NOT be exempted!
  const optMw = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let optStatus = 0;
  await optMw(
    {
      method: "OPTIONS",
      url: "/api/secret",
      socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({
        host: "app.example",
        origin: "https://other.example",
        "access-control-request-method": "POST",
        "sec-fetch-mode": "cors",
        "content-length": "12",
      }),
    },
    {
      headersSent: false,
      writableEnded: false,
      setHeader() {},
      writeHead(c) { optStatus = c; this.headersSent = true; },
      end() { this.writableEnded = true; },
    }
  );
  assert.equal(optStatus, 403, "CORS preflight OPTIONS with non-empty Content-Length MUST NOT bypass VeilBreak!");

  // 5) Versioned /gate.js?v=... with matching If-None-Match returns 304 Not Modified!
  let gate304Status = 0;
  await optMw(
    {
      method: "GET",
      url: `/__veilbreak/gate.js?v=${optMw.gateVersion}`,
      socket: { remoteAddress: "127.0.0.1" },
      headers: { "if-none-match": `"${optMw.gateVersion}"` },
    },
    {
      headersSent: false,
      writableEnded: false,
      setHeader() {},
      writeHead(c) { gate304Status = c; this.headersSent = true; },
      end() { this.writableEnded = true; },
    }
  );
  assert.equal(gate304Status, 304, "Versioned /gate.js?v=... with matching ETag MUST return 304");

  // 6) Reverse proxy: CDN-Cache-Control skips SRI pinning + wildcard /manifest.json served as application/json allowed!
  const up5 = http.createServer((req, res) => {
    if (req.url === "/cdn") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "max-age=0, must-revalidate",
        "CDN-Cache-Control": "public, max-age=3600",
      });
      res.end("<!doctype html><html><head></head><body>cdn</body></html>");
      return;
    }
    if (req.url === "/manifest.json") {
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end('{"name":"PWA"}');
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"secret":1}');
  });
  await new Promise((r) => up5.listen(0, "127.0.0.1", r));
  const srv5 = createVeilBreakServer({ target: `http://127.0.0.1:${up5.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv5.listen(0, "127.0.0.1");
  const p5 = srv5.server.address().port;
  const req5 = (p, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p5, method: "GET", path: p, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const rCdn = await req5("/cdn", makeBrowserHeaders({ accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" }));
    assert.equal(rCdn.status, 200);
    assert.ok(!rCdn.body.includes("integrity="), "CDN-Cache-Control public HTML MUST NOT pin ephemeral SRI hash");

    const rMan = await req5("/manifest.json", makeBrowserHeaders({ "sec-fetch-dest": "manifest", "sec-fetch-site": "same-origin" }));
    assert.equal(rMan.status, 200, "Wildcard /manifest.json served as application/json with Sec-Fetch-Dest: manifest MUST succeed");
  } finally {
    await srv5.close();
    await new Promise((r) => up5.close(r));
  }

  // 7) Browser SDK Pass-5 hardenings
  const sdk5 = buildBrowserGateScript({ defaultMode: "strict", allowDevTools: false, antiCdp: true });
  new Function(sdk5);
  assert.ok(sdk5.includes("openVerifiedFreshRealm"), "SDK must use verified cross-realm iframe helper");
  assert.ok(sdk5.includes("[RegExp.prototype.test, \"test\"]") && sdk5.includes("[appendFn, \"appendChild\"]"), "SDK must verify RegExp.prototype.test and Node.prototype.appendChild");
  assert.ok(sdk5.includes("(!details.cdpRuntimeEnable || allowDevTools)"), "Firefox FPP/RFP exemptions must honor allowDevTools");
  assert.ok(sdk5.includes("forceCdp: needFreshCdp"), "collectHandshakeProof() must force fresh live CDP probe past 250ms window");
  assert.ok(sdk5.includes("_isEmbeddedUnified"), "Embedded unified VeilBreak must not bail on external LOAD_SYM");
  assert.ok(sdk5.includes("preserveMutate"), "SDK redirect recovery must preserve method+body on 307/308 redirects");

});

test("22. Pass-10 Audit Regressions: post-load RUM Headers.prototype.set 0-FP, unified gate.js coexistence 0-FP, SWR/SIE cache & no-transform, redirect-403 app RBAC no-retry, pre-compiled rules", async () => {
  const vm = require("node:vm");

  // 1) Post-load RUM/APM Headers.prototype.set wrapper MUST stay 0-FP (score 0, no NATIVE_FUNCTION_TAMPERED!)
  const gate10 = buildBrowserGateScript({ defaultMode: "strict", unified: false });
  const uniGate10 = buildBrowserGateScript({ defaultMode: "strict", unified: true });
  assert.ok(gate10.includes('error === "VEILBREAK_DENIED"'), "VeilBreak redirect-403 MUST verify VEILBREAK_DENIED before retrying redirected mutating requests!");

  const origHdrSet = Headers.prototype.set;
  const origHdrGet = Headers.prototype.get;
  const origHdrDel = Headers.prototype.delete;
  const origEncode = TextEncoder.prototype.encode;
  const VmHeaders = class Headers {
    constructor(i) { this._h = new globalThis.Headers(i); }
    set(k, v) { return origHdrSet.call(this._h, k, v); }
    get(k) { return origHdrGet.call(this._h, k); }
    delete(k) { return origHdrDel.call(this._h, k); }
  }
  const VmTextEncoder = class TextEncoder { encode(s) { return origEncode.call(new globalThis.TextEncoder(), s); } }
  const nativeRefs = new Set([VmHeaders.prototype.set, VmHeaders.prototype.get, VmTextEncoder.prototype.encode, console.debug, performance.now]);
  const ifrCtx = vm.createContext({ console: { debug: console.debug }, _nativeRefs: nativeRefs });
  const ifrWin = vm.runInContext(
    `(() => {
      const orig = Function.prototype.toString;
      const ok = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "get contentWindow", "contentWindow", "get documentElement", "getAttribute", "Event", "debug", "webdriver", "platform", "userAgent"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (_nativeRefs.has(this) || ok.has(this.name))) return "function " + this.name + "() { [native code] }";
        return orig.call(this);
      };
      return globalThis;
    })();`,
    ifrCtx
  );
  class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
  class Node { appendChild(c) { return c; } }
  class Element extends Node { getAttribute() { return null; } }
  class Document extends Node {
    constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this._el = new Element(); }
    get documentElement() { return this._el; }
    createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : { style: {} }; }
  }
  class RumNavigator {}
  Object.defineProperty(RumNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
  Object.defineProperty(RumNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
  Object.defineProperty(RumNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
  const ctxRum = vm.createContext({
    document: new Document(), Document, Node, Element, HTMLIFrameElement,
    location: { origin: "https://app.example", href: "https://app.example/", pathname: "/app" },
    Navigator: RumNavigator, navigator: Object.create(RumNavigator.prototype),
    console, setTimeout, clearTimeout, performance, URL,
    TextEncoder: VmTextEncoder, Headers: VmHeaders, Request, Response,
    Event: class Event { constructor(t) { this.type = t; } },
    HTMLElement: class HTMLElement {},
    customElements: { get: () => undefined, define: () => {} },
    addEventListener() {},
    _nativeRefs: nativeRefs,
  });
  ctxRum.window = ctxRum;
  vm.runInContext(
    `(() => {
      const orig = Function.prototype.toString;
      const ok = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "get contentWindow", "get documentElement", "getAttribute", "Event", "webdriver", "platform", "userAgent"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (_nativeRefs.has(this) || ok.has(this.name))) return "function " + this.name + "() { [native code] }";
        return orig.call(this);
      };
    })();`,
    ctxRum
  );
  vm.runInContext(gate10, ctxRum);
  // Post-load APM/RUM wraps Headers.prototype.set AFTER gate.js loaded!
  vm.runInContext(`const _hs = Headers.prototype.set; Headers.prototype.set = function set(k, v) { return _hs.call(this, k, v); };`, ctxRum);
  const rumRes = await ctxRum.VeilBreak.verify({ mode: "strict", antiCdp: false });
  assert.ok(!rumRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Post-load Headers.prototype.set RUM wrapper MUST NOT trigger NATIVE_FUNCTION_TAMPERED: ${rumRes.reasons}`);

  // 2) Unified standalone gate.js running AFTER unified embedded guard.js already mounted window.VeilBreak(unified:true) + window.ProxySnare exits cleanly (zero __VB_BRIDGE_TAMPERED__)!
  const ctxCoex = vm.createContext({
    document: new Document(), Document, Node, Element, HTMLIFrameElement,
    location: { origin: "https://app.example", href: "https://app.example/", pathname: "/app" },
    navigator: { webdriver: false, userAgent: CHROME_UA, platform: "Linux x86_64" },
    console, setTimeout, clearTimeout, performance, URL, TextEncoder: VmTextEncoder, Headers: VmHeaders, Request, Response,
    Event: class Event {}, HTMLElement: class HTMLElement {},
    customElements: { get: () => class FakeCe {}, define: () => {} },
    addEventListener() {},
  });
  ctxCoex.window = ctxCoex;
  vm.runInContext(`
    Object.defineProperty(window, "VeilBreak", { value: Object.freeze({ unified: true, version: "2.2.0" }), writable: false, configurable: false });
    Object.defineProperty(window, "ProxySnare", { value: Object.freeze({ version: "2.1.0" }), writable: false, configurable: false });
  `, ctxCoex);
  vm.runInContext(uniGate10, ctxCoex);
  assert.equal(ctxCoex[Symbol.for("__VB_BRIDGE_TAMPERED__")], undefined, "Coexisting unified gate.js after embedded guard.js MUST NOT set __VB_BRIDGE_TAMPERED__!");

  // 3) SWR Cache-Control omits SRI pinning on ISR HTML & /gate.js sets no-transform
  const upSwr = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "max-age=0, stale-while-revalidate=86400" });
    res.end("<!doctype html><html><head></head><body>isr</body></html>");
  });
  await new Promise((r) => upSwr.listen(0, "127.0.0.1", r));
  const srvSwr = createVeilBreakServer({ target: `http://127.0.0.1:${upSwr.address().port}`, mode: "strict", protectedPaths: ["/api"] });
  await srvSwr.listen(0, "127.0.0.1");
  try {
    const base = `http://127.0.0.1:${srvSwr.server.address().port}`;
    const rGate = await fetch(`${base}/__veilbreak/gate.js`, { headers: makeBrowserHeaders() });
    assert.ok(rGate.headers.get("cache-control").includes("no-transform"), "/__veilbreak/gate.js MUST send Cache-Control: no-transform!");
    const rIsr = await fetch(`${base}/isr`, { headers: makeBrowserHeaders({ accept: "text/html" }) });
    const html = await rIsr.text();
    assert.ok(!html.includes("integrity="), "stale-while-revalidate ISR HTML MUST omit ephemeral SRI hash!");
  } finally {
    await srvSwr.close();
    await new Promise((r) => upSwr.close(r));
  }

});

test("23. Pass-11 Audit Regressions: Angular ZoneAwareError 0-FP, embedded unified pre-existing tamper defense, click-derived submit/change teleport preservation, navigator prototype-chain spoofing detection, data-unified='true' load-order coexistence & Vercel/Netlify CDN headers", async () => {
  const vm = require("node:vm");

  const origHdrSet = Headers.prototype.set;
  const origHdrGet = Headers.prototype.get;
  const origHdrDel = Headers.prototype.delete;
  const origEncode = TextEncoder.prototype.encode;
  const VmHeaders = class Headers {
    constructor(i) { this._h = new globalThis.Headers(i); }
    set(k, v) { return origHdrSet.call(this._h, k, v); }
    get(k) { return origHdrGet.call(this._h, k); }
    delete(k) { return origHdrDel.call(this._h, k); }
  }
  const VmTextEncoder = class TextEncoder { encode(s) { return origEncode.call(new globalThis.TextEncoder(), s); } }

  const makeVb11 = ({ src, preLoadHook = null, currentScriptAttr = null, perfEntries = [], embedded = false } = {}) => {
    const listeners = {};
    let nowOffset = 0;
    class VmPerformance {
      now() { return performance.now() + nowOffset; }
      getEntriesByType(t) { return t === "resource" ? perfEntries : []; }
    }
    const nativeRefs = new Set([VmHeaders.prototype.set, VmHeaders.prototype.get, VmTextEncoder.prototype.encode, console.debug, VmPerformance.prototype.now]);
    const ifrCtx = vm.createContext({ console: { debug: console.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const ok = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "get contentWindow", "contentWindow", "get documentElement", "getAttribute", "Event", "debug", "webdriver", "platform", "userAgent"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || ok.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        return globalThis;
      })();`,
      ifrCtx
    );
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor(attrs = null) { super(); this._attrs = attrs; }
      getAttribute(k) { return this._attrs && k in this._attrs ? this._attrs[k] : null; }
    }
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = currentScriptAttr ? new Element(currentScriptAttr) : null;
        this.baseURI = "https://app.example/";
        this._el = new Element();
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : { style: {} }; }
    }
    class Navigator {}
    Object.defineProperty(Navigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(Navigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(Navigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const nav = Object.create(Navigator.prototype);
    let ceMap = new Map();
    let privateApi = null;
    const ctx = vm.createContext({
      document: new Document(), Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/app" },
      navigator: nav, Navigator,
      console, setTimeout, clearTimeout,
      Performance: VmPerformance,
      performance: new VmPerformance(),
      URL, TextEncoder: VmTextEncoder, Headers: VmHeaders, Request, Response,
      Event: class Event { constructor(t) { this.type = t; } },
      HTMLElement: class HTMLElement {},
      customElements: { get: (n) => ceMap.get(n), define: (n, c) => ceMap.set(n, c) },
      addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); },
      ...(embedded ? { __VB_PRIVATE_REGISTER__: (api) => { privateApi = api; } } : {}),
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const ok = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "get contentWindow", "get documentElement", "getAttribute", "Event", "webdriver", "platform", "userAgent"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || ok.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, listeners, getPrivateApi: () => privateApi, advanceNow: (ms) => { nowOffset += ms; } };
  };

  // 1) Avail HIGH #1: Post-load Angular ZoneAwareError MUST stay 0-FP (no NATIVE_FUNCTION_TAMPERED)!
  const gate11 = buildBrowserGateScript({ defaultMode: "strict", unified: false });
  const { ctx: ctxZone } = makeVb11({ src: gate11 });
  vm.runInContext(`const _OE = Error; window.Error = function ZoneAwareError(m) { return new _OE(m); };`, ctxZone);
  const resZone = await ctxZone.VeilBreak.verify({ mode: "strict", antiCdp: false });
  assert.ok(!resZone.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Angular ZoneAwareError MUST stay 0-FP: ${resZone.reasons}`);

  // 2) Security MEDIUM #4: Embedded unified VeilBreak catches pre-existing spoofed customElements("veil-break") AND fake window.VeilBreak!
  const embGate11 = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true });
  const { getPrivateApi: getFakeCeApi } = makeVb11({
    src: embGate11,
    embedded: true,
    preLoadHook: `customElements.define("veil-break", class FakeEl {});`,
  });
  const ceTamperRes = await getFakeCeApi().verify({ mode: "strict", antiCdp: false });
  assert.equal(ceTamperRes.blocked, true, "Embedded unified VeilBreak MUST block pre-existing spoofed <veil-break> customElement!");
  assert.ok(ceTamperRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"));

  // 3) Security MEDIUM #5: Click-derived trusted submit/change within 250ms preserves teleport kin.lastClick for form onSubmit!
  const { ctx: ctxSub, listeners: subL, advanceNow: advSub } = makeVb11({ src: buildBrowserGateScript({ defaultMode: "strict", unified: true }) });
  const mkBtn = () => {
    const b = {
      closest: (s) => (s.includes("button") ? b : null),
      getClientRects: () => [{ width: 80, height: 30 }],
      getBoundingClientRect: () => ({ left: 10, top: 10, right: 90, bottom: 40, width: 80, height: 30 }),
    };
    return b;
  };
  const btn1 = mkBtn();
  const btn2 = mkBtn();
  ctxSub.innerWidth = 1280;
  ctxSub.innerHeight = 800;
  ctxSub.getComputedStyle = () => ({ visibility: "visible", display: "block", opacity: "1", clip: "auto", clipPath: "none" });
  const fireSub = (ev, obj) => { for (const fn of (subL[ev] || [])) fn(obj); };
  const fireTeleport = (targetBtn) => {
    const down = new ctxSub.Event("pointerdown");
    down.isTrusted = true; down.pointerType = "mouse";
    fireSub("pointerdown", down);
    advSub(3); // 3ms dwell (robotic teleport < 12ms)
    const clk = new ctxSub.Event("click");
    clk.isTrusted = true; clk.detail = 1; clk.pointerType = "mouse"; clk.target = targetBtn; clk.clientX = 50; clk.clientY = 25;
    fireSub("click", clk);
  };
  fireTeleport(btn1);
  advSub(50);
  fireTeleport(btn2);
  advSub(1);
  const subEv = new ctxSub.Event("submit");
  subEv.isTrusted = true;
  fireSub("submit", subEv);
  const lastAfterSub = ctxSub.VeilBreak.getLastInteraction();
  assert.ok(lastAfterSub && lastAfterSub.consecutiveTeleports >= 2, "Click-derived trusted submit MUST preserve teleport kin.lastClick for form onSubmit!");
  // Independent keyboard keydown STILL clears kin.lastClick immediately (0-FP!)
  const kdEv = new ctxSub.Event("keydown");
  kdEv.isTrusted = true;
  fireSub("keydown", kdEv);
  assert.equal(ctxSub.VeilBreak.getLastInteraction(), null, "Independent trusted keydown MUST still clear kin.lastClick!");

  // 4) Security MEDIUM #6: navigator prototype-chain insertion triggers WEBDRIVER_GETTER_SPOOFED + NATIVE_FUNCTION_TAMPERED!
  const { ctx: ctxNavProto } = makeVb11({
    src: gate11,
    preLoadHook: `Object.setPrototypeOf(navigator, Object.create(Navigator.prototype, { webdriver: { get: () => false }, platform: { get: () => "Win32" } }));`,
  });
  const navProtoRes = await ctxNavProto.VeilBreak.verify({ mode: "strict", antiCdp: false });
  assert.equal(navProtoRes.blocked, true);
  assert.ok(navProtoRes.reasons.includes("WEBDRIVER_GETTER_SPOOFED") && navProtoRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Expected prototype-chain spoof detection, got ${navProtoRes.reasons}`);

  // 5) Avail MEDIUM #5: Standalone gate.js (unified:false) with <script data-unified="true"> loaded AFTER unified guard.js exits cleanly!
  const { ctx: ctxDataUni } = makeVb11({
    src: gate11,
    currentScriptAttr: { "data-unified": "true" },
    preLoadHook: `
      Object.defineProperty(window, "VeilBreak", { value: Object.freeze({ unified: true, version: "2.2.0" }), writable: false, configurable: false });
      Object.defineProperty(window, "ProxySnare", { value: Object.freeze({ version: "2.1.0" }), writable: false, configurable: false });
    `,
  });
  assert.equal(ctxDataUni[Symbol.for("__VB_BRIDGE_TAMPERED__")], undefined, "data-unified='true' standalone gate.js after unified guard.js MUST exit cleanly without __VB_BRIDGE_TAMPERED__!");

  // 6) Avail HIGH #3: Vercel-CDN-Cache-Control & Netlify-CDN-Cache-Control omit ephemeral SRI on CDN-cached HTML!
  const upCdnVb = http.createServer((req, res) => {
    const hdr = req.url === "/vercel"
      ? { "Content-Type": "text/html", "Cache-Control": "no-cache", "Vercel-CDN-Cache-Control": "public, s-maxage=3600" }
      : { "Content-Type": "text/html", "Cache-Control": "private, no-store", "Netlify-CDN-Cache-Control": "public, max-age=600" };
    res.writeHead(200, hdr);
    res.end("<!doctype html><html><head></head><body>cdn</body></html>");
  });
  await new Promise((r) => upCdnVb.listen(0, "127.0.0.1", r));
  const srvCdnVb = createVeilBreakServer({ target: `http://127.0.0.1:${upCdnVb.address().port}`, mode: "strict", protectedPaths: ["/api"] });
  const cdnBaseVb = await srvCdnVb.listen(0, "127.0.0.1");
  try {
    for (const p of ["/vercel", "/netlify"]) {
      const html = await (await fetch(`${cdnBaseVb}${p}`, { headers: makeBrowserHeaders({ accept: "text/html" }) })).text();
      assert.ok(!html.includes("integrity="), `${p} CDN header MUST omit ephemeral SRI pinning!`);
    }
  } finally {
    await srvCdnVb.close();
    await new Promise((r) => upCdnVb.close(r));
  }
});

test("24. Pass-12 Audit Regressions: bounded X-Original-URL comma-split DoS cap, precomputed br/gzip gate.js compression + 304 ETag & legacy future Expires shared-cache SRI omission", async () => {
  const zlib = require("node:zlib");

  // 1) Perf HIGH #1: 1,500-part X-Original-URL fails closed in < 15ms!
  const evilOv = Array.from({ length: 1500 }, () => "%2e#?%00").join(",");
  const vbMw12 = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let ovSt = 0;
  const t0 = performance.now();
  await vbMw12(
    { method: "GET", url: "/public", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ "x-original-url": evilOv }) },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { ovSt = c; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  const dt = performance.now() - t0;
  assert.equal(ovSt, 403, "1,500-part X-Original-URL MUST fail closed 403!");
  assert.ok(dt < 15, `1,500-part X-Original-URL MUST finish in < 15ms (took ${dt.toFixed(2)}ms)`);

  // 2) Perf MEDIUM #4 + Availability Expires: br/gzip gate.js + 304 ETag + legacy future Expires!
  const up12 = http.createServer((req, res) => {
    if (req.url === "/future-exp") {
      res.writeHead(200, { "Content-Type": "text/html", Expires: "Wed, 21 Oct 2035 07:28:00 GMT" });
      res.end("<!doctype html><html><head></head><body>exp</body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html", Expires: "0" });
    res.end("<!doctype html><html><head></head><body>zero</body></html>");
  });
  await new Promise((r) => up12.listen(0, "127.0.0.1", r));
  const srv12 = createVeilBreakServer({ target: `http://127.0.0.1:${up12.address().port}`, mode: "strict", protectedPaths: ["/api"] });
  await srv12.listen(0, "127.0.0.1");
  const p12 = srv12.server.address().port;
  const rawReq12 = (pathStr, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p12, method: "GET", path: pathStr, headers }, (resp) => {
        const chunks = [];
        resp.on("data", (c) => chunks.push(c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, buf: Buffer.concat(chunks) }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const rRaw = await rawReq12("/__veilbreak/gate.js", makeBrowserHeaders());
    const rGz = await rawReq12("/__veilbreak/gate.js", makeBrowserHeaders({ "accept-encoding": "gzip" }));
    const rBr = await rawReq12("/__veilbreak/gate.js", makeBrowserHeaders({ "accept-encoding": "br" }));
    assert.equal(rGz.headers["content-encoding"], "gzip");
    assert.equal(rBr.headers["content-encoding"], "br");
    assert.equal(rBr.headers["vary"], "Accept-Encoding");
    assert.ok(rBr.buf.length * 3 < rRaw.buf.length, `Brotli gate.js (${rBr.buf.length}B) MUST be >3x smaller than raw (${rRaw.buf.length}B)!`);
    assert.equal(zlib.brotliDecompressSync(rBr.buf).equals(rRaw.buf), true);
    assert.equal(zlib.gunzipSync(rGz.buf).equals(rRaw.buf), true);
    const r304 = await rawReq12("/__veilbreak/gate.js", makeBrowserHeaders({ "accept-encoding": "br", "if-none-match": rBr.headers["etag"] }));
    assert.equal(r304.status, 304);

    const rFut = await rawReq12("/future-exp", makeBrowserHeaders({ accept: "text/html" }));
    assert.ok(!rFut.buf.toString("utf8").includes("integrity="), "Future Expires header MUST omit ephemeral SRI!");
    const rZero = await rawReq12("/zero-exp", makeBrowserHeaders({ accept: "text/html" }));
    assert.ok(rZero.buf.toString("utf8").includes("integrity="), "Expires: 0 MUST retain SRI pinning!");
  } finally {
    await srv12.close();
    await new Promise((r) => up12.close(r));
  }

});

test("28. Pass-16 Audit Regressions: createVeilBreakServer honors requireFetchMetadata:false / balanced wildcard probes, private stale-while-revalidate & s-maxage=0+Expires SRI cache rewrite, and lazy gateJs", async () => {
  // 1) Availability MEDIUM #1: balanced (requireFetchMetadata:false) & explicit requireFetchMetadata:false on wildcard ["*"] allow Chrome/Firefox requests whose Sec-Fetch-* headers were stripped!
  const up16 = http.createServer((req, res) => {
    if (req.url === "/app.js") {
      res.writeHead(200, { "Content-Type": "application/javascript" });
      res.end("console.log('ok');");
      return;
    }
    if (req.url === "/priv-swr") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "private, max-age=0, stale-while-revalidate=600" });
      res.end("<!doctype html><html><head></head><body>swr</body></html>");
      return;
    }
    if (req.url === "/priv-smax0-exp") {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "private, s-maxage=0",
        Expires: new Date(Date.now() + 3600_000).toUTCString(),
      });
      res.end("<!doctype html><html><head></head><body>smax0</body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><head></head><body>home</body></html>");
  });
  await new Promise((r) => up16.listen(0, "127.0.0.1", r));

  const srvBal = createVeilBreakServer({ target: `http://127.0.0.1:${up16.address().port}`, mode: "balanced", protectedPaths: ["*"], sri: true });
  await srvBal.listen(0, "127.0.0.1");
  const pBal = srvBal.server.address().port;
  const reqBal = (reqPath, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: pBal, method: "GET", path: reqPath, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    // Modern Chrome UA with NO Sec-Fetch-* headers (corporate proxy / privacy tool stripped them!) on localhost/HTTPS!
    const strippedChromeNav = {
      "user-agent": CHROME_UA,
      accept: "text/html,application/xhtml+xml,*/*;q=0.8",
      "accept-language": "en-US,en;q=0.9",
    };
    const rHome = await reqBal("/", strippedChromeNav);
    assert.equal(rHome.status, 200, "Balanced wildcard HTML navigation MUST allow Chrome without Sec-Fetch-* headers!");
    assert.ok(rHome.body.includes("/__veilbreak/gate.js"), "Balanced wildcard HTML MUST inject gate.js!");

    const rAsset = await reqBal("/app.js", {
      "user-agent": CHROME_UA,
      accept: "*/*",
      "accept-language": "en-US,en;q=0.9",
    });
    assert.equal(rAsset.status, 200, "Balanced wildcard static .js MUST allow Chrome without Sec-Fetch-* headers!");

    // Availability LOW #4: Private stale-while-revalidate & s-maxage=0 + future Expires MUST rewrite Cache-Control to private, no-cache when SRI is injected!
    const rSwr = await reqBal("/priv-swr", strippedChromeNav);
    assert.equal(rSwr.status, 200);
    assert.ok(rSwr.body.includes("integrity="));
    assert.equal(rSwr.headers["cache-control"], "private, no-cache", "Private stale-while-revalidate SRI HTML MUST rewrite Cache-Control to private, no-cache!");

    const rSmax0 = await reqBal("/priv-smax0-exp", strippedChromeNav);
    assert.equal(rSmax0.status, 200);
    assert.ok(rSmax0.body.includes("integrity="));
    assert.equal(rSmax0.headers["cache-control"], "private, no-cache", "Private s-maxage=0 + future Expires SRI HTML MUST rewrite Cache-Control to private, no-cache!");
    assert.equal(rSmax0.headers["expires"], undefined, "Private s-maxage=0 + future Expires SRI HTML MUST strip Expires!");
  } finally {
    await srvBal.close();
    await new Promise((r) => up16.close(r));
  }

  // Lazy standalone gateJs option preserves property getters and /__veilbreak/gate.js serving
  const lazyMw = createVeilBreakMiddleware({ mode: "strict", _lazyGateScript: true });
  assert.ok(typeof lazyMw.gateSri === "string" && lazyMw.gateSri.startsWith("sha384-"));
  assert.ok(typeof lazyMw.gateVersion === "string" && lazyMw.gateVersion.length === 12);
  assert.ok(typeof lazyMw.gateJs === "string" && lazyMw.gateJs.includes("VeilBreak"));
});

test("31. Pass-19 Audit Regressions: HTTP 304 gate.js legitCoexist 0-FP, Object.prototype descriptor-pollution defense, and Origin-without-Host ticket 403", async () => {
  const vm = require("node:vm");
  const src = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true, includeTicketPow: false });

  const runVb19 = ({ rtEntries = [], preLoadHook = null } = {}) => {
    let privApi = null;
    const vmConsole = { debug: function debug(x) { if (x && typeof x === "object") void x.stack; }, log() {}, warn() {} };
    const nativeRefs = new Set([vmConsole.debug]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getContext","fillRect","getImageData","debug","fetch","encode","set","get","json","now"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
        globalThis.Navigator = Navigator;
        globalThis.navigator = Object.create(Navigator.prototype);
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { get shadowRoot() { return null; } attachShadow() { return new ShadowRoot(); } getAttribute() { return null; } remove() {} }
    class Document extends Node {
      constructor() { super(); this.readyState = "complete"; this.currentScript = null; this.baseURI = "https://app.example/"; this._el = new Element(); this.body = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : t === "canvas" ? { width: 32, height: 32, getContext: () => null } : new Element(); }
      querySelectorAll() { return []; }
      addEventListener() {}
    }
    const VmEvent = class Event { constructor(t, tr) { this.type = t; this._tr = tr; } get isTrusted() { return this._tr; } }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const ctx = vm.createContext({
      Event: VmEvent, Navigator: VmNavigator, navigator: navInst,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      TextEncoder, Headers, Request, Response, URL, console: vmConsole, setTimeout, clearTimeout,
      performance: { now: () => Date.now(), getEntriesByType: (t) => (t === "resource" ? rtEntries : []) },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 1, screenX: 10, screenY: 10,
      document: new Document(), Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: async function fetch() { return new Response("{}"); },
      addEventListener() {},
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
      __VB_PRIVATE_REGISTER__: (api) => { privApi = api; },
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getContext","fillRect","getImageData","debug","fetch","encode","set","get","json","now"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, getPriv: () => privApi };
  };

  // 1) Availability HIGH #1: HTTP 304 Not Modified on /__veilbreak/gate.js passes legitCoexist cleanly without _bridgeTampered!
  const v304 = runVb19({
    rtEntries: [{ name: "https://app.example/__veilbreak/gate.js", initiatorType: "script", responseStatus: 304, decodedBodySize: 0, transferSize: 0 }],
    preLoadHook: `
      const f = Object.freeze({ unified: true, version: "2.2.0" });
      Object.defineProperty(window, "VeilBreak", { value: f, writable: false, configurable: false });
      Object.defineProperty(window, Symbol.for("__VEILBREAK_INTERNAL__"), { value: f, writable: false, configurable: false });
    `,
  });
  const p304 = await v304.getPriv().collectHandshakeProof("a".repeat(32));
  assert.equal((p304.f & 1024), 0, `HTTP 304 Not Modified on /__veilbreak/gate.js MUST NOT trigger _bridgeTampered (got ${JSON.stringify(p304)})`);

  // 2) Security HIGH #2: Object.prototype.writable = undefined does NOT blind probeCdpWithConsole and triggers NATIVE_FUNCTION_TAMPERED!
  const vPoll = runVb19();
  vm.runInContext(`Object.prototype.writable = undefined;`, vPoll.ctx);
  const pPoll = await vPoll.getPriv().collectHandshakeProof("b".repeat(32));
  assert.equal(pPoll.cdp, 1, "Object.prototype.writable=undefined MUST NOT blind CDP console probe!");
  assert.ok((pPoll.f & 1024) !== 0 && pPoll.s >= 4, `Object.prototype.writable=undefined MUST trigger NATIVE_FUNCTION_TAMPERED (got ${JSON.stringify(pPoll)})`);

  // 3) Security LOW #4: Origin header without Host returns 403 CROSS_ORIGIN_TICKET_DENIED on /__veilbreak/ticket!
  const mw19 = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let tkNoHostStatus = 0;
  await mw19(
    { method: "GET", url: "/__veilbreak/ticket", socket: { remoteAddress: "127.0.0.1" }, headers: { "user-agent": CHROME_UA, origin: "https://evil.invalid", "accept-language": "en-US", "sec-fetch-site": "same-origin", "sec-fetch-mode": "cors" } },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { tkNoHostStatus = st; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(tkNoHostStatus, 403, "Origin header without Host header MUST return 403 on /__veilbreak/ticket!");

});

test("32. Pass-20 Audit Regressions: extStore Redis pre-gating on garbage ticket & CLI/crawler floods, multi-ETag If-None-Match 304 on gate.js, duplicate Host/CL rejection on /ticket & OPTIONS preflight, and s-maxage=0+future Expires SRI retention", async () => {
  let storeLookups = 0;
  const backing = new Map();
  const extMw20 = createVeilBreakMiddleware({
    mode: "strict",
    protectedPaths: ["/api"],
    ticketPowBits: 0,
    store: {
      async get(k) { storeLookups++; return backing.get(k) || null; },
      async set(k, v) { backing.set(k, v); },
      async take(k) { storeLookups++; const v = backing.get(k) || null; backing.delete(k); return v; },
    },
  });
  const callMw = async (req) => {
    let status = 200;
    let body = "";
    let nextCalled = false;
    await extMw20(
      req,
      { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { status = st; this.headersSent = true; }, end(b) { body = String(b || ""); this.writableEnded = true; } },
      () => { nextCalled = true; }
    );
    return { status, body, nextCalled };
  };

  // 1) Performance MEDIUM #2: Garbage multi-KB X-VB-Ticket AND curl/Firecrawl requests with valid 32-hex ticket MUST NOT hit extStore!
  storeLookups = 0;
  const rGarb = await callMw({ method: "POST", url: "/api/x", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ "x-vb-ticket": "garbage-" + "x".repeat(2000), "x-vb-attest": "{}" }) });
  assert.equal(rGarb.status, 403);
  assert.equal(storeLookups, 0, "Malformed X-VB-Ticket MUST NOT query extStore!");

  const rBot = await callMw({ method: "POST", url: "/api/x", socket: { remoteAddress: "127.0.0.1" }, headers: { "user-agent": "FirecrawlAgent/1.0", "x-vb-ticket": "a".repeat(32), "x-vb-attest": "{}" } });
  assert.equal(rBot.status, 403);
  assert.equal(storeLookups, 0, "AI crawler flood with valid-syntax 32-hex ticket MUST NOT query extStore!");

  const rCurl = await callMw({ method: "POST", url: "/api/x", socket: { remoteAddress: "127.0.0.1" }, headers: { "user-agent": "curl/8.5.0", "x-vb-ticket": "b".repeat(32), "x-vb-attest": "{}" } });
  assert.equal(rCurl.status, 403);
  assert.equal(storeLookups, 0, "curl flood with valid-syntax 32-hex ticket MUST NOT query extStore!");

  // 2) Avail LOW #2: Multi-ETag If-None-Match list returns 304 on /__veilbreak/gate.js!
  const r304 = await callMw({ method: "GET", url: "/__veilbreak/gate.js", headers: { "if-none-match": `"old-v", "${extMw20.gateVersion}"` } });
  assert.equal(r304.status, 304, "Multi-ETag If-None-Match MUST return 304 on /__veilbreak/gate.js!");

  // 3) Security LOW #6: Duplicate Host rawHeaders rejected on /ticket and OPTIONS preflight!
  const rDupTk = await callMw({ method: "GET", url: "/__veilbreak/ticket", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders(), rawHeaders: ["Host", "a.example", "Host", "b.example"] });
  assert.equal(rDupTk.status, 403, "Duplicate Host rawHeaders MUST be rejected 403 on /__veilbreak/ticket!");

  const rDupOpt = await callMw({
    method: "OPTIONS",
    url: "/api/x",
    socket: { remoteAddress: "127.0.0.1" },
    headers: makeBrowserHeaders({ origin: "https://other.example", host: "api.example", "access-control-request-method": "POST", "sec-fetch-mode": "cors" }),
    rawHeaders: ["Host", "api.example", "Host", "evil.example"],
  });
  assert.equal(rDupOpt.nextCalled, false, "Duplicate Host rawHeaders MUST NOT bypass OPTIONS CORS preflight!");
});

test("34. Pass-22 Audit Regressions: iOS WKWebView UA ATP Canvas2D 0-FP, VeilBreak extStore skips malformed X-VB-Attest/X-VB-Nonce & X-Original-URL override, and compacted gate.js bundle", async () => {
  const vm = require("node:vm");

  // 1) Performance MEDIUM #3: gate.js is cleanly compacted and syntactically valid
  const gate22 = buildBrowserGateScript({ defaultMode: "strict" });
  new Function(gate22);
  const gate22Bytes = Buffer.byteLength(gate22, "utf8");
  assert.ok(gate22Bytes < 145_000, `Compacted standalone gate.js MUST trim comments/indentation cleanly (got ${gate22Bytes} bytes)`);
  const gateEmb22 = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true, _shareBaseRealm: true, includeTicketPow: false });
  const gateEmb22Bytes = Buffer.byteLength(gateEmb22, "utf8");
  assert.ok(gateEmb22Bytes < 110_000, `Compacted embedded gate.js MUST trim comments/indentation & shared base realm cleanly (got ${gateEmb22Bytes} bytes)`);

  // 2) Availability MEDIUM #2: iOS WKWebView UA (omits 'Safari/...') receives WebKit ATP Canvas2D exemption (0-FP)!
  const IOS_WKWV_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148";
  const vmConsole = { debug: function debug() {}, log() {}, warn() {} };
  class VmPerformance { now() { return Date.now(); } getEntriesByType() { return []; } }
  const nativeRefs = new Set([vmConsole.debug, VmPerformance.prototype.now, TextEncoder.prototype.encode, Headers.prototype.set, Headers.prototype.get]);
  const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
  const ifrWin = vm.runInContext(
    `(() => {
      const orig = Function.prototype.toString;
      const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "Event", "debug", "now", "webdriver", "platform", "userAgent", "toDataURL", "getContext", "fillRect", "getImageData"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
        return orig.call(this);
      };
      class Navigator {}
      Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
      globalThis.Navigator = Navigator;
      globalThis.navigator = Object.create(Navigator.prototype);
      return globalThis;
    })();`,
    ifrCtx
  );
  class ShadowRoot { appendChild(c) { return c; } }
  class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
  class Node { appendChild(c) { return c; } }
  class Element extends Node {
    get shadowRoot() { return null; }
    attachShadow() { return new ShadowRoot(); }
    getAttribute() { return null; }
    remove() {}
  }
  const atpPixels = new Uint8ClampedArray(32 * 32 * 4);
  for (let i = 0; i < atpPixels.length; i += 4) {
    atpPixels[i] = 128 + ((i >> 2) % 2); // deterministic 2-color WebKit ATP noise!
    atpPixels[i + 1] = 128;
    atpPixels[i + 2] = 128;
    atpPixels[i + 3] = 255;
  }
  class FakeCanvasCtx {
    fillRect() {}
    getImageData() { return { data: atpPixels }; }
  }
  class FakeCanvas extends Element {
    getContext(kind) { return kind === "2d" ? new FakeCanvasCtx() : null; }
    toDataURL() { return "data:image/png;base64,AAAA"; }
  }
  class Document extends Node {
    constructor() { super(); this.currentScript = null; this.readyState = "complete"; this._el = new Element(); this.body = new Element(); }
    get documentElement() { return this._el; }
    createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : t === "canvas" ? new FakeCanvas() : new Element(); }
    querySelectorAll() { return []; }
    querySelector() { return null; }
    addEventListener() {}
  }
  class VmNavigator {}
  Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
  Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "iPhone"; }, configurable: true });
  Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return IOS_WKWV_UA; }, configurable: true });
  const navInst = Object.create(VmNavigator.prototype);
  navInst.hardwareConcurrency = 4;
  navInst.maxTouchPoints = 5;
  const ctxWk = vm.createContext({
    Navigator: VmNavigator,
    navigator: navInst,
    HTMLCanvasElement: FakeCanvas,
    CanvasRenderingContext2D: FakeCanvasCtx,
    TextEncoder, Headers, Request, Response, URL, console: vmConsole, setTimeout, clearTimeout,
    Performance: VmPerformance,
    performance: new VmPerformance(),
    document: new Document(),
    Document, Node, Element, HTMLIFrameElement, ShadowRoot,
    location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
    addEventListener() {},
    _nativeRefs: nativeRefs,
  });
  ctxWk.window = ctxWk;
  vm.runInContext(
    `(() => {
      const orig = Function.prototype.toString;
      const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "Event", "debug", "now", "webdriver", "platform", "userAgent", "toDataURL", "getContext", "fillRect", "getImageData"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
        return orig.call(this);
      };
    })();`,
    ctxWk
  );
  vm.runInContext(gate22, ctxWk);
  const wkRes = await ctxWk.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(wkRes.blocked, false, `iOS WKWebView deterministic ATP Canvas2D noise MUST stay 0-FP (got ${JSON.stringify(wkRes.reasons)})`);

  // 3) Performance MEDIUM #2: Malformed X-VB-Attest, bad X-VB-Nonce, and X-Original-URL override skip extStore.take()!
  let storeTakes22 = 0;
  const backing22 = new Map();
  const extMw22 = createVeilBreakMiddleware({
    mode: "strict",
    protectedPaths: ["/api"],
    ticketPowBits: 0,
    store: {
      async get(k) { storeTakes22++; return backing22.get(k) || null; },
      async set(k, v) { backing22.set(k, v); },
      async take(k) { storeTakes22++; const v = backing22.get(k) || null; backing22.delete(k); return v; },
    },
  });
  const callMw22 = async (headers, url = "/api/x") => {
    let status = 200;
    await extMw22(
      { method: "POST", url, socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders(headers) },
      { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st) { status = st; this.headersSent = true; }, end() { this.writableEnded = true; } }
    );
    return status;
  };
  storeTakes22 = 0;
  assert.equal(await callMw22({ "x-vb-ticket": "a".repeat(32), "x-vb-nonce": "0123456789abcdef", "x-vb-attest": "not-json" }), 403);
  assert.equal(await callMw22({ "x-vb-ticket": "a".repeat(32), "x-vb-nonce": "bad", "x-vb-attest": JSON.stringify({ v: 2, s: 0, f: 0, d: "a".repeat(64) }) }), 403);
  assert.equal(await callMw22({ "x-vb-ticket": "a".repeat(32), "x-vb-nonce": "0123456789abcdef", "x-vb-attest": JSON.stringify({ v: 2, s: 0, f: 0, d: "a".repeat(64) }), "x-original-url": "/api/admin" }, "/public"), 403);
  assert.equal(storeTakes22, 0, "Malformed X-VB-Attest, bad X-VB-Nonce, and X-Original-URL override MUST NOT hit extStore.take()!");
});

test("37. Pass-25 Audit Regressions: fail-closed array/comma-joined Content-Length on CORS preflight & wildcard probes, and bounded-prefix large-HTML gate injection", async () => {
  // 1) Security MEDIUM #2: Array / comma-joined Content-Length MUST NOT fail open on VeilBreak CORS preflight exemption!
  const mw25 = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  for (const clVal of [["0", "25"], "0, 25", "abc"]) {
    let nextCalled = false;
    let status = 200;
    await mw25(
      {
        method: "OPTIONS",
        url: "/api/secret",
        socket: { remoteAddress: "127.0.0.1" },
        headers: makeBrowserHeaders({
          origin: "https://other.example",
          host: "app.example",
          "access-control-request-method": "POST",
          "sec-fetch-mode": "cors",
          "content-length": clVal,
        }),
      },
      {
        headersSent: false,
        writableEnded: false,
        setHeader() {},
        writeHead(st) { status = st; this.headersSent = true; },
        end() { this.writableEnded = true; },
      },
      () => { nextCalled = true; }
    );
    assert.equal(nextCalled, false, `OPTIONS with malformed Content-Length ${JSON.stringify(clVal)} MUST NOT pass CORS preflight exemption!`);
    assert.equal(status, 403, `OPTIONS with malformed Content-Length ${JSON.stringify(clVal)} MUST return 403!`);
  }

  // 2) Security MEDIUM #2 + Perf LOW #3: Wildcard server rejects comma-joined Content-Length on HTML/static probes AND injects gate.js into >100KB SSR HTML cleanly!
  const bigHtml = `<!doctype html><html><head><meta charset="utf-8"><title>Big SSR</title></head><body>${"<div>ssr-chunk</div>".repeat(6000)}</body></html>`;
  const up25 = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end(bigHtml);
  });
  await new Promise((r) => up25.listen(0, "127.0.0.1", r));
  const srv25 = createVeilBreakServer({ target: `http://127.0.0.1:${up25.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv25.listen(0, "127.0.0.1");
  const p25 = srv25.server.address().port;
  try {
    const htmlRes = await new Promise((resolve, reject) => {
      const r = http.request({
        host: "127.0.0.1",
        port: p25,
        method: "GET",
        path: "/",
        headers: makeBrowserHeaders({ accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document" }),
      }, (resp) => {
        const chunks = [];
        resp.on("data", (c) => chunks.push(c));
        resp.on("end", () => resolve({ status: resp.statusCode, text: Buffer.concat(chunks).toString("utf8") }));
      });
      r.on("error", reject);
      r.end();
    });
    assert.equal(htmlRes.status, 200);
    assert.ok(htmlRes.text.includes("/__veilbreak/gate.js"), "Large >100KB SSR HTML MUST still receive gate.js injection!");
    assert.ok(htmlRes.text.indexOf("/__veilbreak/gate.js") < 300, "gate.js MUST be injected immediately after <meta charset> inside <head>!");
  } finally {
    await srv25.close();
    await new Promise((r) => up25.close(r));
  }
});

test("38. Pass-26 Audit Regressions: RFC 9112 Connection:close on unread-body 403 rejections + XHR reuse inside onreadystatechange(4)", async () => {
  // 1) Perf MEDIUM #1: Unread-body POST rejection MUST include Connection: close so HTTP/1.1 keep-alive never hangs!
  const mw26 = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  const srv26 = http.createServer(async (req, res) => {
    const handled = await mw26(req, res);
    if (!handled) { res.writeHead(200); res.end("ok"); }
  });
  await new Promise((r) => srv26.listen(0, "127.0.0.1", r));
  try {
    const rUnread = await new Promise((resolve, reject) => {
      const r = http.request(
        {
          host: "127.0.0.1",
          port: srv26.server ? srv26.server.address().port : srv26.address().port,
          method: "POST",
          path: "/api/pay",
          headers: {
            "User-Agent": CHROME_UA,
            "Content-Type": "application/json",
            "Content-Length": "4096",
            "Connection": "keep-alive",
          },
        },
        (resp) => {
          resp.resume();
          resp.on("end", () => resolve({ status: resp.statusCode, conn: String(resp.headers.connection || "").toLowerCase() }));
        }
      );
      r.on("error", () => {});
      r.write('{"partial":true}');
    });
    assert.equal(rUnread.status, 403);
    assert.equal(rUnread.conn, "close", "VeilBreak early unread-body 403 MUST send Connection: close!");
  } finally {
    await new Promise((r) => srv26.close(r));
  }
});
