"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");

const {
  evaluateTelemetry,
  buildAttestation,
  verifyAttestation,
  verifyHandshakeProof,
  buildBrowserGateScript,
  buildPlaygroundHtml,
  createVeilBreakMiddleware,
  createVeilBreakServer,
  compileNaturalLanguage,
} = require("../src/index.js");

const {
  CHROME_UA,
  makeBrowserHeaders,
  resolvePortableTscBin,
  linkTypePackagesForTsc,
} = require("./helpers.js");

test("7. Natural-language compiler fixes, browser SDK observe/antiCdp/syntax, and playground XSS-safe escaping", () => {
  // Slashes in "Brave/LibreWolf" must NOT hijack protectedPaths!
  const p1 = compileNaturalLanguage("protect http://localhost:3000 on port 9090 while keeping Brave/LibreWolf working");
  assert.equal(p1.intent, "protect");
  assert.equal(p1.options.mode, "balanced");
  assert.equal(p1.options.port, 9090);
  assert.deepEqual(p1.options.protectedPaths, ["/api"]);

  // "disable playground" MUST NOT turn off VeilBreak protection!
  const pDis = compileNaturalLanguage("block stealth browsers on http://localhost:3000 and disable playground behind nginx");
  assert.equal(pDis.options.mode, "strict");
  assert.equal(pDis.options.trustProxy, "127.0.0.1");

  // "do not block, monitor" and "observe mode" compile safely to monitor!
  assert.equal(compileNaturalLanguage("do not block users on http://localhost:3000, just monitor").options.mode, "monitor");
  assert.equal(compileNaturalLanguage("protect /api in observe mode on localhost:4000").options.mode, "monitor");
  assert.equal(compileNaturalLanguage("protect /api in observe mode on localhost:4000").options.target, "http://localhost:4000");

  // Negated monitor stays strict; "react app on port 8080" stays protect (not snippet!)
  assert.equal(compileNaturalLanguage("do not monitor, block strictly on http://localhost:3000").options.mode, "strict");
  assert.equal(compileNaturalLanguage("protect my react app on port 8080").intent, "protect");
  assert.throws(() => compileNaturalLanguage("demo on port 99999"));
  assert.throws(() => compileNaturalLanguage("protect ftp://127.0.0.1:21"));

  const p3 = compileNaturalLanguage("show me a demo on port 9999");
  assert.equal(p3.intent, "demo");
  assert.equal(p3.options.port, 9999);

  // Browser SDK parses cleanly with RegExp, observe mode, antiCdp=false, and includes XMLHttpRequest wrapping
  const js = buildBrowserGateScript({
    defaultMode: "observe",
    antiCdp: false,
    protectedPaths: ["/api", /^\/v\d+\/data/i],
  });
  new Function(js);
  assert.ok(js.includes("XMLHttpRequest.prototype.send"));
  assert.ok(js.includes('s === "observe"'));

  // Playground HTML escapes </script> breakouts safely
  const pg = buildPlaygroundHtml({ mode: "</script><script>alert(1)//", basePath: "/__veilbreak/" });
  assert.ok(!pg.includes("</script><script>alert(1)"));
  assert.ok(pg.includes('src="/__veilbreak/gate.js"'));
});

test("76. v2.2.0 Hardening, SDK/Playground 15-Invariant Sync, Full .d.ts Parity, CLI Overrides/Gate & Standalone Release Bundle", async () => {
  const vmMod = require("node:vm");
  const cryptoMod = require("node:crypto");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const cpMod = require("node:child_process");
  const rootExports = require("../src/index.js");
  const probesExports = require("../src/probes.js");

  // 1) Runtime root vs subpath export parity (checkUnprotectedCrawlerOrCli, evaluateRequestHeaders, CLEAN_ASCII_PATH_RE, compileProtectedPathRules)
  for (const fnName of [
    "checkUnprotectedCrawlerOrCli",
    "evaluateRequestHeaders",
    "compileProtectedPathRules",
  ]) {
    assert.equal(Object.hasOwn(probesExports, fnName), true, `src/probes.js MUST own export ${fnName}`);
    assert.equal(typeof probesExports[fnName], "function", `src/probes.js export ${fnName} MUST be a function`);
    assert.strictEqual(rootExports[fnName], probesExports[fnName], `src/index.js MUST re-export ${fnName}`);
  }
  assert.equal(Object.hasOwn(probesExports, "CLEAN_ASCII_PATH_RE"), true);
  assert.equal(probesExports.CLEAN_ASCII_PATH_RE instanceof RegExp, true);
  assert.strictEqual(rootExports.CLEAN_ASCII_PATH_RE, probesExports.CLEAN_ASCII_PATH_RE);
  const unionSubpathKeys = new Set([
    ...Object.keys(require("../src/presets.js")),
    ...Object.keys(require("../src/probes.js")),
    ...Object.keys(require("../src/rate-limit.js")),
    ...Object.keys(require("../src/middleware.js")),
    ...Object.keys(require("../src/browser-sdk.js")),
    ...Object.keys(require("../src/nl.js")),
  ]);
  assert.deepEqual(
    Object.keys(rootExports).sort(),
    [...unionSubpathKeys].sort(),
    "Root exports MUST match the exact union of subpath exports"
  );

  // 2) Byte caps: standalone gate.js < 145_000 bytes & embedded unified gate.js < 110_000 bytes; policyLocked option works with 0 byte overhead
  const defaultGate = buildBrowserGateScript({ defaultMode: "strict" });
  const lockedGate = buildBrowserGateScript({ defaultMode: "strict", policyLocked: true });
  const unifiedEmbeddedGate = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true });
  assert.ok(Buffer.byteLength(defaultGate, "utf8") < 145_000, "Standalone gate.js MUST stay < 145,000 bytes");
  assert.ok(Buffer.byteLength(unifiedEmbeddedGate, "utf8") < 110_000, "Embedded unified gate.js MUST stay < 110,000 bytes");
  assert.ok(defaultGate.includes("const POLICY_LOCKED = false;"));
  assert.ok(lockedGate.includes("const POLICY_LOCKED = true;"));

  // 3) Playground 20-invariant matrix + allowDevTools forwarding + 0 stale 14-invariant strings
  const pgPlain = buildPlaygroundHtml({ mode: "strict" });
  assert.ok(pgPlain.includes("20-Invariant") && pgPlain.includes("Headless Software WebGL") && pgPlain.includes("Hardware Spec & GPU Vendor Coherence"));
  assert.ok(!pgPlain.includes("data-allow-devtools="));
  const pgDev = buildPlaygroundHtml({ mode: "strict", allowDevTools: true });
  assert.ok(
    pgDev.includes('data-allow-devtools="true"') &&
      (pgDev.includes('"allowDevTools": true') || pgDev.includes("allowDevTools: true"))
  );
  const mwDevPg = createVeilBreakMiddleware({ mode: "strict", allowDevTools: true });
  let mwPgHtml = "";
  await mwDevPg(
    { method: "GET", url: "/__veilbreak/playground", headers: {} },
    { headersSent: false, writableEnded: false, writeHead() { this.headersSent = true; }, end(b) { mwPgHtml = Buffer.isBuffer(b) ? b.toString("utf8") : String(b || ""); this.writableEnded = true; } }
  );
  assert.ok(mwPgHtml.includes('data-allow-devtools="true"') && mwPgHtml.includes("Headless Software WebGL"));

  for (const rel of [
    "src/browser-sdk.js",
    "bin/veilbreak.js",
    "src/nl.js",
    "docs/getting-started-beginners.md",
    "assets/veilbreak-flow-dark.svg",
    "assets/veilbreak-flow-light.svg",
    "assets/veilbreak-arch-dark.svg",
    "assets/veilbreak-arch-light.svg",
  ]) {
    const txt = fsMod.readFileSync(pathMod.resolve(__dirname, "..", rel), "utf8");
    assert.ok(!/14[- ](?:invariant|passive)/i.test(txt), `${rel} MUST NOT contain stale 14-invariant label`);
  }

  // 4) Probes hardening: oversized p/wr/ch rejection, empty-platform contradiction in verifyAttestation, case-insensitive headersPrevalidated, docs sync
  const longPlat = "Linux x86_64 " + "x".repeat(40); // length > 48
  const badPlatDigest = probesExports.sha256Hex(`VB_ATTEST_V2|tk-1|nonce-12345678|0|0|${longPlat}`);
  const vLongP = verifyAttestation({
    mode: "strict",
    headers: makeBrowserHeaders(),
    ticket: "tk-1",
    nonce: "nonce-12345678",
    attest: { v: 2, s: 0, f: 0, p: longPlat, d: badPlatDigest },
  });
  assert.equal(vLongP.blocked, true);
  assert.ok(vLongP.reasons.includes("ATTEST_INVALID"), `pRaw.length > 48 MUST fail ATTEST_INVALID (got ${vLongP.reasons})`);

  const emptyPlatAtt = buildAttestation({ mode: "strict", ticket: "tk-ep", nonce: "nonce-ep-1234", telemetry: { platform: "" } });
  const vEmptyStrict = verifyAttestation({ mode: "strict", headers: makeBrowserHeaders(), ticket: "tk-ep", nonce: "nonce-ep-1234", attest: emptyPlatAtt });
  assert.equal(vEmptyStrict.blocked, true);
  assert.ok(vEmptyStrict.reasons.includes("OS_PLATFORM_CONTRADICTION"), "Desktop UA + empty platform MUST flag OS_PLATFORM_CONTRADICTION in strict mode");
  const vEmptyBal = verifyAttestation({ mode: "balanced", headers: makeBrowserHeaders(), ticket: "tk-ep", nonce: "nonce-ep-1234", attest: emptyPlatAtt });
  assert.ok(!vEmptyBal.reasons.includes("OS_PLATFORM_CONTRADICTION"));

  for (const badHs of [
    { ch: "a".repeat(65), p: "Linux x86_64", wr: "ANGLE" },
    { ch: "chal-ok", p: "L".repeat(49), wr: "ANGLE" },
    { ch: "chal-ok", p: "Linux x86_64", wr: "R".repeat(65) },
  ]) {
    const d = probesExports.sha256Hex(`VB_HS_V3|${badHs.ch}|0|0|${badHs.p}|0|${badHs.wr}|1|10`);
    const vr = verifyHandshakeProof({
      mode: "strict",
      headers: makeBrowserHeaders(),
      expectedChallenge: badHs.ch,
      proof: { v: 3, ch: badHs.ch, s: 0, f: 0, p: badHs.p, cdp: 0, wr: badHs.wr, wk: 1, ms: 10, d },
    });
    assert.equal(vr.blocked, true);
    assert.ok(vr.reasons.includes("BROWSER_PROOF_INVALID"), `Oversized handshake field MUST fail BROWSER_PROOF_INVALID (got ${vr.reasons})`);
  }

  const preHdrRes = probesExports.evaluateRequestHeaders(
    {
      "User-Agent": CHROME_UA,
      "Sec-CH-UA": '"Chromium";v="158", " Not A;Brand";v="99"',
    },
    { headersPrevalidated: true }
  );
  assert.equal(preHdrRes.uaLinux, true);
  assert.ok(preHdrRes.reasons.includes("SEC_CH_UA_GREASE_LIE"));

  const docSpec = fsMod.readFileSync(pathMod.resolve(__dirname, "..", "docs/invariants-and-threat-model.md"), "utf8");
  assert.ok(docSpec.includes("| `FETCH_METADATA_MISSING` | `+4` |"));
  assert.ok(docSpec.includes("`METHOD_OVERRIDE_DENIED` | `+6`"));
  assert.ok(docSpec.includes("`OS_HEADER_CONTRADICTION`"));
  assert.ok(docSpec.includes("`SEC_CH_UA_GREASE_LIE`"));

  // 5) NL negation guard & bracketed IPv6 URLs
  for (const negSentence of [
    "do not disable protection on http://localhost:3000",
    "don't turn off veilbreak on http://localhost:3000",
    "never turn off the gate on http://localhost:3000",
  ]) {
    const plan = compileNaturalLanguage(negSentence);
    assert.equal(plan.options.mode, "strict", `'${negSentence}' MUST NOT compile to mode='off'`);
  }
  assert.equal(compileNaturalLanguage("turn off veilbreak on http://localhost:3000").options.mode, "off");
  assert.equal(compileNaturalLanguage("turn off veilbreak on http://localhost:3000").options.mode, "off");

  const ipv6Plan = compileNaturalLanguage("protect http://[::1]:3000/v2 on port 8080");
  assert.equal(ipv6Plan.options.target, "http://[::1]:3000/v2");
  assert.deepEqual(ipv6Plan.options.protectedPaths, ["/api"], "IPv6 URL path /v2 MUST be stripped from withoutUrls");
  assert.equal(compileNaturalLanguage("protect http://[::1]").options.target, "http://[::1]");

  // 6) External store delete/del race protection (fail-closed on 0, false, undefined; pass on true/positive) & attShapeOk 0xffff mask
  const storeMap = new Map();
  let getHits = 0;
  let deleteReturnOverride = null;
  const raceStore = {
    async get(k) { getHits++; return storeMap.get(k); },
    async set(k, v) { storeMap.set(k, v); },
    async del(k) {
      if (deleteReturnOverride !== null) return deleteReturnOverride();
      return storeMap.delete(k) ? 1 : 0;
    },
  };
  const mwExt = createVeilBreakMiddleware({ mode: "strict", store: raceStore, protectedPaths: ["/api"] });
  const mintExtTicket = async () => {
    let body = "";
    await mwExt(
      { method: "GET", url: "/__veilbreak/ticket", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders() },
      { headersSent: false, writableEnded: false, setHeader() {}, writeHead() { this.headersSent = true; }, end(b) { body = String(b || ""); this.writableEnded = true; } }
    );
    return JSON.parse(body);
  };
  const mintedTk = await mintExtTicket();

  // Oversized attest.f > DEFINED_FLAG_MASK (0x1fffff) MUST skip extStore.get completely!
  getHits = 0;
  let badFlagSt = 0;
  await mwExt(
    {
      method: "GET",
      url: "/api/data",
      socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({
        "x-vb-ticket": mintedTk.ticket,
        "x-vb-nonce": "0123456789abcdef",
        "x-vb-attest": JSON.stringify({ v: 2, s: 0, f: 0x200000, p: "Linux x86_64", d: "a".repeat(64) }),
      }),
    },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { badFlagSt = c; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(badFlagSt, 403);
  assert.equal(getHits, 0, "attest.f > DEFINED_FLAG_MASK (0x1fffff) MUST be rejected before extStore.get()");

  const validAtt = buildAttestation({
    mode: "strict",
    ticket: mintedTk.ticket,
    nonce: "0123456789abcdef",
    challenge: mintedTk.challenge,
    difficulty: mintedTk.difficulty,
    method: "GET",
    path: "/api/data",
    telemetry: { platform: "Linux x86_64" },
  });
  for (const [label, retVal] of [["0", 0], ["false", false], ["undefined", undefined]]) {
    deleteReturnOverride = () => retVal;
    let raceSt = 0;
    let raceBody = "";
    await mwExt(
      {
        method: "GET",
        url: "/api/data",
        socket: { remoteAddress: "127.0.0.1" },
        headers: makeBrowserHeaders({
          "x-vb-ticket": mintedTk.ticket,
          "x-vb-nonce": "0123456789abcdef",
          "x-vb-attest": JSON.stringify(validAtt),
        }),
      },
      { headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { raceSt = c; this.headersSent = true; }, end(b) { raceBody = String(b || ""); this.writableEnded = true; } }
    );
    assert.equal(raceSt, 403, `extStore.del() returning ${label} MUST fail closed`);
    assert.ok(JSON.parse(raceBody).reasons.includes("TICKET_REPLAYED_OR_INVALID"));
  }
  deleteReturnOverride = null;
  let passNext = false;
  await mwExt(
    {
      method: "GET",
      url: "/api/data",
      socket: { remoteAddress: "127.0.0.1" },
      headers: makeBrowserHeaders({
        "x-vb-ticket": mintedTk.ticket,
        "x-vb-nonce": "0123456789abcdef",
        "x-vb-attest": JSON.stringify(validAtt),
      }),
    },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead() { this.headersSent = true; }, end() { this.writableEnded = true; } },
    () => { passNext = true; }
  );
  assert.equal(passNext, true, "extStore.del() returning 1 MUST allow valid single-use ticket");

  // 6b) Browser SDK: pre-await passive click capture across >250ms cold probe & overrideMimeType invalid->application/octet-stream for blob
  {
    let fakeClock = 1000;
    const listeners = new Map();
    let resolveWorker = null;
    class DelayedWorker {
      constructor() {
        resolveWorker = () => {
          fakeClock += 400; // Cold probe exceeds 250ms passive click TTL!
          if (typeof this._onmsg === "function") {
            this._onmsg({ data: { ua: CHROME_UA, pl: "Linux x86_64", hw: 8, wd: false, oc: 1, wr: "" } });
          }
        };
      }
      set onmessage(fn) { this._onmsg = fn; }
      get onmessage() { return this._onmsg || null; }
      set onerror(fn) { this._onerr = fn; }
      get onerror() { return this._onerr || null; }
      postMessage() {}
      terminate() {}
    }
    class Ev76 { constructor(type, trusted = false) { this.type = type; this._tr = trusted; this.detail = 1; } get isTrusted() { return this._tr; } }
    class EvTgt76 {
      constructor() { this._l = new Map(); }
      addEventListener(tp, fn) { const a = this._l.get(tp) || []; a.push(fn); this._l.set(tp, a); }
      removeEventListener(tp, fn) { const a = this._l.get(tp); if (a) this._l.set(tp, a.filter((f) => f !== fn)); }
      dispatchEvent(ev) { const h = this[`on${ev.type}`]; if (typeof h === "function") h.call(this, ev); for (const fn of (this._l.get(ev.type) || []).slice()) fn.call(this, ev); return true; }
    }
    class MockXhr76 extends EvTgt76 {
      constructor() { super(); this.readyState = 0; this.status = 0; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EvTgt76(); }
      open() { this.readyState = 1; }
      setRequestHeader() {}
      overrideMimeType() {}
      abort() { this.readyState = 0; }
      send() {}
    }
    const sdkCode = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], antiCdp: false });
    const btnEl = {
      closest: (sel) => (sel.includes("button") ? btnEl : null),
      getClientRects: () => [{ width: 80, height: 32 }],
      getBoundingClientRect: () => ({ left: 10, top: 10, right: 90, bottom: 42, width: 80, height: 32 }),
    };
    const sb = {
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement: () => ({ style: {}, remove() {} }) },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, languages: ["en-US"] },
      innerWidth: 1280, innerHeight: 800,
      getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1", clip: "auto", clipPath: "none" }),
      Worker: DelayedWorker,
      Event: Ev76,
      ProgressEvent: class ProgressEvent extends Ev76 { constructor(tp, o = {}) { super(tp); Object.assign(this, o); } },
      XMLHttpRequest: MockXhr76,
      Headers: globalThis.Headers, Request: globalThis.Request, Response: globalThis.Response,
      Blob: globalThis.Blob, URL, URLSearchParams, AbortController, DOMException, TextEncoder, TextDecoder,
      crypto: globalThis.crypto,
      performance: { now: () => fakeClock },
      setTimeout, clearTimeout,
      addEventListener(tp, fn) { const a = listeners.get(tp) || []; a.push(fn); listeners.set(tp, a); },
      console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (input) => {
        const u = typeof input === "string" ? input : input.url;
        if (String(u).endsWith("/__veilbreak/ticket")) {
          return new Response(JSON.stringify({ ok: true, ticket: "tk76_blob", challenge: "00", difficulty: 0 }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response("BLOB-DATA", { status: 200, headers: { "content-type": "image/png" } });
      },
    };
    sb.window = sb; sb.self = sb; sb.globalThis = sb;
    const ctx76 = vmMod.createContext(sb);
    vmMod.runInContext(sdkCode, ctx76);

    // Fire passive untrusted synthetic click at t=1000, invoke verify({ includeInteraction: true }) at t=1100, then let cold probe finish at t=1500
    const syntClick = new Ev76("click", false);
    syntClick.target = btnEl;
    for (const fn of listeners.get("click") || []) fn(syntClick);
    fakeClock = 1100;
    const verNullSnapP = ctx76.VeilBreak.verify({ mode: "strict", includeInteraction: true, interactionSnap: null });
    const verImplicitP = ctx76.VeilBreak.verify({ mode: "strict", includeInteraction: true });
    await new Promise((r) => setImmediate(r));
    assert.equal(typeof resolveWorker, "function");
    resolveWorker();
    const [verNullSnap, verImplicit] = await Promise.all([verNullSnapP, verImplicitP]);
    assert.equal(verNullSnap.interaction, null, "Explicit interactionSnap: null MUST NOT be overridden by gFLC()");
    assert.ok(
      verImplicit.reasons.includes("UNTRUSTED_SYNTHETIC_CLICK"),
      `verify({ includeInteraction: true }) MUST preserve passive click across >250ms cold probe (got ${JSON.stringify(verImplicit.reasons)})`
    );

    // XHR blob responseType: invalid overrideMimeType -> application/octet-stream; unset overrideMimeType -> response Content-Type (image/png)
    const runBlobXhr = (overrideVal) =>
      new Promise((resolve) => {
        const x = new ctx76.XMLHttpRequest();
        x.open("GET", "/api/img");
        x.responseType = "blob";
        if (overrideVal !== undefined) x.overrideMimeType(overrideVal);
        x.addEventListener("loadend", () => resolve(x.response), { once: true });
        x.send();
      });
    const blobUnset = await runBlobXhr(undefined);
    assert.equal(blobUnset.type, "image/png", "Unset overrideMimeType MUST fall back to response Content-Type");
    const blobBad = await runBlobXhr("not-a-valid-mime");
    assert.equal(blobBad.type, "application/octet-stream", "Invalid overrideMimeType MUST resolve to application/octet-stream");
    const blobEmpty = await runBlobXhr("");
    assert.equal(blobEmpty.type, "application/octet-stream", "Empty overrideMimeType MUST resolve to application/octet-stream");
  }

  // 6c) Benchmark non-Windows path resolution preserves literal backslashes in filenames
  if (process.platform !== "win32") {
    const { resolveBenchOutPath } = require("../benchmarks/run_live_benchmark.js");
    const tmpBs = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_bs_path_"));
    try {
      const litBsTarget = pathMod.join(tmpBs, "missing_dir", "report\\2026.json");
      const outP = resolveBenchOutPath({ writeDefault: false, customOut: litBsTarget });
      assert.ok(outP.endsWith("/report\\2026.json"), `Non-Windows path MUST preserve literal backslash in filename (got ${outP})`);
    } finally {
      fsMod.rmSync(tmpBs, { recursive: true, force: true });
    }
  }

  // 7) Middleware & Server CDN handoff header stripping + untrusted X-Forwarded-* stripping + IPv6 listen() bracketing
  let capturedUpHeaders = null;
  const upSrv = http.createServer((req, res) => {
    capturedUpHeaders = req.headers;
    if (req.url === "/api/cdn-redir") {
      res.writeHead(302, {
        Location: "https://cdn.example/file.bin",
        Expires: "Wed, 21 Oct 2030 07:28:00 GMT",
        Age: "120",
        "Surrogate-Control": "max-age=3600",
        "CDN-Cache-Control": "public, max-age=86400",
        "Cloudflare-CDN-Cache-Control": "max-age=86400",
        "Fastly-CDN-Cache-Control": "max-age=86400",
      });
      res.end();
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => upSrv.listen(0, "127.0.0.1", r));
  const untrustedGate = createVeilBreakServer({
    target: `http://127.0.0.1:${upSrv.address().port}`,
    mode: "strict",
    protectedPaths: ["/api"],
  });
  const trustedGate = createVeilBreakServer({
    target: `http://127.0.0.1:${upSrv.address().port}`,
    mode: "strict",
    protectedPaths: ["/api"],
    trustProxy: ["127.0.0.1"],
  });
  let ipv6Gate = null;
  try {
    const uUrl = await untrustedGate.listen(0, "127.0.0.1");
    const tUrl = await trustedGate.listen(0, "127.0.0.1");

    // Untrusted peer: spoofed X-Forwarded-* / X-Real-IP / Forwarded stripped, XFF strictly remoteIp
    await fetch(`${uUrl}/public`, {
      headers: makeBrowserHeaders({
        "x-forwarded-for": "1.2.3.4",
        "x-forwarded-host": "evil.example",
        "x-forwarded-proto": "https",
        "x-real-ip": "1.2.3.4",
        forwarded: "for=1.2.3.4;proto=https",
      }),
    });
    assert.equal(capturedUpHeaders["x-forwarded-for"], "127.0.0.1");
    assert.equal(capturedUpHeaders["x-forwarded-host"], undefined);
    assert.equal(capturedUpHeaders["x-forwarded-proto"], undefined);
    assert.equal(capturedUpHeaders["x-real-ip"], undefined);
    assert.equal(capturedUpHeaders["forwarded"], undefined);

    // Trusted peer: XFF appended and forwarded headers preserved
    await fetch(`${tUrl}/public`, {
      headers: makeBrowserHeaders({
        "x-forwarded-for": "198.51.100.7",
        "x-forwarded-host": "edge.example",
        "x-forwarded-proto": "https",
        "x-real-ip": "198.51.100.7",
        forwarded: "for=198.51.100.7;proto=https",
      }),
    });
    assert.equal(capturedUpHeaders["x-forwarded-for"], "198.51.100.7, 127.0.0.1");
    assert.equal(capturedUpHeaders["x-forwarded-host"], "edge.example");
    assert.equal(capturedUpHeaders["x-forwarded-proto"], "https");
    assert.equal(capturedUpHeaders["x-real-ip"], "198.51.100.7");
    assert.equal(capturedUpHeaders["forwarded"], "for=198.51.100.7;proto=https");

    // Server handoff strips RFC 9213 CDN cache headers
    const tkH = await (await fetch(`${uUrl}/__veilbreak/ticket`, { headers: makeBrowserHeaders() })).json();
    const attH = buildAttestation({
      mode: "strict",
      ticket: tkH.ticket,
      nonce: "nonce-handoff-123",
      challenge: tkH.challenge,
      difficulty: tkH.difficulty,
      method: "GET",
      path: "/api/cdn-redir",
      telemetry: { platform: "Linux x86_64" },
    });
    const hoRes = await fetch(`${uUrl}/api/cdn-redir`, {
      headers: makeBrowserHeaders({
        "x-vb-handoff": "1",
        "x-vb-ticket": tkH.ticket,
        "x-vb-nonce": "nonce-handoff-123",
        "x-vb-attest": JSON.stringify(attH),
      }),
    });
    assert.equal(hoRes.status, 200);
    assert.equal(hoRes.headers.get("x-vb-handoff-url"), "https://cdn.example/file.bin");
    assert.equal(hoRes.headers.get("cache-control"), "no-store");
    for (const strippedHdr of [
      "expires",
      "age",
      "surrogate-control",
      "cdn-cache-control",
      "cloudflare-cdn-cache-control",
      "fastly-cdn-cache-control",
    ]) {
      assert.equal(hoRes.headers.get(strippedHdr), null, `Server handoff MUST strip ${strippedHdr}`);
    }

    // Middleware installCrossOriginHandoffInterceptor also strips CDN cache headers
    const mwHo = createVeilBreakMiddleware({ mode: "monitor", protectedPaths: ["/api"] });
    const mwApp = http.createServer(async (req, res) => {
      const handled = await mwHo(req, res);
      if (handled) return;
      res.setHeader("Cloudflare-CDN-Cache-Control", "max-age=9999");
      res.writeHead(302, {
        Location: "https://files.example/archive.zip",
        Expires: "Wed, 21 Oct 2030 07:28:00 GMT",
        Age: "50",
        "Surrogate-Control": "max-age=9999",
        "CDN-Cache-Control": "max-age=9999",
        "Vercel-CDN-Cache-Control": "max-age=9999",
      });
      res.end();
    });
    await new Promise((r) => mwApp.listen(0, "127.0.0.1", r));
    try {
      const mwPort = mwApp.address().port;
      const mwRes = await fetch(`http://127.0.0.1:${mwPort}/api/dl`, {
        headers: makeBrowserHeaders({
          "x-vb-handoff": "1",
          "x-vb-attest": JSON.stringify(buildAttestation({ mode: "monitor", ticket: "t", nonce: "nonce-12345678", telemetry: { platform: "Linux x86_64" } })),
        }),
      });
      assert.equal(mwRes.status, 200);
      assert.equal(mwRes.headers.get("x-vb-handoff-url"), "https://files.example/archive.zip");
      for (const strippedHdr of [
        "expires",
        "age",
        "surrogate-control",
        "cdn-cache-control",
        "cloudflare-cdn-cache-control",
        "vercel-cdn-cache-control",
      ]) {
        assert.equal(mwRes.headers.get(strippedHdr), null, `Middleware handoff MUST strip ${strippedHdr}`);
      }
    } finally {
      await new Promise((r) => mwApp.close(r));
    }

    // IPv6 listen() brackets bare ::1 literal
    try {
      ipv6Gate = createVeilBreakServer({ target: `http://127.0.0.1:${upSrv.address().port}` });
      const v6Url = await ipv6Gate.listen(0, "::1");
      assert.match(v6Url, /^http:\/\/\[::1\]:\d+$/);
      assert.equal(new URL(v6Url).hostname, "[::1]");
    } catch (err) {
      if (err && err.code !== "EAFNOSUPPORT" && err.code !== "EADDRNOTAVAIL") throw err;
    }
  } finally {
    if (ipv6Gate) await ipv6Gate.close();
    await untrustedGate.close();
    await trustedGate.close();
    await new Promise((r) => upSrv.close(r));
  }

  // 8) CLI validation, override plan regeneration, --allow-devtools, `veilbreak gate`, & standalone release bundle
  const binPath = pathMod.resolve(__dirname, "..", "bin", "veilbreak.js");
  const helpOut = cpMod.execFileSync(process.execPath, [binPath, "--help"], { encoding: "utf8" });
  assert.ok(helpOut.includes("paranoid") && helpOut.includes("--allow-devtools") && helpOut.includes("gate"));

  const badTargetRun = cpMod.spawnSync(process.execPath, [binPath, "protect", "--target", "ftp://127.0.0.1:21"], { encoding: "utf8" });
  assert.equal(typeof badTargetRun.status, "number");
  assert.ok(badTargetRun.status > 0, `Invalid --target scheme MUST exit with positive status (got ${badTargetRun.status})`);
  assert.match(`${badTargetRun.stderr || ""}\n${badTargetRun.stdout || ""}`, /Unsupported --target URL scheme 'ftp:'/i);

  // --no-playground rejected when NL plan resolves to demo intent
  const badDemoNoPg = cpMod.spawnSync(process.execPath, [binPath, "explain", "show me a demo", "--no-playground", "--json"], { encoding: "utf8" });
  assert.equal(typeof badDemoNoPg.status, "number");
  assert.ok(badDemoNoPg.status > 0);
  assert.match(badDemoNoPg.stderr || "", /--no-playground.*demo/i);
  assert.equal((badDemoNoPg.stdout || "").trim(), "", "Rejected demo + --no-playground MUST NOT print a plan");

  // --base-path validation: /guard and /guard/ work; relative, //host, ?query, #frag, and bare / fail
  for (const okBp of ["/guard", "/guard/"]) {
    const okBpJson = JSON.parse(cpMod.execFileSync(process.execPath, [binPath, "gate", "--base-path", okBp, "--json"], { encoding: "utf8" }));
    assert.ok(okBpJson.tag.includes('src="/guard/gate.js?v='));
  }
  for (const badBp of ["guard", "//evil.example/guard", "/guard?x=1", "/guard#frag", "/"]) {
    const rBp = cpMod.spawnSync(process.execPath, [binPath, "gate", "--base-path", badBp], { encoding: "utf8" });
    assert.equal(typeof rBp.status, "number");
    assert.ok(rBp.status > 0, `Invalid --base-path '${badBp}' MUST exit with positive code`);
    assert.match(rBp.stderr || "", /Invalid --base-path/i);
  }

  const explainOverrideJson = JSON.parse(
    cpMod.execFileSync(
      process.execPath,
      [
        binPath,
        "explain",
        "block stealth browsers on http://localhost:3000",
        "--target",
        "https://upstream.example:8443",
        "--port",
        "9191",
        "--mode",
        "paranoid",
        "--paths",
        "/api,/graphql",
        "--trust-proxy",
        "127.0.0.1,10.0.0.0/8",
        "--allow-devtools",
        "--json",
      ],
      { encoding: "utf8" }
    )
  );
  assert.equal(typeof explainOverrideJson.options.trustProxy, "string");
  assert.equal(explainOverrideJson.options.trustProxy, "127.0.0.1,10.0.0.0/8");
  assert.ok(explainOverrideJson.command.includes("--target https://upstream.example:8443"));
  assert.ok(explainOverrideJson.command.includes("--port 9191"));
  assert.ok(explainOverrideJson.command.includes("--mode paranoid"));
  assert.ok(explainOverrideJson.command.includes("--paths /api,/graphql"));
  assert.ok(explainOverrideJson.command.includes("--trust-proxy 127.0.0.1,10.0.0.0/8"));
  assert.ok(explainOverrideJson.command.includes("--allow-devtools"));
  assert.ok(explainOverrideJson.goal.includes("https://upstream.example:8443") && explainOverrideJson.goal.includes("(paranoid)"));

  const tmpDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_cli_gate_"));
  const relOutDir = pathMod.join(tmpDir, "release-out");
  try {
    const outGateFile = pathMod.join(tmpDir, "gate.js");
    const gateOut = cpMod.execFileSync(
      process.execPath,
      [binPath, "gate", "--mode", "strict", "--paths", "/api,/v2", "--sri", "--out", outGateFile],
      { encoding: "utf8" }
    );
    const writtenBuf = fsMod.readFileSync(outGateFile);
    const expectedSri = `sha384-${cryptoMod.createHash("sha384").update(writtenBuf).digest("base64")}`;
    assert.ok(gateOut.includes(`SRI: ${expectedSri}`));
    assert.ok(gateOut.includes(`integrity="${expectedSri}"`));
    new Function(writtenBuf.toString("utf8"));

    // Build standalone release bundle into isolated temp dir via VEILBREAK_RELEASE_OUT_DIR (never touching <repo>/dist!)
    cpMod.execFileSync(process.execPath, [pathMod.resolve(__dirname, "..", "packaging", "build-release.js")], {
      encoding: "utf8",
      env: { ...process.env, VEILBREAK_RELEASE_OUT_DIR: relOutDir },
    });
    assert.equal(fsMod.existsSync(pathMod.resolve(__dirname, "..", "dist")), false, "Test MUST NOT create or touch <repo>/dist");
    const sriFileTxt = fsMod.readFileSync(pathMod.join(relOutDir, "SRI.txt"), "utf8");
    assert.ok(sriFileTxt.includes('src="/veilbreak-gate.js"'));
    assert.ok(sriFileTxt.includes('src="/veilbreak-gate.balanced.js"'));
    assert.match(sriFileTxt, /byte-for-byte unchanged/i);
    const standaloneCliCopy = pathMod.join(tmpDir, "veilbreak-cli.cjs");
    fsMod.copyFileSync(pathMod.join(relOutDir, "veilbreak-cli.cjs"), standaloneCliCopy);
    fsMod.chmodSync(standaloneCliCopy, 0o755);
    const isoHelp = cpMod.execFileSync(process.execPath, [standaloneCliCopy, "--help"], {
      cwd: tmpDir,
      encoding: "utf8",
    });
    assert.ok(isoHelp.includes(`VeilBreak v${require("../package.json").version}`));
    const sumsLines = fsMod
      .readFileSync(pathMod.join(relOutDir, "SHA256SUMS.txt"), "utf8")
      .trim()
      .split("\n");
    assert.equal(sumsLines.length, 4);
    for (const line of sumsLines) {
      const [hex, fileName] = line.trim().split(/\s+/);
      const actualHex = cryptoMod.createHash("sha256").update(fsMod.readFileSync(pathMod.join(relOutDir, fileName))).digest("hex");
      assert.equal(actualHex, hex, `SHA256 mismatch for ${fileName}`);
    }
  } finally {
    fsMod.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 9) Portable tsc discovery & @types/node check: CI_REQUIRE_TSC=1 fails closed when tsc or @types/node is missing
  assert.throws(
    () => resolvePortableTscBin(fsMod, pathMod, { CI_REQUIRE_TSC: "1", TSC_BIN: pathMod.join(osMod.tmpdir(), "nonexistent-tsc-bin"), PATH: "" }),
    /CI_REQUIRE_TSC=1/
  );
  const emptyTypesTmp = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_missing_types_"));
  try {
    const fakeTsc = pathMod.join(emptyTypesTmp, "bin", "tsc");
    fsMod.mkdirSync(pathMod.dirname(fakeTsc), { recursive: true });
    fsMod.writeFileSync(fakeTsc, "");
    const emptyNm = pathMod.join(emptyTypesTmp, "nm");
    fsMod.mkdirSync(pathMod.join(emptyNm, "@types"), { recursive: true });
    assert.equal(linkTypePackagesForTsc(fsMod, pathMod, fakeTsc, emptyNm, {}, emptyTypesTmp), false);
    assert.throws(
      () => linkTypePackagesForTsc(fsMod, pathMod, fakeTsc, emptyNm, { CI_REQUIRE_TSC: "1" }, emptyTypesTmp),
      /@types\/node/
    );
  } finally {
    fsMod.rmSync(emptyTypesTmp, { recursive: true, force: true });
  }
  const tscBin = resolvePortableTscBin(fsMod, pathMod);
  if (tscBin) {
    const tmpTsc = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_tsc_parity_"));
    try {
      const nmDir = pathMod.join(tmpTsc, "node_modules");
      fsMod.mkdirSync(pathMod.join(nmDir, "@types"), { recursive: true });
      const symType = process.platform === "win32" ? "junction" : "dir";
      fsMod.symlinkSync(pathMod.resolve(__dirname, ".."), pathMod.join(nmDir, "veilbreak"), symType);
      if (linkTypePackagesForTsc(fsMod, pathMod, tscBin, nmDir)) {
        fsMod.writeFileSync(
          pathMod.join(tmpTsc, "package.json"),
          JSON.stringify({ name: "vb-tsc-parity", private: true, type: "module" })
        );
        fsMod.writeFileSync(
          pathMod.join(tmpTsc, "tsconfig.json"),
          JSON.stringify({
            compilerOptions: {
              target: "ES2022",
              lib: ["ES2022"],
              types: ["node"],
              module: "nodenext",
              moduleResolution: "nodenext",
              strict: true,
              noEmit: true,
              skipLibCheck: false,
            },
            include: ["parity.ts"],
          })
        );
        fsMod.writeFileSync(
          pathMod.join(tmpTsc, "parity.ts"),
          [
            'import * as root from "veilbreak";',
            'import { CLEAN_ASCII_PATH_RE, checkUnprotectedCrawlerOrCli, compileProtectedPathRules, evaluateRequestHeaders, evaluateTelemetry, isProtectedPath, verifyHandshakeProof } from "veilbreak/probes";',
            'import { createVeilBreakMiddleware } from "veilbreak/middleware";',
            'import { createTrialRateLimiter, computeDynamicPowBits, DEFAULT_LOCKOUT_SCHEDULE_MS, resolveHardnessProfile } from "veilbreak/rate-limit";',
            'import { buildBrowserGateScript, buildPlaygroundHtml, type VeilBreakBrowserApi } from "veilbreak/browser-sdk";',
            "const re: RegExp = root.CLEAN_ASCII_PATH_RE;",
            "const re2: RegExp = CLEAN_ASCII_PATH_RE;",
            'const c = checkUnprotectedCrawlerOrCli({ "user-agent": "curl/8.0" }, true);',
            'const rules = compileProtectedPathRules(["/api"]);',
            'const hit: boolean = isProtectedPath("/api/x", rules, true, "/api/x");',
            'const hdr = evaluateRequestHeaders({ "user-agent": "Mozilla/5.0" }, { enforcing: true, headersPrevalidated: true });',
            'const tel = evaluateTelemetry({ webdriver: false, platform: "Linux x86_64" }, { mode: "strict" });',
            "const flagsNum: number = tel.flags;",
            "const platStr: string = tel.platform;",
            "const cdpBool: boolean = tel.cdpActive;",
            'const hs = verifyHandshakeProof({ mode: "strict", headers: {}, proof: null });',
            "const hsCdp: boolean = hs.cdpActive;",
            'const mw = createVeilBreakMiddleware({ mode: "strict", trustProxy: null, store: null, onDetect: null, trialRateLimit: true, silentReject: true, blockSoftwareWebgl: true, hardness: "strict" });',
            'const mwVer = mw.verifyHandshakeProof({ blockSoftwareWebgl: true, headers: {}, proof: null });',
            'const hp = resolveHardnessProfile("strict", { lockoutScheduleMs: "1m,5m" });',
            "const rl = createTrialRateLimiter({ maxTrialsPerWindow: 6 });",
            "const powB: number = computeDynamicPowBits(12, 2);",
            "const sched: readonly number[] = DEFAULT_LOCKOUT_SCHEDULE_MS;",
            "// @ts-expect-error exported lockout schedule must remain readonly",
            "DEFAULT_LOCKOUT_SCHEDULE_MS.push(1);",
            'const g: string = buildBrowserGateScript({ policyLocked: true, _shareBaseRealm: false, blockSoftwareWebgl: true });',
            'const p: string = buildPlaygroundHtml({ mode: "strict", allowDevTools: true });',
            "const api: VeilBreakBrowserApi | null = null;",
            "void re; void re2; void c; void hit; void hdr; void flagsNum; void platStr; void cdpBool; void hsCdp; void mw; void mwVer; void hp; void rl; void powB; void sched; void g; void p; void api;",
          ].join("\n")
        );
        const tscRes = cpMod.spawnSync(tscBin, ["-p", pathMod.join(tmpTsc, "tsconfig.json")], {
          encoding: "utf8",
          shell: process.platform === "win32" && /\.cmd$/i.test(tscBin),
        });
        assert.equal(tscRes.status, 0, `Full .d.ts parity check MUST pass strict NodeNext tsc (stdout=${tscRes.stdout}, stderr=${tscRes.stderr})`);
      }
    } finally {
      fsMod.rmSync(tmpTsc, { recursive: true, force: true });
    }
  }
});
