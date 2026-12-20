"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");

const {
  buildBrowserGateScript,
  createVeilBreakMiddleware,
} = require("../src/index.js");

const { CHROME_UA } = require("./helpers.js");

test("53. Pass-22 audit regressions (Request.redirect rebuild, pre-dispatch upload cancel, real HTTP 307/308 POST Request redirect, Windows cleanup failure ownership & command deadline, stderr head broken-integration veto, zero Python benchmark rows)", async () => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const EventEmitter = require("node:events");
  const {
    runNodeBrowserCase,
    spawnWithProcessGroupTimeout,
    signalProcessGroup,
    terminateTrackedChildren,
    isProcessGroupAlive,
  } = require("../benchmarks/run_live_benchmark.js");

  // (#9) Live benchmark runner MUST NOT include hardcoded Python-only SeleniumBase UC or Nodriver rows!
  {
    const runnerSrc = fsMod.readFileSync(pathMod.resolve(__dirname, "..", "benchmarks", "run_live_benchmark.js"), "utf8");
    assert.equal(runnerSrc.includes("seleniumbase_uc"), false, "Pass-22 #9: Live benchmark runner MUST NOT ship hardcoded seleniumbase_uc row");
    assert.equal(runnerSrc.includes("nodriver_headed"), false, "Pass-22 #9: Live benchmark runner MUST NOT ship hardcoded nodriver_headed row");
  }

  // (#7) VB_BROKEN_INTEGRATION: in stderr head MUST veto missing-browser marker in stderr tail (>20 KiB apart),
  //      while draining stderr cleanly via process.exitCode and confirming the control without veto returns SKIPPED_MISSING_TOOL!
  {
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p22_veto_"));
    try {
      const vetoCode = [
        'process.stderr.write("VB_BROKEN_INTEGRATION: broken-pkg missing entry\\n");',
        'process.stderr.write("x".repeat(24000) + "\\n");',
        'process.stderr.write("Executable doesn\'t exist at /fake/chrome\\n");',
        "process.exitCode = 1;",
      ].join("\n");
      const r = await runNodeBrowserCase(tmpOut, "broken_head_tail", "Tier 2", "Broken Head Veto", vetoCode, {
        timeout: 5000,
        spawnOpts: { posixContainmentConfirmed: true, disableLinuxCgroup: true },
      });
      assert.equal(r.status, "ERROR", `Pass-22 #7: Broken integration in stderr head MUST NOT be reclassified by tail marker (got ${JSON.stringify(r)})`);

      const ctrlCode = [
        'process.stderr.write("x".repeat(24000) + "\\n");',
        'process.stderr.write("Executable doesn\'t exist at /fake/chrome\\n");',
        "process.exitCode = 1;",
      ].join("\n");
      const rCtrl = await runNodeBrowserCase(tmpOut, "missing_tail_ctrl", "Tier 2", "Missing Tail Control", ctrlCode, {
        timeout: 5000,
        spawnOpts: { posixContainmentConfirmed: true, disableLinuxCgroup: true },
      });
      assert.equal(rCtrl.status, "SKIPPED_MISSING_TOOL", `Pass-41 #9 control: Same trailing missing-tool marker without veto MUST yield SKIPPED_MISSING_TOOL (got ${JSON.stringify(rCtrl)})`);
    } finally {
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }

  // (#6) Failed Windows process-tree cleanup (nonzero exit code) MUST NOT mark treeState.cleaned, MUST retain ownership,
  // run bounded fallback, and report cleanup error when fallback also fails!
  {
    const attempts = [];
    const fakeChild = new EventEmitter();
    fakeChild.pid = 888881;
    fakeChild.exitCode = 0; // Wrapper already exited!
    fakeChild.signalCode = null;
    fakeChild.kill = () => {};
    const killRes = await signalProcessGroup(fakeChild, "SIGTERM", {
      platform: "win32",
      cmdTimeoutMs: 500,
      winTreeKiller: (pid, sig, opts) => {
        attempts.push({ pid, sig, fallback: Boolean(opts && opts.fallback) });
        const em = new EventEmitter();
        setImmediate(() => em.emit("close", 1, null));
        return em;
      },
    });
    assert.equal(attempts.length, 2, `Pass-22 #6: Primary cleanup failure MUST trigger bounded fallback (got ${JSON.stringify(attempts)})`);
    assert.equal(attempts[0].fallback, false);
    assert.equal(attempts[1].fallback, true);
    assert.equal(killRes.ok, false, "Pass-22 #6: Failed cleanup + fallback MUST report ok=false");
    assert.ok(killRes.error instanceof Error, "Pass-22 #6: Failed cleanup MUST return an Error");
    assert.equal(isProcessGroupAlive(fakeChild, "win32"), true, "Pass-22 #6: Ownership MUST remain retained after failed cleanup");

    // In spawnWithProcessGroupTimeout, failed cleanup MUST surface as an error on result!
    const spRes = await spawnWithProcessGroupTimeout(process.execPath, ["-e", "process.exit(0);"], {
      timeout: 5000,
      platform: "win32",
      cmdTimeoutMs: 120,
      winTreeKiller: () => {
        const em = new EventEmitter();
        setImmediate(() => em.emit("close", 1, null));
        return em;
      },
    });
    assert.ok(spRes.error instanceof Error, `Pass-22 #6: Failed Windows cleanup MUST surface error (got ${JSON.stringify(spRes)})`);
    // Clean up retained failed Windows tree so subsequent tests observe a clean activeChildGroups set.
    await terminateTrackedChildren({
      platform: "win32",
      cmdTimeoutMs: 200,
      graceMs: 20,
      hardGraceMs: 20,
      winTreeKiller: () => {
        const em = new EventEmitter();
        setImmediate(() => em.emit("close", 0, null));
        return em;
      },
    });
  }

  // (#8) Stalled Windows cleanup command during Ctrl+C shutdown MUST hit per-command deadline, stop stalled killer, and let shutdown finish!
  {
    let stalledKilled = 0;
    const fakeChild = new EventEmitter();
    fakeChild.pid = 888882;
    fakeChild.exitCode = 0;
    fakeChild.signalCode = null;
    fakeChild.kill = () => {};
    const t0 = Date.now();
    await terminateTrackedChildren({
      children: [fakeChild],
      platform: "win32",
      cmdTimeoutMs: 60,
      graceMs: 40,
      hardGraceMs: 40,
      winTreeKiller: () => {
        const em = new EventEmitter();
        em.kill = () => { stalledKilled += 1; };
        return em; // Never emits close -> simulates hung taskkill/PowerShell!
      },
    });
    const elapsed = Date.now() - t0;
    assert.ok(stalledKilled >= 2, `Pass-22 #8: Stalled Windows cleanup commands MUST be killed on deadline (got ${stalledKilled})`);
    assert.ok(elapsed < 1500, `Pass-22 #8: Bounded shutdown MUST finish promptly without hanging (took ${elapsed}ms)`);
  }

  // (#1) Request.redirect preserved on init.body override AND ticket-retry rebuild, while explicit init.redirect wins!
  {
    const makeEnv22 = ({ mode = "strict", ticketHandler, onFetchCall } = {}) => {
      const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"], antiCdp: false });
      let tkN = 0;
      const ctx = vm.createContext({
        window: null, self: null,
        document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
        location: { origin: "https://app.example", href: "https://app.example/" },
        navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
        Headers: globalThis.Headers, Request: globalThis.Request, Response: globalThis.Response,
        ReadableStream: globalThis.ReadableStream, Blob: globalThis.Blob, FormData: globalThis.FormData,
        URL, URLSearchParams, crypto: globalThis.crypto, TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder,
        performance: { now: () => 1000, getEntriesByType: () => [] },
        setTimeout, clearTimeout, addEventListener() {}, removeEventListener() {},
        console: { log() {}, warn() {}, error() {}, debug() {} },
        fetch: async (input, init) => {
          const u = typeof input === "string" ? input : (input && input.url ? input.url : String(input));
          if (u.endsWith("/__veilbreak/ticket")) {
            tkN += 1;
            if (ticketHandler) return ticketHandler(tkN);
            return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ticket: `tk_${tkN}`, challenge: "00", difficulty: 0 }) };
          }
          return onFetchCall(input, init);
        },
      });
      ctx.window = ctx; ctx.self = ctx;
      vm.runInContext(src, ctx);
      return { ctx, getTkN: () => tkN };
    };

    const seenRedirects = [];
    let callN = 0;
    const envRedir = makeEnv22({
      async onFetchCall(input, init) {
        callN += 1;
        const reqObj = input instanceof globalThis.Request && init === undefined ? input : new globalThis.Request(input, init);
        seenRedirects.push(reqObj.redirect);
        if (callN === 2) {
          return { ok: false, status: 403, redirected: false, url: reqObj.url, headers: new Headers({ "x-vb-retry-ticket": "1" }), text: async () => "" };
        }
        return { ok: true, status: 200, redirected: false, url: reqObj.url, headers: new Headers(), text: async () => "ok" };
      },
    });
    // (a) POST Request with redirect:"error" + init.body override
    await envRedir.ctx.fetch(new envRedir.ctx.Request("https://app.example/api/r1", { method: "POST", body: "a", redirect: "error" }), { body: "b" });
    // (b) Bodyless Request with redirect:"error" -> 403 x-vb-retry-ticket -> ticket-retry rebuild
    await envRedir.ctx.fetch(new envRedir.ctx.Request("https://app.example/api/r2", { method: "GET", redirect: "error" }));
    // (c) Explicit init.redirect override wins over Request.redirect
    await envRedir.ctx.fetch(new envRedir.ctx.Request("https://app.example/api/r3", { method: "POST", body: "d", redirect: "error" }), { body: "e", redirect: "manual" });
    assert.deepEqual(
      seenRedirects,
      ["error", "error", "error", "manual"],
      `Pass-22 #1: Request.redirect MUST carry into body-override & ticket-retry rebuilds while honoring init.redirect override (got ${JSON.stringify(seenRedirects)})`
    );

    // (#2) Pre-dispatch ticket 429 & throw cancel reserved upload stream in enforcing mode, while monitor mode proceeds without cancelling!
    for (const scenario of ["enforcing-429", "enforcing-throw", "monitor-429"]) {
      let cancelled = false;
      let dispatchedBody = "";
      const envCancel = makeEnv22({
        mode: scenario.startsWith("monitor") ? "monitor" : "strict",
        async ticketHandler() {
          if (scenario.endsWith("throw")) throw new Error("ticket_net_fail");
          return { ok: false, status: 429, headers: new Headers(), text: async () => "rate limited" };
        },
        async onFetchCall(input, init) {
          const reqObj = input instanceof globalThis.Request && init === undefined ? input : new globalThis.Request(input, init);
          dispatchedBody = await reqObj.text();
          return { ok: true, status: 200, redirected: false, url: reqObj.url, headers: new Headers(), text: async () => "ok" };
        },
      });
      let sentChunk = false;
      const rs = new ReadableStream({
        pull(c) {
          if (sentChunk) { c.close(); return; }
          sentChunk = true;
          c.enqueue(new TextEncoder().encode("upload-data"));
        },
        cancel() { cancelled = true; },
      }, { highWaterMark: 0 });
      const req = new envCancel.ctx.Request("https://app.example/api/up-cancel", { method: "POST", body: rs, duplex: "half" });
      if (scenario === "enforcing-throw") {
        await assert.rejects(() => envCancel.ctx.fetch(req), /ticket_net_fail/);
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(cancelled, true, "Pass-22 #2: Enforcing ticket throw MUST cancel reserved upload stream");
      } else if (scenario === "enforcing-429") {
        const r429 = await envCancel.ctx.fetch(req);
        assert.equal(r429.status, 429);
        await new Promise((r) => setTimeout(r, 15));
        assert.equal(cancelled, true, "Pass-22 #2: Enforcing non-OK ticket 429 MUST cancel reserved upload stream");
        assert.equal(dispatchedBody, "");
      } else {
        const rMon = await envCancel.ctx.fetch(req);
        assert.equal(rMon.status, 200);
        assert.equal(cancelled, false, "Pass-22 #2: Monitor mode fallback MUST NOT cancel upload stream");
        assert.equal(dispatchedBody, "upload-data", "Pass-22 #2: Monitor mode fallback MUST deliver full reserved stream");
      }
    }
  }

  // (#3) Real HTTP 307 & 308 redirect server with protected POST Request({ body: "ping" }) through real globalThis.fetch!
  {
    for (const redirCode of [307, 308]) {
      let finalAttempts = 0;
      const srv = http.createServer((req, res) => {
        const chunks = [];
        req.on("data", (d) => chunks.push(d));
        req.on("end", () => {
          const body = Buffer.concat(chunks).toString("utf8");
          if (req.url === "/__veilbreak/ticket") {
            res.writeHead(200, { "content-type": "application/json" });
            res.end(JSON.stringify({ ticket: `tk_${redirCode}_${finalAttempts}`, challenge: "00", difficulty: 0 }));
            return;
          }
          if (req.url === "/api/redir-start") {
            res.writeHead(redirCode, { Location: "/api/redir-final" });
            res.end();
            return;
          }
          if (req.url === "/api/redir-final") {
            finalAttempts += 1;
            // First arrival after 307/308 carries ticket bound to /api/redir-start -> reject with 403 x-veilbreak-mode!
            // Second arrival carries fresh ticket bound to /api/redir-final + replayed body "ping" -> 200!
            const att = req.headers["x-vb-attest"] ? JSON.parse(req.headers["x-vb-attest"]) : null;
            if (!att || att.u !== "/api/redir-final") {
              res.writeHead(403, { "content-type": "application/json", "x-veilbreak-mode": "strict", "x-vb-denied": "1" });
              res.end(JSON.stringify({ error: "VEILBREAK_DENIED" }));
              return;
            }
            res.writeHead(200, { "content-type": "text/plain" });
            res.end(`FINAL:${redirCode}:${req.method}:${body}`);
            return;
          }
          if (req.url === "/api/native-start") {
            res.writeHead(redirCode, { Location: "/public-final" });
            res.end();
            return;
          }
          if (req.url === "/public-final") {
            res.writeHead(200, { "content-type": "text/plain" });
            res.end(`NATIVE:${redirCode}:${req.method}:${body}`);
            return;
          }
          res.writeHead(404);
          res.end();
        });
      });
      await new Promise((r) => srv.listen(0, "127.0.0.1", r));
      const base = `http://127.0.0.1:${srv.address().port}`;
      try {
        const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], antiCdp: false });
        const ctx = vm.createContext({
          window: null, self: null,
          document: { readyState: "complete", currentScript: null, baseURI: `${base}/`, documentElement: null, addEventListener() {}, createElement() { return {}; } },
          location: { origin: base, href: `${base}/` },
          navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
          Headers: globalThis.Headers, Request: globalThis.Request, Response: globalThis.Response,
          ReadableStream: globalThis.ReadableStream, Blob: globalThis.Blob, FormData: globalThis.FormData,
          URL, URLSearchParams, crypto: globalThis.crypto, TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder,
          performance: { now: () => 1000, getEntriesByType: () => [] },
          setTimeout, clearTimeout, addEventListener() {}, removeEventListener() {},
          console: { log() {}, warn() {}, error() {}, debug() {} },
          fetch: (i, o) => globalThis.fetch(typeof i === "string" && i.startsWith("/") ? `${base}${i}` : i, o),
        });
        ctx.window = ctx; ctx.self = ctx;
        vm.runInContext(src, ctx);
        // (a) Native 307/308 redirect to unprotected /public-final succeeds directly WITHOUT Fetch throwing on ReadableStream!
        const rNative = await ctx.fetch(new ctx.Request(`${base}/api/native-start`, { method: "POST", body: "ping" }));
        assert.equal(rNative.status, 200, `Pass-22 #3 (${redirCode}): Native ${redirCode} redirect on string-body Request MUST succeed`);
        assert.equal(await rNative.text(), `NATIVE:${redirCode}:POST:ping`);
        // (b) Real 307/308 redirect to protected /api/redir-final with repeatable init.body -> replays "ping" with /api/redir-final ticket -> 200!
        const rProt = await ctx.fetch(`${base}/api/redir-start`, { method: "POST", body: "ping" });
        assert.equal(rProt.status, 200, `Pass-22 #3 (${redirCode}): Protected ${redirCode} redirect recovery on repeatable body MUST succeed`);
        assert.equal(await rProt.text(), `FINAL:${redirCode}:POST:ping`);
        assert.equal(finalAttempts, 2, `Pass-22 #3 (${redirCode}): Expect initial native ${redirCode} arrival + attested replay`);
      } finally {
        await new Promise((r) => srv.close(r));
      }
    }
  }
});

test("54. Pass-24 audit regressions (4 MiB replay cap on all bodies, method snapshot, monitor zero-clone pass-through, protected path parity, same-origin attested fetch+XHR mode, Win tree-kill await & PS5.1 guard, shutdown ownership retention, full-stream broken-tool sentinel, explicit browser override validation, non-truncating archive write, timeout ERROR+diagnostics)", async () => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const EventEmitter = require("node:events");
  const {
    resolveBrowserBin,
    writeBenchResultsFile,
    runNodeBrowserCase,
    buildWinJobLauncherScript,
    spawnWithProcessGroupTimeout,
    terminateTrackedChildren,
  } = require("../benchmarks/run_live_benchmark.js");

  const mkSdkEnv = ({ mode = "strict", fetchImpl, ticketImpl, xhrImpl } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false });
    let tkCount = 0;
    const calls = [];
    class FakeEv { constructor(t) { this.type = t; } }
    class FakeProgEv extends FakeEv {
      constructor(t, i = {}) { super(t); this.lengthComputable = Boolean(i.lengthComputable); this.loaded = i.loaded || 0; this.total = i.total || 0; }
    }
    class BaseXhr {
      constructor() {
        this._l = new Map();
        this.readyState = 0; this.status = 0; this.statusText = "";
        this.responseType = ""; this.withCredentials = false; this.timeout = 0;
        this.responseURL = ""; this.responseText = ""; this.response = ""; this.responseXML = null;
        this.upload = { _l: new Map(), addEventListener(t, fn) { (this._l.get(t) || this._l.set(t, []).get(t)).push(fn); }, dispatchEvent(e) { for (const fn of this._l.get(e.type) || []) fn.call(this, e); } };
      }
      addEventListener(t, fn) { (this._l.get(t) || this._l.set(t, []).get(t)).push(fn); }
      removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x !== fn)); }
      dispatchEvent(e) { const p = this["on" + e.type]; if (typeof p === "function") p.call(this, e); for (const fn of [...(this._l.get(e.type) || [])]) fn.call(this, e); }
      open(m, u, a = true) { this._m = m; this._u = u; this._a = Boolean(a); this.readyState = 1; }
      setRequestHeader() {}
      send(b) { calls.push({ via: "origXhr", method: this._m, url: this._u, body: b }); this.readyState = 4; this.status = 200; this.dispatchEvent(new FakeProgEv("load")); this.dispatchEvent(new FakeProgEv("loadend")); }
      abort() { this.readyState = 0; }
      getAllResponseHeaders() { return ""; }
      getResponseHeader() { return null; }
    }
    const ctx = vm.createContext({
      window: null, self: null,
      addEventListener() {}, removeEventListener() {},
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      XMLHttpRequest: xhrImpl || BaseXhr,
      Event: FakeEv, ProgressEvent: FakeProgEv,
      AbortController, DOMException, Headers: globalThis.Headers,
      Request: globalThis.Request, Response: globalThis.Response,
      Blob: globalThis.Blob, ReadableStream: globalThis.ReadableStream,
      FormData: globalThis.FormData, URLSearchParams: globalThis.URLSearchParams,
      TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder,
      URL, crypto: globalThis.crypto, performance: { now: () => 1000, getEntriesByType: () => [] },
      setTimeout, clearTimeout,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (input, init) => {
        const urlStr = typeof input === "string" ? input : input.url;
        if (urlStr.includes("/__veilbreak/ticket")) {
          tkCount += 1;
          if (ticketImpl) return ticketImpl(tkCount, input, init);
          return new Response(JSON.stringify({ ticket: `tk24_${tkCount}`, challenge: "00", difficulty: 0 }), { status: 200, headers: { "content-type": "application/json" } });
        }
        const hMap = Object.fromEntries(new Headers((init && init.headers) || (input && input.headers) || undefined).entries());
        calls.push({
          via: "fetch",
          url: urlStr,
          method: (init && init.method) || (input && input.method) || "GET",
          mode: (init && init.mode) || (input && input.mode) || undefined,
          headers: hMap,
          input,
          init,
        });
        if (fetchImpl) return fetchImpl(input, init, calls.length);
        return new Response("ok", { status: 200 });
      },
    });
    ctx.window = ctx; ctx.self = ctx;
    vm.runInContext(src, ctx);
    return { ctx, calls, getTkCount: () => tkCount };
  };

  // (#2) 4 MiB replay cap enforced across ALL body types (Blob, ArrayBuffer, Uint8Array, string, FormData) for both fetch and XHR,
  //      while <= 4 MiB still replays and POST->GET PRG (x-vb-redirect-get: 1) still follows without body!
  {
    const overLen = 4 * 1024 * 1024 + 64;
    const mkOverBodies = () => [
      ["Blob", new Blob([new Uint8Array(overLen)])],
      ["ArrayBuffer", new ArrayBuffer(overLen)],
      ["Uint8Array", new Uint8Array(overLen)],
      ["string", "a".repeat(overLen)],
      ["FormData", (() => { const fd = new FormData(); fd.append("f", new Blob([new Uint8Array(overLen)])); return fd; })()],
    ];
    for (const [label, body] of mkOverBodies()) {
      const env = mkSdkEnv({
        fetchImpl: async () => new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } }),
      });
      const r = await env.ctx.fetch("https://app.example/api/big-upload", { method: "POST", body });
      assert.equal(r.status, 403, `Pass-24 #2 (${label}): >4 MiB fetch upload MUST return original 403 without replaying`);
      assert.equal(env.calls.length, 1, `Pass-24 #2 (${label}): >4 MiB fetch upload MUST be sent exactly once`);
      assert.equal(env.getTkCount(), 1, `Pass-24 #2 (${label}): >4 MiB fetch upload MUST NOT request a retry ticket`);
    }
    // Positive controls: <= 4 MiB still replays on x-vb-retry-ticket: 1, and oversized POST->GET PRG still follows GET!
    {
      const envSmall = mkSdkEnv({
        fetchImpl: async (_i, _o, n) => n === 1
          ? new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } })
          : new Response("replayed", { status: 200 }),
      });
      const rSmall = await envSmall.ctx.fetch("https://app.example/api/small-upload", { method: "POST", body: new Uint8Array(1024) });
      assert.equal(rSmall.status, 200, "Pass-24 #2: <=4 MiB upload MUST still replay on x-vb-retry-ticket");
      assert.equal(envSmall.calls.length, 2);

      const envPrg = mkSdkEnv({
        fetchImpl: async (_i, _o, n) => n === 1
          ? { ok: false, status: 403, redirected: true, url: "https://app.example/api/prg-done", headers: new Headers({ "x-vb-redirect-get": "1", "x-veilbreak-mode": "strict" }), clone() { return this; }, json: async () => ({ error: "VEILBREAK_DENIED" }) }
          : new Response("prg-ok", { status: 200 }),
      });
      const rPrg = await envPrg.ctx.fetch("https://app.example/api/prg-start", { method: "POST", body: new Uint8Array(overLen) });
      assert.equal(rPrg.status, 200, "Pass-24 #2: Oversized POST->GET PRG MUST still follow bodyless GET");
      assert.equal(envPrg.calls.length, 2);
      assert.equal(envPrg.calls[1].method, "GET");
    }
    // XHR >4 MiB body also uploads once and skips replay on x-vb-retry-ticket!
    {
      const envXhrBig = mkSdkEnv({
        fetchImpl: async () => new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } }),
      });
      const x = new envXhrBig.ctx.XMLHttpRequest();
      x.open("POST", "/api/xhr-big");
      assert.equal(x.readyState, 1, "Pass-24 #2: Protected XHR MUST be opened before sending oversized body");
      const doneP = new Promise((r) => x.addEventListener("loadend", r));
      x.send(new Uint8Array(overLen));
      await doneP;
      assert.equal(x.status, 403);
      assert.equal(envXhrBig.calls.length, 1, "Pass-24 #2: Oversized XHR upload MUST NOT replay on retry header");
      assert.equal(envXhrBig.getTkCount(), 1);
    }
  }

  // (#3) Mutating init.method object is snapshotted once before /ticket await and preserves extension-method casing!
  {
    let methodReads = 0;
    const mutMethod = { toString() { methodReads += 1; return methodReads === 1 ? "Report" : "DELETE"; } };
    const env = mkSdkEnv();
    const r = await env.ctx.fetch("https://app.example/api/custom-method", { method: mutMethod });
    assert.equal(r.status, 200);
    assert.equal(methodReads, 1, "Pass-24 #3: Stateful init.method MUST be coerced once before /ticket await");
    assert.equal(env.calls.length, 1);
    assert.equal(env.calls[0].method, "Report", "Pass-24 #3: Extension-method casing MUST be preserved while matching attested method");
  }

  // (#4 & Pass-35 #7) Monitor-mode pass-through MUST NOT clone or start a replay reader on Request input when /ticket fails!
  {
    let cloneCalls = 0;
    let pulled = 0;
    const origProtoClone = globalThis.Request.prototype.clone;
    globalThis.Request.prototype.clone = function trackedClone() {
      cloneCalls += 1;
      return origProtoClone.call(this);
    };
    try {
      const envMon = mkSdkEnv({
        mode: "monitor",
        ticketImpl: async () => new Response("down", { status: 503 }),
        fetchImpl: async () => new Response("mon-pass", { status: 200 }),
      });
      const st = new ReadableStream({
        pull(ctrl) {
          pulled += 1;
          if (pulled <= 8) ctrl.enqueue(new Uint8Array([pulled]));
          else ctrl.close();
        },
      }, { highWaterMark: 0 });
      const req = new envMon.ctx.Request("https://app.example/api/mon-stream", { method: "POST", body: st, duplex: "half" });
      const r = await envMon.ctx.fetch(req);
      assert.equal(r.status, 200);
      await new Promise((res) => setTimeout(res, 20));
      assert.equal(cloneCalls, 0, "Pass-24 #4: Monitor pass-through MUST NOT invoke Request.prototype.clone()");
      assert.ok(pulled <= 1, `Pass-24 #4: Monitor pass-through MUST NOT eagerly drain Request body stream via replay reader (pulled ${pulled}/8)`);
      assert.equal(envMon.calls.length, 1);
      assert.equal(envMon.calls[0].headers["x-vb-ticket"], undefined);
      // Cleanly cancel unconsumed stream
      if (envMon.calls[0].input && envMon.calls[0].input.body) await envMon.calls[0].input.body.cancel().catch(() => {});
    } finally {
      globalThis.Request.prototype.clone = origProtoClone;
    }
  }

  // (#5) Protected path matching matches middleware variants (/api./secret, /api%20/secret) without mutating outgoing URL!
  {
    const env = mkSdkEnv();
    await env.ctx.fetch("https://app.example/api./secret", { method: "GET" });
    await env.ctx.fetch("https://app.example/api%20/secret", { method: "GET" });
    const x = new env.ctx.XMLHttpRequest();
    x.open("GET", "/api./xhr-secret");
    const doneP = new Promise((r) => x.addEventListener("loadend", r));
    x.send();
    await doneP;
    assert.equal(env.calls.length, 3);
    for (const c of env.calls) {
      assert.ok(c.headers["x-vb-ticket"], `Pass-24 #5: ${c.url} MUST receive VeilBreak attestation ticket`);
    }
    assert.equal(env.calls[0].url, "https://app.example/api./secret", "Pass-24 #5: Outgoing URL MUST NOT be mutated");
    assert.equal(env.calls[1].url, "https://app.example/api%20/secret");
    assert.equal(env.calls[2].url, "https://app.example/api./xhr-secret");
  }

  // (#6) CWE-200: Attested fetch AND attested XHR enforce mode="same-origin" (preventing cross-origin redirect header leakage),
  //      while monitor unattested pass-through stays unrestricted!
  {
    const envStrict = mkSdkEnv({
      fetchImpl: async (_i, _o, n) => n === 1
        ? new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } })
        : new Response("ok", { status: 200 }),
    });
    await envStrict.ctx.fetch("https://app.example/api/str-url", { method: "GET", mode: "cors" });
    await envStrict.ctx.fetch(new envStrict.ctx.Request("https://app.example/api/req-url", { method: "GET", mode: "cors" }));
    // Fetch-backed XHR GET same-origin mode assertion:
    const x = new envStrict.ctx.XMLHttpRequest();
    x.open("GET", "/api/xhr-same-origin");
    const doneP = new Promise((r) => x.addEventListener("loadend", r));
    x.send();
    await Promise.race([doneP, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-24 #6: Fetch-backed XHR GET loadend timeout")), 1000))]);
    assert.equal(envStrict.calls.length, 4, "Expect initial+retry for first call, plus Request call and Fetch-backed XHR GET call");
    for (const c of envStrict.calls) {
      assert.equal(c.mode, "same-origin", `Pass-24 #6: Attested Fetch/Fetch-backed XHR dispatch (${c.url}) MUST enforce mode="same-origin"`);
      assert.ok(c.headers["x-vb-ticket"], `Pass-24 #6: Attested dispatch (${c.url}) MUST include ticket`);
    }
    // Protected POST upload WITH xhr.upload listeners MUST dispatch with Fetch mode="same-origin".
    const envUploadMode = mkSdkEnv({
      fetchImpl: async () => new Response("ok", { status: 200 }),
    });
    const xUpMode = new envUploadMode.ctx.XMLHttpRequest();
    xUpMode.upload.addEventListener("progress", () => {});
    xUpMode.upload.addEventListener("load", () => {});
    const upModeDone = new Promise((r) => xUpMode.addEventListener("loadend", r));
    xUpMode.open("POST", "/api/upload-mode");
    xUpMode.send("secret-upload");
    await Promise.race([upModeDone, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-27 #4/#6: Protected upload mode test timed out")), 1000))]);
    assert.equal(envUploadMode.calls.length, 1);
    assert.equal(envUploadMode.calls[0].mode, "same-origin", "Pass-27 #4/#6: Protected upload with xhr.upload listeners MUST dispatch over Fetch mode='same-origin'");
    assert.ok(envUploadMode.calls[0].headers["x-vb-ticket"], "Pass-27 #4/#6: Attested upload MUST carry ticket header");
    // Real two-origin HTTP 307 redirect check using Node's Fetch implementation proving mode="same-origin" isolates the second origin!
    {
      let firstOriginHits = 0;
      let firstOriginMethod = "";
      let firstOriginPath = "";
      let secondOriginHits = 0;
      const srvB = http.createServer((_req, res) => { secondOriginHits += 1; res.writeHead(200); res.end("leaked"); });
      await new Promise((r) => srvB.listen(0, "127.0.0.1", r));
      const portB = srvB.address().port;
      const srvA = http.createServer((reqA, res) => {
        firstOriginHits += 1;
        firstOriginMethod = reqA.method;
        firstOriginPath = reqA.url;
        res.writeHead(307, { Location: `http://127.0.0.1:${portB}/leak` });
        res.end();
      });
      await new Promise((r) => srvA.listen(0, "127.0.0.1", r));
      const portA = srvA.address().port;
      try {
        await assert.rejects(
          () => fetch(`http://127.0.0.1:${portA}/api/upload-redir`, {
            method: "POST",
            mode: "same-origin",
            headers: { "X-VB-Ticket": "tk_secret_redir" },
            body: "secret-upload",
          }),
          /fetch|redirect|same-origin/i,
          "Pass-30 #4: Real Fetch mode='same-origin' MUST reject cross-origin 307 redirect"
        );
        assert.equal(firstOriginHits, 1, "Pass-39 #6: First origin srvA MUST receive the POST before rejecting cross-origin 307");
        assert.equal(firstOriginMethod, "POST");
        assert.equal(firstOriginPath, "/api/upload-redir");
        assert.equal(secondOriginHits, 0, "Pass-30 #4: Second origin MUST receive ZERO requests on mode='same-origin' cross-origin redirect");
      } finally {
        await new Promise((r) => srvA.close(r));
        await new Promise((r) => srvB.close(r));
      }
    }
    // Monitor unattested pass-through does NOT force mode="same-origin"
    const envMonMode = mkSdkEnv({
      mode: "monitor",
      ticketImpl: async () => new Response("err", { status: 503 }),
    });
    await envMonMode.ctx.fetch("https://app.example/api/mon-cors", { method: "GET", mode: "cors" });
    assert.equal(envMonMode.calls.length, 1);
    assert.equal(envMonMode.calls[0].mode, "cors", "Pass-24 #6: Unattested monitor pass-through MUST preserve caller mode");
  }

  // (#7) Windows spawnWithProcessGroupTimeout awaits slow (>1s) tree cleanup command instead of prematurely settling!
  {
    const killerEm = new EventEmitter();
    let settled = false;
    const p = spawnWithProcessGroupTimeout(
      process.execPath,
      ["-e", "process.exit(0);"],
      {
        timeout: 5000,
        platform: "win32",
        cmdTimeoutMs: 3000,
        winTreeKiller: () => {
          setTimeout(() => killerEm.emit("close", 0, null), 1200);
          return killerEm;
        },
      }
    ).then((r) => { settled = true; return r; });
    await new Promise((r) => setTimeout(r, 1050));
    assert.equal(settled, false, "Pass-24 #7: Windows cleanup taking >1s MUST NOT settle early before killer completes");
    const res = await p;
    assert.equal(res.error, null, `Pass-24 #7: Successful 1.2s Windows cleanup MUST settle cleanly without error (got ${res.error})`);
  }

  // (#8 / Pass-25 #10) Windows Job Object launcher uses launch-time kernel ownership (NO stale PID Stop-Process loop)!
  {
    const ps = buildWinJobLauncherScript();
    assert.ok(ps.includes("$ErrorActionPreference = 'Stop'"), "Pass-25 #10: Job launcher must enable Stop error action");
    assert.ok(ps.includes("CreateJobObjectW") && ps.includes("0x2000"), "Pass-25 #10: Must configure JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE");
    assert.ok(ps.includes("0x0002000D") && ps.includes("TerminateJobObject"), "Pass-25 #10 / Pass-36 #13: Must assign at creation time and terminate via kernel Job Object handle");
    assert.ok(ps.includes("QueryInformationJobObject"), "Pass-25 #10: Must confirm ActiveProcesses == 0");
    assert.equal(ps.includes("Stop-Process"), false, "Pass-25 #10: Must NOT stop Windows processes by potentially reused PID");
  }

  // (#9) terminateTrackedChildren retains ownership and reports failures when Windows tree cleanup fails!
  {
    const fakeChild = Object.assign(new EventEmitter(), { pid: 999999, exitCode: 0, signalCode: null, kill() {} });
    const reported = [];
    const termRes = await terminateTrackedChildren({
      children: [fakeChild],
      platform: "win32",
      cmdTimeoutMs: 200,
      graceMs: 20,
      hardGraceMs: 20,
      winTreeKiller: () => {
        const em = new EventEmitter();
        queueMicrotask(() => em.emit("close", 1, null));
        return em;
      },
      onCleanupError: (err, ch) => reported.push({ err, pid: ch.pid }),
    });
    assert.equal(termRes.ok, false, "Pass-24 #9: Failed shutdown tree cleanup MUST return ok=false");
    assert.equal(termRes.failures.length, 1);
    assert.equal(reported.length, 1);
    assert.equal(reported[0].pid, 999999);
  }

  // (#10) VB_BROKEN_INTEGRATION emitted in the middle of >30 KiB stderr (evicted from head AND tail) MUST still report ERROR,
  //       while an identical stderr tail without VB_BROKEN_INTEGRATION reports SKIPPED_MISSING_TOOL!
  {
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p24_stderr_"));
    const ranMarkerBroken = pathMod.join(tmpOut, "ran_broken.txt");
    const ranMarkerControl = pathMod.join(tmpOut, "ran_control.txt");
    try {
      const brokenSnippet = [
        `require("node:fs").writeFileSync(${JSON.stringify(ranMarkerBroken)}, "ran");`,
        'process.stderr.write("H".repeat(6000) + "\\n");',
        'process.stderr.write("VB_BROKEN_INTEGRATION: Installed package broken\\n");',
        'process.stderr.write("T".repeat(26000) + "\\n");',
        'process.stderr.write("Executable doesn\'t exist at /fake/browser\\n");',
        "process.exitCode = 1;",
      ].join("\n");
      const r = await runNodeBrowserCase(tmpOut, "mid_broken_sentinel", "Tier 2", "Mid-Stream Broken Sentinel", brokenSnippet, { timeout: 5000 });
      assert.equal(fsMod.existsSync(ranMarkerBroken), true, "Pass-42 #5: Child process MUST have executed before classifying stderr");
      assert.equal(r.status, "ERROR", `Pass-24 #10: Mid-stream VB_BROKEN_INTEGRATION MUST veto missing-tool skip (got ${JSON.stringify(r)})`);
      assert.match(String(r.note || ""), /Process exited rc=1/, "Pass-42 #5: Result note MUST reflect child exit rc=1");
      assert.match(String(r.note || ""), /Executable doesn't exist at \/fake\/browser/, "Pass-42 #5: Result note MUST contain expected stderr tail");

      const controlSnippet = [
        `require("node:fs").writeFileSync(${JSON.stringify(ranMarkerControl)}, "ran");`,
        'process.stderr.write("H".repeat(6000) + "\\n");',
        'process.stderr.write("T".repeat(26000) + "\\n");',
        'process.stderr.write("Executable doesn\'t exist at /fake/browser\\n");',
        "process.exitCode = 1;",
      ].join("\n");
      const ctrl = await runNodeBrowserCase(tmpOut, "mid_missing_control", "Tier 2", "Missing-Tool Control", controlSnippet, { timeout: 5000 });
      assert.equal(fsMod.existsSync(ranMarkerControl), true, "Pass-42 #5: Control child process MUST have executed");
      assert.equal(ctrl.status, "SKIPPED_MISSING_TOOL", `Pass-42 #5: Same stderr tail without VB_BROKEN_INTEGRATION MUST return SKIPPED_MISSING_TOOL (got ${JSON.stringify(ctrl)})`);
    } finally {
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }

  // (#11) resolveBrowserBin rejects invalid explicit override even when valid browser exists on PATH, while unset searches PATH!
  {
    const tmpBinDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p24_bin_"));
    try {
      const fakeChrome = pathMod.join(tmpBinDir, "google-chrome");
      fsMod.writeFileSync(fakeChrome, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
      assert.throws(
        () => resolveBrowserBin("VB_CHROME_BIN", ["google-chrome"], { env: { VB_CHROME_BIN: "/nonexistent/custom-chrome", PATH: tmpBinDir }, throwOnInvalid: true }),
        /Invalid explicit VB_CHROME_BIN/,
        "Pass-24 #11: Invalid explicit override MUST fail rather than falling back to PATH"
      );
      const nonThrow = resolveBrowserBin("VB_CHROME_BIN", ["google-chrome"], { env: { VB_CHROME_BIN: "/nonexistent/custom-chrome", PATH: tmpBinDir }, throwOnInvalid: false });
      assert.equal(nonThrow.bin, null);
      assert.ok(nonThrow.error instanceof Error);
      const fromPath = resolveBrowserBin("VB_CHROME_BIN", ["google-chrome"], { env: { PATH: tmpBinDir }, throwOnInvalid: true });
      assert.equal(fromPath, fakeChrome, "Pass-24 #11: Unset override MUST resolve browser from PATH");
    } finally {
      fsMod.rmSync(tmpBinDir, { recursive: true, force: true });
    }
  }

  // (#12) writeBenchResultsFile rejects symlink/hardlink to archived benchmarks/results.json WITHOUT truncating a single byte!
  {
    const benchDir = pathMod.resolve(__dirname, "..", "benchmarks");
    const archivedPath = pathMod.join(benchDir, "results.json");
    const origBytes = fsMod.readFileSync(archivedPath);
    const tmpDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p24_write_"));
    const symPath = pathMod.join(tmpDir, "sym-results.json");
    const normalPath = pathMod.join(tmpDir, "local-out.json");
    try {
      let symCreated = false;
      try {
        fsMod.symlinkSync(archivedPath, symPath);
        symCreated = true;
      } catch (e) {
        if (!e || (e.code !== "EPERM" && e.code !== "EACCES" && e.code !== "ENOTSUP")) throw e;
      }
      if (symCreated) {
        assert.throws(
          () => writeBenchResultsFile(symPath, '{"corrupted":true}\n'),
          /Refusing to overwrite tracked historical baseline/,
          "Pass-24 #12: Symlink to archived results.json MUST be rejected"
        );
        assert.deepEqual(fsMod.readFileSync(archivedPath), origBytes, "Pass-24 #12: Archived benchmarks/results.json MUST remain byte-for-byte untouched");
      }
      writeBenchResultsFile(normalPath, '{"ok":true}\n');
      assert.equal(fsMod.readFileSync(normalPath, "utf8"), '{"ok":true}\n');
      writeBenchResultsFile(normalPath, '{"ok":2}\n');
      assert.equal(fsMod.readFileSync(normalPath, "utf8"), '{"ok":2}\n', "Pass-24 #12: Shorter overwrite MUST truncate old trailing bytes cleanly");
    } finally {
      fsMod.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  // (#13) Timed-out runNodeBrowserCase returns ERROR even if a partial/complete JSON report was written, preserving diagnostics!
  {
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p24_tmo_"));
    try {
      const outFile = pathMod.join(tmpOut, "hung_after_post.json");
      const snippet = [
        `require("node:fs").writeFileSync(${JSON.stringify(outFile)}, JSON.stringify({ stage1: { blocked: true, score: 8, threshold: 4, reasons: ["WEBDRIVER"] }, stage2: null, probeMs: 5 }));`,
        "setInterval(() => {}, 1000);",
      ].join("\n");
      const r = await runNodeBrowserCase(tmpOut, "hung_after_post", "Tier 2", "Hung After Report", snippet, { timeout: 350 });
      assert.equal(r.status, "ERROR", `Pass-24 #13: Timed-out case MUST return ERROR (got ${JSON.stringify(r)})`);
      assert.ok(r.note.includes("ETIMEDOUT"), `Pass-24 #13: Error note must mention timeout (got ${r.note})`);
      assert.equal(r.diagnostics?.stage1?.score, 8, "Pass-24 #13: Diagnostics must retain posted report");
    } finally {
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }
});

test("55. Pass-25 audit regressions (FormData multipart framing in 4 MiB cap, absent Content-Length lengthComputable=false, CDP expiry without hardware probe rerun, UTF-8 JSON under ISO-8859-1 overrideMimeType, protected XHR upload.progress, atomic temp-file save preserving prior results, failed tree retained for shutdown retry, nonzero exit with complete report -> ERROR+diagnostics, puppeteer-extra missing peer skip)", async () => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const EventEmitter = require("node:events");
  const {
    writeBenchResultsFile,
    runNodeBrowserCase,
    spawnWithProcessGroupTimeout,
    terminateTrackedChildren,
    getTrackedChildGroupCount,
    CJS_REQUIRE_HELPER,
  } = require("../benchmarks/run_live_benchmark.js");

  const mkEnv25 = ({ fetchImpl, mode = "strict" } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false });
    let tkCount = 0;
    const calls = [];
    class FakeEv { constructor(t) { this.type = t; } }
    class FakeProgEv extends FakeEv {
      constructor(t, i = {}) { super(t); this.lengthComputable = Boolean(i.lengthComputable); this.loaded = i.loaded || 0; this.total = i.total || 0; }
    }
    class BaseXhr {
      constructor() {
        this._l = new Map();
        this.readyState = 0; this.status = 0; this.statusText = "";
        this.responseType = ""; this.withCredentials = false; this.timeout = 0;
        this.responseURL = ""; this.responseText = ""; this.response = ""; this.responseXML = null;
        this.upload = { _l: new Map(), addEventListener(t, fn) { (this._l.get(t) || this._l.set(t, []).get(t)).push(fn); }, dispatchEvent(e) { for (const fn of this._l.get(e.type) || []) fn.call(this, e); } };
      }
      addEventListener(t, fn) { (this._l.get(t) || this._l.set(t, []).get(t)).push(fn); }
      removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x !== fn)); }
      dispatchEvent(e) { const p = this["on" + e.type]; if (typeof p === "function") p.call(this, e); for (const fn of [...(this._l.get(e.type) || [])]) fn.call(this, e); }
      open(m, u, a = true) { this._m = m; this._u = u; this._a = Boolean(a); this.readyState = 1; }
      setRequestHeader() {}
      send() {}
      abort() { this.readyState = 0; }
      getAllResponseHeaders() { return ""; }
      getResponseHeader() { return null; }
    }
    const ctx = vm.createContext({
      window: null, self: null, addEventListener() {}, removeEventListener() {},
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      XMLHttpRequest: BaseXhr, Event: FakeEv, ProgressEvent: FakeProgEv,
      AbortController, DOMException, Headers: globalThis.Headers, Request: globalThis.Request, Response: globalThis.Response,
      Blob: globalThis.Blob, ReadableStream: globalThis.ReadableStream, FormData: globalThis.FormData,
      URLSearchParams: globalThis.URLSearchParams, TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder,
      URL, crypto: globalThis.crypto, performance: { now: () => 1000, getEntriesByType: () => [] },
      setTimeout, clearTimeout, console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.includes("/__veilbreak/ticket")) {
          tkCount += 1;
          return new Response(JSON.stringify({ ticket: `tk25_${tkCount}`, challenge: "00", difficulty: 0 }), { status: 200, headers: { "content-type": "application/json" } });
        }
        calls.push({ url: u, method: (init && init.method) || "GET" });
        if (fetchImpl) return fetchImpl(input, init, calls.length);
        return new Response("ok", { status: 200 });
      },
    });
    ctx.window = ctx; ctx.self = ctx;
    vm.runInContext(src, ctx);
    return { ctx, calls, getTkCount: () => tkCount };
  };

  // (#1) FormData with 1-char field name + (4 MiB - 1) byte Blob exceeds 4 MiB once multipart framing is accounted for -> NO replay;
  //      small FormData still replays cleanly!
  {
    const nearCapFd = new FormData();
    nearCapFd.append("a", new Blob([new Uint8Array(4 * 1024 * 1024 - 1)]));
    const envFdBig = mkEnv25({
      fetchImpl: async () => new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } }),
    });
    const rBig = await envFdBig.ctx.fetch("https://app.example/api/fd-cap", { method: "POST", body: nearCapFd });
    assert.equal(rBig.status, 403, "Pass-25 #1: FormData with (4 MiB - 1) file + multipart framing MUST NOT replay");
    assert.equal(envFdBig.calls.length, 1);
    assert.equal(envFdBig.getTkCount(), 1);

    const smallFd = new FormData();
    smallFd.append("a", new Blob([new Uint8Array(512)]));
    const envFdSmall = mkEnv25({
      fetchImpl: async (_i, _o, n) => n === 1
        ? new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } })
        : new Response("ok", { status: 200 }),
    });
    const rSmall = await envFdSmall.ctx.fetch("https://app.example/api/fd-small", { method: "POST", body: smallFd });
    assert.equal(rSmall.status, 200, "Pass-25 #1: Small FormData upload MUST remain replayable");
    assert.equal(envFdSmall.calls.length, 2);
  }

  // (#3 & #7) Absent Content-Length emits lengthComputable=false, total=0 (while positive Content-Length emits true & total=N),
  //           and protected XHR upload emits loadstart -> progress -> load -> loadend!
  {
    const envProg = mkEnv25({
      fetchImpl: async (u) => String(u).includes("/with-cl")
        ? new Response("hello", { status: 200, headers: { "content-length": "5" } })
        : { status: 200, statusText: "OK", url: String(u), redirected: false, headers: new Headers(), arrayBuffer: async () => new TextEncoder().encode("hello").buffer },
    });
    const xNoCl = new envProg.ctx.XMLHttpRequest();
    const dlNoCl = [];
    const upEvs = [];
    for (const ev of ["progress", "load", "loadend"]) xNoCl.addEventListener(ev, (e) => dlNoCl.push({ t: e.type, lc: e.lengthComputable, loaded: e.loaded, total: e.total }));
    for (const ev of ["loadstart", "progress", "load", "loadend"]) xNoCl.upload.addEventListener(ev, (e) => upEvs.push({ t: e.type, lc: e.lengthComputable, loaded: e.loaded, total: e.total }));
    xNoCl.open("POST", "/api/no-cl");
    const doneNoCl = new Promise((r) => xNoCl.addEventListener("loadend", r));
    xNoCl.send("abc");
    await Promise.race([doneNoCl, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-25 #3/#7: Timed out waiting for no-Content-Length loadend")), 1000))]);
    assert.ok(dlNoCl.length >= 2);
    for (const ev of dlNoCl) {
      assert.equal(ev.lc, false, `Pass-25 #3: Absent Content-Length MUST report lengthComputable=false on ${ev.t}`);
      assert.equal(ev.total, 0, `Pass-25 #3: Absent Content-Length MUST report total=0 on ${ev.t}`);
    }
    assert.deepEqual(upEvs.map((e) => e.t), ["loadstart", "progress", "load", "loadend"], "Pass-25 #7: Protected XHR upload MUST emit loadstart -> progress -> load -> loadend");
    assert.equal(upEvs[1].loaded, 3);
    assert.equal(upEvs[1].total, 3);

    const xWithCl = new envProg.ctx.XMLHttpRequest();
    const dlWithCl = [];
    xWithCl.addEventListener("load", (e) => dlWithCl.push({ lc: e.lengthComputable, loaded: e.loaded, total: e.total }));
    xWithCl.open("GET", "/api/with-cl");
    const doneWithCl = new Promise((r) => xWithCl.addEventListener("loadend", r));
    xWithCl.send();
    await Promise.race([doneWithCl, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-25 #3: Timed out waiting for with-Content-Length loadend")), 1000))]);
    assert.deepEqual(dlWithCl, [{ lc: true, loaded: 5, total: 5 }], "Pass-25 #3: Positive Content-Length without Content-Encoding MUST set lengthComputable=true & total=5");
  }

  // (#4) CDP evidence expires separately from cached hardware probes: verify() with active CDP -> advance past 15s window after CDP closes ->
  //      next verify() clears CDP_RUNTIME_ENABLE + bit 128 + weight WITHOUT rerunning hardware probes!
  {
    let fakeNow = 1000;
    let cdpOpen = true;
    let canvasProbeCalls = 0;
    const src = buildBrowserGateScript({ defaultMode: "strict", antiCdp: true, allowDevTools: false });
    const ctx = vm.createContext({
      window: null, self: null, addEventListener() {}, removeEventListener() {},
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
      Headers: globalThis.Headers, URL, crypto: globalThis.crypto, TextEncoder: globalThis.TextEncoder,
      performance: { now: () => fakeNow, getEntriesByType: () => [] },
      setTimeout, clearTimeout,
      console: {
        log() {}, warn() {}, error() {},
        debug(arg) { if (cdpOpen && arg && typeof arg === "object") void arg.stack; },
      },
      document: {
        readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {},
        createElement(tag) {
          if (tag === "canvas") {
            return {
              width: 32, height: 32,
              getContext(kind) {
                if (kind === "2d") {
                  canvasProbeCalls += 1;
                  return { fillStyle: "", fillRect() {}, getImageData: () => ({ data: new Uint8Array(32 * 32 * 4).fill(128) }) };
                }
                return null;
              },
            };
          }
          return { style: {}, remove() {} };
        },
      },
    });
    ctx.window = ctx; ctx.self = ctx;
    // Mark mock console.debug native so probeCdpWithConsole exercises it directly
    vm.runInContext(`
      const _origTs = Function.prototype.toString;
      const _dbgRef = console.debug;
      Function.prototype.toString = function toString() {
        if (this === _dbgRef) return "function debug() { [native code] }";
        return _origTs.call(this);
      };
    `, ctx);
    vm.runInContext(src, ctx);
    const v1 = await ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.ok(v1.reasons.includes("CDP_RUNTIME_ENABLE"), `Pass-25 #4: Initial active CDP verify MUST include CDP_RUNTIME_ENABLE (got ${JSON.stringify(v1.reasons)})`);
    assert.ok((v1.flags & 128) !== 0, "Pass-25 #4: Initial active CDP verify MUST set bit 128");
    const probesAfterV1 = canvasProbeCalls;
    assert.ok(probesAfterV1 >= 1, "Pass-25 #4: Hardware probes must run on cold verify");
    // Close CDP while STILL inside the 15s latch window -> remains latched!
    cdpOpen = false;
    fakeNow += 5000;
    const vLatched = await ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.ok(vLatched.reasons.includes("CDP_RUNTIME_ENABLE"), "Pass-25 #4: Active CDP evidence MUST remain latched inside 15s window");
    // Advance past 15s latch window from original positive observation at t=1000 (16001 is >15s after t=1000,
    // but ONLY 10001ms after the cached read at t=6000, catching any bug that renews the timestamp on cached reads!).
    fakeNow = 16001;
    const vCleared = await ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.equal(vCleared.reasons.includes("CDP_RUNTIME_ENABLE"), false, `Pass-25 #4: Expired CDP MUST clear CDP_RUNTIME_ENABLE (got ${JSON.stringify(vCleared.reasons)})`);
    assert.equal(vCleared.flags & 128, 0, "Pass-25 #4: Expired CDP MUST clear bit 128");
    assert.equal(vCleared.details.cdpRuntimeEnable, false);
    assert.ok(vCleared.score < v1.score, `Pass-25 #4: Expired CDP MUST subtract CDP weight (v1=${v1.score}, vCleared=${vCleared.score})`);
    assert.equal(canvasProbeCalls, probesAfterV1, "Pass-25 #4: Clearing expired CDP MUST NOT rerun cached hardware probes");
  }

  // (#9) Atomic temp-file save preserves prior results on disk-full/write error and removes temp file!
  {
    const tmpDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p25_atomic_"));
    const outFile = pathMod.join(tmpDir, "local-results.json");
    try {
      const priorContent = '{"version":"prev","ok":true}\n';
      writeBenchResultsFile(outFile, priorContent);
      assert.throws(
        () => writeBenchResultsFile(outFile, '{"version":"next","ok":true}\n', {
          writeSyncImpl() {
            const err = new Error("ENOSPC: no space left on device");
            err.code = "ENOSPC";
            throw err;
          },
        }),
        /ENOSPC/,
        "Pass-25 #9: Failed replacement write MUST throw"
      );
      assert.equal(fsMod.readFileSync(outFile, "utf8"), priorContent, "Pass-25 #9: Prior results MUST remain intact after failed replacement write");
      assert.deepEqual(fsMod.readdirSync(tmpDir), ["local-results.json"], "Pass-25 #9: Failed temp file MUST be cleaned up");
    } finally {
      fsMod.rmSync(tmpDir, { recursive: true, force: true });
    }
  }

  // (#11) Failed Windows process-tree cleanup retains child in activeChildGroups so final terminateTrackedChildren() retries it!
  {
    const beforeTracked = getTrackedChildGroupCount();
    const failRes = await spawnWithProcessGroupTimeout(process.execPath, ["-e", "process.exit(0);"], {
      timeout: 5000,
      platform: "win32",
      cmdTimeoutMs: 100,
      winTreeKiller: () => {
        const em = new EventEmitter();
        setImmediate(() => em.emit("close", 1, null));
        return em;
      },
    });
    assert.ok(failRes.error instanceof Error);
    assert.equal(getTrackedChildGroupCount(), beforeTracked + 1, "Pass-25 #11: Failed Windows tree MUST remain registered in activeChildGroups for shutdown retry");
    let retryCalls = 0;
    const retryOut = await terminateTrackedChildren({
      platform: "win32",
      cmdTimeoutMs: 200,
      graceMs: 20,
      hardGraceMs: 20,
      winTreeKiller: () => {
        retryCalls += 1;
        const em = new EventEmitter();
        setImmediate(() => em.emit("close", 0, null));
        return em;
      },
    });
    assert.equal(retryOut.ok, true, "Pass-25 #11: Final shutdown retry MUST succeed once killer succeeds");
    assert.ok(retryCalls >= 1, "Pass-25 #11: Final shutdown MUST retry the retained failed tree");
    assert.equal(getTrackedChildGroupCount(), beforeTracked, "Pass-25 #11: Confirmed shutdown cleanup MUST unregister retained tree");
  }

  // (#12) Nonzero child exit AFTER writing a complete report MUST report ERROR with diagnostics (never OK), while exit 0 reports OK!
  {
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p25_rc_"));
    try {
      const completeReport = {
        stage1: { blocked: true, score: 8, threshold: 4, reasons: ["WEBDRIVER_FLAG"], apiPassiveStatus: 403 },
        stage2: { combinedBlocked: true, clickScore: 4, clickReasons: ["UNTRUSTED_SYNTHETIC_CLICK"], apiActiveStatus: 403 },
        probeMs: 12,
      };
      const failOut = pathMod.join(tmpOut, "close_reject.json");
      const rFail = await runNodeBrowserCase(
        tmpOut, "close_reject", "Tier 2", "Close Reject After Stage2",
        `require("node:fs").writeFileSync(${JSON.stringify(failOut)}, ${JSON.stringify(JSON.stringify(completeReport))}); console.error("b.close rejected"); process.exit(1);`,
        { timeout: 5000 }
      );
      assert.equal(rFail.status, "ERROR", `Pass-25 #12: Nonzero exit after report MUST return ERROR (got ${JSON.stringify(rFail)})`);
      assert.equal(rFail.diagnostics?.stage1?.score, 8, "Pass-25 #12: Diagnostics MUST preserve report from nonzero exit");

      const okOut = pathMod.join(tmpOut, "clean_exit.json");
      const rOk = await runNodeBrowserCase(
        tmpOut, "clean_exit", "Tier 2", "Clean Exit Stage2",
        `require("node:fs").writeFileSync(${JSON.stringify(okOut)}, ${JSON.stringify(JSON.stringify(completeReport))}); process.exit(0);`,
        { timeout: 5000 }
      );
      assert.equal(rOk.status, "OK", `Pass-25 #12: Clean rc=0 exit with complete report MUST return OK (got ${JSON.stringify(rOk)})`);
    } finally {
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }

  // (#13) puppeteer-extra + stealth without either puppeteer or puppeteer-core skips cleanly as SKIPPED_MISSING_TOOL;
  //       broken installed puppeteer-core still reports ERROR!
  {
    const tmpNp = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p25_pupp_"));
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p25_pupp_out_"));
    const prevNp = process.env.VB_PUPPETEER_NODE_PATH;
    try {
      for (const name of ["puppeteer-extra", "puppeteer-extra-plugin-stealth"]) {
        const d = pathMod.join(tmpNp, name);
        fsMod.mkdirSync(d, { recursive: true });
        fsMod.writeFileSync(pathMod.join(d, "package.json"), JSON.stringify({ name, main: "./index.js" }));
        fsMod.writeFileSync(pathMod.join(d, "index.js"), "module.exports = { use() {} };\n");
      }
      const snippet = `${CJS_REQUIRE_HELPER}\nrequireRequestedPkg("puppeteer-extra");\nrequireAnyRequestedPkg(["puppeteer", "puppeteer-core"]);\nrequireRequestedPkg("puppeteer-extra-plugin-stealth");`;
      const rSkip = await runNodeBrowserCase(tmpOut, "pupp_no_peer", "Tier 3", "Puppeteer No Peer", snippet, { timeout: 5000, nodePath: tmpNp });
      assert.equal(rSkip.status, "SKIPPED_MISSING_TOOL", `Pass-25 #13: Absent puppeteer & puppeteer-core MUST skip cleanly (got ${JSON.stringify(rSkip)})`);

      // Install broken puppeteer-core (missing entry) -> MUST report ERROR!
      const brokenCore = pathMod.join(tmpNp, "puppeteer-core");
      fsMod.mkdirSync(brokenCore, { recursive: true });
      fsMod.writeFileSync(pathMod.join(brokenCore, "package.json"), JSON.stringify({ name: "puppeteer-core", main: "./dist/missing.js" }));
      const rBroken = await runNodeBrowserCase(tmpOut, "pupp_broken_peer", "Tier 3", "Puppeteer Broken Peer", snippet, { timeout: 5000, nodePath: tmpNp });
      assert.equal(rBroken.status, "ERROR", `Pass-25 #13: Installed broken puppeteer-core MUST report ERROR (got ${JSON.stringify(rBroken)})`);
    } finally {
      if (prevNp === undefined) delete process.env.VB_PUPPETEER_NODE_PATH;
      else process.env.VB_PUPPETEER_NODE_PATH = prevNp;
      fsMod.rmSync(tmpNp, { recursive: true, force: true });
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }
});

test("56. Pass-26 audit regressions (malformed XML responseXML===null, independent XHR upload completion via inner XHR before slow response timeout, defensive verify().details copy, ticket endpoint resolved against location.origin under cross-origin <base>, CDP-dependent software WebGL expires with CDP, denial body inspection arms timer before clone/read, Win Job Object TerminateProcess + confirmed cleanup + promise timeout + canonical rename + fsync propagation + cleanup-gated publish)", async () => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const { EventEmitter } = require("node:events");
  const {
    buildWinJobLauncherScript,
    runWinCleanupCommand,
    finalizeBenchmarkRun,
    writeBenchResultsFile,
  } = require("../benchmarks/run_live_benchmark.js");

  const mkEnv26 = ({
    fetchImpl,
    baseURI = "https://app.example/page",
    domParser = null,
    xhrSendHook = null,
    includeUploadClass = false,
    setTimeoutOverride = undefined,
    webglRenderer = "",
    hasWindowChrome = true,
    webdriver = false,
    cdpGetter = () => false,
    nowFn = null,
  } = {}) => {
    const src = buildBrowserGateScript({
      mode: "strict",
      antiCdp: true,
      allowDevTools: false,
      protectedPaths: ["/api"],
    });
    const calls = [];
    let tkCount = 0;
    class EvT {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
      removeEventListener(t, fn) { if (this._l.has(t)) this._l.set(t, this._l.get(t).filter((x) => x !== fn)); }
      dispatchEvent(e) {
        const h = this["on" + e.type];
        if (typeof h === "function") h.call(this, e);
        for (const fn of (this._l.get(e.type) || []).slice()) fn.call(this, e);
        return true;
      }
    }
    class XMLHttpRequestUpload extends EvT {}
    class MockXhr26 extends EvT {
      constructor() {
        super();
        this._rs = 0; this._st = 0; this._stTxt = ""; this._url = "";
        this._hdrs = new Map(); this._respHdrs = new Map();
        this.responseType = ""; this.responseText = ""; this.response = ""; this.responseXML = undefined;
        this.timeout = 0; this.withCredentials = false;
        this.upload = new XMLHttpRequestUpload();
      }
      get readyState() { return this._rs; }
      get status() { return this._st; }
      get statusText() { return this._stTxt; }
      get responseURL() { return this._url; }
      open(m, u) { this._m = m; this._u = u; this._rs = 1; }
      setRequestHeader(k, v) { this._hdrs.set(String(k).toLowerCase(), String(v)); }
      getResponseHeader(k) { const v = this._respHdrs.get(String(k).toLowerCase()); return v === undefined ? null : v; }
      getAllResponseHeaders() { return [...this._respHdrs.entries()].map(([k, v]) => `${k}: ${v}\r\n`).join(""); }
      abort() { this._aborted = true; if (this._rs !== 1) this._rs = 0; }
      send(b) { if (xhrSendHook) xhrSendHook(this, b); }
    }
    const fakeGlProto = {
      DITHER: 0, COLOR_BUFFER_BIT: 0, RGBA: 0, UNSIGNED_BYTE: 0, MAX_TEXTURE_SIZE: 1,
      disable() {}, clearColor() {}, clear() {},
      readPixels(_x, _y, _w, _h, _f, _t, arr) { for (let i = 0; i < arr.length; i += 4) { arr[i] = 128; arr[i + 1] = 128; arr[i + 2] = 128; arr[i + 3] = 255; } },
      getExtension(n) { return n === "WEBGL_debug_renderer_info" ? { UNMASKED_RENDERER_WEBGL: 99 } : null; },
      getParameter(k) { return k === 99 ? webglRenderer : 16384; },
      getSupportedExtensions() { return Array.from({ length: 35 }, (_, i) => `EXT_${i}`); },
    };
    const fakeGl = webglRenderer ? Object.create(fakeGlProto) : null;
    const wdVal = Boolean(webdriver);
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      location: { origin: "https://app.example", href: "https://app.example/page", pathname: "/page" },
      __wdVal26: wdVal,
      screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1280, outerHeight: 880, screenX: 10, screenY: 10, devicePixelRatio: 1,
      document: {
        baseURI,
        readyState: "complete",
        documentElement: null,
        body: null,
        createElement(tag) {
          if (String(tag).toLowerCase() === "canvas") {
            return {
              width: 32, height: 32,
              getContext(kind) { return (kind === "webgl2" || kind === "webgl") ? fakeGl : null; },
            };
          }
          return { style: {}, remove() {}, appendChild() {}, getBoundingClientRect() { return { left: 10, top: 20, width: 100, height: 50 }; } };
        },
        addEventListener() {},
      },
      __cdpGetter26: cdpGetter,
      console: { log() {}, warn() {}, error() {} },
      performance: { now: nowFn || (() => Date.now()) },
      setTimeout: setTimeoutOverride !== undefined ? setTimeoutOverride : setTimeout,
      clearTimeout,
      URL, URLSearchParams, Headers, Request, Response, Blob, FormData, TextEncoder, TextDecoder, AbortController,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, o = {}) { this.type = t; Object.assign(this, o); } },
      XMLHttpRequest: MockXhr26,
      ...(includeUploadClass ? { XMLHttpRequestUpload } : {}),
      ...(domParser ? { DOMParser: domParser } : {}),
      ...(hasWindowChrome ? { chrome: {} } : {}),
      crypto: globalThis.crypto,
      fetch: async (input, init) => {
        const urlStr = typeof input === "string" ? input : input.url;
        calls.push({ url: urlStr, init });
        if (urlStr.endsWith("/__veilbreak/ticket")) {
          tkCount += 1;
          return new Response(JSON.stringify({ ok: true, ticket: `tk26_${tkCount}`, challenge: "ch26", difficulty: 0, mode: "strict" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return fetchImpl(input, init, calls.length);
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(`(() => {
      function Navigator() {}
      Object.defineProperty(Navigator.prototype, "webdriver", { get: function webdriver() { return globalThis.__wdVal26; }, configurable: true });
      Object.defineProperty(Navigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
      Object.defineProperty(Navigator.prototype, "userAgent", { get: function userAgent() { return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"; }, configurable: true });
      const nav = Object.create(Navigator.prototype);
      nav.hardwareConcurrency = 8;
      nav.maxTouchPoints = 0;
      nav.languages = ["en-US"];
      globalThis.Navigator = Navigator;
      globalThis.navigator = nav;
      console.debug = function debug(e) { if (globalThis.__cdpGetter26() && e && typeof e === "object") void e.stack; };
      const origTs = Function.prototype.toString;
      const dbg = console.debug;
      const wdGet = Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver").get;
      const plGet = Object.getOwnPropertyDescriptor(Navigator.prototype, "platform").get;
      const uaGet = Object.getOwnPropertyDescriptor(Navigator.prototype, "userAgent").get;
      Function.prototype.toString = function toString() {
        if (this === Function.prototype.toString) return "function toString() { [native code] }";
        if (this === dbg) return "function debug() { [native code] }";
        if (this === wdGet) return "function get webdriver() { [native code] }";
        if (this === plGet) return "function get platform() { [native code] }";
        if (this === uaGet) return "function get userAgent() { [native code] }";
        return origTs.call(this);
      };
    })();`, ctx);
    vm.runInContext(src, ctx);
    return { ctx, calls, getTkCount: () => tkCount };
  };

  // (#1) Malformed application/xml response MUST return responseXML === null and response === null (for document), while well-formed XML preserves parsed document!
  {
    const errNs = "http://www.mozilla.org/newlayout/xml/parsererror.xml";
    class FakeDomParser {
      parseFromString(text, type) {
        if (type === "application/xml" && (text === "<" || text.includes("<broken"))) {
          return {
            documentElement: { localName: "parsererror", namespaceURI: errNs },
            getElementsByTagName(t) { return t === "parsererror" ? [{ namespaceURI: errNs }] : []; },
            getElementsByTagNameNS(ns, t) { return ns === errNs && t === "parsererror" ? [{ namespaceURI: errNs }] : []; },
          };
        }
        return {
          documentElement: { localName: "ok", tagName: "ok" },
          getElementsByTagName() { return []; },
          getElementsByTagNameNS() { return []; },
        };
      }
    }
    const envXml = mkEnv26({
      domParser: FakeDomParser,
      fetchImpl: async (u) => String(u).includes("/bad-xml")
        ? new Response("<broken><unclosed>", { status: 200, headers: { "content-type": "application/xml" } })
        : new Response("<ok/>", { status: 200, headers: { "content-type": "application/xml" } }),
    });
    const xBad = new envXml.ctx.XMLHttpRequest();
    xBad.open("GET", "/api/bad-xml");
    const pBad = new Promise((r) => xBad.addEventListener("loadend", r));
    xBad.send();
    await pBad;
    assert.equal(xBad.responseXML, null, "Pass-26 #1: Malformed XML MUST expose responseXML === null");

    const xBadDoc = new envXml.ctx.XMLHttpRequest();
    xBadDoc.responseType = "document";
    xBadDoc.open("GET", "/api/bad-xml");
    const pBadDoc = new Promise((r) => xBadDoc.addEventListener("loadend", r));
    xBadDoc.send();
    await pBadDoc;
    assert.equal(xBadDoc.response, null, "Pass-26 #1: Malformed XML with responseType='document' MUST expose response === null");
    assert.equal(xBadDoc.responseXML, null);

    const xGood = new envXml.ctx.XMLHttpRequest();
    xGood.open("GET", "/api/good-xml");
    const pGood = new Promise((r) => xGood.addEventListener("loadend", r));
    xGood.send();
    await pGood;
    assert.equal(xGood.responseXML && xGood.responseXML.documentElement.localName, "ok", "Pass-26 #1: Well-formed XML MUST preserve parsed document");
  }

  // (#3 / Pass-27 #6) Protected XHR with upload listeners stays on Fetch mode="same-origin" (preventing CWE-200 cross-origin redirect header leakage),
  //      emits upload.loadstart before response headers, and on timeout aborts Fetch & emits timeout/loadend in spec order without duplicate loadend!
  {
    let nativeXhrUsed = false;
    let fetchAborted = false;
    let fetchOptsSeen = null;
    const envUp = mkEnv26({
      includeUploadClass: true,
      xhrSendHook() { nativeXhrUsed = true; },
      fetchImpl: (_input, init) => new Promise((_res, rej) => {
        fetchOptsSeen = init;
        if (init && init.signal) {
          init.signal.addEventListener("abort", () => {
            fetchAborted = true;
            rej(new Error("aborted"));
          });
        }
      }),
    });
    const xUp = new envUp.ctx.XMLHttpRequest();
    const trace = [];
    for (const ev of ["loadstart", "progress", "load", "loadend", "timeout", "error", "abort"]) {
      xUp.upload.addEventListener(ev, () => trace.push(`up:${ev}`));
    }
    let tmoDoneRes;
    const tmoDoneP = new Promise((r) => { tmoDoneRes = r; });
    for (const ev of ["timeout", "loadend"]) {
      xUp.addEventListener(ev, () => { trace.push(`xhr:${ev}`); if (ev === "loadend") tmoDoneRes(); });
    }
    xUp.timeout = 45;
    xUp.open("POST", "/api/slow-response-upload");
    xUp.send("upload-body");
    await Promise.race([tmoDoneP, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-26 #3: Upload timeout test timed out")), 1000))]);
    assert.equal(nativeXhrUsed, false, "Pass-27 #6: Protected attested upload MUST NOT use native XHR (must stay on Fetch mode='same-origin')");
    assert.equal(fetchOptsSeen && fetchOptsSeen.mode, "same-origin", "Pass-27 #6: Protected upload Fetch MUST enforce mode='same-origin'");
    const sentHdrs = new Headers(fetchOptsSeen && fetchOptsSeen.headers);
    assert.ok(sentHdrs.get("x-vb-ticket"), "Pass-26 #3: Protected upload MUST carry X-VB-Ticket attestation header");
    assert.ok(sentHdrs.get("x-vb-attest"), "Pass-26 #3: Protected upload MUST carry X-VB-Attest header");
    assert.equal(fetchAborted, true, "Pass-26 #3: Underlying Fetch AbortController MUST abort on timeout");
    assert.deepEqual(
      trace,
      ["up:loadstart", "up:timeout", "up:loadend", "xhr:timeout", "xhr:loadend"],
      `Pass-26 #3: Pre-response upload timeout MUST emit spec-ordered upload+xhr timeout/loadend without duplicate loadend (got ${JSON.stringify(trace)})`
    );
  }

  // (#4) verify({ antiCdp: false }).details MUST be a defensive copy so caller mutation cannot poison cached probe details!
  {
    const envCopy = mkEnv26({ fetchImpl: async () => new Response("ok", { status: 200 }) });
    const r1 = await envCopy.ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
    const origPlatform = r1.details.platform;
    r1.details.platform = "CALLER_MUTATED";
    r1.details.customTag = "injected";
    const r2 = await envCopy.ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
    assert.equal(r2.details.platform, origPlatform, "Pass-26 #4: Mutating verify().details MUST NOT affect subsequent cached verdicts");
    assert.equal(r2.details.customTag, undefined);
  }

  // (#5) Cross-origin <base> MUST NOT redirect /__veilbreak/ticket away from window.location.origin, and ticket fetch MUST use mode: "same-origin"!
  {
    const envBase = mkEnv26({
      baseURI: "https://assets.cdn.example/static/",
      fetchImpl: async () => new Response("ok", { status: 200 }),
    });
    const resp = await envBase.ctx.fetch("https://app.example/api/items", { method: "GET" });
    assert.equal(resp.status, 200);
    assert.equal(envBase.calls[0].url, "https://app.example/__veilbreak/ticket", "Pass-26 #5: Ticket fetch MUST resolve against location.origin despite cross-origin <base>");
    assert.equal(envBase.calls[0].init && envBase.calls[0].init.mode, "same-origin", "Pass-26 #5: Ticket fetch MUST enforce mode: 'same-origin'");
  }

  // (#6) Software WebGL + DevTools open (no independent headless evidence): HEADLESS_SOFTWARE_WEBGL MUST expire once DevTools closes and 15s CDP latch expires;
  //      independent headless evidence (missing window.chrome) MUST retain HEADLESS_SOFTWARE_WEBGL!
  {
    let cdpOpen = true;
    let fakeNow = 10_000;
    const envSw = mkEnv26({
      webglRenderer: "Google SwiftShader",
      hasWindowChrome: true,
      webdriver: false,
      cdpGetter: () => cdpOpen,
      nowFn: () => fakeNow,
      fetchImpl: async () => new Response("ok", { status: 200 }),
    });
    const v1 = await envSw.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.ok(v1.reasons.includes("CDP_RUNTIME_ENABLE"), "Pass-26 #6: Active CDP MUST score while DevTools open");
    assert.ok(v1.reasons.includes("HEADLESS_SOFTWARE_WEBGL"), "Pass-26 #6: SwiftShader + active CDP MUST score HEADLESS_SOFTWARE_WEBGL while DevTools open");
    cdpOpen = false;
    fakeNow += 20_000; // Past 15s CDP latch window
    const v2 = await envSw.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.equal(v2.reasons.includes("CDP_RUNTIME_ENABLE"), false, "Pass-26 #6: CDP MUST expire after 15s window");
    assert.equal(v2.reasons.includes("HEADLESS_SOFTWARE_WEBGL"), false, `Pass-26 #6: CDP-only HEADLESS_SOFTWARE_WEBGL MUST expire with CDP (got ${JSON.stringify(v2.reasons)})`);
    assert.equal(v2.details.softwareWebglHeadless, false, "Pass-26 #6: softwareWebglHeadless detail MUST clear once CDP expires");
    assert.equal(v2.flags & (128 | 32768), 0, "Pass-26 #6: Both CDP (128) and HEADLESS_SOFTWARE_WEBGL (32768) bits MUST clear");
    assert.equal(v1.score - v2.score, 7, `Pass-26 #6: Expiring CDP + CDP-only software WebGL MUST drop score by 7 (4+3), got v1=${v1.score}, v2=${v2.score}`);

    // With independent headless evidence (missing window.chrome on Chrome UA), HEADLESS_SOFTWARE_WEBGL MUST persist after CDP clears!
    let cdpOpen2 = true;
    let fakeNow2 = 50_000;
    const envSwIndep = mkEnv26({
      webglRenderer: "Google SwiftShader",
      hasWindowChrome: false,
      webdriver: false,
      cdpGetter: () => cdpOpen2,
      nowFn: () => fakeNow2,
      fetchImpl: async () => new Response("ok", { status: 200 }),
    });
    const vi1 = await envSwIndep.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.ok(vi1.reasons.includes("HEADLESS_SOFTWARE_WEBGL"));
    cdpOpen2 = false;
    fakeNow2 += 20_000;
    const vi2 = await envSwIndep.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.equal(vi2.reasons.includes("CDP_RUNTIME_ENABLE"), false);
    assert.ok(vi2.reasons.includes("HEADLESS_SOFTWARE_WEBGL"), "Pass-26 #6: Independent headless evidence MUST preserve HEADLESS_SOFTWARE_WEBGL after CDP clears");
    assert.equal(vi2.details.softwareWebglHeadless, true);
    assert.equal(vi1.score - vi2.score, 4, `Pass-26 #6: Only CDP (+4) expires when independent headless evidence remains (got vi1=${vi1.score}, vi2=${vi2.score})`);
  }

  // (#7) Denial body inspection MUST NOT clone or stall on a redirected JSON 403 when setTimeout is missing or throws!
  for (const badTimer of [null, () => { throw new Error("TIMER_BLOCKED"); }]) {
    let cloneCalled = false;
    const envNoTimer = mkEnv26({
      setTimeoutOverride: badTimer,
      fetchImpl: async () => ({
        ok: false,
        status: 403,
        redirected: true,
        url: "https://app.example/api/target",
        headers: new Headers({ "content-type": "application/json" }),
        clone() {
          cloneCalled = true;
          return { body: { getReader() { return { read: () => new Promise(() => {}), cancel: async () => {} }; } } };
        },
      }),
    });
    const r = await envNoTimer.ctx.fetch("https://app.example/api/redir", { method: "GET" });
    assert.equal(r.status, 403, "Pass-26 #7: Without working deadline timer, MUST return original 403 without stalling");
    assert.equal(cloneCalled, false, "Pass-26 #7: Without working deadline timer, MUST NOT clone response body");
  }

  // (#8, #11, #13) Windows Job Object script + cleanup confirmation + promise timeout on taskkillRunner
  {
    const psSrc = buildWinJobLauncherScript();
    assert.ok(psSrc.includes("CreateProcessExW") && !psSrc.includes("AssignProcessToJobObject"), "Pass-36 #13: Must require creation-time Job Object assignment without post-create fallback");
    assert.ok(psSrc.includes("NO_CHILD_CREATED:"), "Pass-36 #13: Unavailable creation-time job assignment MUST report NO_CHILD_CREATED without launching target");
    assert.ok(psSrc.includes("VB_JOB_CLEANUP=CONFIRMED") && psSrc.includes("VB_JOB_CLEANUP=UNCONFIRMED"), "Pass-26 #11: Job host MUST report cleanup confirmation separately from browser exit status");

    // Fake host child exiting WITHOUT VB_JOB_CLEANUP=CONFIRMED MUST NOT be marked clean!
    const fakeHost = Object.assign(new EventEmitter(), {
      pid: 999991, exitCode: null, signalCode: null,
      stdin: { destroyed: false, end() { setTimeout(() => { fakeHost.exitCode = 0; fakeHost.emit("close", 0, null); }, 10); } },
      stdout: { readableEnded: true, destroyed: true },
      kill() { setTimeout(() => { fakeHost.signalCode = "SIGKILL"; fakeHost.emit("close", null, "SIGKILL"); }, 10); },
    });
    const unconfRes = await runWinCleanupCommand(fakeHost, "SIGTERM", { fallback: false, cmdTimeoutMs: 500 });
    assert.equal(unconfRes.ok, false, "Pass-26 #11: Host exit without VB_JOB_CLEANUP=CONFIRMED MUST NOT be treated as confirmed cleanup");

    // Never-settling promise-returning taskkillRunner MUST time out after cmdTimeoutMs!
    const t0 = Date.now();
    const tmoRes = await runWinCleanupCommand(
      { pid: 999992, exitCode: null, signalCode: null, kill() {} },
      "SIGTERM",
      { taskkillRunner: () => new Promise(() => {}), fallback: false, cmdTimeoutMs: 60 }
    );
    assert.equal(tmoRes.ok, false, "Pass-26 #13: Never-settling promise taskkillRunner MUST fail on cmdTimeoutMs");
    assert.ok(/timed out/i.test(String(tmoRes.error && tmoRes.error.message)), "Pass-26 #13: Error must report timeout");
    assert.ok(Date.now() - t0 < 1000, "Pass-26 #13: Timeout must settle promptly");
  }

  // (#9, #10, #12) fsyncSync error preserves prior report & cleans .tmp; canonical destination rename; finalizeBenchmarkRun gates publish on cleanup ok!
  {
    const tmpDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p26_out_"));
    const realDir = pathMod.join(tmpDir, "real");
    const linkDir = pathMod.join(tmpDir, "link");
    fsMod.mkdirSync(realDir, { recursive: true });
    const dst = pathMod.join(realDir, "bench.json");
    fsMod.writeFileSync(dst, '{"prior":true}\n', "utf8");

    // (#12) fsyncSync failure MUST propagate without replacing previous report or leaking .tmp
    const origFsync = fsMod.fsyncSync;
    fsMod.fsyncSync = () => { throw new Error("SIMULATED_FSYNC_EIO"); };
    try {
      assert.throws(() => writeBenchResultsFile(dst, '{"new":true}\n'), /SIMULATED_FSYNC_EIO/, "Pass-26 #12: fsyncSync failure MUST propagate");
      assert.equal(fsMod.readFileSync(dst, "utf8"), '{"prior":true}\n', "Pass-26 #12: Prior report MUST remain intact on fsync error");
      assert.deepEqual(fsMod.readdirSync(realDir).filter((f) => f.endsWith(".tmp")), [], "Pass-26 #12: Temp file MUST be cleaned up on fsync error");
    } finally {
      fsMod.fsyncSync = origFsync;
    }

    // (#9) Rename MUST target canonical realParent path (NOT retargeted symlink alias)
    let symlinkOk = true;
    try { fsMod.symlinkSync(realDir, linkDir); } catch { symlinkOk = false; }
    if (symlinkOk) {
      const altDir = pathMod.join(tmpDir, "alt");
      fsMod.mkdirSync(altDir, { recursive: true });
      const aliasOut = pathMod.join(linkDir, "bench.json");
      writeBenchResultsFile(aliasOut, '{"updated":1}\n', {
        writeSyncImpl(fd, buf, off, len, pos) {
          // Retarget symlink mid-write; canonical realParent rename must still publish to realDir/bench.json, NOT altDir/bench.json!
          fsMod.unlinkSync(linkDir);
          fsMod.symlinkSync(altDir, linkDir);
          assert.equal(
            fsMod.realpathSync(linkDir),
            fsMod.realpathSync(altDir),
            "Pass-31 #11: Symlink alias MUST resolve to altDir before testing canonical publish"
          );
          return fsMod.writeSync(fd, buf, off, len, pos);
        },
      });
      assert.equal(fsMod.readFileSync(dst, "utf8"), '{"updated":1}\n', "Pass-26 #9: Rename MUST publish to checked canonical realParent destination");
      assert.equal(fsMod.existsSync(pathMod.join(altDir, "bench.json")), false, "Pass-26 #9: Retargeted symlink directory MUST NOT receive published file");
    }
    fsMod.rmSync(tmpDir, { recursive: true, force: true });

    // (#10) finalizeBenchmarkRun refuses to publish if cleanup fails, and publishes only after cleanup succeeds
    let pubOnFail = false;
    await assert.rejects(
      () => finalizeBenchmarkRun({
        cleanupFn: async () => ({ ok: false, failures: [{ pid: 42, error: new Error("STILL_ALIVE") }] }),
        publishFn: () => { pubOnFail = true; },
      }),
      /STILL_ALIVE|cleanup failed/i,
      "Pass-26 #10: Failed process cleanup MUST propagate error"
    );
    assert.equal(pubOnFail, false, "Pass-26 #10: Report MUST NOT be published when process cleanup fails");

    let pubOnOk = false;
    await finalizeBenchmarkRun({
      cleanupFn: async () => ({ ok: true, failures: [] }),
      publishFn: () => { pubOnOk = true; },
    });
    assert.equal(pubOnOk, true, "Pass-26 #10: Report MUST publish once process cleanup succeeds");
  }
});

test("57. Pass-27 audit regressions (XHR responseType blob->text in HEADERS_RECEIVED, live viewport chrome restoration clears stale vpCdp without rerunning hardware probes, cancellable Request stream replay reader + non-blocking 403 on open stream, POSIX detached descendant PGID SIGKILL cleanup, playwright-extra missing/present/broken peer classification, stopBenchmarkServer survival failure, finalizeBenchmarkRun cancellation recheck, Win Job Object NUL handles + WAIT_OBJECT_0 check)", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const { EventEmitter } = require("node:events");
  const {
    buildWinJobLauncherScript,
    buildPlaywrightSnippet,
    runNodeBrowserCase,
    stopBenchmarkServer,
    finalizeBenchmarkRun,
    spawnWithProcessGroupTimeout,
    getTrackedChildGroupCount,
  } = require("../benchmarks/run_live_benchmark.js");

  const mkEnv27 = ({
    fetchImpl = async () => new Response("ok", { status: 200 }),
    ticketImpl = null,
    webglRenderer = "",
    cdpGetter = () => false,
    nowFn = () => 1000,
    innerWidth = 1200,
    innerHeight = 800,
    outerWidth = 1280,
    outerHeight = 880,
    onCanvasProbe = null,
    allowDevTools = false,
  } = {}) => {
    const src = buildBrowserGateScript({
      mode: "strict",
      antiCdp: true,
      allowDevTools,
      protectedPaths: ["/api"],
    });
    let tkCount = 0;
    const calls = [];
    class EvT {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
      removeEventListener(t, fn) { if (this._l.has(t)) this._l.set(t, this._l.get(t).filter((x) => x !== fn)); }
      dispatchEvent(e) {
        const h = this["on" + e.type];
        if (typeof h === "function") h.call(this, e);
        for (const fn of (this._l.get(e.type) || []).slice()) fn.call(this, e);
        return true;
      }
    }
    class XMLHttpRequestUpload extends EvT {}
    class MockXhr27 extends EvT {
      constructor() {
        super();
        this.readyState = 0; this.status = 0; this.statusText = "";
        this.responseType = ""; this.responseText = ""; this.response = ""; this.responseXML = null;
        this.timeout = 0; this.withCredentials = false;
        this.upload = new XMLHttpRequestUpload();
      }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader() {}
      abort() { this.readyState = 0; }
      send() { throw new Error("Native MockXhr27.send must not be called for attested protected requests"); }
    }
    const fakeGlProto = {
      DITHER: 0, COLOR_BUFFER_BIT: 0, RGBA: 0, UNSIGNED_BYTE: 0, MAX_TEXTURE_SIZE: 1,
      disable() {}, clearColor() {}, clear() {},
      readPixels(_x, _y, _w, _h, _f, _t, arr) { for (let i = 0; i < arr.length; i += 4) { arr[i] = 128; arr[i + 1] = 128; arr[i + 2] = 128; arr[i + 3] = 255; } },
      getExtension(n) { return n === "WEBGL_debug_renderer_info" ? { UNMASKED_RENDERER_WEBGL: 99 } : null; },
      getParameter(k) { return k === 99 ? webglRenderer : 16384; },
      getSupportedExtensions() { return Array.from({ length: 35 }, (_, i) => `EXT_${i}`); },
    };
    const fakeGl = webglRenderer ? Object.create(fakeGlProto) : null;
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      location: { origin: "https://app.example", href: "https://app.example/page", pathname: "/page" },
      screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040 },
      innerWidth, innerHeight, outerWidth, outerHeight, screenX: 10, screenY: 10, devicePixelRatio: 1,
      chrome: {},
      __cdpGetter27: cdpGetter,
      document: {
        baseURI: "https://app.example/page",
        readyState: "complete",
        documentElement: null,
        body: null,
        createElement(tag) {
          if (String(tag).toLowerCase() === "canvas") {
            return {
              width: 32, height: 32,
              getContext(kind) {
                if (kind === "2d") {
                  if (onCanvasProbe) onCanvasProbe();
                  return { fillStyle: "", fillRect() {}, getImageData: () => ({ data: new Uint8Array(32 * 32 * 4).fill(128) }) };
                }
                return (kind === "webgl2" || kind === "webgl") ? fakeGl : null;
              },
            };
          }
          return { style: {}, remove() {}, appendChild() {} };
        },
        addEventListener() {},
      },
      console: { log() {}, warn() {}, error() {} },
      performance: { now: nowFn },
      setTimeout, clearTimeout,
      URL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, TextEncoder, TextDecoder, AbortController, DOMException,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, o = {}) { this.type = t; Object.assign(this, o); } },
      XMLHttpRequest: MockXhr27,
      XMLHttpRequestUpload,
      crypto: globalThis.crypto,
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__veilbreak/ticket")) {
          tkCount += 1;
          if (ticketImpl) return ticketImpl(input, init);
          return new Response(JSON.stringify({ ok: true, ticket: `tk27_${tkCount}`, challenge: "00", difficulty: 0, mode: "strict" }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        calls.push({ input, init, url: u });
        return fetchImpl(input, init, calls.length);
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(`(() => {
      function Navigator() {}
      Object.defineProperty(Navigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
      Object.defineProperty(Navigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
      Object.defineProperty(Navigator.prototype, "userAgent", { get: function userAgent() { return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"; }, configurable: true });
      const nav = Object.create(Navigator.prototype);
      nav.hardwareConcurrency = 8; nav.maxTouchPoints = 0; nav.languages = ["en-US"];
      globalThis.Navigator = Navigator; globalThis.navigator = nav;
      console.debug = function debug(e) { if (globalThis.__cdpGetter27() && e && typeof e === "object") void e.stack; };
      const origTs = Function.prototype.toString;
      const dbg = console.debug;
      const wdGet = Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver").get;
      const plGet = Object.getOwnPropertyDescriptor(Navigator.prototype, "platform").get;
      const uaGet = Object.getOwnPropertyDescriptor(Navigator.prototype, "userAgent").get;
      Function.prototype.toString = function toString() {
        if (this === Function.prototype.toString) return "function toString() { [native code] }";
        if (this === dbg) return "function debug() { [native code] }";
        if (this === wdGet) return "function get webdriver() { [native code] }";
        if (this === plGet) return "function get platform() { [native code] }";
        if (this === uaGet) return "function get userAgent() { [native code] }";
        return origTs.call(this);
      };
    })();`, ctx);
    vm.runInContext(src, ctx);
    return { ctx, calls };
  };

  // (#2) Protected POST upload with xhr.upload listeners starting as responseType="blob" and switching to "text" in HEADERS_RECEIVED delivers load+loadend cleanly!
  {
    const envRt = mkEnv27({
      fetchImpl: async () => new Response("switched-text-body", { status: 200, headers: { "content-type": "text/plain" } }),
    });
    const x = new envRt.ctx.XMLHttpRequest();
    x.responseType = "blob";
    const evs = [];
    let loadingSetErr = null;
    x.upload.addEventListener("progress", () => evs.push("up:progress"));
    x.addEventListener("readystatechange", () => {
      if (x.readyState === 2) {
        x.responseType = "text";
      } else if (x.readyState === 3) {
        try { x.responseType = "arraybuffer"; } catch (e) { loadingSetErr = e; }
      }
    });
    x.addEventListener("load", () => evs.push("xhr:load"));
    const doneP = new Promise((r) => x.addEventListener("loadend", () => { evs.push("xhr:loadend"); r(); }));
    x.open("POST", "/api/switch-rt");
    x.send("payload");
    await Promise.race([doneP, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-27 #2: Timed out waiting for loadend")), 1000))]);
    assert.equal(x.responseText, "switched-text-body", "Pass-27 #2: Switching responseType blob->text in HEADERS_RECEIVED MUST expose responseText");
    assert.equal(x.response, "switched-text-body");
    assert.ok(evs.includes("xhr:load") && evs.includes("xhr:loadend"), `Pass-27 #2: load & loadend MUST fire (got ${JSON.stringify(evs)})`);
    assert.equal(loadingSetErr && loadingSetErr.name, "InvalidStateError", "Pass-27 #2: Changing responseType in LOADING MUST still throw InvalidStateError");
    assert.throws(() => { x.responseType = "json"; }, (e) => e && e.name === "InvalidStateError", "Pass-27 #2: Changing responseType in DONE MUST still throw InvalidStateError");
  }

  // (#7) Restoring browser chrome between cold probe and live CDP MUST NOT emit stale VIEWPORT_GEOMETRY_IMPOSSIBILITY or rerun hardware probes!
  {
    let cdpOpen = false;
    let fakeNow = 10_000;
    let canvasCalls = 0;
    const envVp = mkEnv27({
      webglRenderer: "Google SwiftShader",
      cdpGetter: () => cdpOpen,
      nowFn: () => fakeNow,
      innerWidth: 1100, innerHeight: 700,
      outerWidth: 1100, outerHeight: 700, // Non-default chromeless viewport at cold probe!
      onCanvasProbe: () => { canvasCalls += 1; },
      allowDevTools: false,
    });
    // Populate cold hardware probe cache while viewport is chromeless, then advance past initial missing-DOM fail-closed CDP window with cdpOpen=false
    await envVp.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    const probesAfterCold = canvasCalls;
    assert.ok(probesAfterCold >= 1);
    fakeNow += 20_000;
    const vColdClean = await envVp.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.equal(vColdClean.reasons.includes("CDP_RUNTIME_ENABLE"), false, "Pass-27 #7: Live CDP probe MUST be inactive before DevTools opens");
    assert.equal(vColdClean.reasons.includes("VIEWPORT_GEOMETRY_IMPOSSIBILITY"), false, "Pass-27 #7: Non-default chromeless viewport without corroboration stays clean");
    assert.equal(vColdClean.reasons.includes("HEADLESS_SOFTWARE_WEBGL"), false);

    // User restores browser chrome BEFORE live CDP activates!
    envVp.ctx.outerWidth = 1120;
    envVp.ctx.outerHeight = 780;
    cdpOpen = true;
    fakeNow += 3_000; // Past 2s inactive CDP cache
    const vRestored = await envVp.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.ok(vRestored.reasons.includes("CDP_RUNTIME_ENABLE"), "Pass-27 #7: Live CDP MUST be active on restored viewport");
    assert.equal(
      vRestored.reasons.includes("VIEWPORT_GEOMETRY_IMPOSSIBILITY"),
      false,
      `Pass-27 #7: Restored browser chrome MUST NOT emit stale VIEWPORT_GEOMETRY_IMPOSSIBILITY (got ${JSON.stringify(vRestored.reasons)})`
    );
    assert.equal(canvasCalls, probesAfterCold, "Pass-27 #7: Live viewport recheck MUST NOT rerun cached hardware probes");

    // With viewport STILL chromeless when live CDP activates, VIEWPORT_GEOMETRY_IMPOSSIBILITY MUST fire!
    let cdpOpenStill = false;
    let fakeNowStill = 20_000;
    const envStill = mkEnv27({
      cdpGetter: () => cdpOpenStill,
      nowFn: () => fakeNowStill,
      innerWidth: 1100, innerHeight: 700,
      outerWidth: 1100, outerHeight: 700,
      allowDevTools: false,
    });
    await envStill.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    fakeNowStill += 20_000;
    const vs1 = await envStill.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.equal(vs1.reasons.includes("VIEWPORT_GEOMETRY_IMPOSSIBILITY"), false);
    cdpOpenStill = true;
    fakeNowStill += 3_000;
    const vs2 = await envStill.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.ok(vs2.reasons.includes("CDP_RUNTIME_ENABLE"));
    assert.ok(vs2.reasons.includes("VIEWPORT_GEOMETRY_IMPOSSIBILITY"), "Pass-27 #7: Still-chromeless viewport corroborated by live CDP MUST score VIEWPORT_GEOMETRY_IMPOSSIBILITY");
  }

  // (#8, Pass-34 #7 & Pass-35 #11) Open/stalled Request ReadableStream never clones or pulls ahead of upload:
  // (a) pre-load prototype getReader spy observes original AND derived/cloned streams (with control check), proving zero replay readers;
  // (b) caller abort during pending /ticket rejects with signal.reason and cancels reserved Request body;
  // (c) repeatable POST body replays cleanly on 403 X-VB-Retry-Ticket!
  {
    const watchedStreams = new WeakSet();
    let watchedReaderCount = 0;
    const origGetReader = ReadableStream.prototype.getReader;
    const origTee = ReadableStream.prototype.tee;
    const origReqClone = Request.prototype.clone;
    ReadableStream.prototype.getReader = function trackedGetReader(...args) {
      if (watchedStreams.has(this)) watchedReaderCount += 1;
      return origGetReader.apply(this, args);
    };
    ReadableStream.prototype.tee = function trackedTee(...args) {
      const pair = origTee.apply(this, args);
      if (watchedStreams.has(this) && Array.isArray(pair)) {
        for (const s of pair) if (s) watchedStreams.add(s);
      }
      return pair;
    };
    Request.prototype.clone = function trackedReqClone(...args) {
      const c = origReqClone.apply(this, args);
      if (this && this.body && watchedStreams.has(this.body) && c && c.body) {
        watchedStreams.add(c.body);
      }
      return c;
    };
    try {
      // Control: confirm pre-load spy detects getReader() on a derived stream via Request.clone()!
      const ctrlStream = new ReadableStream({ start(c) { c.enqueue(new Uint8Array([1])); c.close(); } });
      watchedStreams.add(ctrlStream);
      const ctrlReq = new Request("https://app.example/api/ctrl", { method: "POST", body: ctrlStream, duplex: "half" });
      if (ctrlReq.body) watchedStreams.add(ctrlReq.body);
      const ctrlClone = ctrlReq.clone();
      const ctrlRd = ctrlClone.body.getReader();
      ctrlRd.releaseLock();
      await Promise.all([ctrlReq.body.cancel(), ctrlClone.body.cancel()]);
      assert.ok(watchedReaderCount >= 1, "Pass-35 #11 control: pre-load reader spy MUST observe reader calls on derived/cloned streams");

      // (a) Early 403 on never-closing Request stream -> returns original 403 promptly with ZERO replay clone/reader!
      watchedReaderCount = 0;
      const openStreamA = new ReadableStream({
        start(ctrl) { ctrl.enqueue(new TextEncoder().encode("part1")); /* intentionally never closed */ },
      });
      watchedStreams.add(openStreamA);
      const envStreamA = mkEnv27({
        fetchImpl: async () => new Response("retry-early", { status: 403, headers: { "x-vb-retry-ticket": "1" } }),
      });
      const reqA = new Request("https://app.example/api/stream-early-403", { method: "POST", body: openStreamA, duplex: "half" });
      if (reqA.body) watchedStreams.add(reqA.body);
      const resA = await Promise.race([
        envStreamA.ctx.fetch(reqA),
        new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-27 #8a: Open stream 403 hung waiting for more upload bytes")), 1000)),
      ]);
      assert.equal(resA.status, 403, "Pass-27 #8a: Incomplete open upload stream MUST return original 403 immediately");
      assert.equal(envStreamA.calls.length, 1, "Pass-27 #8a: Incomplete open upload stream MUST NOT retry");
      assert.equal(watchedReaderCount, 0, `Pass-34 #7 / Pass-35 #11: Opaque Request stream MUST NOT open any replay or derived reader (count=${watchedReaderCount})`);

      // (b) Caller aborts with custom reason while upload is pending -> rejects with signal.reason!
      const customReason = new Error("CUSTOM_STREAM_ABORT_27");
      const acB = new AbortController();
      const envStreamB = mkEnv27({
        fetchImpl: async (input, init) => new Promise((_res, rej) => {
          const s = (init && init.signal) || (input instanceof Request ? input.signal : null);
          if (!s) { rej(new Error("Pass-36 #6: Dispatched Fetch call dropped abort signal")); return; }
          const onAb = () => rej(s.reason !== undefined ? s.reason : new DOMException("Aborted", "AbortError"));
          queueMicrotask(() => acB.abort(customReason));
          if (s.aborted) onAb();
          else s.addEventListener("abort", onAb, { once: true });
        }),
      });
      const openStreamB = new ReadableStream({
        start(ctrl) { ctrl.enqueue(new TextEncoder().encode("chunk")); },
      });
      const reqB = new Request("https://app.example/api/stream-abort", { method: "POST", body: openStreamB, duplex: "half", signal: acB.signal });
      await assert.rejects(
        () => Promise.race([
          envStreamB.ctx.fetch(reqB),
          new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-27 #8b: Aborted pending upload hung")), 1000)),
        ]),
        (err) => err === customReason,
        "Pass-27 #8b: Aborting while upload is pending MUST reject promptly with exact signal.reason"
      );

      // (b2) Pass-40 #9: Abort BEFORE /ticket resolves -> cancels reserved upload stream AND never invokes protected API!
      let releasePendingTicket = null;
      let ticketStarted;
      const ticketStartedP = new Promise((r) => { ticketStarted = r; });
      let ticketAbortApiHits = 0;
      let ticketAbortStreamCanceled = false;
      const ticketAbortReason = new Error("CUSTOM_TICKET_STAGE_ABORT_40");
      const acPreTk = new AbortController();
      const envPreTk = mkEnv27({
        ticketImpl: (_u, init) => new Promise((resolve, reject) => {
          ticketStarted();
          releasePendingTicket = resolve;
          if (init && init.signal) {
            const onAb = () => reject(init.signal.reason !== undefined ? init.signal.reason : new DOMException("Aborted", "AbortError"));
            if (init.signal.aborted) onAb();
            else init.signal.addEventListener("abort", onAb, { once: true });
          }
        }),
        fetchImpl: async () => {
          ticketAbortApiHits += 1;
          return new Response("should-not-run", { status: 200 });
        },
      });
      const preTkStream = new ReadableStream({
        pull() { return new Promise(() => {}); },
        cancel() { ticketAbortStreamCanceled = true; },
      });
      try {
        const preTkP = envPreTk.ctx.fetch("https://app.example/api/stream-pre-ticket-abort", {
          method: "POST",
          body: preTkStream,
          duplex: "half",
          signal: acPreTk.signal,
        });
        await Promise.race([ticketStartedP, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-40 #9: /ticket did not start")), 500))]);
        acPreTk.abort(ticketAbortReason);
        await assert.rejects(
          () => Promise.race([preTkP, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-40 #9: Pre-ticket abort hung")), 1000))]),
          (err) => err === ticketAbortReason,
          "Pass-40 #9: Aborting before /ticket resolves MUST reject with exact signal.reason"
        );
        assert.equal(ticketAbortStreamCanceled, true, "Pass-40 #9: Aborting before /ticket resolves MUST cancel the reserved upload stream");
        assert.equal(ticketAbortApiHits, 0, "Pass-40 #9: Aborting before /ticket resolves MUST NEVER call the protected API");
      } finally {
        if (releasePendingTicket) releasePendingTicket(new Response("{}", { status: 500 }));
      }
    } finally {
      ReadableStream.prototype.getReader = origGetReader;
      ReadableStream.prototype.tee = origTee;
      Request.prototype.clone = origReqClone;
    }

    // (c) Repeatable POST body replays cleanly on 403 X-VB-Retry-Ticket!
    const seenBodiesC = [];
    const envStreamC = mkEnv27({
      fetchImpl: async (input, init, n) => {
        let txt = "";
        if (input instanceof Request) txt = await input.text();
        else if (typeof (init && init.body) === "string") txt = init.body;
        else if (init && init.body) txt = new TextDecoder().decode(init.body);
        seenBodiesC.push(txt);
        return n === 1
          ? new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } })
          : new Response("replayed-ok", { status: 200 });
      },
    });
    const resC = await envStreamC.ctx.fetch("https://app.example/api/stream-finite", { method: "POST", body: "hello-stream" });
    assert.equal(resC.status, 200, "Pass-27 #8c: Repeatable POST body MUST still replay cleanly on 403 X-VB-Retry-Ticket");
    assert.deepEqual(seenBodiesC, ["hello-stream", "hello-stream"]);
  }

  // (#11) POSIX detached descendant process group (like Playwright's Chromium) is killed on SIGKILL escalation after graceful SIGTERM!
  if (process.platform !== "win32") {
    const tmpDir11 = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p27_detached_"));
    const pidFile = pathMod.join(tmpDir11, "grandchild.json");
    const cpMod = require("node:child_process");
    const readProcBirthKey = (pid) => {
      if (process.platform === "linux") {
        try {
          const stat = fsMod.readFileSync(`/proc/${pid}/stat`, "utf8");
          const rp = stat.lastIndexOf(")");
          return rp >= 0 ? (stat.slice(rp + 2).split(" ")[19] || "") : "";
        } catch { return ""; }
      }
      const ps = cpMod.spawnSync("ps", ["-o", "lstart=", "-p", String(pid)], { encoding: "utf8" });
      return !ps.error && ps.status === 0 ? (ps.stdout || "").trim() : "";
    };
    let gcConfirmedDead = false;
    let gcRecorded = null;
    try {
      const beforeTracked = getTrackedChildGroupCount();
      const sigtermReadyFile = pathMod.join(tmpDir11, "gc_sigterm_ready.txt");
      const survivedTermFile = pathMod.join(tmpDir11, "gc_survived_sigterm.txt");
      const gcCode = `const fs=require('node:fs');process.on('SIGTERM',()=>{try{fs.writeFileSync(${JSON.stringify(survivedTermFile)},'1');}catch{}});fs.writeFileSync(${JSON.stringify(sigtermReadyFile)},'1');setTimeout(()=>process.exit(0),15000);`;
      const wrapperScript = `
        const { spawn, spawnSync } = require("node:child_process");
        const fs = require("node:fs");
        // Spawn detached grandchild in its OWN separate process group that ignores SIGTERM (simulating stuck Chromium)
        // and wait until its SIGTERM handler is installed before allowing wrapper timeout cleanup to begin.
        const gc = spawn(process.execPath, ["-e", ${JSON.stringify(gcCode)}], { detached: true, stdio: "ignore" });
        gc.unref();
        const readyDl = Date.now() + 3000;
        while (!fs.existsSync(${JSON.stringify(sigtermReadyFile)}) && Date.now() < readyDl) {
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
        }
        let sk = "";
        if (process.platform === "linux") {
          try {
            const st = fs.readFileSync("/proc/" + gc.pid + "/stat", "utf8");
            const rp = st.lastIndexOf(")");
            if (rp >= 0) sk = st.slice(rp + 2).split(" ")[19] || "";
          } catch {}
        } else {
          const ps = spawnSync("ps", ["-o", "lstart=", "-p", String(gc.pid)], { encoding: "utf8" });
          if (!ps.error && ps.status === 0) sk = (ps.stdout || "").trim();
        }
        fs.writeFileSync(${JSON.stringify(pidFile)}, JSON.stringify({ pid: gc.pid, startKey: sk }), "utf8");
        process.on("SIGTERM", () => {
          try { process.kill(-gc.pid, "SIGTERM"); } catch {}
          /* wrapper and detached grandchild both survive SIGTERM so SIGKILL escalation is required */
        });
        setInterval(() => {}, 1000);
      `;
      await t.test("57.1 (#11) Detached descendant process group SIGKILL cleanup", async (st) => {
      const hasContainment27 = process.platform !== "linux" || (() => { try { require("../benchmarks/run_live_benchmark.js").assertLinuxContainmentReady(); return true; } catch { return false; } })();
      if (!hasContainment27) {
        st.skip("delegated Linux cgroup v2 containment unavailable");
        return;
      }
      const tStart11 = Date.now();
      const res11 = await spawnWithProcessGroupTimeout(process.execPath, ["-e", wrapperScript], { timeout: 600 });
      const elapsed11 = Date.now() - tStart11;
      assert.ok(res11.error && /ETIMEDOUT/.test(res11.error.message), "Pass-27 #11: Wrapper should time out");
      assert.ok(fsMod.existsSync(sigtermReadyFile), "Pass-27 #11: Grandchild MUST install SIGTERM handler before timeout cleanup");
      assert.ok(fsMod.existsSync(survivedTermFile), "Pass-27 #11: Grandchild MUST observe and survive SIGTERM before SIGKILL escalation");
      assert.ok(elapsed11 >= 1100, `Pass-27 #11: SIGKILL escalation MUST occur after graceful SIGTERM window (elapsed=${elapsed11}ms)`);
      assert.ok(fsMod.existsSync(pidFile), "Pass-27 #11: Grandchild pid file must have been written");
      gcRecorded = JSON.parse(fsMod.readFileSync(pidFile, "utf8"));
      const gcPid = Number(gcRecorded && gcRecorded.pid);
      assert.ok(Number.isInteger(gcPid) && gcPid > 0);
      const isRunningNonZombie = (pid) => {
        if (process.platform === "linux") {
          try {
            const stat = fsMod.readFileSync(`/proc/${pid}/stat`, "utf8");
            const rp = stat.lastIndexOf(")");
            const st = rp >= 0 ? stat.slice(rp + 2).trim().charAt(0) : "";
            return Boolean(st && st !== "Z" && st !== "X");
          } catch (err) {
            if (err && err.code === "ENOENT") return false;
          }
        } else {
          const ps = cpMod.spawnSync("ps", ["-o", "state=", "-p", String(pid)], { encoding: "utf8" });
          if (!ps.error && ps.status === 0) {
            const st = (ps.stdout || "").trim();
            return Boolean(st && !st.startsWith("Z"));
          }
        }
        try { process.kill(pid, 0); return true; } catch { return false; }
      };
      assert.equal(isRunningNonZombie(gcPid), false, `Pass-27 #11: Detached descendant process group (pid=${gcPid}) MUST be terminated (not running) by SIGKILL escalation`);
      gcConfirmedDead = true;
      assert.equal(getTrackedChildGroupCount(), beforeTracked, "Pass-27 #11: Tracking clears only once detached descendant is dead");
      });
    } finally {
      if (!gcConfirmedDead) {
        try {
          const info = gcRecorded || (fsMod.existsSync(pidFile) ? JSON.parse(fsMod.readFileSync(pidFile, "utf8")) : null);
          const leftover = Number(info && info.pid);
          const expectedKey = String((info && info.startKey) || "");
          if (Number.isInteger(leftover) && leftover > 0 && expectedKey && readProcBirthKey(leftover) === expectedKey) {
            try { process.kill(-leftover, "SIGKILL"); } catch {}
          }
        } catch {}
      }
      fsMod.rmSync(tmpDir11, { recursive: true, force: true });
    }
  }

  // (#13) playwright-extra stealth checks playwright / playwright-core from playwright-extra's resolution context:
  //       absent peers -> SKIPPED_MISSING_TOOL; broken peer -> ERROR; valid nested peer reaches launch()!
  {
    const tmpNp = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p27_pw_"));
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p27_pw_out_"));
    const prevNp = process.env.NODE_PATH;
    try {
      for (const name of ["playwright-extra", "puppeteer-extra-plugin-stealth"]) {
        const d = pathMod.join(tmpNp, name);
        fsMod.mkdirSync(d, { recursive: true });
        fsMod.writeFileSync(pathMod.join(d, "package.json"), JSON.stringify({ name, main: "./index.js" }));
        fsMod.writeFileSync(
          pathMod.join(d, "index.js"),
          name === "playwright-extra"
            ? "module.exports = { chromium: { use() {}, launch() { throw new Error('REACHED_LAUNCH_SENTINEL'); } } };\n"
            : "module.exports = () => ({});\n"
        );
      }
      process.env.NODE_PATH = tmpNp;
      const snippet = buildPlaywrightSnippet({ pkg: "playwright-extra", browserKind: "chromium", stealth: true, label: "pw_stealth_p27" });
      const rSkip = await runNodeBrowserCase(tmpOut, "pw_no_peer", "Tier 3", "Playwright Stealth No Peer", snippet, { timeout: 5000 });
      assert.equal(rSkip.status, "SKIPPED_MISSING_TOOL", `Pass-27 #13: playwright-extra without playwright/playwright-core MUST skip cleanly (got ${JSON.stringify(rSkip)})`);

      // Broken installed playwright-core inside playwright-extra's own node_modules -> MUST report ERROR!
      const peerDir = pathMod.join(tmpNp, "playwright-extra", "node_modules", "playwright-core");
      fsMod.mkdirSync(peerDir, { recursive: true });
      fsMod.writeFileSync(pathMod.join(peerDir, "package.json"), JSON.stringify({ name: "playwright-core", main: "./index.js" }));
      fsMod.writeFileSync(pathMod.join(peerDir, "index.js"), "throw new Error('CORRUPT_PW_CORE_INSTALL');\n");
      const rBroken = await runNodeBrowserCase(tmpOut, "pw_broken_peer", "Tier 3", "Playwright Stealth Broken Peer", snippet, { timeout: 5000 });
      assert.equal(rBroken.status, "ERROR", `Pass-27 #13: Broken peer inside playwright-extra resolution context MUST report ERROR (got ${JSON.stringify(rBroken)})`);

      // Valid installed playwright-core inside playwright-extra's own node_modules -> passes peer check and reaches launch()!
      let reachedLaunch = false;
      const markerFile = pathMod.join(tmpOut, "reached_launch.txt");
      fsMod.writeFileSync(
        pathMod.join(tmpNp, "playwright-extra", "index.js"),
        `module.exports = { chromium: { use() {}, launch() { require("node:fs").writeFileSync(${JSON.stringify(markerFile)}, "OK"); throw new Error('REACHED_LAUNCH_SENTINEL'); } } };\n`
      );
      fsMod.writeFileSync(pathMod.join(peerDir, "index.js"), "module.exports = { chromium: {} };\n");
      const rPresent = await runNodeBrowserCase(tmpOut, "pw_present_peer", "Tier 3", "Playwright Stealth Present Peer", snippet, { timeout: 5000 });
      reachedLaunch = fsMod.existsSync(markerFile);
      assert.equal(rPresent.status, "ERROR");
      assert.equal(reachedLaunch, true, `Pass-27 #13: Present nested peer MUST pass peer check and reach launch() (got ${JSON.stringify(rPresent)})`);
    } finally {
      if (prevNp === undefined) delete process.env.NODE_PATH;
      else process.env.NODE_PATH = prevNp;
      fsMod.rmSync(tmpNp, { recursive: true, force: true });
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }

  // (#12, #15, #16) stopBenchmarkServer reports surviving server as cleanup failure; finalizeBenchmarkRun rechecks cancellation after cleanup before publishing!
  {
    const stubbornSrv = Object.assign(new EventEmitter(), { pid: 888881, exitCode: null, signalCode: null, kill() {} });
    const stubbornRes = await stopBenchmarkServer(stubbornSrv, { termGraceMs: 25, killGraceMs: 25 });
    assert.equal(stubbornRes.ok, false, "Pass-27 #15: Server surviving SIGKILL MUST fail cleanup");
    assert.equal(stubbornRes.failures.length, 1);
    assert.equal(stubbornRes.failures[0].stillAlive, true);

    const goodSrv = Object.assign(new EventEmitter(), {
      pid: 888882, exitCode: null, signalCode: null,
      kill() { setTimeout(() => { goodSrv.exitCode = 0; goodSrv.emit("exit", 0, null); }, 5); },
    });
    const goodRes = await stopBenchmarkServer(goodSrv, { termGraceMs: 100, killGraceMs: 50 });
    assert.equal(goodRes.ok, true, "Pass-27 #15: Server exiting cleanly MUST return ok=true");

    let isCancelled = false;
    let publishedWhenCancelled = false;
    const finCancel = await finalizeBenchmarkRun({
      cleanupFn: async () => {
        await new Promise((r) => setTimeout(r, 10));
        isCancelled = true; // Simulate Ctrl+C arriving while awaiting cleanup!
        return { ok: true, failures: [] };
      },
      isCancelledFn: () => isCancelled,
      publishFn: () => { publishedWhenCancelled = true; },
    });
    assert.equal(publishedWhenCancelled, false, "Pass-27 #12/#16: Cancellation during cleanup MUST skip report publication");
    assert.equal(finCancel && finCancel.cancelled, true);

    let publishedWhenServerSurvives = false;
    await assert.rejects(
      () => finalizeBenchmarkRun({
        cleanupFn: async () => stubbornRes,
        isCancelledFn: () => false,
        publishFn: () => { publishedWhenServerSurvives = true; },
      }),
      /survived shutdown SIGKILL/i,
      "Pass-27 #15/#16: Surviving bench_server.js MUST block publication through shared finalizeBenchmarkRun gate"
    );
    assert.equal(publishedWhenServerSurvives, false);
  }

  // (#14, #17) Windows Job Object script passes inheritable NUL handles (never IntPtr.Zero) and only clears anyAlive on WAIT_OBJECT_0!
  {
    const ps27 = buildWinJobLauncherScript();
    assert.ok(ps27.includes("CreateFileW(\"NUL\""), "Pass-27 #17: Must open NUL handles via CreateFileW");
    assert.ok(ps27.includes("bInheritHandle = true"), "Pass-27 #17: NUL handles must be inheritable");
    assert.ok(ps27.includes("si.hStdInput = hNulIn") && ps27.includes("si.hStdOutput = hNulOut"), "Pass-27 #17: Must assign NUL handles to stdin/stdout");
    assert.ok(ps27.includes("CloseHandle(hNulIn)") && ps27.includes("CloseHandle(hNulOut)"), "Pass-27 #17: Must close NUL handles after CreateProcessW");
    assert.equal(ps27.includes("si.hStdInput = IntPtr.Zero"), false, "Pass-27 #17: Must NOT assign IntPtr.Zero to hStdInput");
    assert.equal(ps27.includes("si.hStdOutput = IntPtr.Zero"), false, "Pass-27 #17: Must NOT assign IntPtr.Zero to hStdOutput");
    assert.equal(ps27.includes("AssignProcessToJobObject"), false, "Pass-36 #13: Must NOT fall back to post-create AssignProcessToJobObject");
    assert.ok(ps27.includes("0x0002000D") && ps27.includes("acct.ActiveProcesses == 0"), "Pass-27 #14 / Pass-36 #13: Must require creation-time job assignment and verify ActiveProcesses == 0");
  }
});

test("58. Pass-28 audit regressions (XHR monitor-fallback upload lifecycle + no retry duplicate, UTF-8 charset normalization for string/Document/URLSearchParams vs binary unchanged, HTTPS-only Basic auth synthesis, live viewport recomputation clearing cold-probe default viewport score, denial-only X-VB-Denied replay gating against monitor-mode app 403, uncapped exact XHR upload progress length vs FormData lengthComputable=false, explicit boolean benchmark verdicts, xdotool pointer-move failure propagation, Puppeteer-scoped VB_PUPPETEER_NODE_PATH, zombie-only Linux process group liveness)", async () => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const cpMod = require("node:child_process");
  const {
    formatBenchResult,
    runNodeBrowserCase,
    CJS_REQUIRE_HELPER,
    registerProcessGroupChild,
    isProcessGroupAlive,
  } = require("../benchmarks/run_live_benchmark.js");

  const mkEnv28 = ({
    mode = "strict",
    antiCdp = true,
    origin = "https://app.example",
    ticketImpl = null,
    fetchImpl = async () => new Response("ok", { status: 200 }),
    innerWidth = 1200,
    innerHeight = 800,
    outerWidth = 1280,
    outerHeight = 880,
    screenX = 10,
    screenY = 10,
    onCanvasProbe = null,
    webglRenderer = "",
  } = {}) => {
    const src = buildBrowserGateScript({
      defaultMode: mode,
      antiCdp,
      protectedPaths: ["/api"],
    });
    let tkCount = 0;
    let nativeXhrSends = 0;
    let fakeNow = Date.now();
    const calls = [];
    class EvT {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
      removeEventListener(t, fn) { if (this._l.has(t)) this._l.set(t, this._l.get(t).filter((x) => x !== fn)); }
      dispatchEvent(e) {
        const h = this["on" + e.type];
        if (typeof h === "function") h.call(this, e);
        for (const fn of (this._l.get(e.type) || []).slice()) fn.call(this, e);
        return true;
      }
    }
    class XMLHttpRequestUpload extends EvT {}
    class MockXhr28 extends EvT {
      constructor() {
        super();
        this.readyState = 0; this.status = 0; this.statusText = "";
        this.responseType = ""; this.responseText = ""; this.response = ""; this.responseXML = null;
        this.timeout = 0; this.withCredentials = false;
        this.upload = new XMLHttpRequestUpload();
      }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader() {}
      abort() { this.readyState = 0; }
      send() { nativeXhrSends += 1; throw new Error("Native MockXhr28.send must not be called for protected requests"); }
    }
    const fakeGlProto = {
      DITHER: 0, COLOR_BUFFER_BIT: 0, RGBA: 0, UNSIGNED_BYTE: 0, MAX_TEXTURE_SIZE: 1,
      disable() {}, clearColor() {}, clear() {},
      readPixels(_x, _y, _w, _h, _f, _t, arr) { for (let i = 0; i < arr.length; i += 4) { arr[i] = 128; arr[i + 1] = 128; arr[i + 2] = 128; arr[i + 3] = 255; } },
      getExtension(n) { return n === "WEBGL_debug_renderer_info" ? { UNMASKED_RENDERER_WEBGL: 99 } : null; },
      getParameter(k) { return k === 99 ? webglRenderer : 16384; },
      getSupportedExtensions() { return Array.from({ length: 35 }, (_, i) => `EXT_${i}`); },
    };
    const fakeGl = webglRenderer ? Object.create(fakeGlProto) : null;
    const freshIframeWin = vm.runInContext(`(() => {
      function Navigator() {}
      const dProto = { get webdriver() { return false; } };
      Object.defineProperty(Navigator.prototype, "webdriver", Object.getOwnPropertyDescriptor(dProto, "webdriver"));
      globalThis.Navigator = Navigator;
      globalThis.navigator = Object.create(Navigator.prototype);
      const dbgBox = { debug() {} };
      globalThis.console = { debug: dbgBox.debug };
      const oTs = Function.prototype.toString;
      const dbg = console.debug;
      const wdG = Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver").get;
      const tsBox = { toString() {
        if (this === tsBox.toString) return "function toString() { [native code] }";
        if (this === dbg) return "function debug() { [native code] }";
        if (this === wdG) return "function get webdriver() { [native code] }";
        if (typeof this === "function" && globalThis.__okN && globalThis.__okN.has(this)) return "function " + (globalThis.__okG && globalThis.__okG.has(this) ? "get " : "") + (this.name || "").replace(/^get\\s+/, "") + "() { [native code] }";
        return oTs.call(this);
      } };
      Function.prototype.toString = tsBox.toString;
      return globalThis;
    })();`, vm.createContext({}));
    const fakeDocEl = { tagName: "HTML", outerHTML: "<html></html>", appendChild(el) { return el; }, removeChild(el) { return el; } };
    const iframeProto = { get contentWindow() { return freshIframeWin; }, remove() {} };
    const c2dProto = { fillRect() {}, getImageData() { return { data: new Uint8Array(32 * 32 * 4).fill(128) }; } };
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      location: { origin, href: `${origin}/page`, pathname: "/page" },
      screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040 },
      innerWidth, innerHeight, outerWidth, outerHeight, screenX, screenY, devicePixelRatio: 1,
      chrome: {},
      document: {
        baseURI: `${origin}/page`,
        readyState: "complete",
        documentElement: fakeDocEl,
        body: null,
        createElement(tag) {
          const t = String(tag).toLowerCase();
          if (t === "iframe") return Object.assign(Object.create(iframeProto), { style: {} });
          if (t === "canvas") {
            return {
              width: 32, height: 32,
              getContext(kind) {
                if (kind === "2d") {
                  if (onCanvasProbe) onCanvasProbe();
                  return Object.assign(Object.create(c2dProto), { fillStyle: "" });
                }
                return (kind === "webgl2" || kind === "webgl") ? fakeGl : null;
              },
            };
          }
          return { style: {}, remove() {}, appendChild() {} };
        },
        addEventListener() {},
      },
      console: { log() {}, debug() {}, warn() {}, error() {} },
      performance: { now: () => fakeNow },
      setTimeout, clearTimeout, btoa,
      URL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, TextEncoder, TextDecoder, AbortController, DOMException,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, o = {}) { this.type = t; Object.assign(this, o); } },
      XMLSerializer: class XMLSerializer { serializeToString(d) { return d && d._xml ? d._xml : "<root/>"; } },
      XMLHttpRequest: MockXhr28,
      XMLHttpRequestUpload,
      crypto: globalThis.crypto,
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__veilbreak/ticket")) {
          tkCount += 1;
          if (ticketImpl) return ticketImpl(tkCount, input, init);
          return new Response(JSON.stringify({ ok: true, ticket: `tk28_${tkCount}`, challenge: "00", difficulty: 0, mode }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        calls.push({ input, init, url: u });
        return fetchImpl(input, init, calls.length);
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(`(() => {
      function Navigator() {}
      const nGetters = {
        get webdriver() { return false; },
        get platform() { return "Linux x86_64"; },
        get userAgent() { return "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"; },
      };
      for (const k of ["webdriver", "platform", "userAgent"]) {
        Object.defineProperty(Navigator.prototype, k, Object.getOwnPropertyDescriptor(nGetters, k));
      }
      const nav = Object.create(Navigator.prototype);
      nav.hardwareConcurrency = 8; nav.deviceMemory = 8; nav.maxTouchPoints = 0; nav.languages = ["en-US", "en"]; nav.language = "en-US";
      globalThis.Navigator = Navigator; globalThis.navigator = nav;
      const dbgBox = { debug() {} };
      console.debug = dbgBox.debug;
      const origTs = Function.prototype.toString;
      const dbg = console.debug;
      const wdGet = Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver").get;
      const plGet = Object.getOwnPropertyDescriptor(Navigator.prototype, "platform").get;
      const uaGet = Object.getOwnPropertyDescriptor(Navigator.prototype, "userAgent").get;
      const ceFn = document.createElement;
      const apFn = document.documentElement.appendChild;
      const pnFn = performance.now;
      const stFn = setTimeout;
      const ctFn = clearTimeout;
      globalThis.__okN28 = new Set([
        dbg, wdGet, plGet, uaGet, ceFn, apFn, pnFn, stFn, ctFn,
        Event, Headers, Headers.prototype.set, Headers.prototype.get, Headers.prototype.delete,
        TextEncoder, TextEncoder.prototype.encode, URL, URL.createObjectURL, Blob,
      ]);
      globalThis.__okG28 = new Set([wdGet, plGet, uaGet]);
      const tsBox = { toString() {
        if (this === tsBox.toString) return "function toString() { [native code] }";
        if (globalThis.__okN28.has(this)) return "function " + (globalThis.__okG28.has(this) ? "get " : "") + (this.name || "").replace(/^get\\s+/, "") + "() { [native code] }";
        try { return origTs.call(this); } catch { return "function " + (this && this.name ? this.name : "") + "() { [native code] }"; }
      } };
      Function.prototype.toString = tsBox.toString;
      globalThis.__okN28.add(Function.prototype.toString);
    })();`, ctx);
    const cwGet28 = Object.getOwnPropertyDescriptor(iframeProto, "contentWindow").get;
    ctx.__okN28.add(cwGet28);
    ctx.__okG28.add(cwGet28);
    ctx.__okN28.add(freshIframeWin.Function.prototype.toString);
    freshIframeWin.__okN = ctx.__okN28;
    freshIframeWin.__okG = ctx.__okG28;
    vm.runInContext(src, ctx);
    return { ctx, calls, getNativeXhrSends: () => nativeXhrSends, advanceNow: (ms) => { fakeNow += ms; } };
  };

  // (#1) Monitor fallback completes full upload lifecycle once; retry after upload completion does NOT emit duplicate upload events!
  {
    const envMon = mkEnv28({
      mode: "monitor",
      ticketImpl: async () => new Response("ticket-down", { status: 500 }),
      fetchImpl: async () => new Response("fallback-ok", { status: 200 }),
    });
    const upEventsMon = [];
    const doneMon = new Promise((resolve) => {
      const xhr = new envMon.ctx.XMLHttpRequest();
      for (const ev of ["loadstart", "progress", "load", "loadend", "error", "abort", "timeout"]) {
        xhr.upload.addEventListener(ev, (e) => upEventsMon.push({ type: ev, lc: e.lengthComputable, loaded: e.loaded, total: e.total }));
      }
      xhr.addEventListener("loadend", () => resolve({ status: xhr.status, text: xhr.responseText }));
      xhr.open("POST", "/api/monitor-up");
      xhr.send("hello");
    });
    const resMon = await doneMon;
    assert.equal(resMon.status, 200);
    assert.deepEqual(upEventsMon.map((e) => e.type), ["loadstart", "progress", "load", "loadend"], "Pass-28 #1: Monitor fallback MUST emit full upload lifecycle once");
    assert.equal(upEventsMon[2].loaded, 5);
    assert.equal(upEventsMon[2].total, 5);
    assert.equal(upEventsMon[2].lc, true);

    const envRetry = mkEnv28({
      mode: "strict",
      fetchImpl: async (_i, _init, n) =>
        n === 1
          ? new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } })
          : new Response("retried-ok", { status: 200 }),
    });
    const upEventsRetry = [];
    const doneRetry = new Promise((resolve) => {
      const xhr = new envRetry.ctx.XMLHttpRequest();
      for (const ev of ["loadstart", "progress", "load", "loadend"]) {
        xhr.upload.addEventListener(ev, () => upEventsRetry.push(ev));
      }
      xhr.addEventListener("loadend", () => resolve(xhr.status));
      xhr.open("POST", "/api/retry-up");
      xhr.send("payload");
    });
    assert.equal(await doneRetry, 200);
    assert.equal(envRetry.calls.length, 2);
    assert.deepEqual(upEventsRetry, ["loadstart", "progress", "load", "loadend"], "Pass-28 #1: Retry after upload completion MUST NOT duplicate upload events");
  }

  // (#2) XHR normalizes Content-Type charset to UTF-8 for strings, serialized Documents, and URLSearchParams while leaving binary bodies unchanged!
  {
    const seenCts = [];
    const seenBodies = [];
    const envCt = mkEnv28({
      fetchImpl: async (_i, init) => {
        seenCts.push(init.headers.get("content-type"));
        seenBodies.push(init.body);
        return new Response("ok", { status: 200 });
      },
    });
    const runPost = (ct, body) =>
      new Promise((resolve) => {
        const xhr = new envCt.ctx.XMLHttpRequest();
        xhr.addEventListener("loadend", () => resolve(xhr.status));
        xhr.open("POST", "/api/ct");
        xhr.setRequestHeader("Content-Type", ct);
        xhr.send(body);
      });
    assert.equal(await runPost("text/plain; charset=iso-8859-1", "café"), 200);
    const cloneableDoc = {
      nodeType: 9,
      contentType: "application/xml",
      _xml: "<a/>",
      cloneNode() { return { nodeType: 9, contentType: this.contentType, _xml: this._xml }; },
    };
    assert.equal(await runPost('application/xml; charset="latin1"; version=1', cloneableDoc), 200);
    assert.equal(await runPost("application/x-www-form-urlencoded; charset=iso-8859-1", new URLSearchParams({ k: "café" })), 200);
    assert.equal(await runPost("application/octet-stream; charset=iso-8859-1", new Uint8Array([0x63, 0x61, 0x66, 0xe9])), 200);
    assert.deepEqual(seenCts, [
      "text/plain; charset=UTF-8",
      "application/xml; charset=UTF-8; version=1",
      "application/x-www-form-urlencoded; charset=UTF-8",
      "application/octet-stream; charset=iso-8859-1",
    ], "Pass-28 #2: Charset must normalize to UTF-8 for string/Document/URLSearchParams and stay unchanged for binary bodies");
    assert.equal(seenBodies[1], "<a/>", "Pass-31 #3: Cloneable Document fixture MUST serialize via Document branch to '<a/>'");
  }

  // (#3) Synthesized Basic auth credentials are sent ONLY over HTTPS, never over plain HTTP (and plain HTTP does NOT fall back to unattested native send)!
  {
    const seenHttpAuth = [];
    const envHttp = mkEnv28({
      origin: "http://app.example",
      fetchImpl: async (_i, init) => {
        seenHttpAuth.push({ auth: init.headers.get("authorization"), ticket: init.headers.get("x-vb-ticket") });
        return new Response("ok", { status: 200 });
      },
    });
    await new Promise((resolve) => {
      const xhr = new envHttp.ctx.XMLHttpRequest();
      xhr.addEventListener("loadend", resolve);
      xhr.open("POST", "/api/auth-http", true, "alice", "s3cr3t");
      xhr.send("hi");
    });
    assert.equal(envHttp.getNativeXhrSends(), 0, "Pass-28 #3: Plain HTTP MUST NOT fall back to unattested native send");
    assert.equal(seenHttpAuth.length, 1);
    assert.equal(seenHttpAuth[0].auth, null, "Pass-28 #3: Plain HTTP MUST NOT synthesize Authorization Basic header");
    assert.ok(seenHttpAuth[0].ticket, "Pass-28 #3: Plain HTTP request MUST remain attested");

    const seenHttpsAuth = [];
    const envHttps = mkEnv28({
      origin: "https://app.example",
      fetchImpl: async (_i, init) => {
        seenHttpsAuth.push(init.headers.get("authorization"));
        return new Response("ok", { status: 200 });
      },
    });
    await new Promise((resolve) => {
      const xhr = new envHttps.ctx.XMLHttpRequest();
      xhr.addEventListener("loadend", resolve);
      xhr.open("POST", "/api/auth-https", true, "alice", "s3cr3t");
      xhr.send("hi");
    });
    assert.equal(seenHttpsAuth[0], "Basic " + Buffer.from("alice:s3cr3t", "utf8").toString("base64"), "Pass-28 #3: HTTPS MUST synthesize Basic Authorization header");
  }

  // (#5) Cold probe on chromeless 1280x720@(0,0) does NOT cache stale VIEWPORT_GEOMETRY_IMPOSSIBILITY once browser chrome returns (both antiCdp=true and antiCdp=false)!
  {
    for (const antiCdp of [true, false]) {
      let canvasCalls = 0;
      const envVp = mkEnv28({
        mode: "strict",
        antiCdp,
        innerWidth: 1280, innerHeight: 720,
        outerWidth: 1280, outerHeight: 720,
        screenX: 0, screenY: 0,
        onCanvasProbe: () => { canvasCalls += 1; },
      });
      const vCold = await envVp.ctx.VeilBreak.verify({ mode: "strict", antiCdp });
      assert.ok(vCold.reasons.includes("VIEWPORT_GEOMETRY_IMPOSSIBILITY"), `Pass-28 #5 (antiCdp=${antiCdp}): Chromeless 1280x720@(0,0) MUST score while abnormal`);
      assert.equal(vCold.blocked, true);
      const coldProbes = canvasCalls;

      // Restore normal browser chrome -> stale +2 MUST clear without rerunning hardware probes!
      envVp.advanceNow(20_000);
      envVp.ctx.outerWidth = 1296;
      envVp.ctx.outerHeight = 804;
      const vRestored = await envVp.ctx.VeilBreak.verify({ mode: "strict", antiCdp });
      assert.equal(vRestored.reasons.includes("VIEWPORT_GEOMETRY_IMPOSSIBILITY"), false, `Pass-28 #5 (antiCdp=${antiCdp}): Restored chrome MUST clear viewport score (reasons=${JSON.stringify(vRestored.reasons)})`);
      assert.equal(vRestored.blocked, false, `Pass-28 #5 (antiCdp=${antiCdp}): Restored chrome MUST allow (reasons=${JSON.stringify(vRestored.reasons)}, score=${vRestored.score})`);
      assert.equal(canvasCalls, coldProbes, `Pass-28 #5 (antiCdp=${antiCdp}): Viewport recheck MUST NOT rerun cached hardware probes`);

      // Shrink back to chromeless 1280x720@(0,0) -> MUST score again!
      envVp.ctx.outerWidth = 1280;
      envVp.ctx.outerHeight = 720;
      const vAgain = await envVp.ctx.VeilBreak.verify({ mode: "strict", antiCdp });
      assert.ok(vAgain.reasons.includes("VIEWPORT_GEOMETRY_IMPOSSIBILITY"), `Pass-28 #5 (antiCdp=${antiCdp}): Returning to chromeless viewport MUST score again`);
      assert.equal(vAgain.blocked, true);
    }
  }

  // (#7) Real middleware with mode="monitor" + exposeDebugHeaders=true returning app-generated 403 after POST 307 redirect MUST NOT trigger replay in fetch OR XHR; real VeilBreak 403 emits X-VB-Denied: 1!
  {
    let destPostHits = 0;
    const vbMon = createVeilBreakMiddleware({
      mode: "monitor",
      exposeDebugHeaders: true,
      protectedPaths: ["/api"],
      secret: "pass28-test-secret-monitor-0123456789",
    });
    const monSrv = http.createServer((req, res) => {
      vbMon(req, res, () => {
        if (req.url === "/api/start" && req.method === "POST") {
          res.writeHead(307, { Location: "/api/dest" });
          res.end();
          return;
        }
        if (req.url === "/api/dest" && req.method === "POST") {
          destPostHits += 1;
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "FORBIDDEN_BY_APP", hit: destPostHits }));
          return;
        }
        res.writeHead(404);
        res.end("not found");
      });
    });
    await new Promise((r) => monSrv.listen(0, "127.0.0.1", r));
    const monPort = monSrv.address().port;
    const monOrigin = `http://127.0.0.1:${monPort}`;
    try {
      const envApp403 = mkEnv28({
        mode: "monitor",
        origin: monOrigin,
        ticketImpl: (_n, input, init) => globalThis.fetch(input, init),
        fetchImpl: (input, init) => globalThis.fetch(input, init),
      });
      // Fetch path: 307 redirect preserving POST -> app 403 with X-VeilBreak-Mode: monitor (no X-VB-Denied)
      const rFetch = await envApp403.ctx.fetch(`${monOrigin}/api/start`, { method: "POST", body: "side-effect-1" });
      assert.equal(rFetch.status, 403);
      assert.equal(rFetch.headers.get("x-veilbreak-mode"), "monitor");
      assert.equal(rFetch.headers.get("x-vb-denied"), null, "Pass-28 #7: Delegated monitor-mode app 403 MUST NOT carry X-VB-Denied");
      assert.equal(destPostHits, 1, "Pass-28 #7: fetch MUST NOT replay redirected POST on monitor-mode application 403");

      // XHR path: 307 redirect preserving POST -> app 403 with X-VeilBreak-Mode: monitor (no X-VB-Denied)
      const xhrRes = await new Promise((resolve, reject) => {
        const xhr = new envApp403.ctx.XMLHttpRequest();
        const tm = setTimeout(() => reject(new Error("Pass-28 #7: Timed out waiting for envApp403 XHR loadend")), 3000);
        xhr.addEventListener("loadend", () => {
          clearTimeout(tm);
          resolve({ status: xhr.status, mode: xhr.getResponseHeader("x-veilbreak-mode"), denied: xhr.getResponseHeader("x-vb-denied") });
        });
        xhr.open("POST", `${monOrigin}/api/start`);
        xhr.send("side-effect-2");
      });
      assert.equal(xhrRes.status, 403);
      assert.equal(xhrRes.mode, "monitor");
      assert.equal(xhrRes.denied, null);
      assert.equal(destPostHits, 2, "Pass-28 #7: XHR MUST NOT replay redirected POST on monitor-mode application 403");
    } finally {
      await new Promise((r) => monSrv.close(r));
    }

    // Strict VeilBreak middleware denial DOES set X-VB-Denied: 1!
    const vbStrict = createVeilBreakMiddleware({
      mode: "strict",
      exposeDebugHeaders: true,
      protectedPaths: ["/api"],
      secret: "pass28-test-secret-strict-0123456789",
    });
    const strictSrv = http.createServer((req, res) => {
      vbStrict(req, res, () => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
    });
    await new Promise((r) => strictSrv.listen(0, "127.0.0.1", r));
    try {
      const denyResp = await globalThis.fetch(`http://127.0.0.1:${strictSrv.address().port}/api/protected`, { method: "POST", body: "x" });
      assert.equal(denyResp.status, 403);
      assert.equal(denyResp.headers.get("x-vb-denied"), "1", "Pass-28 #7: Real VeilBreak middleware 403 denial MUST emit X-VB-Denied: 1");
    } finally {
      await new Promise((r) => strictSrv.close(r));
    }
  }

  // (#8) 8 MiB ASCII XHR upload reports exact 8_388_608 bytes (never capped MRB+2); FormData reports lengthComputable=false!
  {
    const envSz = mkEnv28({ fetchImpl: async () => new Response("ok", { status: 200 }) });
    const bigStr = "a".repeat(8 * 1024 * 1024);
    const bigEvs = [];
    await new Promise((resolve) => {
      const xhr = new envSz.ctx.XMLHttpRequest();
      for (const ev of ["loadstart", "progress", "load", "loadend"]) {
        xhr.upload.addEventListener(ev, (e) => bigEvs.push({ ev, lc: e.lengthComputable, loaded: e.loaded, total: e.total }));
      }
      xhr.addEventListener("loadend", resolve);
      xhr.open("POST", "/api/big-upload");
      xhr.send(bigStr);
    });
    assert.deepEqual(bigEvs, [
      { ev: "loadstart", lc: true, loaded: 0, total: 8_388_608 },
      { ev: "progress", lc: true, loaded: 8_388_608, total: 8_388_608 },
      { ev: "load", lc: true, loaded: 8_388_608, total: 8_388_608 },
      { ev: "loadend", lc: true, loaded: 8_388_608, total: 8_388_608 },
    ], "Pass-28 #8: 8 MiB string upload MUST report exact 8_388_608 bytes, never capped replay-limit estimate");

    const fdEvs = [];
    const fd = new FormData();
    fd.append("field", "value");
    await new Promise((resolve) => {
      const xhr = new envSz.ctx.XMLHttpRequest();
      for (const ev of ["loadstart", "progress", "load", "loadend"]) {
        xhr.upload.addEventListener(ev, (e) => fdEvs.push({ ev, lc: e.lengthComputable, loaded: e.loaded, total: e.total }));
      }
      xhr.addEventListener("loadend", resolve);
      xhr.open("POST", "/api/fd-upload");
      xhr.send(fd);
    });
    assert.deepEqual(fdEvs, [
      { ev: "loadstart", lc: false, loaded: 0, total: 0 },
      { ev: "progress", lc: false, loaded: 0, total: 0 },
      { ev: "load", lc: false, loaded: 0, total: 0 },
      { ev: "loadend", lc: false, loaded: 0, total: 0 },
    ], "Pass-28 #8: FormData upload without exact wire size MUST report lengthComputable=false");
  }

  // (#9) formatBenchResult rejects reports missing explicit boolean verdicts (both normal runs and blocked_http_403 exemptions)!
  {
    const missingBoth = formatBenchResult({ stage1: { apiPassiveStatus: 200 }, stage2: { apiActiveStatus: 200 } }, "m1", "Cat", "Missing");
    assert.equal(missingBoth.status, "ERROR", "Pass-28 #9: Missing stage1.blocked & stage2.combinedBlocked MUST NOT return OK");
    const missingS2Bool = formatBenchResult({ stage1: { apiPassiveStatus: 200, blocked: false }, stage2: { apiActiveStatus: 200 } }, "m2", "Cat", "MissingS2");
    assert.equal(missingS2Bool.status, "ERROR");
    const pageDenyMissingBool = formatBenchResult({ stage1: { wcStatus: "blocked_http_403" }, stage2: null }, "m3", "Cat", "PageDenyNoBool");
    assert.equal(pageDenyMissingBool.status, "ERROR", "Pass-28 #9: blocked_http_403 exemption MUST require explicit stage1.blocked === true");
    const pageDenyValid = formatBenchResult({ stage1: { wcStatus: "blocked_http_403", blocked: true }, stage2: null }, "m4", "Cat", "PageDenyOk");
    assert.equal(pageDenyValid.status, "OK");
    const fullValid = formatBenchResult({ stage1: { apiPassiveStatus: 200, blocked: false }, stage2: { apiActiveStatus: 200, combinedBlocked: false } }, "m5", "Cat", "FullOk");
    assert.equal(fullValid.status, "OK");
  }

  // (#10) Desktop control bash trajectory script fails nonzero if any intermediate xdotool mousemove fails, even when later moves and click succeed!
  if (process.platform !== "win32") {
    const benchSrc = fsMod.readFileSync(pathMod.join(__dirname, "..", "benchmarks", "run_live_benchmark.js"), "utf8");
    assert.ok(benchSrc.includes("MOVE_ERR=0"), "Pass-28 #10: Desktop control script must initialize MOVE_ERR=0");
    assert.ok(benchSrc.includes('"$XDOTOOL_BIN" mousemove $nx $ny || MOVE_ERR=1'), "Pass-28 #10: Loop mousemove must record failures into MOVE_ERR");
    assert.ok(benchSrc.includes('if [ "$MOVE_ERR" -ne 0 ]; then exit 1; fi'), "Pass-28 #10: Script must exit 1 after cleanup if any pointer move failed");

    const tmpBin = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p28_xdo_"));
    try {
      const countFile = pathMod.join(tmpBin, "count.txt");
      const logFile = pathMod.join(tmpBin, "calls.log");
      const outFile = pathMod.join(tmpBin, "out.json");
      fsMod.writeFileSync(outFile, '{"stage1":{},"stage2":{}}', "utf8");
      const fakeXdo = pathMod.join(tmpBin, "xdotool");
      fsMod.writeFileSync(
        fakeXdo,
        `#!/bin/sh\nc=$(cat ${JSON.stringify(countFile)} 2>/dev/null || echo 0)\nc=$((c + 1))\necho "$c" > ${JSON.stringify(countFile)}\necho "$c:$*" >> ${JSON.stringify(logFile)}\nif [ "\${VB_XDO_FAIL_AT:-0}" -eq "$c" ]; then exit 1; fi\nexit 0\n`,
        { mode: 0o755 }
      );
      const fakeBrowser = pathMod.join(tmpBin, "browser");
      fsMod.writeFileSync(fakeBrowser, "#!/bin/sh\nsleep 5\n", { mode: 0o755 });
      const m = benchSrc.match(/const script = \[([\s\S]*?)\]\.join\("\\n"\);/);
      assert.ok(m, "Pass-28 #10: Must locate desktop control script array");
      const scriptText = vm.runInNewContext(`[${m[1]}].join("\\n")`);
      const run = cpMod.spawnSync("bash", ["-c", scriptText, "_", outFile, "395", "413", fakeBrowser, fakeXdo], {
        env: { ...process.env, PATH: `${tmpBin}:${process.env.PATH || ""}`, VB_XDO_FAIL_AT: "3" },
        encoding: "utf8",
        timeout: 15000,
      });
      const failLog = fsMod.existsSync(logFile) ? fsMod.readFileSync(logFile, "utf8").trim().split("\n").filter(Boolean) : [];
      assert.equal(run.status, 1, `Pass-28 #10: Failing intermediate xdotool mousemove MUST exit 1 after cleanup (got status=${run.status}, stderr=${run.stderr})`);
      assert.ok(failLog.length > 3, `Pass-29 #6: Fake xdotool MUST reach invocation >= 3 and continue (got ${failLog.length} calls)`);
      assert.ok(failLog[2].includes("mousemove"), `Pass-29 #6: Third invocation must be mousemove (got ${failLog[2]})`);
      assert.ok(
        failLog.slice(3).some((l) => l.includes("mousemove")) &&
        failLog.slice(3).some((l) => l.includes("mousedown")) &&
        failLog.slice(3).some((l) => l.includes("mouseup")),
        `Pass-29 #6: Subsequent invocations after failure MUST include later mousemove and click (got ${JSON.stringify(failLog.slice(3))})`
      );

      // No-failure control run must exit 0 and execute mousemove + click!
      fsMod.rmSync(countFile, { force: true });
      fsMod.rmSync(logFile, { force: true });
      const ctrl = cpMod.spawnSync("bash", ["-c", scriptText, "_", outFile, "395", "413", fakeBrowser, fakeXdo], {
        env: { ...process.env, PATH: `${tmpBin}:${process.env.PATH || ""}`, VB_XDO_FAIL_AT: "0" },
        encoding: "utf8",
        timeout: 15000,
      });
      const ctrlLog = fsMod.existsSync(logFile) ? fsMod.readFileSync(logFile, "utf8").trim().split("\n").filter(Boolean) : [];
      assert.equal(ctrl.status, 0, `Pass-29 #6: No-failure control run MUST exit 0 (got status=${ctrl.status}, stderr=${ctrl.stderr})`);
      assert.ok(ctrlLog.length > 3 && ctrlLog.some((l) => l.includes("mousedown")) && ctrlLog.some((l) => l.includes("mouseup")), `Pass-29 #6: Control run MUST run full pointer trajectory and click (got ${ctrlLog.length} calls)`);
    } finally {
      fsMod.rmSync(tmpBin, { recursive: true, force: true });
    }
  }

  // (#11) VB_PUPPETEER_NODE_PATH is scoped ONLY to Puppeteer and does NOT clobber NODE_PATH for Playwright or other browser cases!
  {
    const tmpRoot = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p28_np_"));
    const pwDir = pathMod.join(tmpRoot, "pw_np");
    const puppDir = pathMod.join(tmpRoot, "pupp_np");
    const tmpOut = pathMod.join(tmpRoot, "out");
    fsMod.mkdirSync(pathMod.join(pwDir, "pw-only-pkg"), { recursive: true });
    fsMod.writeFileSync(pathMod.join(pwDir, "pw-only-pkg", "package.json"), JSON.stringify({ name: "pw-only-pkg", main: "./index.js" }));
    fsMod.writeFileSync(pathMod.join(pwDir, "pw-only-pkg", "index.js"), "module.exports = { ok: true };\n");
    fsMod.mkdirSync(pathMod.join(puppDir, "pupp-only-pkg"), { recursive: true });
    fsMod.writeFileSync(pathMod.join(puppDir, "pupp-only-pkg", "package.json"), JSON.stringify({ name: "pupp-only-pkg", main: "./index.js" }));
    fsMod.writeFileSync(pathMod.join(puppDir, "pupp-only-pkg", "index.js"), "module.exports = { ok: true };\n");
    fsMod.mkdirSync(tmpOut, { recursive: true });

    const prevNodePath = process.env.NODE_PATH;
    const prevPuppPath = process.env.VB_PUPPETEER_NODE_PATH;
    try {
      process.env.NODE_PATH = pwDir;
      process.env.VB_PUPPETEER_NODE_PATH = puppDir;
      const pwReport = pathMod.join(tmpOut, "pw_scoped.json");
      const pwRes = await runNodeBrowserCase(
        tmpOut,
        "pw_scoped",
        "Tier 2",
        "Playwright Scoped NODE_PATH",
        `${CJS_REQUIRE_HELPER}\nconst p = requireRequestedPkg("pw-only-pkg");\nrequire("node:fs").writeFileSync(${JSON.stringify(pwReport)}, JSON.stringify({ stage1: { apiPassiveStatus: 200, blocked: false }, stage2: { apiActiveStatus: 200, combinedBlocked: false }, ok: p.ok }));`,
        { timeout: 5000 }
      );
      assert.equal(pwRes.status, "OK", `Pass-28 #11: VB_PUPPETEER_NODE_PATH MUST NOT clobber NODE_PATH for non-Puppeteer cases (got ${JSON.stringify(pwRes)})`);

      const puppReport = pathMod.join(tmpOut, "pupp_scoped.json");
      const puppRes = await runNodeBrowserCase(
        tmpOut,
        "pupp_scoped",
        "Tier 3",
        "Puppeteer Scoped Override",
        `${CJS_REQUIRE_HELPER}\nconst p = requireRequestedPkg("pupp-only-pkg");\nrequire("node:fs").writeFileSync(${JSON.stringify(puppReport)}, JSON.stringify({ stage1: { apiPassiveStatus: 200, blocked: false }, stage2: { apiActiveStatus: 200, combinedBlocked: false }, ok: p.ok }));`,
        { timeout: 5000, nodePath: process.env.VB_PUPPETEER_NODE_PATH }
      );
      assert.equal(puppRes.status, "OK", `Pass-28 #11: Explicit Puppeteer nodePath override MUST resolve Puppeteer packages (got ${JSON.stringify(puppRes)})`);
    } finally {
      if (prevNodePath === undefined) delete process.env.NODE_PATH;
      else process.env.NODE_PATH = prevNodePath;
      if (prevPuppPath === undefined) delete process.env.VB_PUPPETEER_NODE_PATH;
      else process.env.VB_PUPPETEER_NODE_PATH = prevPuppPath;
      fsMod.rmSync(tmpRoot, { recursive: true, force: true });
    }
  }

  // (#12) isProcessGroupAlive distinguishes zombie-only Linux process groups from live members and fails closed on empty/missing scan!
  {
    const fakeChild = { pid: 424242, exitCode: 0, signalCode: null };
    registerProcessGroupChild(fakeChild);
    const noopKillOk = () => {};

    const zombieOnlyTable = new Map([
      [424243, { pid: 424243, ppid: 1, pgid: 424242, state: "Z", startKey: "100" }],
    ]);
    assert.equal(
      isProcessGroupAlive(fakeChild, "linux", { killFn: noopKillOk, procTableScanner: () => zombieOnlyTable }),
      false,
      "Pass-28 #12: Zombie-only Linux process group after wrapper exit MUST NOT be treated as live"
    );

    const liveMemberTable = new Map([
      [424243, { pid: 424243, ppid: 1, pgid: 424242, state: "Z", startKey: "100" }],
      [424244, { pid: 424244, ppid: 1, pgid: 424242, state: "S", startKey: "101" }],
    ]);
    assert.equal(
      isProcessGroupAlive(fakeChild, "linux", { killFn: noopKillOk, procTableScanner: () => liveMemberTable }),
      true,
      "Pass-28 #12: Linux process group with a live member MUST remain alive"
    );

    assert.equal(
      isProcessGroupAlive(fakeChild, "linux", { killFn: noopKillOk, procTableScanner: () => new Map() }),
      true,
      "Pass-28 #12: Empty/failed process scan while kill(-pgid, 0) succeeds MUST fail closed (true)"
    );

    const unrelatedOnlyTable = new Map([
      [1, { pid: 1, ppid: 0, pgid: 1, state: "S", startKey: "1" }],
    ]);
    assert.equal(
      isProcessGroupAlive(fakeChild, "linux", { killFn: noopKillOk, procTableScanner: () => unrelatedOnlyTable }),
      true,
      "Pass-28 #12: Scan unable to inspect live group members while kill(-pgid, 0) still succeeds MUST fail closed (true)"
    );
  }
});

test("59. Pass-29 audit regressions (Fetch 403 body cancel, FormData CRLF cap, XHR HTML responseXML, mutation body-only no-replay, live Firefox RFP canvas, undefined init.redirect, POSIX PID-reuse & scan-failure safety, FIFO --out & --help)", async () => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const cpMod = require("node:child_process");
  const {
    parseBenchCliArgs,
    prepareBenchOutPath,
    writeBenchResultsFile,
    registerProcessGroupChild,
    isProcessGroupAlive,
    signalProcessGroup,
    terminateTrackedChildren,
  } = require("../benchmarks/run_live_benchmark.js");

  const mkEnv29 = ({
    mode = "strict",
    fetchImpl,
    ticketImpl = null,
    ua = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    innerWidth = 1280,
    innerHeight = 720,
    outerWidth = 1280,
    outerHeight = 820,
    canvasVarying = false,
  } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api/"], antiCdp: true });
    let ticketCalls = 0;
    const calls = [];
    let canvasDraws = 0;
    let curInnerW = innerWidth, curInnerH = innerHeight, curOuterW = outerWidth, curOuterH = outerHeight;
    const fakeOrigin = "https://app.example";
    class FakeEvTgt {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn) { if (!this._l.has(t)) this._l.set(t, []); this._l.get(t).push(fn); }
      removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x !== fn)); }
      dispatchEvent(e) {
        const h = this["on" + e.type];
        if (typeof h === "function") h.call(this, e);
        for (const fn of [...(this._l.get(e.type) || [])]) fn.call(this, e);
        return true;
      }
    }
    class FakeXhrUpload extends FakeEvTgt {}
    class FakeXhr extends FakeEvTgt {
      constructor() { super(); this.upload = new FakeXhrUpload(); this.readyState = 0; this.status = 0; this.statusText = ""; this.responseText = ""; this.response = ""; this.responseXML = null; this.responseType = ""; this.timeout = 0; this.withCredentials = false; }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader() {}
      abort() { this.readyState = 0; }
      send() {}
    }
    class FakeDOMParser {
      parseFromString(str, type) { return { parsedText: str, contentType: type, documentElement: { localName: type === "text/html" ? "html" : "root" }, getElementsByTagNameNS() { return []; } }; }
    }
    const c2dProto = {
      fillRect() {},
      getImageData() {
        canvasDraws += 1;
        const d = new Uint8ClampedArray(32 * 32 * 4);
        for (let i = 0; i < d.length; i += 4) {
          d[i] = canvasVarying ? ((128 + canvasDraws + (i % 7)) & 255) : 128;
          d[i + 1] = 128; d[i + 2] = 128; d[i + 3] = 255;
        }
        return { data: d };
      },
    };
    const mkC2d = () => { const c = Object.create(c2dProto); c.fillStyle = ""; return c; };
    const mkCanvas = () => ({ width: 32, height: 32, getContext(t) { return t === "2d" ? mkC2d() : null; } });
    const innerRealm = vm.runInContext(`(() => {
      function Navigator() {}
      const dProto = { get webdriver() { return false; } };
      Object.defineProperty(Navigator.prototype, "webdriver", Object.getOwnPropertyDescriptor(dProto, "webdriver"));
      globalThis.Navigator = Navigator;
      globalThis.navigator = Object.create(Navigator.prototype);
      const cssBox = { supports() { return true; } };
      globalThis.CSS = { supports: cssBox.supports };
      const dbgBox = { debug() {} };
      globalThis.console = { debug: dbgBox.debug };
      const oTs = Function.prototype.toString;
      const wdG = Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver").get;
      const tsBox = { toString() {
        if (this === tsBox.toString) return "function toString() { [native code] }";
        if (this === dbgBox.debug) return "function debug() { [native code] }";
        if (this === cssBox.supports) return "function supports() { [native code] }";
        if (this === wdG) return "function get webdriver() { [native code] }";
        if (typeof this === "function" && globalThis.__okN && globalThis.__okN.has(this)) return "function " + (globalThis.__okG && globalThis.__okG.has(this) ? "get " : "") + (this.name || "").replace(/^get\\s+/, "") + "() { [native code] }";
        return oTs.call(this);
      } };
      Function.prototype.toString = tsBox.toString;
      return globalThis;
    })()`, vm.createContext({}));
    const iframeProto = { get contentWindow() { return innerRealm; }, remove() {} };
    const mkIframe = () => { const f = Object.create(iframeProto); f.style = {}; return f; };
    const sandbox = {
      location: { origin: fakeOrigin, href: `${fakeOrigin}/`, pathname: "/" },
      screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040 },
      screenX: 0, screenY: 0, devicePixelRatio: 1,
      get innerWidth() { return curInnerW; },
      get innerHeight() { return curInnerH; },
      get outerWidth() { return curOuterW; },
      get outerHeight() { return curOuterH; },
      document: {
        readyState: "complete", baseURI: `${fakeOrigin}/`,
        documentElement: { tagName: "HTML", appendChild(el) { return el; }, removeChild(el) { return el; } },
        body: null,
        createElement(tag) { return String(tag).toLowerCase() === "canvas" ? mkCanvas() : mkIframe(); },
        addEventListener() {}, removeEventListener() {},
      },
      XMLHttpRequest: FakeXhr, DOMParser: FakeDOMParser,
      Headers, Request, Response, FormData, URLSearchParams, Blob, URL, TextEncoder, TextDecoder, AbortController,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; this.lengthComputable = Boolean(init.lengthComputable); this.loaded = init.loaded || 0; this.total = init.total || 0; } },
      DOMException,
      crypto: globalThis.crypto, performance: { now: () => 1000 },
      setTimeout, clearTimeout,
      addEventListener() {}, removeEventListener() {},
      console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (String(u).includes("/__veilbreak/ticket")) {
          ticketCalls += 1;
          if (ticketImpl) return ticketImpl(ticketCalls);
          return new Response(JSON.stringify({ ticket: `tk29_${ticketCalls}`, challenge: "00", difficulty: 0 }), {
            status: 200, headers: { "content-type": "application/json" },
          });
        }
        calls.push({ input, init, url: String(u), method: typeof input === "string" ? (init?.method || "GET") : input.method, redirect: typeof input === "string" ? init?.redirect : input.redirect });
        return fetchImpl(input, init, calls.length);
      },
    };
    sandbox.window = sandbox; sandbox.self = sandbox; sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    ctx.__ua29 = ua;
    ctx.__ifr29 = innerRealm;
    ctx.__c2dP29 = c2dProto;
    ctx.__ifP29 = iframeProto;
    vm.runInContext(`(() => {
      function Navigator() {}
      const uaVal = globalThis.__ua29;
      const nGetters = {
        get webdriver() { return false; },
        get platform() { return "Linux x86_64"; },
        get userAgent() { return uaVal; },
      };
      for (const k of ["webdriver", "platform", "userAgent"]) {
        Object.defineProperty(Navigator.prototype, k, Object.getOwnPropertyDescriptor(nGetters, k));
      }
      const nav = Object.create(Navigator.prototype);
      nav.languages = ["en-US"]; nav.hardwareConcurrency = 8; nav.maxTouchPoints = 0;
      globalThis.Navigator = Navigator;
      globalThis.navigator = nav;
      const dbgBox = { debug() {} };
      console.debug = dbgBox.debug;
      const cssBox = { supports() { return true; } };
      globalThis.CSS = { supports: cssBox.supports };
      const okN = new Set([
        Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver").get,
        Object.getOwnPropertyDescriptor(Navigator.prototype, "platform").get,
        Object.getOwnPropertyDescriptor(Navigator.prototype, "userAgent").get,
        Object.getOwnPropertyDescriptor(globalThis.__ifP29, "contentWindow").get,
        globalThis.__c2dP29.fillRect, globalThis.__c2dP29.getImageData,
        document.createElement, document.documentElement.appendChild, document.documentElement.removeChild,
        performance.now, setTimeout, clearTimeout,
        cssBox.supports, dbgBox.debug, globalThis.__ifr29.Function.prototype.toString,
        Event, ProgressEvent, Headers, Headers.prototype.set, Headers.prototype.get, Headers.prototype.delete,
        TextEncoder, TextEncoder.prototype.encode, TextDecoder, URL, URL.createObjectURL, Blob, FormData, Request, Response, AbortController,
      ]);
      const okG = new Set([
        Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver").get,
        Object.getOwnPropertyDescriptor(Navigator.prototype, "platform").get,
        Object.getOwnPropertyDescriptor(Navigator.prototype, "userAgent").get,
        Object.getOwnPropertyDescriptor(globalThis.__ifP29, "contentWindow").get,
      ]);
      globalThis.__ifr29.__okN = okN;
      globalThis.__ifr29.__okG = okG;
      const orig = Function.prototype.toString;
      const tsBox = { toString() {
        if (this === tsBox.toString) return "function toString() { [native code] }";
        if (okN.has(this)) return "function " + (okG.has(this) ? "get " : "") + (this.name || "").replace(/^get\\s+/, "") + "() { [native code] }";
        return orig.call(this);
      } };
      okN.add(tsBox.toString);
      Function.prototype.toString = tsBox.toString;
      okN.add(tsBox.toString);
    })()`, ctx);
    vm.runInContext(src, ctx);
    return {
      ctx, calls,
      getCanvasDraws: () => canvasDraws,
      setViewport: (iw, ih, ow, oh) => { curInnerW = iw; curInnerH = ih; curOuterW = ow; curOuterH = oh; },
    };
  };

  // (#1) Fetch cancels original 403 response body on successful retry replacement, but keeps body readable if replacement ticket fails!
  {
    const DENIED_BODY = '{"error":"VEILBREAK_DENIED"}';
    let cancelCountOk = 0;
    const mkStreamResp = (hdrs, onCancel) => new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(DENIED_BODY));
        controller.close();
      },
      cancel() { onCancel(); },
    }), { status: 403, headers: hdrs });
    const envCancel = mkEnv29({
      fetchImpl: async (_i, _init, n) => n === 1
        ? mkStreamResp({ "x-vb-retry-ticket": "1" }, () => { cancelCountOk += 1; })
        : new Response("replacement-ok", { status: 200 }),
    });
    const rOk = await envCancel.ctx.fetch("/api/r");
    assert.equal(rOk.status, 200);
    assert.equal(cancelCountOk, 1, "Pass-29 #1: Original 403 body MUST be cancelled when Fetch commits to replacement response");

    let cancelCountFail = 0;
    const envKeep = mkEnv29({
      ticketImpl: async (n) => n === 1
        ? new Response(JSON.stringify({ ticket: "tk1", challenge: "00", difficulty: 0 }), { status: 200, headers: { "content-type": "application/json" } })
        : new Response("ticket-err", { status: 503 }),
      fetchImpl: async () => mkStreamResp({ "x-vb-retry-ticket": "1" }, () => { cancelCountFail += 1; }),
    });
    const rKeep = await envKeep.ctx.fetch("/api/r");
    assert.equal(rKeep.status, 403);
    assert.equal(cancelCountFail, 0, "Pass-29 #1: Original 403 body MUST NOT be cancelled when replacement ticket acquisition fails");
    const fallbackBody = await rKeep.text();
    assert.equal(fallbackBody, DENIED_BODY, "Pass-37 #5: Real Response(ReadableStream) fallback body MUST stay unread and yield exact payload");
  }

  // (#2) FormData replay cap accounts for multipart LF->CRLF expansion (2.5 MiB lone LF > 4 MiB cap rejected from retry; small form still retried!)
  {
    const envFd = mkEnv29({
      fetchImpl: async (_i, _init, n) => n === 1
        ? new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } })
        : new Response("retried", { status: 200 }),
    });
    const bigFd = new FormData();
    bigFd.append("lines", "\n".repeat(2.5 * 1024 * 1024));
    const rBig = await envFd.ctx.fetch("/api/fd-big", { method: "POST", body: bigFd });
    assert.equal(rBig.status, 403, "Pass-29 #2: 2.5 MiB lone-LF FormData expands past 4 MiB in multipart encoding and MUST NOT be replayed");
    assert.equal(envFd.calls.length, 1);

    const envSmallFd = mkEnv29({
      fetchImpl: async (_i, _init, n) => n === 1
        ? new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } })
        : new Response("small-retried", { status: 200 }),
    });
    const smallFd = new FormData();
    smallFd.append("note", "line1\nline2\n");
    const rSmall = await envSmallFd.ctx.fetch("/api/fd-small", { method: "POST", body: smallFd });
    assert.equal(rSmall.status, 200, "Pass-29 #2: Small FormData MUST remain eligible for retry");
    assert.equal(envSmallFd.calls.length, 2);
  }

  // (#3) Default responseType="" keeps responseXML === null for text/html (parses HTML only for responseType="document", XML still parsed for "")
  {
    const envXml = mkEnv29({
      fetchImpl: async (u) => {
        if (String(u).includes("/html")) return new Response("<html><body>hi</body></html>", { status: 200, headers: { "content-type": "text/html" } });
        return new Response("<root><ok/></root>", { status: 200, headers: { "content-type": "application/xml" } });
      },
    });
    const runXhr = (path, rt) => new Promise((resolve) => {
      const x = new envXml.ctx.XMLHttpRequest();
      x.responseType = rt;
      x.addEventListener("loadend", () => resolve({ text: rt === "document" ? null : x.responseText, xml: x.responseXML }));
      x.open("GET", path);
      x.send();
    });
    const rHtmlDef = await runXhr("/api/html", "");
    assert.equal(rHtmlDef.text, "<html><body>hi</body></html>");
    assert.equal(rHtmlDef.xml, null, "Pass-29 #3: Default responseType='' MUST keep responseXML === null for text/html");
    const rHtmlDoc = await runXhr("/api/html", "document");
    assert.ok(rHtmlDoc.xml && rHtmlDoc.xml.contentType === "text/html", "Pass-29 #3: responseType='document' MUST parse text/html");
    const rXmlDef = await runXhr("/api/xml", "");
    assert.ok(rXmlDef.xml && rXmlDef.xml.contentType === "application/xml", "Pass-29 #3: Default responseType='' MUST still parse XML");
  }

  // (#4) Mutations MUST NOT replay on JSON error code alone without X-VB-Denied: 1 (while marked 307/308 & read-only GET still replay!)
  {
    const mkRedir403 = (hdrs) => {
      const r = new Response(JSON.stringify({ error: "VEILBREAK_DENIED" }), {
        status: 403, headers: { "content-type": "application/json", ...hdrs },
      });
      Object.defineProperty(r, "redirected", { value: true });
      Object.defineProperty(r, "url", { value: "https://app.example/api/v2/write" });
      return r;
    };
    const envMutNoHdr = mkEnv29({ fetchImpl: async () => mkRedir403({}) });
    const rMut = await envMutNoHdr.ctx.fetch("/api/v1/write", { method: "POST", body: "write-once" });
    assert.equal(rMut.status, 403);
    assert.equal(envMutNoHdr.calls.length, 1, "Pass-29 #4: Redirected POST returning body-only VEILBREAK_DENIED without X-VB-Denied MUST NOT replay");

    const envMutMarked = mkEnv29({
      fetchImpl: async (_i, _init, n) => n === 1 ? mkRedir403({ "x-vb-denied": "1" }) : new Response("ok-307", { status: 200 }),
    });
    const rMutOk = await envMutMarked.ctx.fetch("/api/v1/write", { method: "POST", body: "write-once" });
    assert.equal(rMutOk.status, 200);
    assert.equal(envMutMarked.calls.length, 2, "Pass-29 #4: Marked X-VB-Denied: 1 redirected POST MUST replay");

    const envGetBody = mkEnv29({
      fetchImpl: async (_i, _init, n) => n === 1 ? mkRedir403({}) : new Response("ok-get", { status: 200 }),
    });
    const rGetOk = await envGetBody.ctx.fetch("/api/v1/read");
    assert.equal(rGetOk.status, 200);
    assert.equal(envGetBody.calls.length, 2, "Pass-29 #4: Read-only GET MUST retain body-only compatibility");

    // Same for XHR!
    const envXhrMut = mkEnv29({ fetchImpl: async () => mkRedir403({}) });
    const xStatus = await new Promise((resolve) => {
      const x = new envXhrMut.ctx.XMLHttpRequest();
      x.addEventListener("loadend", () => resolve(x.status));
      x.open("POST", "/api/v1/write");
      x.send("write-once");
    });
    assert.equal(xStatus, 403);
    assert.equal(envXhrMut.calls.length, 1, "Pass-29 #4: XHR redirected POST without X-VB-Denied MUST NOT replay on JSON error code alone");
  }

  // (#5) Clean Firefox RFP canvas exemption recomputes live from vpGeomState() without rerunning cold hardware probes!
  {
    const envRfp = mkEnv29({
      innerWidth: 1280, innerHeight: 720, outerWidth: 1280, outerHeight: 720, // abnormal chromeless viewport initially
      canvasVarying: true,
      fetchImpl: async () => new Response("ok", { status: 200 }),
    });
    const vCold = await envRfp.ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
    const drawsAfterCold = envRfp.getCanvasDraws();
    assert.ok(vCold.reasons.includes("CANVAS2D_NON_DETERMINISTIC"), `Pass-29 #5: Abnormal viewport must deny RFP canvas exemption (got ${JSON.stringify(vCold.reasons)})`);
    assert.equal(vCold.blocked, true);

    // Restore normal browser chrome WITHOUT rerunning cold probes
    envRfp.setViewport(1280, 720, 1280, 820);
    const vRecovered = await envRfp.ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
    assert.equal(envRfp.getCanvasDraws(), drawsAfterCold, "Pass-29 #5: Recovery MUST reuse cached cold canvas readbacks without rerunning hardware probes");
    assert.equal(vRecovered.score, 0, `Pass-29 #5: Restored clean Firefox RFP viewport MUST clear canvas penalty (got score=${vRecovered.score}, reasons=${JSON.stringify(vRecovered.reasons)})`);
    assert.equal(vRecovered.blocked, false);
  }

  // (#7) Documented Fetch-coupled XHR upload limitation is explicitly exposed on window.VeilBreak
  {
    const envLim = mkEnv29({ fetchImpl: async () => new Response("ok", { status: 200 }) });
    assert.equal(envLim.ctx.VeilBreak.xhrUploadSemantics, "response-coupled", "Pass-29 #7: window.VeilBreak must expose documented Fetch-coupled XHR upload semantics");
  }

  // (#8) init.redirect === undefined preserves Request.redirect ("error"), while explicit "manual" overrides it!
  {
    const envRedir = mkEnv29({ fetchImpl: async () => new Response("ok", { status: 200 }) });
    const reqErr = new Request("https://app.example/api/redir", { method: "POST", body: "a", redirect: "error" });
    await envRedir.ctx.fetch(reqErr, { body: "b", redirect: undefined });
    assert.equal(envRedir.calls[0].redirect, "error", "Pass-29 #8: undefined init.redirect MUST preserve Request.redirect='error'");
    const reqMan = new Request("https://app.example/api/redir", { method: "POST", body: "a", redirect: "error" });
    await envRedir.ctx.fetch(reqMan, { body: "c", redirect: "manual" });
    assert.equal(envRedir.calls[1].redirect, "manual", "Pass-29 #8: Explicit init.redirect='manual' MUST override Request.redirect");
  }

  // (#9 & #11) Process-group cleanup skips reused -child.pid while signaling verified descendants, and preserves trackedPids on scan failure!
  {
    const reusedChild = { pid: 515151, exitCode: 0, signalCode: null };
    registerProcessGroupChild(reusedChild, {
      tag: "case-tag-29",
      rootStartKey: "1000",
      trackedPids: [[515200, { pgid: 515200, startKey: "2000" }]],
    });
    const procTableReused = new Map([
      [515151, { pid: 515151, ppid: 1, pgid: 515151, state: "S", startKey: "9999" }], // UNRELATED reused PID!
      [515200, { pid: 515200, ppid: 1, pgid: 515200, state: "S", startKey: "2000" }], // OUR verified detached browser!
    ]);
    const killedTargets = [];
    signalProcessGroup(reusedChild, "SIGKILL", {
      platform: "linux",
      procTableScanner: () => procTableReused,
      killFn: (pid, sig) => killedTargets.push([pid, sig]),
    });
    assert.equal(killedTargets.length, 0, `Pass-34 #14: After wrapper exit without a verified cgroup, neither reused -child.pid nor stale snapshot PIDs may be signaled (got ${JSON.stringify(killedTargets)})`);
    assert.equal(
      isProcessGroupAlive(reusedChild, "linux", { killFn: () => { const e = new Error("ESRCH"); e.code = "ESRCH"; throw e; }, procTableScanner: () => procTableReused }),
      true,
      "Pass-34 #14: Cleanup MUST remain unconfirmed while tracked descendant is alive without a kernel cgroup"
    );

    // (#11) Scan failure MUST NOT delete trackedPids and MUST keep isProcessGroupAlive() fail-closed true until a real scan confirms exit!
    const scanFailChild = { pid: 616161, exitCode: 0, signalCode: null };
    registerProcessGroupChild(scanFailChild, {
      tag: "case-tag-scan",
      rootStartKey: "1111",
      trackedPids: [[616200, { pgid: 616200, startKey: "2222" }]],
    });
    const esrchKill = () => { const e = new Error("ESRCH"); e.code = "ESRCH"; throw e; };
    assert.equal(
      isProcessGroupAlive(scanFailChild, "linux", { killFn: esrchKill, procTableScanner: () => null }),
      true,
      "Pass-29 #11: Unavailable process scan MUST keep tracked detached descendant alive (fail-closed true)"
    );
    // Still tracked on a subsequent real scan showing the descendant still running!
    const stillRunningTable = new Map([
      [1, { pid: 1, ppid: 0, pgid: 1, state: "S", startKey: "1" }],
      [616200, { pid: 616200, ppid: 1, pgid: 616200, state: "S", startKey: "2222" }],
    ]);
    assert.equal(
      isProcessGroupAlive(scanFailChild, "linux", { killFn: esrchKill, procTableScanner: () => stillRunningTable }),
      true,
      "Pass-29 #11: Tracked detached descendant MUST survive earlier failed scan"
    );
    // Once a real scan confirms it exited, cleanup is confirmed!
    const cleanTable = new Map([[1, { pid: 1, ppid: 0, pgid: 1, state: "S", startKey: "1" }]]);
    assert.equal(
      isProcessGroupAlive(scanFailChild, "linux", { killFn: esrchKill, procTableScanner: () => cleanTable }),
      false,
      "Pass-29 #11: Real scan confirming descendant exit MUST clear isProcessGroupAlive"
    );
  }

  // (#10) terminateTrackedChildren default cmdTimeoutMs exceeds Windows host's 1,500 ms verification window
  {
    const benchSrc = fsMod.readFileSync(pathMod.join(__dirname, "..", "benchmarks", "run_live_benchmark.js"), "utf8");
    const m = benchSrc.match(/async function terminateTrackedChildren\(\{[\s\S]*?cmdTimeoutMs\s*=\s*(\d+)/);
    assert.ok(m && Number(m[1]) > 1500, `Pass-29 #10: Final shutdown cmdTimeoutMs MUST exceed 1500ms Windows verification window (got ${m && m[1]})`);
    assert.equal(typeof terminateTrackedChildren, "function");
  }

  // (#12 & #13) Special-file --out destinations (FIFOs) rejected in preflight & publish; --help / -h exits 0 with usage!
  {
    assert.equal(parseBenchCliArgs(["--help"]).help, true);
    assert.equal(parseBenchCliArgs(["-h"]).help, true);
    assert.throws(() => parseBenchCliArgs(["--unknown-flag"]), /Unknown option/);
    const helpRun = cpMod.spawnSync(process.execPath, [pathMod.join(__dirname, "..", "benchmarks", "run_live_benchmark.js"), "--help"], {
      encoding: "utf8",
      timeout: 5000,
    });
    assert.equal(helpRun.status, 0, `Pass-29 #13: --help MUST exit 0 (got ${helpRun.status}, stderr=${helpRun.stderr})`);
    assert.ok(helpRun.stdout.includes("Usage:") && helpRun.stdout.includes("--out"), `Pass-29 #13: --help MUST print usage`);

    if (process.platform !== "win32") {
      const tmpFifoDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p29_fifo_"));
      try {
        const fifoPath = pathMod.join(tmpFifoDir, "out.fifo");
        const mkf = cpMod.spawnSync("mkfifo", [fifoPath], { encoding: "utf8" });
        if (mkf.status === 0) {
          assert.throws(() => prepareBenchOutPath(fifoPath), /non-regular special file/, "Pass-29 #12: prepareBenchOutPath MUST reject FIFO");
          assert.throws(() => writeBenchResultsFile(fifoPath, "{}"), /non-regular special file/, "Pass-29 #12: writeBenchResultsFile MUST reject FIFO without replacing it");
          assert.equal(fsMod.lstatSync(fifoPath).isFIFO(), true, "Pass-29 #12: Rejected FIFO MUST remain untouched on disk");
        }
        const regPath = pathMod.join(tmpFifoDir, "ok.json");
        assert.equal(prepareBenchOutPath(regPath), regPath);
        writeBenchResultsFile(regPath, '{"ok":true}');
        assert.equal(fsMod.readFileSync(regPath, "utf8"), '{"ok":true}');
      } finally {
        fsMod.rmSync(tmpFifoDir, { recursive: true, force: true });
      }
    }
  }
});

test("60. Pass-30 audit regressions (RequestInit read once without unrelated getters, XHR Blob final MIME with params & text/xml default, reentrant open() inside abort stops stale abort clobber, overrideMimeType preserves response charset, binary arraybuffer/blob skips TextDecoder, upload loadend delivered if final upload progress aborts download, RFP canvas exemption recovers after CDP expires, POSIX supervisor keeps cleanup ownership for stripped-env children, puppeteer-extra owner-relative peer resolution, timeout result preserved when cleanup already running, malformed reason lists routed to ERROR, macOS missing startKey never signals, Windows PROC_THREAD_ATTRIBUTE_JOB_LIST creation-time job assignment)", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const cpMod = require("node:child_process");
  const {
    formatBenchResult,
    buildWinJobLauncherScript,
    spawnWithProcessGroupTimeout,
    signalProcessGroup,
    registerProcessGroupChild,
    isProcessGroupAlive,
    runNodeBrowserCase,
    CJS_REQUIRE_HELPER,
  } = require("../benchmarks/run_live_benchmark.js");

  const mkEnv30 = ({
    mode = "strict",
    ua = "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
    canvasMode = "clean",
    cdpTrippedFn = () => false,
    nowFn = () => 1000,
    fetchImpl = async () => new Response("ok", { status: 200 }),
    textDecoderCtor = TextDecoder,
  } = {}) => {
    const fakeOrigin = "https://app.example";
    const calls = [];
    let ticketCalls = 0;
    let c2dCall = 0;
    const c2dProto = {
      fillRect() {},
      getImageData() {
        c2dCall += 1;
        const d = new Uint8ClampedArray(32 * 32 * 4);
        for (let i = 0; i < d.length; i += 4) {
          d[i] = 128; d[i + 1] = 128; d[i + 2] = 128; d[i + 3] = 255;
        }
        if (canvasMode === "rfp-noise") {
          d[0] = 129; d[4] = 127;
          if (c2dCall % 2 === 0) d[0] = 130;
        }
        return { data: d };
      },
    };
    const mkCanvas = () => ({ width: 32, height: 32, getContext(t) { return t === "2d" ? Object.create(c2dProto) : null; } });
    class FakeXhr {
      constructor() {
        this._l = {};
        this.upload = {
          _l: {},
          addEventListener(t, fn) { (this._l[t] ||= []).push(fn); },
          dispatchEvent(ev) { const on = this["on" + ev.type]; if (typeof on === "function") on.call(this, ev); for (const fn of (this._l[ev.type] || []).slice()) fn.call(this, ev); },
        };
        this.readyState = 0; this.status = 0; this.responseType = ""; this.timeout = 0; this.withCredentials = false;
      }
      addEventListener(t, fn) { (this._l[t] ||= []).push(fn); }
      dispatchEvent(ev) { const on = this["on" + ev.type]; if (typeof on === "function") on.call(this, ev); for (const fn of (this._l[ev.type] || []).slice()) fn.call(this, ev); }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader() {}
      overrideMimeType() {}
      abort() { this._nativeAborted = (this._nativeAborted || 0) + 1; this.readyState = 0; }
      send() {}
    }
    const innerRealm = vm.runInContext(`(() => {
      function Navigator() {}
      Object.defineProperty(Navigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
      const nav = Object.create(Navigator.prototype);
      const dbg = { debug(v) { if (globalThis.__cdpTripped && globalThis.__cdpTripped() && v && typeof v === "object") { void v.stack; } } };
      const css = { supports() { return true; } };
      globalThis.Navigator = Navigator;
      globalThis.navigator = nav;
      globalThis.console = { debug: dbg.debug };
      globalThis.CSS = { supports: css.supports };
      const orig = Function.prototype.toString;
      const tsBox = { toString() {
        if (this === tsBox.toString) return "function toString() { [native code] }";
        if (this === Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver").get) return "function get webdriver() { [native code] }";
        if (this === dbg.debug || this === css.supports) return "function " + this.name + "() { [native code] }";
        if (typeof this === "function" && globalThis.__okN && globalThis.__okN.has(this)) return "function " + (globalThis.__okG && globalThis.__okG.has(this) ? "get " : "") + (this.name || "").replace(/^get\\s+/, "") + "() { [native code] }";
        return orig.call(this);
      } };
      Function.prototype.toString = tsBox.toString;
      return globalThis;
    })()`, vm.createContext({ __cdpTripped: cdpTrippedFn }));
    const iframeProto = { get contentWindow() { return innerRealm; }, remove() {} };
    const mkIframe = () => { const f = Object.create(iframeProto); f.style = {}; return f; };
    const sandbox = {
      location: { origin: fakeOrigin, href: `${fakeOrigin}/`, pathname: "/" },
      screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040 },
      screenX: 0, screenY: 0, devicePixelRatio: 1,
      innerWidth: 1200, innerHeight: 800, outerWidth: 1216, outerHeight: 880,
      document: {
        readyState: "complete", baseURI: `${fakeOrigin}/`,
        documentElement: { tagName: "HTML", appendChild(el) { return el; }, removeChild(el) { return el; } },
        body: null,
        createElement(tag) { return String(tag).toLowerCase() === "canvas" ? mkCanvas() : mkIframe(); },
        addEventListener() {}, removeEventListener() {},
      },
      XMLHttpRequest: FakeXhr,
      Headers, Request, Response, FormData, URLSearchParams, Blob, URL, TextEncoder, TextDecoder: textDecoderCtor, AbortController,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; this.lengthComputable = Boolean(init.lengthComputable); this.loaded = init.loaded || 0; this.total = init.total || 0; } },
      DOMException,
      crypto: globalThis.crypto, performance: { now: () => nowFn() },
      setTimeout, clearTimeout,
      addEventListener() {}, removeEventListener() {},
      console: { log() {}, warn() {}, error() {}, debug(v) { if (cdpTrippedFn() && v && typeof v === "object") { void v.stack; } } },
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (String(u).includes("/__veilbreak/ticket")) {
          ticketCalls += 1;
          return new Response(JSON.stringify({ ticket: `tk30_${ticketCalls}`, challenge: "00", difficulty: 0 }), {
            status: 200, headers: { "content-type": "application/json" },
          });
        }
        calls.push({ input, init, url: String(u), method: typeof input === "string" ? (init?.method || "GET") : input.method });
        return fetchImpl(input, init, calls.length);
      },
    };
    sandbox.window = sandbox; sandbox.self = sandbox; sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    ctx.__ua30 = ua;
    ctx.__ifr30 = innerRealm;
    ctx.__c2dP30 = c2dProto;
    ctx.__ifP30 = iframeProto;
    ctx.__cdpTripped30 = cdpTrippedFn;
    vm.runInContext(`(() => {
      function Navigator() {}
      const uaVal = globalThis.__ua30;
      const nGetters = {
        get webdriver() { return false; },
        get platform() { return "Linux x86_64"; },
        get userAgent() { return uaVal; },
      };
      for (const k of ["webdriver", "platform", "userAgent"]) {
        Object.defineProperty(Navigator.prototype, k, Object.getOwnPropertyDescriptor(nGetters, k));
      }
      const nav = Object.create(Navigator.prototype);
      nav.languages = ["en-US"]; nav.hardwareConcurrency = 8; nav.maxTouchPoints = 0;
      globalThis.Navigator = Navigator;
      globalThis.navigator = nav;
      const dbgBox = { debug(v) { if (globalThis.__cdpTripped30() && v && typeof v === "object") { void v.stack; } } };
      console.debug = dbgBox.debug;
      const cssBox = { supports() { return true; } };
      globalThis.CSS = { supports: cssBox.supports };
      const okN = new Set([
        Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver").get,
        Object.getOwnPropertyDescriptor(Navigator.prototype, "platform").get,
        Object.getOwnPropertyDescriptor(Navigator.prototype, "userAgent").get,
        Object.getOwnPropertyDescriptor(globalThis.__ifP30, "contentWindow").get,
        globalThis.__c2dP30.fillRect, globalThis.__c2dP30.getImageData,
        document.createElement, document.documentElement.appendChild, document.documentElement.removeChild,
        performance.now, setTimeout, clearTimeout,
        cssBox.supports, dbgBox.debug, globalThis.__ifr30.Function.prototype.toString,
        Event, ProgressEvent, Headers, Headers.prototype.set, Headers.prototype.get, Headers.prototype.delete,
        TextEncoder, TextEncoder.prototype.encode, TextDecoder, URL, URL.createObjectURL, Blob, FormData, Request, Response, AbortController,
      ]);
      const okG = new Set([
        Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver").get,
        Object.getOwnPropertyDescriptor(Navigator.prototype, "platform").get,
        Object.getOwnPropertyDescriptor(Navigator.prototype, "userAgent").get,
        Object.getOwnPropertyDescriptor(globalThis.__ifP30, "contentWindow").get,
      ]);
      globalThis.__ifr30.__okN = okN;
      globalThis.__ifr30.__okG = okG;
      const orig = Function.prototype.toString;
      const tsBox = { toString() {
        if (this === tsBox.toString) return "function toString() { [native code] }";
        if (okN.has(this)) return "function " + (okG.has(this) ? "get " : "") + (this.name || "").replace(/^get\\s+/, "") + "() { [native code] }";
        return orig.call(this);
      } };
      okN.add(tsBox.toString);
      Function.prototype.toString = tsBox.toString;
    })();`, ctx);
    vm.runInContext(buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"], autoBlockPage: false, allowDevTools: false }), ctx);
    return { ctx, calls };
  };

  // (#1) RequestInit members read at most once; unrelated properties never read; inherited/non-enumerable members preserved!
  {
    const env1 = mkEnv30();
    let methodReads = 0;
    let unrelatedReads = 0;
    const proto = { credentials: "include" };
    const initObj = Object.create(proto);
    Object.defineProperty(initObj, "method", {
      enumerable: true,
      get() { methodReads += 1; return methodReads === 1 ? "POST" : "GET"; },
    });
    Object.defineProperty(initObj, "body", { enumerable: false, value: "payload-once" });
    Object.defineProperty(initObj, "unrelatedGetter", {
      enumerable: true,
      get() { unrelatedReads += 1; throw new Error("UNRELATED_GETTER_CALLED"); },
    });
    const res1 = await env1.ctx.fetch("/api/init-once", initObj);
    assert.equal(res1.status, 200);
    assert.equal(methodReads, 1, `Pass-30 #1: RequestInit.method getter MUST be read exactly once (got ${methodReads})`);
    assert.equal(unrelatedReads, 0, `Pass-30 #1: Unrelated RequestInit property getters MUST NOT be invoked (got ${unrelatedReads})`);
    assert.equal(env1.calls[0].method, "POST", "Pass-30 #1: First read POST must be preserved");
    assert.equal(env1.calls[0].init.credentials, "include", "Pass-30 #1: Inherited credentials member must be preserved");
    assert.equal(env1.calls[0].init.body, "payload-once", "Pass-30 #1: Non-enumerable body member must be preserved");
  }

  // (#2 & #7) XHR Blob preserves final MIME type including parameters, defaults missing Content-Type to text/xml,
  //           and binary responseType ("arraybuffer" / "blob") skips TextDecoder completely!
  {
    let decodeCalls = 0;
    class TrackingTextDecoder extends TextDecoder {
      decode(...a) { decodeCalls += 1; return super.decode(...a); }
    }
    const envBin = mkEnv30({
      textDecoderCtor: TrackingTextDecoder,
      fetchImpl: async (u) => {
        if (String(u).includes("/api/blob-params")) {
          return new Response(new Uint8Array([1, 2, 3]), { status: 200, headers: { "content-type": "text/plain; charset=utf-8" } });
        }
        if (String(u).includes("/api/blob-no-ct")) {
          const r = new Response(new Uint8Array([4, 5, 6]), { status: 200 });
          r.headers.delete("content-type");
          return r;
        }
        return new Response(new Uint8Array([7, 8, 9, 10]), { status: 200, headers: { "content-type": "application/octet-stream" } });
      },
    });
    const runBinXhr = (url, rt) => new Promise((res, rej) => {
      const x = new envBin.ctx.XMLHttpRequest();
      x.responseType = rt;
      x.addEventListener("loadend", () => res(x));
      x.addEventListener("error", () => rej(new Error("xhr error")));
      x.open("GET", url);
      x.send();
    });
    const xBlobParams = await runBinXhr("/api/blob-params", "blob");
    assert.equal(xBlobParams.response.type, "text/plain;charset=utf-8", `Pass-30 #2: Blob.type MUST preserve MIME parameters (got ${xBlobParams.response.type})`);
    const xBlobNoCt = await runBinXhr("/api/blob-no-ct", "blob");
    assert.equal(xBlobNoCt.response.type, "text/xml", `Pass-30 #2: Blob.type MUST default to text/xml when Content-Type is missing (got ${xBlobNoCt.response.type})`);
    const xAb = await runBinXhr("/api/raw-ab", "arraybuffer");
    assert.equal(xAb.response.byteLength, 4);
    assert.equal(decodeCalls, 0, `Pass-30 #7: Binary arraybuffer/blob downloads MUST NOT invoke TextDecoder (got ${decodeCalls} calls)`);
  }

  // (#5) Reentrant xhr.open() inside Fetch signal abort listener stops stale abort processing from clobbering the replacement!
  {
    let releaseFirst;
    let firstAborted = false;
    const envReent = mkEnv30({
      fetchImpl: (u, init) => {
        if (String(u).includes("/api/first-reent")) {
          return new Promise((_res, rej) => {
            init.signal.addEventListener("abort", () => {
              firstAborted = true;
              envReent.reopenFn();
              rej(new DOMException("Aborted", "AbortError"));
            });
            releaseFirst = () => rej(new Error("timeout"));
          });
        }
        return Promise.resolve(new Response("replacement-ok", { status: 200 }));
      },
    });
    const xR = new envReent.ctx.XMLHttpRequest();
    const firstEnteredP = new Promise((r) => {
      const origF = envReent.ctx.fetch;
      void origF;
      setTimeout(r, 40);
    });
    envReent.reopenFn = () => {
      xR.open("GET", "/api/second-reent");
    };
    xR.open("GET", "/api/first-reent");
    xR.send();
    await firstEnteredP;
    xR.abort();
    assert.equal(firstAborted, true, "Pass-30 #5: Abort listener must have fired synchronously");
    assert.equal(xR.readyState, 1, `Pass-30 #5: Reentrant open() inside abort MUST keep readyState=1 (got ${xR.readyState})`);
    const doneSecond = new Promise((r) => xR.addEventListener("loadend", r));
    xR.send();
    await doneSecond;
    assert.equal(xR.status, 200);
    assert.equal(xR.responseText, "replacement-ok", "Pass-30 #5: Replacement request opened inside abort listener MUST complete cleanly");
    if (releaseFirst) releaseFirst();
  }

  // (#6) overrideMimeType("text/plain") without charset preserves response windows-1252 charset (0xE9 -> "é")!
  {
    const envCs = mkEnv30({
      fetchImpl: async () => new Response(new Uint8Array([0xE9]), { status: 200, headers: { "content-type": "text/html; charset=windows-1252" } }),
    });
    const xCs = new envCs.ctx.XMLHttpRequest();
    const doneCs = new Promise((r) => xCs.addEventListener("loadend", r));
    xCs.open("GET", "/api/win1252");
    xCs.overrideMimeType("text/plain");
    xCs.send();
    await doneCs;
    assert.equal(xCs.responseText, "é", `Pass-30 #6: overrideMimeType without charset MUST preserve response windows-1252 charset (got ${JSON.stringify(xCs.responseText)})`);
  }

  // (#8 & Pass-36 #4) Calling xhr.abort() inside upload progress emits upload abort+loadend (NOT upload load success) and suppresses stale download events!
  {
    const envUpAb = mkEnv30({
      fetchImpl: async () => new Response("never-delivered", { status: 200 }),
    });
    const xUa = new envUpAb.ctx.XMLHttpRequest();
    const upTrace = [];
    const dlTrace = [];
    xUa.upload.addEventListener("loadstart", () => upTrace.push("up:loadstart"));
    xUa.upload.addEventListener("progress", () => { upTrace.push("up:progress"); xUa.abort(); });
    xUa.upload.addEventListener("abort", () => upTrace.push("up:abort"));
    xUa.upload.addEventListener("load", () => upTrace.push("up:load"));
    xUa.upload.addEventListener("loadend", () => upTrace.push("up:loadend"));
    xUa.addEventListener("load", () => dlTrace.push("dl:load"));
    xUa.addEventListener("abort", () => dlTrace.push("dl:abort"));
    const doneUa = new Promise((r) => xUa.upload.addEventListener("loadend", r));
    xUa.open("POST", "/api/up-progress-abort");
    xUa.send("hello");
    await doneUa;
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(
      upTrace,
      ["up:loadstart", "up:progress", "up:abort", "up:loadend"],
      `Pass-36 #4: Aborting inside upload progress MUST emit upload abort+loadend and MUST NOT emit upload load afterward (got ${JSON.stringify(upTrace)})`
    );
    assert.equal(dlTrace.includes("dl:load"), false, `Pass-30 #8: Stale download load MUST NOT fire after abort (got ${JSON.stringify(dlTrace)})`);
    assert.equal(dlTrace.includes("dl:abort"), true, "Pass-30 #8: XHR abort event should fire");
  }

  // (#9) Clean Firefox RFP browser recovers canvas exemption after DevTools/CDP closes & cache expires without reload!
  {
    let cdpActive = true;
    let fakeNow = 1000;
    const envRfp = mkEnv30({
      mode: "strict",
      canvasMode: "rfp-noise",
      cdpTrippedFn: () => cdpActive,
      nowFn: () => fakeNow,
    });
    const v1 = await envRfp.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.equal(v1.blocked, true, "Pass-30 #9: While CDP is open, strict verification MUST block");
    assert.equal(v1.reasons.includes("CDP_RUNTIME_ENABLE"), true);
    assert.equal(v1.reasons.includes("CANVAS2D_NON_DETERMINISTIC"), true, "Pass-30 #9: Canvas exemption MUST stay off while CDP is active");
    // Now DevTools closes and 15s CDP evidence window expires (NO reload!):
    cdpActive = false;
    fakeNow = 20000;
    const v2 = await envRfp.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.equal(v2.blocked, false, `Pass-30 #9: Clean Firefox RFP MUST recover after CDP expires without reload (got ${JSON.stringify(v2.reasons)})`);
    assert.equal(v2.reasons.includes("CANVAS2D_NON_DETERMINISTIC"), false);
  }

  // (#11 & #13) POSIX supervisor terminates stripped-env surviving child after wrapper exit,
  //             and preserves ETIMEDOUT when deadline fires while cleanup is already running!
  if (process.platform !== "win32") {
    const tmpSup = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p30_sup_"));
    const childPidFile = pathMod.join(tmpSup, "stripped.pid");
    try {
      // (#11) Wrapper spawns child in SAME process group with env: {} (NO VB_BENCH_CASE_TAG!) and exits 0 immediately!
      const stripScript = `
        const { spawn } = require("node:child_process");
        const fs = require("node:fs");
        const ch = spawn(process.execPath, ["-e", "process.on('SIGTERM', () => {}); setTimeout(() => process.exit(0), 15000);"], { env: {}, stdio: "ignore" });
        ch.unref();
        fs.writeFileSync(${JSON.stringify(childPidFile)}, String(ch.pid), "utf8");
        process.exit(0);
      `;
      await t.test("60.1 (#11 & #13) POSIX supervisor stripped-env descendant reaping & timeout race", async (st) => {
      const hasContainment30 = process.platform !== "linux" || (() => { try { require("../benchmarks/run_live_benchmark.js").assertLinuxContainmentReady(); return true; } catch { return false; } })();
      if (!hasContainment30) {
        st.skip("delegated Linux cgroup v2 containment unavailable");
        return;
      }
      const resStrip = await spawnWithProcessGroupTimeout(process.execPath, ["-e", stripScript], { timeout: 5000 });
      assert.equal(resStrip.error, null, `Pass-30 #11: Supervisor cleanup of stripped-env child should succeed cleanly (got ${resStrip.error && resStrip.error.message})`);
      const chPid = Number(fsMod.readFileSync(childPidFile, "utf8").trim());
      assert.ok(Number.isInteger(chPid) && chPid > 0);
      const isRunningNonZombie30 = (pid) => {
        if (process.platform === "linux") {
          try {
            const stat = fsMod.readFileSync(`/proc/${pid}/stat`, "utf8");
            const rp = stat.lastIndexOf(")");
            const st = rp >= 0 ? stat.slice(rp + 2).trim().charAt(0) : "";
            return Boolean(st && st !== "Z" && st !== "X");
          } catch (err) {
            if (err && err.code === "ENOENT") return false;
          }
        } else {
          const ps = cpMod.spawnSync("ps", ["-o", "state=", "-p", String(pid)], { encoding: "utf8" });
          if (!ps.error && ps.status === 0) {
            const st = (ps.stdout || "").trim();
            return Boolean(st && !st.startsWith("Z"));
          }
        }
        try { process.kill(pid, 0); return true; } catch { return false; }
      };
      assert.equal(isRunningNonZombie30(chPid), false, `Pass-30 #11: Stripped-env surviving child (pid=${chPid}) MUST be killed (non-zombie) by POSIX supervisor cleanup`);

      // (#13) Synchronize on descendant SIGTERM readiness & cleanup entry before deadline fires!
      const raceReadyFile = pathMod.join(tmpSup, "race_ready.txt");
      const raceTermFile = pathMod.join(tmpSup, "race_term.txt");
      const raceDescScript = `
        const fs = require("node:fs");
        process.on("SIGTERM", () => {
          fs.writeFileSync(${JSON.stringify(raceTermFile)}, "TERM_RECEIVED", "utf8");
          setTimeout(() => process.exit(0), 1500);
        });
        fs.writeFileSync(${JSON.stringify(raceReadyFile)}, String(process.pid), "utf8");
        setInterval(() => {}, 1000);
      `;
      const raceScript = `
        const { spawn } = require("node:child_process");
        const fs = require("node:fs");
        const ch = spawn(process.execPath, ["-e", ${JSON.stringify(raceDescScript)}], { env: {}, stdio: "ignore" });
        ch.unref();
        const t = setInterval(() => {
          if (fs.existsSync(${JSON.stringify(raceReadyFile)})) {
            clearInterval(t);
            process.exit(0);
          }
        }, 10);
      `;
      const resRace = await spawnWithProcessGroupTimeout(process.execPath, ["-e", raceScript], { timeout: 450 });
      assert.equal(
        fsMod.existsSync(raceReadyFile),
        true,
        "Pass-32 #8: Descendant MUST become ready and install SIGTERM handler before timeout"
      );
      assert.equal(
        fsMod.existsSync(raceTermFile) && fsMod.readFileSync(raceTermFile, "utf8") === "TERM_RECEIVED",
        true,
        "Pass-32 #8: Cleanup MUST start and deliver SIGTERM to descendant before deadline expires"
      );
      assert.ok(
        resRace.error && /ETIMEDOUT/.test(resRace.error.message),
        `Pass-30 #13: Deadline firing while group cleanup is already running MUST settle with ETIMEDOUT (got status=${resRace.status}, error=${resRace.error && resRace.error.message})`
      );
      const raceDescPid = Number(fsMod.readFileSync(raceReadyFile, "utf8").trim());
      assert.equal(isRunningNonZombie30(raceDescPid), false, "Pass-32 #8: Timed-out cleanup descendant MUST be reaped");
      });
    } finally {
      fsMod.rmSync(tmpSup, { recursive: true, force: true });
    }
  }

  // (#12) puppeteer-extra resolves peer puppeteer-core from puppeteer-extra's own node_modules!
  {
    const tmpPup = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p30_pup_"));
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p30_pup_out_"));
    const prevNp = process.env.NODE_PATH;
    try {
      const peDir = pathMod.join(tmpPup, "puppeteer-extra");
      const peerDir = pathMod.join(peDir, "node_modules", "puppeteer-core");
      fsMod.mkdirSync(peerDir, { recursive: true });
      const launchMarker = pathMod.join(tmpPup, "reached_launch.txt");
      fsMod.writeFileSync(pathMod.join(peDir, "package.json"), JSON.stringify({ name: "puppeteer-extra", main: "./index.js" }));
      fsMod.writeFileSync(
        pathMod.join(peDir, "index.js"),
        `const fs = require("node:fs"); module.exports = { use() {}, launch() { fs.writeFileSync(${JSON.stringify(launchMarker)}, "REACHED_PUP_LAUNCH", "utf8"); throw new Error("REACHED_PUP_LAUNCH"); } };\n`
      );
      fsMod.writeFileSync(pathMod.join(peerDir, "package.json"), JSON.stringify({ name: "puppeteer-core", main: "./index.js" }));
      fsMod.writeFileSync(pathMod.join(peerDir, "index.js"), "module.exports = { launch() {} };\n");
      const stDir = pathMod.join(tmpPup, "puppeteer-extra-plugin-stealth");
      fsMod.mkdirSync(stDir, { recursive: true });
      fsMod.writeFileSync(pathMod.join(stDir, "package.json"), JSON.stringify({ name: "puppeteer-extra-plugin-stealth", main: "./index.js" }));
      fsMod.writeFileSync(pathMod.join(stDir, "index.js"), "module.exports = () => ({});\n");
      process.env.NODE_PATH = tmpPup;
      const snippet = `${CJS_REQUIRE_HELPER}\nconst p = requireRequestedPkg("puppeteer-extra");\nrequireAnyPeerOfPkg("puppeteer-extra", ["puppeteer", "puppeteer-core"]);\nconst S = requireRequestedPkg("puppeteer-extra-plugin-stealth");\np.use(S());\np.launch();\n`;
      const rPup = await runNodeBrowserCase(tmpOut, "pup_nested_peer", "Tier 3", "Puppeteer Nested Peer", snippet, { timeout: 5000 });
      assert.equal(rPup.status, "ERROR", `Pass-30 #12: Nested puppeteer-core under puppeteer-extra MUST NOT skip (got ${JSON.stringify(rPup)})`);
      assert.equal(
        fsMod.existsSync(launchMarker) ? fsMod.readFileSync(launchMarker, "utf8") : "",
        "REACHED_PUP_LAUNCH",
        "Pass-31 #1: Nested puppeteer-core peer resolution MUST reach puppeteer-extra.launch()"
      );
    } finally {
      if (prevNp === undefined) delete process.env.NODE_PATH; else process.env.NODE_PATH = prevNp;
      fsMod.rmSync(tmpPup, { recursive: true, force: true });
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }

  // (#14) formatBenchResult validates stage1.reasons, stage2.reasons, and stage2.clickReasons on EVERY OK path!
  {
    const badObjS1 = formatBenchResult({ stage1: { blocked: true, apiPassiveStatus: 403, reasons: { bad: 1 } }, stage2: { combinedBlocked: true, apiActiveStatus: 403, clickReasons: [] } }, "l1", "cat", "n");
    assert.equal(badObjS1.status, "ERROR", "Pass-30 #14: Non-array stage1.reasons MUST return ERROR");
    const badPageLoad = formatBenchResult({ stage1: { wcStatus: "blocked_http_403", blocked: true, reasons: { bad: 1 } }, stage2: null }, "l2", "cat", "n");
    assert.equal(badPageLoad.status, "ERROR", "Pass-30 #14: Non-array stage1.reasons on page-load denial MUST return ERROR");
    const badS2 = formatBenchResult({ stage1: { blocked: false, apiPassiveStatus: 200, reasons: [] }, stage2: { combinedBlocked: false, apiActiveStatus: 200, reasons: "nope" } }, "l3", "cat", "n");
    assert.equal(badS2.status, "ERROR", "Pass-30 #14: Non-array stage2.reasons MUST return ERROR");
    const okUndef = formatBenchResult({ stage1: { blocked: false, apiPassiveStatus: 200 }, stage2: { combinedBlocked: false, apiActiveStatus: 200 } }, "l4", "cat", "n");
    assert.equal(okUndef.status, "OK", "Pass-30 #14: Absent optional reason lists MUST stay accepted");
    const okArr = formatBenchResult({ stage1: { blocked: true, apiPassiveStatus: 403, reasons: ["WEBDRIVER_FLAG"] }, stage2: { combinedBlocked: true, apiActiveStatus: 403, reasons: [], clickReasons: ["CDP"] } }, "l5", "cat", "n");
    assert.equal(okArr.status, "OK", "Pass-30 #14: Valid array reason lists MUST stay accepted");
  }

  // (#15) Missing startKey on macOS MUST NOT be treated as proof of ownership or signaled!
  {
    const macChild = { pid: 717171, exitCode: 0, signalCode: null, kill() {} };
    registerProcessGroupChild(macChild, {
      tag: null,
      rootStartKey: "Mon Dec  2 21:00:00 2026",
      trackedPids: [[717200, { pgid: 717200, startKey: "" }]],
    });
    const macSignals = [];
    const macTable = new Map([
      [1, { pid: 1, ppid: 0, pgid: 1, state: "S", startKey: "Mon Dec  2 20:00:00 2026" }],
      [717200, { pid: 717200, ppid: 1, pgid: 717200, state: "S", startKey: "" }],
    ]);
    signalProcessGroup(macChild, "SIGKILL", {
      platform: "darwin",
      procTableScanner: () => macTable,
      killFn: (t, s) => { macSignals.push([t, s]); },
    });
    assert.equal(macSignals.length, 0, `Pass-30 #15: Tracked PID with missing startKey MUST NOT be signaled (got ${JSON.stringify(macSignals)})`);
    const esrchKill = () => { const e = new Error("ESRCH"); e.code = "ESRCH"; throw e; };
    assert.equal(isProcessGroupAlive(macChild, "darwin", { killFn: esrchKill, procTableScanner: () => macTable }), false);
  }

  // (#16) Windows Job Object launcher uses creation-time PROC_THREAD_ATTRIBUTE_JOB_LIST with fallback & zero-active-process verification!
  {
    const ps = buildWinJobLauncherScript();
    assert.ok(ps.includes("0x0002000D"), "Pass-30 #16: Launcher must pass PROC_THREAD_ATTRIBUTE_JOB_LIST (0x0002000D)");
    assert.ok(ps.includes("STARTUPINFOEX") && ps.includes("InitializeProcThreadAttributeList") && ps.includes("UpdateProcThreadAttribute") && ps.includes("DeleteProcThreadAttributeList"), "Pass-30 #16: Launcher must configure STARTUPINFOEX attribute list");
    assert.ok(ps.includes("0x08080000u"), "Pass-30 #16: Launcher must pass EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW");
    assert.ok(!ps.includes("AssignProcessToJobObject") && ps.includes("acct.ActiveProcesses == 0"), "Pass-30 #16 / Pass-36 #13: Launcher must require creation-time assignment and verify ActiveProcesses==0");
  }
});
