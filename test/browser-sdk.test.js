"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const path = require("node:path");

const {
  buildBrowserGateScript,
} = require("../src/index.js");

const { CHROME_UA } = require("./helpers.js");

test("43. Pass-12 Audit Regressions: XHR overflow isolation, overrideMimeType forwarding, active abort+reopen lifecycle, !allowRetry monitor GET fallback, clean failure metadata, monitor deadline timeout, and benchmark resolver", async () => {
  const vmMod = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const cpMod = require("node:child_process");
  const { isExecutableFile, whichBin, ESM_IMPORT_HELPER } = require("../benchmarks/run_live_benchmark.js");

  const allSends = [];
  const makeP12Vm = ({ mode = "strict", WeakMapCtor = WeakMap, fetchFn }) => {
    const sends = [];
    class P12Xhr {
      constructor() {
        this._l = {};
        this._reqHeaders = {};
        this._mimes = [];
        this._rs = 0;
        this.status = 0;
        this.statusText = "OK";
        this.responseURL = "https://stale.example/old";
        this.responseType = "";
        this.withCredentials = false;
        this.timeout = 0;
        this._ct = "";
        this._hdrs = {};
        this.upload = { addEventListener() {}, dispatchEvent() {} };
      }
      get readyState() { return this._rs; }
      set readyState(v) { this._rs = v; }
      addEventListener(ev, fn) { (this._l[ev] ||= []).push(fn); }
      removeEventListener(ev, fn) { if (this._l[ev]) this._l[ev] = this._l[ev].filter((f) => f !== fn); }
      dispatchEvent(ev) { for (const fn of (this._l[ev.type] || []).slice()) fn.call(this, ev); }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader(k, v) { this._reqHeaders[String(k).toLowerCase()] = String(v); }
      overrideMimeType(m) { this._mimes.push(String(m)); }
      send(body) {
        const rec = { x: this, m: this._m, u: this._u, timeout: this.timeout, body, h: { ...this._reqHeaders } };
        sends.push(rec);
        allSends.push(rec);
        this.readyState = 2;
      }
      abort() { this.readyState = 0; }
      getAllResponseHeaders() { return this._ct ? `content-type: ${this._ct}\r\n` : ""; }
      getResponseHeader(n) { const k = String(n).toLowerCase(); return this._hdrs[k] !== undefined ? this._hdrs[k] : (k === "content-type" ? (this._ct || null) : null); }
    }
    const ctx = vmMod.createContext({
      WeakMap: WeakMapCtor, TextEncoder, TextDecoder, Headers, URL, AbortController,
      console: { debug() {}, log() {}, warn() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: P12Xhr,
      fetch: (u, init) => {
        if (!String(u).includes("/__veilbreak/ticket")) {
          const h = {};
          if (init && init.headers) init.headers.forEach((v, k) => { h[k.toLowerCase()] = v; });
          const rec = { x: null, m: init && init.method, u: String(u), body: init && init.body, h, signal: init && init.signal, mode: init && init.mode };
          sends.push(rec);
          allSends.push(rec);
        }
        return fetchFn(u, init);
      },
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    ctx.window = ctx;
    vmMod.runInContext(buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), ctx);
    ctx._sends = sends;
    return ctx;
  };
  const P12Xhr = { sends: allSends };

  // #1: 513th WeakMap-fallback overflow scopes XHR_FAIL_SYM to xOverflow only; existing queued XHRs still succeed & new opens recover once a slot frees
  {
    class NoWm {}
    P12Xhr.sends.length = 0;
    const resolvers = [];
    let apiResolve0 = null;
    const vm1 = makeP12Vm({
      mode: "strict",
      WeakMapCtor: NoWm,
      fetchFn: (u) => {
        if (String(u).includes("/__veilbreak/ticket")) return new Promise((r) => resolvers.push(() => r(new Response('{"ticket":"t","challenge":"c","difficulty":0}', { status: 200 }))));
        return new Promise((r) => { apiResolve0 = () => r(new Response("ok", { status: 200 })); });
      },
    });
    const xOverflow = new vm1.XMLHttpRequest();
    xOverflow.open("GET", "/pub-idle-evictable");
    const fillers = [];
    for (let i = 0; i < 512; i++) {
      const xf = new vm1.XMLHttpRequest();
      xf.open("POST", `/api/fill-${i}`);
      xf.send("1");
      fillers.push(xf);
    }
    const ovEvs = [];
    xOverflow.addEventListener("error", () => ovEvs.push("error"));
    xOverflow.addEventListener("loadend", () => ovEvs.push("loadend"));
    assert.throws(() => xOverflow.open("GET", "/pub-overflow"), /XHR metadata storage full/, "#1: 513th active overflow reopen MUST throw");
    xOverflow.send();
    assert.deepEqual(ovEvs, ["error", "loadend"], "#1: 513th overflowed XHR send() MUST fail cleanly via XHR_FAIL_SYM without bypassing");
    assert.equal(P12Xhr.sends.filter((s) => String(s.u).includes("/pub-")).length, 0, "#1: failed overflowed XHR MUST NOT leak to native send()");

    // Existing queued XHR still sends cleanly & frees a slot on loadend, after which new XHR open/send works (never permanently wedged globally!)
    resolvers[0]();
    await new Promise((r) => setTimeout(r, 20));
    const inner0 = P12Xhr.sends.find((s) => String(s.u).endsWith("/api/fill-0"));
    assert.ok(inner0, "#1: existing queued XHR MUST NOT be broken by sibling XHR overflow");
    apiResolve0();
    await new Promise((r) => setTimeout(r, 15));

    const xAfter = new vm1.XMLHttpRequest();
    xAfter.open("GET", "/pub-after-reclaim");
    xAfter.send();
    assert.equal(P12Xhr.sends.filter((s) => s.u === "/pub-after-reclaim").length, 1, "#1: tab XHRs MUST NOT be permanently wedged after one XHR overflows");
  }

  // #2, #4, #6, #7: overrideMimeType on active XHR decodes response with overridden charset, active abort lifecycle (4->abort->loadend->0) & abort-listener reopen, + clean responseURL/statusText
  {
    let releaseTk = null;
    let releaseApi = null;
    P12Xhr.sends.length = 0;
    const vm2 = makeP12Vm({
      mode: "strict",
      fetchFn: (u) => {
        if (!String(u).includes("/__veilbreak/ticket")) {
          return new Promise((r) => { releaseApi = (resp) => r(resp); });
        }
        return new Promise((r) => {
          if (releaseTk === "fail") { r(new Response("{}", { status: 503 })); return; }
          releaseTk = () => r(new Response('{"ticket":"t2","challenge":"c2","difficulty":0}', { status: 200 }));
        });
      },
    });
    const xmMime = new vm2.XMLHttpRequest();
    xmMime.open("POST", "/api/p12-mime-active");
    xmMime.send("hi");
    releaseTk();
    await new Promise((r) => setTimeout(r, 20));
    xmMime.overrideMimeType("text/plain; charset=iso-8859-1");
    releaseApi(new Response(new Uint8Array([0xe9]), { status: 200, headers: { "content-type": "application/octet-stream" } }));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(xmMime.responseText, "é", "#2: overrideMimeType on active XHR MUST apply charset to response decoding");

    const xm = new vm2.XMLHttpRequest();
    xm.open("POST", "/api/p12-mime-abort");
    xm.send("hi");
    releaseTk();
    await new Promise((r) => setTimeout(r, 20));
    const evSeq = [];
    xm.addEventListener("readystatechange", () => evSeq.push(`rs:${xm.readyState}`));
    xm.addEventListener("abort", () => evSeq.push("abort"));
    xm.addEventListener("loadend", () => evSeq.push("loadend"));
    xm.abort();
    assert.deepEqual(evSeq, ["rs:4", "abort", "loadend"], "#4: active protected abort() MUST fire readystatechange(4) -> abort -> loadend");
    assert.equal(xm.readyState, 0, "#4: active protected abort() MUST finish at UNSENT (0)");

    // #7: reopening inside abort listener cancels stale loadend and leaves readyState === 1
    const xr = new vm2.XMLHttpRequest();
    const xrEvs = [];
    xr.open("POST", "/api/p12-reopen");
    xr.send("body");
    releaseTk();
    await new Promise((r) => setTimeout(r, 20));
    xr.addEventListener("abort", () => { xrEvs.push("abort"); xr.open("GET", "/pub-next"); });
    xr.addEventListener("loadend", () => xrEvs.push("loadend"));
    xr.abort();
    assert.deepEqual(xrEvs, ["abort"], "#7: reopening inside abort listener MUST suppress stale loadend");
    assert.equal(xr.readyState, 1, "#7: reopened XHR inside abort listener MUST remain at OPENED (1)");

    // #6: clean failure clears stale responseURL and statusText
    releaseTk = "fail";
    const xf = new vm2.XMLHttpRequest();
    xf.open("POST", "/api/p12-fail");
    xf.send("x");
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(xf.responseURL, "", "#6: failXhrCleanly MUST clear responseURL");
    assert.equal(xf.statusText, "", "#6: failXhrCleanly MUST clear statusText");
  }

  // #5 & #8: !allowRetry monitor redirect fallback uses inner dispatch (never resends outer POST), and monitorSendFallback honors deadlineAt
  {
    let fetchStep = 0;
    P12Xhr.sends.length = 0;
    const vmMon = makeP12Vm({
      mode: "monitor",
      fetchFn: async (u) => {
        if (!String(u).includes("/__veilbreak/ticket")) {
          if (String(u).includes("/api/p12-redir")) {
            return {
              ok: false, status: 403, redirected: true, url: "https://app.example/api/p12-final",
              headers: new Headers({ "content-type": "application/json", "x-vb-redirect-get": "1" }),
              clone() { return this; },
              text: async () => '{"error":"VEILBREAK_DENIED"}',
              json: async () => ({ error: "VEILBREAK_DENIED" }),
            };
          }
          return new Response("ok", { status: 200 });
        }
        fetchStep++;
        if (fetchStep === 1) return new Response('{"ticket":"tm-1","challenge":"cm-1","difficulty":0}', { status: 200 });
        if (fetchStep === 2) throw new Error("ticket_down");
        await new Promise((r) => setTimeout(r, 45));
        throw new Error("slow_ticket_down");
      },
    });
    const xRedir = new vmMon.XMLHttpRequest();
    xRedir.open("POST", "/api/p12-redir");
    xRedir.send("orig-post-body");
    await new Promise((r) => setTimeout(r, 40));
    const afterRedir = vmMon._sends.slice(1);
    assert.ok(afterRedir.length >= 1, "#5: monitor redirect fallback MUST dispatch final request");
    assert.equal(afterRedir[0].m, "GET", "#5: redirect fallback MUST preserve redirected GET method");
    assert.ok(String(afterRedir[0].u).includes("/api/p12-final"), "#5: redirect fallback MUST target redirected URL, never resend outer POST");
    assert.equal(afterRedir.filter((s) => s.m === "POST").length, 0, "#5: outer POST MUST NOT be resent on !allowRetry monitor fallback");

    vmMon._sends.length = 0;
    const xTimeout = new vmMon.XMLHttpRequest();
    xTimeout.timeout = 20;
    const toEvs = [];
    xTimeout.addEventListener("timeout", () => toEvs.push("timeout"));
    xTimeout.addEventListener("loadend", () => toEvs.push("loadend"));
    xTimeout.open("POST", "/api/p12-deadline");
    xTimeout.send("x");
    await new Promise((r) => setTimeout(r, 65));
    assert.deepEqual(toEvs, ["timeout", "loadend"], "#8: timeout + late ticket rejection MUST fire timeout + loadend strictly ONCE");
    assert.equal(vmMon._sends.length, 0, "#8: expired XHR MUST NOT call native send");

    // #8b: monitorSendFallback enforces remaining deadline AND aborts cleanly when deadlineAt already elapsed before timer fires
    let nowMs = 1000;
    let clockAdvance = 0;
    const clkSends = [];
    const vmMonClock = vmMod.createContext({
      WeakMap, TextEncoder, TextDecoder, Headers, URL, AbortController,
      console: { debug() {}, log() {}, warn() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: null,
      fetch: async (u, init) => {
        if (String(u).includes("/__veilbreak/ticket")) { nowMs += clockAdvance; throw new Error("fast_fail"); }
        clkSends.push({ u: String(u), b: init && init.body, signal: init && init.signal });
        return new Promise((_r, rej) => { if (init && init.signal) init.signal.addEventListener("abort", () => rej(new Error("aborted"))); });
      },
      performance: { now: () => nowMs, getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    vmMonClock.window = vmMonClock;
    class ClockXhr {
      constructor() { this._l = {}; this._rs = 0; this.status = 0; this.timeout = 0; }
      addEventListener(ev, fn) { (this._l[ev] ||= []).push(fn); }
      dispatchEvent(ev) { for (const fn of (this._l[ev.type] || []).slice()) fn.call(this, ev); }
      open(m, u) { this._m = m; this._u = u; this._rs = 1; }
      setRequestHeader() {}
      send(b) { clkSends.push({ u: this._u, timeout: this.timeout, b }); this._rs = 2; }
      abort() { this._rs = 0; }
    }
    vmMonClock.XMLHttpRequest = ClockXhr;
    vmMod.runInContext(buildBrowserGateScript({ defaultMode: "monitor", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), vmMonClock);

    clockAdvance = 35;
    const xClamp = new vmMonClock.XMLHttpRequest();
    xClamp.timeout = 100;
    const clampEvs = [];
    xClamp.addEventListener("timeout", () => clampEvs.push("timeout"));
    xClamp.open("POST", "/api/p12-clamp");
    xClamp.send("ok");
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(clkSends.length, 1, "#8: non-expired monitor fallback MUST dispatch with remaining budget");
    assert.equal(clampEvs.length, 0, "#8: non-expired monitor fallback MUST NOT have timed out yet");
    xClamp.abort();

    clkSends.length = 0;
    clockAdvance = 120;
    const xExp = new vmMonClock.XMLHttpRequest();
    xExp.timeout = 100;
    const expEvs = [];
    xExp.addEventListener("timeout", () => expEvs.push("timeout"));
    xExp.addEventListener("loadend", () => expEvs.push("loadend"));
    xExp.open("POST", "/api/p12-exp-clock");
    xExp.send("ok");
    await new Promise((r) => setTimeout(r, 15));
    assert.deepEqual(expEvs, ["timeout", "loadend"], "#8: monitorSendFallback MUST emit timeout+loadend immediately when remMs <= 0");
    assert.equal(clkSends.length, 0, "#8: monitorSendFallback with remMs <= 0 MUST NOT send");
  }

  // #9, #10, #11: benchmark pure-fs whichBin executable filtering and ESM_IMPORT_HELPER NODE_PATH resolution
  {
    const tmp = fsMod.mkdtempSync(path.join(osMod.tmpdir(), "vb-p12-bench-"));
    try {
      if (process.platform !== "win32") {
        const nonExec = path.join(tmp, "dummy-tool");
        const execBin = path.join(tmp, "real-tool");
        fsMod.writeFileSync(nonExec, "#!/bin/sh\nexit 0\n");
        fsMod.chmodSync(nonExec, 0o644);
        fsMod.writeFileSync(execBin, "#!/bin/sh\nexit 0\n");
        fsMod.chmodSync(execBin, 0o755);
        const prevPath = process.env.PATH;
        process.env.PATH = tmp;
        try {
          assert.equal(isExecutableFile(nonExec), false, "#10: non-executable file MUST NOT pass isExecutableFile");
          assert.equal(isExecutableFile(execBin), true, "#10: executable file MUST pass isExecutableFile");
          assert.equal(whichBin(["dummy-tool"]), null, "#10: non-executable PATH entry MUST NOT resolve");
          assert.equal(whichBin(["real-tool"]), execBin, "#10: pure-fs whichBin MUST resolve executable without spawning which");
        } finally {
          if (prevPath === undefined) delete process.env.PATH;
          else process.env.PATH = prevPath;
        }
      }

      const extRoot = path.join(tmp, "external_pkg_root");
      const nmDir = path.join(extRoot, "fake-p12-esm");
      fsMod.mkdirSync(nmDir, { recursive: true });
      fsMod.writeFileSync(path.join(nmDir, "package.json"), JSON.stringify({ name: "fake-p12-esm", type: "module", main: "./index.mjs" }));
      fsMod.writeFileSync(path.join(nmDir, "index.mjs"), "export const ok = 42;\n");
      const scriptFile = path.join(tmp, "probe.cjs");
      fsMod.writeFileSync(
        scriptFile,
        `(async () => {\n${ESM_IMPORT_HELPER}\nconst mod = await importConfiguredPkg("fake-p12-esm");\nconsole.log(JSON.stringify({ ok: mod.ok }));\n})().catch((e) => { console.error(e); process.exit(1); });\n`
      );
      const envNoPath = { ...process.env };
      delete envNoPath.NODE_PATH;
      const runWithout = cpMod.spawnSync(process.execPath, [scriptFile], {
        env: envNoPath,
        encoding: "utf8",
      });
      assert.notEqual(runWithout.status, 0, "#11: Fixture outside normal lookup path MUST fail without NODE_PATH");
      const run = cpMod.spawnSync(process.execPath, [scriptFile], {
        env: { ...envNoPath, NODE_PATH: extRoot },
        encoding: "utf8",
      });
      assert.equal(run.status, 0, `#11: ESM_IMPORT_HELPER via NODE_PATH failed: ${run.stderr}`);
      assert.match(run.stdout, /"ok":42/, "#11: ESM_IMPORT_HELPER MUST resolve packages via NODE_PATH");
    } finally {
      fsMod.rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("44. Pass-13 Audit Regressions: XHR mutable body snapshots, upload abort events, persistent overrideMimeType, extension wire methods, non-mutating deadline fallback, responseType readyState guards & JSON VEILBREAK_DENIED check", async () => {
  const vm = require("node:vm");
  const { FormData: NodeFormData, URLSearchParams: NodeURLSearchParams } = globalThis;
  const runXhr13 = ({ mode = "strict", ticketDelayMs = 0, onInnerSend = null, hasProtoRtDesc = true } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"] });
    const innerLog = [];
    const ticketReqs = [];
    class FakeEvTarget {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn, opts) {
        if (typeof fn !== "function") return;
        const arr = this._l.get(t) || [];
        arr.push({ fn, once: Boolean(opts && opts.once) });
        this._l.set(t, arr);
      }
      removeEventListener(t, fn) {
        const arr = this._l.get(t);
        if (!arr) return;
        this._l.set(t, arr.filter((x) => x.fn !== fn));
      }
      dispatchEvent(ev) {
        if (!ev || !ev.type) return true;
        const prop = this["on" + ev.type];
        if (typeof prop === "function") prop.call(this, ev);
        const arr = [...(this._l.get(ev.type) || [])];
        for (const e of arr) {
          if (e.once) this.removeEventListener(ev.type, e.fn);
          e.fn.call(this, ev);
        }
        return true;
      }
    }
    class FakeXhr extends FakeEvTarget {
      constructor() {
        super();
        this.upload = new FakeEvTarget();
        this._rs = 0;
        this._rt = "";
        this._hdrs = [];
        this.status = 0;
        this.statusText = "";
        this.responseURL = "";
        this.responseText = "";
        this.response = "";
        this.responseXML = null;
        this.timeout = 0;
        this.withCredentials = false;
        this.mimes = [];
        if (!hasProtoRtDesc) this.responseType = "";
      }
      get readyState() { return this._rs; }
      open(m, u, asyncFlag = true) {
        const prevRs = this._rs;
        this._method = m;
        this._url = u;
        this._async = asyncFlag !== false;
        this._rs = 1;
        this._hdrs = [];
        if (prevRs !== 1) this.dispatchEvent(new FakeEvt("readystatechange"));
      }
      setRequestHeader(k, v) { this._hdrs.push([k, v]); }
      overrideMimeType(m) { this.mimes.push(m); }
      abort() { this._aborted = true; this._rs = 0; }
      getResponseHeader(n) {
        const nl = String(n).toLowerCase();
        return this._respHdrs ? (this._respHdrs[nl] ?? null) : null;
      }
      getAllResponseHeaders() { return ""; }
      send(body) {
        const idx = innerLog.length;
        const rec = {
          xhr: this,
          method: this._method,
          url: this._url,
          body,
          headers: [...this._hdrs],
          mimes: [...this.mimes],
          timeoutAtSend: this.timeout,
        };
        innerLog.push(rec);
        if (onInnerSend) onInnerSend(this, rec, idx);
      }
    }
    if (hasProtoRtDesc) {
      Object.defineProperty(FakeXhr.prototype, "responseType", {
        get() { return this._rt; },
        set(v) { this._rt = String(v); },
        enumerable: true,
        configurable: true,
      });
    }
    class FakeEvt {
      constructor(t, init = {}) {
        this.type = t;
        this._isTrusted = Boolean(init && init.isTrusted);
        if (init && typeof init === "object") {
          for (const [k, v] of Object.entries(init)) {
            if (k !== "isTrusted") this[k] = v;
          }
        }
      }
      get isTrusted() { return this._isTrusted; }
    }
    class FakeProgEvt extends FakeEvt {
      constructor(t, init = {}) {
        super(t);
        this.lengthComputable = Boolean(init.lengthComputable);
        this.loaded = init.loaded || 0;
        this.total = init.total || 0;
      }
    }
    const timers = new Map();
    let tidSeq = 1;
    const fakeSetTimeout = (fn, ms) => {
      const id = tidSeq++;
      const h = setTimeout(() => { timers.delete(id); fn(); }, Math.max(0, Number(ms) || 0));
      timers.set(id, h);
      return id;
    };
    const fakeClearTimeout = (id) => {
      const h = timers.get(id);
      if (h) { clearTimeout(h); timers.delete(id); }
    };
    const ctx = vm.createContext({
      window: null,
      self: null,
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
      location: { origin: "https://app.example", href: "https://app.example/" },
      innerWidth: 1280, innerHeight: 800,
      getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1", clip: "auto", clipPath: "none" }),
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      XMLHttpRequest: FakeXhr,
      Event: FakeEvt,
      ProgressEvent: FakeProgEvt,
      AbortController,
      DOMException,
      Headers: globalThis.Headers,
      Request: globalThis.Request,
      TextEncoder: globalThis.TextEncoder,
      TextDecoder: globalThis.TextDecoder,
      URL,
      URLSearchParams: NodeURLSearchParams,
      FormData: NodeFormData,
      Blob: globalThis.Blob,
      File: globalThis.File,
      crypto: globalThis.crypto,
      performance: globalThis.performance,
      setTimeout: fakeSetTimeout,
      clearTimeout: fakeClearTimeout,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (u, init) => {
        const urlStr = String(u);
        if (urlStr.includes("/__veilbreak/ticket")) {
          ticketReqs.push(urlStr);
          if (ticketDelayMs > 0) await new Promise((r) => setTimeout(r, ticketDelayMs));
          if (ticketDelayMs < 0) return { ok: false, status: 503, headers: new Headers(), json: async () => ({}) };
          return {
            ok: true,
            status: 200,
            headers: new Headers({ "content-type": "application/json" }),
            json: async () => ({ ticket: `tk-${ticketReqs.length}`, challenge: "00", difficulty: 0 }),
          };
        }
        const headers = [];
        if (init && init.headers) init.headers.forEach((v, k) => {
          const orig = k === "x-vb-attest" ? "X-VB-Attest" : (k === "x-vb-ticket" ? "X-VB-Ticket" : (k === "x-vb-nonce" ? "X-VB-Nonce" : k));
          headers.push([orig, v]);
        });
        const idx = innerLog.length;
        const rec = { xhr: null, method: init && init.method, url: urlStr, body: init && init.body, headers, signal: init && init.signal, mode: init && init.mode };
        innerLog.push(rec);
        if (onInnerSend) return onInnerSend(rec, idx);
        return new Response("ok", { status: 200 });
      },
    });
    ctx.window = ctx;
    ctx.self = ctx;
    vm.runInContext(src, ctx);
    return { ctx, innerLog, ticketReqs };
  };

  // #1: Snapshot ArrayBuffer, TypedArray subview, URLSearchParams, FormData on send(), preserving custom fallback objects
  {
    const env = runXhr13({
      mode: "strict",
      ticketDelayMs: 15,
      onInnerSend() {
        return new Response("ok", { status: 200 });
      },
    });
    const X = env.ctx.XMLHttpRequest;
    const VmUint8 = vm.runInContext("Uint8Array", env.ctx);
    const ab = new VmUint8([1, 2, 3, 4]).buffer;
    const xAb = new X(); xAb.open("POST", "/api/ab"); xAb.send(ab);
    new VmUint8(ab).fill(9);

    const backing = new VmUint8([10, 20, 30, 40, 50]);
    const sub = backing.subarray(1, 4);
    const xView = new X(); xView.open("POST", "/api/view"); xView.send(sub);
    sub.fill(99);

    const usp = new NodeURLSearchParams({ a: "1", b: "2" });
    const xUsp = new X(); xUsp.open("POST", "/api/usp"); xUsp.send(usp);
    usp.set("a", "mutated"); usp.append("c", "3");

    const fd = new NodeFormData(); fd.append("k", "v1");
    const xFd = new X(); xFd.open("POST", "/api/fd"); xFd.send(fd);
    fd.set("k", "mutated"); fd.append("extra", "2");

    for (let i = 0; i < 100 && env.innerLog.length < 4; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(env.innerLog.length, 4);
    assert.deepEqual(Array.from(new VmUint8(env.innerLog[0].body)), [1, 2, 3, 4], "#1: ArrayBuffer snapshot MUST resist synchronous post-send mutation");
    assert.deepEqual(Array.from(env.innerLog[1].body), [20, 30, 40], "#1: TypedArray subview snapshot MUST preserve exact slice");
    assert.equal(env.innerLog[2].body instanceof NodeURLSearchParams, true, "#1: URLSearchParams snapshot MUST stay URLSearchParams");
    assert.equal(env.innerLog[2].body.toString(), "a=1&b=2", "#1: URLSearchParams snapshot MUST resist post-send mutation");
    assert.equal(env.innerLog[3].body instanceof NodeFormData, true, "#1: FormData snapshot MUST stay FormData");
    assert.equal(env.innerLog[3].body.get("k"), "v1", "#1: FormData snapshot MUST resist post-send mutation");
    assert.equal(env.innerLog[3].body.has("extra"), false, "#1: FormData snapshot MUST NOT include post-send appends");

    // Pass-15 #8: String-like plain objects are coerced synchronously on send() before awaiting /ticket,
    // resisting later toString() mutations and throwing synchronously if conversion throws.
    let objVal = "first-val";
    const customObj = { toString() { return objVal; } };
    const envCustom = runXhr13({ mode: "strict", ticketDelayMs: 10 });
    const xc = new envCustom.ctx.XMLHttpRequest();
    xc.open("POST", "/api/custom");
    xc.send(customObj);
    objVal = "mutated-after-send";
    for (let i = 0; i < 100 && envCustom.innerLog.length < 1; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(envCustom.innerLog[0].body, "first-val", "Pass-15 #8: String-like body objects MUST convert synchronously on send()");

    const envThrow = runXhr13({ mode: "strict", ticketDelayMs: 10 });
    const xt = new envThrow.ctx.XMLHttpRequest();
    xt.open("POST", "/api/custom-throw");
    assert.throws(
      () => xt.send({ toString() { throw new Error("sync-body-coerce-boom"); } }),
      /sync-body-coerce-boom/,
      "Pass-15 #8: Throwing toString() on XHR body MUST throw synchronously from send()"
    );
    assert.equal(envThrow.ticketReqs.length, 0, "Pass-15 #8: Failed synchronous body conversion MUST NOT request /ticket");
  }

  // #2: uploadPending dispatches upload abort + loadend on abort(), stopped cleanly by reopen, and skipped once upload completed
  {
    const env = runXhr13({ mode: "strict", ticketDelayMs: 30 });
    const x1 = new env.ctx.XMLHttpRequest();
    const seq1 = [];
    x1.onreadystatechange = () => seq1.push(`xhr:rs:${x1.readyState}`);
    x1.upload.onabort = () => seq1.push("upload:abort");
    x1.upload.onloadend = () => seq1.push("upload:loadend");
    x1.onabort = () => seq1.push("xhr:abort");
    x1.onloadend = () => seq1.push("xhr:loadend");
    x1.open("POST", "/api/up1");
    x1.send("payload");
    x1.abort();
    assert.deepEqual(seq1, ["xhr:rs:1", "xhr:rs:4", "upload:abort", "upload:loadend", "xhr:abort", "xhr:loadend"], "#2: Active protected upload abort MUST emit OPENED (1) then upload abort+loadend before xhr abort+loadend");
    assert.equal(x1.readyState, 0, "#2: Aborted XHR returns to UNSENT");

    const x2 = new env.ctx.XMLHttpRequest();
    const seq2 = [];
    x2.upload.onabort = () => { seq2.push("upload:abort"); x2.open("GET", "/api/reopened"); };
    x2.upload.onloadend = () => seq2.push("upload:loadend");
    x2.onabort = () => seq2.push("xhr:abort");
    x2.onloadend = () => seq2.push("xhr:loadend");
    x2.open("POST", "/api/up2");
    x2.send("payload");
    x2.abort();
    assert.deepEqual(seq2, ["upload:abort"], "#2: open() inside upload.onabort MUST suppress remaining upload.loadend and xhr abort/loadend");
    assert.equal(x2.readyState, 1, "#2: XHR reopened inside upload.onabort stays OPENED");

    let releaseResp3;
    const heldResp3 = new Promise((r) => { releaseResp3 = r; });
    const envDoneUp = runXhr13({
      mode: "strict",
      onInnerSend() {
        return heldResp3;
      },
    });
    const x3 = new envDoneUp.ctx.XMLHttpRequest();
    const seq3 = [];
    let upDoneResolve;
    const upDoneP = new Promise((r) => { upDoneResolve = r; });
    x3.upload.onabort = () => seq3.push("upload:abort");
    x3.upload.onloadend = () => { seq3.push(`upload:loadend:${seq3.length}`); upDoneResolve(); };
    x3.onabort = () => seq3.push("xhr:abort");
    x3.open("POST", "/api/up3");
    x3.send("hello");
    await new Promise((r) => setTimeout(r, 25));
    assert.deepEqual(seq3, [], "#2: Upload MUST NOT complete before Fetch response headers arrive");
    try {
      const slowBody = new ReadableStream({ start() {} });
      releaseResp3(new Response(slowBody, { status: 200 }));
      let upWaitTid = null;
      try {
        await Promise.race([
          upDoneP,
          new Promise((_, rej) => {
            upWaitTid = setTimeout(() => rej(new Error("Pass-38 #4: Timed out waiting for upload.loadend event")), 2000);
          }),
        ]);
      } finally {
        if (upWaitTid !== null) clearTimeout(upWaitTid);
      }
    } finally {
      x3.abort();
    }
    assert.deepEqual(seq3, ["upload:loadend:0", "xhr:abort"], "#2: Once upload completed at response arrival, xhr.abort() MUST NOT fire upload.abort or duplicate upload.loadend");
  }

  // #3 & #4 & #7: overrideMimeType before/across open, case-sensitive extension wire methods, responseType rs=2 forwarding & rs=3/4 errors
  for (const hasProtoRtDesc of [true, false]) {
    let pushChunk = null;
    let closeChunk = null;
    const env = runXhr13({
      mode: "strict",
      hasProtoRtDesc,
      onInnerSend(_rec, idx) {
        if (idx === 0) {
          const rs = new ReadableStream({
            start(c) {
              pushChunk = (bytes) => c.enqueue(bytes);
              closeChunk = () => c.close();
            },
          });
          return new Response(rs, { status: 200, headers: { "content-type": "application/octet-stream" } });
        }
        return new Response(new Uint8Array([0xe9]), { status: 200, headers: { "content-type": "application/octet-stream" } });
      },
    });
    const x = new env.ctx.XMLHttpRequest();
    x.overrideMimeType("text/plain; charset=iso-8859-1");
    let rs2Ran = false;
    let rs3RtThrew = false;
    let rs3MimeThrew = false;
    x.onreadystatechange = () => {
      if (x.readyState === 2) {
        rs2Ran = true;
        x.responseType = "json";
      } else if (x.readyState === 3) {
        try { x.responseType = "text"; } catch (e) { rs3RtThrew = Boolean(e && e.name === "InvalidStateError"); }
        try { x.overrideMimeType("text/html"); } catch (e) { rs3MimeThrew = Boolean(e && e.name === "InvalidStateError"); }
      }
    };
    x.open("Report", "/api/dav");
    x.send("xml");
    for (let i = 0; i < 50 && (env.innerLog.length < 1 || !rs2Ran); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(env.innerLog[0].method, "Report", "#4: Extension method case MUST be preserved on inner wire");
    const attHdr = JSON.parse(env.innerLog[0].headers.find(([k]) => k === "X-VB-Attest")[1]);
    assert.equal(attHdr.m, "REPORT", "#4: Attestation payload canonicalizes method uppercase while preserving wire method");
    assert.equal(rs2Ran, true, `#7: HEADERS_RECEIVED callback MUST run on state-2 dispatch (proto=${hasProtoRtDesc})`);
    pushChunk(new Uint8Array([0x7b, 0x22, 0x6b, 0x22, 0x3a, 0x22, 0xc3, 0xa9, 0x22, 0x7d]));
    for (let i = 0; i < 50 && (!rs3RtThrew || !rs3MimeThrew); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(rs3RtThrew, true, `#7: setting responseType at readyState===3 MUST throw InvalidStateError (proto=${hasProtoRtDesc})`);
    assert.equal(rs3MimeThrew, true, "#3: overrideMimeType at readyState===3 MUST throw InvalidStateError");
    closeChunk();
    for (let i = 0; i < 50 && x.readyState !== 4; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.deepEqual({ ...x.response }, { k: "é" }, `#3/#7: responseType='json' in rs=2 MUST parse UTF-8 JSON independent of iso-8859-1 overrideMimeType (proto=${hasProtoRtDesc})`);
    assert.throws(() => { x.responseType = "blob"; }, (e) => e && e.name === "InvalidStateError", `#7: setting responseType at readyState===4 MUST throw InvalidStateError (proto=${hasProtoRtDesc})`);

    // Reopen preserves earlier overrideMimeType across open() AND unlocks responseType
    x.onreadystatechange = null;
    x.open("patch", "/api/dav2");
    x.responseType = "text";
    x.send("patch");
    for (let i = 0; i < 50 && (env.innerLog.length < 2 || x.readyState !== 4); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(env.innerLog[1].method, "patch", "#4: Lowercase extension method MUST be preserved on reopen");
    assert.equal(x.responseText, "é", "#3: Pre-open overrideMimeType MUST persist across reopen");
  }

  // #5 & #8: Monitor slow /ticket preserves public xhr.timeout & enforces remMs; JSON .error === "VEILBREAK_DENIED" strictly checked
  {
    const envMon = runXhr13({
      mode: "monitor",
      ticketDelayMs: -35,
      onInnerSend() { return new Response("mon", { status: 200 }); },
    });
    const envTmo = (() => {
      const src = buildBrowserGateScript({ defaultMode: "monitor", protectedPaths: ["/api"] });
      const innerLog = [];
      class MiniXhr {
        constructor() { this.upload = null; this._l = new Map(); this.timeout = 0; this.responseType = ""; }
        addEventListener(t, fn) { const a = this._l.get(t) || []; a.push(fn); this._l.set(t, a); }
        dispatchEvent(ev) { const p = this["on" + ev.type]; if (p) p.call(this, ev); for (const fn of (this._l.get(ev.type) || [])) fn.call(this, ev); }
        open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
        setRequestHeader() {}
        abort() { this.readyState = 0; }
        send() {}
      }
      const c = vm.createContext({
        window: null, self: null,
        document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
        location: { origin: "https://app.example", href: "https://app.example/" },
        navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
        XMLHttpRequest: MiniXhr, Event: class { constructor(t) { this.type = t; } }, ProgressEvent: class { constructor(t) { this.type = t; } },
        AbortController, DOMException, Headers: globalThis.Headers, Request: globalThis.Request, TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder, URL, crypto: globalThis.crypto,
        performance: globalThis.performance, setTimeout, clearTimeout, console: { log() {}, warn() {}, error() {}, debug() {} },
        fetch: async (u, init) => {
          if (String(u).includes("/__veilbreak/ticket")) { await new Promise((r) => setTimeout(r, 35)); return { ok: false, status: 503, headers: new Headers(), json: async () => ({}) }; }
          innerLog.push({ url: String(u), signal: init && init.signal });
          return new Response("ok", { status: 200 });
        },
      });
      c.window = c; c.self = c;
      vm.runInContext(src, c);
      return { ctx: c, innerLog };
    })();
    const xClamp = new envTmo.ctx.XMLHttpRequest();
    xClamp.open("GET", "/api/mon-clamp");
    xClamp.timeout = 120;
    xClamp.send();
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(xClamp.timeout, 120, "#5: Public xhr.timeout MUST NOT be mutated on monitor deadline fallback");
    assert.equal(envTmo.innerLog.length, 1);

    // remMs <= 0 after slow /ticket in monitor mode fails immediately with timeout without dispatching inner fetch or mutating public timeout
    const xExpired = new envTmo.ctx.XMLHttpRequest();
    let expTmoEv = 0, expEndEv = 0;
    xExpired.ontimeout = () => { expTmoEv += 1; };
    xExpired.onloadend = () => { expEndEv += 1; };
    xExpired.open("GET", "/api/mon-expired");
    xExpired.timeout = 10;
    xExpired.send();
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(xExpired.timeout, 10, "#5: Expired monitor deadline MUST NOT mutate public xhr.timeout");
    assert.equal(expTmoEv, 1, "#5: Expired monitor deadline MUST emit timeout");
    assert.equal(expEndEv, 1, "#5: Expired monitor deadline MUST emit loadend");
    assert.equal(envTmo.innerLog.length, 1, "#5: Expired monitor deadline MUST NOT dispatch inner fetch");
    void envMon;

    const envRedir = runXhr13({
      mode: "strict",
      onInnerSend(_rec, idx) {
        const body = idx === 0
          ? JSON.stringify({ error: "FORBIDDEN", detail: 'not "VEILBREAK_DENIED"' })
          : JSON.stringify({ error: "VEILBREAK_DENIED" });
        const r = new Response(body, { status: 403, headers: { "content-type": "application/json" } });
        Object.defineProperty(r, "redirected", { value: true });
        Object.defineProperty(r, "url", { value: "https://app.example/api/final" });
        return r;
      },
    });
    const xNoRetry = new envRedir.ctx.XMLHttpRequest();
    xNoRetry.open("GET", "/api/orig1");
    xNoRetry.send();
    await new Promise((r) => setTimeout(r, 35));
    assert.equal(envRedir.innerLog.length, 1, "#8: Mentioning VEILBREAK_DENIED inside another JSON field MUST NOT trigger redirect retry");

    const xRetry = new envRedir.ctx.XMLHttpRequest();
    xRetry.open("GET", "/api/orig2");
    xRetry.send();
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(envRedir.innerLog.length, 3, "#8: Exact JSON { error: 'VEILBREAK_DENIED' } MUST still trigger redirect retry");
  }
});

test("45. Pass-14 Audit Regressions: XHR mutating redirect click snapshot, upload timeout without abort, dynamic post-send xhr.timeout, sync OPENED callback abort, repeated LOADING events, Document body snapshot & benchmark 502 error classification", async () => {
  const vm = require("node:vm");
  const { formatBenchResult } = require("../benchmarks/run_live_benchmark.js");

  // #8: 502 UPSTREAM_ERROR infrastructure failures MUST be classified as ERROR, not OK/BLOCK
  const err502 = formatBenchResult(
    {
      stage1: { blocked: false, score: 0, threshold: 2, reasons: [], wcStatus: "allowed", apiPassiveStatus: 200, apiPassiveOk: true },
      stage2: { clickBlocked: false, clickScore: 0, clickReasons: [], combinedBlocked: true, apiActiveStatus: 502, apiActiveOk: false },
    },
    "ctrl",
    "Control",
    "Chrome"
  );
  assert.equal(err502.status, "ERROR", "#8: HTTP 502 active API response MUST be classified as ERROR");
  const ok403 = formatBenchResult(
    {
      stage1: { blocked: false, score: 0, threshold: 2, reasons: [], wcStatus: "allowed", apiPassiveStatus: 200, apiPassiveOk: true },
      stage2: { clickBlocked: true, clickScore: 5, clickReasons: ["ROBOTIC_CLICK"], combinedBlocked: true, apiActiveStatus: 403, apiActiveOk: false },
    },
    "bot",
    "Bot",
    "Playwright"
  );
  assert.equal(ok403.status, "OK", "#8: Genuine 403 VeilBreak denial MUST stay OK measurement");

  const makeEnv14 = ({ ticketDelayMs = 0, onInnerSend = null, syncOpenEvent = false, protoTimeoutDesc = true } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"] });
    const innerLog = [];
    class EvTgt {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn, o) {
        if (typeof fn !== "function") return;
        const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a);
      }
      removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        if (!ev || !ev.type) return true;
        const p = this["on" + ev.type]; if (typeof p === "function") p.call(this, ev);
        for (const e of [...(this._l.get(ev.type) || [])]) { if (e.once) this.removeEventListener(ev.type, e.fn); e.fn.call(this, ev); }
        return true;
      }
    }
    class FakeEvt {
      constructor(t, init = {}) {
        this.type = t;
        this._isTrusted = Boolean(init && init.isTrusted);
        if (init && typeof init === "object") {
          for (const [k, v] of Object.entries(init)) {
            if (k !== "isTrusted") this[k] = v;
          }
        }
      }
      get isTrusted() { return this._isTrusted; }
    }
    class FakeProgEvt extends FakeEvt {
      constructor(t, init = {}) { super(t); this.lengthComputable = Boolean(init.lengthComputable); this.loaded = init.loaded || 0; this.total = init.total || 0; }
    }
    class FakeXhr14 extends EvTgt {
      constructor() {
        super();
        this.upload = new EvTgt();
        this._rs = 0; this._tmo = 0; this._rt = ""; this._hdrs = [];
        this.status = 0; this.statusText = ""; this.responseURL = ""; this.responseText = ""; this.response = ""; this.responseXML = null;
        this.withCredentials = false;
        if (!protoTimeoutDesc) this.timeout = 0;
      }
      get readyState() { return this._rs; }
      get responseType() { return this._rt; }
      set responseType(v) { this._rt = String(v); }
      open(m, u, asyncFlag = true) {
        const prevRs = this._rs;
        this._m = m; this._u = u; this._async = asyncFlag !== false; this._rs = 1; this._hdrs = [];
        if (syncOpenEvent || prevRs !== 1) this.dispatchEvent(new FakeEvt("readystatechange"));
      }
      setRequestHeader(k, v) { this._hdrs.push([k, v]); }
      abort() {
        const wasPending = this._sent && this._rs > 0 && this._rs < 4;
        this._sent = false;
        this._rs = 0;
        if (wasPending) {
          this.upload.dispatchEvent(new FakeProgEvt("abort"));
          this.upload.dispatchEvent(new FakeProgEvt("loadend"));
        }
      }
      getResponseHeader(n) { const nl = String(n).toLowerCase(); return this._respHdrs ? (this._respHdrs[nl] ?? null) : null; }
      getAllResponseHeaders() { return ""; }
      send(body) {
        this._sent = true;
        const rec = { xhr: this, method: this._m, url: this._u, body, headers: [...this._hdrs], timeoutAtSend: this.timeout };
        const idx = innerLog.length;
        innerLog.push(rec);
        if (onInnerSend) onInnerSend(this, rec, idx);
      }
    }
    if (protoTimeoutDesc) {
      Object.defineProperty(FakeXhr14.prototype, "timeout", {
        get() { return this._tmo; },
        set(v) { this._tmo = Number(v) || 0; },
        enumerable: true, configurable: true,
      });
    }
    class FakeDocument {
      constructor(xml) { this.nodeType = 9; this.xml = xml; this.documentElement = { outerHTML: xml }; }
      cloneNode() { return new FakeDocument(this.xml); }
    }
    const docListeners = new Map();
    const winListeners = new Map();
    const ctx = vm.createContext({
      window: null, self: null,
      addEventListener(t, fn) { const a = winListeners.get(t) || []; a.push(fn); winListeners.set(t, a); },
      removeEventListener(t, fn) { const a = winListeners.get(t); if (a) winListeners.set(t, a.filter((x) => x !== fn)); },
      Document: FakeDocument,
      XMLSerializer: class { serializeToString(d) { return d.xml; } },
      document: {
        readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null,
        addEventListener(t, fn) { const a = docListeners.get(t) || []; a.push(fn); docListeners.set(t, a); },
        createElement() { return {}; },
      },
      location: { origin: "https://app.example", href: "https://app.example/" },
      innerWidth: 1280, innerHeight: 800,
      getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1", clip: "auto", clipPath: "none" }),
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      XMLHttpRequest: FakeXhr14, Event: FakeEvt, ProgressEvent: FakeProgEvt,
      AbortController, DOMException, Headers: globalThis.Headers, Request: globalThis.Request, TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder,
      URL, crypto: globalThis.crypto, performance: globalThis.performance, setTimeout, clearTimeout,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (u, init) => {
        const urlStr = String(u);
        if (urlStr.includes("/__veilbreak/ticket")) {
          if (ticketDelayMs > 0) await new Promise((r) => setTimeout(r, ticketDelayMs));
          return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ticket: "tk14", challenge: "00", difficulty: 0 }) };
        }
        const headers = [];
        if (init && init.headers) init.headers.forEach((v, k) => {
          const orig = k === "x-vb-attest" ? "X-VB-Attest" : (k === "x-vb-ticket" ? "X-VB-Ticket" : (k === "x-vb-nonce" ? "X-VB-Nonce" : k));
          headers.push([orig, v]);
        });
        const idx = innerLog.length;
        const rec = { xhr: null, method: init && init.method, url: urlStr, body: init && init.body, headers, signal: init && init.signal, mode: init && init.mode };
        innerLog.push(rec);
        if (onInnerSend) return onInnerSend(rec, idx);
        return new Promise((_r, rej) => { if (init && init.signal) init.signal.addEventListener("abort", () => rej(new Error("aborted"))); });
      },
    });
    ctx.window = ctx; ctx.self = ctx;
    vm.runInContext(src, ctx);
    return { ctx, innerLog, FakeDocument, docListeners, winListeners };
  };

  // #10: Outer timeout during active upload MUST dispatch upload.timeout+loadend (NOT upload.abort) and then xhr.timeout+loadend
  {
    const env = makeEnv14({ ticketDelayMs: 5 });
    const x = new env.ctx.XMLHttpRequest();
    const seq = [];
    x.onreadystatechange = () => seq.push(`xhr:rs:${x.readyState}`);
    x.upload.onabort = () => seq.push("upload:abort");
    x.upload.ontimeout = () => seq.push("upload:timeout");
    x.upload.onloadend = () => seq.push("upload:loadend");
    x.onabort = () => seq.push("xhr:abort");
    x.ontimeout = () => seq.push("xhr:timeout");
    x.onloadend = () => seq.push("xhr:loadend");
    x.open("POST", "/api/upload-tmo");
    x.timeout = 25;
    x.send("heavy-body");
    await new Promise((r) => setTimeout(r, 70));
    assert.deepEqual(seq, ["xhr:rs:1", "xhr:rs:4", "upload:timeout", "upload:loadend", "xhr:timeout", "xhr:loadend"], `#10: Outer timeout during upload MUST emit OPENED (1) and MUST NOT emit upload.abort (got ${JSON.stringify(seq)})`);
  }

  // #11: Mutating xhr.timeout after send() cancels pending timer when set to 0, or shortens deadline from original sendStartTs
  for (const protoTimeoutDesc of [true, false]) {
    const env = makeEnv14({
      ticketDelayMs: 45,
      protoTimeoutDesc,
      onInnerSend() { return new Response("ok", { status: 200 }); },
    });
    const xClear = new env.ctx.XMLHttpRequest();
    let tmoFired = 0, loaded = 0;
    xClear.ontimeout = () => { tmoFired++; };
    xClear.onload = () => { loaded++; };
    xClear.open("GET", "/api/tmo-clear");
    xClear.timeout = 20;
    xClear.send();
    xClear.timeout = 0;
    for (let i = 0; i < 60 && loaded === 0 && tmoFired === 0; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(tmoFired, 0, `#11: Clearing timeout to 0 after send() MUST cancel timer (proto=${protoTimeoutDesc})`);
    assert.equal(loaded, 1, `#11: Request with cleared timeout MUST finish cleanly (proto=${protoTimeoutDesc})`);
  }

  // #12: Synchronous OPENED callback calling send()+abort() MUST preserve readyState === 0 after open() returns
  {
    const env = makeEnv14({ syncOpenEvent: true, ticketDelayMs: 30 });
    const x = new env.ctx.XMLHttpRequest();
    let openCbRan = false;
    x.onreadystatechange = () => {
      if (!openCbRan && x.readyState === 1) {
        openCbRan = true;
        x.send("a");
        x.abort();
      }
    };
    x.open("POST", "/api/sync-open");
    assert.equal(openCbRan, true, "#12: Synchronous OPENED callback MUST run");
    assert.equal(x.readyState, 0, "#12: open() MUST preserve UNSENT (0) installed by send()+abort() inside OPENED callback");
  }

  // #13: Multiple native LOADING (3) notifications MUST all be forwarded while HEADERS_RECEIVED (2) stays deduplicated
  {
    let ctrl = null;
    const env = makeEnv14({
      ticketDelayMs: 0,
      onInnerSend() {
        const rs = new ReadableStream({ start(c) { ctrl = c; } });
        return new Response(rs, { status: 200 });
      },
    });
    const x = new env.ctx.XMLHttpRequest();
    const states = [];
    x.onreadystatechange = () => states.push(x.readyState);
    x.open("GET", "/api/stream");
    x.send();
    await new Promise((r) => setTimeout(r, 20));
    const enc = new TextEncoder();
    ctrl.enqueue(enc.encode("chunk1"));
    await new Promise((r) => setTimeout(r, 10));
    ctrl.enqueue(enc.encode("chunk2"));
    await new Promise((r) => setTimeout(r, 10));
    ctrl.enqueue(enc.encode("chunk3"));
    await new Promise((r) => setTimeout(r, 10));
    assert.deepEqual(states, [1, 2, 3, 3, 3], `#13: Initial OPENED (1) + repeated LOADING (3) events MUST all forward while HEADERS_RECEIVED (2) deduplicates (got ${JSON.stringify(states)})`);
    assert.equal(x.responseText, "chunk1chunk2chunk3");
    x.abort();
  }

  // #14: Document body snapshotted via cloneNode(true) before awaiting /ticket
  {
    const env = makeEnv14({ ticketDelayMs: 20, onInnerSend() { return new Response("ok", { status: 200 }); } });
    const doc = new env.FakeDocument("<order><qty>1</qty></order>");
    const x = new env.ctx.XMLHttpRequest();
    x.open("POST", "/api/xml");
    x.send(doc);
    doc.xml = "<order><qty>999</qty></order>";
    await new Promise((r) => setTimeout(r, 45));
    assert.equal(env.innerLog.length, 1);
    assert.equal(env.innerLog[0].body, "<order><qty>1</qty></order>", "#14: Document body MUST be cloned synchronously on send() before awaiting /ticket");
  }

  // #9: Mutating 307 redirect retry preserves original clickSnapAtCall while 303 redirect to GET omits interaction evidence
  {
    const env = makeEnv14({
      ticketDelayMs: 10,
      onInnerSend(_rec, idx) {
        if (idx === 0) {
          const r = new Response(JSON.stringify({ error: "VEILBREAK_DENIED" }), { status: 403, headers: { "content-type": "application/json", "x-vb-denied": "1" } });
          Object.defineProperty(r, "redirected", { value: true });
          Object.defineProperty(r, "url", { value: "https://app.example/api/moved" });
          return r;
        }
        return new Response("ok", { status: 200 });
      },
    });
    // Seed a programmatic untrusted click AFTER send() begins — original clean state MUST be preserved on POST 307 retry!
    const x = new env.ctx.XMLHttpRequest();
    x.open("POST", "/api/orig-mut");
    x.send('{"a":1}');
    // Fire synthetic untrusted click on a visible interactive <button> while POST is in flight and confirm getLastInteraction() observes it!
    const clickFns = env.winListeners.get("click") || [];
    assert.ok(clickFns.length > 0, "Pass-15 #1: SDK MUST register a click listener on window");
    const fakeBtn = {
      tagName: "BUTTON",
      offsetParent: {},
      closest() { return fakeBtn; },
      getClientRects() { return [{ left: 0, top: 0, right: 100, bottom: 40, width: 100, height: 40 }]; },
      getBoundingClientRect() { return { left: 0, top: 0, right: 100, bottom: 40, width: 100, height: 40 }; },
    };
    const synClick = new env.ctx.Event("click", { isTrusted: false, clientX: 12, clientY: 34, detail: 1, target: fakeBtn });
    for (const fn of clickFns) fn(synClick);
    const laterInteraction = env.ctx.VeilBreak.getLastInteraction();
    assert.ok(laterInteraction && laterInteraction.isTrusted === false, "Pass-15 #1: getLastInteraction() MUST observe the later synthetic click");
    await new Promise((r) => setTimeout(r, 60));
    assert.equal(env.innerLog.length, 2, "#9: Redirected POST MUST retry once");
    assert.equal(env.innerLog[1].method, "POST", "Pass-15 #1: Redirected mutating retry MUST preserve POST method (not downgrade to GET)");
    const att1 = JSON.parse(env.innerLog[0].headers.find(([k]) => k === "X-VB-Attest")[1]);
    const att2 = JSON.parse(env.innerLog[1].headers.find(([k]) => k === "X-VB-Attest")[1]);
    assert.equal(att1.f & 16384, 0, "Pass-15 #1: Initial POST had no interaction snapshot (flag 16384 clear)");
    assert.equal(att2.f & 16384, 0, "Pass-15 #1: Redirected POST retry MUST preserve original null snapshot (flag 16384 clear despite later synthetic click)");
  }
});

test("46. Pass-15 Audit Regressions: monitor fallback inFlight lock, XHR load/loadend byte counts, fetch init.body override replay, ordinary 403 events, benchmark port/stderr/group/server/429 handling", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const cpMod = require("node:child_process");
  const {
    validateBenchPort,
    formatBenchResult,
    spawnWithProcessGroupTimeout,
  } = require("../benchmarks/run_live_benchmark.js");

  const makeEnv15 = ({ mode = "strict", ticketReject = false, onInnerSend = null } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"] });
    const innerLog = [];
    const fetchLog = [];
    class FakeEvTarget {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn, opts) { if (typeof fn === "function") { const a = this._l.get(t) || []; a.push({ fn, once: Boolean(opts && opts.once) }); this._l.set(t, a); } }
      removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        if (!ev || !ev.type) return true;
        const prop = this["on" + ev.type];
        if (typeof prop === "function") prop.call(this, ev);
        for (const e of [...(this._l.get(ev.type) || [])]) {
          if (e.once) this.removeEventListener(ev.type, e.fn);
          e.fn.call(this, ev);
        }
        return true;
      }
    }
    class FakeEvt {
      constructor(type, init = {}) {
        this.type = type;
        this._isTrusted = Boolean(init && init.isTrusted);
        if (init && typeof init === "object") {
          for (const k of Object.keys(init)) if (k !== "isTrusted") this[k] = init[k];
        }
      }
      get isTrusted() { return this._isTrusted; }
    }
    class FakeProgEvt extends FakeEvt {
      constructor(type, init = {}) {
        super(type);
        this.lengthComputable = Boolean(init && init.lengthComputable);
        this.loaded = Number((init && init.loaded) || 0);
        this.total = Number((init && init.total) || 0);
      }
    }
    class FakeXhr15 extends FakeEvTarget {
      constructor() {
        super();
        this._rs = 0; this._rt = ""; this._tmo = 0; this._hdrs = []; this._respHdrs = {};
        this.status = 0; this.statusText = ""; this.responseText = ""; this.response = ""; this.responseURL = "";
        this.withCredentials = false; this.upload = new FakeEvTarget();
      }
      get readyState() { return this._rs; }
      get responseType() { return this._rt; }
      set responseType(v) { this._rt = String(v); }
      get timeout() { return this._tmo; }
      set timeout(v) { this._tmo = Number(v) || 0; }
      open(m, u, a = true) {
        const prevRs = this._rs;
        this._m = m; this._u = u; this._async = a !== false; this._rs = 1; this._hdrs = [];
        if (prevRs !== 1) this.dispatchEvent(new FakeEvt("readystatechange"));
      }
      setRequestHeader(k, v) { this._hdrs.push([k, v]); }
      abort() { this._rs = 0; }
      getResponseHeader(n) { return this._respHdrs[String(n).toLowerCase()] ?? null; }
      getAllResponseHeaders() { return ""; }
      send(body) {
        const rec = { xhr: this, method: this._m, url: this._u, body, headers: [...this._hdrs] };
        const idx = innerLog.length;
        innerLog.push(rec);
        if (onInnerSend) onInnerSend(this, rec, idx);
      }
    }
    const ctx = vm.createContext({
      window: null, self: null,
      addEventListener() {}, removeEventListener() {},
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
      location: { origin: "https://app.example", href: "https://app.example/" },
      innerWidth: 1280, innerHeight: 800,
      getComputedStyle: () => ({ visibility: "visible", display: "block", opacity: "1", clip: "auto", clipPath: "none" }),
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      XMLHttpRequest: FakeXhr15, Event: FakeEvt, ProgressEvent: FakeProgEvt,
      AbortController, DOMException, Headers: globalThis.Headers, Request: globalThis.Request, Response: globalThis.Response,
      TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder, URL, crypto: globalThis.crypto, performance: globalThis.performance,
      setTimeout, clearTimeout,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (inp, init) => {
        const urlStr = typeof inp === "string" ? inp : (inp && inp.url) || String(inp);
        if (urlStr.includes("/__veilbreak/ticket")) {
          if (ticketReject) throw new Error("ticket network failure");
          return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ticket: "tk15", challenge: "00", difficulty: 0 }) };
        }
        if (onInnerSend) {
          const rec = { url: urlStr, method: (init && init.method) || "GET", body: init && init.body, signal: init && init.signal };
          const idx = innerLog.length;
          innerLog.push(rec);
          return onInnerSend(rec, idx);
        }
        let bodyText = "";
        if (init && init.body != null) {
          bodyText = typeof init.body === "string" ? init.body : Buffer.from(init.body).toString("utf8");
        } else if (inp && typeof inp.text === "function") {
          bodyText = await inp.text();
        }
        fetchLog.push({ url: urlStr, method: (init && init.method) || (inp && inp.method) || "GET", bodyText });
        if (fetchLog.length === 1) {
          return {
            ok: false, status: 403, redirected: true, url: "https://app.example/api/order-v2",
            headers: new Headers({ "content-type": "application/json", "x-veilbreak-mode": "strict", "x-vb-denied": "1" }),
            clone() { return { json: async () => ({ error: "VEILBREAK_DENIED" }) }; },
          };
        }
        return { ok: true, status: 200, redirected: false, url: urlStr, headers: new Headers({ "content-type": "application/json" }), text: async () => "ok" };
      },
    });
    ctx.window = ctx; ctx.self = ctx;
    vm.runInContext(src, ctx);
    return { ctx, innerLog, fetchLog, FakeProgEvt };
  };

  // (#3) Monitor fallback after ticket rejection MUST keep inFlight active (rejecting second send() while awaiting headers)
  for (const withTimeout of [true, false]) {
    let finishMon = null;
    const env = makeEnv15({
      mode: "monitor",
      ticketReject: true,
      onInnerSend() { return new Promise((r) => { finishMon = () => r(new Response("ok", { status: 200, headers: { "content-length": "2" } })); }); },
    });
    const x = new env.ctx.XMLHttpRequest();
    x.open("POST", "/api/mon-fallback");
    if (withTimeout) x.timeout = 5000;
    x.send("payload");
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(env.innerLog.length, 1, `Pass-15 #3 (timeout=${withTimeout}): monitor fallback dispatched first send`);
    assert.throws(
      () => x.send("second-payload"),
      (err) => err && err.name === "InvalidStateError",
      `Pass-15 #3 (timeout=${withTimeout}): second send() during active monitor fallback MUST throw InvalidStateError`
    );
    finishMon();
    await new Promise((r) => setTimeout(r, 15));
  }

  // (#5) Byte counts (loaded/total/lengthComputable) forward to outer load and loadend events; synthetic failures keep zeros
  {
    const payload1k = "A".repeat(1024);
    const env = makeEnv15({
      mode: "strict",
      onInnerSend() {
        return new Response(payload1k, { status: 200, headers: { "content-length": "1024" } });
      },
    });
    const x = new env.ctx.XMLHttpRequest();
    const seen = {};
    x.onload = (e) => { seen.load = { lc: e.lengthComputable, l: e.loaded, t: e.total }; };
    x.onloadend = (e) => { seen.loadend = { lc: e.lengthComputable, l: e.loaded, t: e.total }; };
    x.open("GET", "/api/bytes");
    x.send();
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(seen.load, { lc: true, l: 1024, t: 1024 }, "Pass-15 #5: outer load MUST receive byte counts");
    assert.deepEqual(seen.loadend, { lc: true, l: 1024, t: 1024 }, "Pass-15 #5: outer loadend MUST receive byte counts");

    // Synthetic pre-transfer failure MUST keep zero counts
    const envFail = makeEnv15({ mode: "strict", ticketReject: true });
    const xf = new envFail.ctx.XMLHttpRequest();
    const failSeen = {};
    xf.onerror = (e) => { failSeen.error = { lc: e.lengthComputable, l: e.loaded, t: e.total }; };
    xf.onloadend = (e) => { failSeen.loadend = { lc: e.lengthComputable, l: e.loaded, t: e.total }; };
    xf.open("GET", "/api/bytes-fail");
    xf.send();
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(failSeen.error, { lc: false, l: 0, t: 0 }, "Pass-15 #5: synthetic error keeps zero counts");
    assert.deepEqual(failSeen.loadend, { lc: false, l: 0, t: 0 }, "Pass-15 #5: synthetic loadend keeps zero counts");
  }

  // (#6) Redirected fetch retry MUST replay init.body override rather than stale original Request body
  {
    const env = makeEnv15({ mode: "strict" });
    const req = new env.ctx.Request("https://app.example/api/order", { method: "POST", body: '{"qty":1}' });
    const resp = await env.ctx.fetch(req, { body: '{"qty":2}' });
    assert.equal(resp.status, 200);
    assert.equal(env.fetchLog.length, 2, "Pass-15 #6: Redirected POST MUST retry once");
    assert.equal(env.fetchLog[0].bodyText, '{"qty":2}', "Pass-15 #6: First dispatch sends init.body override");
    assert.equal(env.fetchLog[1].bodyText, '{"qty":2}', "Pass-15 #6: Redirected retry MUST replay init.body override, NOT original Request qty:1");
  }

  // (#7) Ordinary non-redirected application 403 MUST emit HEADERS_RECEIVED (2), LOADING (3), and progress events
  {
    const env = makeEnv15({
      mode: "strict",
      onInnerSend() {
        const body = '{"error":"FORBIDDEN"}';
        const r = new Response(body, { status: 403, headers: { "content-type": "application/json", "content-length": String(body.length) } });
        Object.defineProperty(r, "url", { value: "https://app.example/api/app-denied" });
        return r;
      },
    });
    const x = new env.ctx.XMLHttpRequest();
    const states = [];
    let progressCount = 0;
    x.onreadystatechange = () => states.push(x.readyState);
    x.onprogress = () => { progressCount++; };
    x.open("GET", "/api/app-denied");
    x.send();
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(states, [1, 2, 3, 4], `Pass-15 #7: Ordinary 403 MUST forward states 1, 2, 3, 4 (got ${JSON.stringify(states)})`);
    assert.equal(progressCount, 1, "Pass-15 #7: Ordinary 403 MUST forward progress events");
    assert.equal(env.innerLog.length, 1, "Pass-15 #7: Ordinary 403 MUST NOT retry");
  }

  // (#9) Unsupported WHATWG bad ports (e.g. 6000) rejected before server start; valid ports accepted
  assert.throws(() => validateBenchPort(6000), /Unsupported VB_BENCH_PORT=6000/);
  assert.throws(() => validateBenchPort(0), /Invalid VB_BENCH_PORT=0/);
  assert.equal(validateBenchPort(18995), 18995);

  // (#10) Stderr tail + incremental marker tracking detects "Executable doesn't exist" even after >24 KiB of startup logs
  {
    const r = await spawnWithProcessGroupTimeout(
      process.execPath,
      ["-e", 'process.stderr.write("A".repeat(20000) + "\\nExecutable doesn\'t exist\\n" + "B".repeat(20000)); process.exitCode = 1;'],
      { timeout: 5000, captureStderr: true, posixContainmentConfirmed: true, disableLinuxCgroup: true }
    );
    assert.equal(r.missingToolMatched, true, "Pass-15 #10: missing-tool marker emitted after >16 KiB logs MUST still be detected");
    assert.ok(r.stderr.length <= 16384 && r.stderr.endsWith("BBBB"), "Pass-15 #10: stderr retains bounded tail");
  }

  // (#12) On POSIX, wrapper exiting with numeric status while descendant survives MUST reap the survivor before returning
  if (process.platform !== "win32") {
    await t.test("46.1 (#12) POSIX surviving descendant reaped before spawnWithProcessGroupTimeout resolves", async (st) => {
      const hasPosixContainment = process.platform !== "linux" || (() => { try { require("../benchmarks/run_live_benchmark.js").assertLinuxContainmentReady(); return true; } catch { return false; } })();
      if (!hasPosixContainment) {
        st.skip("delegated Linux cgroup v2 containment unavailable");
        return;
      }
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
    const tmpPidDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_grp_reap_"));
    const pidFile = pathMod.join(tmpPidDir, "child.pid");
    let childPid = null;
    try {
      const r = await spawnWithProcessGroupTimeout(
        "sh",
        ["-c", `sleep 30 & echo $! > ${JSON.stringify(pidFile)}; exit 0`],
        { timeout: 5000, captureStderr: false }
      );
      assert.equal(r.status, 0);
      childPid = Number(fsMod.readFileSync(pidFile, "utf8").trim());
      assert.ok(Number.isInteger(childPid) && childPid > 1);
      assert.equal(isRunningNonZombie(childPid), false, "Pass-15 #12: surviving descendant in process group MUST be terminated (not running) before spawnWithProcessGroupTimeout resolves");
    } finally {
      if (Number.isInteger(childPid) && childPid > 1 && isRunningNonZombie(childPid)) {
        try { process.kill(childPid, "SIGKILL"); } catch {}
      }
      fsMod.rmSync(tmpPidDir, { recursive: true, force: true });
    }
    });
  }

  // (#13) Benchmark runner exits nonzero and refuses to write --out when port is unsupported OR server startup fails after validation
  {
    const tmpOut = pathMod.join(osMod.tmpdir(), `vb_badport_${process.pid}.json`);
    try { fsMod.unlinkSync(tmpOut); } catch {}
    const run = cpMod.spawnSync(process.execPath, [pathMod.join(__dirname, "..", "benchmarks", "run_live_benchmark.js"), "--out", tmpOut], {
      env: { ...process.env, VB_BENCH_PORT: "6000" },
      encoding: "utf8",
      timeout: 5000,
    });
    assert.equal(run.error, undefined, "Pass-16 #7: benchmark child MUST spawn cleanly without error/timeout");
    assert.ok(Number.isInteger(run.status) && run.status > 0, `Pass-16 #7: runner MUST exit with positive integer status on unsupported port (got ${run.status})`);
    const combinedOut = `${run.stdout || ""}\n${run.stderr || ""}`;
    assert.ok(/blocked by Chromium\/WHATWG Fetch|Unsupported VB_BENCH_PORT/i.test(combinedOut), `Pass-16 #7: runner MUST emit unsupported-port diagnostic (got ${combinedOut.slice(0, 200)})`);
    assert.equal(fsMod.existsSync(tmpOut), false, "Pass-15 #13: runner MUST NOT write report on unsupported port");

    // Pass-17 #6 & #10: Valid port already bound -> passes port validation, fails in bench_server.js startup with EADDRINUSE stderr surfaced, and writes no report
    const netMod = require("node:net");
    const busySrv = netMod.createServer();
    await new Promise((resolve, reject) => {
      busySrv.once("error", reject);
      busySrv.listen(0, "127.0.0.1", resolve);
    });
    const busyPort = busySrv.address().port;
    const tmpOutBusy = pathMod.join(osMod.tmpdir(), `vb_busyport_${process.pid}.json`);
    try { fsMod.unlinkSync(tmpOutBusy); } catch {}
    try {
      const runBusy = cpMod.spawnSync(process.execPath, [pathMod.join(__dirname, "..", "benchmarks", "run_live_benchmark.js"), "--out", tmpOutBusy], {
        env: { ...process.env, VB_BENCH_PORT: String(busyPort) },
        encoding: "utf8",
        timeout: 8000,
      });
      assert.equal(runBusy.error, undefined, "Pass-17 #6: benchmark child on busy port MUST exit cleanly without timeout");
      assert.ok(Number.isInteger(runBusy.status) && runBusy.status > 0, `Pass-17 #6: runner MUST exit nonzero when bench_server.js fails startup (got ${runBusy.status})`);
      const busyOut = `${runBusy.stdout || ""}\n${runBusy.stderr || ""}`;
      assert.ok(/bench_server\.js exited early/i.test(busyOut) && /EADDRINUSE/i.test(busyOut), `Pass-17 #6/#10: startup failure MUST surface bench_server.js EADDRINUSE stderr (got ${busyOut.slice(0, 300)})`);
      assert.equal(fsMod.existsSync(tmpOutBusy), false, "Pass-17 #6: runner MUST NOT write report when server startup fails after port validation");
    } finally {
      await new Promise((r) => busySrv.close(r));
      try { fsMod.unlinkSync(tmpOutBusy); } catch {}
    }
  }

  // (#14) HTTP 429 ticket throttling classified as THROTTLED (never OK / combinedBlocked detection)
  {
    const throttled = formatBenchResult(
      {
        label: "ctrl_chrome",
        stage1: { blocked: false, apiPassiveStatus: 200, wcStatus: "ok" },
        stage2: { combinedBlocked: true, apiActiveStatus: 429 },
      },
      "ctrl_chrome",
      "Control (Clean Desktop Browser)",
      "Google Chrome"
    );
    assert.equal(throttled.status, "THROTTLED", "Pass-15 #14: HTTP 429 MUST be classified as THROTTLED, not OK");
    assert.equal(throttled.stage2, undefined, "Pass-15 #14: THROTTLED row MUST NOT report combinedBlocked as detection");
    const genuineBlock = formatBenchResult(
      {
        label: "pw_headless",
        stage1: { blocked: true, apiPassiveStatus: 403, wcStatus: "ok" },
        stage2: { combinedBlocked: true, apiActiveStatus: 403 },
      },
      "pw_headless",
      "Tier 2",
      "Playwright"
    );
    assert.equal(genuineBlock.status, "OK", "Pass-15 #14: Genuine 403 policy denials remain eligible OK results");
  }
});

test("47. Pass-16 Audit Regressions: setRequestHeader reentrant reopen, upload failure DONE ordering, cross-realm ArrayBuffer body, post-inner positive timeout, fetch init.body:null replay, reentrant send(), and benchmark CLI/score formatting", async () => {
  const vm = require("node:vm");
  const { parseBenchCliArgs, formatScoreCell } = require("../benchmarks/run_live_benchmark.js");

  // (#9) Unreported null/undefined score formats as n/a while actual 0 formats as 0
  assert.equal(formatScoreCell(true, null), "BLOCK (n/a)");
  assert.equal(formatScoreCell(true, undefined), "BLOCK (n/a)");
  assert.equal(formatScoreCell(true, 0), "BLOCK (0)");
  assert.equal(formatScoreCell(false, 0), "ALLOW (0)");
  assert.equal(formatScoreCell(true, null, "+"), "BLOCK (n/a)");
  assert.equal(formatScoreCell(false, 0, "+"), "ALLOW (+0)");

  // (#10) --out=PATH accepted alongside --out PATH, unknown flags rejected before benchmark runs
  assert.deepEqual(parseBenchCliArgs(["--write", "--out=benchmarks/local-results.json"]), { writeDefault: true, customOut: "benchmarks/local-results.json" });
  assert.deepEqual(parseBenchCliArgs(["--out", "custom.json"]), { writeDefault: false, customOut: "custom.json" });
  assert.deepEqual(parseBenchCliArgs(["--write"]), { writeDefault: true, customOut: null });
  assert.throws(() => parseBenchCliArgs(["--out="]), /Missing output file path/);
  assert.throws(() => parseBenchCliArgs(["--bogus-flag"]), /Unknown option/);

  // Shared VM helper for #1, #2, #3, #4, #5, #6
  const makeEnv16 = ({ ticketDelayMs = 15, onInnerSend = null, onFetchCall = null, fakeNowRef = null } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"] });
    const innerLog = [];
    class EvTgt {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn, o) {
        if (typeof fn !== "function") return;
        const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a);
      }
      removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        if (!ev || !ev.type) return true;
        const p = this["on" + ev.type]; if (typeof p === "function") p.call(this, ev);
        for (const e of [...(this._l.get(ev.type) || [])]) { if (e.once) this.removeEventListener(ev.type, e.fn); e.fn.call(this, ev); }
        return true;
      }
    }
    class FakeEvt { constructor(t) { this.type = t; } }
    class FakeProgEvt extends FakeEvt {
      constructor(t, init = {}) { super(t); this.lengthComputable = Boolean(init.lengthComputable); this.loaded = init.loaded || 0; this.total = init.total || 0; }
    }
    class FakeXhr16 extends EvTgt {
      constructor() {
        super();
        this.upload = new EvTgt();
        this._rs = 0; this._tmo = 0; this._rt = ""; this._hdrs = [];
        this.status = 0; this.statusText = ""; this.responseURL = ""; this.responseText = ""; this.response = ""; this.responseXML = null;
        this.withCredentials = false;
      }
      get readyState() { return this._rs; }
      get responseType() { return this._rt; }
      set responseType(v) { this._rt = String(v); }
      get timeout() { return this._tmo; }
      set timeout(v) { this._tmo = Number(v) || 0; }
      open(m, u, asyncFlag = true) {
        const prevRs = this._rs;
        this._m = m; this._u = u; this._async = asyncFlag !== false; this._rs = 1; this._hdrs = [];
        if (prevRs !== 1) this.dispatchEvent(new FakeEvt("readystatechange"));
      }
      setRequestHeader(k, v) { this._hdrs.push([k, v]); }
      abort() { this._rs = 0; }
      getResponseHeader() { return null; }
      getAllResponseHeaders() { return ""; }
      send(body) {
        const rec = { xhr: this, method: this._m, url: this._u, body, headers: [...this._hdrs], timeoutAtSend: this.timeout };
        const idx = innerLog.length;
        innerLog.push(rec);
        if (onInnerSend) onInnerSend(this, rec, idx);
      }
    }
    const ctx = vm.createContext({
      window: null, self: null,
      addEventListener() {}, removeEventListener() {},
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
      location: { origin: "https://app.example", href: "https://app.example/" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      XMLHttpRequest: FakeXhr16, Event: FakeEvt, ProgressEvent: FakeProgEvt,
      AbortController, DOMException, Headers: globalThis.Headers, Request: globalThis.Request, Response: globalThis.Response, TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder,
      URL, crypto: globalThis.crypto,
      performance: { now: () => (fakeNowRef ? fakeNowRef.now : Date.now()) },
      setTimeout, clearTimeout,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (input, init) => {
        const urlStr = typeof input === "string" ? input : input.url;
        if (urlStr.includes("/__veilbreak/ticket")) {
          if (ticketDelayMs > 0) await new Promise((r) => setTimeout(r, ticketDelayMs));
          return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ticket: "tk16", challenge: "00", difficulty: 0 }) };
        }
        if (onFetchCall) return onFetchCall(input, init);
        const headers = [];
        if (init && init.headers) init.headers.forEach((v, k) => headers.push([k, v]));
        const rec = { method: init && init.method, url: urlStr, body: init && init.body, headers, signal: init && init.signal };
        const idx = innerLog.length;
        innerLog.push(rec);
        if (onInnerSend) return onInnerSend(rec, idx);
        return { ok: true, status: 200, redirected: false, url: urlStr, headers: new Headers(), text: async () => "ok" };
      },
    });
    ctx.window = ctx; ctx.self = ctx;
    vm.runInContext(src, ctx);
    return { ctx, innerLog };
  };

  // (#1) setRequestHeader value.toString() reopening XHR attaches header to the NEW operation's inner XHR
  {
    let sent1;
    const sent1P = new Promise((r) => { sent1 = r; });
    const env = makeEnv16({
      ticketDelayMs: 5,
      onInnerSend(rec) { sent1(); return { ok: true, status: 200, redirected: false, url: rec.url, headers: new Headers(), text: async () => "ok" }; },
    });
    const x = new env.ctx.XMLHttpRequest();
    x.open("POST", "/api/first");
    x.setRequestHeader("X-Custom", {
      toString() {
        x.open("POST", "/api/second");
        return "reopen-val";
      },
    });
    x.send("hi");
    await Promise.race([sent1P, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-16 #1: Timed out waiting for inner send")), 1000))]);
    assert.equal(env.innerLog.length, 1);
    assert.ok(env.innerLog[0].url.endsWith("/api/second"), "Pass-16 #1: inner XHR MUST target reopened URL");
    assert.ok(
      env.innerLog[0].headers.some(([k, v]) => k.toLowerCase() === "x-custom" && v === "reopen-val"),
      `Pass-16 #1: reopened XHR MUST forward header applied after toString() reopen (got ${JSON.stringify(env.innerLog[0].headers)})`
    );
  }

  // (#2) Upload network error sets public XHR to readyState=4 + readystatechange BEFORE upload error/loadend, then download error/loadend
  {
    const env = makeEnv16({
      ticketDelayMs: 5,
      onInnerSend() { return Promise.reject(new TypeError("net_err")); },
    });
    const x = new env.ctx.XMLHttpRequest();
    const seq = [];
    x.addEventListener("readystatechange", () => seq.push(`rs:${x.readyState}`));
    x.upload.addEventListener("error", () => seq.push(`up:error:rs=${x.readyState}`));
    x.upload.addEventListener("loadend", () => seq.push(`up:loadend:rs=${x.readyState}`));
    x.addEventListener("error", () => seq.push(`dn:error:rs=${x.readyState}`));
    let doneRes;
    const doneP = new Promise((r) => { doneRes = r; });
    x.addEventListener("loadend", () => { seq.push(`dn:loadend:rs=${x.readyState}`); doneRes(); });
    x.open("POST", "/api/up-err");
    x.send("payload");
    await Promise.race([doneP, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-16 #2: Timed out waiting for upload failure loadend")), 1000))]);
    assert.deepEqual(
      seq,
      ["rs:1", "rs:4", "up:error:rs=4", "up:loadend:rs=4", "dn:error:rs=4", "dn:loadend:rs=4"],
      `Pass-16 #2: Upload failure listeners MUST see OPENED (1) then readyState=4 after readystatechange (got ${JSON.stringify(seq)})`
    );
  }

  // (#3) Cross-realm ArrayBuffer body is preserved as binary bytes (NOT "[object ArrayBuffer]") and copied before ticket wait
  {
    let sent3;
    const sent3P = new Promise((r) => { sent3 = r; });
    const env = makeEnv16({
      ticketDelayMs: 15,
      onInnerSend(rec) { sent3(); return { ok: true, status: 200, redirected: false, url: rec.url, headers: new Headers(), text: async () => "ok" }; },
    });
    const otherRealmAb = vm.runInNewContext(`const b = new ArrayBuffer(4); new Uint8Array(b).set([1, 2, 3, 4]); b;`);
    assert.equal(otherRealmAb instanceof vm.runInContext("ArrayBuffer", env.ctx), false, "Sanity: buffer MUST be cross-realm");
    const x = new env.ctx.XMLHttpRequest();
    x.open("POST", "/api/bin");
    x.send(otherRealmAb);
    // Mutate source buffer while ticket fetch is pending to prove eager copy!
    new Uint8Array(otherRealmAb).set([9, 9, 9, 9]);
    await Promise.race([sent3P, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-16 #3: Timed out waiting for inner send")), 1000))]);
    assert.equal(env.innerLog.length, 1);
    const sent = env.innerLog[0].body;
    assert.notEqual(typeof sent, "string", "Pass-16 #3: cross-realm ArrayBuffer MUST NOT be stringified");
    assert.deepEqual([...new Uint8Array(sent)], [1, 2, 3, 4], "Pass-16 #3: cross-realm ArrayBuffer bytes MUST be preserved and snapshotted before ticket wait");
  }

  // (#4) Positive xhr.timeout set AFTER inner fetch starts measures deadline from original sendStartTs and fires timeout!
  {
    const clock = { now: 1000 };
    let started4;
    const started4P = new Promise((r) => { started4 = r; });
    const env = makeEnv16({
      ticketDelayMs: 10,
      fakeNowRef: clock,
      onInnerSend(rec) {
        started4();
        return new Promise((_r, rej) => { if (rec.signal) rec.signal.addEventListener("abort", () => rej(new Error("aborted"))); });
      },
    });
    const x = new env.ctx.XMLHttpRequest();
    let timedOut = 0;
    let onTimeoutRes;
    const onTimeoutP = new Promise((r) => { onTimeoutRes = r; });
    x.ontimeout = () => { timedOut++; onTimeoutRes(); };
    x.open("GET", "/api/late-tmo");
    x.send(); // sendStartTs = 1000
    clock.now = 1030;
    await Promise.race([started4P, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-16 #4: Timed out waiting for inner send")), 1000))]);
    assert.equal(env.innerLog.length, 1);
    clock.now = 1080; // deadline = 1000 + 100 = 1100 -> 20ms remaining from t=1080!
    x.timeout = 100;
    const tSet = Date.now();
    const tick = setInterval(() => { clock.now = 1080 + (Date.now() - tSet); }, 5);
    try {
      await Promise.race([onTimeoutP, new Promise((r) => setTimeout(r, 250))]);
    } finally {
      clearInterval(tick);
    }
    assert.equal(timedOut, 1, "Pass-16 #4: Late positive xhr.timeout MUST fire timeout at sendStartTs + timeout");
    assert.equal(env.innerLog[0].signal.aborted, true, "Pass-16 #4: Late timeout MUST abort in-flight fetch");
  }

  // (#5) POST fetch with Request body + { body: null } preserves original Request body on first send (and skips cloning/replaying opaque Request body per Pass-34 #7)
  {
    const seen = [];
    const env = makeEnv16({
      ticketDelayMs: 2,
      async onFetchCall(input, init) {
        let bodyTxt = "";
        if (input instanceof Request) {
          bodyTxt = await new Request(input, init).text();
        } else if (init && init.body && (init.body instanceof ArrayBuffer || ArrayBuffer.isView(init.body) || Object.prototype.toString.call(init.body) === "[object ArrayBuffer]")) {
          bodyTxt = new TextDecoder().decode(init.body);
        } else if (init && typeof init.body === "string") {
          bodyTxt = init.body;
        }
        seen.push({ url: typeof input === "string" ? input : input.url, method: (init && init.method) || (input instanceof Request ? input.method : "GET"), bodyTxt });
        if (seen.length === 1) {
          return {
            ok: false, status: 403, redirected: true,
            url: "https://app.example/api/moved-null-body",
            headers: new Headers({ "x-vb-denied": "1" }),
            clone() { return this; },
            json: async () => ({ error: "VEILBREAK_DENIED" }),
          };
        }
        return { ok: true, status: 200, redirected: false, url: "https://app.example/api/moved-null-body", headers: new Headers(), text: async () => "ok" };
      },
    });
    const req = new Request("https://app.example/api/orig-null-body", { method: "POST", body: '{"keep":true}', headers: { "content-type": "application/json" } });
    const res = await env.ctx.fetch(req, { body: null });
    assert.equal(res.status, 403);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].bodyTxt, '{"keep":true}', `Pass-16 #5: { body: null } MUST preserve original Request body on first send (got ${JSON.stringify(seen[0])})`);
  }

  // (#6) Reentrant send() inside body.toString() rejects the outer send() without dispatching twice
  {
    const env = makeEnv16({ ticketDelayMs: 10 });
    const x = new env.ctx.XMLHttpRequest();
    x.open("POST", "/api/reentrant");
    assert.throws(
      () => x.send({
        toString() {
          x.send("inner-nested-body");
          return "outer-body";
        },
      }),
      (err) => err && err.name === "InvalidStateError",
      "Pass-16 #6: Outer send() MUST reject with InvalidStateError when body.toString() started a nested send()"
    );
    await new Promise((r) => setTimeout(r, 35));
    assert.equal(env.innerLog.length, 1, "Pass-16 #6: Only the nested send() may dispatch (never both)");
    assert.equal(env.innerLog[0].body, "inner-nested-body");
  }
});

test("48. Pass-17 Audit Regressions: evicted-meta OPENED synthesis, pre-await fetch snapshot, single XHR retry lifecycle, redirect-to-GET body header strip, cross-realm FormData, benchmark --out validation & timeout output preservation", async () => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const { prepareBenchOutPath, runNodeBrowserCase } = require("../benchmarks/run_live_benchmark.js");

  const makeEnv17 = ({
    mode = "strict",
    ticketDelayMs = 15,
    ticketFail = false,
    disableWeakMap = false,
    onInnerSend = null,
    onFetchCall = null,
    FormDataCtor = globalThis.FormData,
  } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"] });
    const innerLog = [];
    class EvTgt {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn, o) {
        if (typeof fn !== "function") return;
        const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a);
      }
      removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        if (!ev || !ev.type) return true;
        const p = this["on" + ev.type]; if (typeof p === "function") p.call(this, ev);
        for (const e of [...(this._l.get(ev.type) || [])]) { if (e.once) this.removeEventListener(ev.type, e.fn); e.fn.call(this, ev); }
        return true;
      }
    }
    class FakeEvt { constructor(t) { this.type = t; } }
    class FakeProgEvt extends FakeEvt {
      constructor(t, init = {}) { super(t); this.lengthComputable = Boolean(init.lengthComputable); this.loaded = init.loaded || 0; this.total = init.total || 0; }
    }
    class FakeXhr17 extends EvTgt {
      constructor() {
        super();
        this.upload = new EvTgt();
        this._rs = 0; this._tmo = 0; this._rt = ""; this._hdrs = []; this._respHdrs = {};
        this.status = 0; this.statusText = ""; this.responseURL = ""; this.responseText = ""; this.response = ""; this.responseXML = null;
        this.withCredentials = false;
      }
      get readyState() { return this._rs; }
      get responseType() { return this._rt; }
      set responseType(v) { this._rt = String(v); }
      get timeout() { return this._tmo; }
      set timeout(v) { this._tmo = Number(v) || 0; }
      open(m, u, asyncFlag = true) {
        const prevRs = this._rs;
        this._m = m; this._u = u; this._async = asyncFlag !== false; this._rs = 1; this._hdrs = [];
        // Real browser emits readystatechange only when native state transitions to OPENED (not OPENED -> OPENED)
        if (prevRs !== 1) this.dispatchEvent(new FakeEvt("readystatechange"));
      }
      setRequestHeader(k, v) { this._hdrs.push([k, v]); }
      abort() { this._rs = 0; }
      getResponseHeader(n) { return this._respHdrs[String(n).toLowerCase()] ?? null; }
      getAllResponseHeaders() { return ""; }
      send(body) {
        const rec = { xhr: this, method: this._m, url: this._u, body, headers: [...this._hdrs] };
        const idx = innerLog.length;
        innerLog.push(rec);
        if (onInnerSend) onInnerSend(this, rec, idx);
      }
    }
    const sandbox = {
      window: null, self: null,
      addEventListener() {}, removeEventListener() {},
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
      location: { origin: "https://app.example", href: "https://app.example/" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      XMLHttpRequest: FakeXhr17, Event: FakeEvt, ProgressEvent: FakeProgEvt,
      AbortController, DOMException, Headers: globalThis.Headers, Request: globalThis.Request, Response: globalThis.Response,
      FormData: FormDataCtor, URLSearchParams: globalThis.URLSearchParams, TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder,
      URL, crypto: globalThis.crypto, performance: globalThis.performance,
      setTimeout, clearTimeout,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (input, init) => {
        const urlStr = typeof input === "string" ? input : input.url;
        if (urlStr.includes("/__veilbreak/ticket")) {
          if (ticketDelayMs > 0) await new Promise((r) => setTimeout(r, ticketDelayMs));
          if (ticketFail) throw new Error("ticket_down");
          return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ticket: "tk17", challenge: "00", difficulty: 0 }) };
        }
        if (onFetchCall) return onFetchCall(input, init);
        const rec = { method: init && init.method, url: urlStr, body: init && init.body, headers: init && init.headers };
        const idx = innerLog.length;
        innerLog.push(rec);
        if (onInnerSend) return onInnerSend(rec, idx);
        return { ok: true, status: 200, redirected: false, url: urlStr, headers: new Headers(), text: async () => "ok" };
      },
    };
    if (disableWeakMap) {
      sandbox.WeakMap = function BrokenWeakMap() { throw new Error("WeakMap unavailable"); };
    }
    const ctx = vm.createContext(sandbox);
    ctx.window = ctx; ctx.self = ctx;
    vm.runInContext(src, ctx);
    return { ctx, innerLog, FakeProgEvt };
  };

  // (#7) Reusing a completed protected XHR after fallback metadata eviction STILL emits OPENED (1) readystatechange
  {
    const env = makeEnv17({
      ticketDelayMs: 0,
      disableWeakMap: true,
      onInnerSend() { return new Response("ok", { status: 200, headers: { "content-length": "2" } }); },
    });
    const target = new env.ctx.XMLHttpRequest();
    const rsLog = [];
    target.addEventListener("readystatechange", () => rsLog.push(target.readyState));
    target.open("GET", "/api/first");
    target.send();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(target.readyState, 4, "Pass-17 #7: target XHR completed with public readyState=4");
    // Fill remaining 511 fallback slots with protected OPENED requests, then open one more protected request
    // so the completed `target` is the ONLY reclaimable record and is genuinely evicted.
    for (let i = 0; i < 511; i++) {
      const filler = new env.ctx.XMLHttpRequest();
      filler.open("GET", `/api/fill-${i}`);
    }
    const evictor = new env.ctx.XMLHttpRequest();
    evictor.open("GET", "/api/evictor");
    // Opening a 513th protected OPENED request MUST fail with storage-full, proving all 512 slots hold
    // live protected fillers and `target`'s metadata record was genuinely reclaimed.
    assert.throws(() => {
      const overflow = new env.ctx.XMLHttpRequest();
      overflow.open("GET", "/api/overflow");
    }, /XHR metadata storage full/, "Pass-19 #2: Full-capacity fixture MUST prove completed target metadata was evicted");
    // Even after metadata eviction, setRequestHeader() on the DONE XHR MUST still throw InvalidStateError (Pass-19 #8)
    assert.throws(
      () => target.setRequestHeader("x-done-header", "1"),
      (e) => e && e.name === "InvalidStateError",
      "Pass-19 #8: setRequestHeader() on DONE XHR MUST throw InvalidStateError even after metadata eviction"
    );
    // Free one slot by switching `evictor` to an idle public route, then verify `target` reopens cleanly,
    // emits OPENED readystatechange exactly once, and allows subsequent header writes.
    evictor.open("GET", "/public/free");
    rsLog.length = 0;
    target.open("GET", "/api/reused");
    assert.deepEqual(rsLog, [1], `Pass-17 #7: Reopening evicted completed XHR MUST synthesize OPENED readystatechange (got ${JSON.stringify(rsLog)})`);
    assert.doesNotThrow(() => target.setRequestHeader("x-after-reopen", "1"), "Pass-19 #8: setRequestHeader() MUST succeed after a fresh open()");
  }

  // (#8) Mutating fetch options object during /ticket wait MUST NOT alter initial dispatch, ticket retry, or monitor fallback
  {
    const strictSeen = [];
    const envStrict = makeEnv17({
      mode: "strict",
      ticketDelayMs: 15,
      async onFetchCall(input, init) {
        const h = new Headers(init && init.headers);
        strictSeen.push({ method: init && init.method, body: init && init.body, custom: h.get("x-snap") });
        if (strictSeen.length === 1) {
          return { ok: false, status: 403, redirected: false, url: String(input), headers: new Headers({ "x-vb-retry-ticket": "1" }), text: async () => "" };
        }
        return { ok: true, status: 200, redirected: false, url: String(input), headers: new Headers(), text: async () => "ok" };
      },
    });
    const opts = { method: "POST", body: "orig-body", headers: { "x-snap": "orig-hdr" } };
    const p1 = envStrict.ctx.fetch("/api/snap-strict", opts);
    // Mutate caller options object synchronously while /ticket is pending
    opts.method = "PUT";
    opts.body = "mutated-body";
    opts.headers["x-snap"] = "mutated-hdr";
    const r1 = await p1;
    assert.equal(r1.status, 200);
    assert.equal(strictSeen.length, 2, "Pass-17 #8: Initial dispatch + retry MUST both execute");
    assert.deepEqual(strictSeen[0], { method: "POST", body: "orig-body", custom: "orig-hdr" }, "Pass-17 #8: Initial dispatch MUST use pre-await snapshot");
    assert.deepEqual(strictSeen[1], { method: "POST", body: "orig-body", custom: "orig-hdr" }, "Pass-17 #8: Ticket retry MUST use same pre-await snapshot");

    const monSeen = [];
    const envMon = makeEnv17({
      mode: "monitor",
      ticketDelayMs: 15,
      ticketFail: true,
      async onFetchCall(input, init) {
        const h = new Headers(init && init.headers);
        monSeen.push({ method: init && init.method, body: init && init.body, custom: h.get("x-snap") });
        return { ok: true, status: 200, redirected: false, url: String(input), headers: new Headers(), text: async () => "ok" };
      },
    });
    const monOpts = { method: "POST", body: "mon-orig", headers: { "x-snap": "mon-hdr" } };
    const pMon = envMon.ctx.fetch("/api/snap-mon", monOpts);
    monOpts.body = "mon-mutated";
    monOpts.headers["x-snap"] = "mon-hdr-mutated";
    await pMon;
    assert.deepEqual(monSeen, [{ method: "POST", body: "mon-orig", custom: "mon-hdr" }], "Pass-17 #8: Monitor fallback MUST use pre-await snapshot");
  }

  // (#9) XHR ticket retry emits single outer loadstart, suppresses post-upload-loadend retry upload events, and emits final loadend once
  {
    const env = makeEnv17({
      ticketDelayMs: 2,
      onInnerSend(_rec, idx) {
        if (idx === 0) {
          return new Response("", { status: 403, headers: { "x-vb-retry-ticket": "1" } });
        }
        return new Response("retried-ok", { status: 200, headers: { "content-length": "10" } });
      },
    });
    const x = new env.ctx.XMLHttpRequest();
    const evs = [];
    let retryDoneRes;
    const retryDoneP = new Promise((r) => { retryDoneRes = r; });
    for (const t of ["loadstart", "load", "loadend"]) x.addEventListener(t, () => { evs.push(`xhr:${t}`); if (t === "loadend") retryDoneRes(); });
    for (const t of ["loadstart", "load", "loadend"]) x.upload.addEventListener(t, () => evs.push(`up:${t}`));
    x.open("POST", "/api/retry-life");
    x.send("hello");
    await Promise.race([retryDoneP, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-17 #9: Timed out waiting for XHR retry loadend")), 1000))]);
    assert.equal(env.innerLog.length, 2, "Pass-17 #9: XHR MUST retry once on X-VB-Retry-Ticket");
    assert.deepEqual(
      evs,
      ["xhr:loadstart", "up:loadstart", "up:load", "up:loadend", "xhr:load", "xhr:loadend"],
      `Pass-17 #9: Retry MUST NOT emit second loadstart, post-loadend upload events, or duplicate final loadend (got ${JSON.stringify(evs)})`
    );
  }

  // (#14) Redirect recovery strips request-body headers when POST->GET (preserveMutate=false) and keeps them when preserving mutation (307)
  {
    const makeRedirTest = async (redirectGetHdr) => {
      const seen = [];
      const env = makeEnv17({
        ticketDelayMs: 2,
        async onFetchCall(input, init) {
          const h = new Headers(init && init.headers);
          seen.push({
            method: init && init.method,
            body: init && init.body,
            ct: h.get("content-type"),
            ce: h.get("content-encoding"),
            cl: h.get("content-language"),
            cloc: h.get("content-location"),
            keep: h.get("x-keep"),
          });
          if (seen.length === 1) {
            return {
              ok: false, status: 403, redirected: true,
              url: "https://app.example/api/dest",
              headers: new Headers(redirectGetHdr ? { "x-vb-redirect-get": "1" } : { "x-vb-denied": "1" }),
              clone() { return this; },
              json: async () => ({ error: "VEILBREAK_DENIED" }),
            };
          }
          return { ok: true, status: 200, redirected: false, url: "https://app.example/api/dest", headers: new Headers(), text: async () => "ok" };
        },
      });
      await env.ctx.fetch("/api/src", {
        method: "POST",
        body: '{"a":1}',
        headers: {
          "content-type": "application/json",
          "content-encoding": "gzip",
          "content-language": "en",
          "content-location": "/orig",
          "x-keep": "yes",
        },
      });
      return seen;
    };
    const getRedir = await makeRedirTest(true);
    assert.equal(getRedir.length, 2);
    assert.equal(getRedir[1].method, "GET");
    assert.equal(getRedir[1].body, undefined);
    assert.equal(getRedir[1].ct, null, "Pass-17 #14: POST->GET redirect MUST strip Content-Type");
    assert.equal(getRedir[1].ce, null, "Pass-17 #14: POST->GET redirect MUST strip Content-Encoding");
    assert.equal(getRedir[1].cl, null, "Pass-17 #14: POST->GET redirect MUST strip Content-Language");
    assert.equal(getRedir[1].cloc, null, "Pass-17 #14: POST->GET redirect MUST strip Content-Location");
    assert.equal(getRedir[1].keep, "yes", "Pass-17 #14: Non-body custom header MUST be preserved");

    const mutRedir = await makeRedirTest(false);
    assert.equal(mutRedir.length, 2);
    assert.equal(mutRedir[1].method, "POST");
    assert.equal(mutRedir[1].body, '{"a":1}');
    assert.equal(mutRedir[1].ct, "application/json", "Pass-17 #14: Preserved-mutation redirect MUST keep Content-Type");
    assert.equal(mutRedir[1].ce, "gzip", "Pass-17 #14: Preserved-mutation redirect MUST keep Content-Encoding");
  }

  // (#15) Cross-realm FormData body sent through protected XHR preserves multipart fields (NOT "[object FormData]")
  {
    class LocalRealmFormData extends globalThis.FormData {}
    const env = makeEnv17({ ticketDelayMs: 5, FormDataCtor: LocalRealmFormData });
    const foreignFd = new globalThis.FormData();
    foreignFd.append("user", "alice");
    foreignFd.append("role", "admin");
    assert.equal(foreignFd instanceof LocalRealmFormData, false, "Sanity: FormData MUST fail instanceof against local realm constructor");
    const x = new env.ctx.XMLHttpRequest();
    x.open("POST", "/api/form");
    x.send(foreignFd);
    // Mutate foreign FormData after send() to prove eager snapshot copy
    foreignFd.set("user", "mallory");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(env.innerLog.length, 1);
    const sent = env.innerLog[0].body;
    assert.notEqual(typeof sent, "string", "Pass-17 #15: Cross-realm FormData MUST NOT be stringified as [object FormData]");
    assert.equal(sent instanceof LocalRealmFormData, true, "Pass-17 #15: Copied body MUST be a valid FormData instance");
    assert.deepEqual([...sent.entries()], [["user", "alice"], ["role", "admin"]], "Pass-17 #15: Received multipart fields MUST match pre-send snapshot");

    // Plain spoof object with fake has()/forEach() MUST fail brand check and stringify
    const xSpoof = new env.ctx.XMLHttpRequest();
    xSpoof.open("POST", "/api/form-spoof");
    xSpoof.send({ has() { return true; }, forEach() {}, toString() { return "spoofed-obj"; } });
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(env.innerLog[1].body, "spoofed-obj", "Pass-17 #15: Plain object MUST NOT bypass FormData brand check");
  }

  // (#11 / Pass-24 #13) runNodeBrowserCase reports ERROR on timeout while preserving completed stage1+stage2 JSON as diagnostics
  {
    const tmpOutDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_bench_hang_"));
    try {
      const outPath = pathMod.join(tmpOutDir, "hang_case.json");
      const payload = JSON.stringify({
        label: "hang_case",
        stage1: { blocked: true, score: 6, threshold: 4, reasons: ["WEBDRIVER"], wcStatus: "ok", apiPassiveStatus: 403 },
        stage2: { combinedBlocked: true, clickScore: 4, clickReasons: ["TELEPORT"], apiActiveStatus: 403 },
      });
      const code = `require("node:fs").writeFileSync(${JSON.stringify(outPath)}, ${JSON.stringify(payload)}); setInterval(() => {}, 10000);`;
      const res = await runNodeBrowserCase(tmpOutDir, "hang_case", "Tier 2", "Hanging After Write", code, { timeout: 350 });
      assert.equal(res.status, "ERROR", `Pass-24 #13: Timed-out case MUST report ERROR even after writing report (got ${JSON.stringify(res)})`);
      assert.match(res.note, /ETIMEDOUT/i);
      assert.equal(res.diagnostics.stage1.score, 6, "Pass-24 #13: Posted measurements MUST be preserved as diagnostics");
      assert.equal(res.diagnostics.stage2.combinedBlocked, true);
    } finally {
      fsMod.rmSync(tmpOutDir, { recursive: true, force: true });
    }
  }

  // (#12) prepareBenchOutPath creates missing parent directories eagerly and fails fast if target is a directory
  {
    const tmpBase = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_outprep_"));
    try {
      const nestedOut = pathMod.join(tmpBase, "nested", "dir", "report.json");
      const prepared = prepareBenchOutPath(nestedOut);
      assert.equal(prepared, pathMod.resolve(nestedOut));
      assert.equal(fsMod.existsSync(pathMod.dirname(nestedOut)), true, "Pass-17 #12: Parent directory MUST be created before benchmark run");
      assert.throws(() => prepareBenchOutPath(tmpBase), /is a directory/, "Pass-17 #12: Directory path as --out MUST fail fast");
    } finally {
      fsMod.rmSync(tmpBase, { recursive: true, force: true });
    }
  }
});

test("49. Pass-18 audit regressions (timer fail, wire method, cross-realm Request/Blob, ReadableStream retry, redirected app 403, RequestInit lookup, --write default)", async () => {
  const vm = require("node:vm");
  const pathMod = require("node:path");
  const { parseBenchCliArgs, resolveBenchOutPath, DEFAULT_LOCAL_RESULTS_PATH } = require("../benchmarks/run_live_benchmark.js");

  const makeEnv18 = ({
    mode = "strict",
    ticketDelayMs = 5,
    onInnerSend = null,
    onFetchCall = null,
    setTimeoutFn = setTimeout,
    clearTimeoutFn = clearTimeout,
    RequestCtor = globalThis.Request,
    BlobCtor = globalThis.Blob,
    ReadableStreamCtor = globalThis.ReadableStream,
  } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"] });
    const innerLog = [];
    let ticketCalls = 0;
    class EvTgt {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn, o) {
        if (typeof fn !== "function") return;
        const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a);
      }
      removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        if (!ev || !ev.type) return true;
        const p = this["on" + ev.type]; if (typeof p === "function") p.call(this, ev);
        for (const e of [...(this._l.get(ev.type) || [])]) { if (e.once) this.removeEventListener(ev.type, e.fn); e.fn.call(this, ev); }
        return true;
      }
    }
    class FakeEvt { constructor(t) { this.type = t; } }
    class FakeProgEvt extends FakeEvt {
      constructor(t, init = {}) { super(t); this.lengthComputable = Boolean(init.lengthComputable); this.loaded = init.loaded || 0; this.total = init.total || 0; }
    }
    class FakeXhr18 extends EvTgt {
      constructor() {
        super();
        this.upload = new EvTgt();
        this._rs = 0; this._tmo = 0; this._rt = ""; this._hdrs = []; this._respHdrs = {};
        this.status = 0; this.statusText = ""; this.responseURL = ""; this.responseText = ""; this.response = ""; this.responseXML = null;
        this.withCredentials = false;
      }
      get readyState() { return this._rs; }
      get responseType() { return this._rt; }
      set responseType(v) { this._rt = String(v); }
      get timeout() { return this._tmo; }
      set timeout(v) { this._tmo = Number(v) || 0; }
      open(m, u, asyncFlag = true) {
        const prevRs = this._rs;
        this._m = m; this._u = u; this._async = asyncFlag !== false; this._rs = 1; this._hdrs = [];
        if (prevRs !== 1) this.dispatchEvent(new FakeEvt("readystatechange"));
      }
      setRequestHeader(k, v) { this._hdrs.push([k, v]); }
      abort() { this._rs = 0; }
      getResponseHeader(n) { return this._respHdrs[String(n).toLowerCase()] ?? null; }
      getAllResponseHeaders() { return ""; }
      send(body) {
        const rec = { xhr: this, method: this._m, url: this._u, body, headers: [...this._hdrs] };
        const idx = innerLog.length;
        innerLog.push(rec);
        if (onInnerSend) onInnerSend(this, rec, idx);
      }
    }
    const sandbox = {
      window: null, self: null,
      addEventListener() {}, removeEventListener() {},
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
      location: { origin: "https://app.example", href: "https://app.example/" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      XMLHttpRequest: FakeXhr18, Event: FakeEvt, ProgressEvent: FakeProgEvt,
      AbortController, DOMException, Headers: globalThis.Headers,
      Request: RequestCtor, Response: globalThis.Response, Blob: BlobCtor, ReadableStream: ReadableStreamCtor,
      FormData: globalThis.FormData, URLSearchParams: globalThis.URLSearchParams, TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder,
      URL, crypto: globalThis.crypto, performance: globalThis.performance,
      setTimeout: setTimeoutFn, clearTimeout: clearTimeoutFn,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (input, init) => {
        const urlStr = typeof input === "string" ? input : input.url;
        if (urlStr.includes("/__veilbreak/ticket")) {
          ticketCalls++;
          if (ticketDelayMs > 0) await new Promise((r) => setTimeout(r, ticketDelayMs));
          return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ticket: "tk18", challenge: "00", difficulty: 0 }) };
        }
        if (onFetchCall) return onFetchCall(input, init);
        const rec = { method: init && init.method, url: urlStr, body: init && init.body, headers: init && init.headers };
        const idx = innerLog.length;
        innerLog.push(rec);
        if (onInnerSend) return onInnerSend(rec, idx);
        return { ok: true, status: 200, redirected: false, url: urlStr, headers: new Headers(), text: async () => "ok" };
      },
    };
    const ctx = vm.createContext(sandbox);
    ctx.window = ctx; ctx.self = ctx;
    vm.runInContext(src, ctx);
    return { ctx, innerLog, FakeProgEvt, FakeEvt, getTicketCalls: () => ticketCalls };
  };

  // (#2) Timed XHR fails cleanly before starting /ticket if captured timer is missing or throws
  for (const [label, fn] of [["missing", null], ["throwing", () => { throw new Error("timer_broken"); }]]) {
    const env = makeEnv18({ setTimeoutFn: fn });
    const x = new env.ctx.XMLHttpRequest();
    const evs = [];
    x.onreadystatechange = () => evs.push(`rs:${x.readyState}`);
    x.onerror = () => evs.push("error");
    x.onloadend = () => evs.push("loadend");
    x.open("GET", "/api/timed-broken");
    x.timeout = 250;
    x.send();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(env.getTicketCalls(), 0, `Pass-18 #2 (${label}): MUST NOT start /ticket when deadline timer cannot be scheduled`);
    assert.equal(env.innerLog.length, 0, `Pass-18 #2 (${label}): MUST NOT dispatch inner XHR`);
    assert.deepEqual(evs, ["rs:1", "rs:4", "error", "loadend"], `Pass-18 #2 (${label}): MUST emit terminal error + loadend (got ${JSON.stringify(evs)})`);
  }

  // (#3) Extension method casing (e.g. "Report") is preserved on mutation-preserving redirect recovery while attesting canonical uppercase
  {
    const seen = [];
    const env = makeEnv18({
      async onFetchCall(input, init) {
        const h = new Headers(init && init.headers);
        const att = JSON.parse(h.get("x-vb-attest") || "{}");
        seen.push({ url: String(input), method: init && init.method, attMethod: att.m, body: init && init.body });
        if (seen.length === 1) {
          return {
            ok: false, status: 403, redirected: true, url: "https://app.example/api/report-final",
            headers: new Headers({ "x-vb-denied": "1" }),
            clone() { return this; },
            json: async () => ({ error: "VEILBREAK_DENIED" }),
          };
        }
        return { ok: true, status: 200, redirected: false, url: "https://app.example/api/report-final", headers: new Headers(), text: async () => "ok" };
      },
    });
    const r = await env.ctx.fetch("/api/report-start", { method: "Report", body: "<propfind/>" });
    assert.equal(r.status, 200);
    assert.equal(seen.length, 2, "Pass-18 #3: Extension method redirect MUST retry once");
    assert.equal(seen[0].method, "Report");
    assert.equal(seen[1].method, "Report", "Pass-18 #3: Redirect retry MUST preserve wire method casing 'Report'");
    assert.equal(seen[1].attMethod, "REPORT", "Pass-18 #3: Attestation MUST still use canonical uppercase method");
  }

  // (#4) Cross-realm Request preserves method, headers, and body without init override
  {
    class LocalRealmRequest extends globalThis.Request {}
    const seen = [];
    const env = makeEnv18({
      RequestCtor: LocalRealmRequest,
      async onFetchCall(input, init) {
        const reqObj = input instanceof globalThis.Request && init === undefined ? input : new globalThis.Request(input, init);
        seen.push({
          url: reqObj.url,
          method: reqObj.method,
          custom: reqObj.headers.get("x-xr"),
          hasTicket: Boolean(reqObj.headers.get("x-vb-ticket")),
          bodyText: await reqObj.text(),
        });
        return { ok: true, status: 200, redirected: false, url: reqObj.url, headers: new Headers(), text: async () => "ok" };
      },
    });
    const foreignReq = new globalThis.Request("https://app.example/api/xrealm-order", {
      method: "POST",
      headers: { "x-xr": "from-iframe" },
      body: '{"item":"shield"}',
    });
    assert.equal(foreignReq instanceof LocalRealmRequest, false, "Sanity: cross-realm Request fails local instanceof");
    const r = await env.ctx.fetch(foreignReq);
    assert.equal(r.status, 200);
    assert.equal(seen.length, 1);
    assert.deepEqual(seen[0], {
      url: "https://app.example/api/xrealm-order",
      method: "POST",
      custom: "from-iframe",
      hasTicket: true,
      bodyText: '{"item":"shield"}',
    }, "Pass-18 #4: Cross-realm Request MUST retain POST method, headers, and body");
  }

  // (#5) One-shot ReadableStream fetch body MUST NOT retry after 403 x-vb-retry-ticket (preserves original 403 instead of rejecting consumed stream)
  {
    let fetchCalls = 0;
    const env = makeEnv18({
      async onFetchCall(input, init) {
        fetchCalls++;
        if (init && init.body && typeof init.body.getReader === "function") {
          const reader = init.body.getReader();
          while (!(await reader.read()).done) {}
        }
        return {
          ok: false, status: 403, redirected: false, url: String(input),
          headers: new Headers({ "x-vb-retry-ticket": "1" }),
          text: async () => "retry-ticket",
        };
      },
    });
    const stream = new ReadableStream({
      start(ctrl) { ctrl.enqueue(new Uint8Array([1, 2, 3])); ctrl.close(); },
    });
    const r = await env.ctx.fetch("/api/stream-upload", { method: "POST", body: stream, duplex: "half" });
    assert.equal(fetchCalls, 1, "Pass-18 #5: Consumed ReadableStream body MUST NOT trigger automatic retry");
    assert.equal(r.status, 403, "Pass-18 #5: Caller MUST receive the original 403 response");
  }

  // (#6) Redirected ordinary application 403 (no VeilBreak marker) MUST still deliver HEADERS_RECEIVED (2), LOADING (3), and progress
  {
    const env = makeEnv18({
      onInnerSend() {
        const body = '{"error":"APP_FORBIDDEN"}';
        const r = new Response(body, { status: 403, headers: { "content-type": "application/json", "content-length": String(body.length) } });
        Object.defineProperty(r, "redirected", { value: true });
        Object.defineProperty(r, "url", { value: "https://app.example/api/redirected-app-403" });
        return r;
      },
    });
    const x = new env.ctx.XMLHttpRequest();
    const events = [];
    x.onreadystatechange = () => events.push(`rs:${x.readyState}:${x.status}`);
    x.onprogress = (e) => events.push(`prog:${e.loaded}/${e.total}`);
    x.onload = () => events.push(`load:${x.responseText}`);
    x.onloadend = () => events.push("loadend");
    x.open("GET", "/api/start-redir-app-403");
    x.send();
    await new Promise((r) => setTimeout(r, 35));
    assert.equal(env.innerLog.length, 1, "Pass-18 #6: Ordinary redirected app 403 MUST NOT retry");
    assert.deepEqual(
      events,
      ["rs:1:0", "rs:2:403", "rs:3:403", "prog:25/25", "rs:4:403", 'load:{"error":"APP_FORBIDDEN"}', "loadend"],
      `Pass-18 #6: Redirected app 403 MUST deliver held HEADERS_RECEIVED, LOADING, and progress before DONE/load (got ${JSON.stringify(events)})`
    );
  }

  // (#7) Cross-realm Blob preserves exact bytes and MIME type in BOTH protected fetch and XHR
  {
    class LocalRealmBlob extends globalThis.Blob {}
    let fetchSentBlob = null;
    const env = makeEnv18({
      BlobCtor: LocalRealmBlob,
      async onFetchCall(_input, init) {
        fetchSentBlob = init && init.body;
        return { ok: true, status: 200, redirected: false, url: "https://app.example/api/blob", headers: new Headers(), text: async () => "ok" };
      },
    });
    const payloadBytes = new Uint8Array([0x00, 0x76, 0x62, 0xff, 0x42]);
    const foreignBlob = new globalThis.Blob([payloadBytes], { type: "application/octet-stream" });
    assert.equal(foreignBlob instanceof LocalRealmBlob, false, "Sanity: cross-realm Blob fails local instanceof");
    await env.ctx.fetch("/api/blob", { method: "POST", body: foreignBlob });
    assert.equal(fetchSentBlob, foreignBlob, "Pass-18 #7: Protected fetch MUST retain original cross-realm Blob");
    assert.equal(fetchSentBlob.type, "application/octet-stream", "Pass-18 #7: Fetch Blob MIME type MUST be preserved");
    assert.deepEqual(new Uint8Array(await fetchSentBlob.arrayBuffer()), payloadBytes, "Pass-18 #7: Fetch Blob bytes MUST be preserved");

    let xhrSentBlob = null;
    let resolveInnerSend;
    const innerSent = new Promise((r) => { resolveInnerSend = r; });
    const envXhr = makeEnv18({
      BlobCtor: LocalRealmBlob,
      onInnerSend(rec) {
        xhrSentBlob = rec.body;
        resolveInnerSend();
        return new Response("ok", { status: 200 });
      },
    });
    const x = new envXhr.ctx.XMLHttpRequest();
    x.open("POST", "/api/blob-xhr");
    x.send(foreignBlob);
    let timer;
    try {
      await Promise.race([
        innerSent,
        new Promise((_, rej) => {
          timer = setTimeout(() => rej(new Error("Timed out waiting for XHR inner send")), 2000);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
    assert.equal(envXhr.innerLog.length, 1);
    assert.equal(xhrSentBlob, foreignBlob, "Pass-18 #7: Protected XHR MUST retain original cross-realm Blob (not '[object Blob]')");
    assert.equal(xhrSentBlob.type, "application/octet-stream", "Pass-18 #7: XHR Blob MIME type MUST be preserved");
    assert.deepEqual(new Uint8Array(await xhrSentBlob.arrayBuffer()), payloadBytes, "Pass-18 #7: XHR Blob bytes MUST be preserved");
  }

  // (#8) RequestInit snapshot reads inherited and non-enumerable dictionary members before /ticket await
  {
    const seen = [];
    const env = makeEnv18({
      ticketDelayMs: 15,
      async onFetchCall(_input, init) {
        const h = new Headers(init && init.headers);
        const att = JSON.parse(h.get("x-vb-attest") || "{}");
        seen.push({ method: init && init.method, attMethod: att.m, body: init && init.body, custom: h.get("x-inh") });
        return { ok: true, status: 200, redirected: false, url: "https://app.example/api/dict", headers: new Headers(), text: async () => "ok" };
      },
    });
    const proto = { method: "POST", body: "qty=2", headers: { "x-inh": "proto" } };
    const inhInit = Object.create(proto);
    const pInh = env.ctx.fetch("/api/dict-inh", inhInit);
    proto.method = "GET";
    proto.body = "qty=999";
    await pInh;
    assert.deepEqual(seen[0], { method: "POST", attMethod: "POST", body: "qty=2", custom: "proto" }, "Pass-18 #8: Inherited RequestInit members MUST be snapshotted before /ticket await");

    const nonEnumInit = {};
    Object.defineProperty(nonEnumInit, "method", { value: "PUT", enumerable: false, configurable: true });
    Object.defineProperty(nonEnumInit, "body", { value: "ne=1", enumerable: false, configurable: true });
    await env.ctx.fetch("/api/dict-ne", nonEnumInit);
    assert.equal(seen[1].method, "PUT", "Pass-18 #8: Non-enumerable RequestInit method MUST be honored");
    assert.equal(seen[1].attMethod, "PUT", "Pass-18 #8: Non-enumerable RequestInit method MUST be attested");
    assert.equal(seen[1].body, "ne=1", "Pass-18 #8: Non-enumerable RequestInit body MUST be sent");
  }

  // (#9) --write defaults to benchmarks/local-results.json and NEVER targets tracked benchmarks/results.json
  {
    const defPath = resolveBenchOutPath(parseBenchCliArgs(["--write"]));
    assert.equal(defPath, DEFAULT_LOCAL_RESULTS_PATH);
    assert.equal(pathMod.basename(defPath), "local-results.json", "Pass-18 #9: --write MUST default to local-results.json");
    assert.notEqual(pathMod.basename(defPath), "results.json", "Pass-18 #9: --write MUST NOT overwrite tracked results.json");
    assert.equal(resolveBenchOutPath(parseBenchCliArgs([])), null);
    assert.equal(resolveBenchOutPath(parseBenchCliArgs(["--out", "custom.json"])), "custom.json");
  }
});

test("50. Pass-19 audit regressions (keepalive, referrerPolicy, cross-realm URLSearchParams, XHR fail header clear, timer gen, benchmark 5xx/baseline/NODE_PATH/fast-skip)", async () => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const {
    prepareBenchOutPath,
    hasVeilBreakDecision,
    runNodeBrowserCase,
    ESM_IMPORT_HELPER,
  } = require("../benchmarks/run_live_benchmark.js");

  const makeEnv19 = ({
    ticketDelayMs = 5,
    onInnerSend = null,
    onFetchCall = null,
    clearTimeoutFn = clearTimeout,
    URLSearchParamsCtor = globalThis.URLSearchParams,
  } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"] });
    const innerLog = [];
    class EvTgt {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn, o) {
        if (typeof fn !== "function") return;
        const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a);
      }
      removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        if (!ev || !ev.type) return true;
        const p = this["on" + ev.type]; if (typeof p === "function") p.call(this, ev);
        for (const e of [...(this._l.get(ev.type) || [])]) { if (e.once) this.removeEventListener(ev.type, e.fn); e.fn.call(this, ev); }
        return true;
      }
    }
    class FakeEvt { constructor(t) { this.type = t; } }
    class FakeProgEvt extends FakeEvt {
      constructor(t, init = {}) { super(t); this.lengthComputable = Boolean(init.lengthComputable); this.loaded = init.loaded || 0; this.total = init.total || 0; }
    }
    class FakeXhr19 extends EvTgt {
      constructor() {
        super();
        this.upload = new EvTgt();
        this._rs = 0; this._tmo = 0; this._rt = ""; this._hdrs = []; this._respHdrs = {};
        this.status = 0; this.statusText = ""; this.responseURL = ""; this.responseText = ""; this.response = ""; this.responseXML = null;
        this.withCredentials = false;
      }
      get readyState() { return this._rs; }
      get responseType() { return this._rt; }
      set responseType(v) { this._rt = String(v); }
      get timeout() { return this._tmo; }
      set timeout(v) { this._tmo = Number(v) || 0; }
      open(m, u, asyncFlag = true) {
        const prevRs = this._rs;
        this._m = m; this._u = u; this._async = asyncFlag !== false; this._rs = 1; this._hdrs = [];
        if (prevRs !== 1) this.dispatchEvent(new FakeEvt("readystatechange"));
      }
      setRequestHeader(k, v) { this._hdrs.push([k, v]); }
      abort() { this._rs = 0; this._respHdrs = {}; this.status = 0; this.responseText = ""; this.response = ""; }
      getResponseHeader(n) { return this._respHdrs[String(n).toLowerCase()] ?? null; }
      getAllResponseHeaders() { return Object.entries(this._respHdrs).map(([k, v]) => `${k}: ${v}\r\n`).join(""); }
      send(body) {
        const rec = { xhr: this, method: this._m, url: this._u, body, headers: [...this._hdrs] };
        const idx = innerLog.length;
        innerLog.push(rec);
        if (onInnerSend) onInnerSend(this, rec, idx);
      }
    }
    const sandbox = {
      window: null, self: null,
      addEventListener() {}, removeEventListener() {},
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
      location: { origin: "https://app.example", href: "https://app.example/" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      XMLHttpRequest: FakeXhr19, Event: FakeEvt, ProgressEvent: FakeProgEvt,
      AbortController, DOMException, Headers: globalThis.Headers,
      Request: globalThis.Request, Response: globalThis.Response, Blob: globalThis.Blob, ReadableStream: globalThis.ReadableStream,
      FormData: globalThis.FormData, URLSearchParams: URLSearchParamsCtor, TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder,
      URL, crypto: globalThis.crypto, performance: globalThis.performance,
      setTimeout, clearTimeout: clearTimeoutFn,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (input, init) => {
        const urlStr = typeof input === "string" ? input : input.url;
        if (urlStr.includes("/__veilbreak/ticket")) {
          if (ticketDelayMs > 0) await new Promise((r) => setTimeout(r, ticketDelayMs));
          return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ticket: "tk19", challenge: "00", difficulty: 0 }) };
        }
        if (onFetchCall) return onFetchCall(input, init);
        const rec = { method: init && init.method, url: urlStr, body: init && init.body, headers: init && init.headers };
        const idx = innerLog.length;
        innerLog.push(rec);
        if (onInnerSend) return onInnerSend(rec, idx);
        return { ok: true, status: 200, redirected: false, url: urlStr, headers: new Headers(), text: async () => "ok" };
      },
    };
    const ctx = vm.createContext(sandbox);
    ctx.window = ctx; ctx.self = ctx;
    vm.runInContext(src, ctx);
    return { ctx, innerLog, FakeProgEvt, FakeEvt };
  };

  // (#1 & #5) Request keepalive carries into redirect recovery (with explicit init.keepalive precedence),
  // AND Request referrer/referrerPolicy survive initial send, ticket retry, and redirect recovery.
  {
    const retryCalls = [];
    const envRetry = makeEnv19({
      async onFetchCall(input, init) {
        // Apply init whenever supplied; when init is undefined, preserve input Request directly (WHATWG new Request(req) resets referrer/referrerPolicy).
        const reqObj = input instanceof globalThis.Request && init === undefined ? input : new globalThis.Request(input, init);
        retryCalls.push({ url: reqObj.url, referrer: reqObj.referrer, referrerPolicy: reqObj.referrerPolicy, hasTicket: Boolean(reqObj.headers.get("x-vb-ticket")) });
        if (retryCalls.length === 1) {
          return { ok: false, status: 403, redirected: false, url: reqObj.url, headers: new Headers({ "x-vb-retry-ticket": "1" }), text: async () => "" };
        }
        return { ok: true, status: 200, redirected: false, url: reqObj.url, headers: new Headers(), text: async () => "ok" };
      },
    });
    const reqRetry = new envRetry.ctx.Request("https://app.example/api/refpol-retry", {
      method: "POST",
      referrer: "https://app.example/checkout",
      referrerPolicy: "no-referrer",
    });
    const rRetry = await envRetry.ctx.fetch(reqRetry, { body: "ping" });
    assert.equal(rRetry.status, 200);
    assert.equal(retryCalls.length, 2, "Pass-19 #5: Expect initial send + ticket retry");
    assert.equal(retryCalls[0].referrer, "https://app.example/checkout", "Pass-20 #10: Initial send MUST preserve explicit Request.referrer");
    assert.equal(retryCalls[1].referrer, "https://app.example/checkout", "Pass-20 #10: Ticket retry MUST preserve explicit Request.referrer");
    assert.equal(retryCalls[0].referrerPolicy, "no-referrer", "Pass-19 #5: Initial send MUST preserve Request.referrerPolicy");
    assert.equal(retryCalls[1].referrerPolicy, "no-referrer", "Pass-19 #5: Ticket retry MUST preserve Request.referrerPolicy");
    assert.equal(retryCalls[0].hasTicket, true);
    assert.equal(retryCalls[1].hasTicket, true);

    const redirCalls = [];
    const envRedir = makeEnv19({
      async onFetchCall(input, init) {
        const reqObj = input instanceof globalThis.Request && init === undefined ? input : new globalThis.Request(input, init);
        redirCalls.push({
          url: reqObj.url,
          keepalive: reqObj.keepalive,
          referrer: reqObj.referrer,
          referrerPolicy: reqObj.referrerPolicy,
          hasTicket: Boolean(reqObj.headers.get("x-vb-ticket")),
        });
        if (redirCalls.length === 1) {
          return {
            ok: false, status: 403, redirected: true, url: "https://app.example/api/keepalive-final",
            headers: new Headers({ "x-vb-denied": "1" }),
            clone() { return this; },
            json: async () => ({ error: "VEILBREAK_DENIED" }),
          };
        }
        return { ok: true, status: 200, redirected: false, url: reqObj.url, headers: new Headers(), text: async () => "ok" };
      },
    });
    const reqKeep = new envRedir.ctx.Request("https://app.example/api/keepalive-start", {
      method: "POST",
      keepalive: true,
      referrer: "https://app.example/checkout",
      referrerPolicy: "no-referrer",
    });
    const rKeep = await envRedir.ctx.fetch(reqKeep, { body: "ping" });
    assert.equal(rKeep.status, 200);
    assert.equal(redirCalls.length, 2);
    assert.equal(redirCalls[0].referrer, "https://app.example/checkout", "Pass-20 #10: Initial redirect send MUST preserve explicit Request.referrer");
    assert.equal(redirCalls[1].keepalive, true, "Pass-19 #1: Redirect recovery MUST carry Request.keepalive=true");
    assert.equal(redirCalls[1].referrer, "https://app.example/checkout", "Pass-20 #10: Redirect recovery MUST preserve explicit Request.referrer");
    assert.equal(redirCalls[1].referrerPolicy, "no-referrer", "Pass-19 #5: Redirect recovery MUST preserve Request.referrerPolicy");
    assert.equal(redirCalls[1].hasTicket, true);

    // Explicit init.keepalive=false MUST still take precedence over Request.keepalive=true
    redirCalls.length = 0;
    const reqOverride = new envRedir.ctx.Request("https://app.example/api/keepalive-ov", { method: "POST", keepalive: true });
    await envRedir.ctx.fetch(reqOverride, { body: "ping", keepalive: false });
    assert.equal(redirCalls[1].keepalive, false, "Pass-19 #1: Explicit init.keepalive=false MUST override Request.keepalive=true in redirect recovery");
  }

  // (#3) Cross-realm URLSearchParams preserves URLSearchParams instance (form Content-Type) in BOTH fetch and XHR
  {
    class LocalRealmUsp extends globalThis.URLSearchParams {}
    let fetchBody = null;
    const env = makeEnv19({
      URLSearchParamsCtor: LocalRealmUsp,
      async onFetchCall(_input, init) {
        fetchBody = init && init.body;
        return { ok: true, status: 200, redirected: false, url: "https://app.example/api/form-usp", headers: new Headers(), text: async () => "ok" };
      },
    });
    const foreignUsp = new globalThis.URLSearchParams({ user: "alice", action: "save" });
    assert.equal(foreignUsp instanceof LocalRealmUsp, false, "Sanity: foreign URLSearchParams fails local instanceof");
    const fp = env.ctx.fetch("/api/form-usp", { method: "POST", body: foreignUsp });
    foreignUsp.set("user", "mutated");
    await fp;
    assert.equal(fetchBody instanceof LocalRealmUsp, true, "Pass-19 #3: Protected fetch MUST copy cross-realm URLSearchParams into local URLSearchParams");
    assert.equal(fetchBody.toString(), "user=alice&action=save", "Pass-19 #3: Fetch URLSearchParams MUST preserve pre-await fields");

    const foreignUsp2 = new globalThis.URLSearchParams({ k: "v1" });
    let xhrUspBody = null;
    let sentUsp2;
    const sentUsp2P = new Promise((r) => { sentUsp2 = r; });
    const envXhrUsp = makeEnv19({
      URLSearchParamsCtor: LocalRealmUsp,
      onInnerSend(rec) { xhrUspBody = rec.body; sentUsp2(); return new Response("ok", { status: 200 }); },
    });
    const x = new envXhrUsp.ctx.XMLHttpRequest();
    x.open("POST", "/api/form-usp-xhr");
    x.send(foreignUsp2);
    foreignUsp2.set("k", "mutated");
    await Promise.race([sentUsp2P, new Promise((_, rej) => setTimeout(() => rej(new Error("Pass-19 #3: Timed out waiting for XHR URLSearchParams inner send")), 1000))]);
    assert.equal(xhrUspBody instanceof LocalRealmUsp, true, "Pass-19 #3: Protected XHR MUST preserve cross-realm URLSearchParams instance");
    assert.equal(xhrUspBody.toString(), "k=v1", "Pass-19 #3: XHR URLSearchParams MUST snapshot fields before /ticket await");
  }

  // (#4) failXhr clears mirrored response headers from prior HEADERS_RECEIVED before dispatching timeout
  {
    const env = makeEnv19({
      ticketDelayMs: 2,
      onInnerSend() {
        const slowBody = new ReadableStream({ start() {} });
        return new Response(slowBody, { status: 200, headers: { "x-secret-hdr": "leaked-from-partial" } });
      },
    });
    const x = new env.ctx.XMLHttpRequest();
    let hdrAtHeaders = null;
    let allHdrsAtHeaders = "";
    let hdrDuringTimeout = "UNSET";
    let allHdrsDuringTimeout = "UNSET";
    x.onreadystatechange = () => {
      if (x.readyState === 2) {
        hdrAtHeaders = x.getResponseHeader("x-secret-hdr");
        allHdrsAtHeaders = x.getAllResponseHeaders();
      }
    };
    x.ontimeout = () => {
      hdrDuringTimeout = x.getResponseHeader("x-secret-hdr");
      allHdrsDuringTimeout = x.getAllResponseHeaders();
    };
    x.open("GET", "/api/partial-timeout");
    x.timeout = 120;
    x.send();
    for (let i = 0; i < 60 && hdrDuringTimeout === "UNSET"; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(hdrAtHeaders, "leaked-from-partial", "Pass-32 #9: HEADERS_RECEIVED MUST expose mirrored x-secret-hdr before timeout");
    assert.match(allHdrsAtHeaders, /x-secret-hdr:\s*leaked-from-partial/i, "Pass-32 #9: getAllResponseHeaders() MUST expose mirrored header at HEADERS_RECEIVED");
    assert.equal(hdrDuringTimeout, null, "Pass-19 #4: Timeout handler MUST NOT observe stale mirrored response headers");
    assert.equal(allHdrsDuringTimeout, "", "Pass-19 #4: getAllResponseHeaders() MUST return empty string on network/timeout failure");
  }

  // (#14) Stale XHR deadline does NOT time out a request after xhr.timeout is reset to 0 even when clearTimeout throws/is missing
  for (const [label, ctFn] of [["missing", null], ["throwing", () => { throw new Error("ct_broken"); }]]) {
    const env = makeEnv19({
      ticketDelayMs: 45,
      clearTimeoutFn: ctFn,
      onInnerSend() { return new Response("completed-ok", { status: 200, headers: { "content-length": "12" } }); },
    });
    const x = new env.ctx.XMLHttpRequest();
    const evs = [];
    x.ontimeout = () => evs.push("timeout");
    x.onload = () => evs.push(`load:${x.responseText}`);
    x.open("GET", "/api/reset-tmo");
    x.timeout = 20;
    x.send();
    // Immediately clear timeout to 0 while /ticket is still pending (45ms)
    x.timeout = 0;
    for (let i = 0; i < 60 && evs.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.deepEqual(evs, ["load:completed-ok"], `Pass-19 #14 (${label} clearTimeout): Resetting xhr.timeout=0 MUST invalidate stale timer generation (got ${JSON.stringify(evs)})`);
  }

  // (#11) prepareBenchOutPath refuses to overwrite tracked benchmarks/results.json
  {
    const archived = pathMod.resolve(__dirname, "..", "benchmarks", "results.json");
    assert.throws(() => prepareBenchOutPath(archived), /Refusing to overwrite tracked historical baseline/, "Pass-19 #11: --out MUST reject tracked benchmarks/results.json");
  }

  // (#12) runNodeBrowserCase skips the 2.5s poll when child fails immediately with MODULE_NOT_FOUND
  {
    const tmpOutDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_fastskip_"));
    try {
      const t0 = Date.now();
      const res = await runNodeBrowserCase(tmpOutDir, "missing_pkg", "Tier 2", "Missing Pkg", 'require("nonexistent-veilbreak-pkg-xyz");', { timeout: 5000 });
      const elapsed = Date.now() - t0;
      assert.equal(res.status, "SKIPPED_MISSING_TOOL");
      assert.ok(elapsed < 1500, `Pass-19 #12: Missing package MUST NOT wait 2.5s polling non-existent report (took ${elapsed}ms)`);
    } finally {
      fsMod.rmSync(tmpOutDir, { recursive: true, force: true });
    }
  }

  // (#13) HTTP 5xx with numeric score MUST NOT be classified as a valid VeilBreak decision / ALLOW
  {
    assert.equal(hasVeilBreakDecision({ status: 503, body: { score: 0, ok: false } }), false, "Pass-19 #13: HTTP 503 with numeric score MUST return false (ERROR, not ALLOW)");
    assert.equal(hasVeilBreakDecision({ status: 500, body: { score: 6, error: "VEILBREAK_DENIED" } }), false, "Pass-19 #13: HTTP 500 MUST return false");
    assert.equal(hasVeilBreakDecision({ status: 200, body: { ok: true, secret: "s", score: 0 } }), true, "Pass-19 #13: HTTP 200 success MUST remain accepted");
    assert.equal(hasVeilBreakDecision({ status: 403, body: { error: "VEILBREAK_DENIED", score: 6 } }), true, "Pass-19 #13: HTTP 403 VeilBreak denial MUST remain accepted");
  }

  // (#15) ESM_IMPORT_HELPER propagates initialization errors from NODE_PATH packages instead of converting them into SKIPPED_MISSING_TOOL
  {
    const tmpNp = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_np_initerr_"));
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_np_out_"));
    const prevNp = process.env.NODE_PATH;
    try {
      const pkgDir = pathMod.join(tmpNp, "broken-init-pkg");
      fsMod.mkdirSync(pkgDir, { recursive: true });
      fsMod.writeFileSync(pathMod.join(pkgDir, "package.json"), JSON.stringify({ name: "broken-init-pkg", type: "module", exports: { ".": { import: "./index.mjs" } } }));
      fsMod.writeFileSync(pathMod.join(pkgDir, "index.mjs"), 'throw new Error("NATIVE_BINDING_INIT_CRASH");\n');
      process.env.NODE_PATH = tmpNp;
      const code = `${ESM_IMPORT_HELPER}\n(async () => { await importConfiguredPkg("broken-init-pkg"); })();`;
      const res = await runNodeBrowserCase(tmpOut, "broken_init", "Tier 2", "Broken Init", code, { timeout: 5000 });
      assert.equal(res.status, "ERROR", `Pass-19 #15: NODE_PATH entry init error MUST report ERROR, not SKIPPED_MISSING_TOOL (got ${JSON.stringify(res)})`);
      assert.ok(res.note.includes("NATIVE_BINDING_INIT_CRASH"), `Pass-19 #15: Init error message MUST be surfaced (got ${res.note})`);
    } finally {
      if (prevNp === undefined) delete process.env.NODE_PATH;
      else process.env.NODE_PATH = prevNp;
      fsMod.rmSync(tmpNp, { recursive: true, force: true });
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }
});

test("51. Pass-20 audit regressions (transitive dep ERROR, raw node:http control, ESM import entry, passive 429, symlink archive guard, Win tree kill, stderr drain on close, CDP full-scan persistence, retry abort propagation, bounded redirect replay, XHR send loadstart)", async () => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const EventEmitter = require("node:events");
  const {
    prepareBenchOutPath,
    formatBenchResult,
    runNodeBrowserCase,
    ESM_IMPORT_HELPER,
    CJS_REQUIRE_HELPER,
    httpJson,
    signalProcessGroup,
    isProcessGroupAlive,
    waitServerReady,
  } = require("../benchmarks/run_live_benchmark.js");

  // (#1 & #3) Installed integration with missing transitive dependency reports ERROR (not SKIPPED_MISSING_TOOL),
  // while ESM_IMPORT_HELPER selects native ESM `import` condition over CJS `require` condition!
  {
    const tmpNp = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p20_deps_"));
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p20_out_"));
    const prevNp = process.env.NODE_PATH;
    try {
      // CJS installed integration importing missing transitive dep -> MUST be ERROR
      const cjsPkg = pathMod.join(tmpNp, "installed-cjs-pkg");
      fsMod.mkdirSync(cjsPkg, { recursive: true });
      fsMod.writeFileSync(pathMod.join(cjsPkg, "package.json"), JSON.stringify({ name: "installed-cjs-pkg", main: "./index.js" }));
      fsMod.writeFileSync(pathMod.join(cjsPkg, "index.js"), 'require("missing-transitive-dep-xyz");\n');

      // ESM installed integration importing missing transitive dep -> MUST be ERROR
      const esmPkg = pathMod.join(tmpNp, "installed-esm-pkg");
      fsMod.mkdirSync(esmPkg, { recursive: true });
      fsMod.writeFileSync(pathMod.join(esmPkg, "package.json"), JSON.stringify({ name: "installed-esm-pkg", type: "module", exports: { ".": { import: "./index.mjs" } } }));
      fsMod.writeFileSync(pathMod.join(esmPkg, "index.mjs"), 'import "missing-transitive-esm-dep-xyz";\n');

      // Dual-entry package inside a real node_modules directory to verify native ESM `import` entry wins over `require` entry!
      const dualRoot = pathMod.join(tmpNp, "dual-work");
      const dualPkg = pathMod.join(dualRoot, "node_modules", "dual-entry-pkg");
      fsMod.mkdirSync(dualPkg, { recursive: true });
      fsMod.writeFileSync(
        pathMod.join(dualPkg, "package.json"),
        JSON.stringify({ name: "dual-entry-pkg", exports: { ".": { import: "./esm.mjs", require: "./cjs.cjs" } } })
      );
      fsMod.writeFileSync(pathMod.join(dualPkg, "esm.mjs"), 'export const apiKind = "esm-import-entry";\n');
      fsMod.writeFileSync(pathMod.join(dualPkg, "cjs.cjs"), 'module.exports = { apiKind: "cjs-require-entry" };\n');

      process.env.NODE_PATH = tmpNp;
      const cjsRes = await runNodeBrowserCase(
        tmpOut,
        "cjs_trans_err",
        "Tier 2",
        "CJS Transitive Missing",
        `${CJS_REQUIRE_HELPER}\nrequireRequestedPkg("installed-cjs-pkg");`,
        { timeout: 5000 }
      );
      assert.equal(cjsRes.status, "ERROR", `Pass-20 #1: CJS missing transitive dep MUST report ERROR (got ${JSON.stringify(cjsRes)})`);

      const esmRes = await runNodeBrowserCase(
        tmpOut,
        "esm_trans_err",
        "Tier 2",
        "ESM Transitive Missing",
        `${ESM_IMPORT_HELPER}\n(async () => { await importConfiguredPkg("installed-esm-pkg"); })();`,
        { timeout: 5000 }
      );
      assert.equal(esmRes.status, "ERROR", `Pass-20 #1: ESM missing transitive dep MUST report ERROR (got ${JSON.stringify(esmRes)})`);

      // Absent integration still reports SKIPPED_MISSING_TOOL
      const absentRes = await runNodeBrowserCase(
        tmpOut,
        "absent_esm_pkg",
        "Tier 2",
        "Absent ESM Pkg",
        `${ESM_IMPORT_HELPER}\n(async () => { await importConfiguredPkg("totally-absent-vb-pkg"); })();`,
        { timeout: 5000 }
      );
      assert.equal(absentRes.status, "SKIPPED_MISSING_TOOL", `Pass-20 #1: Absent requested integration MUST remain SKIPPED_MISSING_TOOL (got ${JSON.stringify(absentRes)})`);

      // Known missing browser binary still reports SKIPPED_MISSING_TOOL
      const noBinRes = await runNodeBrowserCase(
        tmpOut,
        "missing_browser_bin",
        "Tier 2",
        "Missing Browser Bin",
        'console.error("browserType.launch: Executable doesn\'t exist at /nonexistent/chrome"); process.exit(1);',
        { timeout: 5000 }
      );
      assert.equal(noBinRes.status, "SKIPPED_MISSING_TOOL", `Pass-20 #1: Known missing browser binary MUST remain SKIPPED_MISSING_TOOL (got ${JSON.stringify(noBinRes)})`);

      // Native ESM `import` condition wins over CJS `require` condition!
      const { spawnSync } = require("node:child_process");
      const dualRun = spawnSync(
        process.execPath,
        ["-e", `${ESM_IMPORT_HELPER}\n(async () => { const m = await importConfiguredPkg("dual-entry-pkg"); console.log(m.apiKind); })();`],
        { cwd: dualRoot, encoding: "utf8" }
      );
      assert.equal(dualRun.status, 0, `Pass-20 #3: dual-entry import failed: ${dualRun.stderr}`);
      assert.equal(dualRun.stdout.trim(), "esm-import-entry", `Pass-20 #3: importConfiguredPkg MUST load ESM import entry (got ${dualRun.stdout.trim()})`);
    } finally {
      if (prevNp === undefined) delete process.env.NODE_PATH;
      else process.env.NODE_PATH = prevNp;
      fsMod.rmSync(tmpNp, { recursive: true, force: true });
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }

  // (#2 / Pass-24 #1) Raw HTTP control httpJson uses node:http without injecting Sec-Fetch-* Fetch Metadata headers and enforces deadline with test-owned guard!
  {
    const seenHdrs = [];
    const openSockets = new Set();
    const srv = http.createServer((req, res) => {
      if (req.url === "/slow") return; // deliberately hang to verify deadline
      seenHdrs.push({ ...req.headers });
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "VEILBREAK_DENIED", score: 10 }));
    });
    srv.on("connection", (sock) => {
      openSockets.add(sock);
      sock.on("close", () => openSockets.delete(sock));
    });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    try {
      const port = srv.address().port;
      const out = await httpJson(`http://127.0.0.1:${port}/api/secret`, { "User-Agent": "curl/8.5.0" });
      assert.equal(out.status, 403);
      assert.equal(out.body.error, "VEILBREAK_DENIED");
      const fetchMetaKeys = Object.keys(seenHdrs[0]).filter((k) => k.startsWith("sec-fetch-"));
      assert.deepEqual(fetchMetaKeys, [], `Pass-20 #2: Raw HTTP control MUST NOT send Fetch Metadata headers (got ${JSON.stringify(fetchMetaKeys)})`);
      let testDeadlineTimer = null;
      try {
        await assert.rejects(
          () => Promise.race([
            httpJson(`http://127.0.0.1:${port}/slow`, { "User-Agent": "curl/8.5.0" }, 120),
            new Promise((_, reject) => {
              testDeadlineTimer = setTimeout(() => reject(new Error("TEST_DEADLINE_EXCEEDED: httpJson did not settle")), 2000);
            }),
          ]),
          /HTTP request timed out/i,
          "Pass-20 #2 / Pass-24 #1: httpJson MUST enforce request deadline before test-owned deadline"
        );
      } finally {
        clearTimeout(testDeadlineTimer);
      }
    } finally {
      for (const sock of openSockets) sock.destroy();
      await new Promise((r) => srv.close(r));
    }
  }

  // (#5) formatBenchResult classifies passive HTTP 429 with stage2=null as THROTTLED, while passive 200 with stage2=null remains ERROR!
  {
    const throttled = formatBenchResult({ stage1: { wcStatus: "ok", apiPassiveStatus: 429 }, stage2: null }, "t429", "Tier 2", "Rate Limited");
    assert.equal(throttled.status, "THROTTLED", `Pass-20 #5: Passive 429 with stage2=null MUST return THROTTLED (got ${JSON.stringify(throttled)})`);
    const partial200 = formatBenchResult({ stage1: { wcStatus: "ok", apiPassiveStatus: 200 }, stage2: null }, "p200", "Tier 2", "Partial 200");
    assert.equal(partial200.status, "ERROR", `Pass-20 #5: Partial passive 200 with stage2=null MUST remain ERROR (got ${JSON.stringify(partial200)})`);
  }

  // (#6) prepareBenchOutPath rejects symlinks and parent-directory symlink aliases to benchmarks/results.json!
  {
    const tmpAlias = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_alias_guard_"));
    const benchDir = pathMod.resolve(__dirname, "..", "benchmarks");
    const archived = pathMod.join(benchDir, "results.json");
    try {
      const fileLink = pathMod.join(tmpAlias, "alias-results.json");
      let fileLinkOk = false;
      try {
        fsMod.symlinkSync(archived, fileLink);
        fileLinkOk = true;
      } catch (e) {
        if (!e || (e.code !== "EPERM" && e.code !== "EACCES" && e.code !== "ENOTSUP")) throw e;
      }
      if (fileLinkOk) {
        assert.throws(
          () => prepareBenchOutPath(fileLink),
          /Refusing to overwrite tracked historical baseline/,
          "Pass-20 #6: Direct file symlink to benchmarks/results.json MUST be rejected"
        );
      }
      const dirLink = pathMod.join(tmpAlias, "bench-dir-link");
      let dirLinkOk = false;
      try {
        fsMod.symlinkSync(benchDir, dirLink, "dir");
        dirLinkOk = true;
      } catch (e) {
        if (!e || (e.code !== "EPERM" && e.code !== "EACCES" && e.code !== "ENOTSUP")) throw e;
      }
      if (dirLinkOk) {
        assert.throws(
          () => prepareBenchOutPath(pathMod.join(dirLink, "results.json")),
          /Refusing to overwrite tracked historical baseline/,
          "Pass-20 #6: Parent directory symlink alias to benchmarks/results.json MUST be rejected"
        );
      }
    } finally {
      fsMod.rmSync(tmpAlias, { recursive: true, force: true });
    }
  }

  // (#7) Windows process-tree termination invokes tree killer and keeps group alive until tree termination completes!
  {
    let releaseKiller;
    const killerEmitter = new EventEmitter();
    const killerInvocations = [];
    const fakeChild = new EventEmitter();
    fakeChild.pid = 999999;
    fakeChild.exitCode = null;
    fakeChild.signalCode = null;
    fakeChild.kill = () => { fakeChild.exitCode = 1; };
    const killPromise = signalProcessGroup(fakeChild, "SIGTERM", {
      platform: "win32",
      winTreeKiller: (pid, sig) => {
        killerInvocations.push({ pid, sig });
        releaseKiller = () => {
          fakeChild.exitCode = 1;
          killerEmitter.emit("close", 0);
        };
        return killerEmitter;
      },
    });
    assert.deepEqual(killerInvocations, [{ pid: 999999, sig: "SIGTERM" }], "Pass-20 #7: Windows signalProcessGroup MUST invoke process-tree killer");
    let settled = false;
    killPromise.then(() => { settled = true; });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(settled, false, "Pass-20 #7: Windows tree termination MUST NOT settle before tree killer completes");
    releaseKiller();
    await killPromise;
    assert.equal(settled, true, "Pass-20 #7: Windows tree termination settles once tree killer closes");
    assert.equal(typeof isProcessGroupAlive, "function");
  }

  // (#8) waitServerReady builds early-exit diagnostic on `close` after stderr drains (preserving EADDRINUSE)!
  {
    const fakeProc = new EventEmitter();
    fakeProc.stdout = new EventEmitter();
    let stderrTail = "";
    const readyP = waitServerReady(fakeProc, 2000, () => stderrTail);
    const readyAssertion = assert.rejects(
      () => readyP,
      /EADDRINUSE/,
      "Pass-20 #8: waitServerReady MUST wait for close so trailing EADDRINUSE stderr is not lost"
    );
    // Simulate Node emitting `exit` BEFORE the last stderr chunk drains, followed by `close`!
    fakeProc.emit("exit", 1, null);
    await new Promise((r) => setTimeout(r, 15));
    stderrTail += "Error: listen EADDRINUSE: address already in use 127.0.0.1:18995\n";
    fakeProc.emit("close", 1, null);
    await readyAssertion;
  }

  // (#11) detectCdpActive fast refresh ({ skipCache: true, allowFullScan: false }) preserves unexpired full-scan evidence!
  {
    let fakeNow = 1000;
    const src = buildBrowserGateScript({ defaultMode: "strict", antiCdp: true });
    const ctx = vm.createContext({
      window: null, self: null,
      addEventListener() {}, removeEventListener() {},
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
      location: { origin: "https://app.example", href: "https://app.example/" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      Headers: globalThis.Headers, URL, crypto: globalThis.crypto, TextEncoder: globalThis.TextEncoder,
      performance: { now: () => fakeNow, getEntriesByType: () => [] },
      setTimeout, clearTimeout,
      console: { log() {}, warn() {}, error() {}, debug() {} },
    });
    ctx.window = ctx; ctx.self = ctx;
    // Inject a full-scan-only automation artifact (matches _SUS_AUTOMATION_RE, NOT in _FAST_AUTOMATION_KEYS)
    ctx.$cdc_custom_98765 = { active: true };
    vm.runInContext(src, ctx);
    const full1 = ctx.VeilBreak.detectCdpActive(true);
    assert.equal(full1.automationGlobals, true, "Pass-20 #11: Full scan MUST detect non-fast-list $cdc_custom_98765 artifact");
    assert.equal(full1.active, true);
    // Remove artifact BEFORE fast refresh so a full-scan regression cannot pass by rediscovering it!
    delete ctx.$cdc_custom_98765;
    // Advance 500ms (< 30s full-scan TTL) and call fast refresh ({ skipCache: true, allowFullScan: false })
    fakeNow += 500;
    const fastRefresh = ctx.VeilBreak.detectCdpActive({ skipCache: true, allowFullScan: false });
    assert.equal(fastRefresh.automationGlobals, true, "Pass-20 #11: Fast refresh MUST NOT overwrite unexpired full-scan positive evidence with false!");
    assert.equal(fastRefresh.active, true);
    // Subsequent cached read MUST still observe active=true
    const cachedAfter = ctx.VeilBreak.detectCdpActive(false);
    assert.equal(cachedAfter.active, true, "Pass-20 #11: Cached read after fast refresh MUST retain unexpired full-scan evidence");
    // Explicit full scan now clears evidence cleanly since the artifact is already gone!
    fakeNow += 500;
    const fullCleared = ctx.VeilBreak.detectCdpActive(true);
    assert.equal(fullCleared.automationGlobals, false, "Pass-20 #11: Explicit full scan MUST clear evidence once artifact is gone");
  }

  // (#12, #13, #14) Replacement-ticket abort propagation, bounded redirect replay (>4 MiB cap without arrayBuffer()), and XHR send() loadstart!
  {
    const makeEnv20 = ({ ticketHandler, onFetchCall, onInnerSend } = {}) => {
      const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"] });
      const innerLog = [];
      class EvTgt20 {
        constructor() { this._l = new Map(); }
        addEventListener(t, fn, o) {
          if (typeof fn !== "function") return;
          const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a);
        }
        removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
        dispatchEvent(ev) {
          if (!ev || !ev.type) return true;
          const p = this["on" + ev.type]; if (typeof p === "function") p.call(this, ev);
          for (const e of [...(this._l.get(ev.type) || [])]) { if (e.once) this.removeEventListener(ev.type, e.fn); e.fn.call(this, ev); }
          return true;
        }
      }
      class FakeEvt { constructor(t) { this.type = t; } }
      class FakeProgEvt extends FakeEvt {
        constructor(t, init = {}) { super(t); this.lengthComputable = Boolean(init.lengthComputable); this.loaded = init.loaded || 0; this.total = init.total || 0; }
      }
      class FakeXhr20 extends EvTgt20 {
        constructor() {
          super(); this.upload = new EvTgt20();
          this._rs = 0; this._tmo = 0; this._rt = ""; this._hdrs = []; this._respHdrs = {};
          this.status = 0; this.statusText = ""; this.responseURL = ""; this.responseText = ""; this.response = ""; this.responseXML = null;
          this.withCredentials = false;
        }
        get readyState() { return this._rs; }
        get responseType() { return this._rt; }
        set responseType(v) { this._rt = String(v); }
        get timeout() { return this._tmo; }
        set timeout(v) { this._tmo = Number(v) || 0; }
        open(m, u, a) {
          this._m = m; this._u = u; this._async = arguments.length < 3 ? true : Boolean(a); this._rs = 1; this._hdrs = [];
        }
        setRequestHeader(k, v) { this._hdrs.push([k, v]); }
        abort() { this._rs = 0; this.status = 0; }
        getResponseHeader(n) { return this._respHdrs[String(n).toLowerCase()] ?? null; }
        getAllResponseHeaders() { return ""; }
        send(body) {
          const rec = { xhr: this, method: this._m, url: this._u, body, headers: [...this._hdrs] };
          innerLog.push(rec);
          if (onInnerSend) onInnerSend(this, rec);
        }
      }
      let tkCount = 0;
      const sandbox = {
        window: null, self: null,
        addEventListener() {}, removeEventListener() {},
        document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
        location: { origin: "https://app.example", href: "https://app.example/" },
        navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
        XMLHttpRequest: FakeXhr20, Event: FakeEvt, ProgressEvent: FakeProgEvt,
        AbortController, DOMException, Headers: globalThis.Headers,
        Request: globalThis.Request, Response: globalThis.Response, Blob: globalThis.Blob, ReadableStream: globalThis.ReadableStream,
        FormData: globalThis.FormData, URLSearchParams: globalThis.URLSearchParams, TextEncoder: globalThis.TextEncoder,
        URL, crypto: globalThis.crypto, performance: globalThis.performance,
        setTimeout, clearTimeout,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        fetch: async (input, init) => {
          const urlStr = typeof input === "string" ? input : input.url;
          if (urlStr.includes("/__veilbreak/ticket")) {
            tkCount += 1;
            if (ticketHandler) return ticketHandler(tkCount, init);
            return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ticket: `tk20_${tkCount}`, challenge: "00", difficulty: 0 }) };
          }
          if (onFetchCall) return onFetchCall(input, init);
          const rec = { method: init && init.method, url: urlStr, body: init && init.body, withCredentials: Boolean(init && init.credentials === "include"), mode: init && init.mode };
          innerLog.push(rec);
          if (onInnerSend) return onInnerSend(rec, innerLog.length - 1);
          return { ok: true, status: 200, redirected: false, url: urlStr, headers: new Headers(), text: async () => "ok" };
        },
      };
      const ctx = vm.createContext(sandbox);
      ctx.window = ctx; ctx.self = ctx;
      vm.runInContext(src, ctx);
      return { ctx, innerLog, getTkCount: () => tkCount, FakeProgEvt, FakeEvt };
    };

    // (#12a) Abort during x-vb-retry-ticket replacement acquisition propagates sig.reason instead of returning 403!
    for (const kind of ["retry-ticket", "redirect-replay"]) {
      const ac = new AbortController();
      const customReason = new DOMException("caller cancelled replacement ticket", "AbortError");
      const envAb = makeEnv20({
        async ticketHandler(n, init) {
          if (n === 2) {
            ac.abort(customReason);
            if (init && init.signal && init.signal.aborted) throw init.signal.reason;
          }
          return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ticket: `tk_${n}`, challenge: "00", difficulty: 0 }) };
        },
        async onFetchCall(input, init) {
          const reqObj = new globalThis.Request(input, init);
          if (kind === "retry-ticket") {
            return { ok: false, status: 403, redirected: false, url: reqObj.url, headers: new Headers({ "x-vb-retry-ticket": "1" }), text: async () => "" };
          }
          return {
            ok: false, status: 403, redirected: true, url: "https://app.example/api/redir-final",
            headers: new Headers({ "x-vb-denied": "1" }),
            clone() { return this; },
            json: async () => ({ error: "VEILBREAK_DENIED" }),
          };
        },
      });
      await assert.rejects(
        () => envAb.ctx.fetch("https://app.example/api/abort-me", { method: "POST", body: "x", signal: ac.signal }),
        (err) => err === customReason,
        `Pass-20 #12 (${kind}): Caller abort during replacement ticket acquisition MUST propagate sig.reason instead of returning stale 403`
      );
    }

    // (#12b) Non-abort replacement ticket network error still falls back to previous 403!
    {
      const envFb = makeEnv20({
        async ticketHandler(n) {
          if (n === 2) throw new Error("transient ticket network drop");
          return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ticket: `tk_${n}`, challenge: "00", difficulty: 0 }) };
        },
        async onFetchCall(input, init) {
          const reqObj = new globalThis.Request(input, init);
          return { ok: false, status: 403, redirected: false, url: reqObj.url, headers: new Headers({ "x-vb-retry-ticket": "1" }), text: async () => "" };
        },
      });
      const rFb = await envFb.ctx.fetch("https://app.example/api/net-err", { method: "POST", body: "x" });
      assert.equal(rFb.status, 403, "Pass-20 #12: Non-abort replacement ticket failure MUST preserve previous 403 fallback");
    }

    // (#13 & Pass-21 #5/#16 & Pass-43 #3) Oversized (>4 MiB) Request upload NEVER buffers/tees the stream for replay,
    // full 5 MiB upload streams to completion when drained, and SDK-owned cancellation cancels the stream when ticket fails before transport!
    for (const drainFirstUpload of [false, true]) {
      let fetchCount = 0;
      let firstUploadBytes = 0;
      const envBig = makeEnv20({
        async onFetchCall(input, init) {
          fetchCount += 1;
          const reqObj = input instanceof globalThis.Request && init === undefined ? input : new globalThis.Request(input, init);
          if (drainFirstUpload && reqObj.body) {
            const rd = reqObj.body.getReader();
            for (;;) {
              const { done, value } = await rd.read();
              if (done) break;
              firstUploadBytes += value.byteLength;
            }
          }
          // Non-draining case intentionally does NOT cancel reqObj.body so transport cannot mask SDK behavior!
          return {
            ok: false, status: 403, redirected: true, url: "https://app.example/api/upload-final",
            headers: new Headers({ "x-vb-denied": "1" }),
            clone() { return this; },
            json: async () => ({ error: "VEILBREAK_DENIED" }),
          };
        },
      });
      const chunkSz = 256 * 1024; // 256 KiB x 20 = 5 MiB
      const totalChunks = 20;
      let chunksPulled = 0;
      const trackedStream = new ReadableStream({
        pull(ctrl) {
          if (chunksPulled >= totalChunks) { ctrl.close(); return; }
          chunksPulled += 1;
          ctrl.enqueue(new Uint8Array(chunkSz));
        },
      }, { highWaterMark: 0 });
      const bigReq = new envBig.ctx.Request("https://app.example/api/upload-start", { method: "POST", body: trackedStream, duplex: "half" });
      const rBig = await envBig.ctx.fetch(bigReq);
      assert.equal(rBig.status, 403, `Pass-20 #13 (drain=${drainFirstUpload}): Oversized (>4 MiB) redirect replay MUST return original 403`);
      assert.equal(fetchCount, 1, `Pass-20 #13 (drain=${drainFirstUpload}): Oversized (>4 MiB) redirect MUST NOT replay a buffered upload`);
      assert.equal(envBig.getTkCount(), 1, `Pass-20 #13 (drain=${drainFirstUpload}): Oversized redirect MUST stop before requesting a replacement ticket`);
      if (!drainFirstUpload) {
        assert.ok(chunksPulled <= 2, `Pass-43 #3: SDK MUST NOT tee or drain a Request ReadableStream when transport does not read it (pulled ${chunksPulled} chunks; at most 2 HWM=1 wrapper pre-reads allowed)`);
      } else {
        assert.equal(firstUploadBytes, totalChunks * chunkSz, "Pass-21 #16: First 5 MiB upload MUST stream to completion while skipping replay buffering");
      }
    }
    // Separate SDK-owned cancellation check: ticket failure before transport MUST cancel the Request's ReadableStream via SDK cleanup alone!
    {
      let transportCalls = 0;
      let sdkCancelled = false;
      const envSdkCancel = makeEnv20({
        async ticketHandler() {
          return { ok: false, status: 403, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ok: false }) };
        },
        async onFetchCall() {
          transportCalls += 1;
          throw new Error("transport must not be called");
        },
      });
      const srcStream = new ReadableStream({
        pull() {},
        cancel() { sdkCancelled = true; },
      }, { highWaterMark: 0 });
      const reqFail = new envSdkCancel.ctx.Request("https://app.example/api/upload-cancel", { method: "POST", body: srcStream, duplex: "half" });
      const rFail = await envSdkCancel.ctx.fetch(reqFail);
      assert.equal(rFail.status, 403);
      assert.equal(transportCalls, 0, "Pass-43 #3: Transport MUST NOT run on denied ticket");
      assert.equal(sdkCancelled, true, "Pass-43 #3: SDK cleanup MUST cancel reserved Request ReadableStream without transport involvement");
    }

    // (#14a) Protected XHR dispatches loadstart ONCE when send() starts, even if ticket acquisition fails!
    {
      const envFailLs = makeEnv20({
        async ticketHandler() { throw new Error("ticket_unavailable"); },
      });
      const x = new envFailLs.ctx.XMLHttpRequest();
      const evs = [];
      for (const t of ["loadstart", "error", "loadend"]) x.addEventListener(t, () => evs.push(t));
      x.open("GET", "/api/ls-fail");
      x.send();
      assert.deepEqual(evs, ["loadstart"], "Pass-20 #14: Protected XHR MUST dispatch loadstart synchronously during send()");
      await new Promise((r) => setTimeout(r, 25));
      assert.deepEqual(evs, ["loadstart", "error", "loadend"], `Pass-20 #14: Ticket failure MUST follow loadstart -> error -> loadend (got ${JSON.stringify(evs)})`);
    }

    // (#14b) Aborting or reopening inside loadstart listener prevents ticket acquisition!
    for (const action of ["abort", "reopen"]) {
      const envLsAbort = makeEnv20({});
      const x = new envLsAbort.ctx.XMLHttpRequest();
      x.addEventListener("loadstart", () => {
        if (action === "abort") x.abort();
        else x.open("GET", "/api/reopened-in-loadstart");
      });
      x.open("GET", "/api/ls-cancel");
      x.send();
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(envLsAbort.getTkCount(), 0, `Pass-20 #14 (${action}): ${action} inside loadstart MUST cancel before ticket acquisition`);
      assert.equal(envLsAbort.innerLog.length, 0);
    }

    // (#14c) Inner fetch completion does NOT produce a duplicate loadstart on outer XHR!
    {
      const envSingleLs = makeEnv20({
        onInnerSend(rec) {
          return { ok: true, status: 200, statusText: "OK", redirected: false, url: rec.url, headers: new Headers(), text: async () => "ok" };
        },
      });
      const x = new envSingleLs.ctx.XMLHttpRequest();
      const evs = [];
      for (const t of ["loadstart", "load", "loadend"]) x.addEventListener(t, () => evs.push(t));
      x.open("GET", "/api/ls-once");
      x.send();
      await new Promise((r) => setTimeout(r, 30));
      assert.deepEqual(evs, ["loadstart", "load", "loadend"], `Pass-20 #14: Protected XHR MUST emit loadstart exactly once (got ${JSON.stringify(evs)})`);
    }
  }
});

test("52. Pass-21 audit regressions (Windows wrapper-exits-first tree cleanup, CJS/ESM broken entry ERROR, hard-link archive guard, ports 4190/6679, CamoufoxNotInstalled skip, bounded slow-JSON redirect, Request.integrity, sync body reservation, Zone.js timer identity, cold-probe fullAutoHit, frozen XHR withCredentials)", async () => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const EventEmitter = require("node:events");
  const {
    validateBenchPort,
    prepareBenchOutPath,
    DEFAULT_LOCAL_RESULTS_PATH,
    runNodeBrowserCase,
    spawnWithProcessGroupTimeout,
    ESM_IMPORT_HELPER,
    CJS_REQUIRE_HELPER,
  } = require("../benchmarks/run_live_benchmark.js");

  // (#7) Reject WHATWG Fetch bad ports 4190 and 6679 while keeping 18995 valid
  assert.throws(() => validateBenchPort(4190), /Unsupported VB_BENCH_PORT=4190/);
  assert.throws(() => validateBenchPort(6679), /Unsupported VB_BENCH_PORT=6679/);
  assert.equal(validateBenchPort(18995), 18995);

  // (#6) Reject hard link to benchmarks/results.json by file identity while keeping ordinary benchmarks/local-results.json valid!
  {
    const benchDir = pathMod.resolve(__dirname, "..", "benchmarks");
    const archived = pathMod.join(benchDir, "results.json");
    const hardLink = pathMod.join(benchDir, `.tmp_hardlink_guard_${process.pid}_${Date.now()}.json`);
    let linked = false;
    try {
      try { fsMod.linkSync(archived, hardLink); linked = true; }
      catch (e) { if (!e || (e.code !== "EPERM" && e.code !== "EXDEV" && e.code !== "ENOTSUP")) throw e; }
      if (linked) {
        assert.throws(
          () => prepareBenchOutPath(hardLink),
          /Refusing to overwrite tracked historical baseline/,
          "Pass-21 #6: Existing hard link sharing file identity with benchmarks/results.json MUST be rejected"
        );
      }
      assert.equal(prepareBenchOutPath(DEFAULT_LOCAL_RESULTS_PATH), pathMod.resolve(DEFAULT_LOCAL_RESULTS_PATH));
    } finally {
      if (linked) try { fsMod.unlinkSync(hardLink); } catch {}
    }
  }

  // (#2) Windows wrapper exits BEFORE browser descendants: tree cleanup MUST still run and keep tracking until finished!
  {
    const killerCalls = [];
    const killerEm = new EventEmitter();
    let releaseKiller;
    let settled = false;
    const p = spawnWithProcessGroupTimeout(
      process.execPath,
      ["-e", "process.exit(0);"],
      {
        timeout: 5000,
        platform: "win32",
        winTreeKiller: (pid, sig) => {
          killerCalls.push({ pid, sig });
          releaseKiller = () => killerEm.emit("close", 0);
          return killerEm;
        },
      }
    ).then((r) => { settled = true; return r; });
    const deadline = Date.now() + 2000;
    while (killerCalls.length === 0 && Date.now() < deadline) await new Promise((r) => setTimeout(r, 15));
    assert.equal(killerCalls.length, 1, "Pass-21 #2: Windows tree cleanup MUST still run when wrapper exits first");
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(settled, false, "Pass-21 #2: Case MUST NOT settle until Windows descendant tree cleanup finishes");
    releaseKiller();
    const res = await p;
    assert.equal(res.status, 0);
  }

  // (#3, #8, #9) Broken CJS main & broken ESM NODE_PATH entry report ERROR (never SKIPPED_MISSING_TOOL); CamoufoxNotInstalled skips!
  {
    const tmpNp = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p21_pkgs_"));
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p21_out_"));
    const prevNp = process.env.NODE_PATH;
    try {
      const brokenCjs = pathMod.join(tmpNp, "broken-cjs-entry");
      fsMod.mkdirSync(brokenCjs, { recursive: true });
      fsMod.writeFileSync(pathMod.join(brokenCjs, "package.json"), JSON.stringify({ name: "broken-cjs-entry", main: "./dist/unbuilt.js" }));

      const brokenEsm = pathMod.join(tmpNp, "broken-esm-entry");
      fsMod.mkdirSync(brokenEsm, { recursive: true });
      fsMod.writeFileSync(pathMod.join(brokenEsm, "package.json"), JSON.stringify({ name: "broken-esm-entry", type: "module", exports: { ".": { import: "./dist/missing.mjs" } } }));

      process.env.NODE_PATH = tmpNp;
      const cjsRes = await runNodeBrowserCase(tmpOut, "broken_cjs_main", "Tier 2", "Broken CJS Main", `${CJS_REQUIRE_HELPER}\nrequireRequestedPkg("broken-cjs-entry");`, { timeout: 5000 });
      assert.equal(cjsRes.status, "ERROR", `Pass-21 #3: Installed CJS pkg with missing main MUST report ERROR (got ${JSON.stringify(cjsRes)})`);

      const esmRes = await runNodeBrowserCase(tmpOut, "broken_esm_entry", "Tier 2", "Broken ESM Entry", `${ESM_IMPORT_HELPER}\n(async () => { await importConfiguredPkg("broken-esm-entry"); })();`, { timeout: 5000 });
      assert.equal(esmRes.status, "ERROR", `Pass-21 #8: Installed ESM pkg on NODE_PATH with missing entry MUST report ERROR (got ${JSON.stringify(esmRes)})`);
      assert.ok(esmRes.note.includes("missing.mjs"), `Pass-21 #8: Diagnostic MUST include missing entry path (got ${esmRes.note})`);

      const camSkip = await runNodeBrowserCase(tmpOut, "cam_not_inst", "Tier 4a", "Camoufox Missing", 'console.error("CamoufoxNotInstalled: Camoufox binary is not installed"); process.exit(1);', { timeout: 5000 });
      assert.equal(camSkip.status, "SKIPPED_MISSING_TOOL", `Pass-21 #9: CamoufoxNotInstalled MUST classify as SKIPPED_MISSING_TOOL (got ${JSON.stringify(camSkip)})`);

      const camErr = await runNodeBrowserCase(tmpOut, "cam_init_err", "Tier 4a", "Camoufox Crash", 'console.error("Camoufox launch failed: bad profile permission"); process.exit(1);', { timeout: 5000 });
      assert.equal(camErr.status, "ERROR", `Pass-21 #9: Unrelated Camoufox error MUST remain ERROR (got ${JSON.stringify(camErr)})`);
    } finally {
      if (prevNp === undefined) delete process.env.NODE_PATH;
      else process.env.NODE_PATH = prevNp;
      fsMod.rmSync(tmpNp, { recursive: true, force: true });
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }

  // (#13) Zone.js timer integrity rejects forged live setTimeout/clearTimeout wrappers even when __zone_symbol__OriginalDelegate matches!
  {
    const src = buildBrowserGateScript({ defaultMode: "strict", antiCdp: false });
    const realSt = function setTimeout(fn, ms) { return globalThis.setTimeout(fn, ms); };
    const realCt = function clearTimeout(id) { return globalThis.clearTimeout(id); };
    const startupZoneSt = function zoneSetTimeout(fn, ms) { return realSt(fn, ms); };
    const startupZoneCt = function zoneClearTimeout(id) { return realCt(id); };
    const origEncode = globalThis.TextEncoder.prototype.encode;
    const origHdrSet = globalThis.Headers.prototype.set;
    const origHdrGet = globalThis.Headers.prototype.get;
    const origHdrDel = globalThis.Headers.prototype.delete;
    const VmTextEncoder = class TextEncoder { encode(s) { return origEncode.call(new globalThis.TextEncoder(), s); } };
    const VmHeaders = class Headers {
      constructor(i) { this._h = new globalThis.Headers(i); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      delete(k) { return origHdrDel.call(this._h, k); }
    };
    const vmConsole = { debug: function debug() {}, log: function log() {}, warn() {}, error() {} };
    const nativeRefs = new Set([
      vmConsole.debug, realSt, realCt,
      VmTextEncoder, VmTextEncoder.prototype.encode,
      VmHeaders, VmHeaders.prototype.set, VmHeaders.prototype.get, VmHeaders.prototype.delete,
    ]);
    class FreshEl { getAttribute() { return null; } getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; } }
    const ifrCtx = vm.createContext({
      console: { debug: vmConsole.debug },
      TextEncoder: VmTextEncoder, Headers: VmHeaders, Element: FreshEl,
      setTimeout: realSt, clearTimeout: realCt, _nativeRefs: nativeRefs,
    });
    const ifrWin = vm.runInContext(`(() => {
      const orig = Function.prototype.toString;
      const okNames = new Set(["TextEncoder","Headers","createObjectURL","revokeObjectURL","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute","Event","isTrusted","get isTrusted","debug","now","webdriver","platform","userAgent","getBoundingClientRect","encode","set","get","delete"]);
      const vmToStr = function toString() {
        if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
        return orig.call(this);
      };
      _nativeRefs.add(vmToStr); _nativeRefs.add(orig);
      Function.prototype.toString = vmToStr;
      class Navigator {}
      Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
      Object.defineProperty(Navigator.prototype, "platform", { configurable: true, get: function platform() { return "Linux x86_64"; } });
      Object.defineProperty(Navigator.prototype, "userAgent", { configurable: true, get: function userAgent() { return ${JSON.stringify(CHROME_UA)}; } });
      globalThis.Navigator = Navigator;
      globalThis.navigator = Object.create(Navigator.prototype);
      return globalThis;
    })();`, ifrCtx);
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { attachShadow() { return new ShadowRoot(); } getAttribute() { return null; } getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; } remove() {} }
    class Document extends Node {
      constructor() { super(); this._el = new Element(); this.body = new Element(); this.readyState = "complete"; this.currentScript = null; this.baseURI = "https://app.example/"; }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      addEventListener() {}
    }
    class Navigator {}
    Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
    Object.defineProperty(Navigator.prototype, "platform", { configurable: true, get: function platform() { return "Linux x86_64"; } });
    Object.defineProperty(Navigator.prototype, "userAgent", { configurable: true, get: function userAgent() { return CHROME_UA; } });
    const nav = Object.create(Navigator.prototype);
    nav.hardwareConcurrency = 8; nav.deviceMemory = 8; nav.languages = ["en-US"];
    const sandbox = {
      window: null, self: null,
      Zone: { current: { name: "<root>" }, __symbol__(n) { return "__zone_symbol__" + n; } },
      __zone_symbol__setTimeout: realSt,
      __zone_symbol__clearTimeout: realCt,
      setTimeout: startupZoneSt,
      clearTimeout: startupZoneCt,
      addEventListener() {}, removeEventListener() {},
      Document, Node, Element, HTMLIFrameElement, Navigator,
      document: new Document(),
      location: { origin: "https://app.example", href: "https://app.example/" },
      navigator: nav,
      Headers: VmHeaders, URL, crypto: globalThis.crypto, TextEncoder: VmTextEncoder,
      performance: { now: function now() { return 1000; }, getEntriesByType: () => [] },
      console: vmConsole, _nativeRefs: nativeRefs,
    };
    const ctx = vm.createContext(sandbox);
    ctx.window = ctx; ctx.self = ctx;
    vm.runInContext(`(() => {
      const orig = Function.prototype.toString;
      const okNames = new Set(["TextEncoder","Headers","createObjectURL","revokeObjectURL","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute","Event","isTrusted","get isTrusted","debug","now","webdriver","platform","userAgent","getBoundingClientRect","encode","set","get","delete"]);
      const vmToStr = function toString() {
        if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
        return orig.call(this);
      };
      _nativeRefs.add(vmToStr); _nativeRefs.add(orig);
      Function.prototype.toString = vmToStr;
    })();`, ctx);
    vm.runInContext(src, ctx);
    const beforeTamper = await ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
    assert.equal(beforeTamper.reasons.includes("NATIVE_FUNCTION_TAMPERED"), false, `Pass-21 #13: Startup Zone.js timer wrapper MUST remain accepted (got reasons=${JSON.stringify(beforeTamper.reasons)})`);
    assert.equal(beforeTamper.blocked, false, "Pass-21 #13: Startup Zone.js context MUST NOT be blocked");
    // Swap live setTimeout with a brand-new forged wrapper while keeping __zone_symbol__setTimeout pointing to realSt!
    ctx.setTimeout = function forgedSetTimeout(fn, ms) { return realSt(fn, ms); };
    const afterStTamper = await ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
    assert.equal(afterStTamper.reasons.includes("NATIVE_FUNCTION_TAMPERED"), true, `Pass-21 #13: Forged live setTimeout wrapper MUST be rejected (got reasons=${JSON.stringify(afterStTamper.reasons)})`);
    assert.equal(afterStTamper.blocked, true);
    // Restore setTimeout and forge clearTimeout while keeping __zone_symbol__clearTimeout pointing to realCt!
    ctx.setTimeout = startupZoneSt;
    ctx.clearTimeout = function forgedClearTimeout(id) { return realCt(id); };
    const afterCtTamper = await ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
    assert.equal(afterCtTamper.reasons.includes("NATIVE_FUNCTION_TAMPERED"), true, `Pass-21 #13: Forged live clearTimeout wrapper MUST be rejected (got reasons=${JSON.stringify(afterCtTamper.reasons)})`);
    assert.equal(afterCtTamper.blocked, true);
  }

  // (#14) Cold hardware probe sets _fullAutoHit together with _lastFullAutoScanTs so fast refresh retains full-scan artifact!
  {
    let fakeNow = 2000;
    const src = buildBrowserGateScript({ defaultMode: "strict", antiCdp: true });
    const ctx = vm.createContext({
      window: null, self: null,
      addEventListener() {}, removeEventListener() {},
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
      location: { origin: "https://app.example", href: "https://app.example/" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
      Headers: globalThis.Headers, URL, crypto: globalThis.crypto, TextEncoder: globalThis.TextEncoder,
      performance: { now: () => fakeNow, getEntriesByType: () => [] },
      setTimeout, clearTimeout,
      console: { log() {}, warn() {}, error() {}, debug() {} },
    });
    ctx.window = ctx; ctx.self = ctx;
    ctx.$cdc_cold_probe_777 = 1;
    vm.runInContext(src, ctx);
    const coldRes = await ctx.VeilBreak.verify({ mode: "strict", antiCdp: true });
    assert.equal(coldRes.details.automationGlobalArtifact, true, "Pass-21 #14: Cold hardware probe detects $cdc_cold_probe_777");
    delete ctx.$cdc_cold_probe_777;
    fakeNow += 500;
    const fastAfterCold = ctx.VeilBreak.detectCdpActive({ skipCache: true, allowFullScan: false });
    assert.equal(fastAfterCold.automationGlobals, true, "Pass-21 #14: Fast refresh after cold hardware probe MUST preserve _fullAutoHit even after artifact removal");
    assert.equal(fastAfterCold.active, true);
  }

  // (#10, #11, #12, #15) Bounded slow-JSON 403 return, Request.integrity redirect recovery, sync Request body reservation, and frozen XHR withCredentials!
  {
    const makeEnv21 = ({ ticketDelayMs = 15, onFetchCall, onInnerSend, protoWc = false } = {}) => {
      const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"] });
      const innerLog = [];
      class EvTgt21 {
        constructor() { this._l = new Map(); }
        addEventListener(t, fn, o) { if (typeof fn !== "function") return; const a = this._l.get(t) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(t, a); }
        removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
        dispatchEvent(ev) {
          if (!ev || !ev.type) return true;
          const p = this["on" + ev.type]; if (typeof p === "function") p.call(this, ev);
          for (const e of [...(this._l.get(ev.type) || [])]) { if (e.once) this.removeEventListener(ev.type, e.fn); e.fn.call(this, ev); }
          return true;
        }
      }
      class FakeEvt { constructor(t) { this.type = t; } }
      class FakeProgEvt extends FakeEvt {
        constructor(t, init = {}) { super(t); this.lengthComputable = Boolean(init.lengthComputable); this.loaded = init.loaded || 0; this.total = init.total || 0; }
      }
      class FakeXhr21 extends EvTgt21 {
        constructor() {
          super(); this.upload = new EvTgt21();
          this._rs = 0; this._tmo = 0; this._rt = ""; this._hdrs = []; this._respHdrs = {}; this._wc = false;
          this.status = 0; this.statusText = ""; this.responseURL = ""; this.responseText = ""; this.response = ""; this.responseXML = null;
          if (!protoWc) this.withCredentials = false;
        }
        get readyState() { return this._rs; }
        get responseType() { return this._rt; }
        set responseType(v) { this._rt = String(v); }
        get timeout() { return this._tmo; }
        set timeout(v) { this._tmo = Number(v) || 0; }
        open(m, u, a) { this._m = m; this._u = u; this._async = arguments.length < 3 ? true : Boolean(a); this._rs = 1; this._hdrs = []; }
        setRequestHeader(k, v) { this._hdrs.push([k, v]); }
        abort() { this._rs = 0; this.status = 0; }
        getResponseHeader(n) { return this._respHdrs[String(n).toLowerCase()] ?? null; }
        getAllResponseHeaders() { return ""; }
        send(body) {
          const rec = { xhr: this, method: this._m, url: this._u, body, withCredentials: this.withCredentials };
          innerLog.push(rec);
          if (onInnerSend) onInnerSend(this, rec, innerLog.length - 1);
        }
      }
      if (protoWc) {
        Object.defineProperty(FakeXhr21.prototype, "withCredentials", {
          get() { return this._wc; },
          set(v) { this._wc = Boolean(v); },
          configurable: true,
          enumerable: true,
        });
      }
      let tkN = 0;
      const sandbox = {
        window: null, self: null,
        addEventListener() {}, removeEventListener() {},
        document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: null, addEventListener() {}, createElement() { return {}; } },
        location: { origin: "https://app.example", href: "https://app.example/" },
        navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8, languages: ["en-US"] },
        XMLHttpRequest: FakeXhr21, Event: FakeEvt, ProgressEvent: FakeProgEvt,
        AbortController, DOMException, Headers: globalThis.Headers,
        Request: globalThis.Request, Response: globalThis.Response, Blob: globalThis.Blob, ReadableStream: globalThis.ReadableStream,
        FormData: globalThis.FormData, URLSearchParams: globalThis.URLSearchParams, TextEncoder: globalThis.TextEncoder,
        TextDecoder: globalThis.TextDecoder,
        URL, crypto: globalThis.crypto, performance: globalThis.performance,
        setTimeout, clearTimeout,
        console: { log() {}, warn() {}, error() {}, debug() {} },
        fetch: async (input, init) => {
          const urlStr = typeof input === "string" ? input : input.url;
          if (urlStr.includes("/__veilbreak/ticket")) {
            tkN += 1;
            if (ticketDelayMs > 0) await new Promise((r) => setTimeout(r, ticketDelayMs));
            return { ok: true, status: 200, headers: new Headers({ "content-type": "application/json" }), json: async () => ({ ticket: `tk21_${tkN}`, challenge: "00", difficulty: 0 }) };
          }
          if (onFetchCall) return onFetchCall(input, init);
          const rec = { method: init && init.method, url: urlStr, body: init && init.body, withCredentials: Boolean(init && init.credentials === "include"), mode: init && init.mode };
          innerLog.push(rec);
          if (onInnerSend) return onInnerSend(rec, innerLog.length - 1);
          return { ok: true, status: 200, redirected: false, url: urlStr, headers: new Headers(), text: async () => "ok" };
        },
      };
      const ctx = vm.createContext(sandbox);
      ctx.window = ctx; ctx.self = ctx;
      vm.runInContext(src, ctx);
      return { ctx, innerLog, FakeProgEvt, FakeEvt };
    };

    // (#10) Slow-streaming non-VeilBreak JSON 403 redirect returns promptly (~150ms) without waiting for stream end!
    {
      let streamClosed = false;
      const slowTimers = [];
      const envSlow = makeEnv21({
        ticketDelayMs: 1,
        async onFetchCall() {
          const slowBody = new ReadableStream({
            start(ctrl) {
              ctrl.enqueue(new TextEncoder().encode('{"partial":'));
              const tm = setTimeout(() => { streamClosed = true; try { ctrl.enqueue(new TextEncoder().encode('true}')); ctrl.close(); } catch {} }, 2500);
              tm.unref();
              slowTimers.push(tm);
            },
          });
          const respObj = new globalThis.Response(slowBody, { status: 403, headers: { "content-type": "application/json" } });
          Object.defineProperty(respObj, "redirected", { value: true });
          Object.defineProperty(respObj, "url", { value: "https://app.example/api/slow-app-403" });
          return respObj;
        },
      });
      const t0 = Date.now();
      const rSlow = await envSlow.ctx.fetch("https://app.example/api/slow-start");
      const elapsed = Date.now() - t0;
      for (const tm of slowTimers) clearTimeout(tm);
      assert.equal(rSlow.status, 403);
      assert.equal(streamClosed, false, "Pass-21 #10: Must return before the 2.5s slow JSON stream finishes");
      assert.ok(elapsed < 800, `Pass-21 #10: Bounded JSON check MUST return promptly (took ${elapsed}ms)`);
    }

    // (#11) Request.integrity survives redirect recovery and explicit init.integrity overrides it!
    {
      const seenInt = [];
      const envInt = makeEnv21({
        ticketDelayMs: 1,
        async onFetchCall(input, init) {
          const reqObj = input instanceof globalThis.Request && init === undefined ? input : new globalThis.Request(input, init);
          seenInt.push(reqObj.integrity);
          if (seenInt.length % 2 === 1) {
            return {
              ok: false, status: 403, redirected: true, url: "https://app.example/api/int-final",
              headers: new Headers({ "x-vb-denied": "1" }),
              clone() { return this; },
              json: async () => ({ error: "VEILBREAK_DENIED" }),
            };
          }
          return { ok: true, status: 200, redirected: false, url: reqObj.url, headers: new Headers(), text: async () => "ok" };
        },
      });
      const reqInt = new envInt.ctx.Request("https://app.example/api/int-start", { mode: "same-origin", integrity: "sha256-OriginalHash==" });
      await envInt.ctx.fetch(reqInt);
      assert.deepEqual(seenInt, ["sha256-OriginalHash==", "sha256-OriginalHash=="], "Pass-21 #11: Request.integrity MUST survive redirect recovery");
      const reqInt2 = new envInt.ctx.Request("https://app.example/api/int-start2", { mode: "same-origin", integrity: "sha256-OriginalHash==" });
      await envInt.ctx.fetch(reqInt2, { integrity: "sha256-OverrideHash==" });
      assert.deepEqual(seenInt.slice(-2), ["sha256-OverrideHash==", "sha256-OverrideHash=="], "Pass-21 #11: Explicit init.integrity MUST override Request.integrity on redirect recovery");
    }

    // (#12) Synchronous body reservation before ticket await AND leaving input Request untouched when init.body overrides it!
    {
      const bodies = [];
      const envRes = makeEnv21({
        ticketDelayMs: 20,
        async onFetchCall(input, init) {
          const reqObj = input instanceof globalThis.Request && init === undefined ? input : new globalThis.Request(input, init);
          bodies.push(await reqObj.text());
          return { ok: true, status: 200, redirected: false, url: reqObj.url, headers: new Headers(), text: async () => "ok" };
        },
      });
      const reqOrig = new envRes.ctx.Request("https://app.example/api/reserve", { method: "POST", body: "secret-body" });
      const pFetch = envRes.ctx.fetch(reqOrig);
      assert.equal(reqOrig.bodyUsed, true, "Pass-21 #12: fetch(request) MUST reserve input Request body synchronously before /ticket await");
      await assert.rejects(() => reqOrig.text(), /usable|already/i, "Pass-21 #12: Reading original Request while /ticket is pending MUST reject");
      await pFetch;
      assert.equal(bodies[0], "secret-body", "Pass-21 #12: Reserved body MUST be sent intact");

      const reqOverride = new envRes.ctx.Request("https://app.example/api/reserve-ov", { method: "POST", body: "untouched-orig" });
      const pOv = envRes.ctx.fetch(reqOverride, { body: "replacement-body" });
      assert.equal(reqOverride.bodyUsed, false, "Pass-21 #12: When init.body supplies replacement, original Request body MUST remain untouched");
      assert.equal(await reqOverride.text(), "untouched-orig");
      await pOv;
      assert.equal(bodies[1], "replacement-body");
    }

    // (#15) Protected XHR allows withCredentials before send(), rejects mutation after send() with InvalidStateError,
    // and preserves captured withCredentials across initial send AND ticket retry (both prototype-accessor and own-property XHR)!
    for (const protoWc of [true, false]) {
      const envWc = makeEnv21({
        ticketDelayMs: 15,
        protoWc,
        onInnerSend(_rec, idx) {
          if (idx === 0) return new Response("", { status: 403, headers: { "x-vb-retry-ticket": "1" } });
          return new Response("ok", { status: 200 });
        },
      });
      const x = new envWc.ctx.XMLHttpRequest();
      x.open("POST", "/api/wc-freeze");
      x.withCredentials = true; // Allowed before send()
      assert.equal(x.withCredentials, true);
      x.send("{}");
      assert.throws(
        () => { x.withCredentials = false; },
        (e) => e && e.name === "InvalidStateError",
        `Pass-21 #15 (protoWc=${protoWc}): Mutating withCredentials while protected XHR is pending MUST throw InvalidStateError`
      );
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(envWc.innerLog.length, 2, `Pass-21 #15 (protoWc=${protoWc}): Expect initial send + ticket retry`);
      assert.equal(envWc.innerLog[0].withCredentials, true);
      assert.equal(envWc.innerLog[1].withCredentials, true, `Pass-21 #15 (protoWc=${protoWc}): Captured withCredentials MUST persist across retry`);
    }
  }
});
