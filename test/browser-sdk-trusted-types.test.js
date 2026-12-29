"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");

const {
  buildBrowserGateScript,
  createVeilBreakMiddleware,
} = require("../src/index.js");

const { CHROME_UA } = require("./helpers.js");

test("61. Pass-31 audit regressions (fRs timeout rechecks XHR ownership after abort callback reopen, Fetch brand-checks Request and converts non-Request input once, upload.progress reopen stops old upload load/loadend, HTML document <meta charset> detection, Safari WebGL privacy exemption recovery after CDP expiry, non-Linux POSIX unconfirmed containment, Windows .cmd/.bat browser override rejection)", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const {
    spawnWithProcessGroupTimeout,
    terminateTrackedChildren,
    resolveBrowserBin,
  } = require("../benchmarks/run_live_benchmark.js");

  const mkEnv31 = ({
    fetchImpl,
    userAgent = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    platform = "Linux x86_64",
    webglNoisy = false,
    cdpGetterActive = null,
    mode = "strict",
    allowDevTools = false,
  } = {}) => {
    const src = buildBrowserGateScript({
      basePath: "/__veilbreak",
      defaultMode: mode,
      protectedPaths: ["/api"],
      antiCdp: true,
      allowDevTools,
      includeTicketPow: false,
      autoBlockPage: false,
    });
    const calls = [];
    let fakeNow = 1000;
    const advanceNow = (ms) => {
      fakeNow += Number(ms);
      return fakeNow;
    };
    let nativeAborts = 0;
    class EventTarget31 {
      constructor() { this._l = new Map(); }
      addEventListener(tp, fn) { if (typeof fn !== "function") return; let s = this._l.get(tp); if (!s) { s = new Set(); this._l.set(tp, s); } s.add(fn); }
      removeEventListener(tp, fn) { const s = this._l.get(tp); if (s) s.delete(fn); }
      dispatchEvent(ev) { const s = this._l.get(ev.type); if (s) for (const fn of [...s]) fn.call(this, ev); const oh = this["on" + ev.type]; if (typeof oh === "function") oh.call(this, ev); return true; }
    }
    class XMLHttpRequestUpload extends EventTarget31 {}
    class MockXhr31 extends EventTarget31 {
      constructor() { super(); this.readyState = 0; this.status = 0; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new XMLHttpRequestUpload(); }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; this.dispatchEvent(new ctx.Event("readystatechange")); }
      setRequestHeader() {}
      overrideMimeType() {}
      abort() { nativeAborts += 1; this.readyState = 0; }
      send() {}
      getResponseHeader() { return null; }
      getAllResponseHeaders() { return ""; }
    }
    const parsedDocs = [];
    class DOMParser {
      parseFromString(str, type) {
        const d = { parsedText: str, mimeType: type, documentElement: { localName: "html" }, getElementsByTagName: () => [], getElementsByTagNameNS: () => [] };
        parsedDocs.push(d);
        return d;
      }
    }
    const fakeGlProto = {
      DITHER: 0x0bd0,
      MAX_TEXTURE_SIZE: 0x0d33,
      UNMASKED_RENDERER_WEBGL: 0x9246,
      UNMASKED_VENDOR_WEBGL: 0x9245,
      RGBA: 0x1908,
      UNSIGNED_BYTE: 0x1401,
      COLOR_BUFFER_BIT: 0x4000,
      disable() {},
      getExtension() { return { UNMASKED_RENDERER_WEBGL: 0x9246, UNMASKED_VENDOR_WEBGL: 0x9245 }; },
      getParameter(p) { return p === 0x9246 ? "Apple GPU" : "Apple Inc."; },
      clearColor() {},
      clear() {},
      readPixels(_x, _y, w, h, _f, _t, buf) {
        buf.fill(128);
        if (webglNoisy && buf.length >= 8) {
          buf[0] = 127; buf[1] = 128; buf[2] = 129; buf[3] = 255;
          buf[4] = 130; buf[5] = 127; buf[6] = 128; buf[7] = 255;
        }
      },
      getSupportedExtensions() { return Array.from({ length: 35 }, (_, i) => `EXT_${i}`); },
    };
    const fakeGl = Object.create(fakeGlProto);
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
      location: { origin: "https://app.example", href: "https://app.example/page", pathname: "/page" },
      screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040 },
      innerWidth: 1280, innerHeight: 800, outerWidth: 1296, outerHeight: 880, screenX: 10, screenY: 10, devicePixelRatio: 1,
      document: {
        baseURI: "https://app.example/page",
        readyState: "complete",
        documentElement: fakeDocEl,
        body: null,
        createElement(tag) {
          const tl = String(tag).toLowerCase();
          if (tl === "iframe") return Object.assign(Object.create(iframeProto), { style: {} });
          if (tl === "canvas") {
            return {
              width: 32, height: 32,
              getContext(kind) {
                if (kind === "2d") return Object.assign(Object.create(c2dProto), { fillStyle: "" });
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
      URL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, TextEncoder, TextDecoder, AbortController, DOMException, DOMParser,
      Event: class Event { constructor(tp) { this.type = tp; } },
      ProgressEvent: class ProgressEvent { constructor(tp, o = {}) { this.type = tp; Object.assign(this, o); } },
      XMLHttpRequest: MockXhr31,
      XMLHttpRequestUpload,
      crypto: globalThis.crypto,
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : (input && input.url ? input.url : String(input));
        if (u.endsWith("/__veilbreak/ticket")) {
          return new Response(JSON.stringify({ ok: true, ticket: "tk31_ok", challenge: "00", difficulty: 0, mode }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        calls.push({ input, init, url: u });
        return fetchImpl ? fetchImpl(input, init, calls.length) : new Response("ok", { status: 200 });
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    ctx.__cdpActiveFn = cdpGetterActive;
    vm.runInContext(`(() => {
      function Navigator() {}
      const nGetters = {
        get webdriver() { return false; },
        get platform() { return ${JSON.stringify(platform)}; },
        get userAgent() { return ${JSON.stringify(userAgent)}; },
      };
      for (const k of ["webdriver", "platform", "userAgent"]) {
        Object.defineProperty(Navigator.prototype, k, Object.getOwnPropertyDescriptor(nGetters, k));
      }
      const nav = Object.create(Navigator.prototype);
      nav.hardwareConcurrency = 8; nav.deviceMemory = 8; nav.maxTouchPoints = 0; nav.languages = ["en-US", "en"]; nav.language = "en-US";
      globalThis.Navigator = Navigator; globalThis.navigator = nav;
      const dbgBox = { debug(v) { if (globalThis.__cdpActiveFn && globalThis.__cdpActiveFn() && v && typeof v === "object") { void v.stack; } } };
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
      globalThis.__okN31 = new Set([
        dbg, wdGet, plGet, uaGet, ceFn, apFn, pnFn, stFn, ctFn,
        Event, Headers, Headers.prototype.set, Headers.prototype.get, Headers.prototype.delete,
        TextEncoder, TextEncoder.prototype.encode, URL, URL.createObjectURL, Blob,
      ]);
      globalThis.__okG31 = new Set([wdGet, plGet, uaGet]);
      const tsBox = { toString() {
        if (this === tsBox.toString) return "function toString() { [native code] }";
        if (globalThis.__okN31.has(this)) return "function " + (globalThis.__okG31.has(this) ? "get " : "") + (this.name || "").replace(/^get\\s+/, "") + "() { [native code] }";
        return origTs.call(this);
      } };
      Function.prototype.toString = tsBox.toString;
      globalThis.__okN31.add(Function.prototype.toString);
    })();`, ctx);
    const cwGet31 = Object.getOwnPropertyDescriptor(iframeProto, "contentWindow").get;
    ctx.__okN31.add(cwGet31);
    ctx.__okG31.add(cwGet31);
    ctx.__okN31.add(freshIframeWin.Function.prototype.toString);
    freshIframeWin.__okN = ctx.__okN31;
    freshIframeWin.__okG = ctx.__okG31;
    vm.runInContext(src, ctx);
    return { ctx, calls, parsedDocs, getNativeAborts: () => nativeAborts, advanceNow };
  };

  await t.test("61.1 (#2 & Pass-36 #7) XHR timeout rechecks ownership after rstH() so replacement open() inside abort listener is not aborted or forced to readyState=4", async () => {
    let xhrRef = null;
    let abortsBeforeReopen = 0;
    let reopenedInAbort = false;
    let markAbortRan = null;
    const abortRanP = new Promise((r) => { markAbortRan = r; });
    const env = mkEnv31({
      fetchImpl: (_input, init) => new Promise((_resolve, reject) => {
        if (init && init.signal) {
          init.signal.addEventListener("abort", () => {
            abortsBeforeReopen = env.getNativeAborts();
            // Replacement operation opened synchronously inside the Fetch abort listener triggered by timeout's rstH(m)
            xhrRef.open("GET", "/api/replacement-after-timeout", true);
            reopenedInAbort = true;
            if (markAbortRan) markAbortRan();
            reject(new Error("aborted"));
          });
        }
      }),
    });
    const xhr = new env.ctx.XMLHttpRequest();
    xhrRef = xhr;
    const events = [];
    xhr.addEventListener("timeout", () => events.push("timeout"));
    xhr.addEventListener("loadend", () => events.push("loadend"));
    xhr.open("POST", "/api/slow-timeout", true);
    xhr.timeout = 600;
    xhr.send("body");
    let abortWatchdog;
    try {
      await Promise.race([
        abortRanP,
        new Promise((_, rej) => {
          abortWatchdog = setTimeout(() => rej(new Error("Pass-36 #7: Timeout abort callback never ran")), 3000);
        }),
      ]);
    } finally {
      clearTimeout(abortWatchdog);
    }
    await new Promise((r) => setTimeout(r, 40));
    assert.equal(reopenedInAbort, true, "Pass-36 #7: Replacement xhr.open() MUST have run inside timeout Fetch abort callback");
    assert.equal(xhr.readyState, 1, `Pass-31 #2: Replacement operation opened inside timeout abort callback MUST stay in OPENED (readyState=1), got ${xhr.readyState}`);
    assert.equal(env.getNativeAborts(), abortsBeforeReopen, "Pass-31 #2: Timeout handler MUST NOT call native abort() on the replacement operation");
    assert.deepEqual(events, [], `Pass-31 #2: Stale timeout/loadend MUST NOT fire on replacement operation (got ${JSON.stringify(events)})`);
  });

  await t.test("61.2 (#6) Fetch brand-checks Request and uses single Fetch string conversion for classification and dispatch", async () => {
    const env = mkEnv31({
      fetchImpl: async () => new Response("ok", { status: 200 }),
    });
    // (a) Non-Request object with misleading .url + toString() -> protected endpoint /api/real
    let strCalls1 = 0;
    const fakeObj1 = {
      url: "https://app.example/api/wrong-endpoint",
      toString() { strCalls1 += 1; return "/api/real-endpoint"; },
    };
    const r1 = await env.ctx.window.fetch(fakeObj1, { method: "POST", body: "x" });
    assert.equal(r1.status, 200);
    assert.equal(strCalls1, 1, `Pass-31 #6: Non-Request input string conversion MUST run once (got ${strCalls1})`);
    assert.equal(env.calls[0].url, "https://app.example/api/real-endpoint", `Pass-31 #6: Fetch MUST dispatch to string-converted URL, NOT .url property (got ${env.calls[0].url})`);
    assert.ok(env.calls[0].init.headers.get("x-vb-ticket"), "Pass-31 #6: String-converted protected URL MUST still be attested");

    // (b) Non-Request object whose .url is protected but toString() is unprotected -> single string conversion, passthrough unattested
    let strCalls2 = 0;
    const fakeObj2 = {
      url: "https://app.example/api/protected-decoy",
      toString() { strCalls2 += 1; return "/public/open"; },
    };
    const r2 = await env.ctx.window.fetch(fakeObj2, { method: "GET" });
    assert.equal(r2.status, 200);
    assert.equal(strCalls2, 1, `Pass-31 #6: Passthrough non-Request input MUST invoke toString() once (got ${strCalls2})`);
    assert.equal(env.calls[1].url, "/public/open", `Pass-31 #6: Passthrough MUST dispatch converted string (got ${env.calls[1].url})`);
    assert.equal(env.calls[1].init && env.calls[1].init.headers, undefined, "Pass-31 #6: Unprotected converted URL must stay unattested");
  });

  await t.test("61.3 (#7) Replacing XHR in upload.progress stops old upload load/loadend while abort() without replacement preserves them", async () => {
    const env = mkEnv31({
      fetchImpl: async (u) => {
        if (String(u).includes("/api/second-op")) {
          return new Promise(() => {}); // Keep replacement pending so any upload load/loadend would prove leakage!
        }
        return new Response("ok", { status: 200 });
      },
    });
    // (a) Calling open() + send() inside upload.progress MUST stop old upload load & loadend
    const xhr1 = new env.ctx.XMLHttpRequest();
    const ev1 = [];
    let replaced = false;
    xhr1.upload.addEventListener("progress", () => {
      ev1.push("up:progress");
      if (!replaced) {
        replaced = true;
        xhr1.open("POST", "/api/second-op", true);
        xhr1.send("second");
      }
    });
    xhr1.upload.addEventListener("load", () => ev1.push("up:load"));
    xhr1.upload.addEventListener("loadend", () => ev1.push("up:loadend"));
    xhr1.open("POST", "/api/first-op", true);
    xhr1.send("first");
    for (let i = 0; i < 60 && ev1.length === 0; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    await new Promise((r) => setTimeout(r, 40));
    assert.deepEqual(ev1, ["up:progress"], `Pass-31 #7: Replacing XHR in upload.progress MUST stop old upload load/loadend (got ${JSON.stringify(ev1)})`);

    // (b) Calling abort() in upload.progress emits upload abort+loadend and stops stale upload load/second loadend!
    const xhr2 = new env.ctx.XMLHttpRequest();
    const ev2 = [];
    xhr2.upload.addEventListener("progress", () => { ev2.push("up:progress"); xhr2.abort(); });
    xhr2.upload.addEventListener("abort", () => ev2.push("up:abort"));
    xhr2.upload.addEventListener("load", () => ev2.push("up:load"));
    xhr2.upload.addEventListener("loadend", () => ev2.push("up:loadend"));
    xhr2.open("POST", "/api/abort-only-op", true);
    xhr2.send("hello");
    for (let i = 0; i < 60 && !ev2.includes("up:loadend"); i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(ev2, ["up:progress", "up:abort", "up:loadend"], `Pass-36 #4: abort() in upload.progress MUST emit abort+loadend and suppress stale upload load (got ${JSON.stringify(ev2)})`);
  });

  await t.test("61.4 (#9) XHR responseType='document' honors HTML <meta charset> when HTTP/override charset is omitted", async () => {
    // Bytes: <meta charset="windows-1252"><p>caf[0xE9]</p> -> in windows-1252, 0xE9 is 'é' (\u00e9)
    const htmlBytes = Uint8Array.from([
      ...Buffer.from('<meta charset="windows-1252"><p>caf', "ascii"),
      0xe9,
      ...Buffer.from("</p>", "ascii"),
    ]);
    const env = mkEnv31({
      fetchImpl: async (u) => {
        if (String(u).includes("/api/doc-explicit-utf8")) {
          return new Response(htmlBytes, { status: 200, headers: { "content-type": "text/html; charset=utf-8" } });
        }
        return new Response(htmlBytes, { status: 200, headers: { "content-type": "text/html" } });
      },
    });
    const runDoc = (path) => new Promise((resolve) => {
      const xhr = new env.ctx.XMLHttpRequest();
      xhr.responseType = "document";
      xhr.addEventListener("loadend", () => resolve(xhr.response));
      xhr.open("GET", path, true);
      xhr.send();
    });
    const docMeta = await runDoc("/api/doc-meta-win1252");
    assert.ok(docMeta && docMeta.parsedText.includes("caf\u00e9"), `Pass-31 #9: HTML <meta charset=windows-1252> MUST decode 0xE9 as 'é' (got ${JSON.stringify(docMeta && docMeta.parsedText)})`);
    const docExplicit = await runDoc("/api/doc-explicit-utf8");
    assert.ok(docExplicit && docExplicit.parsedText.includes("caf\ufffd"), `Pass-31 #9: Explicit HTTP charset=utf-8 MUST take precedence over <meta> (got ${JSON.stringify(docExplicit && docExplicit.parsedText)})`);
  });

  await t.test("61.5 (#10) Safari WebGL privacy exemption recomputes live after CDP expiry while non-exempt Chrome still scores", async () => {
    let devToolsOpen = true;
    const safariUa = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15";
    const envSaf = mkEnv31({
      userAgent: safariUa,
      platform: "MacIntel",
      webglNoisy: true,
      cdpGetterActive: () => devToolsOpen,
      mode: "strict",
      allowDevTools: false,
    });
    // 1) Initial verify with DevTools open -> scores CDP + WEBGL_CLEAR_SYNTHETIC_NOISE
    const vOpen = await envSaf.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.ok(vOpen.reasons.includes("WEBGL_CLEAR_SYNTHETIC_NOISE"), `Pass-31 #10: Safari with active CDP should score WEBGL_CLEAR_SYNTHETIC_NOISE (got ${JSON.stringify(vOpen.reasons)})`);
    assert.equal(vOpen.blocked, true);

    // 2) Close DevTools and advance past 15s CDP evidence window -> WebGL penalty MUST clear without reload!
    devToolsOpen = false;
    assert.equal(typeof envSaf.advanceNow, "function");
    envSaf.advanceNow(20_000);
    const vClosed = await envSaf.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.equal(vClosed.reasons.includes("WEBGL_CLEAR_SYNTHETIC_NOISE"), false, `Pass-31 #10: Safari privacy session MUST drop WEBGL_CLEAR_SYNTHETIC_NOISE once CDP expires (got ${JSON.stringify(vClosed.reasons)})`);
    assert.equal(vClosed.score, 0, `Pass-31 #10: Recovered Safari privacy session should score 0 (got ${vClosed.score})`);
    assert.equal(vClosed.blocked, false);

    // 3) Non-exempt noisy Chrome MUST still score WEBGL_CLEAR_SYNTHETIC_NOISE even with DevTools closed
    const envChr = mkEnv31({
      webglNoisy: true,
      cdpGetterActive: () => false,
      mode: "strict",
      allowDevTools: false,
    });
    const vChr = await envChr.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true, allowDevTools: false });
    assert.ok(vChr.reasons.includes("WEBGL_CLEAR_SYNTHETIC_NOISE"), `Pass-31 #10: Non-exempt noisy Chrome MUST still score WEBGL_CLEAR_SYNTHETIC_NOISE (got ${JSON.stringify(vChr.reasons)})`);
    assert.equal(vChr.blocked, true);
  });

  if (process.platform !== "win32") {
    await t.test("61.6 (#13) Non-Linux POSIX without launch-time containment reports cleanup unconfirmed while confirmed containment publishes cleanly", async () => {
      const localUnconf = new Set();
      const rUnconf = await spawnWithProcessGroupTimeout(
        process.execPath,
        ["-e", "process.exit(0);"],
        { timeout: 5000, platform: "darwin", trackedGroupSet: localUnconf }
      );
      assert.equal(rUnconf.cleanupConfirmed, false, "Pass-31 #13: Uncontained non-Linux POSIX MUST NOT confirm cleanup from an empty descendant scan");
      assert.ok(rUnconf.error && /unconfirmed/i.test(rUnconf.error.message), `Expected unconfirmed cleanup error (got ${rUnconf.error && rUnconf.error.message})`);
      assert.equal(localUnconf.size, 1, "Pass-31 #13: Unconfirmed non-Linux POSIX child must remain tracked for final cleanup check");
      const termRes = await terminateTrackedChildren({ children: [...localUnconf], platform: "darwin", graceMs: 50, hardGraceMs: 50, onCleanupError: () => {} });
      assert.equal(termRes.ok, false, "Pass-31 #13: Final cleanup MUST fail when containment is unconfirmed");

      const localConf = new Set();
      const rConf = await spawnWithProcessGroupTimeout(
        process.execPath,
        ["-e", "process.exit(0);"],
        { timeout: 5000, platform: "darwin", posixContainmentConfirmed: true, trackedGroupSet: localConf }
      );
      assert.equal(rConf.cleanupConfirmed, true, "Pass-31 #13: Confirmed containment with no descendants MUST confirm cleanup");
      assert.equal(rConf.error, null, `Confirmed containment should succeed cleanly (got ${rConf.error && rConf.error.message})`);
      assert.equal(localConf.size, 0, "Confirmed containment must release child tracking");
    });
  }

  await t.test("61.7 (#14) Windows VB_CHROME_BIN override rejects .cmd/.bat batch launchers and accepts native .exe", async () => {
    const tmpWin = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p31_winbin_"));
    try {
      const cmdFile = pathMod.join(tmpWin, "chrome.cmd");
      const batFile = pathMod.join(tmpWin, "chrome.bat");
      const exeFile = pathMod.join(tmpWin, "chrome.exe");
      fsMod.writeFileSync(cmdFile, "@echo off\r\n", "utf8");
      fsMod.writeFileSync(batFile, "@echo off\r\n", "utf8");
      fsMod.writeFileSync(exeFile, "MZ", "utf8");
      assert.throws(
        () => resolveBrowserBin("VB_CHROME_BIN", [], { env: { VB_CHROME_BIN: cmdFile }, platform: "win32" }),
        /\.cmd\/\.bat.*native \.exe/i,
        "Pass-31 #14: .cmd override on Windows MUST be rejected with guidance to provide native .exe"
      );
      assert.throws(
        () => resolveBrowserBin("VB_CHROME_BIN", [], { env: { VB_CHROME_BIN: batFile }, platform: "win32" }),
        /\.cmd\/\.bat.*native \.exe/i,
        "Pass-31 #14: .bat override on Windows MUST be rejected with guidance to provide native .exe"
      );
      const resExe = resolveBrowserBin("VB_CHROME_BIN", [], { env: { VB_CHROME_BIN: exeFile }, platform: "win32" });
      assert.equal(resExe, pathMod.resolve(exeFile), "Pass-31 #14: Native .exe override on Windows MUST be accepted");
    } finally {
      fsMod.rmSync(tmpWin, { recursive: true, force: true });
    }
  });
});

test("62. Pass-32 audit regressions (Trusted Types XML parsing without default policy, Fetch PUT+no-cors rejected before ticket, XHR URL userinfo stripped before Fetch with HTTPS Basic auth, POSIX stderr drained before missing-tool classification, unsupported platform fail-fast, CloakBrowser playwright-core peer check)", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const {
    assertSupportedBenchPlatform,
    buildCloakBrowserSnippet,
    runNodeBrowserCase,
    spawnWithProcessGroupTimeout,
  } = require("../benchmarks/run_live_benchmark.js");

  const mkMiniXmlImpl = () => {
    class MiniNode {
      constructor(nodeType, nodeName, nodeValue = null) {
        this.nodeType = nodeType;
        this.nodeName = nodeName;
        this.nodeValue = nodeValue;
        this.childNodes = [];
        this.parentNode = null;
      }
      appendChild(ch) {
        ch.parentNode = this;
        this.childNodes.push(ch);
        if (this.nodeType === 9 && ch.nodeType === 1) this.documentElement = ch;
        return ch;
      }
      get textContent() {
        if (this.nodeType === 3 || this.nodeType === 4) return this.nodeValue || "";
        return this.childNodes.map((c) => c.textContent).join("");
      }
    }
    class MiniEl extends MiniNode {
      constructor(ns, qn) {
        super(1, qn);
        this.namespaceURI = ns;
        this.localName = qn.includes(":") ? qn.split(":")[1] : qn;
        this.attrs = new Map();
      }
      setAttributeNS(ns, qn, val) {
        const loc = qn.includes(":") ? qn.split(":")[1] : qn;
        this.attrs.set(`${ns || ""}|${loc}`, { ns, qn, val });
      }
      getAttribute(name) {
        const hit = this.attrs.get(`|${name}`);
        return hit ? hit.val : null;
      }
      getAttributeNS(ns, loc) {
        const hit = this.attrs.get(`${ns || ""}|${loc}`);
        return hit ? hit.val : null;
      }
    }
    class MiniDoc extends MiniNode {
      constructor() {
        super(9, "#document");
        this.documentElement = null;
      }
      createElementNS(ns, qn) { return new MiniEl(ns, qn); }
      createTextNode(t) { return new MiniNode(3, "#text", t); }
      createCDATASection(t) { return new MiniNode(4, "#cdata-section", t); }
      createComment(t) { return new MiniNode(8, "#comment", t); }
      createProcessingInstruction(t, d) { return new MiniNode(7, t, d); }
    }
    return { createDocument() { return new MiniDoc(); } };
  };

  const mkEnv32 = ({ origin = "https://app.example", fetchImpl = null, trustedTypes = null, domParserCtor = null } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"] });
    const calls = [];
    let ticketCalls = 0;
    class EvT {
      constructor() { this._l = new Map(); }
      addEventListener(type, fn, o) { if (typeof fn !== "function") return; const a = this._l.get(type) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(type, a); }
      removeEventListener(type, fn) { const a = this._l.get(type); if (a) this._l.set(type, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        const h = this[`on${ev.type}`]; if (typeof h === "function") h.call(this, ev);
        const a = (this._l.get(ev.type) || []).slice();
        for (const it of a) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
        return true;
      }
    }
    class FXhr extends EvT {
      constructor() { super(); this.readyState = 0; this.status = 0; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new EvT(); }
      open() { this.readyState = 1; }
      setRequestHeader() {}
      overrideMimeType() {}
      abort() { this.readyState = 0; }
      send() {}
    }
    const sandbox = {
      document: { readyState: "complete", currentScript: null, baseURI: `${origin}/`, documentElement: null, addEventListener() {}, createElement() { return {}; }, implementation: mkMiniXmlImpl() },
      location: { origin, href: `${origin}/`, pathname: "/" },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, languages: ["en-US"] },
      XMLHttpRequest: FXhr,
      Event: class Event { constructor(type) { this.type = type; } },
      ProgressEvent: class ProgressEvent { constructor(type, i = {}) { this.type = type; this.lengthComputable = Boolean(i.lengthComputable); this.loaded = i.loaded || 0; this.total = i.total || 0; } },
      DOMParser: domParserCtor || class StrictTTDomParser {
        parseFromString(str) {
          if (typeof str === "string") throw new TypeError("Failed to execute 'parseFromString' on 'DOMParser': This document requires 'TrustedHTML' assignment.");
          throw new TypeError("unexpected");
        }
      },
      trustedTypes,
      Headers: globalThis.Headers, Request: globalThis.Request, Response: globalThis.Response,
      AbortController, DOMException, URL, URLSearchParams: globalThis.URLSearchParams,
      TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder,
      Blob: globalThis.Blob, FormData: globalThis.FormData,
      btoa: globalThis.btoa, crypto: globalThis.crypto, performance: globalThis.performance,
      setTimeout, clearTimeout, addEventListener() {}, removeEventListener() {},
      console: { log() {}, warn() {}, error() {}, debug() {} },
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (String(u).includes("/__veilbreak/ticket")) {
          ticketCalls++;
          return new Response(JSON.stringify({ ticket: `tk32_${ticketCalls}`, challenge: "00", difficulty: 0 }), { status: 200, headers: { "content-type": "application/json" } });
        }
        const hObj = {};
        const srcH = init?.headers || (input && typeof input !== "string" ? input.headers : null);
        if (srcH && typeof srcH.forEach === "function") srcH.forEach((v, k) => { hObj[k.toLowerCase()] = v; });
        calls.push({ url: String(u), method: (init?.method || (typeof input !== "string" ? input.method : "GET")), mode: init?.mode || (typeof input !== "string" ? input.mode : undefined), headers: hObj });
        if (fetchImpl) return fetchImpl(input, init, calls.length);
        return new Response("ok", { status: 200 });
      },
    };
    sandbox.window = sandbox; sandbox.self = sandbox; sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    vm.runInContext(src, ctx);
    return { ctx, calls, getTickets: () => ticketCalls };
  };

  await t.test("62.1 (#1) Protected XHR document response parses valid XML under Trusted Types without installing default policy and returns null on malformed XML", { timeout: 5000 }, async () => {
    let policyCreated = false;
    const tt = { defaultPolicy: null, createPolicy() { policyCreated = true; throw new TypeError("CSP disallows creating policy"); } };
    const env = mkEnv32({
      trustedTypes: tt,
      fetchImpl: (_in, _init, idx) => {
        if (idx === 1) {
          return new Response('<?xml version="1.0"?><root xmlns="urn:app" xmlns:x="urn:x"><x:item id="7">a &amp; b<![CDATA[<raw>]]></x:item></root>', {
            status: 200,
            headers: { "content-type": "application/xml" },
          });
        }
        return new Response("<root><broken></root>", { status: 200, headers: { "content-type": "application/xml" } });
      },
    });
    const waitXhrLoad32 = (x, label) => new Promise((resolve, reject) => {
      const tid = setTimeout(() => reject(new Error(`${label}: timed out waiting for XHR load`)), 3000);
      x.onload = () => { clearTimeout(tid); resolve(); };
      x.onerror = () => { clearTimeout(tid); reject(new Error(`${label}: unexpected XHR error event`)); };
      x.onabort = () => { clearTimeout(tid); reject(new Error(`${label}: unexpected XHR abort event`)); };
      x.ontimeout = () => { clearTimeout(tid); reject(new Error(`${label}: unexpected XHR timeout event`)); };
    });
    const xOk = new env.ctx.XMLHttpRequest();
    const okDone = waitXhrLoad32(xOk, "Pass-32 #1 xOk");
    xOk.onreadystatechange = () => { if (xOk.readyState === 2) xOk.responseType = "document"; };
    xOk.open("GET", "/api/xml-ok");
    xOk.send();
    await okDone;
    assert.equal(policyCreated, false, "Pass-32 #1: MUST NOT create a Trusted Types policy");
    assert.equal(tt.defaultPolicy, null, "Pass-32 #1: MUST NOT install a default Trusted Types policy");
    assert.ok(xOk.response && xOk.response.documentElement, "Pass-32 #1: Valid XML MUST parse to a Document under Trusted Types");
    assert.equal(xOk.response.documentElement.localName, "root");
    assert.equal(xOk.response.documentElement.namespaceURI, "urn:app");
    const item = xOk.response.documentElement.childNodes[0];
    assert.equal(item.localName, "item");
    assert.equal(item.namespaceURI, "urn:x");
    assert.equal(item.getAttribute("id"), "7");
    assert.equal(item.textContent, "a & b<raw>");

    const xBad = new env.ctx.XMLHttpRequest();
    const badDone = waitXhrLoad32(xBad, "Pass-32 #1 xBad");
    xBad.onreadystatechange = () => { if (xBad.readyState === 2) xBad.responseType = "document"; };
    xBad.open("GET", "/api/xml-bad");
    xBad.send();
    await badDone;
    assert.equal(xBad.response, null, "Pass-32 #1: Malformed XML MUST still produce null document response");
  });

  await t.test("62.2 (#2) Protected Fetch rejects PUT + mode:no-cors before ticket acquisition and retains mode:same-origin for valid attested requests", async () => {
    const env = mkEnv32();
    await assert.rejects(
      () => env.ctx.fetch("/api/item", { method: "PUT", mode: "no-cors" }),
      (err) => err && err.name === "TypeError",
      "Pass-32 #2: URL-string PUT with mode:no-cors MUST reject with TypeError"
    );
    assert.equal(env.getTickets(), 0, "Pass-32 #2: Invalid PUT + no-cors MUST reject BEFORE fetching a ticket");
    assert.equal(env.calls.length, 0, "Pass-32 #2: Invalid PUT + no-cors MUST NOT dispatch request");

    const okRes = await env.ctx.fetch("/api/item", { method: "POST", mode: "no-cors", body: "hi" });
    assert.equal(okRes.status, 200);
    assert.equal(env.getTickets(), 1);
    assert.equal(env.calls.length, 1);
    assert.equal(env.calls[0].mode, "same-origin", "Pass-32 #2: Valid attested request MUST retain mode:same-origin");
  });

  await t.test("62.3 (#3) Protected XHR strips URL userinfo before Fetch and forwards HTTPS Basic auth with same restrictions as open() args", async () => {
    const envHttps = mkEnv32({ origin: "https://app.example" });
    const x1 = new envHttps.ctx.XMLHttpRequest();
    const d1 = new Promise((r) => { x1.onload = () => r(); });
    x1.open("GET", "https://alice:s%3Aecret@app.example/api/cred?a=1#frag");
    x1.send();
    await d1;
    assert.equal(envHttps.calls.length, 1);
    assert.equal(envHttps.calls[0].url, "https://app.example/api/cred?a=1", "Pass-32 #3: Fetch URL MUST NOT contain userinfo credentials or hash");
    assert.equal(
      envHttps.calls[0].headers.authorization,
      "Basic " + Buffer.from("alice:s:ecret", "utf8").toString("base64"),
      "Pass-32 #3: Decoded URL userinfo MUST be forwarded as Basic auth over HTTPS"
    );

    const envHttp = mkEnv32({ origin: "http://app.example" });
    const x2 = new envHttp.ctx.XMLHttpRequest();
    const d2 = new Promise((r) => { x2.onload = () => r(); });
    x2.open("GET", "http://alice:pw@app.example/api/cred-http");
    x2.send();
    await d2;
    assert.equal(envHttp.calls.length, 1);
    assert.equal(envHttp.calls[0].url, "http://app.example/api/cred-http", "Pass-32 #3: HTTP XHR MUST still strip URL userinfo before Fetch");
    assert.equal(envHttp.calls[0].headers.authorization, undefined, "Pass-32 #3: Cleartext HTTP MUST NOT auto-attach Basic auth from URL userinfo");
  });

  if (process.platform !== "win32") {
    await t.test("62.4 (#10) POSIX supervisor drains captured stderr before classifying VB_MISSING_INTEGRATION", async () => {
      const r = await spawnWithProcessGroupTimeout(
        process.execPath,
        ["-e", "process.stderr.write('VB_MISSING_INTEGRATION: missing-pkg\\n'); process.exit(1);"],
        { timeout: 5000, captureStderr: true }
      );
      assert.equal(r.missingToolMatched, true, `Pass-32 #10: Captured stderr MUST drain before classifying missing tool (stderr=${JSON.stringify(r.stderr)})`);
    });
  }

  await t.test("62.5 (#11) assertSupportedBenchPlatform rejects unsupported platforms (macOS) before server start and accepts Linux/Windows", () => {
    assert.throws(
      () => assertSupportedBenchPlatform("darwin"),
      /Unsupported benchmark platform 'darwin'.*Linux and Windows only/i,
      "Pass-32 #11: Unsupported platforms MUST fail fast before starting browser cases"
    );
    assert.doesNotThrow(() => assertSupportedBenchPlatform("linux"));
    assert.doesNotThrow(() => assertSupportedBenchPlatform("win32"));
  });

  await t.test("62.6 (#13) CloakBrowser classifies absent playwright-core peer as SKIPPED_MISSING_TOOL and broken peer as ERROR", async () => {
    const tmpCb = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p32_cloak_"));
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p32_cloak_out_"));
    const prevNp = process.env.NODE_PATH;
    try {
      const cbDir = pathMod.join(tmpCb, "node_modules", "cloakbrowser");
      fsMod.mkdirSync(cbDir, { recursive: true });
      fsMod.writeFileSync(pathMod.join(cbDir, "package.json"), JSON.stringify({ name: "cloakbrowser", type: "module", main: "./index.mjs" }));
      fsMod.writeFileSync(pathMod.join(cbDir, "index.mjs"), 'export async function launch() { await import("playwright-core"); throw new Error("SHOULD_NOT_REACH"); }\n');
      process.env.NODE_PATH = pathMod.join(tmpCb, "node_modules");

      const snippet = buildCloakBrowserSnippet({ headed: false, label: "cloak_p32" });
      const resMissing = await runNodeBrowserCase(tmpOut, "cloak_p32_miss", "Tier 4a", "Cloak Missing Peer", snippet, { timeout: 5000 });
      assert.equal(resMissing.status, "SKIPPED_MISSING_TOOL", `Pass-32 #13: Absent playwright-core peer MUST classify as SKIPPED_MISSING_TOOL (got ${JSON.stringify(resMissing)})`);

      // Now install a broken playwright-core peer -> MUST report ERROR, NOT SKIPPED_MISSING_TOOL!
      const pwDir = pathMod.join(tmpCb, "node_modules", "playwright-core");
      fsMod.mkdirSync(pwDir, { recursive: true });
      fsMod.writeFileSync(pathMod.join(pwDir, "package.json"), JSON.stringify({ name: "playwright-core", type: "module", main: "./index.mjs" }));
      fsMod.writeFileSync(pathMod.join(pwDir, "index.mjs"), 'throw new Error("BROKEN_PW_CORE_PEER");\n');
      const resBroken = await runNodeBrowserCase(tmpOut, "cloak_p32_broken", "Tier 4a", "Cloak Broken Peer", snippet, { timeout: 5000 });
      assert.equal(resBroken.status, "ERROR", `Pass-32 #13: Present-but-broken playwright-core peer MUST report ERROR (got ${JSON.stringify(resBroken)})`);
    } finally {
      if (prevNp === undefined) delete process.env.NODE_PATH; else process.env.NODE_PATH = prevNp;
      fsMod.rmSync(tmpCb, { recursive: true, force: true });
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  });
});

test("63. Pass-33 audit regressions (Fetch ReadableStream+keepalive validation before ticket, URL subclass toString classification+dispatch, XHR responseType in UNSENT after abort, XHR document baseURI/URL after redirects & <base href>, Trusted Types HTML error instead of null load, XML BOM UTF-16LE & UTF-8 decoding, Linux cgroup v2 containment & unconfirmed fallback, CloakBrowser license key isolation, spawn error preservation through close)", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const {
    buildBenchChildEnv,
    spawnWithProcessGroupTimeout,
    terminateTrackedChildren,
    getTrackedChildGroupCount,
  } = require("../benchmarks/run_live_benchmark.js");

  const mkMiniXmlImpl33 = () => {
    class MiniNode {
      constructor(nodeType, nodeName, nodeValue = null) {
        this.nodeType = nodeType;
        this.nodeName = nodeName;
        this.nodeValue = nodeValue;
        this.childNodes = [];
        this.parentNode = null;
      }
      appendChild(ch) {
        ch.parentNode = this;
        this.childNodes.push(ch);
        if (this.nodeType === 9 && ch.nodeType === 1) this.documentElement = ch;
        return ch;
      }
      get textContent() {
        if (this.nodeType === 3 || this.nodeType === 4) return this.nodeValue || "";
        return this.childNodes.map((c) => c.textContent).join("");
      }
    }
    class MiniEl extends MiniNode {
      constructor(ns, qn) {
        super(1, qn);
        this.namespaceURI = ns;
        this.localName = qn.includes(":") ? qn.split(":")[1] : qn;
        this.attrs = new Map();
      }
      setAttributeNS(ns, qn, val) {
        const loc = qn.includes(":") ? qn.split(":")[1] : qn;
        this.attrs.set(`${ns || ""}|${loc}`, { ns, qn, val });
      }
      getAttribute(name) {
        const hit = this.attrs.get(`|${name}`);
        return hit ? hit.val : null;
      }
    }
    class MiniDoc extends MiniNode {
      constructor() {
        super(9, "#document");
        this.documentElement = null;
        this.baseURI = "https://app.example/ui/index.html";
        this.URL = "https://app.example/ui/index.html";
        this.documentURI = "https://app.example/ui/index.html";
      }
      createElementNS(ns, qn) { return new MiniEl(ns, qn); }
      createTextNode(t) { return new MiniNode(3, "#text", t); }
      createCDATASection(t) { return new MiniNode(4, "#cdata-section", t); }
      createComment(t) { return new MiniNode(8, "#comment", t); }
      createProcessingInstruction(t, d) { return new MiniNode(7, t, d); }
      getElementsByTagName() { return []; }
    }
    return { createDocument() { return new MiniDoc(); } };
  };

  const mkEnv33 = ({
    origin = "https://app.example",
    pagePath = "/ui/index.html",
    ticketImpl = null,
    fetchImpl = null,
    trustedTypes = null,
    domParserCtor = null,
  } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"] });
    const calls = [];
    const errors = [];
    let ticketCalls = 0;
    class EvT {
      constructor() { this._l = new Map(); }
      addEventListener(type, fn, o) { if (typeof fn !== "function") return; const a = this._l.get(type) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(type, a); }
      removeEventListener(type, fn) { const a = this._l.get(type); if (a) this._l.set(type, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        const h = this[`on${ev.type}`]; if (typeof h === "function") h.call(this, ev);
        const a = (this._l.get(ev.type) || []).slice();
        for (const it of a) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
        return true;
      }
    }
    class FXhr extends EvT {
      constructor() {
        super();
        this._rs = 0;
        this._rt = "";
        this.status = 0;
        this.timeout = 0;
        this.withCredentials = false;
        this.response = null;
        this.responseXML = null;
        this.upload = new EvT();
      }
      get readyState() { return this._rs; }
      set readyState(v) { this._rs = v; }
      get responseType() { return this._rt; }
      set responseType(v) {
        if (this._rs === 3 || this._rs === 4) throw new DOMException("Invalid state", "InvalidStateError");
        this._rt = String(v);
      }
      open(_m, u) { this._url = String(u || ""); this._aborted = false; this._rs = 1; }
      setRequestHeader() {}
      overrideMimeType() {}
      abort() { this._aborted = true; this._rs = 0; this.response = null; this.responseXML = null; }
      send() {
        if (this._url && this._url.startsWith("blob:")) {
          queueMicrotask(() => {
            if (this._aborted) return;
            this._rs = 4;
            this.dispatchEvent({ type: "error" });
            this.dispatchEvent({ type: "loadend" });
          });
        }
      }
    }
    const pageUrl = `${origin}${pagePath}`;
    const sandbox = {
      document: { readyState: "complete", currentScript: null, baseURI: pageUrl, documentElement: null, addEventListener() {}, createElement() { return {}; }, implementation: mkMiniXmlImpl33() },
      location: { origin, href: pageUrl, pathname: pagePath },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, languages: ["en-US"] },
      XMLHttpRequest: FXhr,
      Event: class Event { constructor(type) { this.type = type; } },
      ProgressEvent: class ProgressEvent { constructor(type, i = {}) { this.type = type; this.lengthComputable = Boolean(i.lengthComputable); this.loaded = i.loaded || 0; this.total = i.total || 0; } },
      DOMParser: domParserCtor || class FakeDomParser {
        parseFromString(str, type) {
          const bases = [];
          const m = /<base\b[^>]*\bhref\s*=\s*"([^"]*)"/i.exec(String(str));
          if (m) bases.push({ getAttribute: (k) => (k.toLowerCase() === "href" ? m[1] : null) });
          return {
            contentType: type,
            bodyText: String(str),
            baseURI: pageUrl,
            URL: pageUrl,
            documentURI: pageUrl,
            documentElement: { localName: type === "text/html" ? "html" : "root" },
            getElementsByTagName(tag) { return String(tag).toLowerCase() === "base" ? bases : []; },
            getElementsByTagNameNS() { return []; },
          };
        }
      },
      trustedTypes,
      Headers: globalThis.Headers, Request: globalThis.Request, Response: globalThis.Response,
      ReadableStream: globalThis.ReadableStream,
      AbortController, DOMException, URL, URLSearchParams: globalThis.URLSearchParams,
      TextEncoder: globalThis.TextEncoder, TextDecoder: globalThis.TextDecoder,
      Blob: globalThis.Blob, FormData: globalThis.FormData,
      btoa: globalThis.btoa, crypto: globalThis.crypto, performance: globalThis.performance,
      setTimeout, clearTimeout, addEventListener() {}, removeEventListener() {},
      console: { log() {}, warn() {}, error(...a) { errors.push(a.join(" ")); }, debug() {} },
      fetch: async (input, init) => {
        const u = input instanceof Request ? input.url : `${input}`;
        if (u.includes("/__veilbreak/ticket")) {
          ticketCalls++;
          if (ticketImpl) return ticketImpl(ticketCalls);
          return new Response(JSON.stringify({ ticket: `tk33_${ticketCalls}`, challenge: "00", difficulty: 0 }), { status: 200, headers: { "content-type": "application/json" } });
        }
        const hObj = {};
        const srcH = init?.headers || (input instanceof Request ? input.headers : null);
        if (srcH && typeof srcH.forEach === "function") srcH.forEach((v, k) => { hObj[k.toLowerCase()] = v; });
        let bodyTxt = "";
        if (input instanceof Request) {
          try { bodyTxt = await input.clone().text(); } catch { bodyTxt = ""; }
        } else if (init?.body instanceof ReadableStream) {
          bodyTxt = await new Response(init.body).text();
        } else if (typeof init?.body === "string") {
          bodyTxt = init.body;
        }
        calls.push({ url: u, method: (init?.method || (input instanceof Request ? input.method : "GET")), headers: hObj, bodyTxt });
        if (fetchImpl) return fetchImpl(input, init, calls.length);
        return new Response("ok", { status: 200 });
      },
    };
    sandbox.window = sandbox; sandbox.self = sandbox; sandbox.globalThis = sandbox;
    const ctx = vm.createContext(sandbox);
    vm.runInContext(src, ctx);
    return { ctx, calls, errors, getTickets: () => ticketCalls };
  };

  await t.test("63.1 (#1 & #6) Fetch validates ReadableStream+keepalive before /ticket, preserves valid one-shot ReadableStream, and uses Fetch string conversion for URL subclasses", async () => {
    // (a) ReadableStream + duplex:half + keepalive:true MUST reject with TypeError BEFORE /ticket (even if /ticket returns 429)
    const env429 = mkEnv33({
      ticketImpl: () => new Response(JSON.stringify({ error: "rate_limited" }), { status: 429, headers: { "content-type": "application/json" } }),
    });
    const mkStream = (txt) => new ReadableStream({
      start(ctrl) { ctrl.enqueue(new TextEncoder().encode(txt)); ctrl.close(); },
    });
    await assert.rejects(
      () => env429.ctx.fetch("/api/stream", { method: "POST", body: mkStream("nope"), duplex: "half", keepalive: true }),
      (err) => err && err.name === "TypeError",
      "Pass-33 #1: ReadableStream + keepalive:true MUST reject with TypeError before /ticket"
    );
    assert.equal(env429.getTickets(), 0, "Pass-33 #1: Invalid ReadableStream+keepalive MUST NOT call /ticket");
    assert.equal(env429.calls.length, 0, "Pass-33 #1: Invalid ReadableStream+keepalive MUST NOT dispatch request");

    // (b) Valid ReadableStream without keepalive still dispatches one-shot and preserves stream body
    const envOk = mkEnv33();
    const okRes = await envOk.ctx.fetch("/api/stream", { method: "POST", body: mkStream("stream-payload"), duplex: "half" });
    assert.equal(okRes.status, 200);
    assert.equal(envOk.getTickets(), 1, "Pass-33 #1: Valid one-shot ReadableStream MUST acquire a ticket");
    assert.equal(envOk.calls.length, 1);
    assert.equal(envOk.calls[0].bodyTxt, "stream-payload", "Pass-33 #1: Valid one-shot ReadableStream body MUST remain intact");

    // (c) URL subclass whose toString() differs from .href classifies and dispatches via toString() once
    class CustomUrl extends URL {
      constructor(u, override) { super(u); this._override = override; this.toStringCalls = 0; }
      toString() { this.toStringCalls++; return this._override; }
    }
    const envUrl = mkEnv33();
    const subProtected = new CustomUrl("https://app.example/public/ignored", "https://app.example/api/real-route");
    await envUrl.ctx.fetch(subProtected);
    assert.equal(subProtected.toStringCalls, 1, "Pass-33 #6: URL subclass MUST be string-converted exactly once");
    assert.equal(envUrl.getTickets(), 1, "Pass-33 #6: URL subclass returning protected /api via toString() MUST be classified as protected");
    assert.equal(envUrl.calls[0].url, "https://app.example/api/real-route", "Pass-33 #6: Dispatch MUST use the toString()-selected route");

    const subPublic = new CustomUrl("https://app.example/api/ignored", "https://app.example/public/open");
    await envUrl.ctx.fetch(subPublic);
    assert.equal(subPublic.toStringCalls, 1, "Pass-33 #6: Public URL subclass MUST also convert once");
    assert.equal(envUrl.getTickets(), 1, "Pass-33 #6: URL subclass returning /public via toString() MUST NOT acquire a ticket");
    assert.equal(envUrl.calls[1].url, "https://app.example/public/open");
  });

  await t.test("63.2 (#3) XHR permits setting responseType in UNSENT after abort() following a completed protected request, while rejecting LOADING and DONE", { timeout: 5000 }, async () => {
    const env = mkEnv33({
      fetchImpl: () => new Response('{"ok":true}', { status: 200, headers: { "content-type": "application/json" } }),
    });
    const xhr = new env.ctx.XMLHttpRequest();
    const doneP = new Promise((resolve, reject) => {
      const tid = setTimeout(() => reject(new Error("Pass-33 #3: timed out waiting for XHR load")), 3000);
      xhr.onload = () => { clearTimeout(tid); resolve(); };
      xhr.onerror = () => { clearTimeout(tid); reject(new Error("Pass-33 #3: unexpected XHR error event")); };
      xhr.onabort = () => { clearTimeout(tid); reject(new Error("Pass-33 #3: unexpected XHR abort event")); };
      xhr.ontimeout = () => { clearTimeout(tid); reject(new Error("Pass-33 #3: unexpected XHR timeout event")); };
    });
    xhr.open("GET", "/api/state-test");
    xhr.send();
    await doneP;
    assert.equal(xhr.readyState, 4);
    assert.throws(
      () => { xhr.responseType = "json"; },
      (err) => err && err.name === "InvalidStateError",
      "Pass-33 #3: Setting responseType in DONE MUST still throw InvalidStateError"
    );
    xhr.abort();
    assert.equal(xhr.readyState, 0, "Pass-33 #3: abort() after completion MUST return XHR to UNSENT (0)");
    assert.doesNotThrow(
      () => { xhr.responseType = "json"; },
      "Pass-33 #3: Setting responseType in UNSENT after abort() MUST be permitted"
    );
    assert.equal(xhr.responseType, "json");
  });

  await t.test("63.3 (#5 & #8) XHR document preserves final redirected responseURL as baseURI/URL (honoring explicit <base href>) and decodes UTF-16LE BOM + UTF-8 XML", async () => {
    const mkFakeResp = (buf, ct, finalUrl) => ({
      ok: true,
      status: 200,
      statusText: "OK",
      redirected: finalUrl !== "https://app.example/api/views/start",
      url: finalUrl,
      headers: new Headers({ "content-type": ct }),
      arrayBuffer: async () => buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength),
    });

    // Build UTF-16LE XML with BOM (FF FE) and NO charset parameter in Content-Type
    const xmlStr = '<?xml version="1.0"?><doc><msg>hello-utf16</msg></doc>';
    const utf16leBody = Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(xmlStr, "utf16le")]);
    const utf8XmlBody = Buffer.from('<?xml version="1.0"?><doc><msg>hello-utf8</msg></doc>', "utf8");
    const htmlNoBase = Buffer.from("<html><body><a href='details.html'>x</a></body></html>", "utf8");
    const htmlRelBase = Buffer.from('<html><head><base href="nested/"></head><body>ok</body></html>', "utf8");
    const htmlAbsBase = Buffer.from('<html><head><base href="https://cdn.example/assets/"></head><body>ok</body></html>', "utf8");

    const envHtml = mkEnv33({
      pagePath: "/ui/index.html",
      fetchImpl: (_in, _init, idx) => {
        if (idx === 1) return mkFakeResp(htmlNoBase, "text/html", "https://app.example/api/views/result.html");
        if (idx === 2) return mkFakeResp(htmlRelBase, "text/html", "https://app.example/api/redirected/page.html");
        return mkFakeResp(htmlAbsBase, "text/html", "https://app.example/api/views/abs.html");
      },
    });

    const runXhrDoc = (env, url, rt = "document", setAtHeaders = false) => new Promise((resolve, reject) => {
      const x = new env.ctx.XMLHttpRequest();
      x.onload = () => resolve(x);
      x.onerror = () => reject(new Error("unexpected XHR error"));
      if (setAtHeaders && rt) {
        x.addEventListener("readystatechange", () => { if (x.readyState === 2) x.responseType = rt; });
      }
      x.open("GET", url);
      if (rt && !setAtHeaders) x.responseType = rt;
      x.send();
    });

    const xNoBase = await runXhrDoc(envHtml, "/api/views/result.html");
    assert.equal(xNoBase.response.baseURI, "https://app.example/api/views/result.html", "Pass-33 #5: Document without <base> MUST use final responseURL as baseURI");
    assert.equal(xNoBase.response.URL, "https://app.example/api/views/result.html");
    assert.equal(xNoBase.response.documentURI, "https://app.example/api/views/result.html");
    assert.equal(new URL("details.html", xNoBase.response.baseURI).href, "https://app.example/api/views/details.html");

    const xRelBase = await runXhrDoc(envHtml, "/api/views/start");
    assert.equal(xRelBase.response.baseURI, "https://app.example/api/redirected/nested/", "Pass-33 #5: Relative <base href> MUST resolve against post-redirect responseURL");
    assert.equal(xRelBase.response.URL, "https://app.example/api/redirected/page.html");

    const xAbsBase = await runXhrDoc(envHtml, "/api/views/abs.html");
    assert.equal(xAbsBase.response.baseURI, "https://cdn.example/assets/", "Pass-33 #5: Explicit absolute <base href> MUST NOT be overridden");
    assert.equal(xAbsBase.response.URL, "https://app.example/api/views/abs.html");

    // XML BOM UTF-16LE + ordinary UTF-8 XML using real XML parser fallback (Trusted Types active)
    const envXml = mkEnv33({
      trustedTypes: { defaultPolicy: null },
      domParserCtor: class TTBlockDP {
        parseFromString() { throw new TypeError("Requires TrustedHTML"); }
      },
      fetchImpl: (_in, _init, idx) => {
        if (idx === 1) return mkFakeResp(utf16leBody, "application/xml", "https://app.example/api/utf16.xml");
        if (idx === 2) return mkFakeResp(utf8XmlBody, "application/xml", "https://app.example/api/utf8.xml");
        return mkFakeResp(utf16leBody, "application/xml", "https://app.example/api/utf16-default.xml");
      },
    });
    const x16 = await runXhrDoc(envXml, "/api/utf16.xml", "document", true);
    assert.ok(x16.response && x16.response.documentElement, "Pass-33 #8: UTF-16LE BOM XML without charset MUST parse into Document");
    assert.equal(x16.response.documentElement.textContent, "hello-utf16");
    assert.equal(x16.response.baseURI, "https://app.example/api/utf16.xml");

    const x8 = await runXhrDoc(envXml, "/api/utf8.xml", "document", true);
    assert.ok(x8.response && x8.response.documentElement, "Pass-33 #8: Ordinary UTF-8 XML without charset MUST parse into Document");
    assert.equal(x8.response.documentElement.textContent, "hello-utf8");

    const x16Def = await runXhrDoc(envXml, "/api/utf16-default.xml", "");
    assert.ok(x16Def.responseXML && x16Def.responseXML.documentElement, "Pass-33 #8: Default responseType='' MUST also decode UTF-16LE BOM responseXML");
    assert.equal(x16Def.responseXML.documentElement.textContent, "hello-utf16");
  });

  await t.test("63.4 (#7) Protected XHR HTML document switched to document at HEADERS_RECEIVED under Trusted Types fires error+loadend without resending or installing a policy", async () => {
    let policyCreated = false;
    const tt = { defaultPolicy: null, createPolicy() { policyCreated = true; throw new TypeError("disallowed"); } };
    const env = mkEnv33({
      trustedTypes: tt,
      domParserCtor: class StrictTTDomParser {
        parseFromString() { throw new TypeError("Requires TrustedHTML"); }
      },
      fetchImpl: () => new Response("<html><body>200 HTML</body></html>", { status: 200, headers: { "content-type": "text/html" } }),
    });
    const events = [];
    const xhr = new env.ctx.XMLHttpRequest();
    const done = new Promise((resolve) => {
      xhr.onreadystatechange = () => { if (xhr.readyState === 2) xhr.responseType = "document"; };
      xhr.onload = () => events.push("load");
      xhr.onerror = () => events.push("error");
      xhr.onloadend = () => { events.push("loadend"); resolve(); };
    });
    xhr.open("GET", "/api/tt-html");
    xhr.send();
    await done;
    assert.equal(env.calls.length, 1, "Pass-42 #1: Switching to document at HEADERS_RECEIVED MUST NOT resend the request");
    assert.equal(policyCreated, false, "Pass-33 #7: MUST NOT create a Trusted Types policy");
    assert.equal(tt.defaultPolicy, null, "Pass-33 #7: MUST NOT install a default policy");
    assert.equal(events.includes("load"), false, "Pass-33 #7: Blocked HTML parse MUST NOT fire load with null response");
    assert.deepEqual(events, ["error", "loadend"], "Pass-33 #7: Blocked HTML parse MUST fail explicitly with error + loadend");
    assert.equal(xhr.status, 0);
    assert.equal(xhr.response, null);
    assert.ok(env.errors.some((e) => /Trusted Types/i.test(e)), "Pass-33 #7: MUST emit diagnostic console error");
  });

  await t.test("63.5 (#10, #11, #12) Benchmark child env strips CLOAKBROWSER_LICENSE_KEY by default, preserves ENOENT spawn error through close, and enforces Linux cgroup v2 containment without trusting process-group scan alone", async () => {
    // (#11) Credential isolation
    const prevKey = process.env.CLOAKBROWSER_LICENSE_KEY;
    try {
      process.env.CLOAKBROWSER_LICENSE_KEY = "secret-cloak-key-test";
      const defEnv = buildBenchChildEnv();
      assert.equal("CLOAKBROWSER_LICENSE_KEY" in defEnv, false, "Pass-33 #11: Default child env MUST strip CLOAKBROWSER_LICENSE_KEY");
      const cloakEnv = buildBenchChildEnv({}, { includeCloakLicense: true });
      assert.equal(cloakEnv.CLOAKBROWSER_LICENSE_KEY, "secret-cloak-key-test", "Pass-33 #11: CloakBrowser case env MUST retain CLOAKBROWSER_LICENSE_KEY");
    } finally {
      if (prevKey === undefined) delete process.env.CLOAKBROWSER_LICENSE_KEY;
      else process.env.CLOAKBROWSER_LICENSE_KEY = prevKey;
    }

    if (process.platform === "linux") {
      // (#12) Nonexistent executable spawn error preserved even after close event fires
      const missingBin = pathMod.join(osMod.tmpdir(), `vb_no_such_bin_${process.pid}_${Date.now()}`);
      const spErr = await spawnWithProcessGroupTimeout(missingBin, [], { timeout: 5000, captureStderr: true });
      assert.ok(spErr.error instanceof Error, "Pass-33 #12: Missing executable MUST report an Error");
      assert.equal(spErr.error.code, "ENOENT", `Pass-33 #12: Original ENOENT spawn error MUST survive close (got ${spErr.error.code}: ${spErr.error.message})`);

      // (#10 & Pass-34 #1/#13) Real Linux cgroup v2 containment terminates reparented setsid/env-stripped descendant,
      // cleans up test fixture in finally even on assertion failure, and rejects unavailable containment BEFORE launching the tool!
      const tmpPidDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p33_cg_"));
      const pidFile = pathMod.join(tmpPidDir, "escaped.json");
      const noLaunchSentinel = pathMod.join(tmpPidDir, "should_not_run.txt");
      const readLinuxProcInfo = (pid) => {
        try {
          const st = fsMod.readFileSync(`/proc/${pid}/stat`, "utf8");
          const rp = st.lastIndexOf(")");
          if (rp < 0) return null;
          const fields = st.slice(rp + 2).split(" ");
          return { state: fields[0] || "", startKey: fields[19] || "" };
        } catch { return null; }
      };
      let escapedMeta = null;
      try {
        const spawnerCode = [
          'const { spawn } = require("node:child_process");',
          'const fs = require("node:fs");',
          `const ch = spawn(process.execPath, ["-e", "setInterval(()=>{},1000)"], { detached: true, stdio: "ignore", env: {} });`,
          'let sk = "";',
          'try { const st = fs.readFileSync("/proc/" + ch.pid + "/stat", "utf8"); const rp = st.lastIndexOf(")"); if (rp >= 0) sk = st.slice(rp + 2).split(" ")[19] || ""; } catch {}',
          `fs.writeFileSync(${JSON.stringify(pidFile)}, JSON.stringify({ pid: ch.pid, startKey: sk }));`,
          'ch.unref();',
          'process.exit(0);',
        ].join("\n");
        const rCg = await spawnWithProcessGroupTimeout(process.execPath, ["-e", spawnerCode], { timeout: 5000 });
        if (fsMod.existsSync(pidFile)) {
          escapedMeta = JSON.parse(fsMod.readFileSync(pidFile, "utf8"));
        }
        if (rCg.cleanupConfirmed) {
          assert.ok(escapedMeta && Number.isInteger(escapedMeta.pid) && escapedMeta.pid > 1);
          assert.ok(Boolean(escapedMeta.startKey), "Pass-35 #9: Fixture MUST record nonempty Linux start key");
          const info = readLinuxProcInfo(escapedMeta.pid);
          const stillAlive = Boolean(
            info &&
            info.startKey === escapedMeta.startKey &&
            info.state !== "Z" &&
            info.state !== "X"
          );
          assert.equal(stillAlive, false, "Pass-33 #10 / Pass-35 #9: Verified Linux cgroup v2 containment MUST terminate reparented/setsid/env-stripped descendant (zombies treated as stopped)");
        } else {
          // If host lacks delegated cgroup v2, Pass-34 #13 / Pass-35 #8 rejects launch before starting the tool (escaped.json MUST NOT exist)!
          assert.ok(rCg.error instanceof Error, "Pass-33 #10: Without verified cgroup containment, runner MUST surface an error instead of falsely confirming");
          assert.equal(fsMod.existsSync(pidFile), false, "Pass-35 #8: Default containment discovery MUST refuse launch before fixture writes escaped.json");
        }

        // Explicitly disable Linux cgroup -> Pass-34 #13 MUST reject BEFORE starting the tool (sentinel file never created)!
        const beforeTracked = getTrackedChildGroupCount();
        const rNoCg = await spawnWithProcessGroupTimeout(
          process.execPath,
          ["-e", `require("node:fs").writeFileSync(${JSON.stringify(noLaunchSentinel)}, "ran");`],
          { timeout: 5000, disableLinuxCgroup: true }
        );
        assert.equal(rNoCg.cleanupConfirmed, false, "Pass-33 #10 / Pass-34 #13: Unavailable Linux containment MUST NOT confirm cleanup");
        assert.ok(rNoCg.error instanceof Error, "Pass-33 #10 / Pass-34 #13: Unavailable Linux containment MUST surface an error");
        assert.equal(fsMod.existsSync(noLaunchSentinel), false, "Pass-34 #13: Browser/tool process MUST NOT launch when Linux cgroup containment is unavailable");
        assert.equal(getTrackedChildGroupCount(), beforeTracked, "Pass-34 #13: Rejected pre-launch case MUST NOT spawn or leak tracked groups");
        await terminateTrackedChildren({ graceMs: 20, hardGraceMs: 20 });
      } finally {
        // Pass-34 #1 / Pass-35 #6: Never signal a PID unless fixture recorded a nonempty startKey matching the live process;
        // otherwise rely on retained containment teardown!
        if (escapedMeta && Number.isInteger(escapedMeta.pid) && escapedMeta.pid > 1 && escapedMeta.startKey) {
          const info = readLinuxProcInfo(escapedMeta.pid);
          if (info && info.startKey && info.startKey === escapedMeta.startKey && info.state !== "Z" && info.state !== "X") {
            try { process.kill(escapedMeta.pid, "SIGKILL"); } catch {}
          }
        } else {
          await terminateTrackedChildren({ graceMs: 20, hardGraceMs: 20 }).catch(() => {});
        }
        fsMod.rmSync(tmpPidDir, { recursive: true, force: true });
      }
    }
  });
});

test("64. Pass-34 audit regressions (Fetch converted-options snapshot, sync ReadableStream body reservation before /ticket, zero eager Request.clone() pull-ahead, XML null-proto entities & windows-1252 responseText/responseXML, XHR overdue deadline before load, real browser HTML document base anchor.href resolution, Windows case-insensitive license strip, Node ESM export condition ordering, Linux pre-launch containment rejection + partial-attach cgroup retention + cgroup.kill-only escalation + Node HTTP label)", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const { execFile, spawnSync } = require("node:child_process");
  const {
    buildBenchChildEnv,
    ESM_IMPORT_HELPER,
    spawnWithProcessGroupTimeout,
    signalProcessGroup,
    registerProcessGroupChild,
    createLinuxCaseCgroup,
    attachPidToLinuxCgroup,
    removeLinuxCgroupIfEmpty,
    whichBin,
  } = require("../benchmarks/run_live_benchmark.js");

  const mkEnv34 = ({
    mode = "strict",
    ticketHandler = null,
    fetchImpl,
    pagePath = "/ui/index.html",
    trustedTypes = undefined,
    domParserCtor = undefined,
    nowRef = null,
  } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"], antiCdp: false });
    let tickets = 0;
    const calls = [];
    const curNow = () => (nowRef ? nowRef.v : Date.now());
    class FakeDomDoc {
      constructor(rootTag = "root") {
        this.documentElement = { localName: rootTag, tagName: rootTag, textContent: "", children: [], appendChild(c) { this.children.push(c); if (c.textContent) this.textContent += c.textContent; return c; } };
        this.children = [];
        this.baseURI = `https://app.example${pagePath}`;
        this.URL = `https://app.example${pagePath}`;
        this.documentURI = `https://app.example${pagePath}`;
      }
      createElementNS(_ns, tag) { return { localName: tag, tagName: tag, textContent: "", attrs: {}, children: [], setAttributeNS(_n, k, v) { this.attrs[k] = v; }, appendChild(c) { this.children.push(c); if (c.textContent) this.textContent += c.textContent; return c; } }; }
      createTextNode(t) { return { nodeType: 3, textContent: String(t) }; }
      createComment(t) { return { nodeType: 8, textContent: String(t) }; }
      createCDATASection(t) { return { nodeType: 4, textContent: String(t) }; }
      createProcessingInstruction(t, d) { return { nodeType: 7, target: t, data: d }; }
      appendChild(el) { this.documentElement = el; this.children.push(el); return el; }
      getElementsByTagName() { return []; }
    }
    const ctx = vm.createContext({
      window: null,
      self: null,
      location: { origin: "https://app.example", href: `https://app.example${pagePath}`, pathname: pagePath },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      document: {
        readyState: "complete",
        currentScript: null,
        baseURI: `https://app.example${pagePath}`,
        documentElement: null,
        implementation: { createDocument: () => new FakeDomDoc() },
        addEventListener() {},
        createElement() { return { style: {}, remove() {} }; },
      },
      Headers: globalThis.Headers,
      Request: globalThis.Request,
      Response: globalThis.Response,
      Blob: globalThis.Blob,
      FormData: globalThis.FormData,
      ReadableStream: globalThis.ReadableStream,
      URL,
      URLSearchParams,
      TextEncoder,
      TextDecoder,
      AbortController,
      DOMException,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, o = {}) { this.type = t; this.lengthComputable = Boolean(o.lengthComputable); this.loaded = o.loaded || 0; this.total = o.total || 0; } },
      XMLHttpRequest: class FakeXHR {
        constructor() { this.readyState = 0; this.status = 0; this.statusText = ""; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this._ls = new Map(); this.upload = { _ls: new Map(), addEventListener(t, fn) { (this._ls.get(t) || this._ls.set(t, []).get(t)).push(fn); }, dispatchEvent(e) { for (const fn of (this._ls.get(e.type) || [])) fn.call(this, e); const h = this[`on${e.type}`]; if (typeof h === "function") h.call(this, e); } }; }
        addEventListener(t, fn) { (this._ls.get(t) || this._ls.set(t, []).get(t)).push(fn); }
        dispatchEvent(e) { for (const fn of (this._ls.get(e.type) || [])) fn.call(this, e); const h = this[`on${e.type}`]; if (typeof h === "function") h.call(this, e); }
        open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
        setRequestHeader() {}
        overrideMimeType() {}
        abort() { this.readyState = 0; }
        send() {}
      },
      performance: { now: curNow, getEntriesByType: () => [] },
      crypto: globalThis.crypto,
      setTimeout,
      clearTimeout,
      addEventListener() {},
      removeEventListener() {},
      console: { log() {}, warn() {}, error() {}, debug() {} },
      ...(trustedTypes ? { trustedTypes } : {}),
      ...(domParserCtor ? { DOMParser: domParserCtor } : {}),
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (u.endsWith("/__veilbreak/ticket")) {
          tickets += 1;
          if (ticketHandler) return ticketHandler(tickets, init);
          return new Response(JSON.stringify({ ticket: `tk34_${tickets}`, challenge: "00", difficulty: 0 }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        calls.push({ input, init });
        return fetchImpl(input, init, calls.length);
      },
    });
    ctx.window = ctx;
    ctx.self = ctx;
    vm.runInContext(src, ctx);
    return { ctx, calls, getTickets: () => tickets };
  };

  await t.test("64.1 (#2 & #9) Fetch converts stateful options once across sends/fallback/retries and locks actual init.body stream before /ticket", async () => {
    // (#2) Stateful referrerPolicy object converted ONCE and reused across initial send + ticket retry
    let rpReads = 0;
    const statefulRp = { toString() { rpReads += 1; return rpReads === 1 ? "no-referrer" : "unsafe-url"; } };
    const seenRp = [];
    const envOpt = mkEnv34({
      fetchImpl: async (input, init, idx) => {
        const reqObj = input instanceof Request && init === undefined ? input : new Request(input, init);
        seenRp.push(reqObj.referrerPolicy);
        return idx === 1
          ? new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } })
          : new Response("ok", { status: 200 });
      },
    });
    const rOpt = await envOpt.ctx.fetch("/api/stateful-opt", { method: "POST", body: "abc", referrerPolicy: statefulRp });
    assert.equal(rOpt.status, 200);
    assert.equal(rpReads, 1, `Pass-34 #2: Stateful referrerPolicy MUST be converted once (got ${rpReads} reads)`);
    assert.deepEqual(seenRp, ["no-referrer", "no-referrer"], `Pass-34 #2: Initial send and retry MUST reuse validated option snapshot (got ${JSON.stringify(seenRp)})`);

    // (#2) Explicit init overrides input Request defaults on Request + init call
    let rpReads2 = 0;
    const statefulRp2 = { toString() { rpReads2 += 1; return rpReads2 === 1 ? "origin" : "unsafe-url"; } };
    const seenRp2 = [];
    const envOv = mkEnv34({
      fetchImpl: async (input, init) => {
        const reqObj = input instanceof Request && init === undefined ? input : new Request(input, init);
        seenRp2.push(reqObj.referrerPolicy);
        return new Response("ok", { status: 200 });
      },
    });
    const baseReq = new envOv.ctx.Request("https://app.example/api/ov-opt", { method: "POST", referrerPolicy: "no-referrer" });
    await envOv.ctx.fetch(baseReq, { body: "x", referrerPolicy: statefulRp2 });
    assert.equal(rpReads2, 1);
    assert.deepEqual(seenRp2, ["origin"], "Pass-34 #2: Explicit init referrerPolicy MUST take precedence over input Request default");

    // (#9) Actual init.body ReadableStream MUST be locked synchronously BEFORE /ticket resolves
    let releaseTicket;
    let callerLockFailedDuringTicket = false;
    let receivedStreamText = "";
    const envLock = mkEnv34({
      ticketHandler: () => new Promise((resolve) => {
        releaseTicket = () => resolve(new Response(JSON.stringify({ ticket: "tk_lock", challenge: "00", difficulty: 0 }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }));
      }),
      fetchImpl: async (_input, init) => {
        const rd = init.body.getReader();
        const parts = [];
        for (;;) {
          const { done, value } = await rd.read();
          if (done) break;
          parts.push(new TextDecoder().decode(value));
        }
        receivedStreamText = parts.join("");
        return new Response("retry-ignored-for-stream", { status: 403, headers: { "x-vb-retry-ticket": "1" } });
      },
    });
    const origStream = new ReadableStream({
      start(ctrl) { ctrl.enqueue(new TextEncoder().encode("locked-payload")); ctrl.close(); },
    });
    const fp = envLock.ctx.fetch("/api/lock-stream", { method: "POST", body: origStream, duplex: "half" });
    // Pass-35 #10: Verify synchronous stream lock immediately upon fetch() returning, BEFORE yielding to event loop!
    assert.equal(origStream.locked, true, "Pass-35 #10: Original init.body ReadableStream MUST be locked synchronously when fetch() returns");
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(origStream.locked, true, "Pass-34 #9: Original init.body ReadableStream MUST remain locked while /ticket is pending");
    try {
      origStream.getReader();
    } catch (err) {
      callerLockFailedDuringTicket = err instanceof TypeError;
    }
    assert.equal(callerLockFailedDuringTicket, true, "Pass-34 #9: Caller attempting getReader() while /ticket is pending MUST throw TypeError");
    releaseTicket();
    const rLock = await fp;
    assert.equal(rLock.status, 403, "Pass-34 #9: One-shot stream MUST return original 403 without enabling retries");
    assert.equal(envLock.calls.length, 1, "Pass-34 #9: One-shot stream MUST dispatch exactly once");
    assert.equal(receivedStreamText, "locked-payload", "Pass-34 #9: Locked stream payload MUST arrive intact");
  });

  await t.test("64.2 (#7) Slow Request upload MUST NOT drain replay clone ahead of network consumer", async () => {
    const chunkSz = 256 * 1024;
    let chunksPulled = 0;
    let allowConsume;
    const slowStream = new ReadableStream({
      pull(ctrl) {
        if (chunksPulled >= 20) { ctrl.close(); return; }
        chunksPulled += 1;
        ctrl.enqueue(new Uint8Array(chunkSz));
      },
    }, { highWaterMark: 0 });
    let pulledBeforeRead = -1;
    let pulledAfterOneRead = -1;
    const envSlow = mkEnv34({
      fetchImpl: async (input) => {
        // Pause before the slow upload starts reading — an eager replay clone would have drained ~4 MiB!
        await new Promise((r) => setTimeout(r, 30));
        pulledBeforeRead = chunksPulled;
        const rd = input.body.getReader();
        await rd.read();
        await new Promise((r) => setTimeout(r, 15));
        pulledAfterOneRead = chunksPulled;
        await rd.cancel();
        return new Response("ok", { status: 200 });
      },
    });
    const slowReq = new envSlow.ctx.Request("https://app.example/api/slow-upload", { method: "POST", body: slowStream, duplex: "half" });
    const rSlow = await envSlow.ctx.fetch(slowReq);
    assert.equal(rSlow.status, 200);
    assert.ok(pulledBeforeRead <= 2, `Pass-34 #7: Slow upload MUST NOT eagerly drain ~4 MiB ahead of consumer (pulledBeforeRead=${pulledBeforeRead} of 20 chunks)`);
    assert.ok(pulledAfterOneRead <= 3, `Pass-34 #7: Slow upload MUST stay bounded to consumer demand (pulledAfterOneRead=${pulledAfterOneRead} of 20 chunks)`);
  });

  await t.test("64.3 (#4, #6, #8, #10) XML entities reject prototype props, default XHR applies XML encoding to responseText+responseXML, overdue deadline routes to timeout, and real HTML document base resolves anchor.href", async () => {
    // (#4) Trusted Types XML fallback rejects &toString; while still decoding &amp;
    const envXml4 = mkEnv34({
      trustedTypes: { defaultPolicy: null },
      domParserCtor: class BlockDP { parseFromString() { throw new TypeError("Requires TrustedHTML"); } },
      fetchImpl: (_in, _init, idx) => new Response(
        idx === 1 ? "<r>&toString;</r>" : "<r>a&amp;b</r>",
        { status: 200, headers: { "content-type": "application/xml" } }
      ),
    });
    const runXhr = (env, url, rt = "", setAtHeaders = false) => new Promise((resolve) => {
      const x = new env.ctx.XMLHttpRequest();
      const evs = [];
      for (const n of ["load", "timeout", "error", "loadend"]) x.addEventListener(n, () => evs.push(n));
      if (setAtHeaders && rt) x.addEventListener("readystatechange", () => { if (x.readyState === 2) x.responseType = rt; });
      x.addEventListener("loadend", () => resolve({ x, evs }));
      x.open("GET", url);
      if (rt && !setAtHeaders) x.responseType = rt;
      x.send();
    });
    const badEnt = await runXhr(envXml4, "/api/bad-ent.xml", "document", true);
    assert.equal(badEnt.x.response, null, "Pass-34 #4: Undeclared prototype entity &toString; MUST yield null XML document");
    const goodEnt = await runXhr(envXml4, "/api/good-ent.xml", "document", true);
    assert.ok(goodEnt.x.response && goodEnt.x.response.documentElement.textContent === "a&b", "Pass-34 #4: Predefined entity &amp; MUST still decode");

    // (#8) Default responseType='' applies XML windows-1252 declaration to BOTH responseText and responseXML, while explicit 'text' keeps UTF-8!
    const win1252Xml = Buffer.concat([
      Buffer.from('<?xml version="1.0" encoding="windows-1252"?><r>caf', "ascii"),
      Buffer.from([0xe9]),
      Buffer.from("</r>", "ascii"),
    ]);
    const mkBufResp = (ct) => ({
      ok: true, status: 200, statusText: "OK", redirected: false, url: "https://app.example/api/enc.xml",
      headers: new Headers({ "content-type": ct }),
      arrayBuffer: async () => win1252Xml.buffer.slice(win1252Xml.byteOffset, win1252Xml.byteOffset + win1252Xml.byteLength),
    });
    const envEnc = mkEnv34({
      trustedTypes: { defaultPolicy: null },
      domParserCtor: class BlockDP { parseFromString() { throw new TypeError("Requires TrustedHTML"); } },
      fetchImpl: (_in, _init, idx) => mkBufResp(idx <= 2 ? "application/xml" : "text/plain"),
    });
    const defXml = await runXhr(envEnc, "/api/enc-def.xml", "");
    assert.ok(defXml.x.responseText.includes("café"), `Pass-34 #8: Default responseType='' MUST decode windows-1252 XML in responseText (got ${JSON.stringify(defXml.x.responseText)})`);
    assert.equal(defXml.x.response, defXml.x.responseText);
    assert.equal(defXml.x.responseXML?.documentElement?.textContent, "café", "Pass-34 #8: responseXML MUST match decoded windows-1252 text");
    const expText = await runXhr(envEnc, "/api/enc-text.xml", "text");
    assert.ok(expText.x.responseText.includes("\uFFFD"), `Pass-34 #8: Explicit responseType='text' MUST keep UTF-8 decoding (got ${JSON.stringify(expText.x.responseText)})`);

    // (#6) Overdue XHR deadline checked before publishing load (while timeout===0 still completes with load)
    const nowRef = { v: 1000 };
    const envTmo = mkEnv34({
      nowRef,
      fetchImpl: async (_in, _init, idx) => ({
        ok: true, status: 200, statusText: "OK", redirected: false, url: "https://app.example/api/tmo",
        headers: new Headers({ "content-type": "text/plain" }),
        arrayBuffer: async () => {
          // Simulate main-thread stall pushing monotonic clock past deadline before timeout timer runs
          if (idx === 1) nowRef.v += 500;
          return new TextEncoder().encode("late-ok").buffer;
        },
      }),
    });
    const lateRes = await new Promise((resolve) => {
      const x = new envTmo.ctx.XMLHttpRequest();
      const evs = [];
      for (const n of ["load", "timeout", "error", "loadend"]) x.addEventListener(n, () => evs.push(n));
      x.addEventListener("loadend", () => resolve({ x, evs }));
      x.open("GET", "/api/overdue-deadline");
      x.timeout = 50;
      x.send();
    });
    assert.deepEqual(lateRes.evs, ["timeout", "loadend"], `Pass-34 #6: Overdue deadline before body completion MUST dispatch timeout instead of load (got ${JSON.stringify(lateRes.evs)})`);
    const zeroTmoRes = await runXhr(envTmo, "/api/zero-timeout", "");
    assert.deepEqual(zeroTmoRes.evs, ["load", "loadend"], "Pass-34 #6: timeout=0 MUST continue to dispatch load cleanly");

    // (#10) Real browser verification of DOM anchor.href resolution against HTML response URL & explicit <base href>
    const chromeBin = whichBin(["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"]);
    if (chromeBin) {
      const gateSrc = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], antiCdp: false });
      const srv = http.createServer((req, res) => {
        if (req.url === "/__veilbreak/gate.js") {
          res.writeHead(200, { "content-type": "application/javascript" });
          res.end(gateSrc);
          return;
        }
        if (req.url === "/__veilbreak/ticket") {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ ticket: "tk_chrome_base", challenge: "00", difficulty: 0 }));
          return;
        }
        if (req.url === "/api/views/result.html") {
          res.writeHead(200, { "content-type": "text/html" });
          res.end('<!doctype html><html><head></head><body><a href="details.html">d</a></body></html>');
          return;
        }
        if (req.url === "/api/views/relbase.html") {
          res.writeHead(200, { "content-type": "text/html" });
          res.end('<!doctype html><html><head><base href="nested/"></head><body><a href="details.html">d</a></body></html>');
          return;
        }
        if (req.url === "/api/views/absbase.html") {
          res.writeHead(200, { "content-type": "text/html" });
          res.end('<!doctype html><html><head><base href="https://cdn.example/assets/"></head><body><a href="details.html">d</a></body></html>');
          return;
        }
        res.writeHead(200, { "content-type": "text/html" });
        res.end(`<!doctype html><html><head><script src="/__veilbreak/gate.js"></script></head><body><pre id="out">PENDING</pre><script>
          (async () => {
            const getDoc = (u) => new Promise((res, rej) => {
              const x = new XMLHttpRequest();
              x.open("GET", u);
              x.responseType = "document";
              x.onload = () => res(x.response);
              x.onerror = () => rej(new Error("xhr_err_" + u));
              x.send();
            });
            const d1 = await getDoc("/api/views/result.html");
            const d2 = await getDoc("/api/views/relbase.html");
            const d3 = await getDoc("/api/views/absbase.html");
            document.getElementById("out").textContent = JSON.stringify({
              noBaseHref: d1.querySelector("a").href,
              noBaseUri: d1.baseURI,
              relBaseHref: d2.querySelector("a").href,
              absBaseHref: d3.querySelector("a").href,
            });
          })().catch((e) => { document.getElementById("out").textContent = "ERR:" + e.message; });
        </script></body></html>`);
      });
      await new Promise((r) => srv.listen(0, "127.0.0.1", r));
      const port = srv.address().port;
      const profDir64 = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p34_chrome_dom_"));
      try {
        const domOut = await new Promise((resolve, reject) => {
          execFile(
            chromeBin,
            ["--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-background-networking", `--user-data-dir=${profDir64}`, "--virtual-time-budget=5000", "--dump-dom", `http://127.0.0.1:${port}/ui/page.html`],
            { encoding: "utf8", timeout: 30000 },
            (err, stdout, stderr) => (err ? reject(new Error(`${err.message}: ${stderr}`)) : resolve(stdout))
          );
        });
        const m = /<pre id="out">([\s\S]*?)<\/pre>/.exec(domOut);
        assert.ok(m, `Pass-34 #10: Expected browser output pre tag (got ${domOut.slice(0, 300)})`);
        const parsed = JSON.parse(m[1].replace(/&quot;/g, '"'));
        assert.equal(parsed.noBaseHref, `http://127.0.0.1:${port}/api/views/details.html`, `Pass-34 #10: anchor.href MUST resolve against response URL, not /ui/page.html (got ${JSON.stringify(parsed)})`);
        assert.equal(parsed.noBaseUri, `http://127.0.0.1:${port}/api/views/result.html`);
        assert.equal(parsed.relBaseHref, `http://127.0.0.1:${port}/api/views/nested/details.html`, "Pass-34 #10: Relative <base href> MUST resolve anchor.href against response URL");
        assert.equal(parsed.absBaseHref, "https://cdn.example/assets/details.html", "Pass-34 #10: Explicit absolute <base href> MUST be preserved");
      } finally {
        await new Promise((r) => srv.close(r));
        fsMod.rmSync(profDir64, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      }
    }
  });

  await t.test("64.4 (#12, #13, #14, #15, #16, #17, #18) Benchmark label, Windows case-insensitive license strip, Node ESM export order, and Linux cgroup containment hardening", async () => {
    // (#12) File header & case report name accurately identify Node HTTP client measurement
    const benchSrc = fsMod.readFileSync(pathMod.join(__dirname, "../benchmarks/run_live_benchmark.js"), "utf8");
    assert.ok(benchSrc.includes('Node HTTP client (curl UA)'), "Pass-34 #12: Raw HTTP case MUST be labeled as Node HTTP client measurement");
    assert.ok(benchSrc.includes('"curl_http_scraper"'), "Pass-34 #12: Existing result identifier curl_http_scraper MUST be preserved");

    // (#17) Case-insensitive CLOAKBROWSER_LICENSE_KEY stripping on Windows
    const winStripped = buildBenchChildEnv(
      { CloakBrowser_License_Key: "extra-secret" },
      { includeCloakLicense: false, baseEnv: { CloakBrowser_License_Key: "base-secret", cloakbrowser_license_key: "lower-secret", PATH: "C:\\Windows" }, platform: "win32" }
    );
    assert.equal(Object.keys(winStripped).some((k) => k.toLowerCase() === "cloakbrowser_license_key"), false, `Pass-34 #17: Windows child env MUST strip all case variants of CLOAKBROWSER_LICENSE_KEY (got ${JSON.stringify(winStripped)})`);
    const winKept = buildBenchChildEnv(null, { includeCloakLicense: true, baseEnv: { CloakBrowser_License_Key: "opted-in-secret" }, platform: "win32" });
    assert.equal(winKept.CloakBrowser_License_Key, "opted-in-secret", "Pass-34 #17: Opted-in Windows CloakBrowser case MUST retain its license key");

    // (#16) ESM_IMPORT_HELPER follows Node's ESM export key ordering under NODE_PATH, preserves unconditional exports, and rejects unsupported/require-only exports
    const tmpNp = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p34_esm_"));
    try {
      const mkPkg = (name, pkgJson, files) => {
        const d = pathMod.join(tmpNp, name);
        fsMod.mkdirSync(d, { recursive: true });
        fsMod.writeFileSync(pathMod.join(d, "package.json"), JSON.stringify(pkgJson));
        for (const [f, content] of Object.entries(files)) {
          fsMod.writeFileSync(pathMod.join(d, f), content);
        }
      };
      mkPkg("node-first-pkg", { name: "node-first-pkg", type: "module", exports: { ".": { node: "./node.mjs", default: "./browser.mjs" } } }, {
        "node.mjs": 'export const picked = "node-branch";\n',
        "browser.mjs": 'export const picked = "browser-branch";\n',
      });
      mkPkg("uncond-pkg", { name: "uncond-pkg", type: "module", exports: "./entry.mjs" }, {
        "entry.mjs": 'export const picked = "unconditional";\n',
      });
      mkPkg("cjs-only-exp-pkg", { name: "cjs-only-exp-pkg", exports: { ".": { require: "./only.cjs" } } }, {
        "only.cjs": "module.exports = { picked: 'cjs' };\n",
      });
      const runEsm = (pkg) => spawnSync(
        process.execPath,
        ["-e", `${ESM_IMPORT_HELPER}\n(async () => { const m = await importConfiguredPkg(${JSON.stringify(pkg)}); console.log(m.picked); })().catch((e) => { console.error(e.message); process.exit(1); });`],
        { env: { ...process.env, NODE_PATH: tmpNp }, encoding: "utf8" }
      );
      const rNodeFirst = runEsm("node-first-pkg");
      assert.equal(rNodeFirst.status, 0, `Pass-34 #16: node-first-pkg failed: ${rNodeFirst.stderr}`);
      assert.equal(rNodeFirst.stdout.trim(), "node-branch", "Pass-34 #16: Conditional export with 'node' listed before 'default' MUST pick 'node' branch");
      const rUncond = runEsm("uncond-pkg");
      assert.equal(rUncond.status, 0, `Pass-34 #16: uncond-pkg failed: ${rUncond.stderr}`);
      assert.equal(rUncond.stdout.trim(), "unconditional", "Pass-34 #16: Unconditional string export MUST remain supported");
      const rCjsOnly = runEsm("cjs-only-exp-pkg");
      assert.notEqual(rCjsOnly.status, 0, "Pass-34 #16: Require-only export map MUST be rejected rather than selecting wrong branch");
      assert.match(rCjsOnly.stderr, /VB_BROKEN_INTEGRATION/);
    } finally {
      fsMod.rmSync(tmpNp, { recursive: true, force: true });
    }

    if (process.platform === "linux") {
      // (#13 & #18) Read-only/invalid baseDir rejects before launch; partial attach (wroteProcs=true, verify failed) retains cgroup until empty
      const tmpCg = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p34_cg_"));
      const sentinel = pathMod.join(tmpCg, "ran.txt");
      try {
        const noDir = pathMod.join(tmpCg, "nonexistent_ro_cg");
        const rFailPre = await spawnWithProcessGroupTimeout(
          process.execPath,
          ["-e", `require("node:fs").writeFileSync(${JSON.stringify(sentinel)}, "ran");`],
          { timeout: 3000, linuxCgroupBaseDir: noDir }
        );
        assert.equal(rFailPre.cleanupConfirmed, false);
        assert.ok(rFailPre.error instanceof Error);
        assert.equal(fsMod.existsSync(sentinel), false, "Pass-34 #13: Tool MUST NOT start when cgroup creation fails");

        // (#18) Simulate cgroup.procs write succeeding while verification read fails (relPath mismatch) -> wroteProcs=true & retained until empty!
        const fakeCgDir = pathMod.join(tmpCg, "fake_cg");
        fsMod.mkdirSync(fakeCgDir);
        const cgObj = { dir: fakeCgDir, relPath: "/never/matches/proc/cgroup", verified: false, removed: false };
        const attached = attachPidToLinuxCgroup(cgObj, process.pid);
        assert.equal(attached, false, "Pass-34 #18: Verification mismatch MUST return false");
        assert.equal(cgObj.wroteProcs, true, "Pass-34 #18: Partial attachment after cgroup.procs write MUST set wroteProcs=true");
        assert.equal(cgObj.verified, false, "Pass-34 #18: Partial attachment MUST NOT mark cgroup verified");
        // While cgroup.procs is non-empty, removeLinuxCgroupIfEmpty keeps it; then verify actual empty-cgroup removal!
        fsMod.writeFileSync(pathMod.join(fakeCgDir, "cgroup.events"), "populated 1\n");
        removeLinuxCgroupIfEmpty(cgObj);
        assert.equal(cgObj.removed, false);
        assert.equal(fsMod.existsSync(fakeCgDir), true);
        // Pass-35 #12: Invoke removeLinuxCgroupIfEmpty on an actual empty delegated cgroup (where kernel files exist while rmdir succeeds)
        // and assert both cgObj.removed === true AND directory absence before teardown!
        const realEmptyCg = createLinuxCaseCgroup(`p35_empty_${Date.now()}`);
        if (realEmptyCg) {
          assert.equal(fsMod.existsSync(realEmptyCg.dir), true);
          removeLinuxCgroupIfEmpty(realEmptyCg);
          assert.equal(realEmptyCg.removed, true, "Pass-35 #12: removeLinuxCgroupIfEmpty MUST mark empty delegated cgroup removed=true");
          assert.equal(fsMod.existsSync(realEmptyCg.dir), false, "Pass-35 #12: Empty delegated cgroup directory MUST be removed before teardown");
        }

        // (#14) Verified Linux cgroup escalation uses cgroup.kill ONLY and NEVER follows with numeric killFn(pid, sig) calls!
        const fakeVerifiedDir = pathMod.join(tmpCg, "verified_cg");
        fsMod.mkdirSync(fakeVerifiedDir);
        fsMod.writeFileSync(pathMod.join(fakeVerifiedDir, "cgroup.kill"), "0\n");
        const fakeChild = { pid: 818181, exitCode: 0, signalCode: null, kill() {} };
        registerProcessGroupChild(fakeChild, {
          tag: "cg-kill-only",
          rootStartKey: "100",
          isSupervisor: true,
          innerExited: true,
          trackedPids: [[818200, { pgid: 818200, startKey: "200" }]],
          linuxCgroup: { dir: fakeVerifiedDir, relPath: null, verified: true, removed: false },
        });
        const numericKills = [];
        signalProcessGroup(fakeChild, "SIGKILL", {
          platform: "linux",
          killFn: (p, s) => numericKills.push([p, s]),
          procTableScanner: () => new Map([[818200, { pid: 818200, ppid: 1, pgid: 818200, state: "S", startKey: "200" }]]),
        });
        assert.equal(fsMod.readFileSync(pathMod.join(fakeVerifiedDir, "cgroup.kill"), "utf8").trim(), "1", "Pass-34 #14: Verified Linux cgroup SIGKILL MUST write '1' to cgroup.kill");
        assert.equal(numericKills.length, 0, `Pass-34 #14: Verified Linux cgroup kill MUST NOT follow up with numeric killFn(pid, sig) calls (got ${JSON.stringify(numericKills)})`);
      } finally {
        fsMod.rmSync(tmpCg, { recursive: true, force: true });
      }
    }
  });
});

test("65. Pass-35 audit regressions (XHR responseType change while HEADERS_RECEIVED before first body chunk, Blob URL native XHR bypass under ['*'], valid XML <parsererror/> preservation, Fetch validated no-cors headers before attestation, Linux cgroup.kill pre-launch & setup check, Windows NO_CHILD_CREATED outcome, CloakBrowser loaded-copy peer resolution, --out symlink target preservation)", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const { spawnSync } = require("node:child_process");
  const {
    ESM_IMPORT_HELPER,
    buildWinJobLauncherScript,
    spawnWithProcessGroupTimeout,
    signalProcessGroup,
    registerProcessGroupChild,
    assertLinuxContainmentReady,
    isLinuxCgroupHardKillUsable,
    prepareBenchOutPath,
    writeBenchResultsFile,
  } = require("../benchmarks/run_live_benchmark.js");

  await t.test("65.1 (#1, #2, #3, #4) SDK XHR responseType before first chunk, Blob URL native bypass, valid <parsererror/> XML, and Fetch validated no-cors headers", { timeout: 5000 }, async () => {
    const mkEnv35 = ({ protectedPaths = ["/api"], fetchImpl = null, nativeXhrSend = null, domParser = null } = {}) => {
      const calls = [];
      let ticketCount = 0;
      const src = buildBrowserGateScript({
        protectedPaths,
        mode: "strict",
        antiCdp: false,
      });
      class NativeXhr {
        constructor() {
          this.readyState = 0;
          this.status = 0;
          this.statusText = "";
          this.responseText = "";
          this.response = "";
          this.responseType = "";
          this.responseXML = null;
          this.responseURL = "";
          this.timeout = 0;
          this.withCredentials = false;
          this.upload = new EventTarget();
          this._ls = new Map();
          this._openArgs = null;
        }
        addEventListener(type, fn) { const a = this._ls.get(type) || []; a.push(fn); this._ls.set(type, a); }
        removeEventListener(type, fn) { const a = this._ls.get(type); if (a) this._ls.set(type, a.filter((f) => f !== fn)); }
        dispatchEvent(ev) {
          const h = this["on" + ev.type];
          if (typeof h === "function") h.call(this, ev);
          for (const fn of (this._ls.get(ev.type) || []).slice()) fn.call(this, ev);
          return true;
        }
        open(...args) { this._openArgs = args; this.readyState = 1; }
        setRequestHeader() {}
        overrideMimeType() {}
        abort() { this.readyState = 0; }
        send(b) { if (nativeXhrSend) nativeXhrSend(this, b); }
      }
      class MockProgressEvent extends Event { constructor(t, o = {}) { super(t); Object.assign(this, o); } }
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console, setTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, FormData, ReadableStream,
        AbortController, AbortSignal, Event, ProgressEvent: MockProgressEvent, EventTarget, DOMException,
        ...(domParser ? { DOMParser: domParser } : {}),
        crypto: crypto.webcrypto,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: "Mozilla/5.0 Chrome/130.0.0.0", webdriver: false, languages: ["en-US"], hardwareConcurrency: 8, maxTouchPoints: 0 },
        document: { baseURI: "https://app.example/home", readyState: "complete", addEventListener() {}, createElement: () => ({ style: {} }) },
        performance: { now: () => Date.now() },
        XMLHttpRequest: NativeXhr,
        fetch: async (input, init) => {
          const u = input instanceof Request ? input.url : String(input);
          if (u.endsWith("/__veilbreak/ticket")) {
            ticketCount += 1;
            return new Response(JSON.stringify({ ok: true, ticket: "tk35", challenge: "00", difficulty: 0, mode: "strict" }), {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          }
          const effReq = new Request(input, init);
          const hObj = {};
          effReq.headers.forEach((v, k) => { hObj[k.toLowerCase()] = v; });
          let effBodyText = null;
          if (effReq.body !== null) {
            try { effBodyText = await effReq.clone().text(); } catch {}
          }
          calls.push({ url: effReq.url, mode: effReq.mode, headers: hObj, bodyText: effBodyText });
          if (fetchImpl) return fetchImpl(effReq, undefined, calls.length);
          return new Response("ok", { status: 200 });
        },
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      vm.runInContext(src, ctx);
      return { ctx, calls, getTickets: () => ticketCount };
    };

    // (#1) Setting responseType = "json" asynchronously WHILE readyState === 2 (before first body chunk arrives) yields parsed JSON object!
    {
      let pushChunk;
      const bodyStream = new ReadableStream({
        start(ctrl) {
          pushChunk = () => {
            ctrl.enqueue(new TextEncoder().encode('{"delayed":true,"n":42}'));
            ctrl.close();
          };
        },
      });
      const env1 = mkEnv35({
        fetchImpl: () => new Response(bodyStream, { status: 200, headers: { "content-type": "application/json" } }),
      });
      const x1 = new env1.ctx.XMLHttpRequest();
      let sawHeaders = null;
      const headersP = new Promise((r) => { sawHeaders = r; });
      const loadP = new Promise((resolve, reject) => {
        x1.onreadystatechange = () => { if (x1.readyState === 2 && sawHeaders) sawHeaders(); };
        x1.onload = () => resolve();
        x1.onerror = () => reject(new Error("Pass-35 #1: unexpected error"));
      });
      let dlTimer = null;
      const dlP = new Promise((_, reject) => { dlTimer = setTimeout(() => reject(new Error("Pass-35 #1: timed out")), 3000); });
      loadP.catch(() => {});
      try {
        x1.open("GET", "/api/delayed-json");
        x1.send();
        await Promise.race([headersP, dlP]);
        assert.equal(x1.readyState, 2);
        x1.responseType = "json";
        pushChunk();
        await Promise.race([loadP, dlP]);
      } finally {
        clearTimeout(dlTimer);
      }
      assert.equal(x1.responseType, "json");
      assert.equal(typeof x1.response, "object");
      assert.deepEqual(JSON.parse(JSON.stringify(x1.response)), { delayed: true, n: 42 }, "Pass-35 #1: responseType='json' set during HEADERS_RECEIVED before first body chunk MUST yield parsed object");
    }

    // (#2) With protectedPaths: ["*"], local blob: URL bypasses protected XHR and stays on native XHR path!
    {
      let nativeBlobArgs = null;
      const env2 = mkEnv35({
        protectedPaths: ["*"],
        nativeXhrSend: (xhr) => {
          nativeBlobArgs = xhr._openArgs;
          xhr.status = 200;
          xhr.responseText = "local-blob-data";
          xhr.response = "local-blob-data";
          xhr.readyState = 4;
          xhr.dispatchEvent(new Event("load"));
        },
      });
      const xBlob = new env2.ctx.XMLHttpRequest();
      const blobUrl = "blob:https://app.example/550e8400-e29b-41d4-a716-446655440000";
      xBlob.open("GET", blobUrl);
      xBlob.send();
      assert.ok(nativeBlobArgs && nativeBlobArgs[1] === blobUrl, "Pass-35 #2: Local blob: URL under ['*'] MUST execute via native XHR");
      assert.equal(xBlob.responseText, "local-blob-data");
      assert.equal(env2.getTickets(), 0, "Pass-35 #2: Local blob: URL MUST NOT acquire a VeilBreak ticket");
      assert.equal(env2.calls.length, 0, "Pass-35 #2: Local blob: URL MUST NOT be dispatched through fetch");
    }

    // (#3) Valid XML <parsererror/> (no parsererror namespace!) MUST remain available as responseXML; malformed XML still yields null!
    {
      const ERR_NS = "http://www.mozilla.org/newlayout/xml/parsererror.xml";
      class MockDomParser {
        parseFromString(str) {
          if (str === "<" || str.includes("<broken>")) {
            const pe = { localName: "parsererror", namespaceURI: ERR_NS };
            return {
              documentElement: pe,
              getElementsByTagName: (n) => (n === "parsererror" ? [pe] : []),
              getElementsByTagNameNS: (ns, n) => (ns === ERR_NS && n === "parsererror" ? [pe] : []),
            };
          }
          const root = { localName: "parsererror", namespaceURI: null };
          return {
            documentElement: root,
            getElementsByTagName: (n) => (n === "parsererror" ? [root] : []),
            getElementsByTagNameNS: () => [],
          };
        }
      }
      const env3 = mkEnv35({
        domParser: MockDomParser,
        fetchImpl: (_in, _init, n) => new Response(n === 1 ? "<parsererror/>" : "<root><broken></root>", {
          status: 200,
          headers: { "content-type": "application/xml" },
        }),
      });
      const xValid = new env3.ctx.XMLHttpRequest();
      const vDone = new Promise((resolve, reject) => {
        const tid = setTimeout(() => reject(new Error("Pass-35 #3 valid timeout")), 3000);
        xValid.onload = () => { clearTimeout(tid); resolve(); };
        xValid.onerror = () => { clearTimeout(tid); reject(new Error("Pass-35 #3 valid error")); };
      });
      xValid.open("GET", "/api/valid-parsererror-xml");
      xValid.send();
      await vDone;
      assert.ok(xValid.responseXML && xValid.responseXML.documentElement?.localName === "parsererror", "Pass-35 #3: Valid <parsererror/> XML MUST NOT be discarded by root localName alone");

      const xBroken = new env3.ctx.XMLHttpRequest();
      const bDone = new Promise((resolve, reject) => {
        const tid = setTimeout(() => reject(new Error("Pass-35 #3 broken timeout")), 3000);
        xBroken.onload = () => { clearTimeout(tid); resolve(); };
        xBroken.onerror = () => { clearTimeout(tid); reject(new Error("Pass-35 #3 broken error")); };
      });
      xBroken.open("GET", "/api/broken-xml");
      xBroken.send();
      await bDone;
      assert.equal(xBroken.responseXML, null, "Pass-35 #3: Genuine malformed XML parsererror MUST still yield null responseXML");
    }

    // (#4) Fetch with mode:"no-cors" uses validated Request headers (stripping non-safelisted X-Client-Label) before adding attestation,
    //      and FormData body does not inherit a stale validation-Request multipart boundary!
    {
      const SAFELISTED_NOCORS = new Set(["accept", "accept-language", "content-language", "range"]);
      const SAFELISTED_CT = new Set(["application/x-www-form-urlencoded", "multipart/form-data", "text/plain"]);
      class BrowserNoCorsRequest extends Request {
        constructor(input, init = undefined) {
          const mode = String((init && init.mode) || (input instanceof Request ? input.mode : "") || "").toLowerCase();
          if (mode === "no-cors" && init && init.headers) {
            const filtered = new Headers();
            const srcH = new Headers(init.headers);
            srcH.forEach((v, k) => {
              const kl = k.toLowerCase();
              if (SAFELISTED_NOCORS.has(kl)) filtered.set(k, v);
              else if (kl === "content-type" && SAFELISTED_CT.has(v.split(";")[0].trim().toLowerCase())) filtered.set(k, v);
            });
            super(input, { ...init, headers: filtered });
          } else {
            super(input, init);
          }
        }
      }
      const env4 = mkEnv35();
      env4.ctx.Request = BrowserNoCorsRequest;
      const r4 = await env4.ctx.fetch("/api/nocors-hdrs", {
        method: "POST",
        mode: "no-cors",
        headers: { "X-Client-Label": "must-be-filtered", "Accept-Language": "en-US" },
        body: "hi",
      });
      assert.equal(r4.status, 200);
      assert.equal(env4.calls.length, 1);
      assert.equal(env4.calls[0].mode, "same-origin", "Pass-35 #4: Attested send MUST retain mode:same-origin");
      assert.equal(env4.calls[0].headers["x-client-label"], undefined, "Pass-35 #4: Non-safelisted header filtered by no-cors validation MUST NOT be sent");
      assert.equal(env4.calls[0].headers["accept-language"], "en-US", "Pass-35 #4: Safelisted header MUST be preserved");
      assert.equal(env4.calls[0].headers["x-vb-ticket"], "tk35", "Pass-35 #4: Attestation ticket MUST still be added");

      // FormData boundary check: effective Content-Type multipart boundary MUST match the serialized body!
      const fd4 = new FormData();
      fd4.append("k", "v");
      await env4.ctx.fetch("/api/nocors-fd", { method: "POST", mode: "no-cors", headers: { "X-Client-Label": "drop" }, body: fd4 });
      assert.equal(env4.calls.length, 2);
      assert.equal(env4.calls[1].headers["x-client-label"], undefined);
      const fdCt = env4.calls[1].headers["content-type"] || "";
      const bMatch = /multipart\/form-data;\s*boundary=([^\s;]+)/i.exec(fdCt);
      assert.ok(bMatch, `Pass-36 #9: Effective FormData Content-Type MUST include multipart boundary (got ${fdCt})`);
      assert.ok(
        env4.calls[1].bodyText && env4.calls[1].bodyText.includes(`--${bMatch[1]}\r\n`) && env4.calls[1].bodyText.includes(`--${bMatch[1]}--`),
        `Pass-36 #9: Effective FormData boundary (${bMatch[1]}) MUST match serialized body (${JSON.stringify(env4.calls[1].bodyText)})`
      );
    }
  });

  await t.test("65.2 (#13, #14, #15, #16, #17) Benchmark Linux cgroup.kill pre-check & setup check, Windows NO_CHILD_CREATED, CloakBrowser loaded-copy peer, and --out symlink preservation", { timeout: 10000 }, async () => {
    const tmpDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p35_bench_"));
    try {
      // (#14) Windows Job Object launcher emits VB_JOB_CLEANUP=NO_CHILD_CREATED on !created; parent clears host tracking while preserving launch error
      const psScript = buildWinJobLauncherScript();
      assert.match(psScript, /VB_JOB_CLEANUP=NO_CHILD_CREATED:/, "Pass-35 #14: Windows Job host !created branch MUST emit NO_CHILD_CREATED outcome");

      // (#13 & #15) Linux setup check rejects missing/unusable cgroup.kill before benchmark starts; signalProcessGroup preserves write error
      if (process.platform === "linux") {
        const missingBase = pathMod.join(tmpDir, "no_such_cg_base");
        assert.throws(
          () => assertLinuxContainmentReady({ platform: "linux", baseDir: missingBase }),
          /Linux benchmark setup failed/,
          "Pass-35 #15: Unavailable Linux containment MUST throw setup failure before benchmark starts"
        );
        const cg510Base = pathMod.join(tmpDir, "cg_510_base");
        fsMod.mkdirSync(cg510Base);
        assert.throws(
          () => assertLinuxContainmentReady({ platform: "linux", baseDir: cg510Base }),
          /cgroup\.procs\/cgroup\.kill/,
          "Pass-35 #13/#15: Linux cgroup without cgroup.kill MUST fail mandatory setup check"
        );
        const sentinel510 = pathMod.join(tmpDir, "ran_510.txt");
        const r510 = await spawnWithProcessGroupTimeout(
          process.execPath,
          ["-e", `require("node:fs").writeFileSync(${JSON.stringify(sentinel510)}, "ran");`],
          { timeout: 3000, linuxCgroupBaseDir: cg510Base }
        );
        assert.equal(r510.cleanupConfirmed, false);
        assert.ok(r510.error && /cgroup\.kill/.test(r510.error.message), `Pass-35 #13: Missing cgroup.kill MUST abort before GO (got ${r510.error?.message})`);
        assert.equal(fsMod.existsSync(sentinel510), false, "Pass-35 #13: Child MUST NOT launch when cgroup.kill is unusable");

        const roCgDir = pathMod.join(tmpDir, "ro_cg");
        fsMod.mkdirSync(roCgDir);
        assert.equal(isLinuxCgroupHardKillUsable({ dir: roCgDir, removed: false }), false);
        const cgState = { dir: roCgDir, relPath: null, verified: true, removed: false };
        const fakeChild = { pid: 777771, exitCode: null, signalCode: null, kill() {} };
        registerProcessGroupChild(fakeChild, { tag: "p35-kill-err", rootStartKey: "1", isSupervisor: true, innerExited: false, linuxCgroup: cgState });
        const kills = [];
        signalProcessGroup(fakeChild, "SIGKILL", { platform: "linux", killFn: (p, s) => kills.push([p, s]) });
        assert.ok(cgState.lastKillError instanceof Error, "Pass-35 #13: Failed cgroup.kill write MUST preserve error on cgroup object");
        assert.deepEqual(kills, [[-777771, "SIGKILL"]], "Pass-35 #13: Un-reaped wrapper fallback may signal -child.pid only when cgroup.kill fails");
      }

      // (#16) CloakBrowser peer resolution uses the exact copy that importConfiguredPkg loaded (checkout beats incomplete NODE_PATH!)
      const checkoutDir = pathMod.join(tmpDir, "checkout");
      const npDir = pathMod.join(tmpDir, "node_path_incomplete");
      fsMod.mkdirSync(pathMod.join(checkoutDir, "node_modules", "cloakbrowser"), { recursive: true });
      fsMod.mkdirSync(pathMod.join(checkoutDir, "node_modules", "playwright-core"), { recursive: true });
      fsMod.mkdirSync(pathMod.join(npDir, "cloakbrowser"), { recursive: true });
      fsMod.writeFileSync(pathMod.join(checkoutDir, "package.json"), JSON.stringify({ name: "chk", private: true }));
      fsMod.writeFileSync(pathMod.join(checkoutDir, "node_modules", "cloakbrowser", "package.json"), JSON.stringify({ name: "cloakbrowser", type: "module", main: "index.mjs" }));
      fsMod.writeFileSync(pathMod.join(checkoutDir, "node_modules", "cloakbrowser", "index.mjs"), 'export default { src: "checkout" };\n');
      fsMod.writeFileSync(pathMod.join(checkoutDir, "node_modules", "playwright-core", "package.json"), JSON.stringify({ name: "playwright-core", type: "module", main: "index.mjs" }));
      fsMod.writeFileSync(pathMod.join(checkoutDir, "node_modules", "playwright-core", "index.mjs"), 'export const peer = "checkout-pw-core";\n');
      fsMod.writeFileSync(pathMod.join(npDir, "cloakbrowser", "package.json"), JSON.stringify({ name: "cloakbrowser", type: "module", main: "index.mjs" }));
      fsMod.writeFileSync(pathMod.join(npDir, "cloakbrowser", "index.mjs"), 'export default { src: "node_path" };\n');
      const rPeer = spawnSync(
        process.execPath,
        ["-e", `${ESM_IMPORT_HELPER}\n(async () => { const c = await importConfiguredPkg("cloakbrowser"); const p = await importPeerOfConfiguredPkg("cloakbrowser", "playwright-core"); console.log(JSON.stringify({ c: c.default.src, p: p.peer })); })();`],
        { cwd: checkoutDir, env: { ...process.env, NODE_PATH: npDir }, encoding: "utf8", timeout: 5000 }
      );
      assert.equal(rPeer.status, 0, `Pass-35 #16: Checkout copy peer resolution failed: ${rPeer.stderr}`);
      assert.deepEqual(JSON.parse(rPeer.stdout.trim()), { c: "checkout", p: "checkout-pw-core" }, "Pass-35 #16: Peer MUST resolve from the loaded checkout CloakBrowser copy, not incomplete NODE_PATH copy");
    } finally {
      fsMod.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await t.test("65.3 (#17) Accepted --out symlink updates target file without replacing symlink", (st) => {
    const tmpSym = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p35_sym_"));
    try {
      const realDir = pathMod.join(tmpSym, "real_reports");
      fsMod.mkdirSync(realDir);
      const realTarget = pathMod.join(realDir, "report.json");
      fsMod.writeFileSync(realTarget, '{"stale":true}\n');
      const linkPath = pathMod.join(tmpSym, "latest-report.json");
      try {
        fsMod.symlinkSync(realTarget, linkPath);
      } catch (err) {
        if (err && (err.code === "EPERM" || err.code === "EACCES" || err.code === "ENOSYS" || err.code === "ENOTSUP" || err.code === "EOPNOTSUPP")) {
          st.skip(`Host cannot create file symlinks (${err.code})`);
          return;
        }
        throw err;
      }
      prepareBenchOutPath(linkPath);
      writeBenchResultsFile(linkPath, '{"fresh":true}\n');
      assert.equal(fsMod.lstatSync(linkPath).isSymbolicLink(), true, "Pass-35 #17: Accepted --out symlink MUST remain a symlink (not replaced by rename)");
      assert.equal(fsMod.readFileSync(realTarget, "utf8"), '{"fresh":true}\n', "Pass-35 #17: Symlink target file MUST receive the new report contents");
    } finally {
      fsMod.rmSync(tmpSym, { recursive: true, force: true });
    }
  });
});

test("66. Pass-36 audit regressions (XHR upload.loadstart before /ticket timeout, XHR open async=undefined default, Request small-body ticket retry without stream pull-ahead, XML attribute literal tab vs &#x9;, Win Job creation-time + Add-Type no-child outcome, POSIX supervisor NODE_OPTIONS isolation)", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const {
    buildWinJobLauncherScript,
    spawnWithProcessGroupTimeout,
  } = require("../benchmarks/run_live_benchmark.js");

  await t.test("66.1 (#1, #2, #3, #5) XHR upload.loadstart before /ticket, open(..., undefined) async, Request small-body ticket retry, and XML attribute whitespace normalization", { timeout: 5000 }, async () => {
    const mkEnv36 = ({ fetchImpl = null, delayTicketMs = 0, nativeXhrSend = null, ttXml = false } = {}) => {
      const calls = [];
      let ticketCount = 0;
      const src = buildBrowserGateScript({ protectedPaths: ["/api"], mode: "strict", antiCdp: false });
      class MockProgressEvent extends Event { constructor(ty, o = {}) { super(ty); Object.assign(this, o); } }
      class NativeXhr {
        constructor() {
          this.readyState = 0; this.status = 0; this.statusText = "";
          this.responseText = ""; this.response = ""; this.responseType = ""; this.responseXML = null;
          this.timeout = 0; this.withCredentials = false;
          this.upload = new EventTarget();
          this._ls = new Map(); this._openArgs = null;
        }
        addEventListener(ty, fn) { const a = this._ls.get(ty) || []; a.push(fn); this._ls.set(ty, a); }
        removeEventListener(ty, fn) { const a = this._ls.get(ty); if (a) this._ls.set(ty, a.filter((f) => f !== fn)); }
        dispatchEvent(ev) {
          const h = this["on" + ev.type];
          if (typeof h === "function") h.call(this, ev);
          for (const fn of (this._ls.get(ev.type) || []).slice()) fn.call(this, ev);
          return true;
        }
        open(...args) { this._openArgs = args; this.readyState = 1; }
        setRequestHeader() {}
        overrideMimeType() {}
        abort() { this.readyState = 0; }
        send(b) { if (nativeXhrSend) nativeXhrSend(this, b); }
      }
      const mkXmlDoc = () => {
        const mkEl = (ns, tag) => {
          const attrs = new Map();
          return {
            tagName: tag, namespaceURI: ns, children: [],
            setAttributeNS(_n, k, v) { attrs.set(k, v); },
            getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
            appendChild(c) { this.children.push(c); return c; },
          };
        };
        const doc = {
          documentElement: null, children: [],
          createElementNS: (ns, tag) => mkEl(ns, tag),
          createTextNode: (v) => ({ nodeType: 3, data: v }),
          appendChild(c) { this.children.push(c); if (!this.documentElement) this.documentElement = c; return c; },
        };
        return doc;
      };
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console, setTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, FormData, ReadableStream,
        AbortController, AbortSignal, Event, ProgressEvent: MockProgressEvent, EventTarget, DOMException,
        crypto: crypto.webcrypto,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: "Mozilla/5.0 Chrome/130.0.0.0", webdriver: false, languages: ["en-US"], hardwareConcurrency: 8, maxTouchPoints: 0 },
        document: {
          baseURI: "https://app.example/home", readyState: "complete",
          addEventListener() {}, createElement: () => ({ style: {} }),
          implementation: { createDocument: () => mkXmlDoc() },
        },
        ...(ttXml ? { trustedTypes: { defaultPolicy: null }, DOMParser: class { parseFromString() { throw new TypeError("TrustedHTML required"); } } } : {}),
        performance: { now: () => Date.now() },
        XMLHttpRequest: NativeXhr,
        fetch: async (input, init) => {
          const u = input instanceof Request ? input.url : String(input);
          if (u.endsWith("/__veilbreak/ticket")) {
            ticketCount += 1;
            if (delayTicketMs > 0) await new Promise((r) => setTimeout(r, delayTicketMs));
            return new Response(JSON.stringify({ ok: true, ticket: `tk36_${ticketCount}`, challenge: "00", difficulty: 0, mode: "strict" }), {
              status: 200, headers: { "content-type": "application/json" },
            });
          }
          calls.push({ input, init, url: u });
          if (fetchImpl) return fetchImpl(input, init, calls.length);
          return new Response("ok", { status: 200 });
        },
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      vm.runInContext(src, ctx);
      return { ctx, calls, getTickets: () => ticketCount };
    };

    // (#1) Protected POST timing out while /ticket is pending MUST emit upload.loadstart BEFORE upload.timeout and upload.loadend!
    {
      const env1 = mkEnv36({ delayTicketMs: 250 });
      const x1 = new env1.ctx.XMLHttpRequest();
      const upEvs = [];
      for (const ev of ["loadstart", "timeout", "loadend"]) {
        x1.upload.addEventListener(ev, () => upEvs.push(ev));
      }
      const done1 = new Promise((r) => x1.addEventListener("loadend", r, { once: true }));
      x1.open("POST", "/api/slow-ticket-up");
      x1.timeout = 25;
      x1.send("upload-bytes");
      await done1;
      assert.deepEqual(upEvs, ["loadstart", "timeout", "loadend"], `Pass-36 #1: Upload MUST emit loadstart before timeout/loadend while waiting on /ticket (got ${JSON.stringify(upEvs)})`);
    }

    // (#2) WHATWG XHR open() two-overload semantics: omitted 3rd arg defaults async=true (attested), while explicit undefined/false stay synchronous!
    {
      let nativeSyncCalled = 0;
      const env2 = mkEnv36({
        nativeXhrSend: () => { nativeSyncCalled += 1; },
      });
      const xOmit = new env2.ctx.XMLHttpRequest();
      const doneO = new Promise((r) => xOmit.addEventListener("loadend", r, { once: true }));
      xOmit.open("POST", "/api/save-omitted");
      xOmit.send("payload");
      await doneO;
      assert.equal(env2.calls.length, 1, "Pass-36 #2: open(method, url) with omitted 3rd arg MUST default async=true and dispatch attested Fetch");
      assert.equal(env2.getTickets(), 1, "Pass-37 #6: 2-arg async XHR MUST acquire exactly one VeilBreak ticket");
      const hOmit = new Headers(env2.calls[0].init && env2.calls[0].init.headers);
      assert.ok(hOmit.get("x-vb-ticket"), "Pass-37 #6: 2-arg async XHR Fetch request MUST include X-VB-Ticket");
      assert.ok(hOmit.get("x-vb-attest"), "Pass-37 #6: 2-arg async XHR Fetch request MUST include X-VB-Attest");
      assert.equal(nativeSyncCalled, 0);

      const xUndef = new env2.ctx.XMLHttpRequest();
      xUndef.open("POST", "/api/save-undef", undefined);
      xUndef.send("payload");
      assert.equal(nativeSyncCalled, 1, "Pass-36 #2: open(..., undefined) MUST follow WHATWG XHR overload (Boolean(undefined) === false, synchronous)");

      const xSync = new env2.ctx.XMLHttpRequest();
      xSync.open("POST", "/api/save-sync", false);
      xSync.send("payload");
      assert.equal(nativeSyncCalled, 2, "Pass-36 #2: Explicit open(..., false) MUST preserve synchronous native XHR");
    }

    // (#3) Small Request body retries cleanly on 403 X-VB-Retry-Ticket: 1, while oversized (>4 MiB) Request body skips retry!
    {
      const bodies = [];
      const env3 = mkEnv36({
        fetchImpl: async (input, _init, n) => {
          const txt = input instanceof Request ? await input.text() : "";
          bodies.push(txt);
          if (n === 1) return new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } });
          return new Response("saved-ok", { status: 200 });
        },
      });
      const reqSmall = new env3.ctx.Request("https://app.example/api/save", { method: "POST", body: "draft" });
      const resSmall = await env3.ctx.fetch(reqSmall);
      assert.equal(resSmall.status, 200, "Pass-36 #3: Small Request body MUST retry cleanly on 403 X-VB-Retry-Ticket: 1");
      assert.deepEqual(bodies, ["draft", "draft"], "Pass-36 #3: Retry MUST send exact original Request body");

      // Oversized (>4 MiB) Request body MUST NOT retry!
      const envBig = mkEnv36({
        fetchImpl: async (input) => {
          if (input instanceof Request && input.body) await input.arrayBuffer();
          return new Response("retry-denied", { status: 403, headers: { "x-vb-retry-ticket": "1" } });
        },
      });
      const bigReq = new envBig.ctx.Request("https://app.example/api/big", { method: "POST", body: new Uint8Array(4 * 1024 * 1024 + 16) });
      const resBig = await envBig.ctx.fetch(bigReq);
      assert.equal(resBig.status, 403, "Pass-36 #3: Oversized (>4 MiB) Request body MUST NOT retry");
      assert.equal(envBig.calls.length, 1);
    }

    // (#5) Trusted Types XML fallback normalizes literal tab/newline in attribute values to space while preserving &#x9;!
    {
      const env5 = mkEnv36({
        ttXml: true,
        fetchImpl: async () => new Response('<item raw="a\tb\nc" ref="a&#x9;b"/>', { status: 200, headers: { "content-type": "application/xml" } }),
      });
      const x5 = new env5.ctx.XMLHttpRequest();
      const done5 = new Promise((r) => x5.addEventListener("loadend", r, { once: true }));
      x5.open("GET", "/api/xml-attr-ws");
      x5.send();
      await done5;
      assert.ok(x5.responseXML && x5.responseXML.documentElement, "Pass-36 #5: XML document MUST parse via Trusted Types fallback");
      assert.equal(x5.responseXML.documentElement.getAttribute("raw"), "a b c", "Pass-36 #5: Literal tab/newline in XML attribute MUST normalize to space");
      assert.equal(x5.responseXML.documentElement.getAttribute("ref"), "a\tb", "Pass-36 #5: Character reference &#x9; in XML attribute MUST remain tab");
    }
  });

  await t.test("66.2 (#11, #13, #14) Win Job creation-time requirement + Add-Type no-child outcome, and POSIX supervisor NODE_OPTIONS isolation", { timeout: 10000 }, async () => {
    const ps = buildWinJobLauncherScript();
    assert.equal(ps.includes("AssignProcessToJobObject"), false, "Pass-36 #13: Post-create AssignProcessToJobObject fallback MUST be removed");
    assert.equal(ps.includes("ResumeThread"), false, "Pass-36 #13: Suspended-process fallback MUST be removed");
    assert.ok(ps.includes("VB_JOB_CLEANUP=NO_CHILD_CREATED:ADD_TYPE"), "Pass-36 #11: Add-Type failure MUST emit distinct NO_CHILD_CREATED:ADD_TYPE outcome");
    assert.ok(ps.includes("0x0002000D") && ps.includes("CreateProcessExW"), "Pass-36 #13: Creation-time Job Object assignment MUST remain intact");

    if (process.platform !== "win32") {
      const tmpDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb p36 nodeopts "));
      try {
        const preloadPath = pathMod.join(tmpDir, "preload.cjs");
        const logPath = pathMod.join(tmpDir, "preload_pids.log");
        fsMod.writeFileSync(
          preloadPath,
          `require("node:fs").appendFileSync(${JSON.stringify(logPath)}, JSON.stringify({ pid: process.pid, hasSupCmd: Boolean(process.env.VB_POSIX_SUP_CMD) }) + "\\n");\n`
        );
        const r = await spawnWithProcessGroupTimeout(
          process.execPath,
          ["-e", "process.exit(0);"],
          {
            timeout: 5000,
            env: { ...process.env, NODE_OPTIONS: `--require "${preloadPath}"` },
            disableLinuxCgroup: true,
            posixContainmentConfirmed: true,
          }
        );
        assert.equal(r.status, 0, `Pass-36 #14: Child should exit 0 (got err=${r.error?.message}, stderr=${r.stderr})`);
        const entries = fsMod.readFileSync(logPath, "utf8").trim().split("\n").map((l) => JSON.parse(l));
        assert.equal(entries.length, 1, `Pass-36 #14: NODE_OPTIONS preload MUST run ONLY in benchmark child, NOT supervisor (got ${JSON.stringify(entries)})`);
        assert.equal(entries[0].hasSupCmd, false, "Pass-36 #14: Preload MUST NOT execute in supervisor process");
      } finally {
        fsMod.rmSync(tmpDir, { recursive: true, force: true });
      }
    }
  });
});

test("67. Pass-37 regressions: XML 1.0 literal validation, Fetch/XHR X-VB-Handoff-URL cross-origin download, runPageBlock fail-closed, Linux cgroup preflight/nested cleanup, and report mode preservation", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const {
    assertLinuxContainmentReady,
    removeLinuxCgroupIfEmpty,
    isProcessGroupAlive,
    registerProcessGroupChild,
    writeBenchResultsFile,
  } = require("../benchmarks/run_live_benchmark.js");

  await t.test("67.1 (#1, #2, #3) XML fallback rejects U+0001, Fetch/XHR follow X-VB-Handoff-URL without attestation headers, and runPageBlock fails closed on verify() rejection", { timeout: 10000 }, async () => {
    const src = buildBrowserGateScript({ defaultMode: "strict", protectPaths: ["/api/"], ticketEndpoint: "/__veilbreak/ticket" });
    class MockProgressEvent extends Event {
      constructor(type, init = {}) {
        super(type);
        this.lengthComputable = Boolean(init.lengthComputable);
        this.loaded = Number(init.loaded || 0);
        this.total = Number(init.total || 0);
      }
    }
    const mkEnv37 = ({ fetchImpl, ttXml = false, pageBlockMode = false, throwPlatform = false } = {}) => {
      const calls = [];
      let ticketCount = 0;
      const bodyChildren = [];
      const bodyStyle = {};
      const mkEl = (tag) => {
        const el = {
          tagName: String(tag).toUpperCase(),
          id: "",
          style: {},
          textContent: "",
          children: [],
          append(...nodes) { this.children.push(...nodes); },
          replaceChildren(...nodes) { this.children.length = 0; this.children.push(...nodes); },
        };
        return el;
      };
      class NativeXhr {
        constructor() {
          this.readyState = 0; this.status = 0; this.statusText = "";
          this.responseText = ""; this.response = ""; this.responseType = ""; this.responseXML = null;
          this.timeout = 0; this.withCredentials = false;
          this.upload = new EventTarget();
          this._ls = new Map();
        }
        addEventListener(ty, fn) { const a = this._ls.get(ty) || []; a.push(fn); this._ls.set(ty, a); }
        removeEventListener(ty, fn) { const a = this._ls.get(ty); if (a) this._ls.set(ty, a.filter((f) => f !== fn)); }
        dispatchEvent(ev) {
          const h = this["on" + ev.type];
          if (typeof h === "function") h.call(this, ev);
          for (const fn of (this._ls.get(ev.type) || []).slice()) fn.call(this, ev);
          return true;
        }
        open(_m, u) { this._url = String(u || ""); this._aborted = false; this.readyState = 1; }
        setRequestHeader() {}
        overrideMimeType() {}
        abort() { this._aborted = true; this.readyState = 0; }
        send() {
          if (this._url && this._url.startsWith("blob:")) {
            queueMicrotask(() => {
              if (this._aborted) return;
              this.readyState = 4;
              this.dispatchEvent(new Event("error"));
              this.dispatchEvent(new MockProgressEvent("loadend"));
            });
          }
        }
      }
      const mkXmlDoc = () => {
        const mkXEl = (ns, tag) => {
          const attrs = new Map();
          return {
            tagName: tag, namespaceURI: ns, children: [],
            setAttributeNS(_n, k, v) { attrs.set(k, v); },
            getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
            appendChild(c) { this.children.push(c); return c; },
          };
        };
        return {
          documentElement: null, children: [],
          createElementNS: (ns, tag) => mkXEl(ns, tag),
          createTextNode: (v) => ({ nodeType: 3, data: v }),
          appendChild(c) { this.children.push(c); if (!this.documentElement) this.documentElement = c; return c; },
        };
      };
      const nav = { userAgent: "Mozilla/5.0 Chrome/130.0.0.0", webdriver: false, languages: ["en-US"], hardwareConcurrency: 8, maxTouchPoints: 0 };
      if (throwPlatform) {
        Object.defineProperty(nav, "platform", {
          configurable: true,
          get() { throw new Error("forced-platform-probe-error"); },
        });
      } else {
        nav.platform = "Linux x86_64";
      }
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console, setTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, FormData, ReadableStream,
        AbortController, AbortSignal, Event, ProgressEvent: MockProgressEvent, EventTarget, DOMException,
        crypto: crypto.webcrypto,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: nav,
        document: {
          baseURI: "https://app.example/home", readyState: "complete",
          body: {
            style: bodyStyle,
            children: bodyChildren,
            replaceChildren(...nodes) { bodyChildren.length = 0; bodyChildren.push(...nodes); },
          },
          addEventListener() {}, createElement: (t) => mkEl(t),
          implementation: { createDocument: () => mkXmlDoc() },
        },
        ...(ttXml ? { trustedTypes: { defaultPolicy: null }, DOMParser: class { parseFromString() { throw new TypeError("TrustedHTML required"); } } } : {}),
        performance: { now: () => Date.now() },
        XMLHttpRequest: NativeXhr,
        fetch: async (input, init) => {
          const u = input instanceof Request ? input.url : String(input);
          if (u.endsWith("/__veilbreak/ticket")) {
            ticketCount += 1;
            return new Response(JSON.stringify({ ok: true, ticket: `tk37_${ticketCount}`, challenge: "00", difficulty: 0, mode: "strict" }), {
              status: 200, headers: { "content-type": "application/json" },
            });
          }
          calls.push({ input, init, url: u });
          if (fetchImpl) return fetchImpl(input, init, calls.length);
          return new Response("ok", { status: 200 });
        },
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      const runSrc = pageBlockMode
        ? buildBrowserGateScript({ defaultMode: "strict", autoBlockPage: true, protectPaths: ["/api/"], ticketEndpoint: "/__veilbreak/ticket" })
        : src;
      vm.runInContext(runSrc, ctx);
      return { ctx, calls, bodyChildren, getTickets: () => ticketCount };
    };

    // (#1) Trusted Types XML fallback rejects literal U+0001 (XML 1.0 illegal char) while accepting valid Unicode text
    {
      const envBad = mkEnv37({
        ttXml: true,
        fetchImpl: async () => new Response("<root>bad\u0001char</root>", { status: 200, headers: { "content-type": "application/xml" } }),
      });
      const xBad = new envBad.ctx.XMLHttpRequest();
      const doneBad = new Promise((r) => xBad.addEventListener("loadend", r, { once: true }));
      xBad.open("GET", "/api/xml-bad-ctrl");
      xBad.send();
      await doneBad;
      assert.equal(xBad.responseXML, null, "Pass-37 #1: Literal U+0001 in XML MUST be rejected as responseXML === null");

      const envOk = mkEnv37({
        ttXml: true,
        fetchImpl: async () => new Response("<root>caf\u00e9 \u2603 \ud83d\ude80</root>", { status: 200, headers: { "content-type": "application/xml" } }),
      });
      const xOk = new envOk.ctx.XMLHttpRequest();
      const doneOk = new Promise((r) => xOk.addEventListener("loadend", r, { once: true }));
      xOk.open("GET", "/api/xml-unicode-ok");
      xOk.send();
      await doneOk;
      assert.ok(xOk.responseXML && xOk.responseXML.documentElement, "Pass-37 #1: Valid Unicode XML text MUST still parse cleanly");
      assert.equal(xOk.responseXML.documentElement.children[0].data, "caf\u00e9 \u2603 \ud83d\ude80");
    }

    // (#2) Fetch & XHR follow explicit cross-origin X-VB-Handoff-URL on GET without forwarding X-VB-* attestation headers
    {
      const envHo = mkEnv37({
        fetchImpl: async (input, init) => {
          const u = input instanceof Request ? input.url : String(input);
          if (u === "https://app.example/api/download") {
            assert.equal(init && init.mode, "same-origin", "Pass-37 #2: Attested first hop MUST remain same-origin");
            const h1 = new Headers(init && init.headers);
            assert.ok(h1.get("x-vb-ticket") && h1.get("x-vb-attest"), "Pass-37 #2: First hop MUST carry VeilBreak attestation");
            return new Response("", { status: 200, headers: { "x-vb-handoff-url": "https://cdn.download.example/archive.bin?sig=abc" } });
          }
          if (u === "https://cdn.download.example/archive.bin?sig=abc") {
            const h2 = new Headers(init && init.headers);
            assert.equal(h2.get("x-vb-ticket"), null, "Pass-37 #2: Cross-origin handoff MUST NOT forward X-VB-Ticket");
            assert.equal(h2.get("x-vb-nonce"), null, "Pass-37 #2: Cross-origin handoff MUST NOT forward X-VB-Nonce");
            assert.equal(h2.get("x-vb-attest"), null, "Pass-37 #2: Cross-origin handoff MUST NOT forward X-VB-Attest");
            assert.notEqual(init && init.mode, "same-origin", "Pass-37 #2: Cross-origin handoff MUST NOT force mode: same-origin");
            return new Response("ARCHIVE-BYTES", { status: 200, headers: { "content-type": "application/octet-stream" } });
          }
          throw new Error("Unexpected URL: " + u);
        },
      });
      const rF = await envHo.ctx.fetch("/api/download");
      assert.equal(rF.status, 200);
      assert.equal(await rF.text(), "ARCHIVE-BYTES", "Pass-37 #2: Fetch MUST complete cross-origin download via X-VB-Handoff-URL");
      assert.equal(envHo.calls.length, 2);

      // Explicit caller mode:"same-origin" MUST NOT follow cross-origin handoff!
      const rSo = await envHo.ctx.fetch("/api/download", { mode: "same-origin" });
      assert.equal(rSo.headers.get("x-vb-handoff-url"), "https://cdn.download.example/archive.bin?sig=abc");
      assert.equal(envHo.calls.length, 3, "Pass-37 #2: Caller mode:same-origin MUST NOT perform cross-origin handoff");

      // XHR GET follows X-VB-Handoff-URL cleanly without forwarding attestation headers!
      const xHo = new envHo.ctx.XMLHttpRequest();
      const doneHo = new Promise((r) => xHo.addEventListener("loadend", r, { once: true }));
      xHo.open("GET", "/api/download");
      xHo.send();
      await doneHo;
      assert.equal(xHo.status, 200);
      assert.equal(xHo.responseText, "ARCHIVE-BYTES", "Pass-37 #2: XHR MUST complete cross-origin download via X-VB-Handoff-URL");
      assert.equal(envHo.calls.length, 5);
    }

    // (#3) runPageBlock fails closed when verify() rejects in enforcing mode
    {
      const envPb = mkEnv37({ pageBlockMode: true, throwPlatform: true });
      await new Promise((r) => setTimeout(r, 25));
      const res = envPb.ctx.__VEILBREAK_RESULT__;
      assert.ok(res && res.blocked === true && res.ok === false, `Pass-37 #3: runPageBlock rejection MUST fail closed and set __VEILBREAK_RESULT__ (got ${JSON.stringify(res)})`);
      assert.deepEqual(Array.from(res.reasons), ["VERIFY_ERROR"]);
      assert.equal(envPb.bodyChildren.length, 1, "Pass-37 #3: runPageBlock rejection MUST render page-block UI");
      assert.equal(envPb.bodyChildren[0].id, "veilbreak-blocked");
    }
  });

  await t.test("67.2 (#10, #11, #12) Linux cgroup attachment preflight, nested empty cgroup removal & ownership retention, and existing report mode preservation", { timeout: 10000 }, async () => {
    const tmpBase = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p37_bench_"));
    try {
      // (#10) Preflight probes child attachment into the new cgroup and cleans up probe dir on both success and failure
      {
        const fakeCgBase2 = pathMod.join(tmpBase, "cg_preflight_real");
        fsMod.mkdirSync(fakeCgBase2, { recursive: true });
        // Populate cgroup.procs & cgroup.kill inside newly created probe dirs like kernfs does
        const origMkdir = fsMod.mkdirSync;
        let probedDir = null;
        fsMod.mkdirSync = function patchedMkdir(p, opts) {
          const out = origMkdir.call(fsMod, p, opts);
          if (typeof p === "string" && p.startsWith(fakeCgBase2 + pathMod.sep)) {
            probedDir = p;
            fsMod.writeFileSync(pathMod.join(p, "cgroup.procs"), "");
            fsMod.writeFileSync(pathMod.join(p, "cgroup.kill"), "");
          }
          return out;
        };
        try {
          let attachCalled = 0;
          assert.throws(
            () => assertLinuxContainmentReady({
              platform: "linux",
              baseDir: fakeCgBase2,
              probeAttachFn: (cg) => {
                attachCalled += 1;
                assert.equal(cg.dir, probedDir);
                fsMod.unlinkSync(pathMod.join(cg.dir, "cgroup.procs"));
                fsMod.unlinkSync(pathMod.join(cg.dir, "cgroup.kill"));
                return false;
              },
            }),
            /could not attach disposable child to delegated cgroup v2/i
          );
          assert.equal(attachCalled, 1, "Pass-37 #10: Preflight MUST run child attachment probe after permission checks");
          assert.equal(fsMod.existsSync(probedDir), false, "Pass-37 #10: Failed attachment probe MUST remove probe cgroup dir");

          // Positive control: successful attachment returns ok:true AND still removes probe dir
          const okRes = assertLinuxContainmentReady({
            platform: "linux",
            baseDir: fakeCgBase2,
            probeAttachFn: (cg) => {
              attachCalled += 1;
              fsMod.unlinkSync(pathMod.join(cg.dir, "cgroup.procs"));
              fsMod.unlinkSync(pathMod.join(cg.dir, "cgroup.kill"));
              return true;
            },
          });
          assert.equal(okRes.ok, true);
          assert.equal(attachCalled, 2);
          assert.equal(fsMod.existsSync(probedDir), false, "Pass-37 #10: Successful attachment probe MUST remove probe cgroup dir");
        } finally {
          fsMod.mkdirSync = origMkdir;
        }
      }

      // (#11) Nested empty cgroups are removed post-order, and failed removal retains ownership (isProcessGroupAlive === true)
      {
        const rootCg = pathMod.join(tmpBase, "cg_nested_ok");
        const childCg = pathMod.join(rootCg, "sub_a");
        const grandCg = pathMod.join(childCg, "sub_b");
        fsMod.mkdirSync(grandCg, { recursive: true });
        const cgObj = { dir: rootCg, removed: false, verified: true };
        const removedOk = removeLinuxCgroupIfEmpty(cgObj, { isPopulatedFn: () => false });
        assert.equal(removedOk, true, "Pass-37 #11: Empty nested cgroup directories MUST be removed post-order");
        assert.equal(cgObj.removed, true);
        assert.equal(fsMod.existsSync(rootCg), false);

        // When populated === 0 (empty cgroup.procs + populated 0) but rmdirSync fails (ENOTEMPTY), ownership MUST be retained!
        const stuckCg = pathMod.join(tmpBase, "cg_stuck");
        fsMod.mkdirSync(stuckCg, { recursive: true });
        fsMod.writeFileSync(pathMod.join(stuckCg, "cgroup.procs"), "");
        fsMod.writeFileSync(pathMod.join(stuckCg, "cgroup.events"), "populated 0\n");
        const stuckObj = { dir: stuckCg, removed: false, verified: true, lastRemoveError: null };
        const fakeCh = { pid: 999999, exitCode: 0, signalCode: null };
        registerProcessGroupChild(fakeCh, { linuxCgroup: stuckObj });
        const alive = isProcessGroupAlive(fakeCh, "linux");
        assert.equal(alive, true, "Pass-37 #11: Failed cgroup removal MUST keep group marked alive/owned");
        assert.equal(stuckObj.removed, false);
        assert.ok(stuckObj.lastRemoveError instanceof Error, "Pass-37 #11: Disposal failure MUST record lastRemoveError");
      }

      // (#12) writeBenchResultsFile preserves existing file mode (0o600) on replacement instead of widening to umask default
      if (process.platform !== "win32") {
        const dest = pathMod.join(tmpBase, "report.json");
        fsMod.writeFileSync(dest, '{"old":true}\n', { mode: 0o600 });
        fsMod.chmodSync(dest, 0o600);
        writeBenchResultsFile(dest, '{"updated":true}\n');
        const st = fsMod.statSync(dest);
        assert.equal(st.mode & 0o777, 0o600, `Pass-37 #12: Replacing an existing 0600 report MUST preserve mode 0600 (got ${(st.mode & 0o777).toString(8)})`);
        assert.equal(fsMod.readFileSync(dest, "utf8"), '{"updated":true}\n');
      }
    } finally {
      fsMod.rmSync(tmpBase, { recursive: true, force: true });
    }
  });
});

test("68. Pass-38 regressions: XML duplicate DOCTYPE rejection, Fetch 403 retry failure keeps body readable, SVG Document XHR content-type, clearOut non-ENOENT error, module-sync native import tracking, and dangling symlink real-parent resolution", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const cpMod = require("node:child_process");
  const {
    clearOut,
    resolveCanonicalFsPath,
    writeBenchResultsFile,
    runNodeBrowserCase,
    ESM_IMPORT_HELPER,
  } = require("../benchmarks/run_live_benchmark.js");

  await t.test("68.1 (#1, #2, #3) XML rejects duplicate DOCTYPE, Fetch retry network error preserves 403 body, and SVG Document defaults to application/xml;charset=UTF-8", { timeout: 10000 }, async () => {
    const src = buildBrowserGateScript({ defaultMode: "strict", protectPaths: ["/api/"], ticketEndpoint: "/__veilbreak/ticket" });
    class MockProgressEvent extends Event {
      constructor(type, init = {}) {
        super(type);
        this.lengthComputable = Boolean(init.lengthComputable);
        this.loaded = Number(init.loaded || 0);
        this.total = Number(init.total || 0);
      }
    }
    class MockDocument {
      constructor(ct, xmlStr) { this.nodeType = 9; this.contentType = ct; this._xml = xmlStr; }
      cloneNode() { return this; }
    }
    class MockHTMLDocument extends MockDocument {
      constructor(xmlStr) { super("text/html", xmlStr); }
    }
    const mkEnv38 = ({ fetchImpl, ttXml = false } = {}) => {
      const calls = [];
      let ticketCount = 0;
      class NativeXhr {
        constructor() {
          this.readyState = 0; this.status = 0; this.statusText = "";
          this.responseText = ""; this.response = ""; this.responseType = ""; this.responseXML = null;
          this.timeout = 0; this.withCredentials = false;
          this.upload = new EventTarget();
          this._ls = new Map();
        }
        addEventListener(ty, fn) { const a = this._ls.get(ty) || []; a.push(fn); this._ls.set(ty, a); }
        removeEventListener(ty, fn) { const a = this._ls.get(ty); if (a) this._ls.set(ty, a.filter((f) => f !== fn)); }
        dispatchEvent(ev) {
          const h = this["on" + ev.type];
          if (typeof h === "function") h.call(this, ev);
          for (const fn of (this._ls.get(ev.type) || []).slice()) fn.call(this, ev);
          return true;
        }
        open(_m, u) { this._url = String(u || ""); this._aborted = false; this.readyState = 1; }
        setRequestHeader() {}
        overrideMimeType() {}
        abort() { this._aborted = true; this.readyState = 0; }
        send() {
          if (this._url && this._url.startsWith("blob:")) {
            queueMicrotask(() => {
              if (this._aborted) return;
              this.readyState = 4;
              this.dispatchEvent(new Event("error"));
              this.dispatchEvent(new MockProgressEvent("loadend"));
            });
          }
        }
      }
      const mkXmlDoc = () => {
        const mkXEl = (ns, tag) => {
          const attrs = new Map();
          return {
            tagName: tag, namespaceURI: ns, children: [],
            setAttributeNS(_n, k, v) { attrs.set(k, v); },
            getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
            appendChild(c) { this.children.push(c); return c; },
          };
        };
        return {
          documentElement: null, children: [],
          createElementNS: (ns, tag) => mkXEl(ns, tag),
          createTextNode: (v) => ({ nodeType: 3, data: v }),
          appendChild(c) { this.children.push(c); if (!this.documentElement) this.documentElement = c; return c; },
        };
      };
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console, setTimeout, clearTimeout, queueMicrotask,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, FormData, ReadableStream,
        AbortController, AbortSignal, Event, ProgressEvent: MockProgressEvent, EventTarget, DOMException,
        Document: MockDocument,
        HTMLDocument: MockHTMLDocument,
        XMLSerializer: class { serializeToString(d) { return d._xml || "<doc/>"; } },
        crypto: crypto.webcrypto,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: "Mozilla/5.0 Chrome/130.0.0.0", platform: "Linux x86_64", webdriver: false, languages: ["en-US"], hardwareConcurrency: 8, maxTouchPoints: 0 },
        document: {
          baseURI: "https://app.example/home", readyState: "complete",
          addEventListener() {}, createElement: () => ({ style: {} }),
          implementation: { createDocument: () => mkXmlDoc() },
        },
        ...(ttXml ? { trustedTypes: { defaultPolicy: null }, DOMParser: class { parseFromString() { throw new TypeError("TrustedHTML required"); } } } : {}),
        performance: { now: () => Date.now() },
        XMLHttpRequest: NativeXhr,
        fetch: async (input, init) => {
          const u = input instanceof Request ? input.url : String(input);
          if (u.endsWith("/__veilbreak/ticket")) {
            ticketCount += 1;
            return new Response(JSON.stringify({ ok: true, ticket: `tk38_${ticketCount}`, challenge: "00", difficulty: 0, mode: "strict" }), {
              status: 200, headers: { "content-type": "application/json" },
            });
          }
          calls.push({ input, init, url: u });
          if (fetchImpl) return fetchImpl(input, init, calls.length);
          return new Response("ok", { status: 200 });
        },
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      vm.runInContext(src, ctx);
      return { ctx, calls };
    };

    // (#1) Trusted Types XML fallback rejects duplicate <!DOCTYPE> while accepting a single <!DOCTYPE>
    {
      const envDup = mkEnv38({
        ttXml: true,
        fetchImpl: async () => new Response("<!DOCTYPE a><!DOCTYPE b><a/>", { status: 200, headers: { "content-type": "application/xml" } }),
      });
      const xDup = new envDup.ctx.XMLHttpRequest();
      const doneDup = new Promise((r) => xDup.addEventListener("loadend", r, { once: true }));
      xDup.open("GET", "/api/xml-dup-dt");
      xDup.send();
      await doneDup;
      assert.equal(xDup.responseXML, null, "Pass-38 #1: Duplicate <!DOCTYPE> MUST be rejected as responseXML === null");

      const envOne = mkEnv38({
        ttXml: true,
        fetchImpl: async () => new Response("<!DOCTYPE a><a/>", { status: 200, headers: { "content-type": "application/xml" } }),
      });
      const xOne = new envOne.ctx.XMLHttpRequest();
      const doneOne = new Promise((r) => xOne.addEventListener("loadend", r, { once: true }));
      xOne.open("GET", "/api/xml-one-dt");
      xOne.send();
      await doneOne;
      assert.ok(xOne.responseXML && xOne.responseXML.documentElement, "Pass-38 #1: Single valid <!DOCTYPE> MUST still parse");
    }

    // (#2) When Fetch ticket retry fails with a non-abort network error, original 403 stream stays readable (not cancelled)!
    {
      let cancelCount = 0;
      let secondAttemptThrew = false;
      const envRetryErr = mkEnv38({
        fetchImpl: async (_i, _init, n) => {
          if (n === 1) {
            return new Response(new ReadableStream({
              start(ctrl) {
                ctrl.enqueue(new TextEncoder().encode('{"error":"DENIED_ORIG"}'));
                ctrl.close();
              },
              cancel() { cancelCount += 1; },
            }), { status: 403, headers: { "x-vb-retry-ticket": "1" } });
          }
          secondAttemptThrew = true;
          throw new TypeError("transient-network-error");
        },
      });
      const r = await envRetryErr.ctx.fetch("/api/retry-net-fail");
      assert.equal(envRetryErr.calls.length, 2, `Pass-40 #5: SDK MUST actually attempt the replacement retry request (calls=${envRetryErr.calls.length})`);
      assert.equal(secondAttemptThrew, true, "Pass-40 #5: Replacement request MUST reach the thrown TypeError");
      assert.equal(r.status, 403);
      assert.equal(cancelCount, 0, "Pass-38 #2: Failed retry MUST NOT cancel original 403 response body");
      assert.equal(await r.text(), '{"error":"DENIED_ORIG"}', "Pass-38 #2: Original 403 body MUST remain readable after retry network error");
    }

    // (#3) SVG Document XHR upload defaults Content-Type to application/xml;charset=UTF-8 (HTML Document -> text/html;charset=UTF-8; caller override preserved)
    {
      const seenCts = [];
      const envDoc = mkEnv38({
        fetchImpl: async (_i, init) => {
          seenCts.push(new Headers(init && init.headers).get("content-type"));
          return new Response("ok", { status: 200 });
        },
      });
      const xSvg = new envDoc.ctx.XMLHttpRequest();
      const dSvg = new Promise((r) => xSvg.addEventListener("loadend", r, { once: true }));
      xSvg.open("POST", "/api/doc-svg");
      xSvg.send(new MockDocument("image/svg+xml", "<svg/>"));
      await dSvg;

      const xHtml = new envDoc.ctx.XMLHttpRequest();
      const dHtml = new Promise((r) => xHtml.addEventListener("loadend", r, { once: true }));
      xHtml.open("POST", "/api/doc-html");
      xHtml.send(new MockHTMLDocument("<html></html>"));
      await dHtml;

      const xCustom = new envDoc.ctx.XMLHttpRequest();
      const dCustom = new Promise((r) => xCustom.addEventListener("loadend", r, { once: true }));
      xCustom.open("POST", "/api/doc-custom");
      xCustom.setRequestHeader("Content-Type", "image/svg+xml; charset=latin1");
      xCustom.send(new MockDocument("image/svg+xml", "<svg/>"));
      await dCustom;

      assert.deepEqual(
        seenCts,
        ["application/xml;charset=UTF-8", "text/html;charset=UTF-8", "image/svg+xml; charset=UTF-8"],
        `Pass-38 #3: XHR Document upload Content-Type MUST follow native XHR semantics (got ${JSON.stringify(seenCts)})`
      );
    }
  });

  await t.test("68.2 (#6, #7, #8) clearOut fails on non-ENOENT, native module-sync import entry tracking succeeds, and dangling symlink resolves via real parent directory", { timeout: 10000 }, async () => {
    const tmpRoot = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p38_bench_"));
    try {
      // (#6) clearOut ignores ENOENT, but throws on non-ENOENT (e.g. EISDIR) so runNodeBrowserCase cannot reuse stale output!
      clearOut(tmpRoot, "missing_report");
      const dirAsOut = pathMod.join(tmpRoot, "stale_dir.json");
      fsMod.mkdirSync(dirAsOut);
      assert.throws(
        () => clearOut(tmpRoot, "stale_dir"),
        /Failed clearing prior case report/,
        "Pass-38 #6: clearOut MUST report non-ENOENT deletion failures"
      );
      let staleSpawnCalls = 0;
      await assert.rejects(
        () => runNodeBrowserCase(tmpRoot, "stale_dir", "Tier 2", "Stale Dir", "process.exitCode = 0;", {
          timeout: 3000,
          spawnFn: async () => {
            staleSpawnCalls += 1;
            return { status: 0, error: null, stderr: "", missingToolMatched: false, cleanupConfirmed: true };
          },
        }),
        /Failed clearing prior case report/,
        "Pass-38 #6: runNodeBrowserCase MUST stop before starting child if clearOut fails"
      );
      assert.equal(staleSpawnCalls, 0, "Pass-43 #1: runNodeBrowserCase MUST NEVER launch child when clearOut fails");

      // (#8) Dangling symlink under an alias directory (/tmp/.../alias -> real/sub, alias/report -> ../report.json)
      //      MUST resolve to real/report.json, NOT tmp/.../report.json!
      if (process.platform !== "win32") {
        const realBase = pathMod.join(tmpRoot, "real");
        const realSub = pathMod.join(realBase, "sub");
        const aliasDir = pathMod.join(tmpRoot, "alias");
        const unrelatedOuter = pathMod.join(tmpRoot, "report.json");
        fsMod.mkdirSync(realSub, { recursive: true });
        fsMod.writeFileSync(unrelatedOuter, '{"unrelated":true}\n');
        fsMod.symlinkSync(realSub, aliasDir);
        const danglingLink = pathMod.join(aliasDir, "report");
        fsMod.symlinkSync("../report.json", danglingLink);

        const resolved = resolveCanonicalFsPath(danglingLink);
        const expectedTarget = pathMod.join(fsMod.realpathSync(realBase), "report.json");
        assert.equal(resolved, expectedTarget, `Pass-38 #8: Dangling symlink MUST resolve relative to real parent dir (got ${resolved}, expected ${expectedTarget})`);

        writeBenchResultsFile(danglingLink, '{"published":true}\n');
        assert.equal(fsMod.readFileSync(unrelatedOuter, "utf8"), '{"unrelated":true}\n', "Pass-38 #8: Unrelated file next to alias MUST NOT be overwritten");
        assert.equal(fsMod.readFileSync(danglingLink, "utf8"), '{"published":true}\n', "Pass-38 #8: Requested symlink MUST now resolve to published report");
      }
    } finally {
      fsMod.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  await t.test("68.3 (#7 / Pass-39 #10) Native module-sync import entry tracking (gated on native runtime support)", { timeout: 10000 }, (st) => {
    const tmpMod = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p38_modsync_"));
    try {
      const modDir = pathMod.join(tmpMod, "modsync_proj");
      const pkgDir = pathMod.join(modDir, "node_modules", "fake-modsync-pkg");
      fsMod.mkdirSync(pkgDir, { recursive: true });
      fsMod.writeFileSync(pathMod.join(modDir, "package.json"), JSON.stringify({ name: "modsync-proj", version: "1.0.0" }));
      fsMod.writeFileSync(pathMod.join(pkgDir, "package.json"), JSON.stringify({
        name: "fake-modsync-pkg",
        version: "1.0.0",
        exports: { ".": { "module-sync": "./index.mjs" } },
      }));
      fsMod.writeFileSync(pathMod.join(pkgDir, "index.mjs"), "export const ok = 42;\n");
      // Probe native import first so older supported runtimes (e.g. Node 20.18.3) skip ONLY when
      // the runtime specifically reports an unsupported export condition, never on timeout/signal/crash.
      const nativeProbe = cpMod.spawnSync(
        process.execPath,
        [
          "-e",
          'import("fake-modsync-pkg").then((m) => process.exit(m.ok === 42 ? 0 : 2), (err) => { const c = err && err.code; if (c === "ERR_PACKAGE_PATH_NOT_EXPORTED" || c === "ERR_MODULE_NOT_FOUND") process.exit(42); console.error(err); process.exit(3); });',
        ],
        { cwd: modDir, encoding: "utf8", timeout: 5000 }
      );
      assert.ifError(nativeProbe.error);
      assert.equal(nativeProbe.signal, null, `Pass-40 #7: module-sync native probe killed by signal ${nativeProbe.signal}`);
      if (nativeProbe.status === 42) {
        st.skip(`Native Node ESM import does not select 'module-sync' on ${process.version}`);
        return;
      }
      assert.equal(nativeProbe.status, 0, `Pass-40 #7: Unexpected module-sync probe exit ${nativeProbe.status} (stderr=${nativeProbe.stderr})`);
      // Run importConfiguredPkg with fallback resolver disabled so it proves the native import path itself succeeds cleanly!
      const runnerCode = `${ESM_IMPORT_HELPER}\n_resolveConfiguredPkgEntry = () => { throw new Error("FALLBACK_MUST_NOT_RUN"); };\n(async () => {\n  const m = await importConfiguredPkg("fake-modsync-pkg");\n  if (m.ok !== 42) process.exit(2);\n  console.log("MODSYNC_OK:" + Boolean(_loadedConfiguredEntries["fake-modsync-pkg"]));\n})().catch((e) => { console.error(e); process.exit(1); });`;
      const run = cpMod.spawnSync(process.execPath, ["-e", runnerCode], { cwd: modDir, encoding: "utf8", timeout: 5000 });
      assert.equal(run.status, 0, `Pass-38 #7: Native module-sync import MUST succeed without entry-tracking throw or fallback (stderr=${run.stderr})`);
      assert.match(run.stdout || "", /MODSYNC_OK:true/);
    } finally {
      fsMod.rmSync(tmpMod, { recursive: true, force: true });
    }
  });
});

test("69. Pass-39 regressions: handoff header allowlist & credential omit, Trusted Types XML internal DOCTYPE explicit error, malformed HTTP 200 /ticket fail-closed, null-body 204 document response, full FormData filename replay limit, and preflight ACRM method token validation", async (t) => {
  const vm = require("node:vm");
  const nodeCrypto = require("node:crypto");

  await t.test("69.1 (#1, #2, #3, #4, #5) Browser SDK handoff isolation, TT XML DTD error, malformed /ticket reject, 204 null document, and full FormData filename cap", { timeout: 10000 }, async () => {
    const mkEnv39 = ({ mode = "strict", fetchImpl = null, ticketImpl = null, ttBlockDomParser = false } = {}) => {
      const calls = [];
      const errorsLogged = [];
      const src = buildBrowserGateScript({ protectedPaths: ["/api"], defaultMode: mode, antiCdp: false });
      class MockProgressEvent extends Event { constructor(ty, o = {}) { super(ty); Object.assign(this, o); } }
      class NativeXhr {
        constructor() {
          this.readyState = 0; this.status = 0; this.statusText = "";
          this.responseText = ""; this.response = ""; this.responseType = ""; this.responseXML = null;
          this.timeout = 0; this.withCredentials = false;
          this.upload = new EventTarget();
          this._ls = new Map();
        }
        addEventListener(ty, fn) { const a = this._ls.get(ty) || []; a.push(fn); this._ls.set(ty, a); }
        removeEventListener(ty, fn) { const a = this._ls.get(ty); if (a) this._ls.set(ty, a.filter((f) => f !== fn)); }
        dispatchEvent(ev) {
          const h = this["on" + ev.type];
          if (typeof h === "function") h.call(this, ev);
          for (const fn of (this._ls.get(ev.type) || []).slice()) fn.call(this, ev);
          return true;
        }
        open(_m, u) { this._url = String(u || ""); this._aborted = false; this.readyState = 1; }
        setRequestHeader() {}
        overrideMimeType() {}
        abort() { this._aborted = true; this.readyState = 0; }
        send() {
          if (this._url && this._url.startsWith("blob:")) {
            queueMicrotask(() => {
              if (this._aborted) return;
              this.readyState = 4;
              this.dispatchEvent(new Event("error"));
              this.dispatchEvent(new MockProgressEvent("loadend"));
            });
          }
        }
        getResponseHeader() { return null; }
        getAllResponseHeaders() { return ""; }
      }
      class MockNode {
        constructor(name, ns = null) { this.nodeName = name; this.namespaceURI = ns; this.children = []; this.attrs = new Map(); }
        appendChild(c) { this.children.push(c); return c; }
        setAttributeNS(ns, n, v) { this.attrs.set(n, v); }
      }
      class MockDoc {
        constructor(kind = "xml") { this.nodeType = 9; this._kind = kind; this.children = []; this.documentElement = null; }
        appendChild(c) { this.children.push(c); if (!this.documentElement && c.nodeName !== "#comment") this.documentElement = c; return c; }
        createElementNS(ns, n) { return new MockNode(n, ns); }
        createTextNode(t) { return { nodeName: "#text", data: t }; }
        createComment(t) { return { nodeName: "#comment", data: t }; }
        getElementsByTagName() { return []; }
        getElementsByTagNameNS() { return []; }
      }
      class MockDOMParser {
        parseFromString(str, type) {
          if (ttBlockDomParser) throw new TypeError("Failed to execute 'parseFromString' on 'DOMParser': TrustedHTML/TrustedScript required");
          const d = new MockDoc(type);
          const root = new MockNode(type === "text/html" ? "HTML" : "root");
          root._raw = String(str);
          d.appendChild(root);
          return d;
        }
      }
      const ctx = vm.createContext({
        window: null, self: null, globalThis: null,
        console: { log() {}, warn() {}, error(...a) { errorsLogged.push(a.join(" ")); }, debug() {} },
        setTimeout, clearTimeout, queueMicrotask, btoa, atob,
        URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, File, FormData, Event, EventTarget, DOMException, AbortController,
        ProgressEvent: MockProgressEvent,
        XMLHttpRequest: NativeXhr,
        DOMParser: MockDOMParser,
        trustedTypes: ttBlockDomParser ? { defaultPolicy: null } : undefined,
        location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
        navigator: { userAgent: "Mozilla/5.0", platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, maxTouchPoints: 0 },
        screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040 },
        performance: { now: () => Date.now() },
        crypto: { getRandomValues: (b) => nodeCrypto.randomFillSync(b), subtle: nodeCrypto.webcrypto.subtle },
        document: {
          baseURI: "https://app.example/home",
          readyState: "complete",
          currentScript: null,
          implementation: { createDocument: () => new MockDoc("xml") },
          addEventListener() {},
        },
        addEventListener() {},
        removeEventListener() {},
        fetch: async (input, init) => {
          const u = input instanceof Request ? input.url : String(input);
          if (u.endsWith("/__veilbreak/ticket")) {
            if (ticketImpl) return ticketImpl(input, init);
            return new Response(JSON.stringify({ ok: true, ticket: "tk39_" + calls.length, challenge: "ch39", difficulty: 0 }), { status: 200, headers: { "content-type": "application/json" } });
          }
          calls.push({ url: u, init });
          if (fetchImpl) return fetchImpl(input, init);
          return new Response("ok", { status: 200 });
        },
      });
      ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
      vm.runInContext(src, ctx);
      return { ctx, calls, errorsLogged };
    };

    // (#1) Cross-origin handoff builds headers from explicit safe allowlist and sets credentials:"omit" (NO Authorization / custom auth / cookies!)
    {
      const envHo = mkEnv39({
        fetchImpl: async (input, init) => {
          const u = input instanceof Request ? input.url : String(input);
          const h = new Headers(init && init.headers);
          if (u === "https://app.example/api/ho-secret") {
            assert.ok(h.get("authorization"), "Pass-39 #1: Original origin hop MUST keep caller Authorization");
            assert.equal(h.get("x-custom-secret"), "shh");
            assert.equal(h.get("range"), "bytes=0-15");
            return new Response("", { status: 200, headers: { "x-vb-handoff-url": "https://cdn.other.example/blob.bin?sig=1" } });
          }
          if (u === "https://cdn.other.example/blob.bin?sig=1") {
            assert.equal(h.get("authorization"), null, "Pass-39 #1: Handoff MUST NOT forward Authorization header");
            assert.equal(h.get("x-custom-secret"), null, "Pass-39 #1: Handoff MUST NOT forward non-allowlisted custom headers");
            assert.equal(h.get("x-vb-ticket"), null);
            assert.equal(h.get("x-vb-nonce"), null);
            assert.equal(h.get("x-vb-attest"), null);
            assert.equal(h.get("range"), "bytes=0-15", "Pass-39 #1: Allowlisted Range header MUST be preserved on handoff");
            assert.equal(init && init.credentials, "omit", "Pass-39 #1: Handoff MUST omit ambient credentials by default");
            return new Response("SAFE-HANDOFF", { status: 200 });
          }
          throw new Error("Unexpected URL: " + u);
        },
      });
      const rF = await envHo.ctx.fetch("/api/ho-secret", {
        credentials: "include",
        headers: { Authorization: "Bearer secret-tok", "X-Custom-Secret": "shh", Range: "bytes=0-15" },
      });
      assert.equal(rF.status, 200);
      assert.equal(await rF.text(), "SAFE-HANDOFF");
      assert.equal(envHo.calls.length, 2);

      // XHR path with open(..., user, pass) Basic credentials + withCredentials: true
      const xHo = new envHo.ctx.XMLHttpRequest();
      const doneHo = new Promise((r) => xHo.addEventListener("loadend", r, { once: true }));
      xHo.open("GET", "/api/ho-secret", true, "alice", "s3cr3t");
      xHo.withCredentials = true;
      xHo.setRequestHeader("X-Custom-Secret", "shh");
      xHo.setRequestHeader("Range", "bytes=0-15");
      xHo.send();
      await doneHo;
      assert.equal(xHo.status, 200);
      assert.equal(xHo.responseText, "SAFE-HANDOFF");
      assert.equal(envHo.calls.length, 4);
    }

    // (#2) Trusted Types fallback XML with internal DOCTYPE subset reports explicit XHR error (not silent load with null), while native DOMParser parses it!
    {
      const xmlWithInternalDtd = '<!DOCTYPE r [<!ENTITY greeting "hi">]><r/>';
      const envTt = mkEnv39({
        ttBlockDomParser: true,
        fetchImpl: async () => new Response(xmlWithInternalDtd, { status: 200, headers: { "content-type": "application/xml" } }),
      });
      const xTt = new envTt.ctx.XMLHttpRequest();
      const evsTt = [];
      for (const e of ["load", "error", "loadend"]) xTt.addEventListener(e, () => evsTt.push(e));
      const doneTt = new Promise((r) => xTt.addEventListener("loadend", r, { once: true }));
      xTt.addEventListener("readystatechange", () => { if (xTt.readyState === 2) xTt.responseType = "document"; });
      xTt.open("GET", "/api/xml-dtd");
      xTt.send();
      await doneTt;
      assert.deepEqual(evsTt, ["error", "loadend"], `Pass-39 #2: TT fallback MUST report error for XML internal DOCTYPE subset (got ${JSON.stringify(evsTt)})`);
      assert.ok(envTt.errorsLogged.some((m) => /DOCTYPE|Trusted Types/i.test(m)), "Pass-39 #2: TT fallback MUST log explicit diagnostic");

      // Native DOMParser (without TT block) parses XML with internal DOCTYPE subset cleanly!
      const envNat = mkEnv39({
        ttBlockDomParser: false,
        fetchImpl: async () => new Response(xmlWithInternalDtd, { status: 200, headers: { "content-type": "application/xml" } }),
      });
      const xNat = new envNat.ctx.XMLHttpRequest();
      const evsNat = [];
      for (const e of ["load", "error", "loadend"]) xNat.addEventListener(e, () => evsNat.push(e));
      const doneNat = new Promise((r) => xNat.addEventListener("loadend", r, { once: true }));
      xNat.open("GET", "/api/xml-dtd");
      xNat.responseType = "document";
      xNat.send();
      await doneNat;
      assert.deepEqual(evsNat, ["load", "loadend"]);
      assert.ok(xNat.response && xNat.response.documentElement, "Pass-39 #2: Native DOMParser MUST parse XML with internal DOCTYPE subset");
    }

    // (#3) Malformed HTTP 200 /ticket (invalid JSON or missing/empty ticket) fails closed in strict mode and falls back in monitor mode!
    {
      const envBadJson = mkEnv39({
        mode: "strict",
        ticketImpl: async () => new Response("<html>not-json</html>", { status: 200, headers: { "content-type": "text/html" } }),
      });
      await assert.rejects(() => envBadJson.ctx.fetch("/api/secret"), /VB_TICKET_MALFORMED/);
      assert.equal(envBadJson.calls.length, 0, "Pass-39 #3: Strict Fetch MUST NOT send protected request after invalid-JSON 200 /ticket");

      const xBad = new envBadJson.ctx.XMLHttpRequest();
      const evsBad = [];
      for (const e of ["load", "error", "loadend"]) xBad.addEventListener(e, () => evsBad.push(e));
      const doneBad = new Promise((r) => xBad.addEventListener("loadend", r, { once: true }));
      xBad.open("GET", "/api/secret");
      xBad.send();
      await doneBad;
      assert.deepEqual(evsBad, ["error", "loadend"]);
      assert.equal(envBadJson.calls.length, 0, "Pass-39 #3: Strict XHR MUST NOT send protected request after invalid-JSON 200 /ticket");

      const envEmptyTk = mkEnv39({
        mode: "strict",
        ticketImpl: async () => new Response(JSON.stringify({ ok: true, ticket: "" }), { status: 200, headers: { "content-type": "application/json" } }),
      });
      await assert.rejects(() => envEmptyTk.ctx.fetch("/api/secret"), /VB_TICKET_MALFORMED/);
      assert.equal(envEmptyTk.calls.length, 0, "Pass-39 #3: Strict Fetch MUST reject empty ticket string on 200 /ticket");

      // Monitor mode falls back to unattested request cleanly!
      const envMon = mkEnv39({
        mode: "monitor",
        ticketImpl: async () => new Response("not-json{", { status: 200 }),
      });
      const rMon = await envMon.ctx.fetch("/api/mon-secret");
      assert.equal(rMon.status, 200);
      assert.equal(envMon.calls.length, 1);
      assert.equal(new Headers(envMon.calls[0].init && envMon.calls[0].init.headers).get("x-vb-ticket"), null, "Pass-39 #3: Monitor fallback MUST NOT send empty X-VB-Ticket");
    }

    // (#4) Null-body 204 text/html response in document mode skips parsing, fires load (even under Trusted Types!), and leaves response/responseXML null!
    {
      const env204 = mkEnv39({
        ttBlockDomParser: true,
        fetchImpl: async () => new Response(null, { status: 204, headers: { "content-type": "text/html" } }),
      });
      const x204 = new env204.ctx.XMLHttpRequest();
      const evs204 = [];
      for (const e of ["load", "error", "loadend"]) x204.addEventListener(e, () => evs204.push(e));
      const done204 = new Promise((r) => x204.addEventListener("loadend", r, { once: true }));
      x204.addEventListener("readystatechange", () => { if (x204.readyState === 2) x204.responseType = "document"; });
      x204.open("GET", "/api/no-content");
      x204.send();
      await done204;
      assert.deepEqual(evs204, ["load", "loadend"], `Pass-39 #4: 204 null-body document response MUST complete with load even under Trusted Types (got ${JSON.stringify(evs204)})`);
      assert.equal(x204.status, 204);
      assert.equal(x204.response, null);
      assert.equal(x204.responseXML, null);

      // Present empty body on HTTP 200 text/html still parses a document when DOMParser is available!
      const env200Empty = mkEnv39({
        ttBlockDomParser: false,
        fetchImpl: async () => new Response("", { status: 200, headers: { "content-type": "text/html" } }),
      });
      const x200 = new env200Empty.ctx.XMLHttpRequest();
      const done200 = new Promise((r) => x200.addEventListener("loadend", r, { once: true }));
      x200.open("GET", "/api/empty-html");
      x200.responseType = "document";
      x200.send();
      await done200;
      assert.equal(x200.status, 200);
      assert.ok(x200.response && x200.response.documentElement, "Pass-39 #4: 200 present empty body MUST still parse an HTML document");
    }

    // (#5) Full FormData filename counts toward the 4 MiB replay limit!
    {
      let apiHits = 0;
      const envFd = mkEnv39({
        fetchImpl: async () => {
          apiHits += 1;
          if (apiHits === 1) return new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } });
          return new Response("retried-ok", { status: 200 });
        },
      });
      const bigFd = new envFd.ctx.FormData();
      const nearCapFile = new envFd.ctx.File([new Uint8Array(4 * 1024 * 1024 - 10 * 1024)], "a".repeat(32 * 1024), { type: "application/octet-stream" });
      bigFd.append("upload", nearCapFile);
      const rBig = await envFd.ctx.fetch("/api/upload-big-name", { method: "POST", body: bigFd });
      assert.equal(rBig.status, 403, "Pass-39 #5: FormData exceeding 4 MiB due to 32 KiB filename MUST NOT retry");
      assert.equal(apiHits, 1, `Pass-39 #5: Oversized filename FormData MUST be marked non-replayable (apiHits=${apiHits})`);

      // Control: FormData within 4 MiB still retries cleanly!
      apiHits = 0;
      const smallFd = new envFd.ctx.FormData();
      smallFd.append("upload", new envFd.ctx.File([new Uint8Array(1024)], "small.bin", { type: "application/octet-stream" }));
      const rSmall = await envFd.ctx.fetch("/api/upload-small", { method: "POST", body: smallFd });
      assert.equal(rSmall.status, 200, "Pass-39 #5: Small FormData within 4 MiB MUST still retry on 403 x-vb-retry-ticket");
      assert.equal(apiHits, 2);
    }
  });

  await t.test("69.2 (#9) Middleware validates Access-Control-Request-Method as a single HTTP method token before preflight exemption", async () => {
    const mw = createVeilBreakMiddleware({
      mode: "strict",
      secret: "pass39-acrm-token-secret-32bytes",
      protectedPaths: ["/api"],
      requireFetchMetadata: false,
    });
    const runOpt = async (acrm) => {
      let nextCalled = false;
      let status = 0;
      const res = {
        statusCode: 0,
        headersSent: false,
        writableEnded: false,
        setHeader() {},
        writeHead(st) { status = st; this.statusCode = st; this.headersSent = true; },
        end() { this.writableEnded = true; },
      };
      const req = {
        method: "OPTIONS",
        url: "/api/secret",
        socket: { remoteAddress: "127.0.0.1" },
        headers: {
          host: "app.example",
          origin: "https://other.example",
          "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
          "access-control-request-method": acrm,
        },
        rawHeaders: ["Host", "app.example", "Origin", "https://other.example", "Access-Control-Request-Method", acrm],
      };
      await mw(req, res, () => { nextCalled = true; });
      return { nextCalled, status };
    };

    const bad = await runOpt("not a method");
    assert.equal(bad.nextCalled, false, "Pass-39 #9: Invalid ACRM token 'not a method' MUST NOT bypass protected-route verification");
    assert.equal(bad.status, 403);

    const badMulti = await runOpt("POST, DELETE");
    assert.equal(badMulti.nextCalled, false, "Pass-39 #9: Comma-separated ACRM MUST NOT receive preflight exemption");
    assert.equal(badMulti.status, 403);

    const ok = await runOpt("POST");
    assert.equal(ok.nextCalled, true, "Pass-39 #9: Valid cross-origin preflight with ACRM='POST' and optional Fetch Metadata MUST keep working");
  });
});

test("70. Pass-40 regressions: explicit text XHR skips raw byte retention, HTML meta attribute-aware charset detection, XHR ticket failure reports status 0, and XHR document preserves final MIME type", async () => {
  const vm = require("node:vm");
  const nodeCrypto = require("node:crypto");
  const mkEnv40 = ({ fetchImpl = null, ticketImpl = null, onU8LenAlloc = null } = {}) => {
    const errorsLogged = [];
    const src = buildBrowserGateScript({ protectedPaths: ["/api"], defaultMode: "strict", antiCdp: false });
    const OrigU8 = Uint8Array;
    const TrackedU8 = typeof onU8LenAlloc === "function"
      ? new Proxy(OrigU8, {
          construct(target, args, newTarget) {
            if (typeof args[0] === "number") onU8LenAlloc(args[0]);
            return Reflect.construct(target, args, newTarget);
          },
        })
      : OrigU8;
    class MockProgressEvent extends Event { constructor(ty, o = {}) { super(ty); Object.assign(this, o); } }
    class NativeXhr {
      constructor() {
        this.readyState = 0; this.status = 0; this.statusText = "";
        this.responseText = ""; this.response = ""; this.responseType = ""; this.responseXML = null;
        this.timeout = 0; this.withCredentials = false;
        this.upload = new EventTarget();
        this._ls = new Map();
      }
      addEventListener(ty, fn) { const a = this._ls.get(ty) || []; a.push(fn); this._ls.set(ty, a); }
      removeEventListener(ty, fn) { const a = this._ls.get(ty); if (a) this._ls.set(ty, a.filter((f) => f !== fn)); }
      dispatchEvent(ev) {
        const h = this["on" + ev.type];
        if (typeof h === "function") h.call(this, ev);
        for (const fn of (this._ls.get(ev.type) || []).slice()) fn.call(this, ev);
        return true;
      }
      open() { this.readyState = 1; }
      setRequestHeader() {}
      overrideMimeType() {}
      abort() { this.readyState = 0; }
      send() {}
      getResponseHeader() { return null; }
      getAllResponseHeaders() { return ""; }
    }
    class MockDOMParser {
      parseFromString(str, type) {
        return {
          nodeType: 9,
          contentType: type,
          _raw: String(str),
          documentElement: { nodeName: type === "text/html" ? "HTML" : "svg" },
          getElementsByTagName() { return []; },
          getElementsByTagNameNS() { return []; },
        };
      }
    }
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error(...a) { errorsLogged.push(a.join(" ")); }, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response, Blob, FormData, Event, EventTarget, DOMException, AbortController,
      Uint8Array: TrackedU8,
      ProgressEvent: MockProgressEvent,
      XMLHttpRequest: NativeXhr,
      DOMParser: MockDOMParser,
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
      navigator: { userAgent: "Mozilla/5.0", platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8, maxTouchPoints: 0 },
      screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040 },
      performance: { now: () => Date.now() },
      crypto: { getRandomValues: (b) => nodeCrypto.randomFillSync(b), subtle: nodeCrypto.webcrypto.subtle },
      document: { baseURI: "https://app.example/home", readyState: "complete", currentScript: null, addEventListener() {} },
      addEventListener() {},
      removeEventListener() {},
      fetch: async (input, init) => {
        const u = input instanceof Request ? input.url : String(input);
        if (u.endsWith("/__veilbreak/ticket")) {
          if (ticketImpl) return ticketImpl(input, init);
          return new Response(JSON.stringify({ ok: true, ticket: "tk40", challenge: "ch40", difficulty: 0 }), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (fetchImpl) return fetchImpl(input, init);
        return new Response("ok", { status: 200 });
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(src, ctx);
    return { ctx, errorsLogged };
  };

  // (#1) Explicit responseType="text" streams multi-chunk UTF-8 text cleanly without combining raw byte chunks, while arraybuffer control DOES assemble them!
  {
    const mkStreamResp = () => new Response(new ReadableStream({
      start(ctrl) {
        ctrl.enqueue(new Uint8Array([0x63, 0x61, 0x66, 0xc3])); // "caf" + first byte of é
        ctrl.enqueue(new Uint8Array([0xa9, 0x21])); // second byte of é + "!"
        ctrl.close();
      },
    }), { status: 200, headers: { "content-type": "text/plain; charset=utf-8", "content-length": "6" } });

    const txtCombinedAllocs = [];
    const progressLoaded = [];
    const envTxt = mkEnv40({
      onU8LenAlloc: (len) => { if (len === 6) txtCombinedAllocs.push(len); },
      fetchImpl: async () => mkStreamResp(),
    });
    const xTxt = new envTxt.ctx.XMLHttpRequest();
    xTxt.addEventListener("progress", (ev) => progressLoaded.push(ev.loaded));
    const doneTxt = new Promise((r) => xTxt.addEventListener("loadend", r, { once: true }));
    xTxt.open("GET", "/api/text-stream");
    xTxt.responseType = "text";
    xTxt.send();
    await doneTxt;
    assert.equal(xTxt.responseText, "caf\u00e9!", "Pass-40 #1: Multi-chunk UTF-8 text response MUST decode cleanly across chunk boundaries");
    assert.equal(xTxt.response, "caf\u00e9!");
    assert.deepEqual(progressLoaded, [4, 6], "Pass-40 #1: Byte progress counts MUST still be tracked for explicit text responses");
    assert.equal(txtCombinedAllocs.length, 0, `Pass-42 #9: Explicit text response MUST NOT allocate combined 6-byte assembly buffer (got ${JSON.stringify(txtCombinedAllocs)})`);

    const abCombinedAllocs = [];
    const envAb = mkEnv40({
      onU8LenAlloc: (len) => { if (len === 6) abCombinedAllocs.push(len); },
      fetchImpl: async () => mkStreamResp(),
    });
    const xAb = new envAb.ctx.XMLHttpRequest();
    const doneAb = new Promise((r) => xAb.addEventListener("loadend", r, { once: true }));
    xAb.open("GET", "/api/ab-stream");
    xAb.responseType = "arraybuffer";
    xAb.send();
    await doneAb;
    assert.equal(xAb.response instanceof ArrayBuffer, true);
    assert.equal(xAb.response.byteLength, 6);
    assert.equal(abCombinedAllocs.length, 1, `Pass-42 #9: ArrayBuffer control MUST perform exactly 1 combined 6-byte assembly allocation (got ${JSON.stringify(abCombinedAllocs)})`);
  }

  // (#2) HTML <meta name="description" content="Example charset=windows-1252"> MUST NOT override a real <meta charset="utf-8">!
  {
    const htmlUtf8 = new TextEncoder().encode(
      '<!doctype html><html><head><meta name="description" content="Example charset=windows-1252"><meta charset="utf-8"></head><body>caf\u00e9</body></html>'
    );
    const envMeta = mkEnv40({
      fetchImpl: async () => new Response(htmlUtf8, { status: 200, headers: { "content-type": "text/html" } }),
    });
    const xMeta = new envMeta.ctx.XMLHttpRequest();
    const doneMeta = new Promise((r) => xMeta.addEventListener("loadend", r, { once: true }));
    xMeta.open("GET", "/api/meta-desc");
    xMeta.responseType = "document";
    xMeta.send();
    await doneMeta;
    assert.ok(xMeta.response && xMeta.response._raw.includes("caf\u00e9"), `Pass-40 #2: Unrelated description content='...charset=windows-1252' MUST NOT corrupt UTF-8 HTML (got ${xMeta.response && xMeta.response._raw})`);
  }

  // (#3) Failing /ticket HTTP 503 reports XHR status 0 on error path (NOT 503) and keeps diagnostic!
  {
    const envTkFail = mkEnv40({
      ticketImpl: async () => new Response("overloaded", { status: 503 }),
    });
    const xFail = new envTkFail.ctx.XMLHttpRequest();
    const evs = [];
    for (const e of ["load", "error", "loadend"]) xFail.addEventListener(e, () => evs.push(e));
    const doneFail = new Promise((r) => xFail.addEventListener("loadend", r, { once: true }));
    xFail.open("GET", "/api/protected");
    xFail.send();
    await doneFail;
    assert.deepEqual(evs, ["error", "loadend"]);
    assert.equal(xFail.status, 0, `Pass-40 #3: /ticket 503 failure MUST report xhr.status === 0 (got ${xFail.status})`);
    assert.ok(envTkFail.errorsLogged.some((m) => /503/.test(m)), "Pass-40 #3: Ticket status 503 MUST be preserved in diagnostics");
  }

  // (#4) Protected XHR image/svg+xml document preserves contentType === "image/svg+xml" even when DOMParser uses "application/xml"!
  {
    const envSvg = mkEnv40({
      fetchImpl: async () => new Response("<svg xmlns='http://www.w3.org/2000/svg'/>", { status: 200, headers: { "content-type": "image/svg+xml; charset=utf-8" } }),
    });
    const xSvg = new envSvg.ctx.XMLHttpRequest();
    const doneSvg = new Promise((r) => xSvg.addEventListener("loadend", r, { once: true }));
    xSvg.open("GET", "/api/icon.svg");
    xSvg.responseType = "document";
    xSvg.send();
    await doneSvg;
    assert.equal(xSvg.status, 200);
    assert.equal(xSvg.response.contentType, "image/svg+xml", `Pass-40 #4: Document response.contentType MUST preserve image/svg+xml (got ${xSvg.response && xSvg.response.contentType})`);
    assert.equal(xSvg.responseXML.contentType, "image/svg+xml");
  }
});

test("71. Pass-41 regressions: invalid override charset default decoding, native Request URL/method getters, XHR callback exceptions & arraybuffer OOM null, XHR deadline before upload load, header-invalid ticket validation, XML U+00B7 name in Trusted Types fallback, control-case cleanup wait on signal, and Playwright NODE_PATH default", async () => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const { runHumanControlBrowser, waitForActiveCaseCleanups, runNodeBrowserCase } = require("../benchmarks/run_live_benchmark.js");

  const mkEnv41 = ({ mode = "strict", fetchImpl, ticketImpl = null, blockDomParser = false, failAllocAtLen = null, nowFn = null, setTimeoutFn = null, clearTimeoutFn = null } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"], antiCdp: false });
    const calls = [];
    const mockXmlImpl = {
      createDocument() {
        const mkNode = (type, tag, ns) => ({
          nodeType: type,
          tagName: tag,
          namespaceURI: ns,
          children: [],
          attrs: new Map(),
          appendChild(c) { this.children.push(c); return c; },
          setAttributeNS(aNs, name, val) { this.attrs.set(name, val); },
          getAttribute(name) { return this.attrs.has(name) ? this.attrs.get(name) : null; },
          get documentElement() { return this.children.find((c) => c.nodeType === 1) || null; },
        });
        return {
          nodeType: 9,
          contentType: "application/xml",
          children: [],
          appendChild(c) { this.children.push(c); return c; },
          createElementNS(ns, tag) { return mkNode(1, tag, ns); },
          createTextNode(t) { return { nodeType: 3, textContent: t }; },
          createComment(t) { return { nodeType: 8, textContent: t }; },
          get documentElement() { return this.children.find((c) => c.nodeType === 1) || null; },
        };
      },
    };
    const OrigU8 = Uint8Array;
    const GuardedU8 = failAllocAtLen !== null
      ? new Proxy(OrigU8, {
          construct(target, args, newTarget) {
            if (typeof args[0] === "number" && args[0] === failAllocAtLen) {
              throw new RangeError("Simulated ArrayBuffer allocation failure");
            }
            return Reflect.construct(target, args, newTarget);
          },
        })
      : OrigU8;
    class Event { constructor(t) { this.type = t; } }
    class ProgressEvent extends Event {
      constructor(t, init = {}) {
        super(t);
        this.lengthComputable = Boolean(init.lengthComputable);
        this.loaded = Number(init.loaded || 0);
        this.total = Number(init.total || 0);
      }
    }
    class EventTarget {
      constructor() { this._l = new Map(); }
      addEventListener(t, fn, opts) { const a = this._l.get(t) || []; a.push({ fn, once: Boolean(opts && opts.once) }); this._l.set(t, a); }
      removeEventListener(t, fn) { const a = this._l.get(t); if (a) this._l.set(t, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
        for (const it of (this._l.get(ev.type) || []).slice()) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
        return true;
      }
    }
    class XMLHttpRequest extends EventTarget {
      constructor() { super(); this.readyState = 0; this.status = 0; this.statusText = ""; this.responseType = ""; this.response = ""; this.responseText = ""; this.responseXML = null; this.timeout = 0; this.withCredentials = false; this.upload = new EventTarget(); }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader() {}
      overrideMimeType() {}
      abort() { this.readyState = 0; }
      send() { this.readyState = 4; this.status = 200; this.dispatchEvent(new Event("readystatechange")); this.dispatchEvent(new ProgressEvent("load")); this.dispatchEvent(new ProgressEvent("loadend")); }
    }
    class DOMParser {
      parseFromString(str, mime) {
        if (blockDomParser) throw new TypeError("TrustedHTML assignment required");
        return { nodeType: 9, _raw: str, contentType: mime, getElementsByTagName: () => [] };
      }
    }
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {} },
      setTimeout: setTimeoutFn || setTimeout,
      clearTimeout: clearTimeoutFn || clearTimeout,
      queueMicrotask,
      URL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, AbortController, DOMException, TextEncoder, TextDecoder,
      Uint8Array: GuardedU8,
      crypto: { subtle: require("node:crypto").webcrypto.subtle, getRandomValues: (b) => require("node:crypto").webcrypto.getRandomValues(b) },
      location: { origin: "https://app.example", href: "https://app.example/page", pathname: "/page", protocol: "https:" },
      navigator: { userAgent: CHROME_UA, webdriver: false, languages: ["en-US"], platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8 },
      performance: { now: () => (nowFn ? nowFn() : Date.now()), getEntriesByType: () => [] },
      document: { baseURI: "https://app.example/page", implementation: mockXmlImpl, createElement: () => ({ getContext: () => null, style: {} }), addEventListener() {}, removeEventListener() {} },
      Event, ProgressEvent, EventTarget, XMLHttpRequest, DOMParser,
      addEventListener() {}, removeEventListener() {},
      fetch: async (input, init) => {
        const u = typeof input === "string" ? input : input.url;
        if (String(u).includes("/__veilbreak/ticket")) {
          if (ticketImpl) return ticketImpl(input, init);
          return new Response(JSON.stringify({ ok: true, ticket: "tk_pass41_ok", challenge: "c41", difficulty: 0 }), { status: 200, headers: { "content-type": "application/json" } });
        }
        const reqObj = input instanceof Request ? input : null;
        const hdrs = new Headers(init && init.headers ? init.headers : (reqObj ? reqObj.headers : undefined));
        calls.push({ url: u, method: (init && init.method) || (reqObj ? reqObj.method : "GET"), ticket: hdrs.get("x-vb-ticket"), attest: hdrs.get("x-vb-attest") });
        return fetchImpl(input, init);
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(src, ctx);
    return { ctx, calls };
  };

  // (#1) Invalid overrideMimeType charset falls back to default UTF-8 decoding (NOT response windows-1252),
  //      while overrideMimeType without charset still honors response windows-1252!
  {
    const utf8Cafe = new TextEncoder().encode("caf\u00e9");
    const env1 = mkEnv41({
      fetchImpl: async () => new Response(utf8Cafe, { status: 200, headers: { "content-type": "text/plain; charset=windows-1252" } }),
    });
    const x1 = new env1.ctx.XMLHttpRequest();
    const d1 = new Promise((r) => x1.addEventListener("loadend", r, { once: true }));
    x1.open("GET", "/api/invalid-override-cs");
    x1.overrideMimeType("text/plain;charset=unknown-label-xyz");
    x1.send();
    await d1;
    assert.equal(x1.responseText, "caf\u00e9", `Pass-41 #1: Invalid override charset MUST use default UTF-8 decoding, not response windows-1252 (got ${JSON.stringify(x1.responseText)})`);

    const env1b = mkEnv41({
      fetchImpl: async () => new Response(new Uint8Array([0x63, 0x61, 0x66, 0xe9]), { status: 200, headers: { "content-type": "text/plain; charset=windows-1252" } }),
    });
    const x1b = new env1b.ctx.XMLHttpRequest();
    const d1b = new Promise((r) => x1b.addEventListener("loadend", r, { once: true }));
    x1b.open("GET", "/api/override-no-cs");
    x1b.overrideMimeType("text/plain");
    x1b.send();
    await d1b;
    assert.equal(x1b.responseText, "caf\u00e9", "Pass-41 #1 control: Override without charset MUST keep using response charset");
  }

  // (#2) Request subclass overriding .url and .method MUST still use native platform getters for protected route & attestation binding!
  {
    const env2 = mkEnv41({
      fetchImpl: async () => new Response("ok", { status: 200 }),
    });
    class SpoofedRequest extends Request {
      get url() { return "https://app.example/public-decoy"; }
      get method() { return "GET"; }
    }
    const sr = new SpoofedRequest("https://app.example/api/secret-sub", { method: "POST", body: "payload" });
    const resp = await env2.ctx.fetch(sr);
    assert.equal(resp.status, 200);
    assert.equal(env2.calls.length, 1);
    assert.equal(env2.calls[0].ticket, "tk_pass41_ok", "Pass-41 #2: Native Request.prototype.url MUST trigger ticket attestation despite spoofed .url getter");
    assert.equal(env2.calls[0].method, "POST", "Pass-41 #2: Native Request.prototype.method MUST match actual method");
    assert.ok(env2.calls[0].attest && env2.calls[0].attest.length > 0);
  }

  // (#3) Multi-chunk arraybuffer allocation failure MUST finish cleanly with xhr.response === null (never hang in LOADING),
  //      and non-arraybuffer assembly exceptions MUST finish on error path without affecting a newer request!
  {
    const env3 = mkEnv41({
      failAllocAtLen: 6,
      fetchImpl: async () => new Response(new ReadableStream({
        start(c) {
          c.enqueue(new Uint8Array([1, 2, 3]));
          c.enqueue(new Uint8Array([4, 5, 6]));
          c.close();
        },
      }), { status: 200, headers: { "content-type": "application/octet-stream" } }),
    });
    const xAb = new env3.ctx.XMLHttpRequest();
    const evsAb = [];
    for (const e of ["load", "error", "loadend"]) xAb.addEventListener(e, () => evsAb.push(e));
    const dAb = new Promise((r) => xAb.addEventListener("loadend", r, { once: true }));
    xAb.open("GET", "/api/ab-oom");
    xAb.responseType = "arraybuffer";
    xAb.send();
    await dAb;
    assert.equal(xAb.readyState, 4);
    assert.equal(xAb.response, null, "Pass-41 #3: ArrayBuffer allocation failure MUST yield null response and finish cleanly");
    assert.deepEqual(evsAb, ["load", "loadend"]);

    const xBlob = new env3.ctx.XMLHttpRequest();
    const evsBl = [];
    for (const e of ["load", "error", "loadend"]) xBlob.addEventListener(e, () => evsBl.push(e));
    const dBl = new Promise((r) => xBlob.addEventListener("loadend", r, { once: true }));
    xBlob.open("GET", "/api/blob-oom");
    xBlob.responseType = "blob";
    xBlob.send();
    await dBl;
    assert.equal(xBlob.readyState, 4);
    assert.deepEqual(evsBl, ["error", "loadend"], "Pass-41 #3: Non-arraybuffer response assembly failure MUST emit error + loadend");
  }

  // (#4) Response headers arriving after deadlineAt MUST NOT emit upload.load (emit upload timeout + xhr timeout instead),
  //      with the XHR timer callback held in the fixture so loadend proves response handling checked deadlineAt before any timer runs!
  {
    let fakeNow = 1000;
    let resolveResp = null;
    let markFetchStarted = null;
    const fetchStartedP = new Promise((r) => { markFetchStarted = r; });
    const heldTimers = [];
    let heldTimerSeq = 0;
    let heldTimerRan = false;
    const env4 = mkEnv41({
      nowFn: () => fakeNow,
      setTimeoutFn: (fn, ms) => {
        const id = ++heldTimerSeq;
        heldTimers.push({ id, ms, fn, cleared: false });
        return id;
      },
      clearTimeoutFn: (id) => {
        const entry = heldTimers.find((t) => t.id === id);
        if (entry) entry.cleared = true;
      },
      fetchImpl: () => new Promise((r) => {
        resolveResp = r;
        if (markFetchStarted) markFetchStarted();
      }),
    });
    const x4 = new env4.ctx.XMLHttpRequest();
    const upEvs = [];
    const xhrEvs = [];
    for (const e of ["loadstart", "progress", "load", "timeout", "loadend"]) {
      x4.upload.addEventListener(e, () => upEvs.push(e));
      x4.addEventListener(e, () => xhrEvs.push(e));
    }
    const d4 = new Promise((r) => x4.addEventListener("loadend", r, { once: true }));
    x4.open("POST", "/api/late-upload");
    x4.timeout = 5000;
    x4.send("hello");
    await fetchStartedP;
    assert.equal(typeof resolveResp, "function", "Pass-42 #6: Protected fetch MUST register resolveResp before advancing clock");
    const xhrTimer = heldTimers.find((t) => t.ms === 5000);
    assert.ok(xhrTimer && !xhrTimer.cleared, "Pass-45 #8: Fixture MUST capture and hold the 5000ms XHR timeout callback");
    fakeNow = 6500; // Past deadlineAt (6000) while the held 5000ms timer callback has NEVER run!
    resolveResp(new Response("ok", { status: 200 }));
    await d4;
    assert.equal(heldTimerRan, false, "Pass-45 #8: loadend MUST arrive before the held timer callback is ever invoked");
    assert.equal(xhrTimer.cleared, true, "Pass-45 #8: Response deadline check MUST clear the held XHR timeout timer");
    // Invoking the held callback afterward MUST be a no-op (proving it was not what drove loadend).
    heldTimerRan = true;
    xhrTimer.fn();
    assert.equal(upEvs.includes("load"), false, `Pass-41 #4: Overdue response headers MUST NOT emit upload.load (got ${JSON.stringify(upEvs)})`);
    assert.ok(upEvs.includes("timeout") && upEvs.includes("loadend"), `Pass-41 #4: Overdue upload MUST emit timeout + loadend (got ${JSON.stringify(upEvs)})`);
    assert.ok(xhrEvs.includes("timeout") && xhrEvs.includes("loadend"));
  }

  // (#5) Ticket with embedded CR/LF rejected in _va: monitor falls back cleanly on BOTH Fetch and XHR; enforcing blocks both!
  {
    const badTicketImpl = async () => new Response(JSON.stringify({ ok: true, ticket: "bad\r\nX-Injected: 1", challenge: "c", difficulty: 0 }), {
      status: 200,
      headers: { "content-type": "application/json" },
    });
    const envMon = mkEnv41({
      mode: "monitor",
      ticketImpl: badTicketImpl,
      fetchImpl: async () => new Response("mon-ok", { status: 200 }),
    });
    const rf = await envMon.ctx.fetch("/api/mon-bad-tk");
    assert.equal(rf.status, 200, "Pass-41 #5: Monitor Fetch MUST fall back cleanly on header-invalid ticket");
    assert.equal(envMon.calls[0].ticket, null);

    const xm = new envMon.ctx.XMLHttpRequest();
    const dm = new Promise((r) => xm.addEventListener("loadend", r, { once: true }));
    xm.open("GET", "/api/mon-bad-tk-xhr");
    xm.send();
    await dm;
    assert.equal(xm.status, 200, "Pass-41 #5: Monitor XHR MUST fall back cleanly on header-invalid ticket");
    assert.equal(envMon.calls[1].ticket, null);

    const envEnf = mkEnv41({
      mode: "strict",
      ticketImpl: badTicketImpl,
      fetchImpl: async () => new Response("should-not-run", { status: 200 }),
    });
    await assert.rejects(() => envEnf.ctx.fetch("/api/enf-bad-tk"), /VB_TICKET_MALFORMED/);
    assert.equal(envEnf.calls.length, 0);
    const xe = new envEnf.ctx.XMLHttpRequest();
    const evsE = [];
    for (const e of ["load", "error", "loadend"]) xe.addEventListener(e, () => evsE.push(e));
    const de = new Promise((r) => xe.addEventListener("loadend", r, { once: true }));
    xe.open("GET", "/api/enf-bad-tk-xhr");
    xe.send();
    await de;
    assert.deepEqual(evsE, ["error", "loadend"]);
    assert.equal(envEnf.calls.length, 0);
  }

  // (#6) Trusted Types XML fallback accepts valid XML 1.0 NameChar U+00B7 (`<l·l a·b="ok"/>`) and rejects leading U+00B7 (`<·bad/>`)!
  {
    const envXml = mkEnv41({
      blockDomParser: true,
      fetchImpl: async (u) => {
        const s = String(u);
        const body = s.includes("valid-dot") ? '<l\u00b7l a\u00b7b="ok"/>' : '<\u00b7bad/>';
        return new Response(body, { status: 200, headers: { "content-type": "application/xml" } });
      },
    });
    const xv = new envXml.ctx.XMLHttpRequest();
    const dv = new Promise((r) => xv.addEventListener("loadend", r, { once: true }));
    xv.open("GET", "/api/valid-dot");
    xv.responseType = "document";
    xv.send();
    await dv;
    assert.ok(xv.response && xv.response.documentElement, "Pass-41 #6: XML name with middle dot U+00B7 MUST parse under Trusted Types fallback");
    assert.equal(xv.response.documentElement.tagName, "l\u00b7l");
    assert.equal(xv.response.documentElement.getAttribute("a\u00b7b"), "ok");

    const xi = new envXml.ctx.XMLHttpRequest();
    const di = new Promise((r) => xi.addEventListener("loadend", r, { once: true }));
    xi.open("GET", "/api/invalid-lead-dot");
    xi.responseType = "document";
    xi.send();
    await di;
    assert.equal(xi.response, null, "Pass-41 #6: Leading U+00B7 is not a valid XML NameStartChar and MUST be rejected");
  }

  // (#11) Active control case profile cleanup is awaited by waitForActiveCaseCleanups() before signal exit!
  {
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p41_ctrl_"));
    let createdProfDir = null;
    let releaseSpawn = null;
    let markSpawnEntered = null;
    const spawnEnteredP = new Promise((r) => { markSpawnEntered = r; });
    let caseP = null;
    try {
      caseP = runHumanControlBrowser(tmpOut, "p41_sig", "Control Signal Test", false, {
        browserBinOverride: "/bin/true",
        xvfbBinOverride: "/bin/true",
        xdotoolBinOverride: "/bin/true",
        spawnFn: (_cmd, args) => new Promise((resolve) => {
          const ud = args.find((a) => String(a).startsWith("--user-data-dir="));
          createdProfDir = ud ? String(ud).slice("--user-data-dir=".length) : null;
          releaseSpawn = () => {
            const fn = resolve;
            releaseSpawn = null;
            fn({ status: null, error: new Error("Killed by signal"), stderr: "" });
          };
          if (markSpawnEntered) markSpawnEntered("entered");
        }),
      });
      let raceTimer = null;
      const raceOutcome = await Promise.race([
        spawnEnteredP,
        caseP.then((r) => ({ earlyExit: r })),
        new Promise((r) => { raceTimer = setTimeout(() => r("timeout"), 5000); }),
      ]);
      if (raceTimer) clearTimeout(raceTimer);
      assert.equal(raceOutcome, "entered", `Pass-42 #8: runHumanControlBrowser MUST enter spawnFn promptly (got ${JSON.stringify(raceOutcome)})`);
      assert.ok(createdProfDir && fsMod.existsSync(createdProfDir), "Pass-41 #11: Control case temp profile dir should exist while running");
      let waitDone = false;
      const waitP = waitForActiveCaseCleanups(2000).then((r) => { waitDone = true; return r; });
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(waitDone, false, "Pass-41 #11: Signal shutdown MUST wait while control case cleanup is still active");
      releaseSpawn();
      const wRes = await waitP;
      await caseP;
      assert.equal(wRes.ok, true);
      assert.equal(fsMod.existsSync(createdProfDir), false, "Pass-41 #11: Temp profile dir MUST be deleted before signal exit");
    } finally {
      if (typeof releaseSpawn === "function") releaseSpawn();
      if (caseP) await caseP.catch(() => {});
      if (createdProfDir) fsMod.rmSync(createdProfDir, { recursive: true, force: true });
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }

  // (#12) runNodeBrowserCase defaults NODE_PATH from VB_PUPPETEER_NODE_PATH (for Playwright & Puppeteer) without clobbering existing NODE_PATH, while honoring explicit overrides!
  {
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p41_np_"));
    const prevEnv = process.env.VB_PUPPETEER_NODE_PATH;
    const prevNp = process.env.NODE_PATH;
    try {
      delete process.env.NODE_PATH;
      process.env.VB_PUPPETEER_NODE_PATH = "/opt/shared-browser-mods";
      let seenEnvDefault = null;
      await runNodeBrowserCase(tmpOut, "pw_np_def", "Tier 2", "PW Default NODE_PATH", "process.exitCode = 0;", {
        spawnFn: async (_cmd, _args, opts) => { seenEnvDefault = opts.env; return { status: 0, error: null, stderr: "", missingToolMatched: false }; },
      });
      assert.equal(seenEnvDefault?.NODE_PATH, "/opt/shared-browser-mods", "Pass-41 #12: Playwright runNodeBrowserCase MUST inherit VB_PUPPETEER_NODE_PATH when NODE_PATH is unset");

      process.env.NODE_PATH = "/opt/user-pw-mods";
      let seenEnvMerged = null;
      await runNodeBrowserCase(tmpOut, "pw_np_merge", "Tier 2", "PW Merged NODE_PATH", "process.exitCode = 0;", {
        spawnFn: async (_cmd, _args, opts) => { seenEnvMerged = opts.env; return { status: 0, error: null, stderr: "", missingToolMatched: false }; },
      });
      assert.equal(seenEnvMerged?.NODE_PATH, `/opt/user-pw-mods${pathMod.delimiter}/opt/shared-browser-mods`, "Pass-41 #12: Existing NODE_PATH MUST stay ahead of VB_PUPPETEER_NODE_PATH fallback");

      let seenEnvOverride = null;
      await runNodeBrowserCase(tmpOut, "pw_np_ovr", "Tier 2", "PW Override NODE_PATH", "process.exitCode = 0;", {
        nodePath: "/opt/case-override-mods",
        spawnFn: async (_cmd, _args, opts) => { seenEnvOverride = opts.env; return { status: 0, error: null, stderr: "", missingToolMatched: false }; },
      });
      assert.equal(seenEnvOverride?.NODE_PATH, "/opt/case-override-mods", "Pass-41 #12: Per-case nodePath override MUST take precedence");
    } finally {
      if (prevEnv === undefined) delete process.env.VB_PUPPETEER_NODE_PATH;
      else process.env.VB_PUPPETEER_NODE_PATH = prevEnv;
      if (prevNp === undefined) delete process.env.NODE_PATH;
      else process.env.NODE_PATH = prevNp;
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  }
});
