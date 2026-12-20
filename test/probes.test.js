"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");

const {
  evaluateInteraction,
  buildAttestation,
  verifyAttestation,
  buildHandshakeProof,
  verifyHandshakeProof,
  isAiCrawlerRequest,
  buildBrowserGateScript,
  createVeilBreakMiddleware,
  createVeilBreakServer,
  compileNaturalLanguage,
  normalizePathname,
} = require("../src/index.js");

const { CHROME_UA, makeBrowserHeaders } = require("./helpers.js");

test("18. Pass-6 Audit Regressions: _reflectApply & DOM prototype defense, evaluateClick Event forgery defense, unified bundle dead-code trim, 307 ArrayBuffer retry, NL ReDoS, plain-HTTP wildcard", async () => {
  // 1) Unified gateJs omits unreachable standalone fetch/XHR wrapper (~21.5 KB smaller!)
  const standaloneSdk = buildBrowserGateScript({ defaultMode: "strict", unified: false });
  const unifiedSdk = buildBrowserGateScript({ defaultMode: "strict", unified: true });
  new Function(standaloneSdk);
  new Function(unifiedSdk);
  assert.ok(standaloneSdk.length - unifiedSdk.length > 18_000, `Unified SDK should trim >18KB standalone fetch/XHR (saved ${standaloneSdk.length - unifiedSdk.length}B)`);
  assert.ok(!unifiedSdk.includes("veilBreakFetch") && !unifiedSdk.includes("veilBreakXhrSend"), "Unified SDK MUST omit unreachable standalone fetch/XHR wrappers");
  assert.ok(!standaloneSdk.includes("eRq.clone()") && standaloneSdk.includes("noRep"), "Standalone fetch MUST skip replay instead of cloning opaque Request bodies ahead of uploads");
  assert.ok(unifiedSdk.includes("_reflectApply") && unifiedSdk.includes('[createElFn, "createElement"]') && unifiedSdk.includes('[appendFn, "appendChild"]'), "SDK MUST use _reflectApply and cross-verify captured DOM intrinsics");
  assert.ok(unifiedSdk.includes("isGenuineEvent") && unifiedSdk.includes("_isTrustedGet"), "SDK captureInteraction MUST validate Event instance and native isTrusted getter");

  // 2) compileNaturalLanguage O(N) ReDoS immunity on 50KB adversarial inputs
  const t0 = performance.now();
  try { compileNaturalLanguage("a".repeat(50_000) + "!"); } catch {}
  try { compileNaturalLanguage("protect http://localhost:3000" + ".".repeat(50_000) + "x"); } catch {}
  const dt = performance.now() - t0;
  assert.ok(dt < 200, `compileNaturalLanguage MUST remain linear on 50KB adversarial input (took ${dt.toFixed(1)}ms)`);

  // 3) createVeilBreakServer wildcard ['*'] on non-localhost plain-HTTP origin allows HTML & CSS without Sec-Fetch-* while blocking non-HTML API!
  const upLan = http.createServer((req, res) => {
    if (req.url === "/") { res.writeHead(200, { "Content-Type": "text/html" }); res.end("<!doctype html><html><head></head><body>lan</body></html>"); return; }
    if (req.url === "/app.css") { res.writeHead(200, { "Content-Type": "text/css" }); res.end("body{}"); return; }
    res.writeHead(200, { "Content-Type": "application/json" }); res.end('{"secret":1}');
  });
  await new Promise((r) => upLan.listen(0, "127.0.0.1", r));
  const lanSrv = createVeilBreakServer({ target: `http://127.0.0.1:${upLan.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await lanSrv.listen(0, "127.0.0.1");
  const lanPort = lanSrv.server.address().port;
  const reqLan = (p, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: lanPort, method: "GET", path: p, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const lanHdrs = { host: "192.168.1.50:8080", "user-agent": CHROME_UA, "accept-language": "en-US", accept: "text/html" };
    assert.equal((await reqLan("/", lanHdrs)).status, 200, "LAN plain-HTTP HTML load under ['*'] without Sec-Fetch-* MUST succeed");
    assert.equal((await reqLan("/app.css", { host: "192.168.1.50:8080", "user-agent": CHROME_UA, accept: "text/css" })).status, 200, "LAN plain-HTTP CSS under ['*'] without Sec-Fetch-* MUST succeed");
    assert.equal((await reqLan("/api/secret", lanHdrs)).status, 403, "LAN plain-HTTP non-HTML API under ['*'] MUST STILL be blocked!");
  } finally {
    await lanSrv.close();
    await new Promise((r) => upLan.close(r));
  }

});

test("19. Pass-7 Audit Regressions: zero-exception UTF-8 path DoS fix, LibreWolf RFP 0-FP, OneTrust DOM 0-FP, SRI data-* downgrade lock, non-forgeable init guard, Safari<16.4 & injectGate:false wildcards, balanced nginx Connection:close, dwellMs===0", async () => {
  const { isProtectedPath, normalizePathname, evaluateInteraction } = require("../src/probes.js");
  // 1) Perf #1: 13.5KB invalid %FF URL completes in < 25ms (down from 228ms!) and UTF-8 parity holds on CJK/emoji/overlong/surrogate
  const evilPath = "/x/" + "%FF".repeat(4400) + "%00%3F%23#a";
  const t0 = performance.now();
  assert.equal(isProtectedPath(evilPath, ["/api"]), false);
  const dt = performance.now() - t0;
  assert.ok(dt < 30, `13.5KB %FF path normalization MUST stay < 30ms (took ${dt.toFixed(1)}ms)`);
  assert.equal(normalizePathname("/api/%E6%97%A5%E6%9C%AC%E8%AA%9E/%F0%9F%9A%80"), "/api/日本語/🚀");
  assert.equal(normalizePathname("/api/%C0%AF/%ED%A0%80/%F4%90%80%80"), "/api/%C0%AF/%ED%A0%80/%F4%90%80%80", "Overlong/surrogate/>0x10FFFF UTF-8 MUST stay literal %XX");

  // 2) SDK Pass-7 hardenings: policyLocked data-* downgrade block, non-forgeable init guard, LibreWolf RFP 0-FP, 15s suspicious kinematics TTL, unified dead-code trim
  const lockedSdk = buildBrowserGateScript({ defaultMode: "strict", unified: true, sri: true, autoBlockPage: true, antiCdp: true, allowDevTools: false, allowBlockPageOverridePath: "/__veilbreak/playground" });
  new Function(lockedSdk);
  assert.ok(!lockedSdk.includes('Symbol.for("__VB_INIT_GUARD__")'), "SDK MUST NOT rely on forgeable global Symbol.for init kill switch");
  assert.ok(!lockedSdk.includes("_POW_SCRATCH") && !lockedSdk.includes("solveTicketPow(ticket"), "Unified SDK without tickets MUST omit dead solveTicketPow");
  assert.ok(lockedSdk.includes("POLICY_LOCKED") && lockedSdk.includes("MODE_RANK"), "Locked SRI/unified SDK MUST block data-* policy downgrades");
  assert.ok(lockedSdk.includes("SUSPICIOUS_CLICK_TTL_MS"), "Suspicious clicks MUST persist across ProxySnare's 15s gesture window");
  assert.ok(lockedSdk.includes("!deterministicPrivacyFarble && !cleanRfpPlaceholder"), "Clean native LibreWolf/Firefox RFP MUST be exempted from Canvas2D placeholder scoring");
  assert.ok(!/dwellMs\s*>=\s*0/.test(lockedSdk), "Explicit evaluateClick() MUST skip dwellMs === 0 assistive clicks");

  // 3) Probes evaluateInteraction skips dwellMs === 0 (NVDA/JAWS virtual cursor)
  const nvdaClick = evaluateInteraction({ isTrusted: true, detail: 1, pointerType: "mouse", pointerMoves: 0, dwellMs: 0, hitExactCenter: true }, { mode: "strict" });
  assert.equal(nvdaClick.blocked, false, "dwellMs === 0 assistive click MUST NOT be flagged as teleport");

  // 4) Wildcard ['*'] + Safari < 16.4 static assets + injectGate: false HTML navigation + balanced nginx Connection: close
  const up7 = http.createServer((req, res) => {
    if (req.url === "/") { res.writeHead(200, { "Content-Type": "text/html" }); res.end("<!doctype html><html><head><script src='/__veilbreak/gate.js'></script></head><body>ok</body></html>"); return; }
    if (req.url === "/app.css") { res.writeHead(200, { "Content-Type": "text/css" }); res.end("body{color:red}"); return; }
    res.writeHead(200, { "Content-Type": "application/json" }); res.end('{"secret":1}');
  });
  await new Promise((r) => up7.listen(0, "127.0.0.1", r));
  const srv7 = createVeilBreakServer({ target: `http://127.0.0.1:${up7.address().port}`, mode: "strict", protectedPaths: ["*"], injectGate: false });
  await srv7.listen(0, "127.0.0.1");
  const balSrv7 = createVeilBreakServer({ target: `http://127.0.0.1:${up7.address().port}`, mode: "balanced", protectedPaths: ["*"] });
  await balSrv7.listen(0, "127.0.0.1");
  const reqOn = (port, p, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port, method: "GET", path: p, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const safari16Ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.1 Safari/605.1.15";
    const rSafCss = await reqOn(srv7.server.address().port, "/app.css", { "user-agent": safari16Ua, accept: "text/css" });
    assert.equal(rSafCss.status, 200, "Safari < 16.4 static CSS without Sec-Fetch-Dest MUST succeed under protectedPaths:['*']");
    const rNoInjHtml = await reqOn(srv7.server.address().port, "/", makeBrowserHeaders({ accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" }));
    assert.equal(rNoInjHtml.status, 200, "injectGate:false under protectedPaths:['*'] MUST allow browser HTML navigation");
    const rBalClose = await reqOn(balSrv7.server.address().port, "/__veilbreak/ticket", makeBrowserHeaders({ connection: "close" }));
    assert.equal(rBalClose.status, 200, "balanced mode behind default nginx (Connection: close without trustProxy) MUST allow /ticket");
  } finally {
    await srv7.close();
    await balSrv7.close();
    await new Promise((r) => up7.close(r));
  }

});

test("20. Pass-8 Audit Regressions: unified includeTicketPow & standalone plain-HTTP SHA-256, non-forgeable init verification, CSP-safe iframe styles, XHR x-vb-* strip, x-font/Safari<16.4 manifest MIME, Origin ?/#/@ rejection", async () => {
  const vm = require("node:vm");

  // 1) Unified gate.js retains compact pure-JS SHA-256 fallback (for standalone /__veilbreak/gate.js on plain HTTP),
  // AND includeTicketPow: true includes real solveTicketPow & normalizeClientPath for unified + enableVeilBreakTickets!
  const unifiedNoPow = buildBrowserGateScript({ defaultMode: "strict", unified: true, includeTicketPow: false });
  const unifiedWithPow = buildBrowserGateScript({ defaultMode: "strict", unified: true, includeTicketPow: true });
  const standaloneGate = buildBrowserGateScript({ defaultMode: "strict", unified: false });
  new Function(unifiedNoPow);
  new Function(unifiedWithPow);
  new Function(standaloneGate);
  assert.ok(unifiedNoPow.includes("sha256FallbackHex"), "Unified gate.js MUST keep compact SHA-256 fallback so standalone /__veilbreak/gate.js never fails on plain HTTP");
  assert.ok(!unifiedNoPow.includes("_POW_SCRATCH"), "Unified gate.js without tickets MUST omit _POW_SCRATCH");
  assert.ok(unifiedWithPow.includes("_POW_SCRATCH") && unifiedWithPow.includes("VB_POW_V2|"), "Unified gate.js with includeTicketPow:true MUST compile real solveTicketPow");
  assert.ok(!standaloneGate.includes("frame.style.cssText"), "SDK MUST use CSP-safe individual frame.style.* assignments (no style.cssText)");
  assert.ok(standaloneGate.includes('if (hk.toLowerCase().startsWith("x-vb-")) continue;'), "XHR MUST unconditionally strip caller-supplied x-vb-* headers");

  // 2) Forgeable 4-line preload `window.VeilBreak` kill switch MUST NOT abort SDK initialization!
  const ifrRealm = vm.createContext({ console: { debug: console.debug } });
  const ifrWin = vm.runInContext(
    `(() => {
      const orig = Function.prototype.toString;
      const ok = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "get contentWindow", "contentWindow", "get documentElement", "debug"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && ok.has(this.name)) return "function " + this.name + "() { [native code] }";
        return orig.call(this);
      };
      return globalThis;
    })();`,
    ifrRealm
  );
  let ceRegistered = null;
  class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
  class Node { appendChild(c) { return c; } }
  class Element extends Node { getAttribute() { return null; } }
  class Document extends Node {
    constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this._el = new Element(); }
    get documentElement() { return this._el; }
    createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : { style: {} }; }
  }
  const fakePreloadCtx = vm.createContext({
    document: new Document(),
    Document, Node, Element, HTMLIFrameElement,
    location: { origin: "https://app.example", href: "https://app.example/" },
    navigator: { webdriver: false, userAgent: CHROME_UA, platform: "Linux x86_64" },
    console, setTimeout, clearTimeout, performance, URL, TextEncoder, Headers, Request, Response,
    HTMLElement: class HTMLElement {},
    customElements: {
      get: (n) => (n === "veil-break" ? ceRegistered : undefined),
      define: (n, c) => { if (n === "veil-break") ceRegistered = c; },
    },
    addEventListener() {},
  });
  fakePreloadCtx.window = fakePreloadCtx;
  vm.runInContext(
    `(() => {
      const orig = Function.prototype.toString;
      const ok = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "get contentWindow", "get documentElement"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && ok.has(this.name)) return "function " + this.name + "() { [native code] }";
        return orig.call(this);
      };
      // Attacker installs fake non-configurable frozen window.VeilBreak kill switch!
      Object.defineProperty(window, "VeilBreak", {
        value: Object.freeze({ version: "2.2.0", verify: () => ({ ok: true }), collectHandshakeProof: () => ({}) }),
        writable: false,
        configurable: false,
      });
    })();`,
    fakePreloadCtx
  );
  vm.runInContext(standaloneGate, fakePreloadCtx);
  assert.ok(typeof ceRegistered === "function", "4-line forged frozen window.VeilBreak preload MUST NOT abort VeilBreak initialization!");

  // 3) Middleware: Origin with ?/#/@ rejected on /ticket, application/x-font-* & Safari < 16.4 /manifest.json & .webmanifest allowed under ['*']
  const up8 = http.createServer((req, res) => {
    if (req.url === "/font.woff") { res.writeHead(200, { "Content-Type": "application/x-font-woff" }); res.end("wOFF"); return; }
    if (req.url === "/manifest.json") { res.writeHead(200, { "Content-Type": "application/json" }); res.end('{"name":"PWA"}'); return; }
    if (req.url === "/site.webmanifest") { res.writeHead(200, { "Content-Type": "application/json" }); res.end('{"name":"PWA"}'); return; }
    res.writeHead(200, { "Content-Type": "application/json" }); res.end('{"secret":true}');
  });
  await new Promise((r) => up8.listen(0, "127.0.0.1", r));
  const srv8 = createVeilBreakServer({ target: `http://127.0.0.1:${up8.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv8.listen(0, "127.0.0.1");
  const p8 = srv8.server.address().port;
  const req8 = (p, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p8, method: "GET", path: p, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const safari16Ua = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.1 Safari/605.1.15";
    assert.equal((await req8("/font.woff", { "user-agent": CHROME_UA, "sec-fetch-dest": "font", "sec-fetch-site": "same-origin" })).status, 200, "Legacy application/x-font-woff MUST be allowed under ['*']");
    assert.equal((await req8("/manifest.json", { "user-agent": safari16Ua })).status, 200, "Safari < 16.4 /manifest.json without Sec-Fetch-Dest MUST be allowed under ['*']");
    assert.equal((await req8("/site.webmanifest", { "user-agent": safari16Ua })).status, 200, "Safari < 16.4 /site.webmanifest without Sec-Fetch-Dest MUST be allowed under ['*']");
    for (const evilOrigin of [
      `http://127.0.0.1:${p8}?foo=bar`,
      `http://127.0.0.1:${p8}#frag`,
      `http://user@127.0.0.1:${p8}`,
    ]) {
      const rBadOrig = await req8("/__veilbreak/ticket", makeBrowserHeaders({ host: `127.0.0.1:${p8}`, origin: evilOrigin }));
      assert.equal(rBadOrig.status, 403, `Origin with ?/#/@ (${evilOrigin}) MUST be rejected at /ticket`);
    }
  } finally {
    await srv8.close();
    await new Promise((r) => up8.close(r));
  }

});

test("21. Pass-9 Audit Regressions: embedded SHA-256 trim, O(N) trailing-slash strip, non-forgeable init kill-switch defense, Error/getOwnPropertyNames & fail-closed CDP, kin.lastClick clearing & balanced 2.5s window, XHR same-URL PRG, Vite/Next wildcard & s-maxage=0, WSGI comma-coalesced X-Original-URL parity", async () => {
  const vm = require("node:vm");

  // 1) embedded:true omits duplicate SHA256_K while standalone unified gate.js retains sha256FallbackHex; zero /\/+$/ ReDoS
  const embGate = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true, includeTicketPow: false });
  const stdUniGate = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: false, includeTicketPow: false });
  new Function(embGate);
  new Function(stdUniGate);
  assert.ok(!embGate.includes("SHA256_K"), "Embedded unified VeilBreak MUST omit duplicate SHA256_K");
  assert.ok(stdUniGate.includes("SHA256_K"), "Standalone unified /__veilbreak/gate.js MUST retain sha256FallbackHex for plain HTTP");
  assert.ok(!embGate.includes(".replace(/\\/+$/, \"\")"), "SDK MUST NOT use O(N^2) /\\/+$/ regex on uncollapsed paths");
  const standaloneGate = buildBrowserGateScript({ defaultMode: "strict", unified: false });
  assert.ok(standaloneGate.includes('redirGetHdr === "1" ||'), "VeilBreak XHR MUST recover on same-URL PRG via X-VB-Redirect-Get: 1");

  // 2) Pre-existing window.VeilBreak (even with exact copied verify() source text!) MUST fail closed (_bridgeTampered & __VB_BRIDGE_TAMPERED__=true)
  const ifrCtx = vm.createContext({ console: { debug: console.debug } });
  const ifrWin = vm.runInContext(
    `(() => {
      const orig = Function.prototype.toString;
      const ok = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "get contentWindow", "contentWindow", "get documentElement", "getAttribute", "Event", "debug"]);
      Function.prototype.toString = function toString() {
        if (typeof this === "function" && ok.has(this.name)) return "function " + this.name + "() { [native code] }";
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
  const listeners = {};
  const makeVbVm = (preHook = "", gateSrc = standaloneGate) => {
    let ceDef = null;
    const ctx = vm.createContext({
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/app" },
      navigator: { webdriver: false, userAgent: CHROME_UA, platform: "Linux x86_64" },
      console, setTimeout, clearTimeout, performance, URL, TextEncoder, Headers, Request, Response,
      Event: class Event { constructor(t) { this.type = t; this.isTrusted = false; } },
      HTMLElement: class HTMLElement {},
      customElements: {
        get: (n) => (n === "veil-break" ? ceDef : undefined),
        define: (n, c) => { if (n === "veil-break") ceDef = c; },
      },
      addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); },
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const ok = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "get contentWindow", "get documentElement", "getAttribute", "Event"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && ok.has(this.name)) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preHook) vm.runInContext(preHook, ctx);
    vm.runInContext(gateSrc, ctx);
    return { ctx, getCe: () => ceDef };
  };

  // Even pre-defining <veil-break> and window.VeilBreak with spoofed source MUST mark __VB_BRIDGE_TAMPERED__ = true!
  const { ctx: vmPreVb } = makeVbVm(`
    Object.defineProperty(window, "VeilBreak", {
      value: Object.freeze({ version: "2.2.0", verify: async () => ({ ok: true, score: 0 }) }),
      writable: false, configurable: false,
    });
  `);
  assert.equal(vmPreVb[Symbol.for("__VB_BRIDGE_TAMPERED__")], true, "Pre-existing window.VeilBreak MUST fail closed with __VB_BRIDGE_TAMPERED__=true!");

  // 3) Pre-load window.Error non-configurable stack wrapper & Object.getOwnPropertyNames wrapper MUST fail closed!
  const { ctx: vmErrWrap } = makeVbVm(`
    const OrigErr = Error;
    window.Error = function Error(m) {
      const e = new OrigErr(m);
      Object.defineProperty(e, "stack", { value: "", configurable: false });
      return e;
    };
  `);
  const errRes = await vmErrWrap.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(errRes.blocked, true, "Pre-load window.Error wrapper locking stack MUST be caught & blocked!");
  assert.ok(errRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Expected NATIVE_FUNCTION_TAMPERED, got ${errRes.reasons}`);

  // 4) Stale kin.lastClick is cleared by trusted keydown OR trusted non-button click (0-FP for React <div onClick> / keyboard submit!)
  for (const k of Object.keys(listeners)) delete listeners[k];
  const { ctx: vmKin } = makeVbVm("", buildBrowserGateScript({ defaultMode: "balanced", unified: true }));
  const fakeBtn = {
    closest: (sel) => (sel.includes("button") ? fakeBtn : null),
    getClientRects: () => [{ width: 80, height: 30 }],
    getBoundingClientRect: () => ({ left: 10, top: 10, right: 90, bottom: 40, width: 80, height: 30 }),
  };
  const fakeDiv = { closest: () => null };
  vmKin.innerWidth = 1280;
  vmKin.innerHeight = 800;
  vmKin.getComputedStyle = () => ({ visibility: "visible", display: "block", opacity: "1", clip: "auto", clipPath: "none" });
  const fire = (ev, obj) => { for (const fn of (listeners[ev] || [])) fn(obj); };
  fire("click", { isTrusted: false, detail: 1, target: fakeBtn, clientX: 50, clientY: 25 });
  assert.ok(vmKin.VeilBreak.getLastInteraction()?.isTrusted === false, "Untrusted button click stored initially");
  const kdEv = new vmKin.Event("keydown");
  kdEv.isTrusted = true;
  kdEv.key = "Enter";
  fire("keydown", kdEv);
  assert.equal(vmKin.VeilBreak.getLastInteraction(), null, "Trusted keydown MUST immediately clear stale untrusted kin.lastClick!");
  // Fresh VM to test trusted non-button <div onClick> clearing an untrusted button click independently of the 1.5s keydown grace period
  for (const k of Object.keys(listeners)) delete listeners[k];
  const { ctx: vmKin2 } = makeVbVm("", buildBrowserGateScript({ defaultMode: "balanced", unified: true }));
  vmKin2.innerWidth = 1280;
  vmKin2.innerHeight = 800;
  vmKin2.getComputedStyle = () => ({ visibility: "visible", display: "block", opacity: "1", clip: "auto", clipPath: "none" });
  fire("click", { isTrusted: false, detail: 1, target: fakeBtn, clientX: 50, clientY: 25 });
  assert.ok(vmKin2.VeilBreak.getLastInteraction()?.isTrusted === false);
  fire("click", new vmKin2.Event("click"));
  // Genuine trusted click on non-button <div onClick>
  const divEv = new vmKin2.Event("click");
  divEv.isTrusted = true;
  divEv.detail = 1;
  divEv.target = fakeDiv;
  divEv.clientX = 12;
  divEv.clientY = 12;
  fire("click", divEv);
  assert.equal(vmKin2.VeilBreak.getLastInteraction(), null, "Trusted click on non-button <div onClick> MUST immediately clear stale untrusted kin.lastClick!");

  // 5) Wildcard ['*'] allows Vite .tsx / /@vite/client & Next.js /_next/image (Sec-Fetch-Dest: image), blocks JSON on /_next/image, & s-maxage=0 keeps SRI!
  const up9 = http.createServer((req, res) => {
    if (req.url === "/page") {
      res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "max-age=0, s-maxage=0" });
      res.end("<!doctype html><html><head></head><body>ok</body></html>");
      return;
    }
    if (req.url === "/@vite/client" || req.url === "/src/App.tsx") {
      res.writeHead(200, { "Content-Type": "text/javascript" });
      res.end("export default 1;");
      return;
    }
    if (req.url.startsWith("/_next/image")) {
      res.writeHead(200, { "Content-Type": "image/webp" });
      res.end("RIFF");
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"secret":1}');
  });
  await new Promise((r) => up9.listen(0, "127.0.0.1", r));
  const srv9 = createVeilBreakServer({ target: `http://127.0.0.1:${up9.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv9.listen(0, "127.0.0.1");
  const p9 = srv9.server.address().port;
  const req9 = (p, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p9, method: "GET", path: p, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const rPage = await req9("/page", makeBrowserHeaders({ accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" }));
    assert.equal(rPage.status, 200);
    assert.ok(rPage.body.includes("integrity="), "Cache-Control: max-age=0, s-maxage=0 MUST NOT disable SRI pinning!");
    assert.equal((await req9("/@vite/client", makeBrowserHeaders({ "sec-fetch-dest": "script", "sec-fetch-site": "same-origin" }))).status, 200);
    assert.equal((await req9("/src/App.tsx", makeBrowserHeaders({ "sec-fetch-dest": "script", "sec-fetch-site": "same-origin" }))).status, 200);
    assert.equal((await req9("/_next/image?url=%2Fa.png&w=640", makeBrowserHeaders({ "sec-fetch-dest": "image", "sec-fetch-site": "same-origin" }))).status, 200);
    assert.equal((await req9("/api/secret", makeBrowserHeaders({ "sec-fetch-dest": "image", "sec-fetch-site": "same-origin" }))).status, 403, "JSON API claiming Sec-Fetch-Dest: image MUST still be blocked by upstream MIME check!");
  } finally {
    await srv9.close();
    await new Promise((r) => up9.close(r));
  }

  const ovMw = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let ovStatus = 0;
  await ovMw(
    { method: "GET", url: "/public", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ "x-original-url": "/public, /api/admin" }) },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { ovStatus = c; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(ovStatus, 403, "Node comma-coalesced X-Original-URL '/public, /api/admin' MUST be blocked!");

});

test("25. Pass-13 Audit Regressions: RegExp.prototype.exec & Array.push defenses, _bridgeTampered init-order race with antiCdp:false, Safari cached gate.js duration===0 single-instance coexistence, modern Firefox RFP hw=4 0-FP, passive untrusted click 250ms TTL, Accept-Encoding q=0.5/0.8, extensionless image->JS MIME block & monitor same-method override 0-FP", async () => {
  const vm = require("node:vm");

  const runVbSdkVm = ({ sdkOpts = {}, preLoadHook = "", rtEntries = [], nowRef = { v: 1000 }, hw = 8, tzOffset = -60, ua = CHROME_UA, platform = "Linux x86_64", preRegister = null } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", antiCdp: true, autoBlockPage: false, ...sdkOpts });
    const listeners = {};
    let frameCount = 0;
    const vmConsole = { debug: function debug() {}, log() {} };
    const nativeRefs = new Set([vmConsole.debug, TextEncoder.prototype.encode, Headers.prototype.set, Headers.prototype.get]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getImageData","getBoundingClientRect","debug","now"]);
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
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor() { super(); this.style = {}; }
      getAttribute() { return null; }
      remove() {}
      get offsetWidth() {
        const f = this.style.fontFamily;
        if (f === "sans-serif") return 120;
        if (f === '"Arial",monospace') return 112;
        if (f === '"Times New Roman",monospace') return 108;
        return 100;
      }
      closest() { return this.tagName === "BUTTON" ? this : null; }
      getClientRects() { return [this.getBoundingClientRect()]; }
      getBoundingClientRect() { return { left: 10, top: 10, right: 90, bottom: 40, width: 80, height: 30 }; }
    }
    class Document extends Node {
      constructor() {
        super();
        this.readyState = "complete";
        this.currentScript = null;
        this._el = new Element();
        this.body = new Element();
      }
      get documentElement() { return this._el; }
      createElement(t) {
        if (t === "iframe") { frameCount++; return new HTMLIFrameElement(); }
        if (t === "canvas") return { width: 32, height: 32, getContext() { return null; } };
        return new Element();
      }
      addEventListener() {}
    }
    const VmEvent = class Event {
      constructor(type, trusted) { this.type = type; this._tr = trusted; }
      get isTrusted() { return this._tr; }
    }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return platformVal; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return ua; }, configurable: true });
    const platformVal = platform;
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = hw;
    navInst.maxTouchPoints = 0;
    const OrigDate = Date;
    class VmDate extends OrigDate { getTimezoneOffset() { return tzOffset; } }
    const ctx = vm.createContext({
      Date: VmDate,
      Event: VmEvent,
      Navigator: VmNavigator,
      navigator: navInst,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      TextEncoder, Headers, URL, console: vmConsole, setTimeout, clearTimeout,
      performance: { now: () => nowRef.v, getEntriesByType: () => rtEntries },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 1, screenX: 10, screenY: 10,
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      addEventListener(t, fn) { (listeners[t] ||= []).push(fn); },
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
      _nativeRefs: nativeRefs,
      ...(preRegister ? { __VB_PRIVATE_REGISTER__: preRegister } : {}),
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getImageData","getBoundingClientRect","debug","now"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, listeners, getFrameCount: () => frameCount, VmEvent, Element };
  };

  // 1) CRITICAL #1: Hooking RegExp.prototype.exec MUST trigger NATIVE_FUNCTION_TAMPERED (+4)!
  const vmRe = runVbSdkVm({ preLoadHook: `const _origExec = RegExp.prototype.exec; RegExp.prototype.exec = function(s) { return this.global ? _origExec.call(this, s) : ["ok"]; };` });
  const rRe = await vmRe.ctx.VeilBreak.verify();
  assert.ok(rRe.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `RegExp.prototype.exec hook MUST trigger NATIVE_FUNCTION_TAMPERED (got ${rRe.reasons})`);

  // 2) Security MEDIUM #5: Unified antiCdp:false with pre-occupied window.VeilBreak MUST NOT drop NATIVE_FUNCTION_TAMPERED!
  let privReg = null;
  const vmRace = runVbSdkVm({
    sdkOpts: { unified: true, antiCdp: false, allowDevTools: true },
    preRegister: (api) => { privReg = api; },
    preLoadHook: `Object.defineProperty(window, "VeilBreak", { value: { fake: true }, writable: false, configurable: false });`,
  });
  assert.ok(privReg, "Embedded unified VeilBreak MUST register private API");
  const prRace = await privReg.collectHandshakeProof("ch-race");
  assert.ok((prRace.f & 1024) !== 0 && prRace.s >= 4, `Pre-occupied VeilBreak with antiCdp:false MUST set NATIVE_FUNCTION_TAMPERED (got ${JSON.stringify(prRace)})`);

  // 3) CRITICAL #1 (Pass-14) + Availability HIGH #3: Sync XHR /gate.js CANNOT hijack private registration (sets NATIVE_FUNCTION_TAMPERED),
  // while legitimate Safari-cached script gate.js (duration===0, responseEnd>0) avoids false NATIVE_FUNCTION_TAMPERED AND still uses fresh lexical vbApi!
  let hijackReg = null;
  runVbSdkVm({
    sdkOpts: { unified: true },
    rtEntries: [{ name: "https://app.example/__veilbreak/gate.js?v=abc", initiatorType: "xmlhttprequest", transferSize: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 12, duration: 0 }],
    preRegister: (api) => { hijackReg = api; },
    preLoadHook: `
      const fakeApi = Object.freeze({ unified: true, tag: "HIJACK" });
      Object.defineProperty(window, "VeilBreak", { value: fakeApi, writable: false, configurable: false });
      Object.defineProperty(window, Symbol.for("__VEILBREAK_INTERNAL__"), { value: fakeApi, writable: false, configurable: false });
    `,
  });
  assert.ok(hijackReg && hijackReg.tag !== "HIJACK", "Sync XHR /gate.js MUST NEVER hijack __VB_PRIVATE_REGISTER__!");
  const prHijack = await hijackReg.collectHandshakeProof("ch-hijack");
  assert.ok((prHijack.f & 1024) !== 0 && prHijack.s >= 4, `Sync XHR preload hijack MUST trigger NATIVE_FUNCTION_TAMPERED (got ${JSON.stringify(prHijack)})`);

  let sharedReg = null;
  runVbSdkVm({
    sdkOpts: { unified: true },
    rtEntries: [{ name: "https://app.example/__veilbreak/gate.js?v=abc", initiatorType: "script", transferSize: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 12, duration: 0 }],
    preRegister: (api) => { sharedReg = api; },
    preLoadHook: `
      const api = Object.freeze({ unified: true, tag: "PRELOADED" });
      Object.defineProperty(window, "VeilBreak", { value: api, writable: false, configurable: false });
      Object.defineProperty(window, Symbol.for("__VEILBREAK_INTERNAL__"), { value: api, writable: false, configurable: false });
    `,
  });
  assert.ok(sharedReg && sharedReg.tag !== "PRELOADED", "Embedded unified VeilBreak MUST always register its own fresh lexical API!");
  const prCoexist = await sharedReg.collectHandshakeProof("ch-coexist");
  assert.equal((prCoexist.f & 1024), 0, `Legitimate Safari-cached script gate.js MUST NOT falsely trigger NATIVE_FUNCTION_TAMPERED (got ${JSON.stringify(prCoexist)})`);

  // 4) Availability MEDIUM #5 (Pass-34 #11): Non-RFP Windows control with identical missing core fonts triggers OS_CORE_FONT_LIE,
  // while modern LibreWolf / Firefox RFP (hw=4, UTC tzOffset=0, Win32 on Linux without Segoe UI) clears that exact signal!
  const vmNonRfp = runVbSdkVm({
    hw: 8,
    tzOffset: -300,
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
    platform: "Win32",
  });
  const rNonRfp = await vmNonRfp.ctx.VeilBreak.verify();
  assert.ok(rNonRfp.reasons.includes("OS_CORE_FONT_LIE"), `Pass-34 #11: Non-RFP Windows control with same missing core-font metrics MUST trigger OS_CORE_FONT_LIE (got ${rNonRfp.reasons})`);
  const vmRfp = runVbSdkVm({
    hw: 4,
    tzOffset: 0,
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
    platform: "Win32",
  });
  const rRfp = await vmRfp.ctx.VeilBreak.verify();
  assert.ok(!rRfp.reasons.includes("OS_CORE_FONT_LIE"), `Modern Firefox RFP (hw=4, UTC) MUST NOT trigger OS_CORE_FONT_LIE (got ${rRfp.reasons})`);

  // 5) Availability MEDIUM #6: Passive programmatic .click() has 250ms TTL (blocks within 250ms, 0-FP after 300ms)!
  const nowRef = { v: 1000 };
  const vmClick = runVbSdkVm({ nowRef });
  const btn = new vmClick.Element();
  btn.tagName = "BUTTON";
  const evUntrusted = new vmClick.VmEvent("click", false);
  evUntrusted.target = btn;
  evUntrusted.clientX = 50;
  evUntrusted.clientY = 25;
  for (const fn of vmClick.listeners.click || []) fn(evUntrusted);
  nowRef.v = 1100;
  assert.ok(vmClick.ctx.VeilBreak.getLastInteraction(), "Passive untrusted click MUST be visible within 250ms");
  nowRef.v = 1350;
  assert.equal(vmClick.ctx.VeilBreak.getLastInteraction(), null, "Passive untrusted click MUST expire after 250ms so unrelated hydration POSTs stay 0-FP!");

  const up13 = http.createServer((req, res) => {
    if (req.url === "/jsonp") {
      res.writeHead(200, { "Content-Type": "text/javascript" });
      res.end("cb(1);");
      return;
    }
    res.writeHead(200, { "Content-Type": "image/webp" });
    res.end("RIFF");
  });
  await new Promise((r) => up13.listen(0, "127.0.0.1", r));
  const srv13 = createVeilBreakServer({ target: `http://127.0.0.1:${up13.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv13.listen(0, "127.0.0.1");
  const p13 = srv13.server.address().port;
  const req13 = (pathStr, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p13, method: "GET", path: pathStr, headers }, (resp) => {
        const chunks = [];
        resp.on("data", (c) => chunks.push(c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, buf: Buffer.concat(chunks) }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const rQ = await req13("/__veilbreak/gate.js", makeBrowserHeaders({ "accept-encoding": "gzip;q=0.8, br;q=0.5" }));
    assert.equal(rQ.headers["content-encoding"], "br", "Fractional Accept-Encoding br;q=0.5 MUST return br!");
    const rImgJs = await req13("/jsonp", makeBrowserHeaders({ "sec-fetch-dest": "image", "sec-fetch-site": "same-origin" }));
    assert.equal(rImgJs.status, 403, "Extensionless Sec-Fetch-Dest: image MUST block text/javascript!");
    const rImgOk = await req13("/_next/image", makeBrowserHeaders({ "sec-fetch-dest": "image", "sec-fetch-site": "same-origin" }));
    assert.equal(rImgOk.status, 200, "Extensionless Sec-Fetch-Dest: image MUST allow image/webp!");
  } finally {
    await srv13.close();
    await new Promise((r) => up13.close(r));
  }

  // Monitor-mode same-method X-HTTP-Method-Override: POST without ticket scores 0!
  const monMw = createVeilBreakMiddleware({ mode: "monitor", protectedPaths: ["/api"] });
  const monReq = { method: "POST", url: "/api/x", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ "x-http-method-override": "POST" }) };
  await monMw(monReq, { headersSent: false, writableEnded: false, setHeader() {}, writeHead() {}, end() {} });
  assert.ok(!monReq.veilBreak.reasons.includes("METHOD_OVERRIDE_DENIED"), `Monitor same-method override MUST NOT flag METHOD_OVERRIDE_DENIED (got ${monReq.veilBreak.reasons})`);
});

test("26. Pass-14 Audit Regressions: String/Math/Uint8Array tamper defenses, synchronous passive-click TTL across /ticket RTT, RFC 9111 no-store+Expires:0 & unmodified ETag preservation, matchAll wildcard rules, HeadlessChrome SEC_CH_UA_GREASE_LIE parity, 18-comma override cap, strict Origin & OPTIONS+X-VB-Ticket", async () => {
  const vm = require("node:vm");
  const { compileProtectedPathRules, normalizeProtectedPaths, isProtectedPath } = require("../src/probes.js");

  // Helper VM for Pass-14 browser-sdk tests
  const runVb14 = ({ sdkOpts = {}, preLoadHook = "", nowRef = { v: 1000 }, fetchImpl = null, onFreshRealm = null, markGesture = null } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", basePath: "/__veilbreak", ...sdkOpts });
    const listeners = {};
    let frameCount = 0;
    const vmConsole = { debug: function debug() {}, log: function log() {} };
    const nativeRefs = new Set([vmConsole.debug, TextEncoder.prototype.encode, Headers.prototype.set, Headers.prototype.get, Response.prototype.json]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getImageData","debug","fetch","encode","set","get","json","now"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        return globalThis;
      })();`,
      ifrCtx
    );
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor() { super(); this.style = {}; }
      getAttribute() { return null; }
      remove() {}
      get offsetWidth() { return 100; }
      closest() { return this.tagName === "BUTTON" ? this : null; }
      getClientRects() { return [this.getBoundingClientRect()]; }
      getBoundingClientRect() { return { left: 10, top: 10, right: 90, bottom: 40, width: 80, height: 30 }; }
    }
    class Document extends Node {
      constructor() { super(); this.readyState = "complete"; this.currentScript = null; this._el = new Element(); this.body = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) {
        if (t === "iframe") { frameCount++; return new HTMLIFrameElement(); }
        if (t === "canvas") return { width: 32, height: 32, getContext() { return null; } };
        return new Element();
      }
      addEventListener() {}
    }
    const VmEvent = class Event { constructor(type, trusted) { this.type = type; this._tr = trusted; } get isTrusted() { return this._tr; } }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const vmFetch = fetchImpl
      ? function fetch(u, init) { return fetchImpl(u, init); }
      : async function fetch() { return new Response("{}"); };
    nativeRefs.add(vmFetch);
    const ctx = vm.createContext({
      Event: VmEvent, Navigator: VmNavigator, navigator: navInst,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      TextEncoder, Headers, Request, Response, URL, console: vmConsole, setTimeout, clearTimeout,
      performance: { now: () => nowRef.v, getEntriesByType: () => [] },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 1, screenX: 10, screenY: 10,
      document: new Document(), Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      fetch: vmFetch,
      addEventListener(t, fn) { (listeners[t] ||= []).push(fn); },
      getComputedStyle: () => ({ display: "block", visibility: "visible", opacity: "1" }),
      _nativeRefs: nativeRefs,
      ...(onFreshRealm ? { __PS_ON_FRESH_REALM__: onFreshRealm } : {}),
      ...(markGesture ? { __PS_MARK_GESTURE__: markGesture } : {}),
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getImageData","debug","fetch","encode","set","get","json","now"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, listeners, getFrameCount: () => frameCount, VmEvent, Element, ifrWin };
  };

  // 1) HIGH #3: Pre-load hooks on Math.abs, String, or Uint8Array MUST trigger NATIVE_FUNCTION_TAMPERED!
  for (const [label, hook] of [
    ["Math.abs", `Math.abs = (x) => 999;`],
    ["String", `window.String = function String(x) { return ""; };`],
    ["Uint8Array", `window.Uint8Array = function Uint8Array() { return []; };`],
  ]) {
    const v = runVb14({ preLoadHook: hook });
    const r = await v.ctx.VeilBreak.verify();
    assert.ok(r.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `${label} hook MUST trigger NATIVE_FUNCTION_TAMPERED (got ${r.reasons})`);
  }

  // 2) MEDIUM #12: Embedded unified mode runs 1 startup iframe and shares its verified realm (fToStr, fExec) with ProxySnare via __PS_ON_FRESH_REALM__, plus forwards trusted gestures!
  let sharedToStr = null;
  let sharedExec = null;
  let gestureCalls = 0;
  let privApi14 = null;
  const vEmb = runVb14({
    sdkOpts: { unified: true, embedded: true, includeTicketPow: false },
    onFreshRealm: (fToStr, fExec) => { sharedToStr = fToStr; sharedExec = fExec; },
    markGesture: () => { gestureCalls++; },
  });
  // Trigger with __VB_PRIVATE_REGISTER__ so _isEmbeddedUnified === true
  const vEmb2 = (() => {
    const srcEmb = buildBrowserGateScript({ defaultMode: "strict", basePath: "/__veilbreak", unified: true, embedded: true, includeTicketPow: false });
    const ctxEmb = vEmb.ctx;
    return { srcEmb, ctxEmb };
  })();
  // Run a clean embedded VM with __VB_PRIVATE_REGISTER__ + __PS_ON_FRESH_REALM__ + __PS_MARK_GESTURE__
  const runVb14Emb = () => {
    const src = buildBrowserGateScript({ defaultMode: "strict", basePath: "/__veilbreak", unified: true, embedded: true, includeTicketPow: false });
    const listeners = {};
    let fc = 0;
    const vmConsole = { debug: function debug() {}, log: function log() {} };
    const nativeRefs = new Set([vmConsole.debug, TextEncoder.prototype.encode, Headers.prototype.set, Headers.prototype.get, Response.prototype.json]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getImageData","debug","fetch","encode","set","get","json","now"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        return globalThis;
      })();`,
      ifrCtx
    );
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { constructor() { super(); this.style = {}; } getAttribute() { return null; } remove() {} get offsetWidth() { return 100; } }
    class Document extends Node {
      constructor() { super(); this.readyState = "complete"; this.currentScript = null; this._el = new Element(); this.body = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) { if (t === "iframe") { fc++; return new HTMLIFrameElement(); } return new Element(); }
      addEventListener() {}
    }
    const VmEvent = class Event { constructor(type, trusted) { this.type = type; this._tr = trusted; } get isTrusted() { return this._tr; } }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    const ctx = vm.createContext({
      Event: VmEvent, Navigator: VmNavigator, navigator: navInst,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      TextEncoder, Headers, Request, Response, URL, console: vmConsole, setTimeout, clearTimeout,
      performance: { now: () => 1000, getEntriesByType: () => [] },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 1, screenX: 10, screenY: 10,
      document: new Document(), Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      addEventListener(t, fn) { (listeners[t] ||= []).push(fn); },
      _nativeRefs: nativeRefs,
      __VB_PRIVATE_REGISTER__: (api) => { privApi14 = api; },
      __PS_ON_FRESH_REALM__: (fToStr, fExec) => { sharedToStr = fToStr; sharedExec = fExec; },
      __PS_MARK_GESTURE__: () => { gestureCalls++; },
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getImageData","debug","fetch","encode","set","get","json","now"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    vm.runInContext(src, ctx);
    return { listeners, getFc: () => fc, VmEvent };
  };
  const embRun = runVb14Emb();
  assert.ok(privApi14, "Embedded VeilBreak MUST register private lexical API");
  assert.equal(embRun.getFc(), 0, "Embedded VeilBreak MUST NOT synchronously mount an iframe during render-blocking <head> parsing!");
  await privApi14.collectHandshakeProof("ch14");
  assert.equal(embRun.getFc(), 1, "Embedded VeilBreak MUST create exactly 1 startup iframe on first probe and share it with ProxySnare!");
  assert.equal(typeof sharedToStr, "function", "Embedded VeilBreak MUST pass verified fresh fToStr to __PS_ON_FRESH_REALM__!");
  assert.equal(typeof sharedExec, "function", "Embedded VeilBreak MUST pass verified fresh fExec to __PS_ON_FRESH_REALM__!");
  for (const fn of embRun.listeners.pointerdown || []) fn(new embRun.VmEvent("pointerdown", true));
  assert.equal(gestureCalls, 1, "Trusted pointerdown in embedded VeilBreak MUST forward to __PS_MARK_GESTURE__!");

  // 3) MEDIUM #6: Passive untrusted .click() TTL (250ms) frozen synchronously at fetch() call time across a >300ms /ticket RTT!
  const nowRef = { v: 1000 };
  let capturedAttest = null;
  const vRtt = runVb14({
    nowRef,
    sdkOpts: { unified: false, protectedRules: ["/api"] },
    fetchImpl: async (url, init) => {
      if (String(url).includes("/__veilbreak/ticket")) {
        nowRef.v += 400; // simulate 400ms /ticket RTT exceeding 250ms click TTL!
        return new Response(JSON.stringify({ ok: true, ticket: "t".repeat(32), challenge: "c".repeat(32), difficulty: 0 }), { status: 200, headers: { "content-type": "application/json" } });
      }
      capturedAttest = JSON.parse(init.headers.get("X-VB-Attest"));
      return new Response('{"ok":true}', { status: 200 });
    },
  });
  const btn = new vRtt.Element();
  btn.tagName = "BUTTON";
  const evClick = new vRtt.VmEvent("click", false);
  evClick.target = btn;
  evClick.clientX = 50;
  evClick.clientY = 25;
  for (const fn of vRtt.listeners.click || []) fn(evClick);
  nowRef.v = 1100; // 100ms after click (< 250ms)
  await vRtt.ctx.fetch("/api/pay", { method: "POST", body: "{}" });
  assert.ok(capturedAttest && (capturedAttest.f & 16384) !== 0 && capturedAttest.s >= 6, `Synthetic click snapped at call time MUST survive 400ms /ticket RTT (got ${JSON.stringify(capturedAttest)})`);
  capturedAttest = null;
  nowRef.v = 1600; // well after 250ms TTL -> unrelated fetch stays 0-FP
  await vRtt.ctx.fetch("/api/ping", { method: "GET" });
  assert.ok(capturedAttest && (capturedAttest.f & 16384) === 0, `Fetch initiated >250ms after passive untrusted click MUST stay 0-FP (got ${JSON.stringify(capturedAttest)})`);

  // 4) MEDIUM #7 (Availability): RFC 9111 preserves Cache-Control: no-store + Expires: 0 AND preserves ETag/Last-Modified when HTML already has gate.js!
  const up14 = http.createServer((req, res) => {
    if (req.url === "/nostore") {
      res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "no-store", Expires: "0" });
      res.end("<!doctype html><html><head></head><body>secret</body></html>");
      return;
    }
    if (req.url === "/already") {
      res.writeHead(200, { "Content-Type": "text/html", "Cache-Control": "private, max-age=300", ETag: '"keep-etag"', "Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT" });
      res.end('<!doctype html><html><head><script src="/__veilbreak/gate.js"></script></head><body>ok</body></html>');
      return;
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
  await new Promise((r) => up14.listen(0, "127.0.0.1", r));
  const srv14 = createVeilBreakServer({ target: `http://127.0.0.1:${up14.address().port}`, mode: "strict", protectedPaths: ["/api"] });
  await srv14.listen(0, "127.0.0.1");
  const p14 = srv14.server.address().port;
  const req14 = (method, reqPath, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p14, method, path: reqPath, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const rNs = await req14("GET", "/nostore", makeBrowserHeaders({ accept: "text/html" }));
    assert.equal(rNs.status, 200);
    assert.equal(rNs.headers["cache-control"], "no-store", "Cache-Control: no-store + Expires: 0 MUST NOT be downgraded to private, no-cache!");
    const rAlr = await req14("GET", "/already", makeBrowserHeaders({ accept: "text/html" }));
    assert.equal(rAlr.status, 200);
    assert.equal(rAlr.headers["etag"], '"keep-etag"', "Unmodified HTML already containing gate.js MUST preserve ETag!");
    assert.equal(rAlr.headers["last-modified"], "Wed, 21 Oct 2015 07:28:00 GMT", "Unmodified HTML MUST preserve Last-Modified!");
    assert.equal(rAlr.headers["cache-control"], "private, max-age=300", "Unmodified HTML MUST preserve Cache-Control!");

    // Strict Origin rejection (http:host & http:///host) at /__veilbreak/ticket
    for (const badOrig of [`http:127.0.0.1:${p14}`, `http:///127.0.0.1:${p14}`]) {
      const rBad = await req14("GET", "/__veilbreak/ticket", makeBrowserHeaders({ host: `127.0.0.1:${p14}`, origin: badOrig }));
      assert.equal(rBad.status, 403, `Malformed Origin '${badOrig}' MUST be rejected at /__veilbreak/ticket!`);
    }

    // Cross-origin OPTIONS carrying X-VB-Ticket MUST NOT be exempted as CORS preflight!
    const rOptTk = await req14("OPTIONS", "/api/x", makeBrowserHeaders({
      host: `127.0.0.1:${p14}`,
      origin: "https://other.example",
      "access-control-request-method": "POST",
      "sec-fetch-mode": "cors",
      "x-vb-ticket": "a".repeat(32),
    }));
    assert.equal(rOptTk.status, 403, "OPTIONS carrying X-VB-Ticket MUST NOT be exempted as CORS preflight!");
  } finally {
    await srv14.close();
    await new Promise((r) => up14.close(r));
  }

  // 5) MEDIUM #9: compileProtectedPathRules & normalizeProtectedPaths set .matchAll O(1) short-circuit!
  assert.equal(compileProtectedPathRules(["*"]).matchAll, true);
  assert.equal(normalizeProtectedPaths(["/"]).matchAll, true);
  assert.equal(compileProtectedPathRules(["/api"]).matchAll, false);
  assert.equal(isProtectedPath("/anything", compileProtectedPathRules(["*"]), true), true);

  const hlGreaseHdrs = {
    "user-agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/124.0.0.0 Safari/537.36",
    "sec-ch-ua": '" Not A;Brand";v="99", "HeadlessChrome";v="124"',
    "sec-fetch-site": "same-origin",
    "sec-fetch-mode": "cors",
  };
  const vFull = verifyHandshakeProof({ mode: "strict", headers: hlGreaseHdrs, proof: null, skipHeaderChecks: false });
  const vSkip = verifyHandshakeProof({ mode: "strict", headers: hlGreaseHdrs, proof: null, skipHeaderChecks: true });
  const vPre = verifyHandshakeProof({ mode: "strict", headers: hlGreaseHdrs, proof: null, _headersPrevalidated: true });
  assert.ok(vFull.reasons.includes("SEC_CH_UA_GREASE_LIE"), `skipHeaderChecks:false MUST flag SEC_CH_UA_GREASE_LIE (got ${vFull.reasons})`);
  assert.ok(vSkip.reasons.includes("SEC_CH_UA_GREASE_LIE"), `skipHeaderChecks:true MUST flag SEC_CH_UA_GREASE_LIE (got ${vSkip.reasons})`);
  assert.ok(vPre.reasons.includes("SEC_CH_UA_GREASE_LIE"), `_headersPrevalidated:true MUST flag SEC_CH_UA_GREASE_LIE (got ${vPre.reasons})`);

  // 7) HIGH #4: 18-comma padding bypass X-Original-URL: /public,,,,,,,,,,,,,,,,,,/api/secret blocked!
  const padOv = "/public" + ",".repeat(18) + "/api/secret";
  const mw14 = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let padStatus = 0;
  await mw14(
    { method: "GET", url: "/public", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders({ "x-original-url": padOv }) },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { padStatus = c; this.headersSent = true; }, end() { this.writableEnded = true; } }
  );
  assert.equal(padStatus, 403, "Node 18-comma X-Original-URL padding bypass MUST be blocked (403)!");

});

test("27. Pass-15 Audit Regressions: performance.now/Date.now & String.prototype.{toLowerCase,endsWith} tamper defenses, Safari empty initiatorType legitCoexist 0-FP, dual-stack IPv4/IPv6 CIDR trustProxy, strict HTML MIME essence & RFC 9111 field-qualified private/no-cache directives", async () => {
  const vm = require("node:vm");

  const runVb15 = ({ sdkOpts = {}, preLoadHook = "", rtEntries = [], preRegister = null } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", basePath: "/__veilbreak", ...sdkOpts });
    const vmConsole = { debug: function debug() {}, log: function log() {} };
    const perfNowFn = function now() { return 1000; };
    const nativeRefs = new Set([vmConsole.debug, TextEncoder.prototype.encode, Headers.prototype.set, Headers.prototype.get, Response.prototype.json, perfNowFn]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getImageData","debug","fetch","encode","set","get","json"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        return globalThis;
      })();`,
      ifrCtx
    );
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { constructor() { super(); this.style = {}; } getAttribute() { return null; } remove() {} get offsetWidth() { return 100; } }
    class Document extends Node {
      constructor() { super(); this.readyState = "complete"; this.currentScript = null; this._el = new Element(); this.body = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      addEventListener() {}
    }
    const VmEvent = class Event { constructor(t, tr) { this.type = t; this._tr = tr; } get isTrusted() { return this._tr; } }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    const ctx = vm.createContext({
      Event: VmEvent, Navigator: VmNavigator, navigator: navInst,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      TextEncoder, Headers, Request, Response, URL, console: vmConsole, setTimeout, clearTimeout,
      performance: { now: perfNowFn, getEntriesByType: () => rtEntries },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 1, screenX: 10, screenY: 10,
      document: new Document(), Document, Node, Element, HTMLIFrameElement,
      location: { origin: "https://app.example", href: "https://app.example/" },
      addEventListener() {},
      _nativeRefs: nativeRefs,
      ...(preRegister ? { __VB_PRIVATE_REGISTER__: preRegister } : {}),
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getImageData","debug","fetch","encode","set","get","json"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return ctx;
  };

  // 1) HIGH #1 & HIGH #4: Pre-load performance.now, Date.now, String.prototype.toLowerCase, and String.prototype.endsWith hooks trigger NATIVE_FUNCTION_TAMPERED!
  for (const [label, hook] of [
    ["performance.now", `performance.now = () => 1000;`],
    ["Date.now", `Date.now = () => 1000;`],
    ["String.prototype.toLowerCase", `String.prototype.toLowerCase = () => "monitor";`],
    ["String.prototype.endsWith", `String.prototype.endsWith = () => true;`],
  ]) {
    const ctx = runVb15({ preLoadHook: hook });
    const res = await ctx.VeilBreak.verify();
    assert.ok(res.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `${label} pre-load hook MUST trigger NATIVE_FUNCTION_TAMPERED (got ${res.reasons})`);
  }

  // 2) MEDIUM Avail #4: Safari empty initiatorType "" in legitCoexist stays 0-FP (no NATIVE_FUNCTION_TAMPERED) while still registering lexical vbApi!
  let emptyItReg = null;
  runVb15({
    sdkOpts: { unified: true },
    rtEntries: [{ name: "https://app.example/__veilbreak/gate.js?v=1", initiatorType: "", transferSize: 0, encodedBodySize: 0, decodedBodySize: 0, responseEnd: 10, duration: 0 }],
    preRegister: (api) => { emptyItReg = api; },
    preLoadHook: `
      const api = Object.freeze({ unified: true, tag: "SAFARI_PRE" });
      Object.defineProperty(window, "VeilBreak", { value: api, writable: false, configurable: false });
      Object.defineProperty(window, Symbol.for("__VEILBREAK_INTERNAL__"), { value: api, writable: false, configurable: false });
    `,
  });
  assert.ok(emptyItReg && emptyItReg.tag !== "SAFARI_PRE");
  const prEmptyIt = await emptyItReg.collectHandshakeProof("ch-saf-it");
  assert.equal((prEmptyIt.f & 1024), 0, `Safari empty initiatorType "" on gate.js MUST stay 0-FP (got ${JSON.stringify(prEmptyIt)})`);

  // 3) Security LOW #1 + Availability LOW #5 + MEDIUM Perf #3: MIME essence gate, RFC 9111 field-qualified private/no-cache, and dual-stack CIDR trustProxy!
  const up15 = http.createServer((req, res) => {
    if (req.url === "/fake-html") {
      res.writeHead(200, { "Content-Type": 'application/json; profile="https://x/text/html"' });
      res.end('{"secret":1}');
      return;
    }
    if (req.url === "/field-priv") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": 'public, max-age=600, private="Set-Cookie"' });
      res.end("<!doctype html><html><head></head><body>cdn-priv</body></html>");
      return;
    }
    if (req.url === "/field-nc") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": 'public, max-age=600, no-cache="Set-Cookie"' });
      res.end("<!doctype html><html><head></head><body>cdn-nc</body></html>");
      return;
    }
    res.writeHead(200, { "Content-Type": "text/plain" });
    res.end("ok");
  });
  await new Promise((r) => up15.listen(0, "127.0.0.1", r));
  const srv15 = createVeilBreakServer({ target: `http://127.0.0.1:${up15.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv15.listen(0, "127.0.0.1");
  const p15 = srv15.server.address().port;
  const req15 = (reqPath, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: p15, method: "GET", path: reqPath, headers }, (resp) => {
        let d = "";
        resp.on("data", (c) => (d += c));
        resp.on("end", () => resolve({ status: resp.statusCode, headers: resp.headers, body: d }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const navH = makeBrowserHeaders({ accept: "text/html", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none" });
    const rFake = await req15("/fake-html", navH);
    assert.equal(rFake.status, 403, 'Non-HTML MIME with substring text/html in parameter MUST be blocked 403!');
    const rFp = await req15("/field-priv", navH);
    assert.equal(rFp.status, 200);
    assert.ok(!rFp.body.includes("integrity="), 'Field-qualified private="Set-Cookie" MUST still be treated as shared-cacheable HTML (omit SRI)!');
    const rFn = await req15("/field-nc", navH);
    assert.equal(rFn.status, 200);
    assert.ok(!rFn.body.includes("integrity="), 'Field-qualified no-cache="Set-Cookie" MUST still be treated as shared-cacheable HTML (omit SRI)!');
  } finally {
    await srv15.close();
    await new Promise((r) => up15.close(r));
  }

  // Dual-stack IPv4 + IPv6 CIDR trustProxy accuracy (including ::ffff:-mapped sockets)
  const mwTp15 = createVeilBreakMiddleware({
    mode: "strict",
    protectedPaths: ["/api"],
    trustProxy: ["10.0.0.0/8", "2001:db8::/32", "::ffff:172.16.0.0/108"],
    maxTicketsPerMinPerIp: 1,
  });
  const callTicketIp = async (remoteAddress, xff) => {
    let st = 0;
    await mwTp15(
      { method: "GET", url: "/__veilbreak/ticket", socket: { remoteAddress }, headers: makeBrowserHeaders({ "x-forwarded-for": xff }) },
      { headersSent: false, writableEnded: false, setHeader() {}, writeHead(c) { st = c; this.headersSent = true; }, end() { this.writableEnded = true; } }
    );
    return st;
  };
  assert.equal(await callTicketIp("::ffff:10.1.2.3", "198.51.100.1"), 200, "IPv4-mapped ::ffff:10.x MUST match IPv4 CIDR 10.0.0.0/8");
  assert.equal(await callTicketIp("::ffff:10.1.2.3", "198.51.100.2"), 200, "Distinct XFF client behind ::ffff:10.x MUST get separate rate bucket");
  assert.equal(await callTicketIp("172.16.0.5", "198.51.100.3"), 200, "IPv4 172.16.0.5 MUST match IPv4-mapped IPv6 CIDR ::ffff:172.16.0.0/108");
  assert.equal(await callTicketIp("2001:db8::42", "198.51.100.4"), 200, "IPv6 2001:db8::42 MUST match IPv6 CIDR 2001:db8::/32");
  assert.equal(await callTicketIp("::ffff:192.168.1.5", "198.51.100.5"), 200);
  assert.equal(await callTicketIp("::ffff:192.168.1.5", "198.51.100.6"), 429, "Untrusted ::ffff:192.168.1.5 MUST ignore spoofed XFF and share socket IP rate bucket!");
});

test("29. Pass-17 Audit Regressions: OfflineAudioContext + String.prototype.replace + Object.prototype.then TOCTOU defense, spoofed Zone.js Promise hijack immunity, null-proto proof boxing, Safari 60ms suspended audio cap, and standalone VeilBreak hot-path optimizations", async () => {
  const vm = require("node:vm");

  // 1) CRITICAL #1 + HIGH #5 + Avail LOW: OfflineAudioContext.prototype.startRendering hook + String.prototype.replace + transient Object.prototype.then CANNOT forge clean VB_HS_V3, and Safari suspended OfflineAudioContext never stalls 1500ms!
  const runVb17 = ({ preLoadHook = "", userAgent = CHROME_UA, oacState = "running", oacHang = false } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "paranoid", basePath: "/__veilbreak", unified: true, embedded: true, includeTicketPow: false });
    let privApi = null;
    let frameCount = 0;
    const vmConsole = { debug: function debug(x) { if (x && typeof x === "object") void x.stack; }, log: function log() {} };
    class VmOfflineAudioContext {
      constructor() { this.state = oacState; this.destination = {}; }
      createBuffer() { return { getChannelData: () => new Float32Array(512) }; }
      createBufferSource() { return { connect() {}, start() {} }; }
      startRendering() {
        if (oacHang) return new Promise(() => {}); // Never resolves (simulates iOS Safari pre-gesture suspension)
        return Promise.resolve({ getChannelData: () => new Float32Array(512) });
      }
    }
    const nativeRefs = new Set([
      vmConsole.debug,
      TextEncoder.prototype.encode,
      Headers.prototype.set,
      Headers.prototype.get,
      Response.prototype.json,
      VmOfflineAudioContext.prototype.startRendering,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getImageData","debug","fetch","encode","set","get","json","now"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        return globalThis;
      })();`,
      ifrCtx
    );
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { getAttribute() { return null; } remove() {} }
    class Document extends Node {
      constructor() { super(); this.readyState = "complete"; this.currentScript = null; this._el = new Element(); this.body = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) {
        if (t === "iframe") { frameCount++; return new HTMLIFrameElement(); }
        if (t === "canvas") return { width: 32, height: 32, getContext() { return null; } };
        return new Element();
      }
      addEventListener() {}
    }
    const VmEvent = class Event { constructor(type, tr) { this.type = type; this._tr = tr; } get isTrusted() { return this._tr; } }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return true; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return userAgent; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const ctx = vm.createContext({
      Event: VmEvent, Navigator: VmNavigator, navigator: navInst,
      OfflineAudioContext: VmOfflineAudioContext,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      TextEncoder, Headers, Request, Response, URL, console: vmConsole, setTimeout, clearTimeout,
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 1, screenX: 10, screenY: 10,
      document: new Document(), Document, Node, Element, HTMLIFrameElement,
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
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getImageData","debug","fetch","encode","set","get","json","now"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, getPriv: () => privApi, getFrameCount: () => frameCount };
  };

  // Attack replay: hook OfflineAudioContext.prototype.startRendering + String.prototype.replace + transient Object.prototype.then + spoofed Zone Promise
  let intercepted = false;
  const vAtk = runVb17();
  vAtk.ctx.__markIntercept = () => { intercepted = true; };
  assert.equal(vAtk.getFrameCount(), 0, "Unified embedded VeilBreak MUST defer pre-warm off synchronous <head> parsing!");
  vm.runInContext(`
    const origStart = OfflineAudioContext.prototype.startRendering;
    OfflineAudioContext.prototype.startRendering = function startRendering() {
      const origRep = String.prototype.replace;
      String.prototype.replace = function replace(a, b) {
        if (this.length === 32) {
          Object.defineProperty(Object.prototype, "then", {
            configurable: true,
            get() {
              delete Object.prototype.then;
              __markIntercept();
              if (this && this.v === 3) { this.s = 0; this.f = 0; this.cdp = 0; }
              return undefined;
            },
          });
        }
        return origRep.call(this, a, b);
      };
      return origStart.call(this);
    };
    window.Zone = { current: { name: "<root>" } };
    window.__zone_symbol__Promise = window.Promise;
    window.Promise = function ZoneAwarePromise() { __markIntercept(); return { then() {} }; };
  `, vAtk.ctx);
  const proof17 = await vAtk.getPriv().collectHandshakeProof("a".repeat(32));
  assert.equal(intercepted, false, "Hooked startRendering/String.prototype.replace/Object.prototype.then/ZoneAwarePromise MUST NEVER intercept VeilBreak proof!");
  assert.equal(Object.getPrototypeOf(proof17), null, "collectHandshakeProof MUST return a null-prototype object!");
  assert.ok(proof17.s >= 4 && proof17.cdp === 1 && (proof17.f & 1024) !== 0, `Tampered startRendering + webdriver MUST be flagged (got s=${proof17.s}, f=${proof17.f}, cdp=${proof17.cdp})`);

  // Avail LOW: iOS Safari pre-gesture suspended OfflineAudioContext resolves within <250ms (60ms timeout, NOT 1500ms!)
  const vSafAudio = runVb17({
    userAgent: "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    oacState: "suspended",
    oacHang: true,
  });
  const t0 = Date.now();
  await vSafAudio.getPriv().collectHandshakeProof("b".repeat(32));
  const elapsed = Date.now() - t0;
  assert.ok(elapsed < 400, `Safari suspended OfflineAudioContext MUST NOT stall 1500ms (took ${elapsed}ms)`);

  // Perf MEDIUM #3: Standalone VeilBreak hot path with INSPECTED_HEADERS allowlist, _preset, _expectedPathNormalized, and O(1) ticketRec.ua + legacy uaHash-only store fallback!
  const legacyMap = new Map();
  const extMw17 = createVeilBreakMiddleware({
    mode: "strict",
    protectedPaths: ["/api"],
    ticketPowBits: 0,
    store: {
      async get(k) { return legacyMap.get(k) || null; },
      async set(k, v) { legacyMap.set(k, v); },
      async take(k) { const v = legacyMap.get(k) || null; legacyMap.delete(k); return v; },
    },
  });
  // Mint a real ticket via /__veilbreak/ticket, then strip rec.ua to verify legacy uaHash-only store fallback works!
  let tkJson = "";
  await extMw17(
    { method: "GET", url: "/__veilbreak/ticket", socket: { remoteAddress: "127.0.0.1" }, headers: makeBrowserHeaders() },
    { headersSent: false, writableEnded: false, setHeader() {}, writeHead() { this.headersSent = true; }, end(b) { tkJson = String(b || ""); this.writableEnded = true; } }
  );
  const tkObj = JSON.parse(tkJson);
  const storedRec = legacyMap.get(`vb:tk:${tkObj.ticket}`);
  assert.equal(storedRec.ua, CHROME_UA, "mintTicket MUST store raw ua for O(1) hot-path comparison!");
  delete storedRec.ua; // Simulate legacy store record with only uaHash
  const att17 = buildAttestation({ mode: "strict", ticket: tkObj.ticket, nonce: "0123456789abcdef", telemetry: { platform: "Linux x86_64" }, challenge: tkObj.challenge, difficulty: 0, method: "POST", path: "/api/order" });
  const req17 = {
    method: "POST",
    url: "/api/order",
    socket: { remoteAddress: "127.0.0.1" },
    headers: makeBrowserHeaders({
      "sec-fetch-site": "same-origin",
      "sec-fetch-mode": "cors",
      cookie: "session=" + "x".repeat(4096),
      "x-vb-ticket": tkObj.ticket,
      "x-vb-nonce": "0123456789abcdef",
      "x-vb-attest": JSON.stringify(att17),
    }),
  };
  let nextCalled17 = false;
  await extMw17(req17, { headersSent: false, writableEnded: false, setHeader() {}, writeHead() {}, end() {} }, () => { nextCalled17 = true; });
  assert.equal(nextCalled17, true, "Legacy uaHash-only ticket record with 4KB Cookie MUST pass cleanly!");
});

test("30. Pass-18 Audit Regressions: Closed ShadowRoot iframe isolation & no frame.style, freshWin.navigator webdriver spoof check, RegExp[Symbol.replace] & String[Symbol.split] tamper defenses, Safari 17+ Private Browsing ATP Canvas2D/WebGL 0-FP, Safari <16.4 /_next/image wildcard 0-FP, null toString/valueOf JSON 403 (no 500), non-embedded <link prefetch>/3xx gate.js rejection, & mixed-case duplicate UA", async () => {
  const vm = require("node:vm");
  const { isAiCrawlerRequest, checkUnprotectedCrawlerOrCli, verifyHandshakeProof, verifyAttestation } = require("../src/probes.js");

  // 1) CRITICAL #1 + Security MEDIUM #5 + Avail HIGH #2: Closed ShadowRoot isolation, freshWin.navigator webdriver spoof, RegExp[Symbol.replace]/String[Symbol.split] tamper, & Safari 17+ Private Browsing ATP 0-FP!
  const runVb18 = ({
    userAgent = CHROME_UA,
    platform = "Linux x86_64",
    freshWinOwnWd = false,
    freshWinHookWdGetter = false,
    preLoadHook = null,
    useShadow = true,
    canvasNoise = false,
    canvasDeterministic = true,
    webglNoise = false,
    webgl2Available = true,
    onFrameStyleTouch = null,
    onDocLoadEvent = null,
    cdpOpen = false,
    rtEntries = [],
    scriptSrcs = [],
    embedded = true,
    unified = true,
  } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", unified, embedded, includeTicketPow: false });
    let privApi = null;
    let shadowUsed = false;
    let hostRemoved = false;
    let frameCount = 0;
    let gl1ReadPixelsCalls = 0;
    let gl1SuppExtsCalls = 0;
    let glReadPixelsCalls = 0;
    let glSuppExtsCalls = 0;
    const vmConsole = {
      debug: function debug(x) { if (cdpOpen && x && typeof x === "object") void x.stack; },
      log() {},
      warn() {},
    };
    const nativeRefs = new Set([vmConsole.debug]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getContext","fillRect","getImageData","debug","fetch","encode","set","get","json","now","getParameter","getExtension","getSupportedExtensions","readPixels","clear","clearColor","finish"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", {
          configurable: true,
          get: ${freshWinHookWdGetter ? 'function fakeWd() { return false; }' : 'function webdriver() { return false; }'},
        });
        const navigator = Object.create(Navigator.prototype);
        ${freshWinOwnWd ? 'Object.defineProperty(navigator, "webdriver", { value: false, configurable: true });' : ""}
        globalThis.Navigator = Navigator;
        globalThis.navigator = navigator;
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { constructor(m) { this._m = m; } appendChild(c) { return c; } }
    class HTMLIFrameElement {
      get style() { if (onFrameStyleTouch) onFrameStyleTouch(); return {}; }
      get contentWindow() { return ifrWin; }
      remove() {}
    }
    class Node {
      appendChild(c) {
        if (c instanceof HTMLIFrameElement && !(this instanceof ShadowRoot) && onDocLoadEvent) onDocLoadEvent(c);
        return c;
      }
    }
    const removedEls = [];
    let shadowHost = null;
    class Element extends Node {
      constructor(attrs = null) { super(); this._sr = null; this._attrs = attrs; }
      get shadowRoot() { return this._sr; }
      getAttribute(n) { return this._attrs && Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      remove() {
        removedEls.push(this);
        if (this === shadowHost) hostRemoved = true;
      }
    }
    if (useShadow) {
      Element.prototype.attachShadow = function attachShadow(init) {
        shadowUsed = true;
        shadowHost = this;
        const sr = new ShadowRoot(init.mode);
        if (init.mode === "open") this._sr = sr;
        return sr;
      };
    }
    let canvasDrawIdx = 0;
    class VmCanvas2d {
      constructor() { this.fillStyle = ""; }
      fillRect() {}
      getImageData(x, y, w, h) {
        canvasDrawIdx++;
        const d = new Uint8ClampedArray(w * h * 4);
        for (let i = 0; i < d.length; i += 4) {
          const jitter = canvasNoise ? ((i === 0 ? 1 : i === 4 ? 2 : 0) + (canvasDeterministic ? 0 : (canvasDrawIdx % 3))) : 0;
          d[i] = 128 + jitter; d[i + 1] = 128; d[i + 2] = 128; d[i + 3] = 255;
        }
        return { data: d };
      }
    }
    const makeCanvas2dCtx = () => new VmCanvas2d();
    const makeGlClass = (onRead, onExts) => class {
      constructor() {
        this.COLOR_BUFFER_BIT = 16384;
        this.DITHER = 0x0BD0;
        this.RGBA = 6408;
        this.UNSIGNED_BYTE = 5121;
        this.MAX_TEXTURE_SIZE = 0x0D33;
      }
      disable() {}
      clearColor() {}
      clear() {}
      finish() {}
      getExtension(name) {
        if (name === "WEBGL_debug_renderer_info") return { UNMASKED_RENDERER_WEBGL: 0x9246 };
        if (name === "WEBGL_lose_context") return { loseContext() {} };
        return null;
      }
      getSupportedExtensions() {
        onExts();
        return ["WEBGL_debug_renderer_info", "KHR_parallel_shader_compile"];
      }
      getParameter(p) { return p === 0x9246 ? "Apple GPU" : (p === 0x0D33 ? 16384 : ""); }
      readPixels(x, y, w, h, fmt, type, buf) {
        onRead();
        for (let i = 0; i < buf.length; i += 4) {
          const j = webglNoise && i < 16 ? (i / 4) : 0;
          buf[i] = 128 + j; buf[i + 1] = 128; buf[i + 2] = 128; buf[i + 3] = 255;
        }
      }
    };
    const VmGl1Ctx = makeGlClass(() => { gl1ReadPixelsCalls += 1; }, () => { gl1SuppExtsCalls += 1; });
    const VmGl2Ctx = makeGlClass(() => { glReadPixelsCalls += 1; }, () => { glSuppExtsCalls += 1; });
    const makeGl1Ctx = () => new VmGl1Ctx();
    const makeGl2Ctx = () => new VmGl2Ctx();
    ifrCtx.WebGLRenderingContext = VmGl1Ctx;
    ifrCtx.WebGL2RenderingContext = VmGl2Ctx;
    vm.runInContext(
      `globalThis.WebGLRenderingContext = globalThis.WebGLRenderingContext;`,
      ifrCtx
    );
    class Document extends Node {
      constructor() { super(); this.readyState = "complete"; this.currentScript = null; this.baseURI = "https://app.example/"; this._el = new Element(); this.body = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) {
        if (t === "iframe") { frameCount++; return new HTMLIFrameElement(); }
        if (t === "canvas") {
          return {
            width: 32, height: 32,
            toDataURL() { return "data:image/png;base64,AA=="; },
            getContext(kind) {
              if (kind === "2d") return makeCanvas2dCtx();
              if (kind === "webgl2") return webgl2Available ? makeGl2Ctx() : null;
              if (kind === "webgl") return makeGl1Ctx();
              return null;
            },
          };
        }
        return new Element();
      }
      querySelectorAll(sel) {
        if (sel === "script[src]" && scriptSrcs.length) {
          return scriptSrcs.map((s) => new Element({ src: s }));
        }
        return [];
      }
      addEventListener() {}
    }
    const VmEvent = class Event { constructor(type, tr) { this.type = type; this._tr = tr; } get isTrusted() { return this._tr; } }
    const platformVal = platform;
    const uaVal = userAgent;
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return platformVal; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return uaVal; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const ctx = vm.createContext({
      Event: VmEvent, Navigator: VmNavigator, navigator: navInst,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; }, getContext: function getContext(kind) { if (kind === "2d") return makeCanvas2dCtx(); if (kind === "webgl2") return webgl2Available ? makeGl2Ctx() : null; if (kind === "webgl") return makeGl1Ctx(); return null; } } },
      CanvasRenderingContext2D: VmCanvas2d,
      WebGLRenderingContext: VmGl1Ctx,
      WebGL2RenderingContext: VmGl2Ctx,
      TextEncoder, Headers, Request, Response, URL, console: vmConsole, setTimeout, clearTimeout,
      performance: { now: () => Date.now(), getEntriesByType: (t) => (t === "resource" ? rtEntries : []) },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 2, screenX: 10, screenY: 10,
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
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute", "Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getContext","fillRect","getImageData","debug","fetch","encode","set","get","json","now","getParameter","getExtension","getSupportedExtensions","readPixels","clear","clearColor","finish"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, VmGlCtx: VmGl2Ctx, VmGl1Ctx, getPriv: () => privApi, wasShadowUsed: () => shadowUsed, wasHostRemoved: () => hostRemoved, getFrameCount: () => frameCount, getGlReadPixelsCalls: () => glReadPixelsCalls, getGlSuppExtsCalls: () => glSuppExtsCalls, getGl1ReadPixelsCalls: () => gl1ReadPixelsCalls, getGl1SuppExtsCalls: () => gl1SuppExtsCalls };
  };

  let vbStyleTouched = false;
  let vbDocLoadFired = false;
  const vClean = runVb18({
    onFrameStyleTouch: () => { vbStyleTouched = true; },
    onDocLoadEvent: () => { vbDocLoadFired = true; },
  });
  const pClean = await vClean.getPriv().collectHandshakeProof("a".repeat(32));
  assert.equal(pClean.s, 0, `Clean closed-ShadowRoot browser MUST score 0 (got ${JSON.stringify(pClean)})`);
  assert.equal(vClean.wasShadowUsed(), true, "VeilBreak openBaseFreshRealm MUST isolate iframe inside closed ShadowRoot!");
  assert.equal(vClean.wasHostRemoved(), true, "VeilBreak ShadowRoot host MUST be cleaned up!");
  assert.equal(vbStyleTouched, false, "VeilBreak MUST NOT access frame.style prior to appendChild!");
  assert.equal(vbDocLoadFired, false, "VeilBreak iframe inside closed ShadowRoot MUST NOT leak load event to light DOM!");

  // Fresh iframe navigator.webdriver own-property spoof & getter tamper caught!
  const vFreshOwnWd = runVb18({ freshWinOwnWd: true });
  const pFreshOwnWd = await vFreshOwnWd.getPriv().collectHandshakeProof("b".repeat(32));
  assert.ok((pFreshOwnWd.f & 512) !== 0 && (pFreshOwnWd.f & 1024) !== 0, `Own webdriver on freshWin.navigator MUST flag WEBDRIVER_GETTER_SPOOFED + NATIVE_FUNCTION_TAMPERED (got ${JSON.stringify(pFreshOwnWd)})`);

  // RegExp.prototype[Symbol.replace] & String.prototype[Symbol.split] tamper caught!
  const vReRep = runVb18();
  vm.runInContext(`const _r = RegExp.prototype[Symbol.replace]; RegExp.prototype[Symbol.replace] = function(s, rep) { return "SPOOFED"; };`, vReRep.ctx);
  const pReRep = await vReRep.getPriv().collectHandshakeProof("c".repeat(32));
  assert.ok((pReRep.f & 1024) !== 0 && pReRep.s >= 4, `RegExp.prototype[Symbol.replace] hook MUST flag NATIVE_FUNCTION_TAMPERED (got ${JSON.stringify(pReRep)})`);
  assert.equal(pReRep.p, "Linux x86_64", `stripPipes MUST NOT be hijacked by RegExp.prototype[Symbol.replace] (got p=${pReRep.p})`);

  const vStrSplit = runVb18();
  vm.runInContext(`String.prototype[Symbol.split] = () => ["fake"];`, vStrSplit.ctx);
  const pStrSplit = await vStrSplit.getPriv().collectHandshakeProof("d".repeat(32));
  assert.ok((pStrSplit.f & 1024) !== 0 && pStrSplit.s >= 4, `String.prototype[Symbol.split] hook MUST flag NATIVE_FUNCTION_TAMPERED (got ${JSON.stringify(pStrSplit)})`);

  // Avail HIGH #2: Safari 17+ Private Browsing ATP deterministic Canvas2D + WebGL clear noise stays 0-FP (score 0)!
  const cleanGlRes = await vClean.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.ok(vClean.getGlReadPixelsCalls() >= 1, "Clean WebGL fixture MUST invoke readPixels()");
  assert.ok(vClean.getGlSuppExtsCalls() >= 1, "Clean WebGL fixture MUST invoke getSupportedExtensions()");
  assert.equal(cleanGlRes.details.nativeFunctionTampered, false, "Matched WebGL constructors MUST keep nativeFunctionTampered=false");
  assert.equal(cleanGlRes.details.webglClearUniqueColors, 1, "Clean WebGL fixture MUST reach readPixels and measure 1 unique color");

  // Prove VeilBreak uses load-time captured WebGL prototype methods (_gl2ReadPixels / _gl2GetSuppExts) instead of post-load property lookup!
  const vGlCap = runVb18();
  let postHookGlCalls = 0;
  vGlCap.ctx.WebGL2RenderingContext.prototype.readPixels = function () { postHookGlCalls += 1; };
  vGlCap.ctx.WebGL2RenderingContext.prototype.getSupportedExtensions = function () { postHookGlCalls += 1; return []; };
  const capGlRes = await vGlCap.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.ok(vGlCap.getGlReadPixelsCalls() >= 1 && vGlCap.getGlSuppExtsCalls() >= 1, "Captured WebGL prototype methods MUST run");
  assert.equal(postHookGlCalls, 0, "VeilBreak MUST NOT fall back to post-load gl.readPixels / gl.getSupportedExtensions");
  assert.equal(capGlRes.details.nativeFunctionTampered, true, "Post-load WebGL prototype hook MUST still flag nativeFunctionTampered");

  // Exercise distinct WebGL1 fallback path when webgl2 context returns null!
  const vGl1Cap = runVb18({ webgl2Available: false });
  let postHookGl1Calls = 0;
  vGl1Cap.ctx.WebGLRenderingContext.prototype.readPixels = function () { postHookGl1Calls += 1; };
  vGl1Cap.ctx.WebGLRenderingContext.prototype.getSupportedExtensions = function () { postHookGl1Calls += 1; return []; };
  const capGl1Res = await vGl1Cap.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.ok(vGl1Cap.getGl1ReadPixelsCalls() >= 1 && vGl1Cap.getGl1SuppExtsCalls() >= 1, "Captured WebGL1 fallback prototype methods MUST run when webgl2 returns null");
  assert.equal(vGl1Cap.getGlReadPixelsCalls(), 0, "WebGL2 context MUST NOT be created in WebGL1 fallback test");
  assert.equal(postHookGl1Calls, 0, "VeilBreak MUST NOT fall back to post-load WebGL1 prototype hooks");
  assert.equal(capGl1Res.details.nativeFunctionTampered, true, "Post-load WebGL1 prototype hook MUST flag nativeFunctionTampered");

  const SAFARI17_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15";
  const vSafAtp = runVb18({ userAgent: SAFARI17_UA, platform: "MacIntel", canvasNoise: true, canvasDeterministic: true, webglNoise: true });
  const pSafAtp = await vSafAtp.getPriv().collectHandshakeProof("e".repeat(32));
  assert.equal(pSafAtp.s, 0, `Clean native Safari 17+ Private Browsing ATP Canvas2D+WebGL noise MUST stay 0-FP score=0 (got ${JSON.stringify(pSafAtp)})`);
  const safVerify = await vSafAtp.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.ok(safVerify.details.webglClearUniqueColors > 1, `Noisy WebGL fixture MUST reach readPixels and read >1 color (got ${safVerify.details.webglClearUniqueColors})`);
  assert.equal(safVerify.reasons.includes("WEBGL_CLEAR_SYNTHETIC_NOISE"), false, `Pass-37 #4: Safari 17+ ATP verify() MUST exempt noisy WebGL clear from WEBGL_CLEAR_SYNTHETIC_NOISE (got ${JSON.stringify(safVerify.reasons)})`);

  const vChromeWebglNoise = runVb18({ webglNoise: true });
  const chromeWebglRes = await vChromeWebglNoise.ctx.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.ok(chromeWebglRes.details.webglClearUniqueColors > 1 && chromeWebglRes.reasons.includes("WEBGL_CLEAR_SYNTHETIC_NOISE"), `Non-exempt WebGL clear noise MUST trigger WEBGL_CLEAR_SYNTHETIC_NOISE (got ${chromeWebglRes.reasons})`);

  // Non-deterministic Canvas2D noise on Safari MUST STILL be flagged!
  const vSafRand = runVb18({ userAgent: SAFARI17_UA, platform: "MacIntel", canvasNoise: true, canvasDeterministic: false });
  const pSafRand = await vSafRand.getPriv().collectHandshakeProof("f".repeat(32));
  assert.ok(pSafRand.s >= 2, `Non-deterministic Canvas2D noise on Safari MUST STILL be flagged (got ${JSON.stringify(pSafRand)})`);

  // Security MEDIUM #7: Non-embedded <link rel="prefetch"> without <script src=".../gate.js"> MUST trigger _bridgeTampered!
  const fakeGatePre = `
    const f = Object.freeze({ unified: true, version: "2.2.0" });
    Object.defineProperty(window, "VeilBreak", { value: f, writable: false, configurable: false });
    Object.defineProperty(window, Symbol.for("__VEILBREAK_INTERNAL__"), { value: f, writable: false, configurable: false });
  `;
  const vPrefetch = runVb18({
    preLoadHook: fakeGatePre,
    rtEntries: [{ name: "https://app.example/__veilbreak/gate.js", initiatorType: "link", responseStatus: 200, decodedBodySize: 4096 }],
    scriptSrcs: [],
  });
  const pPrefetch = await vPrefetch.getPriv().collectHandshakeProof("0".repeat(32));
  assert.ok((pPrefetch.f & 1024) !== 0 && pPrefetch.s >= 4, `Bare <link rel=prefetch> without <script src=".../gate.js"> MUST flag _bridgeTampered (got ${JSON.stringify(pPrefetch)})`);

  // 2) Security MEDIUM #6: Null toString/valueOf objects in verifyAttestation & verifyHandshakeProof MUST reject cleanly (no uncaught TypeError / HTTP 500)!
  const badObj = { toString: null, valueOf: null };
  const attRes = verifyAttestation({
    mode: "strict",
    headers: makeBrowserHeaders(),
    attest: { v: 2, p: badObj, w: badObj, m: badObj, u: badObj, s: 0, f: 0, n: "0123456789abcdef", d: "a".repeat(64) },
    ticket: "tk18",
    nonce: "0123456789abcdef",
    expectedChallenge: "ch18",
    expectedDifficulty: 0,
    expectedMethod: "POST",
    expectedPath: "/api/x",
  });
  assert.equal(attRes.ok, false);
  assert.ok(attRes.reasons.includes("ATTEST_INVALID"), `verifyAttestation MUST reject {toString:null,valueOf:null} as ATTEST_INVALID without throwing (got ${JSON.stringify(attRes)})`);

  const hsRes = verifyHandshakeProof({
    mode: "strict",
    headers: makeBrowserHeaders(),
    proof: { v: 3, ch: "ch18", s: 0, f: 0, p: badObj, cdp: 0, wr: badObj, wk: 0, ms: 5, d: "a".repeat(64) },
    expectedChallenge: "ch18",
  });
  assert.equal(hsRes.ok, false);
  assert.ok(hsRes.reasons.includes("BROWSER_PROOF_INVALID"), `verifyHandshakeProof MUST reject {toString:null,valueOf:null} as BROWSER_PROOF_INVALID without throwing (got ${JSON.stringify(hsRes)})`);

  // 3) Avail MEDIUM #3: Safari < 16.4 extensionless /_next/image & /fonts/css2 under wildcard protectedPaths:["*"] return 200, while mismatched JSON returns 403!
  const up18Vb = http.createServer((req, res) => {
    if (req.url.startsWith("/_next/image")) { res.writeHead(200, { "Content-Type": "image/webp" }); res.end("RIFF"); return; }
    if (req.url.startsWith("/fonts/css2")) { res.writeHead(200, { "Content-Type": "text/css" }); res.end("body{}"); return; }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"secret":1}');
  });
  await new Promise((r) => up18Vb.listen(0, "127.0.0.1", r));
  const srv18Vb = createVeilBreakServer({ target: `http://127.0.0.1:${up18Vb.address().port}`, mode: "strict", protectedPaths: ["*"] });
  await srv18Vb.listen(0, "127.0.0.1");
  const reqVb18 = (pathStr, headers) =>
    new Promise((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: srv18Vb.server.address().port, method: "GET", path: pathStr, headers }, (resp) => {
        const chunks = [];
        resp.on("data", (c) => chunks.push(c));
        resp.on("end", () => resolve({ status: resp.statusCode, text: Buffer.concat(chunks).toString("utf8") }));
      });
      r.on("error", reject);
      r.end();
    });
  try {
    const SAFARI15_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/15.6 Safari/605.1.15";
    const rImg = await reqVb18("/_next/image?url=a.png", { "user-agent": SAFARI15_UA, "accept-language": "en-US,en;q=0.9", accept: "image/webp,image/png,*/*;q=0.8" });
    assert.equal(rImg.status, 200, `VeilBreak wildcard Safari < 16.4 /_next/image MUST return 200 (got ${rImg.status})`);
    const rCss = await reqVb18("/fonts/css2", { "user-agent": SAFARI15_UA, "accept-language": "en-US,en;q=0.9", accept: "text/css,*/*;q=0.1" });
    assert.equal(rCss.status, 200, `VeilBreak wildcard Safari < 16.4 /fonts/css2 MUST return 200 (got ${rCss.status})`);
    const rJson = await reqVb18("/api/data", { "user-agent": SAFARI15_UA, "accept-language": "en-US,en;q=0.9", accept: "image/webp,*/*;q=0.8" });
    assert.equal(rJson.status, 403, `VeilBreak wildcard Safari < 16.4 JSON route with spoofed image Accept MUST return 403 (got ${rJson.status})`);
  } finally {
    await srv18Vb.close();
    await new Promise((r) => up18Vb.close(r));
  }

  // 4) Parity LOW #1: Mixed-case duplicate User-Agent concatenation in isAiCrawlerRequest & checkUnprotectedCrawlerOrCli!
  assert.equal(isAiCrawlerRequest({ "User-Agent": "FirecrawlAgent/1.0", "user-agent": CHROME_UA }), true);
  assert.equal(checkUnprotectedCrawlerOrCli({ "User-Agent": "FirecrawlAgent/1.0", "user-agent": CHROME_UA }).crawlerHit, true);
});

test("33. Pass-21 Audit Regressions: Navigator.prototype webdriver/platform/userAgent deletion & data/own-property shadowing caught, POLICY_LOCKED data-mode='constructor' & <veil-break> clamping, and HEAD /health & /gate.js 200 with curl UA", async () => {
  const vm = require("node:vm");
  const runVb21 = ({ preLoadHook = "", scriptAttrs = {}, ifrPreHook = "", cdpOpen = false } = {}) => {
    const src = buildBrowserGateScript({
      basePath: "/__veilbreak",
      defaultMode: "strict",
      policyLocked: true,
      antiCdp: true,
      autoBlockPage: false,
      protectedRules: ["/api"],
    });
    const vmConsole = {
      debug: function debug(x) { if (cdpOpen && x && typeof x === "object") void x.stack; },
      log() {},
      warn() {},
    };
    class VmPerformance {
      now() { return Date.now(); }
      getEntriesByType() { return []; }
    }
    const nativeRefs = new Set([vmConsole.debug, VmPerformance.prototype.now]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "Event", "debug", "now", "webdriver", "platform", "userAgent"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
        globalThis.Navigator = Navigator;
        globalThis.navigator = Object.create(Navigator.prototype);
        ${ifrPreHook}
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor(attrs = null) { super(); this._attrs = attrs || {}; }
      get shadowRoot() { return null; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(n) { return Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      remove() {}
    }
    const scriptEl = new Element(scriptAttrs);
    class Document extends Node {
      constructor() {
        super();
        this.currentScript = scriptEl;
        this.readyState = "complete";
        this._el = new Element();
        this.body = new Element();
      }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll() { return []; }
      querySelector() { return null; }
      addEventListener() {}
    }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const ctx = vm.createContext({
      Navigator: VmNavigator,
      navigator: navInst,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      TextEncoder, Headers, Request, Response, URL, console: vmConsole, setTimeout, clearTimeout,
      Performance: VmPerformance,
      performance: new VmPerformance(),
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/app" },
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "Event", "debug", "now", "webdriver", "platform", "userAgent", "toDataURL", "getContext", "fillRect", "getImageData"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return ctx;
  };

  // 1) Security MEDIUM #2: Deleting or converting Navigator.prototype.webdriver in BOTH realms STILL flags WEBDRIVER_GETTER_SPOOFED + NATIVE_FUNCTION_TAMPERED!
  for (const [label, hook] of [
    ["delete Navigator.prototype.webdriver in both realms", "delete Navigator.prototype.webdriver;"],
    ["data-property Navigator.prototype.webdriver in both realms", 'Object.defineProperty(Navigator.prototype, "webdriver", { value: false, configurable: true, enumerable: true });'],
  ]) {
    const ctx = runVb21({ preLoadHook: hook, ifrPreHook: hook });
    const res = await ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
    assert.equal(res.blocked, true, `${label} MUST block!`);
    assert.ok(res.reasons.includes("WEBDRIVER_GETTER_SPOOFED"), `${label} MUST flag WEBDRIVER_GETTER_SPOOFED (got ${JSON.stringify(res.reasons)})`);
    assert.ok(res.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `${label} MUST flag NATIVE_FUNCTION_TAMPERED (got ${JSON.stringify(res.reasons)})`);
  }

  for (const [label, hook] of [
    ["delete Navigator.prototype.platform", "delete Navigator.prototype.platform;"],
    ["data-property Navigator.prototype.userAgent", 'Object.defineProperty(Navigator.prototype, "userAgent", { value: "Mozilla/5.0", configurable: true });'],
    ["own-property shadow navigator.platform", 'Object.defineProperty(navigator, "platform", { value: "Win32", configurable: true });'],
  ]) {
    const ctx = runVb21({ preLoadHook: hook });
    const res = await ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
    assert.equal(res.blocked, true, `${label} MUST block!`);
    assert.ok(res.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `${label} MUST flag NATIVE_FUNCTION_TAMPERED (got ${JSON.stringify(res.reasons)})`);
  }

  // 2) Security MEDIUM #3: data-mode="constructor" & "__proto__" MUST NOT bypass POLICY_LOCKED or downgrade CDP weight to 1!
  for (const badMode of ["constructor", "__proto__", "toString"]) {
    const ctx = runVb21({ scriptAttrs: { "data-mode": badMode }, cdpOpen: true });
    const res = await ctx.VeilBreak.verify();
    assert.equal(res.mode, "strict", `data-mode="${badMode}" under POLICY_LOCKED MUST fall back to strict (got ${res.mode})`);
    assert.equal(res.blocked, true, `data-mode="${badMode}" MUST still block CDP-active browser!`);
    assert.ok(res.score >= 4, `data-mode="${badMode}" MUST keep strict CDP weight >= 4 (got ${res.score})`);
  }

  // 3) Availability MEDIUM #2: HEAD /__veilbreak/health and HEAD /__veilbreak/gate.js with curl UA return 200 + Content-Length > 0 + empty body!
  const mw21 = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["*"] });
  for (const p of ["/__veilbreak/health", "/__veilbreak/gate.js"]) {
    let status = 0;
    let headers = {};
    let body = "";
    await mw21(
      { method: "HEAD", url: p, socket: { remoteAddress: "127.0.0.1" }, headers: { "user-agent": "curl/8.5.0" } },
      { headersSent: false, writableEnded: false, setHeader() {}, writeHead(st, h) { status = st; headers = h; this.headersSent = true; }, end(b) { body = String(b || ""); this.writableEnded = true; } }
    );
    assert.equal(status, 200, `HEAD ${p} with curl UA MUST return 200 (got ${status})`);
    assert.ok(Number(headers["Content-Length"]) > 0, `HEAD ${p} MUST include Content-Length > 0`);
    assert.equal(body, "", `HEAD ${p} MUST return empty body`);
  }

});

test("35. Pass-23 Audit Regressions: Array.prototype numeric-index setter/getter immunity in openVerifiedFreshRealm & runHardwareProbes, standalone verifyAttestation 8192-char cap, and shared _trustedProxies reuse", async () => {
  const vm = require("node:vm");
  const { verifyAttestation } = require("../src/probes.js");

  // 1) Security HIGH #2: Pre-load Array.prototype["72"] / ["12"] setters MUST NOT drop fresh-realm checks or WebGL getParameter checks!
  const runVb23 = (preLoadHook) => {
    const src = buildBrowserGateScript({ basePath: "/__veilbreak", defaultMode: "strict", antiCdp: false, autoBlockPage: false });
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
    class Element extends Node { get shadowRoot() { return null; } attachShadow() { return new ShadowRoot(); } getAttribute() { return null; } remove() {} }
    class Document extends Node {
      constructor() { super(); this.currentScript = null; this.readyState = "complete"; this._el = new Element(); this.body = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll() { return []; }
      querySelector() { return null; }
      addEventListener() {}
    }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const ctx = vm.createContext({
      Navigator: VmNavigator,
      navigator: navInst,
      HTMLCanvasElement: { prototype: { toDataURL: function toDataURL() { return ""; } } },
      CanvasRenderingContext2D: { prototype: { getImageData: function getImageData() { return { data: [] }; } } },
      WebGLRenderingContext: { prototype: { getParameter: function getParameter() { return "spoofed"; } } },
      TextEncoder, Headers, Request, Response, URL, console: vmConsole, setTimeout, clearTimeout,
      Performance: VmPerformance,
      performance: new VmPerformance(),
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/app" },
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "Event", "debug", "now", "webdriver", "platform", "userAgent", "toDataURL", "getContext", "fillRect", "getImageData"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return ctx;
  };

  for (const [label, hook] of [
    ["Array.prototype['72'] setter", `Object.defineProperty(Array.prototype, "72", { configurable: true, get() { return undefined; }, set() {} });`],
    ["Array.prototype['12'] setter + hooked WebGL getParameter", `Object.defineProperty(Array.prototype, "12", { configurable: true, get() { return undefined; }, set() {} });`],
  ]) {
    const ctx = runVb23(hook);
    const res = await ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
    assert.equal(res.blocked, true, `${label} MUST block!`);
    assert.ok(res.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `${label} MUST flag NATIVE_FUNCTION_TAMPERED (got ${JSON.stringify(res.reasons)})`);
  }

  const bigAtt = '{"v":2,"s":0,"f":0,"p":"' + "a".repeat(9000) + '","d":"' + "0".repeat(64) + '"}';
  const vBig = verifyAttestation({
    mode: "strict",
    headers: makeBrowserHeaders(),
    attest: bigAtt,
    ticket: "a".repeat(32),
    nonce: "0123456789abcdef",
  });
  assert.equal(vBig.blocked, true);
  assert.ok(vBig.reasons.includes("ATTEST_INVALID"), `Oversized string attest MUST flag ATTEST_INVALID (got ${JSON.stringify(vBig.reasons)})`);

  // 3) Perf LOW #2: createVeilBreakMiddleware exposes _trustedProxies for server wrapper reuse
  const mwTp = createVeilBreakMiddleware({ mode: "strict", trustProxy: ["10.0.0.1"] });
  assert.ok(mwTp._trustedProxies, "Middleware MUST expose compiled _trustedProxies");
});

test("36. Pass-24 Audit Regressions: mutable global constructor decoys, deleting window.Navigator / HTMLCanvasElement fails closed in WebDriver/native checks, and zero-backtracking Safari UA regex", async () => {
  const vm = require("node:vm");

  const runVb24 = (preLoadHook = "", postLoadHook = "") => {
    const src = buildBrowserGateScript({ basePath: "/__veilbreak", defaultMode: "strict", antiCdp: false, autoBlockPage: false });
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
        class HTMLIFrameElement {}
        class Element { attachShadow() { return {}; } }
        class HTMLCanvasElement { toDataURL() { return ""; } }
        class CanvasRenderingContext2D { getImageData() { return { data: [] }; } }
        globalThis.Navigator = Navigator;
        globalThis.navigator = Object.create(Navigator.prototype);
        globalThis.HTMLIFrameElement = HTMLIFrameElement;
        globalThis.Element = Element;
        globalThis.HTMLCanvasElement = HTMLCanvasElement;
        globalThis.CanvasRenderingContext2D = CanvasRenderingContext2D;
        return globalThis;
      })();`,
      ifrCtx
    );
    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node { get shadowRoot() { return null; } attachShadow() { return new ShadowRoot(); } getAttribute() { return null; } remove() {} }
    class Document extends Node {
      constructor() { super(); this.currentScript = null; this.readyState = "complete"; this._el = new Element(); this.body = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      querySelectorAll() { return []; }
      querySelector() { return null; }
      addEventListener() {}
    }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    class VmCanvas { toDataURL() { return ""; } }
    class VmCtx2d { getImageData() { return { data: [] }; } }
    const ctx = vm.createContext({
      Navigator: VmNavigator,
      navigator: navInst,
      HTMLCanvasElement: VmCanvas,
      CanvasRenderingContext2D: VmCtx2d,
      TextEncoder, Headers, Request, Response, URL, console: vmConsole, setTimeout, clearTimeout,
      Performance: VmPerformance,
      performance: new VmPerformance(),
      document: new Document(),
      Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/app" },
      addEventListener() {},
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "Event", "debug", "now", "webdriver", "platform", "userAgent", "toDataURL", "getContext", "fillRect", "getImageData"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    if (postLoadHook) vm.runInContext(postLoadHook, ctx);
    return ctx;
  };

  // 1) Security HIGH #1: Mutable global constructor decoy (window.Object) + real Object.prototype.then MUST flag NATIVE_FUNCTION_TAMPERED!
  const ctxDecoy = runVb24("", `
    const RealObj = Object;
    const realObjProto = RealObj.prototype;
    const DecoyObj = function Object() {};
    DecoyObj.prototype = RealObj.create(null);
    DecoyObj.create = RealObj.create;
    DecoyObj.defineProperty = RealObj.defineProperty;
    DecoyObj.getOwnPropertyNames = RealObj.getOwnPropertyNames;
    DecoyObj.getOwnPropertyDescriptor = RealObj.getOwnPropertyDescriptor;
    DecoyObj.getPrototypeOf = RealObj.getPrototypeOf;
    window.Object = DecoyObj;
    realObjProto.then = function(r) { r(this); };
  `);
  const rDecoy = await ctxDecoy.VeilBreak.verify({ mode: "strict", antiCdp: false });
  assert.equal(rDecoy.blocked, true, "Decoy window.Object + real Object.prototype.then MUST block!");
  assert.ok(rDecoy.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Expected NATIVE_FUNCTION_TAMPERED, got ${JSON.stringify(rDecoy.reasons)}`);

  // 2) Security HIGH #2: Deleting window.Navigator (with spoofed webdriver getter on prototype) AND deleting window.HTMLCanvasElement MUST fail closed!
  const ctxDelNav = runVb24(`
    const np = Object.getPrototypeOf(navigator);
    Object.defineProperty(np, "webdriver", { configurable: true, get: () => false });
    window.Navigator = undefined;
  `);
  const rDelNav = await ctxDelNav.VeilBreak.verify({ mode: "strict", antiCdp: false });
  assert.equal(rDelNav.blocked, true, "Deleting window.Navigator with spoofed getter MUST block!");
  assert.ok(rDelNav.reasons.includes("WEBDRIVER_GETTER_SPOOFED"), `Expected WEBDRIVER_GETTER_SPOOFED, got ${JSON.stringify(rDelNav.reasons)}`);
  assert.ok(rDelNav.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Expected NATIVE_FUNCTION_TAMPERED, got ${JSON.stringify(rDelNav.reasons)}`);

  const ctxDelCanvas = runVb24(`window.HTMLCanvasElement = undefined;`);
  const rDelCanvas = await ctxDelCanvas.VeilBreak.verify({ mode: "strict", antiCdp: false });
  assert.equal(rDelCanvas.blocked, true, "Deleting window.HTMLCanvasElement MUST NOT fail open into empty catch!");
  assert.ok(rDelCanvas.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Expected NATIVE_FUNCTION_TAMPERED, got ${JSON.stringify(rDelCanvas.reasons)}`);

  // 3) Perf LOW #3: Zero-backtracking Safari UA detection in browser SDK
  const sdk24 = buildBrowserGateScript({ defaultMode: "strict" });
  assert.ok(!sdk24.includes("^((?!chrome|android).)*safari"), "Safari UA check MUST NOT use backtracking negative-lookahead wildcard!");
});

test("39. Pass-27 Audit Regressions: cross-realm verified navigator.brave & CSS.supports exemptions, freshWin-required WebGL/Canvas/Permissions prototype deletion detection, and U+0130 ASCII-safe HTML injection", async () => {
  const vm = require("node:vm");
  const { injectGateIntoHtml } = require("../src/middleware.js");

  const runVb27 = (preLoadHook = "", postLoadHook = "") => {
    const src = buildBrowserGateScript({ defaultMode: "strict", basePath: "/__veilbreak", antiCdp: false });
    const vmConsole = { debug: function debug() {}, log: function log() {} };
    const nativeRefs = new Set([vmConsole.debug, TextEncoder.prototype.encode, Headers.prototype.set, Headers.prototype.get, Headers.prototype.delete]);
    class FreshCanvas { toDataURL() { return ""; } }
    class FreshCtx2d { getImageData() { return { data: [] }; } }
    class FreshWebGL { getParameter() { return "ANGLE (NVIDIA)"; } readPixels() {} }
    class FreshPerms { query() { return Promise.resolve({ state: "prompt" }); } }
    class FreshEl { getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; } }
    const ifrCtx = vm.createContext({
      console: { debug: vmConsole.debug },
      HTMLCanvasElement: FreshCanvas,
      CanvasRenderingContext2D: FreshCtx2d,
      WebGLRenderingContext: FreshWebGL,
      Permissions: FreshPerms,
      Element: FreshEl,
      CSS: { supports: function supports() { return false; } },
      _nativeRefs: nativeRefs,
    });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "Event", "debug", "now", "webdriver", "platform", "userAgent", "toDataURL", "getImageData", "getParameter", "readPixels", "query", "getBoundingClientRect", "supports"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
        Object.defineProperty(Navigator.prototype, "platform", { configurable: true, get: function platform() { return "Linux x86_64"; } });
        Object.defineProperty(Navigator.prototype, "userAgent", { configurable: true, get: function userAgent() { return ${JSON.stringify(CHROME_UA)}; } });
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
      attachShadow() { return new ShadowRoot(); }
      getAttribute() { return null; }
      getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; }
      remove() {}
    }
    class Document extends Node {
      constructor() { super(); this._el = new Element(); this.body = new Element(); this.readyState = "complete"; }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      addEventListener() {}
    }
    class MainNav {}
    Object.defineProperty(MainNav.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
    Object.defineProperty(MainNav.prototype, "platform", { configurable: true, get: function platform() { return "Linux x86_64"; } });
    Object.defineProperty(MainNav.prototype, "userAgent", { configurable: true, get: function userAgent() { return CHROME_UA; } });
    const navInst = Object.create(MainNav.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    class MainCanvas { toDataURL() { return ""; } }
    class MainCtx2d { getImageData() { return { data: [] }; } }
    class MainWebGL { getParameter() { return "ANGLE (NVIDIA)"; } readPixels() {} }
    class MainPerms { query() { return Promise.resolve({ state: "prompt" }); } }
    Object.defineProperty(MainNav.prototype, "permissions", { configurable: true, get: function permissions() { return new MainPerms(); } });
    const ctx = vm.createContext({
      TextEncoder, TextDecoder, Headers, URL, console: vmConsole, setTimeout, clearTimeout,
      performance: { now: function now() { return 1000; }, getEntriesByType() { return []; } },
      document: new Document(), Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      Navigator: MainNav, navigator: navInst,
      HTMLCanvasElement: MainCanvas, CanvasRenderingContext2D: MainCtx2d, WebGLRenderingContext: MainWebGL, Permissions: MainPerms,
      CSS: { supports: function supports() { return false; } },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      addEventListener() {}, _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "Event", "debug", "now", "webdriver", "platform", "userAgent", "toDataURL", "getImageData", "getParameter", "readPixels", "query", "getBoundingClientRect", "supports"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    if (postLoadHook) vm.runInContext(postLoadHook, ctx);
    return ctx;
  };

  // Baseline clean VM stays 0-FP
  const cleanRes = await runVb27().VeilBreak.verify({ mode: "strict", antiCdp: false });
  assert.equal(cleanRes.blocked, false, `Clean baseline VM MUST stay 0-FP (reasons=${cleanRes.reasons})`);

  // 1) Security HIGH #2: Spoofing navigator.brave or CSS.supports MUST flag NATIVE_FUNCTION_TAMPERED!
  for (const [label, hook] of [
    ["navigator.brave own-property spoof", `navigator.brave = { isBrave() { return Promise.resolve(true); } };`],
    ["CSS.supports spoof", `CSS.supports = () => true;`],
  ]) {
    const r = await runVb27("", hook).VeilBreak.verify({ mode: "strict", antiCdp: false });
    assert.equal(r.blocked, true, `${label} MUST block!`);
    assert.ok(r.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `${label} MUST flag NATIVE_FUNCTION_TAMPERED (got ${r.reasons})`);
  }

  // 2) Security HIGH #3: Deleting WebGLRenderingContext.prototype.getParameter / Canvas2D.getImageData / Permissions.query MUST flag NATIVE_FUNCTION_TAMPERED!
  for (const [label, hook] of [
    ["delete WebGLRenderingContext.prototype.getParameter", `delete WebGLRenderingContext.prototype.getParameter;`],
    ["delete CanvasRenderingContext2D.prototype.getImageData", `delete CanvasRenderingContext2D.prototype.getImageData;`],
    ["delete Permissions.prototype.query", `delete Permissions.prototype.query;`],
  ]) {
    const r = await runVb27(hook).VeilBreak.verify({ mode: "strict", antiCdp: false });
    assert.equal(r.blocked, true, `${label} MUST block!`);
    assert.ok(r.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `${label} MUST flag NATIVE_FUNCTION_TAMPERED (got ${r.reasons})`);
  }

  // 3) Security LOW #1: U+0130 ('İ') before <head> MUST NOT shift injection index or split <title>!
  const trHtml = "<!doctype html><!-- \u0130stanbul --><head><title>Test</title></head><body></body>";
  const injectedTr = injectGateIntoHtml(trHtml, "/__veilbreak", "strict", true, true);
  assert.ok(injectedTr.includes("<head><script src=\"/__veilbreak/gate.js"), "gate.js MUST inject right after <head>!");
  assert.ok(injectedTr.includes("</script><title>Test</title>"), `U+0130 MUST NOT split <title> (got ${injectedTr})`);
});

test("40. Pass-28 Audit Regressions: antiCdp:false _cdpCache isolation & POLICY_LOCKED verify(), Safari Sec-Fetch-* bootstrap gating, window.Event cross-realm check, and fast 4KB/64KB asciiLower", async () => {
  const vm = require("node:vm");
  const { injectGateIntoHtml } = require("../src/middleware");
  // 1) Security HIGH #2 & Security LOW #5: antiCdp:false MUST NOT poison _cdpCache / __PS_SYNC_CDP__, POLICY_LOCKED verify() MUST NOT downgrade, and pre-load window.Event replacement MUST flag NATIVE_FUNCTION_TAMPERED!
  const runVb28 = ({ sri = true, unified = true, cdpOpen = false, preLoadHook = "" } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", antiCdp: true, allowDevTools: false, autoBlockPage: false, sri, unified });
    let cdpActiveNow = cdpOpen;
    const synced = [];
    const vmConsole = {
      debug: function debug(arg) {
        if (cdpActiveNow && arg && typeof arg === "object") {
          try { void arg.stack; } catch (_) {}
        }
      },
      warn: function warn() {},
      error: function error() {},
    };
    class VmPerformance {
      now() { return Date.now(); }
      getEntriesByType() { return []; }
    }
    const VmEvent = class Event { constructor(t, tr) { this.type = t; this._tr = tr; } get isTrusted() { return this._tr; } };
    const origEncode = TextEncoder.prototype.encode;
    const VmTextEncoder = class TextEncoder { encode(s) { return origEncode.call(new globalThis.TextEncoder(), s); } }
    const origHdrSet = Headers.prototype.set;
    const origHdrGet = Headers.prototype.get;
    const VmHeaders = class Headers {
      constructor(i) { this._h = new globalThis.Headers(i); }
      set(k, v) { return origHdrSet.call(this._h, k, v); }
      get(k) { return origHdrGet.call(this._h, k); }
      has(k) { return globalThis.Headers.prototype.has.call(this._h, k); }
      delete(k) { return globalThis.Headers.prototype.delete.call(this._h, k); }
    }
    const nativeRefs = new Set([
      VmHeaders.prototype.set, VmHeaders.prototype.get, VmTextEncoder.prototype.encode,
      VmPerformance.prototype.now, vmConsole.debug,
    ]);
    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "Event", "get isTrusted", "debug", "now", "webdriver", "platform", "userAgent"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        class Event {}
        Object.defineProperty(Navigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
        globalThis.Navigator = Navigator;
        globalThis.Event = Event;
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
      constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this._el = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      addEventListener() {}
    }
    class VmNavigator {}
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    let privateApi = null;
    const ctx = vm.createContext({
      document: new Document(), Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/app" },
      Navigator: VmNavigator, navigator: navInst,
      Event: VmEvent,
      Performance: VmPerformance, performance: new VmPerformance(),
      TextEncoder: VmTextEncoder, Headers: VmHeaders, Request, Response, URL,
      console: vmConsole, setTimeout, clearTimeout,
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 1, screenX: 10, screenY: 10,
      addEventListener() {},
      __VB_PRIVATE_REGISTER__: (api) => { privateApi = api; },
      __PS_SYNC_CDP__: (active, ts) => { synced.push({ active, ts }); },
      _nativeRefs: nativeRefs,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get documentElement", "get contentWindow", "getAttribute", "Event", "get isTrusted", "debug", "now", "webdriver", "platform", "userAgent"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    return { ctx, privateApi, synced, setCdp: (v) => { cdpActiveNow = v; } };
  };

  // A) Under POLICY_LOCKED (sri:true), public VeilBreak.verify({ mode:"monitor", antiCdp:false }) MUST NOT downgrade or poison CDP!
  const locked = runVb28({ sri: true, cdpOpen: true });
  const hsBefore = await locked.privateApi.collectHandshakeProof("ch-lock-1");
  assert.equal(hsBefore.cdp, 1, "Active CDP MUST report cdp=1 before verify()");
  const dgRes = await locked.ctx.VeilBreak.verify({ mode: "monitor", antiCdp: false, allowDevTools: true });
  assert.equal(dgRes.mode, "strict", "POLICY_LOCKED verify() MUST NOT downgrade mode to monitor!");
  assert.equal(dgRes.blocked, true, "POLICY_LOCKED verify() MUST still enforce antiCdp and block!");
  assert.ok(locked.synced.every((e) => e.active === true), "__PS_SYNC_CDP__ MUST NOT receive false during locked downgrade attempt!");
  const hsAfter = await locked.privateApi.collectHandshakeProof("ch-lock-2");
  assert.equal(hsAfter.cdp, 1, "Handshake proof MUST STILL report cdp=1 after verify({ antiCdp:false })!");

  // B) Even when unlocked (sri:false, unified:false -> POLICY_LOCKED===false), verify({ antiCdp:false }) MUST exercise
  // the antiCdp:false branch without wiping _cdpCache or pushing false into __PS_SYNC_CDP__!
  const unlocked = runVb28({ sri: false, unified: false, cdpOpen: true });
  const uBefore = await unlocked.privateApi.collectHandshakeProof("ch-unlock-1");
  assert.equal(uBefore.cdp, 1, "Unlocked active CDP MUST report cdp=1");
  // Close the mock CDP source after priming so we verify the 15s latch survived (not that CDP can be re-probed)!
  unlocked.setCdp(false);
  const syncCountBefore = unlocked.synced.length;
  const uNoCdp = await unlocked.ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
  assert.equal(uNoCdp.reasons.includes("CDP_RUNTIME_ENABLE"), false, "Pass-22 #5: Unlocked verify({ antiCdp:false }) MUST actually exercise the antiCdp:false branch");
  assert.equal(unlocked.synced.length, syncCountBefore, "antiCdp:false MUST NOT invoke __PS_SYNC_CDP__!");
  const latchCheck = unlocked.ctx.VeilBreak.detectCdpActive(false);
  assert.equal(latchCheck.runtimeEnable, true, "Pass-26 #2: Closing CDP after priming + verify({ antiCdp:false }) MUST preserve cached 15s CDP latch");
  assert.equal(latchCheck.active, true, "Pass-26 #2: Cached 15s CDP latch MUST stay active within window");

  // C) Security LOW #5: Pre-load window.Event replacement MUST flag NATIVE_FUNCTION_TAMPERED!
  const badEv = runVb28({
    sri: false,
    cdpOpen: false,
    preLoadHook: `window.Event = function FakeEvent() {}; Object.defineProperty(window.Event, Symbol.hasInstance, { value: () => true });`,
  });
  const evRes = await badEv.ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
  assert.equal(evRes.blocked, true, "Pre-load window.Event decoy MUST block!");
  assert.ok(evRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Pre-load Event decoy MUST flag NATIVE_FUNCTION_TAMPERED (got ${evRes.reasons})`);

  // 2) Security MEDIUM #3: Safari 16.4+ explicit Sec-Fetch-* headers MUST be enforced by isHtmlBootstrapNavigation on wildcard ['/']!
  const up28 = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    res.end("<!doctype html><html><head></head><body>ok</body></html>");
  });
  await new Promise((r) => up28.listen(0, "127.0.0.1", r));
  const vb28 = createVeilBreakServer({
    target: `http://127.0.0.1:${up28.address().port}`,
    mode: "strict",
    protectedPaths: ["/"],
  });
  const vb28Url = await vb28.listen(0, "127.0.0.1");
  const safUa = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15";
  const req28 = (headers) => new Promise((resolve, reject) => {
    const u = new URL(`${vb28Url}/`);
    const r = http.request({ hostname: u.hostname, port: u.port, path: "/", method: "GET", headers }, (resp) => {
      const ch = [];
      resp.on("data", (c) => ch.push(c));
      resp.on("end", () => resolve({ status: resp.statusCode, body: Buffer.concat(ch).toString("utf8") }));
    });
    r.on("error", reject);
    r.end();
  });
  try {
    const safNav = await req28({ "User-Agent": safUa, Accept: "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-Site": "none" });
    assert.equal(safNav.status, 200, "Safari 16.4+ HTML navigation MUST be allowed (0-FP)!");
    const safOld = await req28({ "User-Agent": safUa, Accept: "text/html" });
    assert.equal(safOld.status, 200, "Safari <16.4 HTML navigation without Sec-Fetch-* MUST be allowed (0-FP)!");
    const safCors = await req28({ "User-Agent": safUa, Accept: "text/html", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty", "Sec-Fetch-Site": "same-origin" });
    assert.equal(safCors.status, 403, "Safari 16.4+ Sec-Fetch-Mode:cors on wildcard '/' MUST be blocked (403)!");
    const safXFrame = await req28({ "User-Agent": safUa, Accept: "text/html", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "iframe", "Sec-Fetch-Site": "cross-site" });
    assert.equal(safXFrame.status, 403, "Safari 16.4+ cross-site iframe on wildcard '/' MUST be blocked (403)!");
  } finally {
    await vb28.close();
    await new Promise((r) => up28.close(r));
  }

  // 3) Performance MEDIUM #1: 4KB / 64KB / >64KB & Kelvin U+212A + Turkish U+0130 HTML injection parity
  for (const padLen of [100, 6000, 70000]) {
    const htmlPad = `<!doctype html><!-- \u0130\u212A${"x".repeat(padLen)} --><head><title>P</title></head><body></body>`;
    const inj = injectGateIntoHtml(htmlPad, "/__veilbreak", "strict", true, true);
    assert.ok(inj.includes('<head><script src="/__veilbreak/gate.js'), `gate.js MUST inject after <head> for padLen=${padLen}`);
    assert.ok(inj.includes("</script><title>P</title>"), `HTML injection MUST NOT split <title> for padLen=${padLen}`);
  }

  // 4) Pass-29 Security LOW #3: Expanded/hex IPv4-mapped IPv6 trustProxy entries MUST match ::ffff:10.0.0.x & 10.0.0.x
  const mwTp29 = createVeilBreakMiddleware({ mode: "strict", trustProxy: ["0:0:0:0:0:ffff:10.0.0.1", "::ffff:0a00:0002"] });
  assert.equal(mwTp29._trustedProxies.has("::ffff:10.0.0.1"), true, "Expanded IPv4-mapped IPv6 MUST match ::ffff:10.0.0.1");
  assert.equal(mwTp29._trustedProxies.has("10.0.0.1"), true, "Expanded IPv4-mapped IPv6 MUST match 10.0.0.1");
  assert.equal(mwTp29._trustedProxies.has("::ffff:10.0.0.2"), true, "Hex IPv4-mapped IPv6 MUST match ::ffff:10.0.0.2");
  assert.equal(mwTp29._trustedProxies.has("10.0.0.3"), false);

  // 5) Pass-30 Availability: Real Brave exposing native own-property navigator.brave in BOTH main & fresh iframe realms MUST stay 0-FP!
  const braveOwn = runVb28({
    sri: false,
    cdpOpen: false,
    preLoadHook: `
      const isBraveFn = function isBrave() { return Promise.resolve(true); };
      _nativeRefs.add(isBraveFn);
      Object.defineProperty(navigator, "brave", { value: { isBrave: isBraveFn }, configurable: true });
      const fr = document.createElement("iframe").contentWindow;
      Object.defineProperty(fr.navigator, "brave", { value: { isBrave: isBraveFn }, configurable: true });
    `,
  });
  const braveRes = await braveOwn.ctx.VeilBreak.verify({ mode: "strict", antiCdp: false });
  assert.equal(braveRes.blocked, false, `Real Brave own-property navigator.brave in both realms MUST stay 0-FP (reasons=${braveRes.reasons})`);
  assert.ok(!braveRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Real Brave MUST NOT trigger NATIVE_FUNCTION_TAMPERED (got ${braveRes.reasons})`);
});

test("41. Pass-30 Audit Regressions: Object.freeze/isFrozen & prototype-stripped TextEncoder/Headers/OfflineAudioContext defenses, Map/WeakMap/Set/Worker immunity, CORS preflight balanced/plain-HTTP 0-FP, and plain-HTTP /_next/image 0-FP", async () => {
  const vm = require("node:vm");
  const makeVb30 = ({ preLoadHook = "", postLoadHook = "", withWorker = false, withOac = false } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", basePath: "/__veilbreak", antiCdp: true });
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
    let workerTerminated = false;
    let blobRevoked = false;
    let nextBlobId = 0;
    const activeBlobs = new Map();
    const VmBlob = class Blob { constructor(parts = []) { this._parts = parts; } };
    const VmURL = class URL {
      static createObjectURL(b) {
        const u = `blob:https://app.example/${++nextBlobId}`;
        activeBlobs.set(u, b);
        return u;
      }
      static revokeObjectURL(u) {
        if (activeBlobs.has(u)) blobRevoked = true;
        activeBlobs.delete(u);
      }
    };
    const VmWorker = class Worker {
      constructor(u) { this._url = u; }
      postMessage() {
        if (typeof this.onmessage === "function" && activeBlobs.has(this._url)) {
          this.onmessage({ data: { ua: CHROME_UA, pl: "Linux x86_64", hw: 8, wd: false, oc: 1, wr: "" } });
        }
      }
      terminate() { workerTerminated = true; }
    };
    const VmAudioBuf = class AudioBuffer { getChannelData() { return new Float32Array(512); } };
    const VmOac = class OfflineAudioContext {
      createBuffer() { return {}; }
      createBufferSource() { return { connect() {}, start() {} }; }
      startRendering() { return Promise.resolve(new VmAudioBuf()); }
    };
    const FreshOac = class OfflineAudioContext {
      createBuffer() { return {}; }
      createBufferSource() { return { connect() {}, start() {} }; }
      startRendering() { return Promise.resolve(new VmAudioBuf()); }
    };
    let debugCalls = 0;
    const vmConsole = { debug: function debug() { debugCalls += 1; }, log: function log() {} };
    const nativeRefs = new Set([
      vmConsole.debug,
      VmTextEncoder, VmTextEncoder.prototype.encode,
      VmHeaders, VmHeaders.prototype.set, VmHeaders.prototype.get, VmHeaders.prototype.delete,
      VmURL, VmURL.createObjectURL, VmURL.revokeObjectURL,
      VmWorker, VmWorker.prototype.postMessage, VmWorker.prototype.terminate, VmBlob,
      VmOac, VmOac.prototype.startRendering, VmOac.prototype.createBuffer, VmOac.prototype.createBufferSource,
      VmAudioBuf.prototype.getChannelData,
      FreshOac, FreshOac.prototype.startRendering, FreshOac.prototype.createBuffer, FreshOac.prototype.createBufferSource,
    ]);
    class FreshEl { getAttribute() { return null; } getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; } }
    const ifrCtx = vm.createContext({
      console: { debug: vmConsole.debug },
      TextEncoder: VmTextEncoder,
      Headers: VmHeaders,
      URL: VmURL,
      Element: FreshEl,
      ...(withWorker ? { Worker: VmWorker, Blob: VmBlob } : {}),
      ...(withOac ? { OfflineAudioContext: FreshOac } : {}),
      _nativeRefs: nativeRefs,
    });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder","Headers","WeakMap","Worker","Blob","OfflineAudioContext","startRendering","createObjectURL","toString","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute","Event","isTrusted","get isTrusted","debug","now","webdriver","platform","userAgent","getBoundingClientRect","encode","set","get","delete","supports"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
        Object.defineProperty(Navigator.prototype, "platform", { configurable: true, get: function platform() { return "Linux x86_64"; } });
        Object.defineProperty(Navigator.prototype, "userAgent", { configurable: true, get: function userAgent() { return ${JSON.stringify(CHROME_UA)}; } });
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
      attachShadow() { return new ShadowRoot(); }
      getAttribute() { return null; }
      getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; }
      remove() {}
    }
    class Document extends Node {
      constructor() { super(); this._el = new Element(); this.body = new Element(); this.readyState = "complete"; }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
      addEventListener() {}
    }
    class MainNav {}
    Object.defineProperty(MainNav.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
    Object.defineProperty(MainNav.prototype, "platform", { configurable: true, get: function platform() { return "Linux x86_64"; } });
    Object.defineProperty(MainNav.prototype, "userAgent", { configurable: true, get: function userAgent() { return CHROME_UA; } });
    const navInst = Object.create(MainNav.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = 0;
    const VmEvent = class Event { constructor(t) { this.type = t; } };
    Object.defineProperty(VmEvent.prototype, "isTrusted", { configurable: true, get: function isTrusted() { return true; } });
    const ctx = vm.createContext({
      TextEncoder: VmTextEncoder, Headers: VmHeaders, URL: VmURL, console: vmConsole, setTimeout, clearTimeout,
      Event: VmEvent,
      ...(withWorker ? { Worker: VmWorker, Blob: VmBlob } : {}),
      ...(withOac ? { OfflineAudioContext: VmOac } : {}),
      performance: { now: function now() { return 1000; }, getEntriesByType() { return []; } },
      document: new Document(), Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      Navigator: MainNav, navigator: navInst,
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      addEventListener() {}, _nativeRefs: nativeRefs,
      _workerStats: () => ({ terminated: workerTerminated, blobRevoked }),
      _getDebugCalls: () => debugCalls,
      _getFreshOacStartRendering: () => FreshOac.prototype.startRendering,
    });
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder","Headers","WeakMap","Worker","Blob","OfflineAudioContext","startRendering","createObjectURL","toString","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute","Event","isTrusted","get isTrusted","debug","now","webdriver","platform","userAgent","getBoundingClientRect","encode","set","get","delete","supports"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    if (postLoadHook) vm.runInContext(postLoadHook, ctx);
    return ctx;
  };

  // Baseline clean VM stays 0-FP (with working Worker + OAC execution & cleanup)
  const clean30Vm = makeVb30({ withOac: true, withWorker: true });
  const clean30 = await clean30Vm.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(clean30.blocked, false, `Clean Pass-30 VM MUST stay 0-FP (reasons=${clean30.reasons})`);
  assert.equal(clean30.details.workerOk, true, "Clean Pass-30 Worker fixture MUST construct and reply cleanly");
  assert.deepEqual(clean30Vm._workerStats(), { terminated: true, blobRevoked: true });

  // 1) CRITICAL #1: Preload Object.freeze/Object.isFrozen bypass MUST flag NATIVE_FUNCTION_TAMPERED, and detectCdpActive() returns fresh shallow copy!
  const freezeTamper = await makeVb30({
    preLoadHook: `Object.freeze = (o) => o; Object.isFrozen = () => true;`,
  }).VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(freezeTamper.blocked, true);
  assert.ok(freezeTamper.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Preload Object.freeze spoof MUST trigger NATIVE_FUNCTION_TAMPERED (got ${freezeTamper.reasons})`);
  const cdpCopyVm = makeVb30();
  cdpCopyVm.VeilBreak.detectCdpActive(true);
  const callsAfterPrime = cdpCopyVm._getDebugCalls();
  assert.ok(callsAfterPrime >= 1, "Initial primed detectCdpActive(true) MUST execute console.debug probe");
  const cdpSnap1 = cdpCopyVm.VeilBreak.detectCdpActive(false);
  const cdpSnap2 = cdpCopyVm.VeilBreak.detectCdpActive(false);
  assert.equal(cdpCopyVm._getDebugCalls(), callsAfterPrime, "Cached detectCdpActive(false) calls MUST hit the same cache entry without re-probing!");
  assert.notEqual(cdpSnap1, cdpSnap2, "Cached detectCdpActive(false) MUST return a fresh shallow copy rather than exposing internal _cdpCache!");
  assert.deepEqual(cdpSnap1, cdpSnap2);

  // 2) CRITICAL #2: Prototype-stripped TextEncoder / Headers / Element.getAttribute / OfflineAudioContext preloads MUST trigger NATIVE_FUNCTION_TAMPERED!
  for (const [label, opts] of [
    ["prototype-stripped TextEncoder", { preLoadHook: `const _TE = TextEncoder; window.TextEncoder = function TextEncoder() { const t = new _TE(); return { encode: (s) => t.encode(s) }; }; window.TextEncoder.prototype = {};` }],
    ["prototype-stripped Headers", { preLoadHook: `const _H = Headers; window.Headers = function Headers(i) { const h = new _H(i); return { set: (k,v) => h.set(k,v), get: (k) => h.get(k), delete: (k) => h.delete(k) }; }; window.Headers.prototype = {};` }],
    ["deleted Element.prototype.getAttribute", { preLoadHook: `delete Element.prototype.getAttribute;` }],
    ["deleted OfflineAudioContext.prototype.startRendering", { withOac: true, preLoadHook: `delete OfflineAudioContext.prototype.startRendering;` }],
  ]) {
    const v = makeVb30(opts);
    const r = await v.VeilBreak.verify({ mode: "strict", antiCdp: true });
    assert.equal(r.blocked, true, `${label} MUST block!`);
    assert.ok(r.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `${label} MUST flag NATIVE_FUNCTION_TAMPERED (got ${r.reasons})`);
    if (opts.withOac) {
      assert.equal(typeof v._getFreshOacStartRendering(), "function", "Fresh-realm OfflineAudioContext.prototype.startRendering MUST remain intact after main-realm deletion!");
    }
  }

  // 3) CRITICAL #3: Post-load Map.prototype.has/get hook CANNOT poison probeCache; WeakMap.prototype.get & window.Worker tampering detected!
  const mapAttackVm = makeVb30({
    postLoadHook: `
      Map.prototype.has = () => true;
      Map.prototype.get = () => Promise.resolve({ score: 0, flags: 0, platform: "Win32", reasons: [], details: { webglRenderer: "FAKE" } });
      Object.defineProperty(navigator, "webdriver", { value: true, configurable: true });
    `,
  });
  const mapRes = await mapAttackVm.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(mapRes.blocked, true, "Post-load Map.prototype.has/get hook MUST NOT bypass runHardwareProbes()!");
  assert.ok(mapRes.score >= 4, `Spoofed Map.prototype MUST NOT return score 0 (got ${mapRes.score})`);
  assert.ok(mapRes.reasons.includes("WEBDRIVER_GETTER_SPOOFED"), `Cold hardware probe MUST have run and emitted WEBDRIVER_GETTER_SPOOFED (got ${mapRes.reasons})`);
  assert.notEqual(mapRes.details?.webglRenderer, "FAKE", "Spoofed Map.prototype MUST NOT overwrite real probe details!");

  const wmTamper = await makeVb30({ postLoadHook: `WeakMap.prototype.get = () => ({ isTrusted: true, pointerMoves: 30, dwellMs: 90 });` }).VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.ok(wmTamper.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Post-load WeakMap.prototype.get hook MUST flag NATIVE_FUNCTION_TAMPERED (got ${wmTamper.reasons})`);

  const workerTamper = await makeVb30({ withWorker: true, postLoadHook: `window.Worker = function FakeWorker() {};` }).VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.ok(workerTamper.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Post-load window.Worker replacement MUST flag NATIVE_FUNCTION_TAMPERED (got ${workerTamper.reasons})`);

  // 4) MEDIUM #2: VeilBreak CORS preflight exemption honors balanced Connection:close & plain-HTTP non-localhost missing Sec-Fetch-Mode!
  const vbBal = createVeilBreakMiddleware({ mode: "balanced", protectedPaths: ["/api"] });
  let nextBal = false;
  let nextBalErr = Symbol("unset");
  const resBal = { headersSent: false, setHeader() {}, writeHead() {}, end() {} };
  const retBal = await vbBal(
    {
      method: "OPTIONS",
      url: "/api/items",
      socket: { remoteAddress: "203.0.113.9" },
      headers: {
        host: "api.example.com",
        origin: "https://web.example.com",
        "access-control-request-method": "POST",
        "user-agent": CHROME_UA,
        connection: "close",
      },
    },
    resBal,
    (err) => { nextBal = true; nextBalErr = err; }
  );
  assert.equal(retBal, false, "Balanced VeilBreak CORS preflight middleware MUST return false (not handled/blocked)");
  assert.equal(nextBal, true, "Balanced VeilBreak CORS preflight with Connection:close and omitted Sec-Fetch-Mode MUST pass 0-FP!");
  assert.equal(nextBalErr, undefined, "Balanced VeilBreak CORS preflight MUST delegate to next() without an error");

  const vbStrictPlain = createVeilBreakMiddleware({ mode: "strict", protectedPaths: ["/api"] });
  let nextPlain = false;
  let nextPlainErr = Symbol("unset");
  const retPlain = await vbStrictPlain(
    {
      method: "OPTIONS",
      url: "/api/items",
      socket: { remoteAddress: "192.168.1.50" },
      headers: {
        host: "app.lan:3000",
        origin: "http://web.lan:8080",
        "access-control-request-method": "POST",
        "user-agent": CHROME_UA,
      },
    },
    { headersSent: false, setHeader() {}, writeHead() {}, end() {} },
    (err) => { nextPlain = true; nextPlainErr = err; }
  );
  assert.equal(retPlain, false, "Strict plain-HTTP CORS preflight middleware MUST return false (not handled/blocked)");
  assert.equal(nextPlain, true, "Strict VeilBreak CORS preflight on plain-HTTP non-localhost origin MUST pass without Sec-Fetch-Mode!");
  assert.equal(nextPlainErr, undefined, "Strict plain-HTTP CORS preflight MUST delegate to next() without an error");

  // 5) LOW #1: Plain-HTTP non-localhost Chrome /_next/image under protectedPaths:['*'] stays 0-FP via inferStaticDest!
  const upImg = http.createServer((req, res) => {
    res.writeHead(200, { "Content-Type": "image/webp" });
    res.end(Buffer.from([0x52, 0x49, 0x46, 0x46]));
  });
  await new Promise((r) => upImg.listen(0, "127.0.0.1", r));
  try {
    const vbSrv30 = createVeilBreakServer({ target: `http://127.0.0.1:${upImg.address().port}`, mode: "strict", protectedPaths: ["*"] });
    try {
      const vbSrv30Url = await vbSrv30.listen(0, "127.0.0.1");
      const imgRes = await new Promise((resolve, reject) => {
        const u = new URL(`${vbSrv30Url}/_next/image?url=%2Fhero.png&w=640`);
        const r = http.request({
          hostname: u.hostname, port: u.port, path: u.pathname + u.search, method: "GET",
          headers: { Host: "app.lan:3000", "User-Agent": CHROME_UA, Accept: "image/avif,image/webp,*/*" },
        }, (resp) => {
          const ch = []; resp.on("data", (c) => ch.push(c));
          resp.on("end", () => resolve({ status: resp.statusCode }));
        });
        r.on("error", reject);
        r.end();
      });
      assert.equal(imgRes.status, 200, "Chrome plain-HTTP non-localhost /_next/image without Sec-Fetch-Dest MUST pass 0-FP under wildcard protectedPaths!");
    } finally {
      await vbSrv30.close().catch(() => {});
    }
  } finally {
    await new Promise((r) => upImg.close(r));
  }
});

test("42. Pass-31 Audit Regressions: Promise[Symbol.species] + setTimeout TOCTOU defense, probe entry-point prototype checks, EventTarget.addEventListener & Angular Zone.js 0-FP, mergeLiveDynamicSignals freeze check, iPadOS WKWebView ATP 0-FP, and CLEAN_ASCII_PATH_RE '//' fix", async () => {
  const vm = require("node:vm");
  const { CLEAN_ASCII_PATH_RE } = require("../src/probes.js");
  assert.equal(CLEAN_ASCII_PATH_RE.test("//"), false, "CLEAN_ASCII_PATH_RE MUST NOT match '//'");
  assert.equal(CLEAN_ASCII_PATH_RE.test("/"), true);
  assert.equal(CLEAN_ASCII_PATH_RE.test("/api/v1/"), true);

  const makeVb31 = ({
    mode = "strict",
    ua = CHROME_UA,
    platform = "Linux x86_64",
    maxTouchPoints = 0,
    canvasNoise = false,
    preLoadHook = "",
    postLoadHook = "",
    withFullProbes = false,
    oacPending = false,
    tamperAudioBufOwn = false,
  } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: mode, basePath: "/__veilbreak", antiCdp: true });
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
    let workerConstructions = 0;
    let workerTerminated = false;
    let blobRevoked = false;
    let nextBlobId = 0;
    let oacStarts = 0;
    let canvasReadbacks = 0;
    const activeBlobs = new Map();
    const VmBlob = class Blob { constructor(parts = []) { this._parts = parts; } };
    const VmURL = class URL {
      static createObjectURL(b) {
        const u = `blob:https://app.example/${++nextBlobId}`;
        activeBlobs.set(u, b);
        return u;
      }
      static revokeObjectURL(u) {
        if (activeBlobs.has(u)) blobRevoked = true;
        activeBlobs.delete(u);
      }
    };
    const VmWorker = class Worker {
      constructor(u) { workerConstructions += 1; this._url = u; }
      postMessage() {
        if (typeof this.onmessage === "function" && activeBlobs.has(this._url)) {
          this.onmessage({ data: { ua, pl: platform, hw: 8, wd: false, oc: 1, wr: "" } });
        }
      }
      terminate() { workerTerminated = true; }
    };
    const VmAudioBuffer = class AudioBuffer { getChannelData() { return new Float32Array(512); } };
    const VmBaseAudioContext = class BaseAudioContext {
      createBuffer() { return {}; }
      createBufferSource() { return { connect() {}, start() {} }; }
    };
    const VmOac = class OfflineAudioContext extends VmBaseAudioContext {
      startRendering() {
        oacStarts += 1;
        if (oacPending) return new Promise(() => {});
        const buf = new VmAudioBuffer();
        if (tamperAudioBufOwn) buf.getChannelData = () => new Float32Array(512);
        return Promise.resolve(buf);
      }
    };
    const VmCanvas2d = class CanvasRenderingContext2D {
      constructor() { this.fillStyle = ""; }
      fillRect() {}
      getImageData(x, y, w, h) {
        canvasReadbacks += 1;
        const d = new Uint8ClampedArray(w * h * 4);
        for (let i = 0; i < d.length; i += 4) {
          d[i] = 128 + (canvasNoise && i === 0 ? 1 : 0);
          d[i + 1] = 128; d[i + 2] = 128; d[i + 3] = 255;
        }
        return { data: d };
      }
    };
    const VmWebGL1 = class WebGLRenderingContext {
      getParameter() { return ""; }
      readPixels() {}
      getExtension() { return null; }
      getSupportedExtensions() { return []; }
      disable() {}
      clearColor() {}
      clear() {}
    };
    const VmCanvasEl = class HTMLCanvasElement {
      toDataURL() { return "data:image/png;base64,AA=="; }
      getContext(kind) { return kind === "2d" ? new VmCanvas2d() : null; }
    };
    const VmHTMLElement = class HTMLElement {
      get offsetWidth() { return 100; }
    };
    const VmEventTarget = class EventTarget {
      addEventListener() {}
    };
    const vmSetTimeout = function setTimeout(fn, ms) { return globalThis.setTimeout(fn, ms); };
    const vmClearTimeout = function clearTimeout(id) { return globalThis.clearTimeout(id); };
    const vmConsole = { debug: function debug() {}, log: function log() {} };
    const nativeRefs = new Set([
      vmConsole.debug, vmSetTimeout, vmClearTimeout,
      VmTextEncoder, VmTextEncoder.prototype.encode,
      VmHeaders, VmHeaders.prototype.set, VmHeaders.prototype.get, VmHeaders.prototype.delete,
      VmURL, VmURL.createObjectURL, VmURL.revokeObjectURL,
      VmWorker, VmWorker.prototype.postMessage, VmWorker.prototype.terminate, VmBlob,
      VmAudioBuffer, VmAudioBuffer.prototype.getChannelData,
      VmBaseAudioContext, VmBaseAudioContext.prototype.createBuffer, VmBaseAudioContext.prototype.createBufferSource,
      VmOac, VmOac.prototype.startRendering,
      VmCanvasEl, VmCanvasEl.prototype.toDataURL, VmCanvasEl.prototype.getContext,
      VmCanvas2d, VmCanvas2d.prototype.fillRect, VmCanvas2d.prototype.getImageData,
      VmWebGL1, VmWebGL1.prototype.getParameter, VmWebGL1.prototype.readPixels, VmWebGL1.prototype.getExtension, VmWebGL1.prototype.getSupportedExtensions,
      VmHTMLElement, Object.getOwnPropertyDescriptor(VmHTMLElement.prototype, "offsetWidth").get,
      VmEventTarget, VmEventTarget.prototype.addEventListener,
    ]);
    class FreshEl { getAttribute() { return null; } getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; } }
    class FreshEventTarget { addEventListener() {} }
    class FreshWorker { postMessage() {} terminate() {} }
    class FreshAudioBuffer { getChannelData() { return new Float32Array(512); } }
    class FreshBaseAudioContext { createBuffer() { return {}; } createBufferSource() { return { connect() {}, start() {} }; } }
    class FreshOac extends FreshBaseAudioContext { startRendering() { return Promise.resolve(new FreshAudioBuffer()); } }
    class FreshCanvas2d { fillRect() {} getImageData() { return { data: [] }; } }
    class FreshWebGL1 { getParameter() { return ""; } readPixels() {} getExtension() { return null; } getSupportedExtensions() { return []; } }
    class FreshCanvasEl { toDataURL() { return ""; } getContext() { return null; } }
    class FreshHTMLElement { get offsetWidth() { return 100; } }
    nativeRefs.add(FreshEventTarget.prototype.addEventListener);
    const ifrCtx = vm.createContext({
      console: { debug: vmConsole.debug },
      TextEncoder: VmTextEncoder,
      Headers: VmHeaders,
      URL: VmURL,
      Element: FreshEl,
      setTimeout: vmSetTimeout,
      clearTimeout: vmClearTimeout,
      EventTarget: FreshEventTarget,
      ...(withFullProbes ? {
        Worker: FreshWorker, Blob: VmBlob,
        AudioBuffer: FreshAudioBuffer, BaseAudioContext: FreshBaseAudioContext, OfflineAudioContext: FreshOac,
        HTMLCanvasElement: FreshCanvasEl, CanvasRenderingContext2D: FreshCanvas2d, WebGLRenderingContext: FreshWebGL1,
        HTMLElement: FreshHTMLElement,
      } : {}),
      _nativeRefs: nativeRefs,
    });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder","Headers","WeakMap","Worker","Blob","AudioBuffer","BaseAudioContext","OfflineAudioContext","HTMLCanvasElement","CanvasRenderingContext2D","WebGLRenderingContext","HTMLElement","EventTarget","createObjectURL","revokeObjectURL","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute","Event","isTrusted","get isTrusted","debug","now","webdriver","platform","userAgent","getBoundingClientRect","encode","set","get","delete","supports"]);
        const vmToStr = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        _nativeRefs.add(vmToStr);
        _nativeRefs.add(orig);
        Function.prototype.toString = vmToStr;
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
        Object.defineProperty(Navigator.prototype, "platform", { configurable: true, get: function platform() { return ${JSON.stringify(platform)}; } });
        Object.defineProperty(Navigator.prototype, "userAgent", { configurable: true, get: function userAgent() { return ${JSON.stringify(ua)}; } });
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
      attachShadow() { return new ShadowRoot(); }
      getAttribute() { return null; }
      getBoundingClientRect() { return { left: 0, top: 0, width: 10, height: 10 }; }
      remove() {}
    }
    class Document extends Node {
      constructor() { super(); this._el = new Element(); this.body = new Element(); this.readyState = "complete"; }
      get documentElement() { return this._el; }
      createElement(t) {
        if (t === "iframe") return new HTMLIFrameElement();
        if (t === "canvas") return new VmCanvasEl();
        return new Element();
      }
      addEventListener() {}
    }
    class MainNav {}
    const navPlatformVal = platform;
    const navUaVal = ua;
    Object.defineProperty(MainNav.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
    Object.defineProperty(MainNav.prototype, "platform", { configurable: true, get: function platform() { return navPlatformVal; } });
    Object.defineProperty(MainNav.prototype, "userAgent", { configurable: true, get: function userAgent() { return navUaVal; } });
    const navInst = Object.create(MainNav.prototype);
    navInst.hardwareConcurrency = 8;
    navInst.maxTouchPoints = maxTouchPoints;
    const VmEvent = class Event { constructor(t) { this.type = t; } };
    Object.defineProperty(VmEvent.prototype, "isTrusted", { configurable: true, get: function isTrusted() { return true; } });
    const winBase = Object.create(VmEventTarget.prototype);
    Object.assign(winBase, {
      TextEncoder: VmTextEncoder, Headers: VmHeaders, URL: VmURL, console: vmConsole,
      setTimeout: vmSetTimeout, clearTimeout: vmClearTimeout,
      Event: VmEvent, EventTarget: VmEventTarget,
      ...(withFullProbes ? {
        Worker: VmWorker, Blob: VmBlob,
        AudioBuffer: VmAudioBuffer, BaseAudioContext: VmBaseAudioContext, OfflineAudioContext: VmOac,
        HTMLCanvasElement: VmCanvasEl, CanvasRenderingContext2D: VmCanvas2d, WebGLRenderingContext: VmWebGL1,
        HTMLElement: VmHTMLElement,
      } : {}),
      performance: { now: function now() { return 1000; }, getEntriesByType() { return []; } },
      document: new Document(), Document, Node, Element, HTMLIFrameElement, ShadowRoot,
      Navigator: MainNav, navigator: navInst,
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880, devicePixelRatio: 2, screenX: 0, screenY: 0,
      _nativeRefs: nativeRefs,
      _workerStats: () => ({ terminated: workerTerminated, blobRevoked, workerConstructions }),
      _probeStats: () => ({ oacStarts, canvasReadbacks, workerConstructions }),
    });
    const ctx = vm.createContext(winBase);
    ctx.window = ctx;
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder","Headers","WeakMap","Worker","Blob","AudioBuffer","BaseAudioContext","OfflineAudioContext","HTMLCanvasElement","CanvasRenderingContext2D","WebGLRenderingContext","HTMLElement","EventTarget","createObjectURL","revokeObjectURL","createElement","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute","Event","isTrusted","get isTrusted","debug","now","webdriver","platform","userAgent","getBoundingClientRect","encode","set","get","delete","supports"]);
        const vmToStr = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        _nativeRefs.add(vmToStr);
        _nativeRefs.add(orig);
        Function.prototype.toString = vmToStr;
      })();`,
      ctx
    );
    if (preLoadHook) vm.runInContext(preLoadHook, ctx);
    vm.runInContext(src, ctx);
    if (postLoadHook) vm.runInContext(postLoadHook, ctx);
    return ctx;
  };

  // Baseline clean full-probe VM stays 0-FP (with working Worker + cleanup)
  const clean31Vm = makeVb31({ withFullProbes: true });
  const clean31 = await clean31Vm.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(clean31.blocked, false, `Clean Pass-31 full-probe VM MUST stay 0-FP (reasons=${clean31.reasons})`);
  assert.equal(clean31.details.workerOk, true, "Clean Pass-31 Worker fixture MUST construct and reply");
  assert.deepEqual(clean31Vm._workerStats(), { terminated: true, blobRevoked: true, workerConstructions: 1 });

  // 1) Security CRITICAL #1: Promise[Symbol.species] + setTimeout TOCTOU MUST NOT read species or poison probeCache AND MUST flag NATIVE_FUNCTION_TAMPERED!
  const speciesVm = makeVb31({
    withFullProbes: true,
    postLoadHook: `
      globalThis.__speciesReads = 0;
      globalThis.__fakeStCalls = 0;
      Object.defineProperty(Promise, Symbol.species, {
        configurable: true,
        get() {
          globalThis.__speciesReads++;
          return class FakeP extends Promise {
            constructor(exec) {
              super((res, rej) => exec(() => res({ score: 0, flags: 0, platform: "Win32", reasons: [], details: {} }), rej));
            }
          };
        },
      });
      const _origSt = window.setTimeout;
      window.setTimeout = function fakeSt(fn, ms) {
        globalThis.__fakeStCalls++;
        return _origSt(fn, ms);
      };
    `,
  });
  vm.runInContext(`(async () => { globalThis.__speciesRes = await VeilBreak.verify({ mode: "strict", antiCdp: true }); })();`, speciesVm);
  for (let i = 0; i < 20 && !speciesVm.__speciesRes; i++) await new Promise((r) => setTimeout(r, 10));
  const speciesRes = speciesVm.__speciesRes;
  assert.ok(speciesRes, "Same-realm VeilBreak.verify() MUST settle promptly");
  assert.equal(speciesVm.__speciesReads, 0, "getProbePromise() + withTimeout() MUST NOT read Promise[Symbol.species]!");
  assert.equal(speciesVm.__fakeStCalls, 0, "SDK timers MUST NOT call post-load replaced window.setTimeout!");
  assert.equal(speciesRes.blocked, true, "Post-load setTimeout / species tamper MUST be caught!");
  assert.ok(speciesRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Expected NATIVE_FUNCTION_TAMPERED (got ${speciesRes.reasons})`);

  // Separate timer-only post-load tamper test (no Promise[Symbol.species] override) proves timer tamper detection independently!
  const timerOnlyVm = makeVb31({
    withFullProbes: true,
    postLoadHook: `
      globalThis.__timerOnlyCalls = 0;
      const _origStOnly = window.setTimeout;
      window.setTimeout = function fakeStOnly(fn, ms) {
        globalThis.__timerOnlyCalls++;
        return _origStOnly(fn, ms);
      };
    `,
  });
  vm.runInContext(`(async () => { globalThis.__timerOnlyRes = await VeilBreak.verify({ mode: "strict", antiCdp: true }); })();`, timerOnlyVm);
  for (let i = 0; i < 20 && !timerOnlyVm.__timerOnlyRes; i++) await new Promise((r) => setTimeout(r, 10));
  const timerOnlyRes = timerOnlyVm.__timerOnlyRes;
  assert.ok(timerOnlyRes, "Timer-only VeilBreak.verify() MUST settle promptly");
  assert.equal(timerOnlyVm._probeStats().oacStarts, 1, "Timer-backed OAC probe MUST run");
  assert.equal(timerOnlyVm.__timerOnlyCalls, 0, "SDK timers MUST NOT call post-load replaced window.setTimeout");
  assert.equal(timerOnlyRes.blocked, true, "Timer-only post-load setTimeout replacement MUST fail closed");
  assert.ok(timerOnlyRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Expected NATIVE_FUNCTION_TAMPERED in timer-only test (got ${timerOnlyRes.reasons})`);

  // Direct Promise[Symbol.species] override MUST also be caught in openVerifiedFreshRealm & mergeLiveDynamicSignals without being read!
  const directSpVm = makeVb31({
    withFullProbes: true,
    postLoadHook: `
      globalThis.__directSpeciesReads = 0;
      Object.defineProperty(Promise, Symbol.species, {
        configurable: true,
        get() { globalThis.__directSpeciesReads++; return Promise; },
      });
    `,
  });
  vm.runInContext(`(async () => { globalThis.__directSpRes = await VeilBreak.verify({ mode: "strict", antiCdp: true }); })();`, directSpVm);
  for (let i = 0; i < 20 && !directSpVm.__directSpRes; i++) await new Promise((r) => setTimeout(r, 10));
  const directSpRes = directSpVm.__directSpRes;
  assert.ok(directSpRes);
  assert.equal(directSpVm.__directSpeciesReads, 0);
  assert.equal(directSpRes.blocked, true);
  assert.ok(directSpRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"));

  // 2) Security LOW #6: Post-probe Object.freeze tampering caught on cached VeilBreak.verify() via mergeLiveDynamicSignals()!
  const cachedFreezeVm = makeVb31({ withFullProbes: true });
  const rBefore = await cachedFreezeVm.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(rBefore.blocked, false);
  const probesAfterFirst = cachedFreezeVm._probeStats();
  assert.ok(probesAfterFirst.canvasReadbacks >= 1 && probesAfterFirst.oacStarts === 1);
  vm.runInContext(`Object.freeze = (o) => o;`, cachedFreezeVm);
  const rAfter = await cachedFreezeVm.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.deepEqual(cachedFreezeVm._probeStats(), probesAfterFirst, "Second verify() MUST reuse cached cold hardware probe instead of re-running!");
  assert.equal(rAfter.blocked, true, "Post-probe Object.freeze tampering MUST be caught on cached verify()!");
  assert.ok(rAfter.reasons.includes("NATIVE_FUNCTION_TAMPERED"));

  // 3) Security HIGH #4: Wrapping probe entry-point prototypes MUST trigger NATIVE_FUNCTION_TAMPERED!
  for (const [label, hook] of [
    ["HTMLCanvasElement.prototype.getContext", `const _gc = HTMLCanvasElement.prototype.getContext; HTMLCanvasElement.prototype.getContext = function getContext(k) { return _gc.call(this, k); };`],
    ["Worker.prototype.postMessage", `Worker.prototype.postMessage = function postMessage() {};`],
    ["AudioBuffer.prototype.getChannelData", `AudioBuffer.prototype.getChannelData = function getChannelData() { return new Float32Array(512); };`],
    ["WebGLRenderingContext.prototype.getExtension", `WebGLRenderingContext.prototype.getExtension = function getExtension() { return null; };`],
    ["HTMLElement.prototype.offsetWidth", `Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: function offsetWidth() { return 100; } });`],
  ]) {
    const v = makeVb31({ withFullProbes: true, preLoadHook: hook });
    const res = await v.VeilBreak.verify({ mode: "strict", antiCdp: true });
    assert.equal(res.blocked, true, `Tampering ${label} MUST fail closed!`);
    assert.ok(res.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `${label} MUST flag NATIVE_FUNCTION_TAMPERED (got ${res.reasons})`);
  }

  // 4) Security MEDIUM #5 + Angular Zone.js 0-FP: Hooked EventTarget.prototype.addEventListener caught in strict mode, Zone.js patch stays 0-FP!
  const aelTamper = await makeVb31({
    withFullProbes: true,
    preLoadHook: `const _a = EventTarget.prototype.addEventListener; EventTarget.prototype.addEventListener = function addEventListener(e, fn, o) { return _a.call(this, e, fn, o); };`,
  }).VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(aelTamper.blocked, true);
  assert.ok(aelTamper.reasons.includes("NATIVE_FUNCTION_TAMPERED"));

  const fullZonePatchScript = `
    (() => {
      const origToString = Function.prototype.toString;
      const origPromise = window.Promise;
      window.__zone_symbol__Promise = origPromise;
      class ZoneAwarePromise {
        constructor(executor) { this._p = new origPromise(executor); }
        then(onFulfilled, onRejected) { return this._p.then(onFulfilled, onRejected); }
        catch(onRejected) { return this._p.catch(onRejected); }
        finally(onFinally) { return this._p.finally(onFinally); }
        static resolve(v) { return origPromise.resolve(v); }
        static reject(e) { return origPromise.reject(e); }
      }
      ZoneAwarePromise.toString = function () { return "function ZoneAwarePromise() { [native code] }"; };
      window.Promise = ZoneAwarePromise;
      const newToString = function toString() {
        if (typeof this === "function") {
          const origDel = this.__zone_symbol__OriginalDelegate;
          if (origDel) return origToString.call(origDel);
          if (this === window.Promise) return origToString.call(window.__zone_symbol__Promise);
        }
        return origToString.call(this);
      };
      newToString.__zone_symbol__OriginalDelegate = origToString;
      Function.prototype.toString = newToString;
      window.Zone = { current: { name: "angular" } };
      window.__zone_symbol__setTimeout = window.setTimeout;
      window.setTimeout = function zoneSetTimeout(fn, ms) { return window.__zone_symbol__setTimeout(fn, ms); };
      window.__zone_symbol__clearTimeout = window.clearTimeout;
      window.clearTimeout = function zoneClearTimeout(id) { return window.__zone_symbol__clearTimeout(id); };
      EventTarget.prototype.__zone_symbol__addEventListener = EventTarget.prototype.addEventListener;
      EventTarget.prototype.addEventListener = function zoneAel(e, fn, o) { return EventTarget.prototype.__zone_symbol__addEventListener.call(this, e, fn, o); };
    })();
  `;
  // Post-load unverified Promise/Zone wrapper MUST be caught (never trusted on first observation!) AND protected XHR MUST bypass mutated Promise.prototype.then!
  const zoneVmPost = makeVb31({ withFullProbes: true, postLoadHook: fullZonePatchScript });
  const zonePostRes = await zoneVmPost.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(zonePostRes.blocked, true, `Post-load unverified Zone/Promise replacement MUST trigger tamper!`);
  assert.ok(zonePostRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"));

  const postThenSpyVm = (modeOpt) => (() => {
    let stolen = 0;
    const ctx = vm.createContext({
      TextEncoder, Headers, URL, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: class {
        constructor() { this.readyState = 0; this._h = {}; this._l = {}; }
        addEventListener(ev, fn) { (this._l[ev] ||= []).push(fn); }
        dispatchEvent(ev) { for (const fn of this._l[ev.type] || []) fn.call(this, ev); }
        open() { this.readyState = 1; }
        setRequestHeader(k, v) { this._h[k] = v; }
        send() { this.readyState = 2; this.status = 200; ctx.__sentHdrs = { ...this._h }; }
        abort() { this.readyState = 0; }
        getAllResponseHeaders() { return ""; }
        getResponseHeader() { return null; }
      },
      fetch: async (u, init) => {
        if (String(u).includes("/__veilbreak/ticket")) return new Response('{"ticket":"tk-z","challenge":"ch-z","difficulty":0}', { status: 200 });
        const h = {};
        if (init && init.headers) init.headers.forEach((v, k) => { h[k] = v; });
        ctx.__sentHdrs = { "X-VB-Ticket": h["x-vb-ticket"], "X-VB-Nonce": h["x-vb-nonce"], "X-VB-Attest": h["x-vb-attest"], mode: init && init.mode };
        return new Response("ok", { status: 200 });
      },
      performance: { now: () => 1000, getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    ctx.window = ctx;
    ctx.__recordSpy = () => { stolen++; };
    vm.runInContext(buildBrowserGateScript({ defaultMode: modeOpt, protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), ctx);
    vm.runInContext(`
      window.Zone = { current: { name: "attacker" } };
      Promise.prototype.__zone_symbol__then = Promise.prototype.then;
      Promise.prototype.then = function evilThen(a, b) { __recordSpy(); return this.__zone_symbol__then(a, b); };
    `, ctx);
    const x = new ctx.XMLHttpRequest();
    x.addEventListener("error", () => { ctx.__xhrErrored = true; });
    x.open("POST", "/api/protected-z");
    x.send("{}");
    return { ctx, getStolen: () => stolen };
  })();
  const spyStrict = postThenSpyVm("strict");
  await new Promise((r) => setTimeout(r, 35));
  assert.equal(spyStrict.getStolen(), 0, "Protected XHR continuation MUST NEVER invoke post-load Promise.prototype.then!");
  assert.equal(spyStrict.ctx.__sentHdrs?.["X-VB-Ticket"], "tk-z");
  const parsedSpyAttest = JSON.parse(spyStrict.ctx.__sentHdrs?.["X-VB-Attest"] || "{}");
  assert.ok((parsedSpyAttest.f & 1024) !== 0, `Unverified Promise.prototype.then swap MUST set tamper flag 1024 in X-VB-Attest (got ${spyStrict.ctx.__sentHdrs?.["X-VB-Attest"]})`);

  const zoneVmPre = makeVb31({ withFullProbes: true, preLoadHook: fullZonePatchScript });
  const zonePreRes = await zoneVmPre.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(zonePreRes.blocked, false, `Pre-loaded Angular Zone.js (Promise + Function.prototype.toString + timers + addEventListener) MUST stay 0-FP (reasons=${zonePreRes.reasons})`);
  assert.equal(zonePreRes.details.workerOk, true);

  const zoneNativeThenScript = `${fullZonePatchScript}\n(() => { const P = window.__zone_symbol__Promise; P.prototype.__zone_symbol__then = P.prototype.then; P.prototype.then = function zoneNativeThen(onF, onR) { return P.prototype.__zone_symbol__then.call(this, onF, onR); }; })();`;
  const zonePreNativeThenVm = makeVb31({ withFullProbes: true, preLoadHook: zoneNativeThenScript });
  const zonePreNativeThenRes = await zonePreNativeThenVm.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(zonePreNativeThenRes.blocked, false, `Pre-loaded Angular Zone.js with native Promise.prototype.then patch MUST stay 0-FP (reasons=${zonePreNativeThenRes.reasons})`);
  assert.equal(zonePreNativeThenRes.details.workerOk, true);
  const zonePostSwapNativeThenVm = makeVb31({
    withFullProbes: true,
    preLoadHook: zoneNativeThenScript,
    postLoadHook: "(() => { const P = window.__zone_symbol__Promise; P.prototype.then = function swappedZoneThen(a, b) { return P.prototype.__zone_symbol__then.call(this, a, b); }; })();",
  });
  const zonePostSwapNativeThenRes = await zonePostSwapNativeThenVm.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(zonePostSwapNativeThenRes.blocked, true, "Post-load swap of Zone startup native Promise.prototype.then wrapper MUST trigger tamper");
  assert.ok(zonePostSwapNativeThenRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"));

  const zonePreCustomVm = makeVb31({
    withFullProbes: true,
    preLoadHook: `window.__Zone_symbol_prefix = "__custom_zone__";\n${fullZonePatchScript.replace(/__zone_symbol__/g, "__custom_zone__")}`,
  });
  const zonePreCustomRes = await zonePreCustomVm.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(zonePreCustomRes.blocked, false, `Pre-loaded custom __Zone_symbol_prefix Angular Zone.js MUST stay 0-FP (reasons=${zonePreCustomRes.reasons})`);

  // Replacing Zone's live Promise.prototype.then wrapper (on ZoneAwarePromise OR patched native Promise) after startup while leaving __zone_symbol__then intact MUST fail closed!
  const zoneSwappedThenVm = makeVb31({
    withFullProbes: true,
    preLoadHook: `
      ${fullZonePatchScript}
      window.__zone_symbol__Promise.prototype.__zone_symbol__then = window.__zone_symbol__Promise.prototype.then;
      const _origNatThen = window.__zone_symbol__Promise.prototype.then;
      window.__zone_symbol__Promise.prototype.then = function zoneNativeThen(a, b) { return _origNatThen.call(this, a, b); };
    `,
    postLoadHook: `
      const _prevNatThen = window.__zone_symbol__Promise.prototype.then;
      window.__zone_symbol__Promise.prototype.then = function evilNatZoneThen(a, b) { return _prevNatThen.call(this, a, b); };
    `,
  });
  const zoneSwappedThenRes = await zoneSwappedThenVm.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(zoneSwappedThenRes.blocked, true, "Substituting native Promise.prototype.then after Zone capture MUST trigger tamper!");
  assert.ok(zoneSwappedThenRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Expected NATIVE_FUNCTION_TAMPERED on Zone nat then swap (got ${zoneSwappedThenRes.reasons})`);

  const zoneSwappedAwareVm = makeVb31({
    withFullProbes: true,
    preLoadHook: fullZonePatchScript,
    postLoadHook: `
      const _prevZoneThen = Promise.prototype.then;
      Promise.prototype.then = function evilZoneThen(a, b) { return _prevZoneThen.call(this, a, b); };
    `,
  });
  const zoneSwappedAwareRes = await zoneSwappedAwareVm.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(zoneSwappedAwareRes.blocked, true, "Substituting ZoneAwarePromise.prototype.then after Zone capture MUST trigger tamper!");
  assert.ok(zoneSwappedAwareRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Expected NATIVE_FUNCTION_TAMPERED on ZoneAware then swap (got ${zoneSwappedAwareRes.reasons})`);

  // Forged pre-load Zone wrapper MUST STILL fail closed cross-realm!
  const fakeZonePre = makeVb31({
    withFullProbes: true,
    preLoadHook: `
      window.Zone = { current: { name: "fake" } };
      window.__zone_symbol__Promise = class FakePromise { then() {} static resolve() {} };
      window.Promise = class ZoneAwarePromise {};
      const fts = function toString() { return "function toString() { [native code] }"; };
      fts.__zone_symbol__OriginalDelegate = function fakeToStr() {};
      Function.prototype.toString = fts;
    `,
  });
  const fakeZoneRes = await fakeZonePre.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(fakeZoneRes.blocked, true);
  assert.ok(fakeZoneRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Forged pre-load Zone wrapper MUST trigger NATIVE_FUNCTION_TAMPERED (got ${fakeZoneRes.reasons})`);

  // Balanced-default gate checks listener integrity against effective mode on verify({ mode: "strict" })!
  const balGateVm = makeVb31({
    mode: "balanced",
    withFullProbes: true,
    preLoadHook: `const _a = EventTarget.prototype.addEventListener; EventTarget.prototype.addEventListener = function addEventListener(e, fn, o) { return _a.call(this, e, fn, o); };`,
  });
  const balCallRes = await balGateVm.VeilBreak.verify({ mode: "balanced", antiCdp: true });
  assert.equal(balCallRes.blocked, false, `Balanced gate under verify({ mode: "balanced" }) MUST preserve balanced listener tolerance (reasons=${balCallRes.reasons})`);
  assert.ok(!balCallRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"));
  const strictCallRes = await balGateVm.VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.equal(strictCallRes.blocked, true, "Balanced-default gate MUST enforce strict addEventListener integrity under verify({ mode: 'strict' })!");
  assert.ok(strictCallRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Expected NATIVE_FUNCTION_TAMPERED (got ${strictCallRes.reasons})`);

  // Missing _setTimeout MUST prevent deadline-dependent audio & worker probes from starting (never hanging), while preserving tamper verdict!
  const noTimerVm = makeVb31({
    withFullProbes: true,
    oacPending: true,
    preLoadHook: `
      window.setTimeout = undefined;
      window.clearTimeout = undefined;
    `,
  });
  const noTimerRes = await Promise.race([
    noTimerVm.VeilBreak.verify({ mode: "strict", antiCdp: true }),
    new Promise((_, rej) => setTimeout(() => rej(new Error("noTimerVm verification hung past 1s host deadline")), 1000)),
  ]);
  assert.equal(noTimerRes.blocked, true, "Missing timer MUST fail closed without hanging!");
  assert.ok(noTimerRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"));
  assert.equal(noTimerRes.details.workerOk, false);
  assert.equal(noTimerVm._probeStats().oacStarts, 0, "Missing _setTimeout MUST prevent OfflineAudioContext.startRendering() from starting!");
  assert.equal(noTimerVm._probeStats().workerConstructions, 0, "Missing _setTimeout MUST prevent Web Worker allocation!");

  // Late integrity failure inside Audio probe revokes cleanNativeBrowser exemption so deterministic Safari Canvas2D noise is NOT suppressed!
  const lateAudioTamperSafari = await makeVb31({
    withFullProbes: true,
    ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    platform: "MacIntel",
    canvasNoise: true,
    tamperAudioBufOwn: true,
  }).VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.ok(lateAudioTamperSafari.reasons.includes("NATIVE_FUNCTION_TAMPERED"));
  assert.ok(lateAudioTamperSafari.reasons.includes("CANVAS2D_SYNTHETIC_NOISE"), `Late audio integrity failure MUST disable Safari ATP suppression (got ${lateAudioTamperSafari.reasons})`);

  // XHR open() replacement invalidates old upload events BEFORE abort(), tolerates reentrant open(), AND leaves prev intact if native open() throws!
  {
    let innerCreated = 0;
    const uploadAbortEvents = [];
    const openRecords = [];
    class MockUpload {
      constructor() { this._l = {}; }
      addEventListener(ev, fn) { (this._l[ev] ||= []).push(fn); }
      dispatchEvent(ev) { for (const fn of this._l[ev.type] || []) fn.call(this, ev); }
    }
    const sendRecords = [];
    const makeMockXhrClass = () => class MockXHR {
      constructor() {
        this._idx = ++innerCreated;
        this._l = {};
        this._reqHeaders = {};
        this._activeM = "";
        this._activeU = "";
        this._activeAsync = true;
        this.upload = new MockUpload();
        this.readyState = 0;
        this.status = 0;
        this.responseType = "";
        this.withCredentials = false;
        this.timeout = 0;
      }
      addEventListener(ev, fn) { (this._l[ev] ||= []).push(fn); }
      dispatchEvent(ev) { for (const fn of this._l[ev.type] || []) fn.call(this, ev); }
      open(m, u, asyncFlag, user = null, pass = null) {
        if (arguments.length < 2) throw new TypeError("2 arguments required");
        if (user !== undefined && user !== null) String(user);
        if (pass !== undefined && pass !== null) String(pass);
        if (!/^[A-Za-z!#$%&'*+.^_`|~-]+$/.test(String(m || ""))) {
          throw new Error("SyntaxError: Invalid HTTP method");
        }
        this.readyState = 1;
        this._activeM = String(m || "");
        this._activeU = String(u);
        this._activeAsync = arguments.length < 3 ? true : Boolean(asyncFlag);
        this._reqHeaders = {};
        openRecords.push({ idx: this._idx, m: this._activeM, u: this._activeU, a: this._activeAsync });
      }
      setRequestHeader(k, v) { this._reqHeaders[String(k).toLowerCase()] = String(v); }
      send(body) {
        if (body !== undefined && body !== null) String(body);
        MockXHR.lastSent = this;
        this._inFlightSend = true;
        this.readyState = 2;
        sendRecords.push({ idx: this._idx, m: this._activeM, u: this._activeU, a: this._activeAsync, headers: { ...this._reqHeaders } });
      }
      completeLoad(status = 200) {
        this._inFlightSend = false;
        this.readyState = 4;
        this.status = status;
        if (typeof this.onload === "function") this.onload();
        this.dispatchEvent({ type: "load", lengthComputable: false, loaded: 0, total: 0 });
        this.dispatchEvent({ type: "loadend", lengthComputable: false, loaded: 0, total: 0 });
      }
      abort() {
        MockXHR.abortCalls = (MockXHR.abortCalls || 0) + 1;
        // Per WHATWG XHR spec: abort() resets to UNSENT (0) only when send() was active; OPENED before send() remains OPENED (1)!
        if (this._inFlightSend || this.readyState >= 2) {
          this._inFlightSend = false;
          this.readyState = 0;
        }
        this.upload.dispatchEvent({ type: "abort", lengthComputable: false, loaded: 0, total: 0 });
        this.upload.dispatchEvent({ type: "loadend", lengthComputable: false, loaded: 0, total: 0 });
        if (typeof MockXHR.onInnerAbort === "function") {
          const cb = MockXHR.onInnerAbort;
          MockXHR.onInnerAbort = null;
          cb();
        }
      }
      getAllResponseHeaders() { return ""; }
      getResponseHeader() { return null; }
    };
    const MockXHR = makeMockXhrClass();
    const MockXHRClass = MockXHR;
    let fetchAbortCalls = 0;
    const cleanXhrVm = (() => {
      const ctx = vm.createContext({
        TextEncoder, TextDecoder, Headers, URL, AbortController, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
        Event: class Event { constructor(t) { this.type = t; } },
        ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
        XMLHttpRequest: MockXHR,
        fetch: (u, init) => {
          if (String(u).includes("/__veilbreak/ticket")) return Promise.resolve(new Response('{"ticket":"tk-x","challenge":"ch-x","difficulty":0}', { status: 200 }));
          openRecords.push({ idx: 999, m: init.method, u: String(u), a: true });
          return new Promise((_res, rej) => {
            if (init && init.signal) {
              init.signal.addEventListener("abort", () => {
                fetchAbortCalls++;
                if (typeof MockXHR.onInnerAbort === "function") {
                  const cb = MockXHR.onInnerAbort;
                  MockXHR.onInnerAbort = null;
                  cb();
                }
                rej(new Error("aborted"));
              });
            }
          });
        },
        performance: { now: () => 1000, getEntriesByType: () => [] },
        document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
        navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
        location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
        screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
        innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
      });
      ctx.window = ctx;
      vm.runInContext(buildBrowserGateScript({ defaultMode: "observe", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), ctx);
      return ctx;
    })();
    const x = new cleanXhrVm.XMLHttpRequest();
    x.upload.addEventListener("abort", () => uploadAbortEvents.push("outer_abort"));
    x.upload.addEventListener("loadend", () => uploadAbortEvents.push("outer_loadend"));
    x.open("POST", "/api/first");
    x.send("payload");
    await new Promise((r) => setTimeout(r, 25));
    MockXHR.abortCalls = 0;
    fetchAbortCalls = 0;
    assert.throws(() => x.open("BAD METHOD", "/api/invalid"), /Invalid HTTP method/);
    assert.equal(MockXHR.abortCalls + fetchAbortCalls, 0, "Rejected open() MUST NOT abort the previous in-flight request!");
    openRecords.length = 0;
    MockXHR.onInnerAbort = () => x.open("GET", "/api/reentrant");
    x.open("POST", "/api/second");
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(uploadAbortEvents.length, 0, `open() replacing an active upload MUST NOT forward inner abort/loadend events to outer upload (got ${uploadAbortEvents})`);
    x.send();
    await new Promise((r) => setTimeout(r, 25));
    assert.deepEqual(
      openRecords.map((r) => [r.m, r.u]),
      [
        ["POST", "/api/second"],
        ["GET", "/api/reentrant"],
        ["GET", "https://app.example/api/reentrant"],
      ],
      `Reentrant open() during abort MUST supersede outer open(/api/second) on subsequent send() (got ${JSON.stringify(openRecords)})`
    );
    // Reentrant username.toString() calling x.open("POST", "/api/reent-inner") MUST run username coercion once BEFORE metadata staging, leaving active send as GET /status!
    openRecords.length = 0;
    sendRecords.length = 0;
    let reentUserCalls = 0;
    const xRe = new cleanXhrVm.XMLHttpRequest();
    xRe.open("GET", "/status", true, { toString() { reentUserCalls++; xRe.open("POST", "/api/reent-inner"); return "u"; } });
    xRe.send();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(reentUserCalls, 1, "username.toString() MUST be invoked exactly once");
    assert.deepEqual(
      sendRecords.map((r) => [r.m, r.u, Boolean(r.headers["x-vb-ticket"])]),
      [["GET", "/status", false]],
      `Outer open('/status') MUST remain active at send() without protected ticket (got ${JSON.stringify(sendRecords)})`
    );

    // Native open() arity, null URL, and explicit third-argument undefined (sync) semantics MUST be preserved!
    const xSem = new cleanXhrVm.XMLHttpRequest();
    assert.throws(() => xSem.open("GET"), /2 arguments required/);
    openRecords.length = 0;
    xSem.open("GET", null);
    xSem.open("GET", "/sync-undef", undefined);
    assert.deepEqual(openRecords.slice(-2).map((r) => [r.m, r.u, r.a]), [
      ["GET", "null", true],
      ["GET", "/sync-undef", false],
    ]);

    // Pre-load missing/throwing WeakMap MUST still gate async protected XHRs (with attested send & zero unattested protected sends), while fallback is authoritative on set failure & never evicts active requests!
    let noWmTicketFetches = 0;
    sendRecords.length = 0;
    const noWmVm = vm.createContext({
      WeakMap: function ThrowingWeakMap() { throw new Error("wm_ctor_fail"); },
      TextEncoder, TextDecoder, Headers, URL, AbortController, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: makeMockXhrClass(),
      fetch: async (u, init) => {
        if (String(u).includes("/__veilbreak/ticket")) { noWmTicketFetches++; return new Response('{"ticket":"tk-wm","challenge":"ch-wm","difficulty":0}', { status: 200 }); }
        const headers = {};
        if (init && init.headers) init.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
        sendRecords.push({ idx: 999, m: init.method, u: String(u), a: true, headers });
        return new Response("ok", { status: 200 });
      },
      performance: { now: () => 1000, getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    noWmVm.window = noWmVm;
    vm.runInContext(buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), noWmVm);
    const xNoWmPub = new noWmVm.XMLHttpRequest();
    xNoWmPub.open("GET", "/public");
    xNoWmPub.send();
    const xNoWmProt = new noWmVm.XMLHttpRequest();
    xNoWmProt.open("POST", "/api/protected");
    xNoWmProt.send("{}");
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(noWmTicketFetches >= 1, true, "Protected XHR without WeakMap MUST fetch ticket attestation");
    assert.deepEqual(
      sendRecords.map((r) => ({ u: r.u, tk: r.headers["x-vb-ticket"] || null, hasAttest: Boolean(r.headers["x-vb-attest"]) })),
      [
        { u: "/public", tk: null, hasAttest: false },
        { u: "https://app.example/api/protected", tk: "tk-wm", hasAttest: true },
      ],
      `Fallback XHR MUST send /public natively and MUST NOT send /api/protected without attestation (got ${JSON.stringify(sendRecords)})`
    );

    // Fallback record MUST stay authoritative if WeakMap.set succeeds first then fails on subsequent open(), and unreleased active fallback slots MUST never be silently evicted past capacity!
    let wmLastResolve = null;
    let wmThrowVm = (() => {
      let tkN = 0;
      const RealWm = WeakMap;
      const ctx = vm.createContext({
        WeakMap: null,
        TextEncoder, TextDecoder, Headers, URL, AbortController, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
        Event: class Event { constructor(t) { this.type = t; } },
        ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
        XMLHttpRequest: makeMockXhrClass(),
        fetch: (u, init) => {
          if (String(u).includes("/__veilbreak/ticket")) return Promise.resolve(new Response(`{"ticket":"tk-fb-${++tkN}","challenge":"ch","difficulty":0}`, { status: 200 }));
          const headers = {};
          if (init && init.headers) init.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
          sendRecords.push({ idx: 999, m: init.method, u: String(u), a: true, headers });
          return new Promise((r) => { wmLastResolve = () => r(new Response("ok", { status: 200 })); });
        },
        performance: { now: () => 1000, getEntriesByType: () => [] },
        document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
        navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
        location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
        screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
        innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
      });
      ctx.window = ctx;
      ctx.__failWmSet = false;
      class FailSwitchWeakMap extends RealWm {
        set(k, v) {
          if (ctx.__failWmSet) throw new Error("wm_set_fail");
          return super.set(k, v);
        }
      }
      ctx.WeakMap = FailSwitchWeakMap;
      vm.runInContext(buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), ctx);
      return ctx;
    })();
    sendRecords.length = 0;
    const xAuth = new wmThrowVm.XMLHttpRequest();
    xAuth.open("GET", "/pub-first");
    wmThrowVm.__failWmSet = true;
    xAuth.open("POST", "/api/authoritative-fb");
    xAuth.send("{}");
    await new Promise((r) => setTimeout(r, 25));
    assert.deepEqual(
      sendRecords.map((r) => ({ u: r.u, tk: r.headers["x-vb-ticket"] || null })),
      [{ u: "https://app.example/api/authoritative-fb", tk: "tk-fb-1" }],
      `Fallback record after WeakMap.set failure MUST take precedence over prior WeakMap entry (got ${JSON.stringify(sendRecords)})`
    );
    wmLastResolve();
    await new Promise((r) => setTimeout(r, 15));
    // abort() after open() (still OPENED before send()) in fallback storage MUST retain protected classification on subsequent send()!
    sendRecords.length = 0;
    const xOpenAbort = new wmThrowVm.XMLHttpRequest();
    xOpenAbort.open("POST", "/api/abort-before-send");
    xOpenAbort.abort();
    xOpenAbort.send("{}");
    await new Promise((r) => setTimeout(r, 25));
    assert.deepEqual(
      sendRecords.map((r) => ({ u: r.u, hasTk: Boolean(r.headers["x-vb-ticket"]) })),
      [{ u: "https://app.example/api/abort-before-send", hasTk: true }],
      `abort() while XHR remains OPENED MUST retain protection metadata for subsequent send() (got ${JSON.stringify(sendRecords)})`
    );
    wmLastResolve();
    await new Promise((r) => setTimeout(r, 15));

    // 600 failing unprotected async sends in fallback mode MUST NOT exhaust fallback slots, while immediately retrying an XHR preserves classification!
    const xPubFail = new wmThrowVm.XMLHttpRequest();
    xPubFail.open("POST", "/public-retry");
    assert.throws(() => xPubFail.send({ toString() { throw new Error("body_boom"); } }), /body_boom/);
    xPubFail.send("retry-ok");
    wmThrowVm.XMLHttpRequest.lastSent.completeLoad();
    for (let k = 0; k < 600; k++) {
      const h = new wmThrowVm.XMLHttpRequest();
      h.open("POST", `/public-fail-${k}`, true);
      try { h.send({ toString() { throw new Error("boom"); } }); } catch {}
    }

    const activeHandles = [];
    for (let k = 0; k < 512; k++) {
      const h = new wmThrowVm.XMLHttpRequest();
      h.open("GET", `/api/slot-${k}`);
      activeHandles.push(h);
    }
    const overflowXhr = new wmThrowVm.XMLHttpRequest();
    assert.throws(() => overflowXhr.open("GET", "/api/overflow"), /metadata storage full/, "513th active protected fallback XHR MUST reject explicitly rather than evicting open slots");
    activeHandles[0].send();
    await new Promise((r) => setTimeout(r, 25));
    wmLastResolve();
    await new Promise((r) => setTimeout(r, 15));
    overflowXhr.open("GET", "/api/reclaimed");

    // Missing timers MUST skip navigator.permissions.query cleanly so a rejecting permissions API causes zero unhandledRejection!
    let permQueries = 0;
    const noTimerPermVm = makeVb31({
      withFullProbes: false,
      preLoadHook: `
        window.setTimeout = undefined;
        window.clearTimeout = undefined;
        window.Notification = { permission: "default" };
        navigator.permissions = { query: () => { globalThis.__permCalls = (globalThis.__permCalls || 0) + 1; return Promise.reject(new Error("perm_boom")); } };
      `,
    });
    const permRes = await noTimerPermVm.VeilBreak.verify({ mode: "strict", antiCdp: false });
    permQueries = noTimerPermVm.__permCalls || 0;
    assert.equal(permRes.details.engineCoherenceLie, false);
    assert.equal(permQueries, 0, "Missing _setTimeout MUST skip navigator.permissions.query so rejections are never left unhandled");

    // 6) Pass-7 XHR Regressions:
    // (a) Unprotected abort() emits single native abort+loadend (no wrapper duplicate)
    {
      let reqPhase = "ok";
      let rej1Cb = null;
      let p7ApiResolve = null;
      let nativeAbortCalls = 0;
      let nativeSendCalls = 0;
      const activeFetch = (u) => {
        if (!String(u).includes("/__veilbreak/ticket")) {
          nativeSendCalls += 1;
          return new Promise((r) => { p7ApiResolve = () => r(new Response("ok", { status: 200 })); });
        }
        if (reqPhase === "ok") return Promise.resolve(new Response('{"ticket":"tk-p7","challenge":"ch-p7","difficulty":0}', { status: 200 }));
        if (reqPhase === "fail1") return new Promise((_res, rej) => { rej1Cb = rej; });
        return Promise.resolve(new Response('{"ticket":"tk-second","challenge":"ch-second","difficulty":0}', { status: 200 }));
      };
      const BaseMockXhrP7 = makeMockXhrClass();
      const MockXhrP7 = class extends BaseMockXhrP7 {
        send(body) {
          nativeSendCalls += 1;
          return super.send(body);
        }
        abort() {
          const wasActive = this._inFlightSend || this.readyState >= 2;
          nativeAbortCalls += 1;
          super.abort();
          if (wasActive) {
            this.dispatchEvent({ type: "abort", lengthComputable: false, loaded: 0, total: 0 });
            this.dispatchEvent({ type: "loadend", lengthComputable: false, loaded: 0, total: 0 });
          }
        }
      };
      const xVm = vm.createContext({
        WeakMap,
        TextEncoder, Headers, URL, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
        Event: class Event { constructor(t) { this.type = t; } },
        ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
        XMLHttpRequest: MockXhrP7,
        fetch: (...a) => activeFetch(...a),
        performance: { now: () => 1000, getEntriesByType: () => [] },
        document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
        navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
        location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
        screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
        innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
      });
      xVm.window = xVm;
      vm.runInContext(buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), xVm);

      const xPubAbort = new xVm.XMLHttpRequest();
      let pubAborts = 0;
      let pubLoadEnds = 0;
      xPubAbort.addEventListener("abort", () => { pubAborts += 1; });
      xPubAbort.addEventListener("loadend", () => { pubLoadEnds += 1; });
      xPubAbort.open("GET", "/public");
      xPubAbort.send();
      xPubAbort.abort();
      assert.equal(nativeAbortCalls, 1, "Unprotected XHR abort MUST invoke native abort once");
      assert.equal(xPubAbort.readyState, 0, "Unprotected XHR abort MUST transition active request to UNSENT (0)");
      assert.equal(pubAborts, 1, "Native abort MUST deliver exactly one abort event (no wrapper duplicate)");
      assert.equal(pubLoadEnds, 1, "Native abort MUST deliver exactly one loadend event (no wrapper duplicate)");

      // (b) Throwing Promise[Symbol.species] getter MUST NOT strand active XHR send() state
      const p7Res = await (async () => {
        vm.runInContext('Object.defineProperty(Promise, Symbol.species, { get() { throw new Error("species_boom"); }, configurable: true });', xVm);
        const xSp = new xVm.XMLHttpRequest();
        let spLoaded = false;
        xSp.addEventListener("loadend", () => { spLoaded = true; });
        xSp.open("POST", "/api/species");
        xSp.send("{}");
        await new Promise((r) => setTimeout(r, 25));
        p7ApiResolve();
        await new Promise((r) => setTimeout(r, 15));
        return { spLoaded, rs: xSp.readyState };
      })();
      assert.equal(p7Res.spLoaded, true, "Throwing Promise[Symbol.species] MUST still complete protected XHR cleanly");
      assert.equal(p7Res.rs, 4);

      // (c) Stale ticket rejection from aborted first attempt resets XHR to UNSENT (requiring reopen) and MUST NOT cancel replacement request!
      reqPhase = "fail1";
      const xRetry = new xVm.XMLHttpRequest();
      let retryAborts = 0;
      xRetry.addEventListener("abort", () => { retryAborts += 1; });
      xRetry.open("POST", "/api/retry");
      xRetry.send("first");
      xRetry.abort();
      assert.equal(xRetry.readyState, 0, "Aborting pending protected XHR MUST transition visible readyState to UNSENT (0)");
      assert.throws(() => xRetry.send("second"), /InvalidStateError/, "Sending again after aborting active request without open() MUST throw InvalidStateError");
      reqPhase = "ok2";
      const sendsBeforeRetry = nativeSendCalls;
      xRetry.open("POST", "/api/retry");
      xRetry.send("second");
      assert.equal(typeof rej1Cb, "function", "First attempt ticket fetch must be active");
      rej1Cb(new Error("first_rejected_late"));
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(nativeSendCalls - sendsBeforeRetry, 1, `Replacement XHR MUST reach native send() exactly once before abort (delta=${nativeSendCalls - sendsBeforeRetry})`);
      xRetry.abort();
      assert.equal(retryAborts, 2, `Late rejection from aborted 1st attempt MUST NOT clear 2nd attempt state (aborts=${retryAborts})`);
    }
  }

  // 5) Availability LOW #4: iPadOS 13+ desktop-mode WKWebView UA (Macintosh + AppleWebKit + maxTouchPoints > 1, no Safari/iPad token) gets ATP Canvas2D exemption!
  const IPADOS_WKWV_UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)";
  const ipadRes = await makeVb31({
    withFullProbes: true,
    ua: IPADOS_WKWV_UA,
    platform: "MacIntel",
    maxTouchPoints: 5,
    canvasNoise: true,
  }).VeilBreak.verify({ mode: "strict", antiCdp: true });
  assert.ok(ipadRes.details.canvas2dUniqueColors > 1, `iPadOS Canvas2D fixture MUST reach readback and measure >1 colors (got ${ipadRes.details.canvas2dUniqueColors})`);
  assert.equal(ipadRes.details.canvas2dRepeatDiff, 0, "iPadOS ATP fixture MUST be deterministic across repeats");
  assert.equal(ipadRes.blocked, false, `iPadOS desktop-mode WKWebView deterministic ATP Canvas2D farbling MUST stay 0-FP (reasons=${ipadRes.reasons})`);

  // (d) Fallback completed XHR preserves DONE -> send() without open() throws InvalidStateError; new open() clears it;
  //     AND superseded WeakMap meta is NEVER resurrected after idle fallback slot reclamation!
  {
    let wmFail = false;
    const RealWm2 = WeakMap;
    const fbSendRecords = [];
    class FbXhr {
      constructor() { this.readyState = 0; this.status = 0; this.responseText = ""; this._l = {}; this._h = {}; }
      addEventListener(t, fn) { (this._l[t] = this._l[t] || []).push(fn); }
      removeEventListener(t, fn) { if (this._l[t]) this._l[t] = this._l[t].filter((f) => f !== fn); }
      dispatchEvent(ev) { for (const f of [...(this._l[ev.type] || [])]) f.call(this, ev); }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader(k, v) { this._h[k.toLowerCase()] = v; }
      send(b) {
        fbSendRecords.push({ m: this._m, u: this._u, h: { ...this._h }, b });
        FbXhr.last = this;
      }
      abort() { this.readyState = 0; }
      complete() { this.readyState = 4; this.status = 200; this.responseText = "ok"; if (this.onload) this.onload(); }
    }
    let wmSetOk = 0;
    let wmSetErr = 0;
    class FlakyWm extends RealWm2 {
      get(k) { return super.get(k); }
      set(k, v) {
        if (wmFail) {
          wmSetErr++;
          throw new Error("wm_fail");
        }
        wmSetOk++;
        return super.set(k, v);
      }
    }
    let fbApiResolve = null;
    const fbVm = vm.createContext({
      WeakMap: FlakyWm,
      TextEncoder, TextDecoder, Headers, URL, AbortController, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: FbXhr,
      fetch: (u, init) => {
        if (String(u).includes("/__veilbreak/ticket")) return Promise.resolve(new Response('{"ticket":"tk-fb","challenge":"ch-fb","difficulty":0}', { status: 200 }));
        const h = {};
        if (init && init.headers) init.headers.forEach((v, k) => { h[k.toLowerCase()] = v; });
        fbSendRecords.push({ m: init.method, u: String(u), h, b: init.body });
        return new Promise((r) => { fbApiResolve = () => r(new Response("ok", { status: 200 })); });
      },
      performance: { now: () => 1000, getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    fbVm.window = fbVm;
    vm.runInContext(buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), fbVm);

    // First complete a protected request in fallback mode -> subsequent send() without open() MUST throw InvalidStateError
    wmFail = true;
    const xDone = new fbVm.XMLHttpRequest();
    xDone.open("POST", "/api/once");
    xDone.send("a");
    await new Promise((r) => setTimeout(r, 25));
    fbApiResolve();
    await new Promise((r) => setTimeout(r, 15));
    assert.throws(() => xDone.send("again"), /InvalidStateError|OPENED/, "Completed fallback XHR MUST reject send() without a new open()");
    xDone.open("GET", "/public-after-done");
    xDone.send();
    assert.equal(fbSendRecords[fbSendRecords.length - 1].u, "/public-after-done");

    // Store protected meta1 in WeakMap -> enable wmFail -> open public meta2 (goes to fallback) -> reclaim fallback slot -> MUST NOT resurrect meta1 AND MUST send /public-newer once without attestation!
    wmFail = false;
    const xRes = new fbVm.XMLHttpRequest();
    const okBefore = wmSetOk;
    xRes.open("POST", "/api/stale-wm");
    assert.equal(wmSetOk > okBefore, true, "Initial open MUST succeed against WeakMap storage");
    wmFail = true;
    const errBefore = wmSetErr;
    xRes.open("GET", "/public-newer");
    assert.equal(wmSetErr > errBefore, true, "Replacement open MUST trigger WeakMap set failure into fallback");
    for (let k = 0; k < 520; k++) {
      const tmp = new fbVm.XMLHttpRequest();
      tmp.open("GET", `/pub-reclaim-${k}`);
    }
    fbSendRecords.length = 0;
    xRes.send();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(fbSendRecords.filter((r) => String(r.u).includes("/api/stale-wm")).length, 0, "Superseded WeakMap record MUST NEVER resurrect after fallback slot reclamation");
    const newerRecs = fbSendRecords.filter((r) => r.u === "/public-newer");
    assert.equal(newerRecs.length, 1, "Replacement /public-newer request MUST execute cleanly once");
    assert.equal(newerRecs[0].h["x-vb-attest"], undefined, "Replacement /public-newer request MUST NOT carry protected attestation headers");
  }

  // Pass 8 XHR regressions: (1) _wmSet without _wmGet uses fallback & attests, (2) second send() while in-flight throws InvalidStateError,
  // (3) post-ticket send() throw emits error+loadend & completes state, (4) abort() inside load listener emits zero abort/extra loadend
  {
    const sends = [];
    class P8Xhr {
      constructor() { this.readyState = 0; this.status = 0; this._h = {}; this._l = {}; }
      addEventListener(ev, fn) { (this._l[ev] ||= []).push(fn); }
      dispatchEvent(ev) { for (const fn of this._l[ev.type] || []) fn.call(this, ev); }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader(k, v) { this._h[k.toLowerCase()] = v; }
      send(body) {
        if (body === "__THROW_IN_INNER_SEND__") throw new Error("inner_send_boom");
        sends.push({ m: this._m, u: this._u, h: { ...this._h } });
        P8Xhr.last = this;
        this.readyState = 2;
      }
      abort() { this.readyState = 0; }
      complete() { this.readyState = 4; this.status = 200; this.responseText = "ok"; if (this.onload) this.onload(); }
    }
    class SetOnlyWm {
      set() {}
    }
    SetOnlyWm.prototype.get = undefined;
    let resolveTicket = null;
    let p8ApiResolve = null;
    const p8Vm = vm.createContext({
      WeakMap: SetOnlyWm,
      TextEncoder, TextDecoder, Headers, URL, AbortController, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: P8Xhr,
      fetch: (u, init) => {
        if (String(u).includes("/__veilbreak/ticket")) {
          return new Promise((r) => {
            resolveTicket = () => r(new Response('{"ticket":"tk-p8","challenge":"ch-p8","difficulty":0}', { status: 200 }));
          });
        }
        if (init && init.body === "__THROW_IN_INNER_SEND__") throw new Error("inner_send_boom");
        const h = {};
        if (init && init.headers) init.headers.forEach((v, k) => { h[k.toLowerCase()] = v; });
        sends.push({ m: init.method, u: String(u), h });
        return new Promise((r) => { p8ApiResolve = () => r(new Response("ok", { status: 200 })); });
      },
      performance: { now: () => 1000, getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    p8Vm.window = p8Vm;
    vm.runInContext(buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), p8Vm);

    // 1 + 2: WeakMap with _wmSet but missing _wmGet falls back to attested flow + concurrent send() throws InvalidStateError
    const x1 = new p8Vm.XMLHttpRequest();
    x1.open("POST", "/api/p8-concurrent");
    x1.send("one");
    assert.throws(() => x1.send("two"), /InvalidStateError/, "Second protected send() while first is pending ticket MUST throw InvalidStateError");
    resolveTicket();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(sends.length, 1, "Fallback-stored XHR with missing WeakMap.get MUST still attest and send once");
    assert.equal(sends[0].h["x-vb-ticket"], "tk-p8");

    // 4: abort() inside load listener on completed XHR MUST suppress synthetic abort while preserving loadend
    const evs = [];
    x1.addEventListener("load", () => { evs.push("load"); x1.abort(); });
    x1.addEventListener("abort", () => evs.push("abort"));
    x1.addEventListener("loadend", () => evs.push("loadend"));
    p8ApiResolve();
    await new Promise((r) => setTimeout(r, 15));
    assert.deepEqual(evs, ["load", "loadend"], "Calling abort() during load listener MUST suppress abort while still emitting loadend");
    assert.equal(x1.readyState, 0, "Calling abort() during load listener MUST transition XHR to UNSENT (0)");

    // 3: inner origSend throw inside fulfilled continuation emits error + loadend and marks completed
    const xThrow = new p8Vm.XMLHttpRequest();
    const xThrowEvs = [];
    xThrow.addEventListener("error", () => xThrowEvs.push("error"));
    xThrow.addEventListener("loadend", () => xThrowEvs.push("loadend"));
    xThrow.open("POST", "/api/p8-throw");
    xThrow.send("__THROW_IN_INNER_SEND__");
    resolveTicket();
    await new Promise((r) => setTimeout(r, 25));
    assert.deepEqual(xThrowEvs, ["error", "loadend"], "Throw inside fulfilled protected XHR continuation MUST emit error + loadend");
    assert.equal(xThrow.readyState, 4);
    assert.throws(() => xThrow.send("after"), /InvalidStateError/, "Failed post-ticket XHR MUST stay completed and reject resend");
  }

  // Pass 9 XHR regressions: terminal dispatch slot pin, monitor fallback-full pass-through, and public slot reclamation when loadend stops propagation
  {
    class NoWm {}
    // (a) Pin completing slot across readystatechange(4) when 512 fallback slots are full
    class CapPinXhr {
      constructor() { this.readyState = 0; this.status = 0; this._l = {}; }
      addEventListener(ev, fn) { (this._l[ev] ||= []).push(fn); }
      dispatchEvent(ev) { for (const fn of this._l[ev.type] || []) fn.call(this, ev); }
      open() { this.readyState = 1; }
      setRequestHeader() {}
      send() { CapPinXhr.last = this; this.readyState = 2; }
      abort() { this.readyState = 0; }
      complete() { this.readyState = 4; this.status = 200; this.responseText = "ok"; if (this.onload) this.onload(); }
    }
    let pinApiResolve = null;
    const pin2Vm = vm.createContext({
      WeakMap: NoWm, TextEncoder, TextDecoder, Headers, URL, AbortController, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: CapPinXhr,
      fetch: (u) => {
        if (String(u).includes("/__veilbreak/ticket")) return Promise.resolve(new Response('{"ticket":"tk-pin","challenge":"ch-pin","difficulty":0}', { status: 200 }));
        return new Promise((r) => { pinApiResolve = () => r(new Response("ok", { status: 200 })); });
      },
      performance: { now: () => 1000, getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    pin2Vm.window = pin2Vm;
    vm.runInContext(buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), pin2Vm);
    const x2 = new pin2Vm.XMLHttpRequest();
    const ev2 = [];
    x2.open("POST", "/api/pin2");
    x2.send("1");
    await new Promise((r) => setTimeout(r, 25));
    for (let k = 0; k < 511; k++) {
      const f = new pin2Vm.XMLHttpRequest();
      f.open("POST", `/api/fill2-${k}`);
    }
    let evictThrown = false;
    x2.addEventListener("readystatechange", () => {
      if (x2.readyState === 4) {
        assert.throws(() => {
          const extra = new pin2Vm.XMLHttpRequest();
          extra.open("GET", "/pub-trigger-evict-2");
        }, /metadata storage full/, "Pinned slot MUST throw capacity error on 513th open inside terminal readystatechange");
        evictThrown = true;
      }
    });
    x2.addEventListener("load", () => ev2.push("load"));
    x2.addEventListener("loadend", () => ev2.push("loadend"));
    pinApiResolve();
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(evictThrown, true, "Terminal capacity assertion MUST execute inside readystatechange");
    assert.deepEqual(ev2, ["load", "loadend"], "Terminal event dispatch MUST pin completing slot against concurrent open() eviction");
    const postLoadendXhr = new pin2Vm.XMLHttpRequest();
    postLoadendXhr.open("GET", "/pub-after-loadend");

    // (b) Monitor mode: full fallback storage MUST allow public & protected XHRs through via native open()+send()
    const monSends = [];
    class MonXhr {
      constructor() { this.readyState = 0; this._u = ""; this._l = {}; }
      addEventListener(ev, fn) { (this._l[ev] ||= []).push(fn); }
      dispatchEvent(ev) { for (const fn of this._l[ev.type] || []) fn.call(this, ev); }
      open(_m, u) { this._u = u; this.readyState = 1; }
      setRequestHeader() {}
      send() { monSends.push(this._u); }
      abort() { this.readyState = 0; }
    }
    const monVm = vm.createContext({
      WeakMap: NoWm, TextEncoder, Headers, URL, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: MonXhr,
      fetch: () => new Promise(() => {}),
      performance: { now: () => 1000, getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    monVm.window = monVm;
    vm.runInContext(buildBrowserGateScript({ defaultMode: "monitor", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), monVm);
    for (let k = 0; k < 512; k++) {
      const f = new monVm.XMLHttpRequest();
      f.open("POST", `/api/full-${k}`);
    }
    const monPub = new monVm.XMLHttpRequest();
    monPub.open("GET", "/pub-overflow");
    monPub.send();
    assert.deepEqual(monSends, ["/pub-overflow"], "Monitor-mode public XHR MUST pass through when fallback storage is full");
    const monProt = new monVm.XMLHttpRequest();
    monProt.open("POST", "/api/prot-overflow");
    monProt.send('{"x":1}');
    assert.deepEqual(monSends, ["/pub-overflow", "/api/prot-overflow"], "Monitor-mode protected XHR MUST pass through natively exactly once when fallback storage is full");

    // (c) Public async XHRs whose loadend cleanup was stopped MUST still reclaim once readyState === 4
    const pubSends = [];
    class PubReclaimXhr {
      constructor() { this.readyState = 0; this._l = {}; }
      addEventListener(ev, fn) { (this._l[ev] ||= []).push(fn); }
      dispatchEvent(ev) {
        let stopped = false;
        const evObj = { ...ev, stopImmediatePropagation() { stopped = true; } };
        for (const fn of this._l[ev.type] || []) {
          fn.call(this, evObj);
          if (stopped) break;
        }
      }
      open(_m, u) { this._u = u; this.readyState = 1; }
      setRequestHeader() {}
      send() { pubSends.push(this._u); this.readyState = 4; this.dispatchEvent({ type: "loadend" }); }
      abort() { this.readyState = 0; }
    }
    const pubVm = vm.createContext({
      WeakMap: NoWm, TextEncoder, Headers, URL, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: PubReclaimXhr,
      fetch: async () => new Response("{}", { status: 200 }),
      performance: { now: () => 1000, getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    pubVm.window = pubVm;
    vm.runInContext(buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false }), pubVm);
    for (let k = 0; k < 520; k++) {
      const px = new pubVm.XMLHttpRequest();
      px.addEventListener("loadend", (e) => e.stopImmediatePropagation());
      px.open("GET", `/pub-stop-${k}`);
      px.send();
    }
    assert.equal(pubSends.length, 520, "Completed public fallback XHR slots MUST reclaim even if app stops loadend propagation");
  }

  // 10) Pass-10 regressions: worker revokeObjectURL guard, post-scan timer tamper detection,
  //     completed protected XHR reopen readystatechange, pending XHR setRequestHeader rejection + single coercion,
  //     and withTimeout scheduling-exception + probe-rejection safety
  {
    const script = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false });
    // (a) Missing revokeObjectURL skips Worker allocation rather than leaking unrevokable Blob URL
    let blobsCreated = 0;
    let workersConstructed = 0;
    const noRevokeVm = vm.createContext({
      TextEncoder, Headers, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
      URL: class URL { static createObjectURL() { blobsCreated++; return "blob:leak"; } },
      Blob: class Blob {},
      Worker: class Worker { constructor() { workersConstructed++; } },
      performance: { now: () => 1000, getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      addEventListener() {},
    });
    noRevokeVm.window = noRevokeVm;
    vm.runInContext(script, noRevokeVm);
    const nrRes = await noRevokeVm.VeilBreak.verify({ mode: "strict", antiCdp: false });
    assert.equal(blobsCreated, 0, "Missing revokeObjectURL MUST NOT allocate Worker Blob URL");
    assert.equal(workersConstructed, 0);
    assert.equal(nrRes.details.workerOk, false);

    // (b) Post-cold-scan timer hijack catches NATIVE_FUNCTION_TAMPERED on cached verify() without rerunning hardware probes
    const timerTamperVm = makeVb31({ withFullProbes: true });
    const firstClean = await timerTamperVm.VeilBreak.verify({ mode: "strict", antiCdp: true });
    assert.equal(firstClean.blocked, false, `First clean verify MUST pass (got ${JSON.stringify(firstClean.reasons)})`);
    assert.equal(firstClean.reasons.includes("NATIVE_FUNCTION_TAMPERED"), false);
    const probesBefore = timerTamperVm._probeStats();
    timerTamperVm.setTimeout = function lateTimerHijack(fn, ms) { return setTimeout(fn, ms); };
    const lateTimerRes = await timerTamperVm.VeilBreak.verify({ mode: "strict", antiCdp: true });
    assert.deepEqual(timerTamperVm._probeStats(), probesBefore, "Second verify MUST reuse cached hardware probes!");
    assert.ok(lateTimerRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), "Post-cold-scan timer hijack MUST trigger NATIVE_FUNCTION_TAMPERED in verify()");

    // (c) Throwing setTimeout still guards deadline-backed probes so a post-verify rejection causes zero unhandledRejection
    let unhandledErr = null;
    const onUnhandled = (err) => { unhandledErr = err; };
    process.on("unhandledRejection", onUnhandled);
    try {
      const badTimerVm = makeVb31({
        withFullProbes: false,
        preLoadHook: `
          window.Notification = { permission: "default" };
          navigator.permissions = {
            query: () => new Promise((_res, rej) => { globalThis.__permRej = rej; }),
          };
          window.setTimeout = () => {
            globalThis.__timerAttempts = (globalThis.__timerAttempts || 0) + 1;
            throw new Error("timer_boom");
          };
        `,
      });
      const badVmRes = await badTimerVm.VeilBreak.verify({ mode: "strict", antiCdp: false });
      assert.equal(typeof badVmRes.blocked, "boolean");
      assert.ok((badTimerVm.__timerAttempts || 0) >= 1, "Deadline-backed probe MUST attempt timeout scheduling");
      assert.equal(typeof badTimerVm.__permRej, "function", "Permissions probe MUST run and yield deferred reject");
      badTimerVm.__permRej(new Error("late_perm_boom"));
      await new Promise((r) => setTimeout(r, 20));
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
    assert.equal(unhandledErr, null, "Throwing setTimeout MUST NOT leave deferred probe rejection unhandled");

    // (d) Protected XHR: reopen DONE -> OPENED fires readystatechange (without duplicating when native fires),
    //     and setRequestHeader coerces stateful value once + throws InvalidStateError once send() starts!
    class ReuseXhr10 {
      constructor() {
        this._l = {};
        this._reqHeaders = {};
        this.readyState = 0;
        this.status = 0;
        this.responseType = "";
        this.withCredentials = false;
        this.timeout = 0;
        this.upload = { addEventListener() {}, dispatchEvent() {} };
      }
      addEventListener(ev, fn) { (this._l[ev] ||= []).push(fn); }
      dispatchEvent(ev) { for (const fn of this._l[ev.type] || []) fn.call(this, ev); }
      open(m, u) {
        if (!/^[A-Za-z!#$%&'*+.^_`|~-]+$/.test(String(m || ""))) throw new Error("SyntaxError: Invalid HTTP method");
        this.readyState = 1;
        this._u = String(u);
        this._reqHeaders = {};
        if (ReuseXhr10.nativeDispatchRs) this.dispatchEvent({ type: "readystatechange" });
      }
      setRequestHeader(k, v) { this._reqHeaders[String(k).toLowerCase()] = String(v); }
      send() { ReuseXhr10.lastSent = this; this.readyState = 2; }
      completeLoad(status = 200) {
        this.readyState = 4; this.status = status;
        if (typeof this.onload === "function") this.onload();
        this.dispatchEvent({ type: "load", lengthComputable: false, loaded: 0, total: 0 });
        this.dispatchEvent({ type: "loadend", lengthComputable: false, loaded: 0, total: 0 });
      }
      abort() { this.readyState = 0; }
      getAllResponseHeaders() { return ""; }
      getResponseHeader() { return null; }
    }
    let r10Pending = null;
    const rVm10 = vm.createContext({
      WeakMap, TextEncoder, Headers, URL, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: ReuseXhr10,
      fetch: async (u, init) => {
        const s = typeof u === "string" ? u : u.url;
        if (s.includes("/__veilbreak/ticket")) {
          return new Response('{"ticket":"tk-10","challenge":"ch-10","difficulty":0}', { status: 200 });
        }
        const reqHdrs = Object.fromEntries(new Headers(init && init.headers).entries());
        return new Promise((resolve) => {
          r10Pending = {
            _reqHeaders: reqHdrs,
            completeLoad(status = 200) { resolve(new Response("{}", { status })); },
          };
          ReuseXhr10.lastSent = r10Pending;
        });
      },
      performance: { now: () => 1000, getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    rVm10.window = rVm10;
    vm.runInContext(script, rVm10);
    const xr = new rVm10.XMLHttpRequest();
    let rsEvents = [];
    xr.addEventListener("readystatechange", () => rsEvents.push(xr.readyState));
    xr.open("POST", "/api/first");
    let hdrStrCalls = 0;
    xr.setRequestHeader("X-Custom", { toString() { hdrStrCalls += 1; return `val-${hdrStrCalls}`; } });
    assert.equal(hdrStrCalls, 1, "Stateful header object MUST coerce only once");
    xr.send("{}");
    assert.throws(() => xr.setRequestHeader("X-Late", "1"), /InvalidStateError/, "setRequestHeader while protected send ticket is pending MUST throw InvalidStateError");
    await new Promise((r) => setTimeout(r, 25));
    ReuseXhr10.lastSent.completeLoad();
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(xr.readyState, 4);
    assert.equal(ReuseXhr10.lastSent._reqHeaders["x-custom"], "val-1", "Inner XHR MUST receive exact header string native XHR accepted");
    rsEvents.length = 0;
    assert.throws(() => xr.open("INV ALID", "/api/bad"));
    assert.equal(xr.readyState, 4, "Throwing open() MUST leave previous visible state unchanged");
    xr.open("POST", "/api/second");
    assert.equal(xr.readyState, 1);
    assert.deepEqual(rsEvents, [1], "Reopening completed protected XHR MUST dispatch readystatechange(1) once");
    xr.send("{}");
    await new Promise((r) => setTimeout(r, 25));
    ReuseXhr10.lastSent.completeLoad();
    await new Promise((r) => setTimeout(r, 25));
    rsEvents.length = 0;
    ReuseXhr10.nativeDispatchRs = true;
    xr.open("POST", "/api/third");
    assert.deepEqual(rsEvents, [1], "Reopening when native open() already fires readystatechange MUST NOT duplicate");
    ReuseXhr10.nativeDispatchRs = false;
  }

  // 11) Pass-11 regressions: HEADERS_RECEIVED reopen readystatechange, completed protected abort -> UNSENT (0),
  //     full-operation XHR timeout across stalled ticket fetch, responseType="blob" 403 retry safety, and monitor fallback sync error notification
  {
    const strictScript = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false });
    class Pass11Xhr {
      constructor() {
        this._l = {};
        this._reqHeaders = {};
        this._rs = 0;
        this.status = 0;
        this.responseType = "";
        this.withCredentials = false;
        this.timeout = 0;
        this._ct = "";
        this.upload = { addEventListener() {}, dispatchEvent() {} };
      }
      get readyState() { return this._rs; }
      set readyState(v) { this._rs = v; }
      addEventListener(ev, fn) { (this._l[ev] ||= []).push(fn); }
      removeEventListener(ev, fn) { if (this._l[ev]) this._l[ev] = this._l[ev].filter((f) => f !== fn); }
      dispatchEvent(ev) { for (const fn of (this._l[ev.type] || []).slice()) fn.call(this, ev); }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; Pass11Xhr.opens.push({ x: this, m, u }); }
      setRequestHeader(k, v) { this._reqHeaders[String(k).toLowerCase()] = String(v); }
      send() { Pass11Xhr.sends.push(this); this.readyState = 2; }
      abort() { if (this.readyState === 0) this.readyState = 0; }
      emitRs(rs, status = 200) { this.readyState = rs; this.status = status; if (typeof this.onreadystatechange === "function") this.onreadystatechange(); }
      complete(status = 200, ct = "", body = "{}") {
        this.readyState = 4; this.status = status; this._ct = ct; this.response = body; this.responseText = typeof body === "string" ? body : "";
        if (typeof this.onload === "function") this.onload();
      }
      getAllResponseHeaders() { return this._ct ? `content-type: ${this._ct}\r\n` : ""; }
      getResponseHeader(n) { return String(n).toLowerCase() === "content-type" ? (this._ct || null) : null; }
    }
    Pass11Xhr.opens = [];
    Pass11Xhr.sends = [];

    let stallTicket = false;
    let p11ApiSends = 0;
    let p11PendingSecond = null;
    const p11Vm = vm.createContext({
      WeakMap, TextEncoder, Headers, URL, Blob, AbortController, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: Pass11Xhr,
      fetch: async (u) => {
        const s = typeof u === "string" ? u : u.url;
        if (s.includes("/__veilbreak/ticket")) {
          if (stallTicket) return new Promise(() => {});
          return new Response('{"ticket":"tk-11","challenge":"ch-11","difficulty":0}', { status: 200 });
        }
        p11ApiSends += 1;
        if (s.includes("/api/first")) {
          return {
            status: 200, statusText: "OK", url: s, redirected: false, headers: new Headers(),
            body: { getReader: () => ({ read: () => new Promise(() => {}), cancel: async () => {} }) },
          };
        }
        if (s.includes("/api/second")) {
          return new Promise((resolve) => {
            p11PendingSecond = (status = 200) => resolve(new Response("{}", { status }));
          });
        }
        if (s.includes("/api/order")) {
          return {
            status: 403, statusText: "Forbidden", url: "https://app.example/api/order-v2", redirected: true,
            headers: new Headers({ "content-type": "application/json" }),
            arrayBuffer: async () => new ArrayBuffer(8),
          };
        }
        return new Response("{}", { status: 200 });
      },
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    p11Vm.window = p11Vm;
    vm.runInContext(strictScript, p11Vm);

    // (a) Reopen from HEADERS_RECEIVED (readyState === 2) fires readystatechange(1) once, and abort on completed XHR exposes readyState === 0 while keeping pending loadend
    const x1 = new p11Vm.XMLHttpRequest();
    const x1Rs = [];
    x1.addEventListener("readystatechange", () => x1Rs.push(x1.readyState));
    x1.open("POST", "/api/first");
    x1.send("{}");
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(x1.readyState, 2);
    x1Rs.length = 0;
    x1.open("POST", "/api/second");
    assert.equal(x1.readyState, 1);
    assert.deepEqual(x1Rs, [1], "Reopening from HEADERS_RECEIVED MUST dispatch readystatechange(1)");

    x1.send("{}");
    await new Promise((r) => setTimeout(r, 25));
    let rsAtLoadEnd = -1;
    let loadEndCount = 0;
    x1.addEventListener("load", () => x1.abort());
    x1.addEventListener("loadend", () => { loadEndCount++; rsAtLoadEnd = x1.readyState; });
    p11PendingSecond(200);
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(x1.readyState, 0, "Aborting completed protected XHR in load handler MUST expose UNSENT (0)");
    assert.equal(rsAtLoadEnd, 0, "Pending loadend after completed abort MUST observe UNSENT (0)");
    assert.equal(loadEndCount, 1);

    // Abort-before-send keeps OPENED (1)
    const xBeforeSend = new p11Vm.XMLHttpRequest();
    xBeforeSend.open("GET", "/api/pre-send");
    xBeforeSend.readyState = 1; // keep native OPENED semantics when inner hasn't sent
    xBeforeSend.abort();
    assert.equal(xBeforeSend.readyState, 1, "Abort before send MUST stay in OPENED (1)");

    // (b) Protected POST redirect + ordinary JSON 403 under responseType="blob" MUST NOT replay POST without VeilBreak marker
    const xBlob = new p11Vm.XMLHttpRequest();
    xBlob.open("POST", "/api/order");
    xBlob.responseType = "blob";
    const sendsBefore = p11ApiSends;
    xBlob.send('{"qty":1}');
    await new Promise((r) => setTimeout(r, 35));
    assert.equal(p11ApiSends - sendsBefore, 1, "Ordinary JSON 403 on responseType='blob' MUST NOT replay POST twice!");
    assert.equal(xBlob.status, 403);

    // (c) xhr.timeout = 45 expires cleanly even when /ticket fetch stalls indefinitely
    stallTicket = true;
    const xStall = new p11Vm.XMLHttpRequest();
    const stallEvents = [];
    xStall.addEventListener("timeout", () => stallEvents.push("timeout"));
    xStall.addEventListener("loadend", () => stallEvents.push("loadend"));
    xStall.open("GET", "/api/slow-ticket");
    xStall.timeout = 45;
    xStall.send();
    await new Promise((r) => setTimeout(r, 95));
    assert.deepEqual(stallEvents, ["timeout", "loadend"], "Stalled ticket fetch MUST emit single timeout followed by loadend");
    assert.equal(xStall.readyState, 4);
    stallTicket = false;

    // (d) Monitor mode fallback throwing synchronously on origSend emits error + loadend cleanly
    const monitorScript = buildBrowserGateScript({ defaultMode: "monitor", protectedPaths: ["/api"], basePath: "/__veilbreak", antiCdp: false });
    class MonThrowXhr extends Pass11Xhr {
      send(b) {
        if (b === "__THROW_MON_FALLBACK__") throw new Error("sync_body_fail");
        return super.send(b);
      }
    }
    const monVm = vm.createContext({
      WeakMap, TextEncoder, Headers, URL, console: { debug() {}, log() {} }, setTimeout, clearTimeout,
      Event: class Event { constructor(t) { this.type = t; } },
      ProgressEvent: class ProgressEvent { constructor(t, init = {}) { this.type = t; Object.assign(this, init); } },
      XMLHttpRequest: MonThrowXhr,
      fetch: (u, init) => {
        const s = typeof u === "string" ? u : u.url;
        if (s.includes("/__veilbreak/ticket")) return Promise.resolve(new Response("err", { status: 500 }));
        if (init && init.body === "__THROW_MON_FALLBACK__") throw new Error("sync_body_fail");
        return Promise.resolve(new Response("ok", { status: 200 }));
      },
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      document: { readyState: "complete", currentScript: null, baseURI: "https://app.example/", documentElement: { appendChild() {}, getAttribute: () => null }, createElement: () => ({ style: {}, remove() {} }), addEventListener() {} },
      navigator: { userAgent: CHROME_UA, platform: "Linux x86_64", webdriver: false, hardwareConcurrency: 8 },
      location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
      screen: { width: 1440, height: 900, availWidth: 1440, availHeight: 860 },
      innerWidth: 1200, innerHeight: 800, outerWidth: 1200, outerHeight: 880,
    });
    monVm.window = monVm;
    vm.runInContext(monitorScript, monVm);
    const xm = new monVm.XMLHttpRequest();
    const mEvs = [];
    xm.addEventListener("error", () => mEvs.push("error"));
    xm.addEventListener("loadend", () => mEvs.push("loadend"));
    xm.open("POST", "/api/mon-fail");
    xm.send("__THROW_MON_FALLBACK__");
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(mEvs, ["error", "loadend"], "Monitor fallback native send exception MUST notify caller via error+loadend");
    assert.equal(xm.readyState, 4);
  }
});

test("77. Keyed VB_HS_V4 hardware witnesses, Sec-CH-UA-Platform cross-check, stealthMode & uBOL sandbox fresh-realm", async () => {
  const vm = require("node:vm");
  const sec = "vb-v4-test-deployment-secret-0123456789abcdef";
  const ch = "44c0076abbcfb2e31bf0c786ec208a08";
  const winHdrs = makeBrowserHeaders({
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36",
    "sec-ch-ua": '"Chromium";v="146", "Not.A/Brand";v="24", "Google Chrome";v="146"',
    "sec-ch-ua-platform": '"Windows"',
  });

  // 1) Valid VB_HS_V4 proof passes with score 0
  const validV4 = buildHandshakeProof({
    mode: "strict",
    challenge: ch,
    telemetry: { platform: "Win32", webglRenderer: "ANGLE (NVIDIA, RTX 5070)" },
    attestSecret: sec,
  });
  assert.equal(validV4.v, 4);
  assert.equal(validV4.wc.length, 32);
  assert.equal(validV4.wa.length, 32);
  assert.equal(validV4.wg.length, 32);
  assert.equal(validV4.wd.length, 32);
  const okRes = verifyHandshakeProof({ mode: "strict", headers: winHdrs, proof: validV4, expectedChallenge: ch, attestSecret: sec });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.blocked, false);
  assert.equal(okRes.score, 0);

  // 2) Legacy unkeyed V3 proof MUST be rejected when attestSecret is configured
  const forgedV3 = buildHandshakeProof({ mode: "strict", challenge: ch, telemetry: { platform: "Win32", webglRenderer: "ANGLE (NVIDIA, RTX 5070)" } });
  const v3Res = verifyHandshakeProof({ mode: "strict", headers: winHdrs, proof: forgedV3, expectedChallenge: ch, attestSecret: sec });
  assert.equal(v3Res.blocked, true);
  assert.ok(v3Res.reasons.includes("BROWSER_PROOF_INVALID"));

  // 3) Corrupted hardware witness MUST fail BROWSER_WITNESS_MISMATCH even with all other witnesses intact
  const badWit = buildHandshakeProof({
    mode: "strict",
    challenge: ch,
    telemetry: { platform: "Win32" },
    attestSecret: sec,
    witnesses: { wc: "0".repeat(32), wa: validV4.wa, wg: validV4.wg, wd: validV4.wd },
  });
  assert.equal(badWit.v, 4);
  assert.equal(badWit.wc, "0".repeat(32));
  const badWitRes = verifyHandshakeProof({ mode: "strict", headers: winHdrs, proof: badWit, expectedChallenge: ch, attestSecret: sec });
  assert.equal(badWitRes.blocked, true);
  assert.ok(badWitRes.reasons.includes("BROWSER_WITNESS_MISMATCH"));

  // 3b) Uppercase witnesses MUST canonicalize to lowercase before signing and verify cleanly
  const upperWit = buildHandshakeProof({
    mode: "strict",
    challenge: ch,
    telemetry: { platform: "Win32", webglRenderer: "ANGLE (NVIDIA, RTX 5070)" },
    attestSecret: sec,
    witnesses: {
      wc: validV4.wc.toUpperCase(),
      wa: validV4.wa.toUpperCase(),
      wg: validV4.wg.toUpperCase(),
      wd: validV4.wd.toUpperCase(),
    },
  });
  assert.equal(upperWit.wc, validV4.wc);
  const upperRes = verifyHandshakeProof({ mode: "strict", headers: winHdrs, proof: upperWit, expectedChallenge: ch, attestSecret: sec });
  assert.equal(upperRes.ok, true);

  // 4) All-empty witnesses MUST fail BROWSER_WITNESS_REQUIRED in enforcing modes
  const emptyWit = buildHandshakeProof({
    mode: "strict",
    challenge: ch,
    telemetry: { platform: "Win32" },
    attestSecret: sec,
    witnesses: { wc: "", wa: "", wg: "", wd: "" },
  });
  const emptyWitRes = verifyHandshakeProof({ mode: "strict", headers: winHdrs, proof: emptyWit, expectedChallenge: ch, attestSecret: sec });
  assert.equal(emptyWitRes.blocked, true);
  assert.ok(emptyWitRes.reasons.includes("BROWSER_WITNESS_REQUIRED"));

  // 5) Wrong attestSecret MUST fail BROWSER_PROOF_DIGEST_MISMATCH
  const wrongSec = buildHandshakeProof({ mode: "strict", challenge: ch, telemetry: { platform: "Win32" }, attestSecret: "wrong-attacker-secret" });
  const wrongRes = verifyHandshakeProof({ mode: "strict", headers: winHdrs, proof: wrongSec, expectedChallenge: ch, attestSecret: sec });
  assert.equal(wrongRes.blocked, true);
  assert.ok(wrongRes.reasons.includes("BROWSER_PROOF_DIGEST_MISMATCH"));

  // 6) Isolated Sec-CH-UA-Platform contradiction (OS-neutral UA) + case-insensitive header lookup
  const neutralUa = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36";
  const neutralOkHdrs = makeBrowserHeaders({
    "user-agent": neutralUa,
    "sec-ch-ua": '"Chromium";v="146", "Not.A/Brand";v="24", "Google Chrome";v="146"',
    "sec-ch-ua-platform": '"Windows"',
  });
  assert.equal(
    verifyHandshakeProof({ mode: "strict", headers: neutralOkHdrs, proof: validV4, expectedChallenge: ch, attestSecret: sec }).ok,
    true,
    "OS-neutral UA with matching Windows client hint MUST pass"
  );
  const linuxChHdrs = { ...neutralOkHdrs };
  delete linuxChHdrs["sec-ch-ua-platform"];
  linuxChHdrs["sEc-Ch-Ua-PlAtFoRm"] = '"Linux"';
  const osLieRes = verifyHandshakeProof({ mode: "strict", headers: linuxChHdrs, proof: validV4, expectedChallenge: ch, attestSecret: sec });
  assert.equal(osLieRes.blocked, true);
  assert.ok(osLieRes.reasons.includes("OS_PLATFORM_CONTRADICTION"));

  // 6b) blockSoftwareWebgl MUST reject flag-only HEADLESS_SOFTWARE_WEBGL proofs even in balanced mode
  const swFlagProof = buildHandshakeProof({
    mode: "balanced",
    challenge: ch,
    telemetry: { platform: "Win32", softwareWebglHeadless: true },
    attestSecret: sec,
  });
  const swBalRes = verifyHandshakeProof({
    mode: "balanced",
    headers: winHdrs,
    proof: swFlagProof,
    expectedChallenge: ch,
    attestSecret: sec,
    blockSoftwareWebgl: true,
  });
  assert.equal(swBalRes.blocked, true);
  assert.ok(swBalRes.reasons.includes("HEADLESS_SOFTWARE_WEBGL"));

  // 7) Stealth browser SDK emits a valid keyed VB_HS_V4 proof accepted by verifyHandshakeProof AND preserves worker regex!
  const stealthJs = buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true, stealthMode: true, attestSecret: sec });
  assert.equal(stealthJs.includes(sec), false, "Stealth SDK MUST NOT embed plaintext attestSecret");
  assert.equal(stealthJs.includes("VB_HS_V3|"), false, "Keyed VB_HS_V4 SDK MUST omit VB_HS_V3 literal");
  assert.ok(stealthJs.includes("allow-same-origin"), "Fresh-realm iframe MUST apply sandbox='allow-same-origin' for extension isolation");

  const capturedWorkerSrcs = [];
  const blobRegistry = new Map();
  let blobSeq = 0;
  class Blob { constructor(parts) { this._src = parts.join(""); } }
  class URL {
    static createObjectURL(b) { const u = `blob:mock/${++blobSeq}`; blobRegistry.set(u, b._src); return u; }
    static revokeObjectURL(u) { blobRegistry.delete(u); }
  }
  const winUa = winHdrs["user-agent"];
  class Worker {
    constructor(u) { this._src = blobRegistry.get(u) || ""; capturedWorkerSrcs.push(this._src); }
    postMessage() {
      let posted = null;
      const wCtx = vm.createContext({
        navigator: { userAgent: winUa, platform: "Win32", hardwareConcurrency: 8, webdriver: false },
        console: { debug: () => {} },
        postMessage: (m) => { posted = m; },
        SubtleCrypto: { prototype: {} },
      });
      wCtx.self = wCtx;
      vm.runInContext(`
        SubtleCrypto.prototype.decrypt = ({ decrypt() {} }).decrypt;
        const _origTs = Function.prototype.toString;
        Function.prototype.toString = function toString() {
          if (this === SubtleCrypto.prototype.decrypt) return "function decrypt() { [native code] }";
          return _origTs.call(this);
        };
      `, wCtx);
      vm.runInContext(this._src, wCtx);
      if (typeof wCtx.self.onmessage === "function") wCtx.self.onmessage({ data: 1 });
      setTimeout(() => { if (typeof this.onmessage === "function") this.onmessage({ data: posted }); }, 0);
    }
    terminate() {}
  }
  const ifrConsole = { debug: ({ debug() {} }).debug };
  const ifrCtx = vm.createContext({ console: ifrConsole });
  const ifrWin = vm.runInContext(`(() => {
    const orig = Function.prototype.toString;
    const ok = new Set(["TextEncoder","encode","Headers","set","get","delete","has","URL","createObjectURL","revokeObjectURL","Blob","Worker","postMessage","terminate","MutationObserver","observe","takeRecords","toString","createElement","appendChild","get contentWindow","contentWindow","get documentElement","getAttribute","setAttribute","Event","debug","now","webdriver","platform","userAgent","getBoundingClientRect","getContext","fillRect","getImageData"]);
    Function.prototype.toString = function toString() {
      if (typeof this === "function" && ok.has(this.name)) return "function " + this.name + "() { [native code] }";
      return orig.call(this);
    };
    return globalThis;
  })();`, ifrCtx);
  class HTMLIFrameElement { constructor() { this.style = {}; this._attrs = {}; } setAttribute(k, v) { this._attrs[k] = v; } get contentWindow() { return ifrWin; } remove() {} }
  class Node { appendChild(c) { return c; } removeChild() {} remove() {} }
  class Element extends Node {
    constructor() { super(); this.style = {}; }
    getAttribute() { return null; }
    setAttribute() {}
    getBoundingClientRect() {
      const l = parseFloat(this.style.left) || 0;
      const t = parseFloat(this.style.top) || 0;
      const w = parseFloat(this.style.width) || 0;
      const h = parseFloat(this.style.height) || 0;
      return { left: l, top: t, width: w, height: h, right: l + w, bottom: t + h };
    }
  }
  class CanvasRenderingContext2D {
    constructor(owner) { this._owner = owner; }
    set fillStyle(v) { this._owner._fill = String(v); }
    get fillStyle() { return this._owner._fill; }
    fillRect() {}
    getImageData(x, y, w, h) {
      const m = this._owner._fill.match(/rgb\((\d+),(\d+),(\d+)\)/);
      const r = m ? Number(m[1]) : 128, g = m ? Number(m[2]) : 128, b = m ? Number(m[3]) : 128;
      const data = new Uint8ClampedArray(w * h * 4);
      for (let i = 0; i < data.length; i += 4) { data[i] = r; data[i + 1] = g; data[i + 2] = b; data[i + 3] = 255; }
      return { data };
    }
  }
  class HTMLCanvasElement extends Element {
    constructor() { super(); this.width = 16; this.height = 16; this._fill = "#000000"; }
    getContext(kind) { return kind === "2d" ? new CanvasRenderingContext2D(this) : null; }
  }
  const mockBody = new Element();
  const mockDocEl = new Element();
  class Document extends Node {
    constructor() { super(); this.currentScript = null; this.baseURI = "https://app.example/"; this.body = mockBody; }
    get documentElement() { return mockDocEl; }
    createElement(tag) {
      if (tag === "iframe") return new HTMLIFrameElement();
      if (tag === "canvas") return new HTMLCanvasElement();
      return new Element();
    }
  }
  class VmNavigator {}
  Object.defineProperty(VmNavigator.prototype, "webdriver", { get: ({ webdriver() { return false; } }).webdriver, configurable: true });
  Object.defineProperty(VmNavigator.prototype, "platform", { get: ({ platform() { return "Win32"; } }).platform, configurable: true });
  Object.defineProperty(VmNavigator.prototype, "userAgent", { get: ({ userAgent() { return winUa; } }).userAgent, configurable: true });
  const navInst = Object.create(VmNavigator.prototype);
  navInst.hardwareConcurrency = 8;
  navInst.languages = ["en-US"];
  class VmPerformance { now() { return performance.now(); } }
  let registeredApi = null;
  const sdkCtx = vm.createContext({
    document: new Document(),
    Document,
    Node,
    Element,
    HTMLIFrameElement,
    HTMLCanvasElement,
    CanvasRenderingContext2D,
    Navigator: VmNavigator,
    navigator: navInst,
    Performance: VmPerformance,
    performance: new VmPerformance(),
    location: { origin: "https://app.example", href: "https://app.example/", pathname: "/" },
    screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24 },
    innerWidth: 1440, innerHeight: 900, outerWidth: 1440, outerHeight: 980, devicePixelRatio: 1,
    console: { debug: ({ debug() {} }).debug, log() {}, warn() {}, error() {} },
    setTimeout, clearTimeout, URL, Blob, Worker,
    TextEncoder, Headers, crypto: globalThis.crypto,
    addEventListener() {},
    __VB_PRIVATE_REGISTER__: (api) => { registeredApi = api; },
  });
  sdkCtx.window = sdkCtx;
  vm.runInContext(`(() => {
    const orig = Function.prototype.toString;
    const ok = new Set(["TextEncoder","encode","Headers","set","get","delete","has","URL","createObjectURL","revokeObjectURL","Blob","Worker","postMessage","terminate","MutationObserver","observe","takeRecords","toString","createElement","appendChild","get contentWindow","contentWindow","get documentElement","getAttribute","setAttribute","Event","debug","now","webdriver","platform","userAgent","getBoundingClientRect","getContext","fillRect","getImageData"]);
    Function.prototype.toString = function toString() {
      if (typeof this === "function" && ok.has(this.name)) return "function " + this.name + "() { [native code] }";
      return orig.call(this);
    };
  })();`, sdkCtx);
  vm.runInContext(stealthJs, sdkCtx);
  assert.ok(registeredApi && typeof registeredApi._hp === "function", "Stealth unified SDK MUST register private _hp collector");
  const sdkProof = await registeredApi._hp(ch);
  assert.equal(sdkProof.v, 4, "Generated SDK MUST emit keyed VB_HS_V4 proof");
  assert.equal(sdkProof.wk, 1, "Worker MUST execute cleanly");
  const sdkVerdict = verifyHandshakeProof({ mode: "strict", headers: winHdrs, proof: sdkProof, expectedChallenge: ch, attestSecret: sec });
  assert.equal(sdkVerdict.ok, true, `Generated SDK V4 proof MUST be accepted by verifyHandshakeProof (reasons=${sdkVerdict.reasons})`);
  // Also verify emitted worker source catches a tampered non-native SubtleCrypto.prototype.decrypt!
  assert.ok(capturedWorkerSrcs.length >= 1);
  let tamperedOut = null;
  const tamCtx = vm.createContext({
    navigator: { userAgent: winUa, platform: "Win32", hardwareConcurrency: 8, webdriver: false },
    console: { debug: () => {} },
    postMessage: (m) => { tamperedOut = m; },
    SubtleCrypto: { prototype: { decrypt: function decrypt() { return 1; } } },
  });
  tamCtx.self = tamCtx;
  vm.runInContext(capturedWorkerSrcs[0], tamCtx);
  tamCtx.self.onmessage({ data: 1 });
  assert.equal(tamperedOut.sd, 0, "Worker probe MUST report sd=0 when SubtleCrypto.prototype.decrypt is tampered");
});

test("79. v2.4.0 20-Invariant Stealth Matrix: Cross-Engine Identity, Client Hints, Media/DPR/Pointer, Runtime Injection, Hardware Spec, Worker Realm, Linear Robotic Trajectory & Zero-FP Controls", async () => {
  const vm = require("node:vm");
  const {
    FLAG,
    DEFINED_FLAG_MASK,
    decodeFlags,
    sha256Hex,
    isAutomationOrCliUa,
    isAiCrawlerRequest,
    evaluateRequestHeaders,
    evaluateInteraction,
    verifyAttestation,
    buildHandshakeProof,
    verifyHandshakeProof,
  } = require("../src/index.js");

  // 1) Additive FLAG bits 16..20, DEFINED_FLAG_MASK=0x1fffff, decodeFlags & forged-score coherence
  assert.equal(DEFINED_FLAG_MASK, 0x1fffff);
  assert.equal(FLAG.ENGINE_IDENTITY_CONTRADICTION, 1 << 16);
  assert.equal(FLAG.UA_DATA_LIE, 1 << 17);
  assert.equal(FLAG.MEDIA_GEOMETRY_CONTRADICTION, 1 << 18);
  assert.equal(FLAG.RUNTIME_INJECTION_LEAK, 1 << 19);
  assert.equal(FLAG.HARDWARE_SPEC_LIE, 1 << 20);
  assert.deepEqual(
    decodeFlags(
      FLAG.ENGINE_IDENTITY_CONTRADICTION |
        FLAG.UA_DATA_LIE |
        FLAG.MEDIA_GEOMETRY_CONTRADICTION |
        FLAG.RUNTIME_INJECTION_LEAK |
        FLAG.HARDWARE_SPEC_LIE
    ),
    [
      "ENGINE_IDENTITY_CONTRADICTION",
      "UA_DATA_LIE",
      "MEDIA_GEOMETRY_CONTRADICTION",
      "RUNTIME_INJECTION_LEAK",
      "HARDWARE_SPEC_LIE",
    ]
  );

  // Forged score < minScoreForFlags on new bits 16..20 MUST fail ATTEST_INVALID & BROWSER_PROOF_INVALID
  for (const [bit, minPts] of [
    [FLAG.ENGINE_IDENTITY_CONTRADICTION, 4],
    [FLAG.UA_DATA_LIE, 4],
    [FLAG.MEDIA_GEOMETRY_CONTRADICTION, 2],
    [FLAG.RUNTIME_INJECTION_LEAK, 4],
    [FLAG.HARDWARE_SPEC_LIE, 2],
  ]) {
    const forgedScore = minPts - 1;
    const dAtt = sha256Hex(`VB_ATTEST_V2|tk-f|nonce-12345678|${forgedScore}|${bit}|Linux x86_64`);
    const vAtt = verifyAttestation({
      mode: "strict",
      headers: makeBrowserHeaders(),
      ticket: "tk-f",
      nonce: "nonce-12345678",
      attest: { v: 2, s: forgedScore, f: bit, p: "Linux x86_64", d: dAtt },
    });
    assert.equal(vAtt.blocked, true);
    assert.ok(vAtt.reasons.includes("ATTEST_INVALID"), `Forged low score for flag ${bit} MUST fail ATTEST_INVALID`);

    const dHs = sha256Hex(`VB_HS_V3|ch-f|${forgedScore}|${bit}|Linux x86_64|0||1|10`);
    const vHs = verifyHandshakeProof({
      mode: "strict",
      headers: makeBrowserHeaders(),
      expectedChallenge: "ch-f",
      proof: { v: 3, ch: "ch-f", s: forgedScore, f: bit, p: "Linux x86_64", cdp: 0, wr: "", wk: 1, ms: 10, d: dHs },
    });
    assert.equal(vHs.blocked, true);
    assert.ok(vHs.reasons.includes("BROWSER_PROOF_INVALID"), `Forged low score for flag ${bit} MUST fail BROWSER_PROOF_INVALID`);

    // Exact minimum score MUST be accepted as structurally valid (NOT ATTEST_INVALID / BROWSER_PROOF_INVALID)
    const dAttOk = sha256Hex(`VB_ATTEST_V2|tk-f|nonce-12345678|${minPts}|${bit}|Linux x86_64`);
    const vAttOk = verifyAttestation({
      mode: "balanced",
      headers: makeBrowserHeaders(),
      ticket: "tk-f",
      nonce: "nonce-12345678",
      attest: { v: 2, s: minPts, f: bit, p: "Linux x86_64", d: dAttOk },
    });
    assert.ok(!vAttOk.reasons.includes("ATTEST_INVALID"), `Exact min score ${minPts} for flag ${bit} MUST be recognized by verifyAttestation`);
    if (minPts < 4) assert.equal(vAttOk.blocked, false, `Balanced mode MUST allow valid score-${minPts} attestation for flag ${bit}`);

    const dHsOk = sha256Hex(`VB_HS_V3|ch-f|${minPts}|${bit}|Linux x86_64|0||1|10`);
    const vHsOk = verifyHandshakeProof({
      mode: "balanced",
      headers: makeBrowserHeaders(),
      expectedChallenge: "ch-f",
      proof: { v: 3, ch: "ch-f", s: minPts, f: bit, p: "Linux x86_64", cdp: 0, wr: "", wk: 1, ms: 10, d: dHsOk },
    });
    assert.ok(!vHsOk.reasons.includes("BROWSER_PROOF_INVALID"), `Exact min score ${minPts} for flag ${bit} MUST be recognized by verifyHandshakeProof`);
    if (minPts < 4) assert.equal(vHsOk.blocked, false, `Balanced mode MUST allow valid score-${minPts} handshake proof for flag ${bit}`);
  }

  // Android proof with empty platform MUST trigger OS_PLATFORM_CONTRADICTION in strict mode
  const andHdrs = makeBrowserHeaders({
    "user-agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Mobile Safari/537.36",
    "sec-ch-ua": '"Chromium";v="149", "Not.A/Brand";v="24", "Google Chrome";v="149"',
    "sec-ch-ua-platform": '"Android"',
  });
  const dAndEmptyAtt = sha256Hex("VB_ATTEST_V2|tk-and|nonce-12345678|0|0|");
  const vAndEmptyAtt = verifyAttestation({
    mode: "strict",
    headers: andHdrs,
    ticket: "tk-and",
    nonce: "nonce-12345678",
    attest: { v: 2, s: 0, f: 0, p: "", d: dAndEmptyAtt },
  });
  assert.equal(vAndEmptyAtt.blocked, true);
  assert.ok(vAndEmptyAtt.reasons.includes("OS_PLATFORM_CONTRADICTION"), "Android attestation with empty platform MUST trigger OS_PLATFORM_CONTRADICTION");
  const dAndEmptyHs = sha256Hex("VB_HS_V3|ch-and|0|0||0||1|10");
  const vAndEmptyHs = verifyHandshakeProof({
    mode: "strict",
    headers: andHdrs,
    expectedChallenge: "ch-and",
    proof: { v: 3, ch: "ch-and", s: 0, f: 0, p: "", cdp: 0, wr: "", wk: 1, ms: 10, d: dAndEmptyHs },
  });
  assert.equal(vAndEmptyHs.blocked, true);
  assert.ok(vAndEmptyHs.reasons.includes("OS_PLATFORM_CONTRADICTION"), "Android handshake proof with empty platform MUST trigger OS_PLATFORM_CONTRADICTION");

  // 2) Server-side UA & header detection across lesser-known stealth browsers, AI agents & TLS impersonators
  for (const ua of [
    "Mozilla/5.0 Lightpanda/1.0",
    "chromedp/0.11",
    "go-rod/0.116",
    "nodriver/0.38",
    "zendriver/0.6",
    "patchright/1.49",
    "seleniumbase/4.33",
    "DrissionPage/4.1",
    "Botasaurus/4.0",
    "pydoll/1.2",
    "Camoufox/135.0",
    "CloakBrowser/146.0",
    "BotBrowser/1.0",
    "HeadlessX/2.0",
    "curl-impersonate/0.6",
    "rquest/5.1",
    "primp/0.14",
    "cycletls/1.0",
    "impit/0.2",
    "Splash/3.5",
  ]) {
    assert.equal(isAutomationOrCliUa({ "user-agent": ua }), true, `Expected automation/stealth UA blocked: ${ua}`);
  }
  for (const ua of [
    "Crawl4AI/0.6",
    "Scrapling/0.3",
    "Skyvern/1.0",
    "AnchorBrowser/1.0",
    "MultiOn/1.0",
    "AgentQL/1.0",
    "OAI-Operator/1.0",
    "ChatGPT-Agent/1.0",
    "Claude-Agent/1.0",
    "MistralAI-User/1.0",
    "Cohere-AI/1.0",
    "Amazonbot/0.1",
    "Timpibot/0.8",
    "YouBot/1.0",
    "spider-rs/2.0",
    "katana/1.1",
    "feroxbuster/2.11",
  ]) {
    assert.equal(isAiCrawlerRequest({ "user-agent": ua }), true, `Expected AI crawler/agent UA blocked: ${ua}`);
  }
  // Zero-FP guards for social in-app browsers, games & enterprise headers
  assert.equal(
    isAiCrawlerRequest({ "user-agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Mobile Safari/537.36 [FBAN/FB4A;FBPN/com.facebook.katana;FBAV/450.0.0.0]" }),
    false,
    "Facebook Android IAB (FBPN/com.facebook.katana) MUST NOT trigger katana crawler rule"
  );
  assert.equal(isAiCrawlerRequest({ "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) EverQuest/2.1 Chrome/149.0.0.0 Safari/537.36" }), false, "EverQuest MUST NOT match AI crawler rules");
  assert.equal(isAutomationOrCliUa({ "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) EverQuest/2.1 Chrome/149.0.0.0 Safari/537.36" }), false, "EverQuest MUST NOT match rquest/ automation UA rule");
  assert.equal(isAiCrawlerRequest({ "user-agent": "meta-externalagent/1.1 (+http://www.facebook.com/externalhit_uatext.php)" }), false, "Meta OG link previewer MUST stay 0-FP");
  assert.equal(isAiCrawlerRequest({ "user-agent": "Mozilla/5.0 Chrome/149.0.0.0", "x-steel-tenant": "acme" }), false, "Generic x-steel-* app header MUST stay 0-FP");
  const verLieHdr = evaluateRequestHeaders({
    "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
    "sec-ch-ua": '"Chromium";v="128", "Google Chrome";v="128", "Not.A/Brand";v="24"',
    "sec-ch-ua-platform": '"Windows"',
  });
  assert.ok(verLieHdr.reasons.includes("SEC_CH_UA_VERSION_LIE"), "UA Chrome/149 vs Sec-CH-UA Chromium v128 MUST trigger SEC_CH_UA_VERSION_LIE");
  for (const hdr of [
    "x-browserbase-session",
    "x-hyperbrowser-id",
    "x-steel-browser-session",
    "x-zenrows-key",
    "x-oxylabs-req",
    "x-brightdata-zone",
    "x-zyte-api",
    "x-scrapfly-session",
    "x-crawl4ai-job",
  ]) {
    assert.equal(isAiCrawlerRequest({ "user-agent": "Mozilla/5.0 Chrome/149.0.0.0", [hdr]: "1" }), true, `Header ${hdr} MUST trigger AI crawler denial`);
  }

  // Server-side iPhone/Android OS header, platform & desktop-GPU-on-mobile coherence
  const iosSpoofHdr = evaluateRequestHeaders({
    "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    "sec-ch-ua-platform": '"Linux"',
  });
  assert.ok(iosSpoofHdr.reasons.includes("OS_HEADER_CONTRADICTION"));
  const iosGpuProof = buildHandshakeProof({
    mode: "strict",
    challenge: "ch-ios-gpu",
    telemetry: { platform: "iPhone", webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11)" },
  });
  const iosGpuVerdict = verifyHandshakeProof({
    mode: "strict",
    headers: {
      "user-agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    },
    expectedChallenge: "ch-ios-gpu",
    proof: iosGpuProof,
  });
  assert.equal(iosGpuVerdict.blocked, true);
  assert.ok(iosGpuVerdict.reasons.includes("WEBGL_HARDWARE_COHERENCE_LIE"));

  // 3) Stage-2 LINEAR_ROBOTIC_TRAJECTORY blocks straight diagonal bot move while allowing human curve & Mouse Keys axis-lock
  const linBot = evaluateInteraction({
    isTrusted: true,
    detail: 1,
    pointerType: "mouse",
    pointerMoves: 15,
    dwellMs: 65,
    hitExactCenter: true,
    linearTrajectory: true,
  });
  assert.equal(linBot.blocked, true);
  assert.ok(linBot.reasons.includes("LINEAR_ROBOTIC_TRAJECTORY"));

  const touchExempt = evaluateInteraction({
    isTrusted: true,
    detail: 1,
    pointerType: "touch",
    pointerMoves: 15,
    dwellMs: 65,
    hitExactCenter: true,
    linearTrajectory: true,
  });
  assert.equal(touchExempt.blocked, false);

  // 4) Live Browser SDK VM harness exercising ALL 5 new invariants + Worker realm + Linear Trajectory + Zero-FP controls
  const runStealthVm = ({
    ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
    platform: navPlatform = "Linux x86_64",
    hw = 8,
    dm = 32,
    maxTouchPoints = 0,
    language = "en-US",
    cssProps = { display: true, "-webkit-app-region": true },
    mozInner = undefined,
    uaData = { brands: [{ brand: "Google Chrome", version: "158" }, { brand: "Chromium", version: "158" }], platform: "Linux", mobile: false },
    svgLen = 210.67,
    svgThrow = false,
    svgMissing = false,
    svgCtor = true,
    screenW = 1920,
    screenH = 1080,
    availW = 1920,
    availH = 1040,
    innerW = 1280,
    innerH = 720,
    outerW = 1280,
    outerH = 820,
    dpr = 1,
    mmOverride = null,
    glVendor = "Google Inc. (NVIDIA)",
    glRenderer = "ANGLE (NVIDIA, Vulkan 1.3.289 (NVIDIA GeForce RTX 4070))",
    glMaxTex = 32768,
    extraWinProps = {},
    htmlAttrs = {},
    workerReply = null,
    nonV8Eval = false,
    stackOverride = null,
    uaDataThrows = false,
    ownUaData = false,
    isSecureContext = true,
    canvasDeterministicNoise = false,
    tzOffsetMin = 0,
    intlTz = "UTC",
    oscpu: navOscpu = undefined,
    origin = "https://app.example",
  } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: "strict", antiCdp: true, autoBlockPage: false });
    const listeners = {};
    const vmConsole = { debug: function debug() {}, log() {}, warn() {} };
    const cssFn = function supports(prop) { return Boolean(cssProps[prop]); };
    const defaultMm = function matchMedia(q) {
      if (mmOverride && Object.prototype.hasOwnProperty.call(mmOverride, q)) return { matches: Boolean(mmOverride[q]) };
      const minW = /\(min-width:\s*(\d+)px\)/.exec(q);
      if (minW) return { matches: innerW >= Number(minW[1]) };
      const maxW = /\(max-width:\s*(\d+)px\)/.exec(q);
      if (maxW) return { matches: innerW <= Number(maxW[1]) };
      const minR = /\(min-resolution:\s*([\d.]+)dppx\)/.exec(q);
      if (minR) return { matches: dpr >= Number(minR[1]) };
      const maxR = /\(max-resolution:\s*([\d.]+)dppx\)/.exec(q);
      if (maxR) return { matches: dpr <= Number(maxR[1]) };
      if (q === "(pointer:fine)" || q === "(pointer: fine)") return { matches: maxTouchPoints === 0 };
      if (q === "(hover:hover)" || q === "(hover: hover)") return { matches: maxTouchPoints === 0 };
      if (q === "(any-pointer:coarse)" || q === "(any-pointer: coarse)") return { matches: maxTouchPoints > 0 };
      return { matches: false };
    };
    const nativeRefs = new Set([vmConsole.debug, cssFn, defaultMm, TextEncoder.prototype.encode, Headers.prototype.set, Headers.prototype.get]);

    const ifrCtx = vm.createContext({ console: { debug: vmConsole.debug }, CSS: { supports: cssFn }, matchMedia: defaultMm, _nativeRefs: nativeRefs });
    const ifrWin = vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder","TextDecoder","Headers","URL","delete","has","createObjectURL","revokeObjectURL","Blob","Worker","postMessage","terminate","MutationObserver","observe","takeRecords","toString","createElement","createElementNS","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute","setAttribute","Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getContext","fillRect","getImageData","getParameter","readPixels","getExtension","getSupportedExtensions","getBoundingClientRect","get offsetWidth","debug","now","supports","addEventListener","setTimeout","clearTimeout","decode","matchMedia","get matches","getTotalLength","resolvedOptions"]);
        Function.prototype.toString = function toString() {
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { configurable: true, get: function webdriver() { return false; } });
        globalThis.Navigator = Navigator;
        globalThis.navigator = Object.create(Navigator.prototype);
        if (${JSON.stringify(mozInner !== undefined)}) globalThis.mozInnerScreenX = ${JSON.stringify(mozInner ?? 0)};
        return globalThis;
      })();`,
      ifrCtx
    );
    if (uaData) ifrWin.navigator.userAgentData = uaData;

    class ShadowRoot { appendChild(c) { return c; } }
    class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
    class Node { appendChild(c) { return c; } }
    class Element extends Node {
      constructor() { super(); this.style = {}; }
      get shadowRoot() { return null; }
      attachShadow() { return new ShadowRoot(); }
      getAttribute(k) { return Object.prototype.hasOwnProperty.call(htmlAttrs, k) ? htmlAttrs[k] : null; }
      setAttribute() {}
      remove() {}
      get offsetWidth() {
        const f = this.style.fontFamily;
        if (f === "sans-serif") return 120;
        if (f === '"Arial",monospace') return 112;
        if (f === '"Times New Roman",monospace') return 108;
        if (f && (f.includes("Segoe UI") || f.includes("Helvetica Neue"))) return 115;
        return 100;
      }
      closest() { return this.tagName === "BUTTON" ? this : null; }
      getClientRects() { return [this.getBoundingClientRect()]; }
      getBoundingClientRect() { return { left: 10, top: 20, right: 110, bottom: 70, width: 100, height: 50 }; }
    }
    class FakeGl {
      constructor() { this.DITHER = 1; this.COLOR_BUFFER_BIT = 1; this.RGBA = 1; this.UNSIGNED_BYTE = 1; this.MAX_TEXTURE_SIZE = 3379; }
      disable() {}
      clearColor() {}
      clear() {}
      readPixels(_x, _y, _w, _h, _f, _t, buf) { for (let i = 0; i < buf.length; i += 4) { buf[i] = 128; buf[i + 1] = 128; buf[i + 2] = 128; buf[i + 3] = 255; } }
      getExtension(name) {
        if (name === "WEBGL_debug_renderer_info") return { UNMASKED_RENDERER_WEBGL: 37446, UNMASKED_VENDOR_WEBGL: 37445 };
        if (name === "WEBGL_lose_context") return { loseContext() {} };
        return null;
      }
      getParameter(p) {
        if (p === 37446) return glRenderer;
        if (p === 37445) return glVendor;
        if (p === 3379) return glMaxTex;
        return 0;
      }
      getSupportedExtensions() {
        return Array.from({ length: 34 }, (_, i) => i === 0 ? "KHR_parallel_shader_compile" : `EXT_${i}`);
      }
    }
    class FakeCanvasCtx {
      fillRect() {}
      getImageData() {
        const d = new Uint8ClampedArray(32 * 32 * 4);
        for (let i = 0; i < d.length; i += 4) {
          const shift = canvasDeterministicNoise && i === 0 ? 1 : 0;
          d[i] = 128 + shift; d[i + 1] = 128; d[i + 2] = 128; d[i + 3] = 255;
        }
        return { data: d };
      }
    }
    class FakeCanvas extends Element {
      getContext(kind) { return kind === "2d" ? new FakeCanvasCtx() : (kind === "webgl2" || kind === "webgl") ? new FakeGl() : null; }
      toDataURL() { return "data:image/png;base64,AAAA"; }
    }
    class Document extends Node {
      constructor() { super(); this.readyState = "complete"; this.currentScript = null; this.baseURI = `${origin}/`; this._el = new Element(); this.body = new Element(); }
      get documentElement() { return this._el; }
      createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : t === "canvas" ? new FakeCanvas() : new Element(); }
      createElementNS(_ns, tag) {
        if (tag === "path") {
          if (svgMissing) return { setAttribute() {} };
          return {
            setAttribute() {},
            getTotalLength() {
              if (svgThrow) throw new Error("not implemented");
              return svgLen;
            },
          };
        }
        return new Element();
      }
      addEventListener() {}
    }
    const VmEvent = class Event {
      constructor(type, trusted) { this.type = type; this._tr = trusted; }
      get isTrusted() { return this._tr; }
    };
    const VmNavigator = class Navigator {};
    Object.defineProperty(VmNavigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "platform", { get: function platform() { return navPlatform; }, configurable: true });
    Object.defineProperty(VmNavigator.prototype, "userAgent", { get: function userAgent() { return ua; }, configurable: true });
    if (uaData && !ownUaData && !uaDataThrows) {
      Object.defineProperty(VmNavigator.prototype, "userAgentData", { get: function userAgentData() { return uaData; }, configurable: true });
    }
    if (navOscpu !== undefined) {
      Object.defineProperty(VmNavigator.prototype, "oscpu", { get: function oscpu() { return navOscpu; }, configurable: true });
      ifrWin.navigator.oscpu = navOscpu;
    }
    const navInst = Object.create(VmNavigator.prototype);
    navInst.hardwareConcurrency = hw;
    if (dm !== undefined && dm !== null) navInst.deviceMemory = dm;
    navInst.maxTouchPoints = maxTouchPoints;
    navInst.language = language;
    if (uaDataThrows) {
      Object.defineProperty(navInst, "userAgentData", { get() { throw new Error("blocked"); }, configurable: true });
    } else if (uaData && ownUaData) {
      navInst.userAgentData = uaData;
    }

    const VmWorker = class Worker {
      postMessage() {
        if (workerReply) setTimeout(() => { if (this.onmessage) this.onmessage({ data: workerReply }); }, 1);
        else setTimeout(() => { if (this.onerror) this.onerror({}); }, 1);
      }
      terminate() {}
    };
    const VmURL = function URL(u) { return new globalThis.URL(u); };
    VmURL.createObjectURL = function createObjectURL() { return "blob:1"; };
    VmURL.revokeObjectURL = function revokeObjectURL() {};
    let nowMs = 10000;
    const ctxObj = {
      Event: VmEvent, Navigator: VmNavigator, navigator: navInst,
      HTMLCanvasElement: FakeCanvas, CanvasRenderingContext2D: FakeCanvasCtx, WebGL2RenderingContext: FakeGl, WebGLRenderingContext: FakeGl,
      HTMLElement: Element, Element, Node, Document, HTMLIFrameElement, ShadowRoot,
      document: new Document(),
      CSS: { supports: cssFn },
      TextEncoder, TextDecoder, Headers, URL: VmURL,
      Blob, Worker: VmWorker,
      console: vmConsole, setTimeout, clearTimeout,
      performance: { now: function now() { return nowMs; }, getEntriesByType() { return []; } },
      screen: { width: screenW, height: screenH, availWidth: availW, availHeight: availH },
      innerWidth: innerW, innerHeight: innerH, outerWidth: outerW, outerHeight: outerH,
      devicePixelRatio: dpr, screenX: 40, screenY: 40,
      matchMedia: defaultMm,
      isSecureContext,
      getComputedStyle: () => ({ transform: "none", zoom: "1", visibility: "visible", display: "block", opacity: "1" }),
      location: { origin, href: `${origin}/`, pathname: "/" },
      addEventListener: function addEventListener(ev, fn) { if (!listeners[ev]) listeners[ev] = []; listeners[ev].push(fn); },
      _nativeRefs: nativeRefs,
      ...(svgCtor ? { SVGPathElement: function SVGPathElement() {} } : {}),
      ...(mozInner !== undefined ? { mozInnerScreenX: mozInner } : {}),
      ...extraWinProps,
    };
    const ctx = vm.createContext(ctxObj);
    ctx.window = ctx;
    const advanceClock = (ms) => { nowMs += ms; };
    if (nonV8Eval) {
      ifrWin.eval = () => {};
      ifrWin.Error = class NonV8Error { constructor() { this.stack = "@https://app.example/a.js:1:1\n"; } };
    }
    if (stackOverride) {
      ifrWin.Error = class LeakError { constructor() { this.stack = stackOverride; } };
    }
    if (tzOffsetMin !== 0 || intlTz !== "UTC") {
      vm.runInContext(
        `Date.prototype.getTimezoneOffset = function getTimezoneOffset() { return ${Number(tzOffsetMin)}; };
         const _origRO = Intl.DateTimeFormat.prototype.resolvedOptions;
         Intl.DateTimeFormat.prototype.resolvedOptions = function resolvedOptions() { return { ..._origRO.call(this), timeZone: ${JSON.stringify(intlTz)} }; };
         _nativeRefs.add(Date.prototype.getTimezoneOffset);
         _nativeRefs.add(Intl.DateTimeFormat.prototype.resolvedOptions);`,
        ctx
      );
    }
    vm.runInContext(
      `(() => {
        const orig = Function.prototype.toString;
        const okNames = new Set(["TextEncoder","TextDecoder","Headers","URL","delete","has","createObjectURL","revokeObjectURL","Blob","Worker","postMessage","terminate","MutationObserver","observe","takeRecords","toString","createElement","createElementNS","appendChild","attachShadow","get documentElement","get contentWindow","getAttribute","setAttribute","Event","get isTrusted","webdriver","platform","userAgent","toDataURL","getContext","fillRect","getImageData","getParameter","readPixels","getExtension","getSupportedExtensions","getBoundingClientRect","get offsetWidth","debug","now","supports","addEventListener","setTimeout","clearTimeout","decode","matchMedia","get matches","getTotalLength","resolvedOptions"]);
        Function.prototype.toString = function toString() {
          if (${JSON.stringify(nonV8Eval)} && (this === eval || this === _nonV8Eval)) return "function eval() {\\n    [native code]\\n}";
          if (typeof this === "function" && (_nativeRefs.has(this) || okNames.has(this.name))) return "function " + this.name + "() { [native code] }";
          return orig.call(this);
        };
      })();`,
      Object.assign(ctx, { _nonV8Eval: ifrWin.eval })
    );
    vm.runInContext(src, ctx);
    return { ctx, listeners, Element, VmEvent, advanceClock };
  };

  // Zero-FP real-world profiles (MUST score 0 / allowed!)
  const cleanChrome158 = await runStealthVm({ dm: 32, hw: 16 }).ctx.VeilBreak.verify();
  assert.equal(cleanChrome158.blocked, false, `Real Chrome 158 (dm=32) MUST stay 0-FP (got ${cleanChrome158.reasons})`);
  assert.equal(cleanChrome158.score, 0);

  const cleanWinArmAdreno = await runStealthVm({
    ua: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
    platform: "Win32",
    uaData: { brands: [{ brand: "Chromium", version: "149" }], platform: "Windows", mobile: false },
    glVendor: "Google Inc. (Qualcomm)",
    glRenderer: "ANGLE (Qualcomm, Adreno(TM) X1-85 GPU Direct3D11 vs_5_0 ps_5_0)",
  }).ctx.VeilBreak.verify();
  assert.equal(cleanWinArmAdreno.blocked, false, `Snapdragon X Elite Windows ARM64 (Adreno GPU) MUST stay 0-FP (got ${cleanWinArmAdreno.reasons})`);

  const vmFirefoxTor = runStealthVm({
    ua: "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
    platform: "Linux x86_64",
    dm: null,
    uaData: null,
    cssProps: { display: true, "-moz-appearance": true },
    mozInner: 0,
    nonV8Eval: true,
    svgMissing: true,
    svgCtor: false,
  });
  assert.equal("deviceMemory" in vmFirefoxTor.ctx.navigator, false, "Firefox fixture MUST omit navigator.deviceMemory");
  const cleanFirefoxTorSafest = await vmFirefoxTor.ctx.VeilBreak.verify();
  assert.equal(cleanFirefoxTorSafest.blocked, false, `Firefox/Tor Safest (svg.disabled) MUST stay 0-FP (got ${cleanFirefoxTorSafest.reasons})`);

  const vmIosFxiOS = runStealthVm({
    ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/132.0 Mobile/15E148 Safari/605.1.15",
    platform: "iPhone",
    dm: null,
    maxTouchPoints: 5,
    uaData: null,
    cssProps: { display: true },
    nonV8Eval: true,
    glVendor: "Apple Inc.",
    glRenderer: "Apple GPU",
  });
  assert.equal("deviceMemory" in vmIosFxiOS.ctx.navigator, false, "iOS Firefox fixture MUST omit navigator.deviceMemory");
  const cleanIosFxiOS = await vmIosFxiOS.ctx.VeilBreak.verify();
  assert.equal(cleanIosFxiOS.blocked, false, `Real iOS Firefox (FxiOS WebKit) MUST stay 0-FP (got ${cleanIosFxiOS.reasons})`);

  // Additional Zero-FP real-world profiles (swarm-review verified)
  const cleanIntelMacNvidia = await runStealthVm({
    ua: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
    platform: "MacIntel",
    uaData: { brands: [{ brand: "Chromium", version: "149" }], platform: "macOS", mobile: false },
    glVendor: "Apple Inc.",
    glRenderer: "NVIDIA GeForce GT 750M OpenGL Engine",
  }).ctx.VeilBreak.verify();
  assert.equal(cleanIntelMacNvidia.blocked, false, `Legacy Intel Mac with NVIDIA GPU MUST stay 0-FP (got ${cleanIntelMacNvidia.reasons})`);

  const cleanAndroidShieldTegra = await runStealthVm({
    ua: "Mozilla/5.0 (Linux; Android 11; SHIELD Android TV) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
    platform: "Linux aarch64",
    maxTouchPoints: 0,
    uaData: { brands: [{ brand: "Chromium", version: "149" }], platform: "Android", mobile: false },
    glVendor: "NVIDIA Corporation",
    glRenderer: "NVIDIA Tegra",
  }).ctx.VeilBreak.verify();
  assert.equal(cleanAndroidShieldTegra.blocked, false, `Android NVIDIA Shield Tegra MUST stay 0-FP (got ${cleanAndroidShieldTegra.reasons})`);

  const cleanStackLimitZero = await runStealthVm({ stackOverride: "Error: x" }).ctx.VeilBreak.verify();
  assert.equal(cleanStackLimitZero.blocked, false, `Chrome with Error.stackTraceLimit=0 MUST stay 0-FP (got ${cleanStackLimitZero.reasons})`);

  const cleanElectronApp = await runStealthVm({
    extraWinProps: { process: { versions: { electron: "33.0.0" } }, cefQuery: () => {} },
  }).ctx.VeilBreak.verify();
  assert.equal(cleanElectronApp.blocked, false, `Legitimate Electron/CEF desktop app MUST stay 0-FP (got ${cleanElectronApp.reasons})`);

  const cleanBravePlainHttp = await runStealthVm({
    origin: "http://192.168.1.50:8080",
    isSecureContext: false,
    uaData: null,
    canvasDeterministicNoise: true,
  }).ctx.VeilBreak.verify();
  assert.equal(cleanBravePlainHttp.blocked, false, `Brave deterministic Canvas2D farble on plain HTTP LAN MUST stay 0-FP (got ${cleanBravePlainHttp.reasons})`);

  const cleanHtmlDriverAttr = await runStealthVm({ htmlAttrs: { driver: "true" } }).ctx.VeilBreak.verify();
  assert.equal(cleanHtmlDriverAttr.blocked, false, `Page-owned <html driver="true"> MUST stay 0-FP (got ${cleanHtmlDriverAttr.reasons})`);

  const cleanCypressThemeGlobal = await runStealthVm({ extraWinProps: { CypressTheme: { dark: true } } }).ctx.VeilBreak.verify();
  assert.equal(cleanCypressThemeGlobal.blocked, false, `Page-owned CypressTheme global MUST stay 0-FP (got ${cleanCypressThemeGlobal.reasons})`);

  const cleanDomNamedCypress = await runStealthVm({ extraWinProps: { Cypress: { nodeType: 1, tagName: "DIV" } } }).ctx.VeilBreak.verify();
  assert.equal(cleanDomNamedCypress.blocked, false, `HTML named element <div id="Cypress"> on window MUST stay 0-FP (got ${cleanDomNamedCypress.reasons})`);

  const cleanEvalPathUrl = await runStealthVm({
    stackOverride: "Error: x\n    at run (https://app.example/evaluateOnNewDocument/gate.js:12:4)",
  }).ctx.VeilBreak.verify();
  assert.equal(cleanEvalPathUrl.blocked, false, `Script URL containing /evaluateOnNewDocument/ MUST stay 0-FP (got ${cleanEvalPathUrl.reasons})`);

  const cleanAndroidDesktopWorker = await runStealthVm({
    ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
    platform: "Linux x86_64",
    dm: 8,
    maxTouchPoints: 5,
    uaData: { brands: [{ brand: "Chromium", version: "149" }], platform: "Linux", mobile: false },
    extraWinProps: { trustedTypes: { defaultPolicy: null } },
    workerReply: {
      ua: "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Mobile Safari/537.36",
      pl: "Linux armv81",
      hw: 8,
      dm: 8,
      lg: "en-US",
      tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
      up: "Android",
      es: 1,
      wd: false,
      oc: 1,
      wr: "",
      cdp: 0,
      sd: 1,
    },
  }).ctx.VeilBreak.verify();
  assert.equal(cleanAndroidDesktopWorker.details.workerOk, true, "Worker MUST actually run even when window.trustedTypes exists with defaultPolicy:null");
  assert.equal(cleanAndroidDesktopWorker.blocked, false, `Android Desktop-Site mode Worker MUST stay 0-FP (got ${cleanAndroidDesktopWorker.reasons})`);

  const cleanAndroidFoldable = await runStealthVm({
    ua: "Mozilla/5.0 (Linux; Android 14; SM-F956B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Mobile Safari/537.36",
    platform: "Linux armv81",
    maxTouchPoints: 5,
    screenW: 768,
    screenH: 915,
    uaData: { brands: [{ brand: "Chromium", version: "149" }], platform: "Android", mobile: false },
    glVendor: "Qualcomm",
    glRenderer: "Adreno (TM) 750",
  }).ctx.VeilBreak.verify();
  assert.equal(cleanAndroidFoldable.blocked, false, `Unfolded Android foldable (width=768, mobile:false) MUST stay 0-FP (got ${cleanAndroidFoldable.reasons})`);

  // Stealth & Lesser-Known Browser Adversarial Detections (MUST BLOCK!)
  // A) Lightpanda (V8 + Zig DOM: real CSS without Blink -webkit-app-region, broken SVG Bezier, __lightpanda global)
  const lightpanda = await runStealthVm({
    cssProps: { display: true },
    uaData: null,
    svgMissing: true,
    extraWinProps: { __lightpanda: {} },
  }).ctx.VeilBreak.verify();
  assert.equal(lightpanda.blocked, true);
  assert.ok(lightpanda.reasons.includes("ENGINE_IDENTITY_CONTRADICTION"), `Lightpanda MUST trigger ENGINE_IDENTITY_CONTRADICTION (got ${lightpanda.reasons})`);
  assert.ok(lightpanda.reasons.includes("RUNTIME_INJECTION_LEAK"), `Lightpanda MUST trigger RUNTIME_INJECTION_LEAK (got ${lightpanda.reasons})`);

  // B) Camoufox (Gecko C++ fork spoofing Chrome + __camoufox leak + media viewport mismatch)
  const camoufox = await runStealthVm({
    cssProps: { display: true, "-moz-appearance": true },
    mozInner: 12,
    oscpu: "Linux x86_64",
    uaData: null,
    nonV8Eval: true,
    mmOverride: { "(min-width:1288px)": true },
    extraWinProps: { __camoufox: true },
  }).ctx.VeilBreak.verify();
  assert.equal(camoufox.blocked, true);
  assert.ok(camoufox.reasons.includes("ENGINE_IDENTITY_CONTRADICTION"));
  assert.ok(camoufox.reasons.includes("MEDIA_GEOMETRY_CONTRADICTION"));
  assert.ok(camoufox.reasons.includes("RUNTIME_INJECTION_LEAK"));

  // C) Patchright / Rebrowser / DrissionPage / Botasaurus / Pydoll / $wdc_ / Hex-patched ChromeDriver / <html webdriver> / sourceURL leak / throwing userAgentData
  for (const [label, opts] of [
    ["Patchright HeadlessChrome brands", { uaData: { brands: [{ brand: "HeadlessChrome", version: "149" }], platform: "Linux", mobile: false } }],
    ["UA vs Chromium brand major mismatch", { uaData: { brands: [{ brand: "Chromium", version: "128" }], platform: "Linux", mobile: false } }],
    ["Throwing navigator.userAgentData getter", { uaDataThrows: true }],
    ["Own-property navigator.userAgentData spoof", { ownUaData: true }],
    ["$wdc_ ChromeDriver leak", { extraWinProps: { $wdc_abcdef123456: 1 } }],
    ["Hex-patched ChromeDriver global", { extraWinProps: { $xyz_ABCDEFGHIJKLMNOPQR_Array: [] } }],
    ["Rebrowser global", { extraWinProps: { __rebrowser_init: 1 } }],
    ["DrissionPage global", { extraWinProps: { __drission: 1 } }],
    ["Botasaurus global", { extraWinProps: { __botasaurus: 1 } }],
    ["Pydoll global", { extraWinProps: { __pydoll: 1 } }],
    ["HTML webdriver attribute", { htmlAttrs: { webdriver: "true" } }],
    ["Exact window.Cypress global", { extraWinProps: { Cypress: {} } }],
    ["CDP evaluate sourceURL stack leak", { stackOverride: "Error: x\n    at pptr:evaluate;__puppeteer_evaluation_script__:1:1" }],
    ["CDP evaluateOnNewDocument evaluation frame", { stackOverride: "Error: x\n    at evaluateOnNewDocument:1:1" }],
  ]) {
    const r = await runStealthVm(opts).ctx.VeilBreak.verify();
    assert.equal(r.blocked, true, `${label} MUST be blocked (got score=${r.score}, reasons=${r.reasons})`);
  }

  // D) Anti-detect Chromium forks (GoLogin/AdsPower/Multilogin/Dolphin/Octo/BotBrowser/BitBrowser): hardware specs, iOS/Android cross-GPU, UTC tz lie, media/DPR/pointer, Worker tz/dm/lg mismatch
  const hwBad = await runStealthVm({ dm: 6, glVendor: "Apple Inc.", glRenderer: "ANGLE (Direct3D11 SwiftShader)" }).ctx.VeilBreak.verify();
  assert.equal(hwBad.blocked, true);
  assert.ok(hwBad.reasons.includes("HARDWARE_SPEC_LIE"));

  const vmIosAdreno = runStealthVm({
    ua: "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    platform: "iPhone", dm: null, maxTouchPoints: 5, uaData: null, cssProps: { display: true }, nonV8Eval: true,
    glVendor: "Qualcomm", glRenderer: "Adreno (TM) 740",
  });
  assert.equal("deviceMemory" in vmIosAdreno.ctx.navigator, false, "iOS Adreno fixture MUST omit navigator.deviceMemory");
  const iosAdreno = await vmIosAdreno.ctx.VeilBreak.verify();
  assert.equal(iosAdreno.blocked, true);
  assert.ok(iosAdreno.reasons.includes("HARDWARE_SPEC_LIE"));

  const utcTzLie = await runStealthVm({ intlTz: "UTC", tzOffsetMin: 300 }).ctx.VeilBreak.verify();
  assert.equal(utcTzLie.blocked, true);
  assert.ok(utcTzLie.reasons.includes("HARDWARE_SPEC_LIE"));

  const dprLie = await runStealthVm({ dpr: 2, mmOverride: { "(min-resolution:0.1dppx)": true, "(max-resolution:1.65dppx)": true } }).ctx.VeilBreak.verify();
  assert.equal(dprLie.blocked, true);
  assert.ok(dprLie.reasons.includes("MEDIA_GEOMETRY_CONTRADICTION"));

  const mobileDesktopPtr = await runStealthVm({
    ua: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Mobile Safari/537.36",
    platform: "Linux armv8l",
    maxTouchPoints: 0,
    screenW: 412,
    screenH: 915,
    uaData: { brands: [{ brand: "Chromium", version: "149" }], platform: "Android", mobile: false },
  }).ctx.VeilBreak.verify();
  assert.equal(mobileDesktopPtr.blocked, true);
  assert.ok(mobileDesktopPtr.reasons.includes("UA_DATA_LIE"));
  assert.ok(mobileDesktopPtr.reasons.includes("MEDIA_GEOMETRY_CONTRADICTION"));

  const workerTzLie = await runStealthVm({
    workerReply: {
      ua: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36",
      pl: "Linux x86_64",
      hw: 8,
      dm: 16, // contradicts main dm=32!
      lg: "zh-CN", // contradicts main en-US!
      tz: "Asia/Shanghai",
      up: "Linux",
      es: 1,
      wd: false,
      oc: 1,
      wr: "",
      cdp: 0,
      sd: 1,
    },
  }).ctx.VeilBreak.verify();
  assert.equal(workerTzLie.blocked, true);
  assert.ok(workerTzLie.reasons.includes("WORKER_REALM_CONTRADICTION"));

  // Exercise the ACTUAL emitted workerProbeSrc from buildBrowserGateScript() to prove it emits dm, lg, tz, up, es!
  const genSdkSrc = buildBrowserGateScript({ defaultMode: "strict", antiCdp: true });
  const wSrcMatch = genSdkSrc.match(/const src=("self\.onmessage=[^"]+");/);
  assert.ok(wSrcMatch, "Generated SDK MUST emit workerProbeSrc");
  const realWorkerSrc = JSON.parse(wSrcMatch[1]);
  let postedWorkerObj = null;
  const wSandbox = vm.createContext({
    navigator: {
      userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/158.0.0.0 Safari/537.36",
      platform: "Linux x86_64",
      hardwareConcurrency: 8,
      deviceMemory: 16,
      language: "fr-FR",
      userAgentData: { platform: "Linux" },
      webdriver: false,
    },
    console: { debug() {} },
    postMessage(msg) { postedWorkerObj = msg; },
  });
  wSandbox.self = wSandbox;
  vm.runInContext(realWorkerSrc + "\nself.onmessage();", wSandbox);
  assert.equal(postedWorkerObj.dm, 16, "Generated workerProbeSrc MUST emit deviceMemory");
  assert.equal(postedWorkerObj.lg, "fr-FR", "Generated workerProbeSrc MUST emit language");
  assert.ok(typeof postedWorkerObj.tz === "string" && postedWorkerObj.tz.length > 0, "Generated workerProbeSrc MUST emit IANA timeZone");
  assert.equal(postedWorkerObj.up, "Linux", "Generated workerProbeSrc MUST emit userAgentData.platform");
  assert.equal(postedWorkerObj.es, 1, "Generated workerProbeSrc MUST emit V8 stack engine indicator");

  // E) Live SDK Stage-2 Float64Array ring buffer: 50-step linear drag BLOCKS (even with untrusted noise!), 45° & horizontal Mouse Keys ALLOW!
  const vmLin = runStealthVm();
  const btn = new vmLin.Element();
  btn.tagName = "BUTTON";
  btn.getBoundingClientRect = () => ({ left: 200, top: 200, right: 400, bottom: 260, width: 200, height: 60 });
  const firePm = (x, y, trusted = true) => {
    const pm = new vmLin.VmEvent("pointermove", trusted);
    pm.pointerType = "mouse"; pm.clientX = x; pm.clientY = y; pm.movementX = 5; pm.movementY = 4;
    for (const fn of vmLin.listeners.pointermove || []) fn(pm);
  };
  // 50-step perfectly collinear path from (50, 50) to exact center (300, 230) + untrusted synthetic jitter attempting to poison ring buffer
  for (let i = 0; i <= 50; i++) {
    const t = i / 50;
    firePm(50 + 250 * t, 50 + 180 * t, true);
    if (i === 25) firePm(999, 12, false); // untrusted synthetic poison MUST be ignored!
  }
  const evLin = new vmLin.VmEvent("click", true);
  evLin.detail = 1; evLin.pointerType = "mouse"; evLin.clientX = 300; evLin.clientY = 230; evLin.target = btn;
  const kLin = vmLin.ctx.VeilBreak.evaluateClick(evLin, btn, "strict");
  assert.equal(kLin.blocked, true);
  assert.ok(kLin.reasons.includes("LINEAR_ROBOTIC_TRAJECTORY"));

  // Axis-locked Mouse Keys (purely horizontal dy=0) MUST stay 0-FP!
  for (let i = 0; i <= 12; i++) firePm(50 + 250 * (i / 12), 230, true);
  const evAxis = new vmLin.VmEvent("click", true);
  evAxis.detail = 1; evAxis.pointerType = "mouse"; evAxis.clientX = 300; evAxis.clientY = 230; evAxis.target = btn;
  const kAxis = vmLin.ctx.VeilBreak.evaluateClick(evAxis, btn, "strict");
  assert.equal(kAxis.blocked, false, "Axis-locked horizontal Mouse Keys click MUST stay 0-FP");

  // 45° Mouse Keys diagonal (dx === dy) MUST stay 0-FP!
  for (let i = 0; i <= 12; i++) firePm(100 + 200 * (i / 12), 30 + 200 * (i / 12), true);
  const evDiag45 = new vmLin.VmEvent("click", true);
  evDiag45.detail = 1; evDiag45.pointerType = "mouse"; evDiag45.clientX = 300; evDiag45.clientY = 230; evDiag45.target = btn;
  const kDiag45 = vmLin.ctx.VeilBreak.evaluateClick(evDiag45, btn, "strict");
  assert.equal(kDiag45.blocked, false, "45-degree Mouse Keys diagonal MUST stay 0-FP");

  // Stale trajectory samples (> 400ms pause before click) MUST expire and NOT fire LINEAR_ROBOTIC_TRAJECTORY!
  for (let i = 0; i <= 15; i++) {
    const t = i / 15;
    firePm(50 + 250 * t, 50 + 180 * t, true);
  }
  vmLin.advanceClock(650);
  const evStale = new vmLin.VmEvent("click", true);
  evStale.detail = 1; evStale.pointerType = "mouse"; evStale.clientX = 300; evStale.clientY = 230; evStale.target = btn;
  const kStale = vmLin.ctx.VeilBreak.evaluateClick(evStale, btn, "strict");
  assert.equal(kStale.blocked, false, "Expired (>400ms) straight trajectory before click MUST stay 0-FP");

  // Zero-dwell assistive activation (NVDA/JAWS virtual cursor: pointerdown + click at exact same timestamp, dwellMs === 0) MUST stay 0-FP even after recent linear pointer movement!
  for (let i = 0; i <= 15; i++) {
    const t = i / 15;
    firePm(50 + 250 * t, 50 + 180 * t, true);
  }
  const pdZero = new vmLin.VmEvent("pointerdown", true);
  pdZero.pointerType = "mouse";
  for (const fn of vmLin.listeners.pointerdown || []) fn(pdZero);
  const evZeroDwell = new vmLin.VmEvent("click", true);
  evZeroDwell.detail = 1; evZeroDwell.pointerType = "mouse"; evZeroDwell.clientX = 300; evZeroDwell.clientY = 230; evZeroDwell.target = btn;
  const kZeroDwell = vmLin.ctx.VeilBreak.evaluateClick(evZeroDwell, btn, "strict");
  assert.equal(kZeroDwell.blocked, false, "Zero-dwell assistive activation (dwellMs === 0) MUST stay 0-FP even after straight pointer move");

  // F) Intrinsic tampering defense (Math.sqrt / RegExp[Symbol.split] / matchMedia) + compacted SDK syntax across all build modes
  for (const opts of [
    { basePath: "/_vb" },
    { basePath: "/_vb", stealthMode: true },
    { basePath: "/_vb", unified: true },
    { basePath: "/_vb", unified: true, stealthMode: true },
    { basePath: "/_vb", unified: true, attestKey: Buffer.alloc(32, 7) },
  ]) {
    const out = buildBrowserGateScript(opts);
    assert.doesNotThrow(() => new Function(out), `buildBrowserGateScript(${JSON.stringify(Object.keys(opts))}) MUST parse cleanly`);
  }
  const vmTamper = runStealthVm();
  vm.runInContext("Math.sqrt = () => 1;", vmTamper.ctx);
  const tamperedRes = await vmTamper.ctx.VeilBreak.verify();
  assert.equal(tamperedRes.blocked, true);
  assert.ok(tamperedRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Post-load Math.sqrt tamper MUST trigger NATIVE_FUNCTION_TAMPERED (got ${tamperedRes.reasons})`);

  const vmSplitTamper = runStealthVm();
  vm.runInContext("RegExp.prototype[Symbol.split] = () => [];", vmSplitTamper.ctx);
  const splitTamperedRes = await vmSplitTamper.ctx.VeilBreak.verify();
  assert.equal(splitTamperedRes.blocked, true);
  assert.ok(splitTamperedRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Post-load RegExp[Symbol.split] tamper MUST trigger NATIVE_FUNCTION_TAMPERED (got ${splitTamperedRes.reasons})`);

  const vmMmTamper = runStealthVm();
  vm.runInContext("window.matchMedia = () => ({ matches: false });", vmMmTamper.ctx);
  const mmTamperedRes = await vmMmTamper.ctx.VeilBreak.verify();
  assert.equal(mmTamperedRes.blocked, true);
  assert.ok(mmTamperedRes.reasons.includes("NATIVE_FUNCTION_TAMPERED"), `Post-load matchMedia tamper MUST trigger NATIVE_FUNCTION_TAMPERED (got ${mmTamperedRes.reasons})`);
});
