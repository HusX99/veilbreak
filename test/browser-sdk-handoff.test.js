"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  resolvePreset,
  buildBrowserGateScript,
  createVeilBreakMiddleware,
  createVeilBreakServer,
} = require("../src/index.js");

const {
  CHROME_UA,
  makeBrowserHeaders,
  terminateChromeProcessGroup,
  resolvePortableTscBin,
  linkTypePackagesForTsc,
} = require("./helpers.js");

test("72. Pass-42 regressions: Trusted Types native inner XHR HTML document path (VM + Chrome), CORS 302 cross-origin handoff without leaking X-VB-*, Request.prototype.clone() replayability, Windows chrome.exe discovery, _cjsPkgInstalled require.resolve.paths, and scheduler abort on unconfirmed cleanup", async (t) => {
  const vm = require("node:vm");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const httpMod = require("node:http");
  const { execFileSync, spawn } = require("node:child_process");
  const nodeCrypto = require("node:crypto");
  const {
    getChromeFallbackNames,
    resolveBrowserBin,
    CJS_REQUIRE_HELPER,
    runHumanControlBrowser,
    runNodeBrowserCase,
    createBenchCaseScheduler,
  } = require("../benchmarks/run_live_benchmark.js");

  // (#1 & Pass-43 #4/#5/#8) Protected XHR responseType="document" under strict Trusted Types stays on fetch(mode:"same-origin")
  //                         (zero X-VB-* on native network XHR!) and parses HTML/DTD-XML locally via credential-free revoked blob: XHR!
  await t.test("72.1 (#1 / Pass-43 #4/#5/#8) Protected XHR document under Trusted Types keeps attestation on same-origin Fetch and parses locally via revoked blob: XHR", { timeout: 45000 }, async () => {
    const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], antiCdp: false });
    let policyCreated = false;
    const fetchApiCalls = [];
    const innerCalls = [];
    const revokedUrls = [];
    const blobStore = new Map();
    let blobSeq = 0;

    class MockEvent { constructor(ty) { this.type = ty; } }
    class MockProgressEvent extends MockEvent {
      constructor(ty, o = {}) { super(ty); this.lengthComputable = Boolean(o.lengthComputable); this.loaded = Number(o.loaded || 0); this.total = Number(o.total || 0); }
    }
    class MockET {
      constructor() { this._ls = new Map(); }
      addEventListener(ty, fn, opts) { const a = this._ls.get(ty) || []; a.push({ fn, once: Boolean(opts && opts.once) }); this._ls.set(ty, a); }
      removeEventListener(ty, fn) { const a = this._ls.get(ty); if (a) this._ls.set(ty, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
        for (const it of (this._ls.get(ev.type) || []).slice()) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
        return true;
      }
    }
    class BlobDocXhr extends MockET {
      constructor() {
        super();
        this.readyState = 0; this.status = 0; this.statusText = ""; this.responseType = "";
        this.response = null; this.responseText = ""; this.responseXML = null; this.responseURL = "";
        this.timeout = 0; this.withCredentials = false; this.upload = new MockET();
        this._hdrs = new Map(); this._respHdrs = new Map();
      }
      open(m, u) { this._m = m; this._u = String(u); this.readyState = 1; }
      setRequestHeader(k, v) { this._hdrs.set(String(k).toLowerCase(), String(v)); }
      overrideMimeType(m) { this._om = m; }
      getResponseHeader(k) { return this._respHdrs.get(String(k).toLowerCase()) ?? null; }
      getAllResponseHeaders() { return [...this._respHdrs.entries()].map(([k, v]) => `${k}: ${v}\r\n`).join(""); }
      abort() { this._aborted = true; this.readyState = 0; }
      send() {
        innerCalls.push({ method: this._m, url: this._u, responseType: this.responseType, headers: new Map(this._hdrs) });
        const blob = blobStore.get(this._u);
        queueMicrotask(async () => {
          if (this._aborted) return;
          if (!blob) {
            this.readyState = 4;
            this.dispatchEvent(new MockEvent("error"));
            this.dispatchEvent(new MockProgressEvent("loadend"));
            return;
          }
          const txt = await blob.text();
          if (this._aborted) return;
          this.status = 200; this.statusText = "OK"; this.responseURL = this._u;
          const nativeDoc = {
            nodeType: 9,
            contentType: blob.type.split(";")[0],
            title: /<title>([^<]+)<\/title>/i.exec(txt)?.[1] || "",
            body: { textContent: txt },
            URL: this._u,
            documentURI: this._u,
            baseURI: this._u,
            getElementsByTagName: () => [],
            getElementsByTagNameNS: () => [],
          };
          this.response = nativeDoc; this.responseXML = nativeDoc;
          this.readyState = 4;
          this.dispatchEvent(new MockEvent("readystatechange"));
          this.dispatchEvent(new MockProgressEvent("load", { lengthComputable: true, loaded: txt.length, total: txt.length }));
          this.dispatchEvent(new MockProgressEvent("loadend", { lengthComputable: true, loaded: txt.length, total: txt.length }));
        });
      }
    }
    class MockURL extends URL {
      static createObjectURL(b) {
        const u = `blob:https://app.example/doc-${++blobSeq}`;
        blobStore.set(u, b);
        return u;
      }
      static revokeObjectURL(u) {
        revokedUrls.push(u);
        blobStore.delete(u);
      }
    }
    const tt = { defaultPolicy: null, createPolicy() { policyCreated = true; throw new TypeError("disallowed"); } };
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL: MockURL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, AbortController, DOMException, TextEncoder, TextDecoder,
      Event: MockEvent, ProgressEvent: MockProgressEvent, EventTarget: MockET,
      XMLHttpRequest: BlobDocXhr,
      trustedTypes: tt,
      DOMParser: class { parseFromString() { throw new TypeError("TrustedHTML required"); } },
      crypto: { subtle: nodeCrypto.webcrypto.subtle, getRandomValues: (b) => nodeCrypto.randomFillSync(b) },
      location: { origin: "https://app.example", href: "https://app.example/ui", pathname: "/ui", protocol: "https:" },
      navigator: { userAgent: CHROME_UA, webdriver: false, languages: ["en-US"], platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8 },
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      document: { baseURI: "https://app.example/ui", readyState: "complete", createElement: () => ({ style: {} }), addEventListener() {} },
      addEventListener() {}, removeEventListener() {},
      fetch: async (input, init) => {
        const u = input instanceof Request ? input.url : String(input);
        if (u.endsWith("/__veilbreak/ticket")) {
          return new Response(JSON.stringify({ ok: true, ticket: "tk_p42_doc", challenge: "c42", difficulty: 0 }), {
            status: 200, headers: { "content-type": "application/json" },
          });
        }
        const h = new Headers(init?.headers || (input instanceof Request ? input.headers : undefined));
        fetchApiCalls.push({ url: u, mode: init?.mode, ticket: h.get("x-vb-ticket"), attest: h.get("x-vb-attest"), handoff: h.get("x-vb-handoff") });
        return new Response("<!doctype html><html><head><title>Protected HTML</title></head><body>trusted-ok</body></html>", {
          status: 200, headers: { "content-type": "text/html; charset=utf-8" },
        });
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(src, ctx);

    const x = new ctx.XMLHttpRequest();
    const evs = [];
    for (const e of ["load", "error", "loadend"]) x.addEventListener(e, () => evs.push(e));
    const done = new Promise((r) => x.addEventListener("loadend", r, { once: true }));
    x.open("GET", "/api/report.html");
    x.responseType = "document";
    x.send();
    await done;

    assert.deepEqual(evs, ["load", "loadend"], `Pass-43 #8: Strict Trusted Types document XHR MUST complete with load+loadend (got ${JSON.stringify(evs)})`);
    assert.equal(x.status, 200);
    assert.equal(x.response && x.response.title, "Protected HTML");
    assert.equal(x.response && x.response.URL, "https://app.example/api/report.html", "Pass-43 #8: blob:-parsed document MUST rewrite URL to responseURL");
    assert.equal(x.response && x.response.baseURI, "https://app.example/api/report.html", "Pass-43 #8: blob:-parsed document MUST rewrite baseURI to responseURL");
    assert.equal(x.responseXML, x.response);
    assert.equal(fetchApiCalls.length, 1, "Pass-43 #8: Network request MUST go through Fetch once");
    assert.equal(fetchApiCalls[0].mode, "same-origin", "Pass-43 #8 (CWE-201): Attested document XHR MUST keep network transport on fetch(mode:'same-origin')");
    assert.equal(fetchApiCalls[0].ticket, "tk_p42_doc");
    assert.ok(fetchApiCalls[0].attest);
    assert.equal(fetchApiCalls[0].handoff, "1");
    assert.equal(innerCalls.length, 1, "Pass-43 #8: Local blob: XHR MUST only parse the already-fetched bytes");
    assert.ok(innerCalls[0].url.startsWith("blob:"), `Pass-43 #8 (CWE-201): Native XHR MUST ONLY touch local blob: URL (got ${innerCalls[0].url})`);
    assert.equal(innerCalls[0].headers.size, 0, "Pass-43 #8 (CWE-201): Local blob: XHR MUST carry zero headers (never X-VB-*)");
    assert.equal(revokedUrls.length, 1, "Pass-43 #8: Temporary blob: URL MUST be revoked immediately");
    assert.equal(policyCreated, false, "Pass-43 #8: MUST NOT create any Trusted Types policy");

    // End-to-end real Chromium checks under strict Trusted Types (NO defaultPolicy):
    //   (a) connect-src 'self' blob: -> parses HTML document via credential-free blob: XHR with real responseURL & attested server hit
    //   (b) default-src 'self' (blocking blob:) -> fails closed with error (never leaks X-VB-* to native XHR, never silent null load)
    const chromeBin = resolveBrowserBin("VB_CHROME_BIN", getChromeFallbackNames(), { throwOnInvalid: false }).bin;
    if (chromeBin && process.platform === "linux") {
      const runChromeTtCase = async (cspHeader) => {
        let apiHits = 0;
        const seenAttested = [];
        let chromeReport = null;
        let resolveReport = null;
        const reportP = new Promise((r) => { resolveReport = r; });
        const mw = createVeilBreakMiddleware({
          mode: "monitor",
          secret: "pass42-chrome-tt-secret-32bytes!",
          protectedPaths: ["/api"],
          antiCdp: false,
          ticketPowBits: 0,
        });
        const srv = httpMod.createServer(async (req, res) => {
          const handled = await mw(req, res);
          if (handled) return;
          if (req.url === "/page") {
            res.writeHead(200, {
              "Content-Type": "text/html; charset=utf-8",
              "Content-Security-Policy": cspHeader,
            });
            res.end(`<!doctype html><html><head><script src="/__veilbreak/gate.js"></script></head><body><script>
(async () => {
  const out = { dpBlocked: false };
  try { new DOMParser().parseFromString("<p>x</p>", "text/html"); } catch (e) { out.dpBlocked = e.name; }
  await new Promise((done) => {
    const x = new XMLHttpRequest();
    x.responseType = "document";
    x.onload = () => {
      out.ev = "load";
      out.status = x.status;
      out.title = x.response && x.response.title;
      out.text = x.response && x.response.querySelector("#v") && x.response.querySelector("#v").textContent;
      out.docUrl = x.response && x.response.URL;
      out.docBase = x.response && x.response.baseURI;
      out.hasPolicy = Boolean(window.trustedTypes && window.trustedTypes.defaultPolicy);
      done();
    };
    x.onerror = () => { out.ev = "error"; out.status = x.status; out.hasPolicy = Boolean(window.trustedTypes && window.trustedTypes.defaultPolicy); done(); };
    x.open("GET", "/api/tt-doc");
    x.send();
  });
  await fetch("/report", { method: "POST", body: JSON.stringify(out) });
})();
</script></body></html>`);
            return;
          }
          if (req.url === "/api/tt-doc") {
            apiHits += 1;
            const attested = Boolean(req.headers["x-vb-ticket"] && req.headers["x-vb-nonce"] && req.headers["x-vb-attest"]);
            seenAttested.push(attested ? "1" : "0");
            res.writeHead(200, {
              "Content-Type": "text/html; charset=utf-8",
              "X-Test-Attested": attested ? "1" : "0",
            });
            res.end("<!doctype html><html><head><title>Chrome-TT-OK</title></head><body><div id=\"v\">real-html-doc</div></body></html>");
            return;
          }
          if (req.url === "/report") {
            let body = "";
            req.on("data", (c) => { body += c; });
            req.on("end", () => {
              try { chromeReport = JSON.parse(body); } catch {}
              res.writeHead(204);
              res.end();
              if (resolveReport) resolveReport();
            });
            return;
          }
          res.writeHead(404);
          res.end();
        });
        await new Promise((r) => srv.listen(0, "127.0.0.1", r));
        const profDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p43_chrome_tt_"));
        const port = srv.address().port;
        const ch = spawn(
          chromeBin,
          ["--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-background-networking", `--user-data-dir=${profDir}`, `http://127.0.0.1:${port}/page`],
          { stdio: "ignore", detached: process.platform !== "win32" }
        );
        let launchErr = null;
        let resolveLaunchFail = null;
        const launchFailP = new Promise((r) => { resolveLaunchFail = r; });
        const closeP = new Promise((r) => {
          ch.once("close", r);
          ch.once("error", (err) => {
            launchErr = err;
            if (resolveLaunchFail) resolveLaunchFail();
            r();
          });
        });
        try {
          let tm = null;
          await Promise.race([reportP, launchFailP, new Promise((r) => { tm = setTimeout(r, 30000); })]);
          if (tm) clearTimeout(tm);
          if (launchErr) throw new Error(`Chrome launch failed cleanly: ${launchErr.message}`);
          return { port, apiHits, seenAttested, chromeReport };
        } finally {
          await terminateChromeProcessGroup(ch, closeP);
          await new Promise((r) => srv.close(r));
          fsMod.rmSync(profDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
        }
      };

      const resAllowBlob = await runChromeTtCase("default-src 'self'; connect-src 'self' blob:; script-src 'self' 'unsafe-inline'; require-trusted-types-for 'script'");
      assert.ok(resAllowBlob.chromeReport, "Pass-43 #4/#5/#8: Real Chrome Trusted Types (connect-src blob:) test MUST report outcome");
      assert.equal(resAllowBlob.chromeReport.dpBlocked, "TypeError", "Pass-43 #8: Chrome MUST actually enforce Trusted Types blocking DOMParser");
      assert.equal(resAllowBlob.chromeReport.ev, "load", `Pass-43 #8: Real Chrome HTML XHR MUST parse via local blob: XHR under Trusted Types (got ${JSON.stringify(resAllowBlob.chromeReport)})`);
      assert.equal(resAllowBlob.chromeReport.status, 200);
      assert.equal(resAllowBlob.chromeReport.title, "Chrome-TT-OK");
      assert.equal(resAllowBlob.chromeReport.text, "real-html-doc");
      assert.equal(resAllowBlob.chromeReport.docUrl, `http://127.0.0.1:${resAllowBlob.port}/api/tt-doc`);
      assert.equal(resAllowBlob.chromeReport.docBase, `http://127.0.0.1:${resAllowBlob.port}/api/tt-doc`);
      assert.equal(resAllowBlob.chromeReport.hasPolicy, false);
      assert.equal(resAllowBlob.apiHits, 1, `Pass-43 #4: Protected endpoint MUST be hit exactly once (got ${resAllowBlob.apiHits})`);
      assert.deepEqual(resAllowBlob.seenAttested, ["1"], `Pass-43 #4: Single Chrome API hit MUST carry full X-VB-* attestation (got ${JSON.stringify(resAllowBlob.seenAttested)})`);

      const resBlockBlob = await runChromeTtCase("default-src 'self'; script-src 'self' 'unsafe-inline'; require-trusted-types-for 'script'");
      assert.ok(resBlockBlob.chromeReport, "Pass-43 #8: Real Chrome Trusted Types (default-src 'self') test MUST report outcome");
      assert.equal(resBlockBlob.chromeReport.dpBlocked, "TypeError");
      assert.equal(resBlockBlob.chromeReport.ev, "error", `Pass-43 #8: When CSP blocks blob: without defaultPolicy, document XHR MUST fail closed with error (got ${JSON.stringify(resBlockBlob.chromeReport)})`);
      assert.equal(resBlockBlob.chromeReport.hasPolicy, false);
      assert.equal(resBlockBlob.apiHits, 1);
      assert.deepEqual(resBlockBlob.seenAttested, ["1"], "Pass-43 #4: Blocked-blob Chrome hit MUST still have been attested once");
    }
  });

  // (#2) Cross-origin 302 download redirects (Node HTTP wire-contract test): middleware + reverse proxy
  //      translate 302 -> 200 X-VB-Handoff-URL when X-VB-Handoff: 1 is present, and gate.js (Fetch + XHR)
  //      sends mode:"same-origin" to origin and credentials:"omit" without X-VB-* headers to CDN.
  //      (Real browser CORS enforcement with/without Access-Control-Allow-Origin is verified in Test 74.4.)
  await t.test("72.2 (#2) Node HTTP wire contract: middleware, reverse proxy, Fetch, and XHR translate 302 into credential-free handoff without X-VB-* leaks", async () => {
    const cdnSeen = [];
    const cdnSrv = httpMod.createServer((req, res) => {
      cdnSeen.push({ url: req.url, headers: { ...req.headers } });
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Access-Control-Allow-Origin": "*",
      });
      res.end("CORS-DOWNLOAD-OK");
    });
    await new Promise((r) => cdnSrv.listen(0, "127.0.0.1", r));
    const cdnPort = cdnSrv.address().port;
    const cdnDownloadUrl = `http://127.0.0.1:${cdnPort}/downloads/release.tar.gz?sig=v1`;

    // (a) Direct middleware (both Express-style and raw Node await mw(req, res))
    const mw = createVeilBreakMiddleware({
      mode: "monitor",
      secret: "pass42-handoff-mw-secret-32bytes",
      protectedPaths: ["/api"],
      requireFetchMetadata: false,
      bindIp: false,
    });
    const mwStrict = createVeilBreakMiddleware({
      mode: "strict",
      secret: "pass42-handoff-strict-secret-32b",
      protectedPaths: ["/api"],
      requireFetchMetadata: false,
      bindIp: false,
    });
    const appSrv = httpMod.createServer(async (req, res) => {
      const handled = await mw(req, res);
      if (handled) return;
      if (req.url === "/api/dl-writehead") {
        res.writeHead(302, { Location: cdnDownloadUrl, "Content-Type": "text/html" });
        res.end("<html>redirecting</html>");
        return;
      }
      if (req.url === "/api/dl-express-style") {
        res.statusCode = 302;
        res.setHeader("Location", cdnDownloadUrl);
        res.setHeader("Content-Type", "text/plain");
        res.end("Found. Redirecting...");
        return;
      }
      if (req.url === "/api/dl-same-origin") {
        res.writeHead(302, { Location: "/api/final-local" });
        res.end();
        return;
      }
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("LOCAL-OK");
    });
    await new Promise((r) => appSrv.listen(0, "127.0.0.1", r));
    const appPort = appSrv.address().port;
    const appOrigin = `http://127.0.0.1:${appPort}`;

    // (b) Reverse proxy server (createVeilBreakServer) wrapping a plain upstream returning 302
    const upSrv = httpMod.createServer((req, res) => {
      if (req.url === "/api/up-dl") {
        res.writeHead(302, { Location: cdnDownloadUrl, "Content-Type": "text/html" });
        res.end("upstream redirect body");
        return;
      }
      res.writeHead(200);
      res.end("up-ok");
    });
    await new Promise((r) => upSrv.listen(0, "127.0.0.1", r));
    const upPort = upSrv.address().port;
    const vbProxy = createVeilBreakServer({
      target: `http://127.0.0.1:${upPort}`,
      mode: "monitor",
      secret: "pass42-handoff-px-secret-32bytes",
      protectedPaths: ["/api"],
      requireFetchMetadata: false,
      bindIp: false,
    });
    const proxyOrigin = await vbProxy.listen(0, "127.0.0.1");

    const strictSrv = httpMod.createServer(async (req, res) => {
      const handled = await mwStrict(req, res);
      if (handled) return;
      if (req.url === "/api/strict-dl") {
        res.writeHead(302, { Location: cdnDownloadUrl });
        res.end("redirecting");
        return;
      }
      res.writeHead(200);
      res.end("ok");
    });
    await new Promise((r) => strictSrv.listen(0, "127.0.0.1", r));
    const strictOrigin = `http://127.0.0.1:${strictSrv.address().port}`;

    try {
      const runBrowserAgainst = async (origin) => {
        const src = buildBrowserGateScript({ defaultMode: "monitor", protectedPaths: ["/api"], antiCdp: false });
        const recordedFetches = [];
        class MockEv { constructor(ty) { this.type = ty; } }
        class MockPE extends MockEv { constructor(ty, o = {}) { super(ty); Object.assign(this, o); } }
        class MockET {
          constructor() { this._l = new Map(); }
          addEventListener(ty, fn, o) { const a = this._l.get(ty) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(ty, a); }
          removeEventListener(ty, fn) { const a = this._l.get(ty); if (a) this._l.set(ty, a.filter((x) => x.fn !== fn)); }
          dispatchEvent(ev) {
            const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
            for (const it of (this._l.get(ev.type) || []).slice()) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
            return true;
          }
        }
        class StubXhr extends MockET {
          constructor() { super(); this.readyState = 0; this.status = 0; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new MockET(); }
          open() { this.readyState = 1; } setRequestHeader() {} overrideMimeType() {} abort() { this.readyState = 0; } send() {}
        }
        const ctx = vm.createContext({
          window: null, self: null, globalThis: null,
          console: { log() {}, warn() {}, error() {}, debug() {} },
          setTimeout, clearTimeout, queueMicrotask,
          URL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, AbortController, DOMException, TextEncoder, TextDecoder,
          Event: MockEv, ProgressEvent: MockPE, EventTarget: MockET, XMLHttpRequest: StubXhr,
          crypto: { subtle: nodeCrypto.webcrypto.subtle, getRandomValues: (b) => nodeCrypto.randomFillSync(b) },
          location: { origin, href: `${origin}/home`, pathname: "/home", protocol: "http:" },
          navigator: { userAgent: CHROME_UA, webdriver: false, languages: ["en-US"], platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8 },
          performance: { now: () => Date.now(), getEntriesByType: () => [] },
          document: { baseURI: `${origin}/home`, readyState: "complete", createElement: () => ({ style: {} }), addEventListener() {} },
          addEventListener() {}, removeEventListener() {},
          fetch: async (input, init) => {
            const u = input instanceof Request ? input.url : String(input);
            const method = (init && init.method) || (input instanceof Request ? input.method : "GET");
            const mode = (init && init.mode) || (input instanceof Request ? input.mode : undefined);
            const credentials = (init && init.credentials) || (input instanceof Request ? input.credentials : undefined);
            const hdrs = new Headers(init && init.headers ? init.headers : (input instanceof Request ? input.headers : undefined));
            hdrs.set("user-agent", CHROME_UA);
            hdrs.set("accept-language", "en-US,en;q=0.9");
            recordedFetches.push({ url: u, method, mode, credentials, handoffHdr: hdrs.get("x-vb-handoff"), ticketHdr: hdrs.get("x-vb-ticket") });
            return globalThis.fetch(u, { method, headers: hdrs, redirect: "manual" });
          },
        });
        ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
        vm.runInContext(src, ctx);
        return { ctx, recordedFetches };
      };

      // Fetch + XHR against middleware (both writeHead and Express-style statusCode+setHeader+end)
      const envMw = await runBrowserAgainst(appOrigin);
      const r1 = await envMw.ctx.fetch("/api/dl-writehead", {
        credentials: "include",
        headers: { Authorization: "Bearer secret", Range: "bytes=0-15" },
      });
      assert.equal(r1.status, 200);
      assert.equal(await r1.text(), "CORS-DOWNLOAD-OK", "Pass-42 #2: Fetch MUST complete cross-origin 302 download via middleware handoff");

      const r2 = await envMw.ctx.fetch("/api/dl-express-style", { headers: { Range: "bytes=0-7" } });
      assert.equal(r2.status, 200);
      assert.equal(await r2.text(), "CORS-DOWNLOAD-OK", "Pass-42 #2: Express-style res.statusCode=302+setHeader+end MUST also translate cleanly");

      // Caller mode: "same-origin" MUST NOT send X-VB-Handoff: 1 (middleware leaves 302 untranslated)
      const rSameOriginMode = await envMw.ctx.fetch("/api/dl-writehead", { mode: "same-origin" });
      assert.equal(rSameOriginMode.status, 302, "Pass-42 #2: Caller mode:'same-origin' MUST NOT opt into cross-origin handoff");
      assert.equal(rSameOriginMode.headers.get("x-vb-handoff-url"), null);

      // Same-origin 302 MUST NOT be translated to X-VB-Handoff-URL!
      const rLocalRedir = await envMw.ctx.fetch("/api/dl-same-origin");
      assert.equal(rLocalRedir.status, 302, "Pass-42 #2: Same-origin 302 MUST stay a regular 302 redirect");
      assert.equal(rLocalRedir.headers.get("x-vb-handoff-url"), null);

      // XHR against middleware (bounded by test-owned deadline so missing loadend fails fast and closes servers)
      const xMw = new envMw.ctx.XMLHttpRequest();
      const dXMw = new Promise((resolve, reject) => {
        const dlTimer = setTimeout(() => reject(new Error("Pass-44 #7: Protected XHR did not emit loadend within 5000ms")), 5000);
        xMw.addEventListener("loadend", () => {
          clearTimeout(dlTimer);
          resolve();
        }, { once: true });
      });
      xMw.open("GET", "/api/dl-writehead");
      xMw.setRequestHeader("Authorization", "Bearer xhr-secret");
      xMw.setRequestHeader("Range", "bytes=0-10");
      xMw.send();
      await dXMw;
      assert.equal(xMw.status, 200);
      assert.equal(xMw.responseText, "CORS-DOWNLOAD-OK", "Pass-42 #2: Protected XHR MUST complete cross-origin 302 download via handoff");

      // Fetch against createVeilBreakServer reverse proxy
      const envPx = await runBrowserAgainst(proxyOrigin);
      const rPx = await envPx.ctx.fetch("/api/up-dl", { headers: { Authorization: "Bearer px-secret", Range: "bytes=0-9" } });
      assert.equal(rPx.status, 200);
      assert.equal(await rPx.text(), "CORS-DOWNLOAD-OK", "Pass-42 #2: createVeilBreakServer reverse proxy MUST translate upstream 302 into credential-free handoff");

      // Verify CDN NEVER received any X-VB-* or Authorization headers on ANY of the 4 downloads!
      assert.equal(cdnSeen.length, 4, `Pass-42 #2: Expected 4 credential-free CDN downloads (got ${cdnSeen.length})`);
      for (const hit of cdnSeen) {
        assert.equal(hit.headers["x-vb-ticket"], undefined, "Pass-42 #2: CDN MUST NOT receive X-VB-Ticket");
        assert.equal(hit.headers["x-vb-nonce"], undefined, "Pass-42 #2: CDN MUST NOT receive X-VB-Nonce");
        assert.equal(hit.headers["x-vb-attest"], undefined, "Pass-42 #2: CDN MUST NOT receive X-VB-Attest");
        assert.equal(hit.headers["x-vb-handoff"], undefined, "Pass-42 #2: CDN MUST NOT receive X-VB-Handoff");
        assert.equal(hit.headers["authorization"], undefined, "Pass-42 #2: CDN MUST NOT receive Authorization");
        assert.ok(hit.headers["range"], "Pass-42 #2: Allowlisted Range header MUST be forwarded to CDN");
      }
      // Verify all attested origin hops stayed mode:"same-origin" and CDN hops used credentials:"omit"
      const allRecorded = [...envMw.recordedFetches, ...envPx.recordedFetches];
      const attestedOriginFetches = allRecorded.filter((f) => Boolean(f.ticketHdr) && (f.url.startsWith(appOrigin) || f.url.startsWith(proxyOrigin)));
      assert.ok(attestedOriginFetches.length >= 6, `Pass-43 #2: Expected >= 6 attested app/proxy fetches (got ${attestedOriginFetches.length})`);
      for (const f of attestedOriginFetches) {
        assert.equal(f.mode, "same-origin", `Pass-43 #2: Every attested app/proxy fetch (${f.url}) MUST enforce mode:'same-origin' (got ${f.mode})`);
      }
      const cdnFetches = allRecorded.filter((f) => f.url.startsWith(`http://127.0.0.1:${cdnPort}/`));
      assert.equal(cdnFetches.length, 4);
      for (const f of cdnFetches) {
        assert.equal(f.credentials, "omit", "Pass-42 #2: Cross-origin handoff fetch MUST use credentials:'omit'");
        assert.equal(f.ticketHdr, null);
      }
      // Verify strict mode blocks unattested 302 requests AND translates validly attested GET + X-VB-Handoff: 1 into 200 X-VB-Handoff-URL!
      const unattStrict = await globalThis.fetch(`${strictOrigin}/api/strict-dl`, {
        headers: { ...makeBrowserHeaders(), "x-vb-handoff": "1" },
        redirect: "manual",
      });
      assert.equal(unattStrict.status, 403, "Pass-42 #2: Strict mode MUST still deny unattested requests even with X-VB-Handoff: 1");
      const tkStrictR = await globalThis.fetch(`${strictOrigin}/__veilbreak/ticket`, {
        headers: makeBrowserHeaders(),
      });
      const tkStrict = await tkStrictR.json();
      const sNonce = "strictnonce42";
      let powNonce = "";
      for (let i = 0; i < 500000; i++) {
        const cand = i.toString(36);
        const h = nodeCrypto.createHash("sha256").update(`VB_POW_V2|${tkStrict.ticket}|${tkStrict.challenge}|${cand}`).digest();
        let bits = 0;
        for (const b of h) { if (b === 0) bits += 8; else { bits += Math.clz32(b) - 24; break; } }
        if (bits >= (tkStrict.difficulty || 0)) { powNonce = cand; break; }
      }
      const dig = nodeCrypto.createHash("sha256")
        .update(`VB_ATTEST_V2|${tkStrict.ticket}|${sNonce}|0|0|Linux x86_64|${tkStrict.challenge}|${powNonce}|GET|/api/strict-dl`)
        .digest("hex");
      const attHeader = JSON.stringify({ v: 2, s: 0, f: 0, p: "Linux x86_64", w: powNonce, m: "GET", u: "/api/strict-dl", d: dig });
      const attStrictR = await globalThis.fetch(`${strictOrigin}/api/strict-dl`, {
        headers: {
          ...makeBrowserHeaders(),
          "x-vb-ticket": tkStrict.ticket,
          "x-vb-nonce": sNonce,
          "x-vb-attest": attHeader,
          "x-vb-handoff": "1",
        },
        redirect: "manual",
      });
      assert.equal(attStrictR.status, 200, "Pass-42 #2: Strict mode with valid attestation + X-VB-Handoff: 1 MUST translate cross-origin 302 to 200 handoff");
      assert.equal(attStrictR.headers.get("x-vb-handoff-url"), cdnDownloadUrl);
      assert.match(String(attStrictR.headers.get("vary") || ""), /X-VB-Handoff/i);
      assert.equal(attStrictR.headers.get("cache-control"), "no-store");
    } finally {
      await new Promise((r) => strictSrv.close(r));
      await vbProxy.close();
      await new Promise((r) => upSrv.close(r));
      await new Promise((r) => appSrv.close(r));
      await new Promise((r) => cdnSrv.close(r));
    }
  });

  // (#3) Request.prototype.clone() carries known body-size provenance for ticket retries while keeping oversized/stream clones non-replayable!
  await t.test("72.3 (#3) Cloned short POST Request stays retry-eligible on 403 X-VB-Retry-Ticket while oversized/stream clones do not replay", async () => {
    const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], antiCdp: false });
    let apiHits = 0;
    const bodies = [];
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, AbortController, DOMException, TextEncoder, TextDecoder,
      crypto: { subtle: nodeCrypto.webcrypto.subtle, getRandomValues: (b) => nodeCrypto.randomFillSync(b) },
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
      navigator: { userAgent: CHROME_UA, webdriver: false, languages: ["en-US"], platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8 },
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      document: { baseURI: "https://app.example/home", readyState: "complete", createElement: () => ({ style: {} }), addEventListener() {} },
      addEventListener() {}, removeEventListener() {},
      fetch: async (input) => {
        const u = input instanceof Request ? input.url : String(input);
        if (u.endsWith("/__veilbreak/ticket")) {
          return new Response(JSON.stringify({ ok: true, ticket: "tk_p42_cl_" + apiHits, challenge: "c42", difficulty: 0 }), {
            status: 200, headers: { "content-type": "application/json" },
          });
        }
        apiHits += 1;
        const txt = input instanceof Request ? await input.text() : "";
        bodies.push(txt.length <= 32 ? txt : `<len:${txt.length}>`);
        if (apiHits === 1) return new Response("retry", { status: 403, headers: { "x-vb-retry-ticket": "1" } });
        return new Response("ok", { status: 200 });
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(src, ctx);

    // Cloned short POST Request (and chained clone) MUST retry cleanly!
    const origSmall = new ctx.Request("https://app.example/api/submit", { method: "POST", body: "short-cloned-body" });
    const clonedSmall = origSmall.clone().clone();
    const resSmall = await ctx.fetch(clonedSmall);
    assert.equal(resSmall.status, 200, "Pass-42 #3: Cloned short POST Request MUST retry and succeed on 403 X-VB-Retry-Ticket");
    assert.equal(apiHits, 2);
    assert.deepEqual(bodies, ["short-cloned-body", "short-cloned-body"]);

    // Cloned oversized (> 4 MiB) POST Request MUST remain non-replayable!
    apiHits = 0; bodies.length = 0;
    const origBig = new ctx.Request("https://app.example/api/submit", { method: "POST", body: "x".repeat(4 * 1024 * 1024 + 64) });
    const clonedBig = origBig.clone();
    const resBig = await ctx.fetch(clonedBig);
    assert.equal(resBig.status, 403, "Pass-42 #3: Cloned oversized POST Request MUST remain non-replayable");
    assert.equal(apiHits, 1);

    // Cloned ReadableStream POST Request MUST remain non-replayable!
    apiHits = 0; bodies.length = 0;
    const rs = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("stream-chunk")); c.close(); } });
    const origStream = new ctx.Request("https://app.example/api/submit", { method: "POST", body: rs, duplex: "half" });
    const clonedStream = origStream.clone();
    const resStream = await ctx.fetch(clonedStream);
    assert.equal(resStream.status, 403, "Pass-42 #3: Cloned ReadableStream POST Request MUST remain non-replayable");
    assert.equal(apiHits, 1);
  });

  // (#10, #11, #12) Windows chrome.exe discovery, _cjsPkgInstalled require.resolve.paths lookup, and unconfirmed cleanup stops scheduler!
  await t.test("72.4 (#10, #11, #12) Benchmark Windows chrome.exe discovery, CJS lookup roots, and unconfirmed cleanup halts scheduler", async () => {
    // (#10) Windows fallback names include chrome.exe while VB_CHROME_BIN override wins
    const winFallbacks = getChromeFallbackNames("win32");
    assert.ok(winFallbacks.includes("chrome"), `Pass-42 #10: Windows Chrome fallback names MUST include 'chrome' (got ${JSON.stringify(winFallbacks)})`);
    const tmpWin = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p42_winchrome_"));
    try {
      const chromeExe = pathMod.join(tmpWin, "chrome.exe");
      const customExe = pathMod.join(tmpWin, "custom-chrome.exe");
      fsMod.writeFileSync(chromeExe, "MZ");
      fsMod.writeFileSync(customExe, "MZ");
      const foundDefault = resolveBrowserBin("VB_CHROME_BIN", winFallbacks, {
        platform: "win32",
        env: { PATH: tmpWin, PATHEXT: ".exe;.cmd" },
        throwOnInvalid: false,
      });
      assert.equal(foundDefault.bin, chromeExe, "Pass-42 #10: Windows PATH discovery MUST find chrome.exe");
      const foundOverride = resolveBrowserBin("VB_CHROME_BIN", winFallbacks, {
        platform: "win32",
        env: { VB_CHROME_BIN: customExe, PATH: tmpWin, PATHEXT: ".exe;.cmd" },
        throwOnInvalid: false,
      });
      assert.equal(foundOverride.bin, customExe, "Pass-42 #10: Explicit VB_CHROME_BIN MUST still take precedence over PATH");
    } finally {
      fsMod.rmSync(tmpWin, { recursive: true, force: true });
    }

    // (#11) _cjsPkgInstalled discovers broken package in $HOME/.node_modules via require.resolve.paths (hidden package.json + missing entry)
    const tmpHome = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p42_home_"));
    try {
      const hiddenPkgDir = pathMod.join(tmpHome, ".node_modules", "vb-fake-pw-home");
      fsMod.mkdirSync(hiddenPkgDir, { recursive: true });
      fsMod.writeFileSync(
        pathMod.join(hiddenPkgDir, "package.json"),
        JSON.stringify({ name: "vb-fake-pw-home", main: "./missing-entry.js", exports: { ".": "./missing-entry.js" } })
      );
      const snippetBroken = `${CJS_REQUIRE_HELPER}\nrequireRequestedPkg("vb-fake-pw-home");`;
      let brokenErr = "";
      try {
        execFileSync(process.execPath, ["-e", snippetBroken], {
          env: { PATH: process.env.PATH || "", HOME: tmpHome, USERPROFILE: tmpHome },
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
        });
      } catch (e) {
        brokenErr = String(e.stderr || e.message || "");
      }
      assert.match(brokenErr, /VB_BROKEN_INTEGRATION/, `Pass-42 #11: Broken package in $HOME/.node_modules MUST report VB_BROKEN_INTEGRATION (got ${brokenErr})`);

      const snippetAbsent = `${CJS_REQUIRE_HELPER}\nrequireRequestedPkg("vb-truly-absent-pkg-xyz");`;
      let absentErr = "";
      try {
        execFileSync(process.execPath, ["-e", snippetAbsent], {
          env: { PATH: process.env.PATH || "", HOME: tmpHome, USERPROFILE: tmpHome },
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
        });
      } catch (e) {
        absentErr = String(e.stderr || e.message || "");
      }
      assert.match(absentErr, /VB_MISSING_INTEGRATION/, `Pass-42 #11: Truly absent package MUST still report VB_MISSING_INTEGRATION (got ${absentErr})`);
    } finally {
      fsMod.rmSync(tmpHome, { recursive: true, force: true });
    }

    // (#12) Unconfirmed cleanup propagates from case wrappers and halts createBenchCaseScheduler, while ordinary errors stay nonfatal
    const tmpOut = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p42_sched_"));
    try {
      const nodeRes = await runNodeBrowserCase(tmpOut, "unconfirmed_node", "Tier 2", "Unconfirmed Node Case", "process.exitCode = 0;", {
        spawnFn: async () => ({ status: 0, error: new Error("descendant survived"), stderr: "", missingToolMatched: false, cleanupConfirmed: false }),
      });
      assert.equal(nodeRes.status, "ERROR");
      assert.equal(nodeRes.cleanupConfirmed, false, "Pass-42 #12: runNodeBrowserCase MUST propagate cleanupConfirmed:false");

      const ctrlRes = await runHumanControlBrowser(tmpOut, "unconfirmed_ctrl", "Unconfirmed Ctrl Case", false, {
        browserBinOverride: "/bin/true",
        xvfbBinOverride: "/bin/true",
        xdotoolBinOverride: "/bin/true",
        spawnFn: async () => ({ status: 0, error: new Error("descendant survived"), stderr: "", cleanupConfirmed: false }),
      });
      assert.equal(ctrlRes.status, "ERROR");
      assert.equal(ctrlRes.cleanupConfirmed, false, "Pass-42 #12: runHumanControlBrowser MUST propagate cleanupConfirmed:false");

      const results = [];
      const runAndPush = createBenchCaseScheduler({ results });
      let ranAfterUnconfirmed = false;
      // Ordinary ERROR and SKIPPED_MISSING_TOOL rows MUST remain nonfatal
      assert.equal(await runAndPush(async () => ({ label: "ok_skip", status: "SKIPPED_MISSING_TOOL", note: "missing" })), true);
      assert.equal(await runAndPush(async () => ({ label: "ok_err", status: "ERROR", note: "ordinary failure" })), true);
      await assert.rejects(
        async () => {
          await runAndPush(async () => nodeRes);
          ranAfterUnconfirmed = true;
          await runAndPush(async () => ({ label: "should_not_run", status: "OK" }));
        },
        /cleanup/i,
        "Pass-42 #12: Scheduler MUST throw immediately on cleanupConfirmed:false"
      );
      assert.equal(ranAfterUnconfirmed, false, "Pass-42 #12: Subsequent cases MUST NOT be scheduled after unconfirmed cleanup");
      assert.equal(results.length, 3);
    } finally {
      fsMod.rmSync(tmpOut, { recursive: true, force: true });
    }
  });
});

test("73. Pass-43 audit regressions (Fetch RequestInit fn/primitive validation, POST->GET handoff wire method, XHR overrideMimeType+blob abort cleanup, duplicate Set-Cookie preservation, Express trust-proxy handoff origin, non-string reason list validation, Puppeteer merged NODE_PATH, legacy extensionless main ESM resolution, probe cgroup disposal errors, Windows batch fallback skip, sync spawn throw cgroup cleanup, package init error vs missing browser)", async (t) => {
  const vm = require("node:vm");
  const nodeCrypto = require("node:crypto");
  const fsMod = require("node:fs");
  const osMod = require("node:os");
  const pathMod = require("node:path");
  const httpMod = require("node:http");
  const { execFileSync } = require("node:child_process");
  const {
    resolveBrowserBin,
    getChromeFallbackNames,
    resolveCaseNodePath,
    formatBenchResult,
    assertLinuxContainmentReady,
    spawnWithProcessGroupTimeout,
    runNodeBrowserCase,
    CJS_REQUIRE_HELPER,
    ESM_IMPORT_HELPER,
  } = require("../benchmarks/run_live_benchmark.js");

  await t.test("73.1 (#6, #7, #8, #19) Fetch RequestInit function/primitive handling, POST->GET handoff wire method, and XHR overrideMimeType + blob: abort cleanup", async () => {
    const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], antiCdp: false });
    const calls = [];
    const revokedUrls = [];
    let tkCalls = 0;
    let blobSeq = 0;
    const blobStore = new Map();
    const pendingBlobXhrs = [];
    class MockEv { constructor(ty) { this.type = ty; } }
    class MockPE extends MockEv { constructor(ty, o = {}) { super(ty); Object.assign(this, o); } }
    class MockET {
      constructor() { this._l = new Map(); }
      addEventListener(ty, fn, o) { const a = this._l.get(ty) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(ty, a); }
      removeEventListener(ty, fn) { const a = this._l.get(ty); if (a) this._l.set(ty, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
        for (const it of (this._l.get(ev.type) || []).slice()) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
        return true;
      }
    }
    class MockXhr extends MockET {
      constructor() { super(); this.readyState = 0; this.status = 0; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new MockET(); }
      open(m, u) { this._m = m; this._u = String(u); this._aborted = false; this.readyState = 1; }
      setRequestHeader() {} overrideMimeType() {}
      abort() { this._aborted = true; this.readyState = 0; }
      send() {
        if (this._u.startsWith("blob:")) {
          pendingBlobXhrs.push(this);
        }
      }
    }
    class MockURL extends URL {
      static createObjectURL(b) { const u = `blob:https://app.example/p43-${++blobSeq}`; blobStore.set(u, b); return u; }
      static revokeObjectURL(u) { revokedUrls.push(u); blobStore.delete(u); }
    }
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL: MockURL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, AbortController, DOMException, TextEncoder, TextDecoder,
      Event: MockEv, ProgressEvent: MockPE, EventTarget: MockET, XMLHttpRequest: MockXhr,
      trustedTypes: { defaultPolicy: null },
      DOMParser: class { parseFromString() { throw new TypeError("Requires TrustedHTML"); } },
      crypto: { subtle: nodeCrypto.webcrypto.subtle, getRandomValues: (b) => nodeCrypto.randomFillSync(b) },
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
      navigator: { userAgent: CHROME_UA, webdriver: false, languages: ["en-US"], platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8 },
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      document: {
        baseURI: "https://app.example/home", readyState: "complete", createElement: () => ({ style: {} }), addEventListener() {},
        implementation: {
          createDocument() {
            return {
              nodeType: 9, documentElement: null,
              createElementNS(ns, n) { return { nodeName: n, namespaceURI: ns, children: [], attrs: new Map(), appendChild(c) { this.children.push(c); return c; }, setAttributeNS(a, b, c) { this.attrs.set(b, c); } }; },
              createTextNode(t) { return { nodeName: "#text", data: t }; },
              appendChild(c) { if (!this.documentElement) this.documentElement = c; return c; },
              getElementsByTagName: () => [], getElementsByTagNameNS: () => [],
            };
          },
        },
      },
      addEventListener() {}, removeEventListener() {},
      fetch: async (input, init) => {
        const u = input instanceof Request ? input.url : String(input);
        const method = (init && init.method) || (input instanceof Request ? input.method : "GET");
        if (u.endsWith("/__veilbreak/ticket")) {
          tkCalls += 1;
          return new Response(JSON.stringify({ ok: true, ticket: `tk43_${tkCalls}`, challenge: "c43", difficulty: 0 }), {
            status: 200, headers: { "content-type": "application/json" },
          });
        }
        let bodyText = "";
        if (init && typeof init.body === "string") bodyText = init.body;
        else if (input instanceof Request && input.body) bodyText = await input.text();
        let effectiveReq = null;
        if (u === "https://cdn.example/dl.bin") {
          effectiveReq = new Request(input, init);
        }
        calls.push({ url: u, method, bodyText, effectiveBody: effectiveReq ? effectiveReq.body : undefined, mode: init?.mode, credentials: init?.credentials });
        if (u === "https://app.example/api/post-redir-ho") {
          return {
            ok: false, status: 403, redirected: true, url: "https://app.example/api/post-redir-target",
            headers: new Headers({ "x-vb-denied": "1", "x-vb-redirect-get": "1" }),
            body: null,
          };
        }
        if (u === "https://app.example/api/post-redir-target") {
          return new Response("", { status: 200, headers: { "x-vb-handoff-url": "https://cdn.example/dl.bin" } });
        }
        if (u === "https://cdn.example/dl.bin") {
          return new Response("CDN-GET-OK", { status: 200 });
        }
        if (u === "https://app.example/api/text-as-xml") {
          return new Response("<ok><v>override-worked</v></ok>", { status: 200, headers: { "content-type": "text/plain" } });
        }
        if (u === "https://app.example/api/html-abort") {
          return new Response("<html><title>AbortMe</title></html>", { status: 200, headers: { "content-type": "text/html" } });
        }
        return new Response("ok", { status: 200 });
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(src, ctx);

    // (#7) Non-null primitives MUST reject before ticket acquisition; null/undefined omitted; function object accepted as RequestInit dictionary!
    for (const badInit of [false, 123, "bad"]) {
      await assert.rejects(() => ctx.fetch("/api/init-check", badInit), (err) => err && err.name === "TypeError", `Pass-43 #7: Primitive RequestInit (${String(badInit)}) MUST reject with TypeError`);
    }
    assert.equal(tkCalls, 0, "Pass-43 #7: Invalid primitive RequestInit MUST fail BEFORE acquiring a ticket");
    const rNull = await ctx.fetch("/api/init-null", null);
    assert.equal(rNull.status, 200, "Pass-43 #7: null RequestInit MUST be treated as omitted");
    const fnInit = Object.assign(() => {}, { method: "POST", body: "fn-payload" });
    const rFn = await ctx.fetch("/api/init-fn", fnInit);
    assert.equal(rFn.status, 200);
    const fnCall = calls.find((c) => c.url === "https://app.example/api/init-fn");
    assert.equal(fnCall && fnCall.method, "POST", "Pass-43 #7: Function RequestInit MUST preserve method:'POST'");
    assert.equal(fnCall && fnCall.bodyText, "fn-payload", "Pass-43 #7: Function RequestInit MUST preserve body");

    // (#19) POST -> 403 X-VB-Redirect-Get: 1 -> GET recovery -> 200 X-VB-Handoff-URL MUST send GET (not POST!) to CDN
    const rPrgHo = await ctx.fetch("/api/post-redir-ho", { method: "POST", body: "secret-post" });
    assert.equal(rPrgHo.status, 200);
    assert.equal(await rPrgHo.text(), "CDN-GET-OK");
    const cdnCall = calls.find((c) => c.url === "https://cdn.example/dl.bin");
    assert.ok(cdnCall, "Pass-43 #19: CDN handoff fetch MUST execute");
    assert.equal(cdnCall.method, "GET", `Pass-43 #19: GET recovery handoff MUST use wire method GET (got ${cdnCall.method})`);
    assert.equal(cdnCall.credentials, "omit");
    assert.equal(cdnCall.effectiveBody, null, "Pass-44 #4: Effective CDN GET Request MUST have body === null");

    // (#6) overrideMimeType("application/xml") at HEADERS_RECEIVED parses text/plain XML as Document under Trusted Types!
    const xOv = new ctx.XMLHttpRequest();
    const dOv = new Promise((r) => xOv.addEventListener("loadend", r, { once: true }));
    xOv.onreadystatechange = () => {
      if (xOv.readyState === 2) xOv.overrideMimeType("application/xml");
    };
    xOv.open("GET", "/api/text-as-xml");
    xOv.responseType = "document";
    xOv.send();
    await dOv;
    assert.ok(xOv.response && xOv.response.documentElement, "Pass-43 #6: overrideMimeType('application/xml') at HEADERS_RECEIVED MUST parse XML document");
    assert.equal(xOv.response.documentElement.nodeName, "ok");

    // (#8) Aborting an XHR while local blob: parser is pending MUST abort inner blob XHR and revoke blob URL!
    const xAb = new ctx.XMLHttpRequest();
    xAb.open("GET", "/api/html-abort");
    xAb.responseType = "document";
    xAb.send();
    for (let i = 0; i < 30 && pendingBlobXhrs.length === 0; i++) await new Promise((r) => setTimeout(r, 5));
    assert.equal(pendingBlobXhrs.length, 1, "Pass-43 #8: Local blob: XHR MUST be created for HTML under Trusted Types");
    xAb.abort();
    assert.equal(pendingBlobXhrs[0]._aborted, true, "Pass-43 #8: Aborting outer XHR MUST abort in-flight local blob: XHR");
    assert.equal(revokedUrls.length, 1, "Pass-43 #8: Aborting outer XHR MUST revoke temporary blob: URL");
  });

  await t.test("73.2 (#10, #11) Middleware preserves repeated Set-Cookie headers on handoff and honors Express trust proxy policy for external origin", async () => {
    const cdnUrl = "https://cdn.other.example/download.bin";
    const mw = createVeilBreakMiddleware({
      mode: "monitor",
      secret: "pass43-mw-handoff-secret-32bytes",
      protectedPaths: ["/api"],
      requireFetchMetadata: false,
      bindIp: false,
    });

    // (#10) Real HTTP server testing both flat-array writeHead with duplicate Set-Cookie and object-array Set-Cookie!
    const srv = httpMod.createServer(async (req, res) => {
      const handled = await mw(req, res);
      if (handled) return;
      if (req.url === "/api/ho-flat") {
        res.writeHead(302, [
          "Location", cdnUrl,
          "Set-Cookie", "session=new; Path=/",
          "Set-Cookie", "pref=dark; Path=/",
          "Vary", "Origin",
          "Vary", "Accept-Encoding",
        ]);
        res.end("redirecting");
        return;
      }
      if (req.url === "/api/ho-obj") {
        res.writeHead(302, {
          Location: cdnUrl,
          "Set-Cookie": ["a=1; Path=/", "b=2; Path=/"],
        });
        res.end("redirecting");
        return;
      }
      res.writeHead(200);
      res.end("ok");
    });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const port = srv.address().port;
    try {
      const rFlat = await globalThis.fetch(`http://127.0.0.1:${port}/api/ho-flat`, {
        headers: { ...makeBrowserHeaders(), "x-vb-handoff": "1", "x-vb-attest": "{}" },
        redirect: "manual",
      });
      assert.equal(rFlat.status, 200);
      assert.equal(rFlat.headers.get("x-vb-handoff-url"), cdnUrl);
      const flatCookies = rFlat.headers.getSetCookie();
      assert.deepEqual(flatCookies, ["session=new; Path=/", "pref=dark; Path=/"], `Pass-43 #10: Flat-array writeHead MUST preserve all repeated Set-Cookie headers (got ${JSON.stringify(flatCookies)})`);
      assert.match(String(rFlat.headers.get("vary") || ""), /Origin/i);
      assert.match(String(rFlat.headers.get("vary") || ""), /Accept-Encoding/i);
      assert.match(String(rFlat.headers.get("vary") || ""), /X-VB-Handoff/i);

      const rObj = await globalThis.fetch(`http://127.0.0.1:${port}/api/ho-obj`, {
        headers: { ...makeBrowserHeaders(), "x-vb-handoff": "1", "x-vb-attest": "{}" },
        redirect: "manual",
      });
      assert.equal(rObj.status, 200);
      assert.deepEqual(rObj.headers.getSetCookie(), ["a=1; Path=/", "b=2; Path=/"], "Pass-43 #10: Object-array Set-Cookie MUST be preserved on handoff");
    } finally {
      await new Promise((r) => srv.close(r));
    }

    // (#11) Express proxy trust without options.trustProxy: trusted peer keeps same-origin https://app.example redirect as 302,
    //       while unverified peer spoofing X-Forwarded-Proto: https is NOT trusted!
    const runExpressHandoff = async ({ remoteAddress, trustProxySetting, trustProxyFn, location }) => {
      let wroteStatus = 0;
      let wroteHeaders = null;
      const req = {
        method: "GET",
        url: "/api/redirect",
        socket: { remoteAddress, encrypted: false },
        app: {
          get(k) {
            if (k === "trust proxy") return trustProxySetting;
            if (k === "trust proxy fn") return trustProxyFn;
            return undefined;
          },
        },
        headers: {
          ...makeBrowserHeaders(),
          host: "app.example",
          "x-forwarded-proto": "https",
          "x-vb-handoff": "1",
          "x-vb-attest": "{}",
        },
        rawHeaders: ["Host", "app.example", "X-Forwarded-Proto", "https", "X-VB-Handoff", "1", "X-VB-Attest", "{}"],
      };
      const hdrMap = new Map();
      const res = {
        statusCode: 200,
        headersSent: false,
        setHeader(k, v) { hdrMap.set(k.toLowerCase(), v); },
        getHeader(k) { return hdrMap.get(k.toLowerCase()); },
        removeHeader(k) { hdrMap.delete(k.toLowerCase()); },
        writeHead(st, h) { wroteStatus = st; wroteHeaders = h; this.statusCode = st; this.headersSent = true; },
        end() {},
      };
      await mw(req, res, () => {
        res.writeHead(302, { Location: location });
        res.end();
      });
      return { wroteStatus, wroteHeaders };
    };

    const trustedSameOrigin = await runExpressHandoff({
      remoteAddress: "127.0.0.1",
      trustProxySetting: "loopback",
      trustProxyFn: (ip) => ip === "127.0.0.1",
      location: "https://app.example/api/final",
    });
    assert.equal(trustedSameOrigin.wroteStatus, 302, "Pass-43 #11: Trusted Express proxy with X-Forwarded-Proto:https MUST treat https://app.example redirect as same-origin 302");
    assert.equal(trustedSameOrigin.wroteHeaders["X-VB-Handoff-URL"], undefined);

    const trustedCrossOrigin = await runExpressHandoff({
      remoteAddress: "127.0.0.1",
      trustProxySetting: "loopback",
      trustProxyFn: (ip) => ip === "127.0.0.1",
      location: "https://cdn.other.example/file.bin",
    });
    assert.equal(trustedCrossOrigin.wroteStatus, 200, "Pass-43 #11: Trusted Express proxy MUST still translate genuine cross-origin redirects to 200 handoff");
    assert.equal(trustedCrossOrigin.wroteHeaders["X-VB-Handoff-URL"], "https://cdn.other.example/file.bin");

    const untrustedPeer = await runExpressHandoff({
      remoteAddress: "203.0.113.5",
      trustProxySetting: "loopback",
      trustProxyFn: (ip) => ip === "127.0.0.1",
      location: "https://app.example/api/final",
    });
    assert.equal(untrustedPeer.wroteStatus, 200, "Pass-43 #11: Unverified peer outside Express trust proxy fn MUST NOT be trusted for X-Forwarded-Proto");
    assert.equal(untrustedPeer.wroteHeaders["X-VB-Handoff-URL"], "https://app.example/api/final");
  });

  await t.test("73.3 (#12-#18) Benchmark runner hardening (non-string reasons, Puppeteer NODE_PATH merge, legacy extensionless main, probe cgroup removal error, Win .cmd fallback skip, sync spawn cgroup disposal, package init error classification)", async () => {
    // (#12) Non-string reason entries MUST be rejected as ERROR before console rendering!
    const badReasonRes = formatBenchResult(
      {
        stage1: { blocked: false, score: 0, threshold: 2, reasons: [{ toString: null }], apiPassiveStatus: 200, apiPassiveOk: true },
        stage2: { blocked: false, combinedBlocked: false, clickScore: 0, clickReasons: ["OK"], apiActiveStatus: 200, apiActiveOk: true },
      },
      "malformed_reasons",
      "Tier 2",
      "Malformed Reasons"
    );
    assert.equal(badReasonRes.status, "ERROR", `Pass-43 #12: Non-string reason entry MUST fail validation (got ${JSON.stringify(badReasonRes)})`);
    assert.match(String(badReasonRes.note || ""), /Malformed benchmark reason list/, "Pass-43 #12: Non-string reason entry MUST fail reason-list validation specifically");
    const okReasonRes = formatBenchResult(
      {
        stage1: { blocked: false, score: 0, threshold: 2, reasons: ["CLEAN"], apiPassiveStatus: 200, apiPassiveOk: true },
        stage2: { blocked: false, combinedBlocked: false, clickScore: 0, clickReasons: undefined, apiActiveStatus: 200, apiActiveOk: true },
      },
      "ok_reasons",
      "Tier 2",
      "OK Reasons"
    );
    assert.equal(okReasonRes.status, "OK", "Pass-43 #12: Omitted reason lists and string arrays MUST remain valid");

    // (#13) Puppeteer nodePath merges VB_PUPPETEER_NODE_PATH (first precedence) with shared NODE_PATH (fallback)
    assert.equal(resolveCaseNodePath("/opt/pupp", "/opt/shared", ":"), "/opt/pupp:/opt/shared");
    assert.equal(resolveCaseNodePath("", "/opt/shared", ":"), "/opt/shared");
    assert.equal(resolveCaseNodePath("/opt/pupp:/opt/shared", "/opt/shared", ":"), "/opt/pupp:/opt/shared");

    const tmpRoot = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p43_bench_"));
    try {
      // (#13) End-to-end: puppeteer-extra in puppDir + puppeteer peer only in sharedDir + precedence override check
      const puppDir = pathMod.join(tmpRoot, "pupp_mods");
      const sharedDir = pathMod.join(tmpRoot, "shared_mods");
      fsMod.mkdirSync(pathMod.join(puppDir, "vb-pupp-owner"), { recursive: true });
      fsMod.writeFileSync(pathMod.join(puppDir, "vb-pupp-owner", "package.json"), JSON.stringify({ name: "vb-pupp-owner", main: "index.js" }));
      fsMod.writeFileSync(pathMod.join(puppDir, "vb-pupp-owner", "index.js"), 'module.exports = { source: "pupp" };');
      fsMod.mkdirSync(pathMod.join(sharedDir, "vb-pupp-owner"), { recursive: true });
      fsMod.writeFileSync(pathMod.join(sharedDir, "vb-pupp-owner", "package.json"), JSON.stringify({ name: "vb-pupp-owner", main: "index.js" }));
      fsMod.writeFileSync(pathMod.join(sharedDir, "vb-pupp-owner", "index.js"), 'module.exports = { source: "shared" };');
      fsMod.mkdirSync(pathMod.join(sharedDir, "vb-pupp-peer"), { recursive: true });
      fsMod.writeFileSync(pathMod.join(sharedDir, "vb-pupp-peer", "package.json"), JSON.stringify({ name: "vb-pupp-peer", main: "index.js" }));
      fsMod.writeFileSync(pathMod.join(sharedDir, "vb-pupp-peer", "index.js"), 'module.exports = { peerOk: true };');
      const mergedNp = resolveCaseNodePath(puppDir, sharedDir);
      const puppOut = execFileSync(
        process.execPath,
        ["-e", `${CJS_REQUIRE_HELPER}\nconst o = requireRequestedPkg("vb-pupp-owner");\nconst p = requireAnyPeerOfPkg("vb-pupp-owner", ["vb-pupp-peer"]);\nconsole.log(JSON.stringify({ source: o.source, peerOk: p.peerOk }));`],
        { env: { PATH: process.env.PATH || "", NODE_PATH: mergedNp }, encoding: "utf8" }
      );
      assert.deepEqual(JSON.parse(puppOut.trim()), { source: "pupp", peerOk: true }, "Pass-43 #13: VB_PUPPETEER_NODE_PATH MUST win on duplicates while shared NODE_PATH supplies peer");

      // (#14) ESM_IMPORT_HELPER resolves extensionless legacy main: "dist/index" -> dist/index.js
      const legacyDir = pathMod.join(tmpRoot, "esm_legacy");
      const legacyPkg = pathMod.join(legacyDir, "vb-legacy-extless");
      fsMod.mkdirSync(pathMod.join(legacyPkg, "dist"), { recursive: true });
      fsMod.writeFileSync(pathMod.join(legacyPkg, "package.json"), JSON.stringify({ name: "vb-legacy-extless", main: "dist/index" }));
      fsMod.writeFileSync(pathMod.join(legacyPkg, "dist", "index.js"), 'module.exports = { loaded: "legacy-ok" };');
      const legOut = execFileSync(
        process.execPath,
        ["-e", `${ESM_IMPORT_HELPER}\n(async () => { const m = await importConfiguredPkg("vb-legacy-extless"); console.log((m.default || m).loaded); })();`],
        { env: { PATH: process.env.PATH || "", NODE_PATH: legacyDir }, encoding: "utf8" }
      );
      assert.equal(legOut.trim(), "legacy-ok", "Pass-43 #14: Legacy package without exports and extensionless main:'dist/index' MUST resolve cleanly");

      // (#15) assertLinuxContainmentReady reports probe cgroup removal failure both when probe passes and when probe fails
      const fakeCgBase = pathMod.join(tmpRoot, "fake_cg_base");
      fsMod.mkdirSync(fakeCgBase, { recursive: true });
      const origMkdir = fsMod.mkdirSync;
      fsMod.mkdirSync = (p, opts) => {
        const ret = origMkdir.call(fsMod, p, opts);
        if (String(p).startsWith(fakeCgBase + pathMod.sep)) {
          fsMod.writeFileSync(pathMod.join(p, "cgroup.procs"), "");
          fsMod.writeFileSync(pathMod.join(p, "cgroup.kill"), "");
        }
        return ret;
      };
      try {
        // Case A: probe succeeds, removal fails -> MUST throw startup error
        assert.throws(
          () => assertLinuxContainmentReady({
            platform: "linux",
            baseDir: fakeCgBase,
            probeAttachFn: () => true,
            removeCgroupTreeFn: () => ({ ok: false, error: new Error("EBUSY mock") }),
          }),
          /could not remove startup probe cgroup.*EBUSY mock/i,
          "Pass-43 #15: Removal failure after successful probe MUST fail startup"
        );
        // Case B: probe attach fails AND removal fails -> MUST preserve original attach error AND append disposal error
        assert.throws(
          () => assertLinuxContainmentReady({
            platform: "linux",
            baseDir: fakeCgBase,
            probeAttachFn: () => false,
            removeCgroupTreeFn: () => ({ ok: false, error: new Error("EPERM dispose") }),
          }),
          /could not attach disposable child.*additionally failed removing startup probe cgroup.*EPERM dispose/i,
          "Pass-43 #15: Failed probe + failed disposal MUST preserve original failure and append disposal error"
        );
      } finally {
        fsMod.mkdirSync = origMkdir;
      }

      // (#16) Windows fallback discovery skips chrome.cmd in earlier PATH dir and selects chrome.exe in later PATH dir
      const winBin1 = pathMod.join(tmpRoot, "win_dir1");
      const winBin2 = pathMod.join(tmpRoot, "win_dir2");
      fsMod.mkdirSync(winBin1, { recursive: true });
      fsMod.mkdirSync(winBin2, { recursive: true });
      fsMod.writeFileSync(pathMod.join(winBin1, "chrome.cmd"), "@echo off\r\n");
      const chromeExe = pathMod.join(winBin2, "chrome.exe");
      fsMod.writeFileSync(chromeExe, "MZ");
      const winEnv = { PATH: `${winBin1}${pathMod.delimiter}${winBin2}`, PATHEXT: ".cmd;.exe;.bat" };
      const winRes = resolveBrowserBin("VB_CHROME_BIN", getChromeFallbackNames("win32"), {
        env: winEnv,
        platform: "win32",
        throwOnInvalid: false,
      });
      assert.equal(winRes.error, null);
      assert.equal(winRes.bin, chromeExe, `Pass-43 #16: Fallback discovery MUST skip chrome.cmd and select chrome.exe (got ${winRes.bin})`);

      // (#17) Synchronous spawn throw disposes case cgroup cleanly (cleanupConfirmed:true) and reports cleanupConfirmed:false if disposal fails
      const cgBase17 = pathMod.join(tmpRoot, "cg_sync_throw");
      fsMod.mkdirSync(cgBase17, { recursive: true });
      const syncOk = await spawnWithProcessGroupTimeout(process.execPath, ["-e", "0"], {
        platform: "linux",
        linuxCgroupBaseDir: cgBase17,
        spawnImpl: () => { const e = new Error("spawn E2BIG"); e.code = "E2BIG"; throw e; },
      });
      assert.ok(syncOk.error && /E2BIG/.test(syncOk.error.message), "Pass-43 #17: Sync spawn throw MUST return error");
      assert.equal(syncOk.cleanupConfirmed, true, "Pass-43 #17: Successful cgroup disposal after sync spawn throw MUST confirm cleanup");
      assert.deepEqual(fsMod.readdirSync(cgBase17), [], "Pass-43 #17: Case cgroup MUST be deleted after sync spawn throw");

      const cgBase17Fail = pathMod.join(tmpRoot, "cg_sync_fail_rm");
      fsMod.mkdirSync(cgBase17Fail, { recursive: true });
      const syncFail = await spawnWithProcessGroupTimeout(process.execPath, ["-e", "0"], {
        platform: "linux",
        linuxCgroupBaseDir: cgBase17Fail,
        spawnImpl: () => {
          const dirs = fsMod.readdirSync(cgBase17Fail);
          for (const d of dirs) fsMod.writeFileSync(pathMod.join(cgBase17Fail, d, "stuck.txt"), "x");
          const e = new Error("spawn E2BIG"); e.code = "E2BIG"; throw e;
        },
      });
      assert.equal(syncFail.cleanupConfirmed, false, "Pass-43 #17: Failed cgroup disposal after sync spawn throw MUST report cleanupConfirmed:false");
      assert.match(String(syncFail.error && syncFail.error.message), /E2BIG.*failed disposing case cgroup/i);

      // (#18) Installed integration throwing "Executable doesn't exist" during package init MUST report ERROR (NOT SKIPPED_MISSING_TOOL),
      //       while genuine missing browser launch error after package load still reports SKIPPED_MISSING_TOOL!
      const pkgInitDir = pathMod.join(tmpRoot, "pkg_init_mods");
      const brokenInitPkg = pathMod.join(pkgInitDir, "vb-init-throws-missing-msg");
      fsMod.mkdirSync(brokenInitPkg, { recursive: true });
      fsMod.writeFileSync(pathMod.join(brokenInitPkg, "package.json"), JSON.stringify({ name: "vb-init-throws-missing-msg", main: "index.js" }));
      fsMod.writeFileSync(pathMod.join(brokenInitPkg, "index.js"), 'throw new Error("Executable doesn\'t exist at /init/time");');
      const goodPkg = pathMod.join(pkgInitDir, "vb-good-launch-missing");
      fsMod.mkdirSync(goodPkg, { recursive: true });
      fsMod.writeFileSync(pathMod.join(goodPkg, "package.json"), JSON.stringify({ name: "vb-good-launch-missing", main: "index.js" }));
      fsMod.writeFileSync(pathMod.join(goodPkg, "index.js"), 'module.exports = { launch() { throw new Error("Executable doesn\'t exist at /missing/chromium"); } };');

      const outDir18 = pathMod.join(tmpRoot, "out18");
      fsMod.mkdirSync(outDir18, { recursive: true });
      const initErrCase = await runNodeBrowserCase(
        outDir18,
        "init_err_case",
        "Tier 2",
        "Init Error Case",
        `${CJS_REQUIRE_HELPER}\nrequireRequestedPkg("vb-init-throws-missing-msg");`,
        { nodePath: pkgInitDir, timeout: 8000 }
      );
      assert.equal(initErrCase.status, "ERROR", `Pass-43 #18: Package init throwing 'Executable doesn't exist' MUST report ERROR (got ${JSON.stringify(initErrCase)})`);

      const initEsmCase = await runNodeBrowserCase(
        outDir18,
        "init_esm_case",
        "Tier 2",
        "Init ESM Error Case",
        `${ESM_IMPORT_HELPER}\n(async () => { await importConfiguredPkg("vb-init-throws-missing-msg"); })();`,
        { nodePath: pkgInitDir, timeout: 8000 }
      );
      assert.equal(initEsmCase.status, "ERROR", `Pass-43 #18: ESM package init throwing 'Executable doesn't exist' MUST report ERROR (got ${JSON.stringify(initEsmCase)})`);

      const missingBrowserCase = await runNodeBrowserCase(
        outDir18,
        "missing_browser_case",
        "Tier 2",
        "Missing Browser Control",
        `${CJS_REQUIRE_HELPER}\nconst pkg = requireRequestedPkg("vb-good-launch-missing");\npkg.launch();`,
        { nodePath: pkgInitDir, timeout: 8000 }
      );
      assert.equal(missingBrowserCase.status, "SKIPPED_MISSING_TOOL", `Pass-43 #18: Browser launch missing binary after successful package load MUST still report SKIPPED_MISSING_TOOL (got ${JSON.stringify(missingBrowserCase)})`);
    } finally {
      fsMod.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});

// =========================================================================
// Test 74: Pass-44 Regressions (BOM-aware XHR decoding, redirect error body retention,
//          single-read RequestInit.body, middleware flushHeaders/writeHead/scheme,
//          benchmark xdotool/Windows PID/no-child Linux cgroup/win batch override,
//          and real Chrome CORS allow/deny handoff control)
// =========================================================================
test("74. Pass-44 regressions: BOM XHR decode, redirect 403 retention, single-read RequestInit.body, middleware handoff & benchmark fixes", async (t) => {
  const vm = require("vm");
  const fsMod = require("fs");
  const osMod = require("os");
  const pathMod = require("path");
  const httpMod = require("http");
  const nodeCrypto = require("crypto");
  const { EventEmitter } = require("events");
  const { spawn } = require("child_process");

  await t.test("74.1 (#1, #2, #3) Browser SDK: UTF-8 BOM overrides windows-1252 (incl. split chunks), failed redirect keeps 403 body readable, RequestInit.body read once", async () => {
    const src = buildBrowserGateScript({ defaultMode: "strict", protectedPaths: ["/api"], antiCdp: false });
    let tkSeq = 0;
    let redirectBodyCanceled = false;
    let redirFailTargetHits = 0;
    let bigBodyFetchHits = 0;
    class MockEv { constructor(ty) { this.type = ty; } }
    class MockPE extends MockEv { constructor(ty, o = {}) { super(ty); Object.assign(this, o); } }
    class MockET {
      constructor() { this._l = new Map(); }
      addEventListener(ty, fn, o) { const a = this._l.get(ty) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(ty, a); }
      removeEventListener(ty, fn) { const a = this._l.get(ty); if (a) this._l.set(ty, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
        for (const it of (this._l.get(ev.type) || []).slice()) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
        return true;
      }
    }
    class StubXhr extends MockET {
      constructor() { super(); this.readyState = 0; this.status = 0; this.responseType = ""; this.timeout = 0; this.withCredentials = false; this.upload = new MockET(); }
      open() { this.readyState = 1; } setRequestHeader() {} overrideMimeType() {} abort() { this.readyState = 0; } send() {}
    }
    const makeChunkedResp = (byteChunks, ct) => {
      const rs = new ReadableStream({
        start(ctrl) {
          for (const ch of byteChunks) ctrl.enqueue(new Uint8Array(ch));
          ctrl.close();
        },
      });
      return new Response(rs, { status: 200, headers: { "content-type": ct } });
    };
    const ctx = vm.createContext({
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug() {} },
      setTimeout, clearTimeout, queueMicrotask,
      URL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, AbortController, DOMException, TextEncoder, TextDecoder,
      Event: MockEv, ProgressEvent: MockPE, EventTarget: MockET, XMLHttpRequest: StubXhr,
      crypto: { subtle: nodeCrypto.webcrypto.subtle, getRandomValues: (b) => nodeCrypto.randomFillSync(b) },
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
      navigator: { userAgent: CHROME_UA, webdriver: false, languages: ["en-US"], platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8 },
      performance: { now: () => Date.now(), getEntriesByType: () => [] },
      document: { baseURI: "https://app.example/home", readyState: "complete", createElement: () => ({ style: {} }), addEventListener() {} },
      addEventListener() {}, removeEventListener() {},
      fetch: async (input, init) => {
        const u = input instanceof Request ? input.url : String(input);
        if (u.endsWith("/__veilbreak/ticket")) {
          tkSeq += 1;
          return new Response(JSON.stringify({ ok: true, ticket: `tk44_${tkSeq}`, challenge: "c44", difficulty: 0 }), {
            status: 200, headers: { "content-type": "application/json" },
          });
        }
        if (u === "https://app.example/api/bom-split") {
          // UTF-8 BOM [0xEF, 0xBB, 0xBF] split across 3 chunks + UTF-8 "café" (63 61 66 c3 a9) under windows-1252!
          return makeChunkedResp([[0xef], [0xbb], [0xbf], [0x63, 0x61, 0x66, 0xc3, 0xa9]], "text/plain; charset=windows-1252");
        }
        if (u === "https://app.example/api/bom-false-prefix") {
          // [0xEF] then [0x61] is NOT a BOM -> windows-1252 decodes as "ïa"
          return makeChunkedResp([[0xef], [0x61]], "text/plain; charset=windows-1252");
        }
        if (u === "https://app.example/api/bom-single-byte") {
          // Single [0xEF] then EOF -> NOT a BOM -> windows-1252 decodes as "ï"
          return makeChunkedResp([[0xef]], "text/plain; charset=windows-1252");
        }
        if (u === "https://app.example/api/redir-fail-start") {
          const deniedBody = JSON.stringify({ ok: false, error: "VEILBREAK_DENIED" });
          const rs = new ReadableStream({
            start(ctrl) { ctrl.enqueue(new TextEncoder().encode(deniedBody)); ctrl.close(); },
            cancel() { redirectBodyCanceled = true; },
          });
          const r = new Response(rs, { status: 403, headers: { "content-type": "application/json", "x-vb-denied": "1" } });
          Object.defineProperty(r, "url", { value: "https://app.example/api/redir-fail-target" });
          Object.defineProperty(r, "redirected", { value: true });
          return r;
        }
        if (u === "https://app.example/api/redir-fail-target") {
          redirFailTargetHits += 1;
          throw new TypeError("Simulated redirected fetch network failure");
        }
        if (u === "https://app.example/api/big-getter-req") {
          bigBodyFetchHits += 1;
          return new Response(JSON.stringify({ ok: false, error: "RETRY" }), {
            status: 403,
            headers: { "content-type": "application/json", "x-vb-retry-ticket": "1" },
          });
        }
        return new Response("ok", { status: 200 });
      },
    });
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(src, ctx);

    const runXhrText = (url) => new Promise((resolve, reject) => {
      const x = new ctx.XMLHttpRequest();
      const tm = setTimeout(() => reject(new Error(`XHR timeout on ${url}`)), 4000);
      x.addEventListener("loadend", () => { clearTimeout(tm); resolve(x.responseText); }, { once: true });
      x.open("GET", url);
      x.send();
    });

    // (#1) Split UTF-8 BOM overrides declared windows-1252; non-BOM prefixes keep windows-1252
    assert.equal(await runXhrText("/api/bom-split"), "café", "Pass-44 #1: Split UTF-8 BOM MUST override charset=windows-1252");
    assert.equal(await runXhrText("/api/bom-false-prefix"), "ïa", "Pass-44 #1: Non-BOM [0xEF, 0x61] MUST keep declared windows-1252");
    assert.equal(await runXhrText("/api/bom-single-byte"), "ï", "Pass-44 #1: Trailing single [0xEF] at EOF MUST flush via windows-1252");

    // (#2) Redirected fetch network error MUST reach failing target once and leave original 403 body readable (not canceled!)
    const rRedirFail = await ctx.fetch("/api/redir-fail-start");
    assert.equal(redirFailTargetHits, 1, `Pass-45 #10: Redirect recovery MUST attempt /api/redir-fail-target exactly once (got ${redirFailTargetHits})`);
    assert.equal(rRedirFail.status, 403);
    assert.equal(redirectBodyCanceled, false, "Pass-44 #2: Failed redirected fetch MUST NOT cancel original 403 body");
    assert.deepEqual(await rRedirFail.json(), { ok: false, error: "VEILBREAK_DENIED" });

    // (#3) RequestInit.body getter returning 5 MiB Blob on read 1 and "small" on read 2 MUST be read ONCE and NOT marked replayable
    let getterReads = 0;
    const fiveMbBlob = new Blob([new Uint8Array(5 * 1024 * 1024)]);
    const trickyReq = new ctx.Request("https://app.example/api/big-getter-req", {
      method: "POST",
      get body() {
        getterReads += 1;
        return getterReads === 1 ? fiveMbBlob : "tiny";
      },
    });
    assert.equal(getterReads, 1, `Pass-44 #3: RequestInit.body getter MUST be evaluated exactly once (got ${getterReads})`);
    const rBig = await ctx.fetch(trickyReq);
    assert.equal(rBig.status, 403);
    assert.equal(bigBodyFetchHits, 1, `Pass-44 #3: 5 MiB Blob Request MUST NOT be retried despite getter returning short string on read 2 (got ${bigBodyFetchHits} fetches)`);
  });

  await t.test("74.2 (#8, #9, #10, Unverified #1) Middleware flushes headers on first suppressed write, suppresses only after writeHead succeeds, and honors trusted X-Forwarded-Proto: http over TLS", async () => {
    const cdnUrl = "https://cdn.example/dl.bin";
    const mw = createVeilBreakMiddleware({
      mode: "monitor",
      secret: "pass44-mw-secret-32bytes-minimum!",
      protectedPaths: ["/api"],
      requireFetchMetadata: false,
      bindIp: false,
      trustProxy: ["127.0.0.1", "::ffff:127.0.0.1"],
    });

    // (#8) Both statusCode+setHeader+write AND writeHead+write with delayed end() flush handoff headers immediately!
    let finishDelayed = [];
    const srv = httpMod.createServer(async (req, res) => {
      const handled = await mw(req, res);
      if (handled) return;
      if (req.url === "/api/write-delayed-implicit") {
        res.statusCode = 302;
        res.setHeader("Location", cdnUrl);
        res.write("Redirecting slowly...");
        finishDelayed.push(() => res.end("tail"));
        return;
      }
      if (req.url === "/api/write-delayed-head") {
        res.writeHead(302, { Location: cdnUrl });
        res.write("Redirecting slowly...");
        finishDelayed.push(() => res.end("tail"));
        return;
      }
      if (req.url === "/api/bad-header-500") {
        try {
          res.writeHead(302, { Location: cdnUrl, "X-Bad": "line1\r\nInjected: 1" });
          res.end("redirecting");
        } catch {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: false, error: "INVALID_APP_HEADER" }));
        }
        return;
      }
      res.writeHead(200);
      res.end("ok");
    });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const port = srv.address().port;
    try {
      for (const pathCase of ["/api/write-delayed-implicit", "/api/write-delayed-head"]) {
        const hdrRes = await new Promise((resolve, reject) => {
          const tm = setTimeout(() => reject(new Error(`Pass-44 #8: Handoff headers were NOT flushed on first suppressed write for ${pathCase}`)), 2500);
          const rq = httpMod.request(`http://127.0.0.1:${port}${pathCase}`, {
            method: "GET",
            agent: false,
            headers: { ...makeBrowserHeaders(), "x-vb-handoff": "1", "x-vb-attest": "{}" },
          }, (rs) => {
            clearTimeout(tm);
            const info = { statusCode: rs.statusCode, handoffUrl: rs.headers["x-vb-handoff-url"], contentLength: rs.headers["content-length"] };
            rs.resume();
            resolve(info);
          });
          rq.on("error", (e) => { clearTimeout(tm); reject(e); });
          rq.end();
        });
        assert.equal(hdrRes.statusCode, 200, `Pass-44 #8: ${pathCase} MUST flush 200 immediately`);
        assert.equal(hdrRes.handoffUrl, cdnUrl, `Pass-44 #8: ${pathCase} MUST flush X-VB-Handoff-URL before res.end()`);
        assert.equal(hdrRes.contentLength, "0");
      }
      for (const fn of finishDelayed) fn();

      // (#9) Throwing writeHead on invalid app header MUST NOT leave suppressedBody enabled for fallback 500 JSON!
      const r500 = await globalThis.fetch(`http://127.0.0.1:${port}/api/bad-header-500`, {
        headers: { ...makeBrowserHeaders(), "x-vb-handoff": "1", "x-vb-attest": "{}" },
      });
      assert.equal(r500.status, 500);
      assert.deepEqual(await r500.json(), { ok: false, error: "INVALID_APP_HEADER" }, "Pass-44 #9: Error-handler 500 JSON body MUST NOT be suppressed after failed writeHead");
    } finally {
      for (const fn of finishDelayed) { try { fn(); } catch {} }
      await new Promise((r) => srv.close(r));
    }

    // (#10) Trusted proxy sending X-Forwarded-Proto: http over encrypted TLS socket keeps http:// redirect same-origin!
    let statusWritten = 0;
    let headersWritten = null;
    const reqTlsHttp = {
      method: "GET",
      url: "/api/tls-to-http-proxy",
      socket: { remoteAddress: "127.0.0.1", encrypted: true },
      headers: {
        ...makeBrowserHeaders(),
        host: "localhost:8080",
        "x-forwarded-proto": "http",
        "x-vb-handoff": "1",
        "x-vb-attest": "{}",
      },
      rawHeaders: ["Host", "localhost:8080", "X-Forwarded-Proto", "http", "X-VB-Handoff", "1", "X-VB-Attest", "{}"],
    };
    const resTlsHttp = {
      statusCode: 200,
      headersSent: false,
      _h: {},
      setHeader(k, v) { this._h[k.toLowerCase()] = v; },
      getHeader(k) { return this._h[k.toLowerCase()]; },
      removeHeader(k) { delete this._h[k.toLowerCase()]; },
      writeHead(code, hdrs) { statusWritten = code; headersWritten = hdrs || {}; this.headersSent = true; return this; },
      end() {},
    };
    await mw(reqTlsHttp, resTlsHttp);
    resTlsHttp.writeHead(302, { Location: "http://localhost:8080/download" });
    resTlsHttp.end();
    assert.equal(statusWritten, 302, "Pass-44 #10: Trusted X-Forwarded-Proto: http over encrypted backend socket MUST keep http://localhost:8080/download same-origin (302)");
    assert.equal(headersWritten["X-VB-Handoff-URL"], undefined);
  });

  await t.test("74.3 (#12, #13, #14, #15) Benchmark runner: xdotool positional arg, Windows Job Object confirmed cleanup skips PID probe, no-child Linux spawn error cleanup, and Windows browser override skips .cmd", async () => {
    const {
      resolveBrowserBin,
      runHumanControlBrowser,
      isProcessGroupAlive,
      registerProcessGroupChild,
      spawnWithProcessGroupTimeout,
    } = require("../benchmarks/run_live_benchmark.js");

    const tmpRoot = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p44_bench_"));
    try {
      // (#12) runHumanControlBrowser passes resolved xdotoolBinOverride as positional arg and invokes "$XDOTOOL_BIN" (never bare xdotool)
      let capturedArgs = null;
      const outDir12 = pathMod.join(tmpRoot, "out12");
      fsMod.mkdirSync(outDir12, { recursive: true });
      await runHumanControlBrowser(outDir12, "ctrl_xdotool", "Chrome Control", false, {
        browserBinOverride: "/opt/custom/chrome",
        xvfbBinOverride: "/opt/custom/xvfb-run",
        xdotoolBinOverride: "/opt/custom/bin/xdotool-override",
        spawnFn: async (_bin, args) => {
          capturedArgs = args;
          return { status: 0, error: null, stderr: "", cleanupConfirmed: true };
        },
      });
      assert.ok(Array.isArray(capturedArgs), "Pass-44 #12: spawnFn MUST receive argv");
      const bashScript = capturedArgs[capturedArgs.indexOf("-c") + 1];
      assert.ok(capturedArgs.includes("/opt/custom/bin/xdotool-override"), "Pass-44 #12: Resolved xdotoolBinOverride MUST be passed as positional arg");
      assert.ok(bashScript.includes('"$XDOTOOL_BIN" mousemove'), "Pass-44 #12: Shell script MUST invoke \"$XDOTOOL_BIN\"");
      assert.equal(/(?:^|\n)\s*xdotool\s+/.test(bashScript), false, "Pass-44 #12: Shell script MUST NOT invoke bare xdotool");

      // (#13) Windows Job Object confirmed cleanup skips isWinPidAlive probe even if PID was reassigned!
      let winProbeCalls = 0;
      const confirmedWinChild = { pid: 42424, exitCode: 0, signalCode: null };
      registerProcessGroupChild(confirmedWinChild, {
        winTreeState: { cleaned: true, jobCleanupConfirmed: true, hostClosed: true, noChildCreated: false, lastError: null },
      });
      assert.equal(
        isProcessGroupAlive(confirmedWinChild, "win32", { winPidAliveFn: () => { winProbeCalls += 1; return true; } }),
        false,
        "Pass-44 #13: Confirmed Job Object cleanup with closed host and exited child MUST report not alive"
      );
      assert.equal(winProbeCalls, 0, "Pass-44 #13: Confirmed Job Object cleanup MUST NOT probe reassigned child.pid");

      const unconfirmedWinChild = { pid: 42425, exitCode: 0, signalCode: null };
      registerProcessGroupChild(unconfirmedWinChild, {
        winTreeState: { cleaned: true, jobCleanupConfirmed: false, hostClosed: true, noChildCreated: false, lastError: null },
      });
      assert.equal(
        isProcessGroupAlive(unconfirmedWinChild, "win32", { winPidAliveFn: () => { winProbeCalls += 1; return true; } }),
        true,
        "Pass-44 #13: Non-Job-confirmed Windows child MUST still probe PID liveness"
      );
      assert.equal(winProbeCalls, 1);

      // (#14) Async spawn error with no child PID confirms cleanup iff empty cgroup disposal succeeded
      const cgBase14Ok = pathMod.join(tmpRoot, "cg14_ok");
      fsMod.mkdirSync(cgBase14Ok, { recursive: true });
      const asyncNoPidOk = await spawnWithProcessGroupTimeout(process.execPath, ["-e", "0"], {
        platform: "linux",
        linuxCgroupBaseDir: cgBase14Ok,
        spawnImpl: () => {
          const fakeChild = new EventEmitter();
          fakeChild.pid = undefined;
          fakeChild.exitCode = null;
          fakeChild.signalCode = null;
          fakeChild.stderr = null;
          fakeChild.stdout = null;
          setImmediate(() => {
            const err = new Error("spawn ENOENT");
            err.code = "ENOENT";
            fakeChild.emit("error", err);
          });
          return fakeChild;
        },
      });
      assert.ok(asyncNoPidOk.error && /ENOENT/.test(asyncNoPidOk.error.message), "Pass-44 #14: Original async spawn error MUST be preserved");
      assert.equal(asyncNoPidOk.cleanupConfirmed, true, "Pass-44 #14: Async spawn error with no PID and removed cgroup MUST report cleanupConfirmed:true");
      assert.deepEqual(fsMod.readdirSync(cgBase14Ok), [], "Pass-44 #14: Empty cgroup MUST be deleted");

      const cgBase14Fail = pathMod.join(tmpRoot, "cg14_fail");
      fsMod.mkdirSync(cgBase14Fail, { recursive: true });
      const asyncNoPidFail = await spawnWithProcessGroupTimeout(process.execPath, ["-e", "0"], {
        platform: "linux",
        linuxCgroupBaseDir: cgBase14Fail,
        spawnImpl: () => {
          for (const d of fsMod.readdirSync(cgBase14Fail)) {
            fsMod.writeFileSync(pathMod.join(cgBase14Fail, d, "stuck.txt"), "x");
          }
          const fakeChild = new EventEmitter();
          fakeChild.pid = undefined;
          fakeChild.exitCode = null;
          fakeChild.signalCode = null;
          fakeChild.stderr = null;
          fakeChild.stdout = null;
          setImmediate(() => {
            const err = new Error("spawn ENOENT");
            err.code = "ENOENT";
            fakeChild.emit("error", err);
          });
          return fakeChild;
        },
      });
      assert.equal(asyncNoPidFail.cleanupConfirmed, false, "Pass-44 #14: Async spawn error with failed cgroup disposal MUST report cleanupConfirmed:false");

      // (#15) Windows VB_CHROME_BIN=chrome skips earlier chrome.cmd shim and resolves later chrome.exe; explicit chrome.cmd still fails!
      const dirCmd = pathMod.join(tmpRoot, "win_cmd_first");
      const dirExe = pathMod.join(tmpRoot, "win_exe_second");
      fsMod.mkdirSync(dirCmd, { recursive: true });
      fsMod.mkdirSync(dirExe, { recursive: true });
      const cmdShim = pathMod.join(dirCmd, "chrome.cmd");
      const realExe = pathMod.join(dirExe, "chrome.exe");
      fsMod.writeFileSync(cmdShim, "@echo off\r\n");
      fsMod.writeFileSync(realExe, "MZ");
      const winPath = `${dirCmd}${pathMod.delimiter}${dirExe}`;
      const resolvedWin = resolveBrowserBin("VB_CHROME_BIN", ["chrome"], {
        platform: "win32",
        env: { VB_CHROME_BIN: "chrome", PATH: winPath, PATHEXT: ".cmd;.exe" },
        throwOnInvalid: false,
      });
      assert.equal(resolvedWin.error, null, `Pass-44 #15: Bare VB_CHROME_BIN=chrome MUST skip chrome.cmd and find chrome.exe (got ${resolvedWin.error})`);
      assert.equal(resolvedWin.bin, realExe);
      const explicitCmd = resolveBrowserBin("VB_CHROME_BIN", ["chrome"], {
        platform: "win32",
        env: { VB_CHROME_BIN: cmdShim, PATH: winPath, PATHEXT: ".cmd;.exe" },
        throwOnInvalid: false,
      });
      assert.ok(explicitCmd.error && /batch launchers are not supported/i.test(explicitCmd.error.message), "Pass-44 #15: Explicit .cmd override MUST remain rejected");
    } finally {
      fsMod.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  await t.test("74.4 (#6) Real headless Chrome CORS allow/deny control for cross-origin handoff", async (subT) => {
    const { resolveBrowserBin, getChromeFallbackNames } = require("../benchmarks/run_live_benchmark.js");
    const chromeBin = resolveBrowserBin("VB_CHROME_BIN", getChromeFallbackNames(), { throwOnInvalid: false }).bin;
    if (!chromeBin) {
      subT.skip("Chrome binary not available in this environment");
      return;
    }

    const cdnHits = [];
    const originHandoffs = [];
    const cdnSrv = httpMod.createServer((req, res) => {
      cdnHits.push({ url: req.url, headers: { ...req.headers } });
      if (req.url === "/allow") {
        res.writeHead(200, { "Content-Type": "text/plain", "Access-Control-Allow-Origin": "*" });
        res.end("REAL-CHROME-CORS-OK");
        return;
      }
      // Deliberately omit Access-Control-Allow-Origin -> real browser CORS MUST reject!
      res.writeHead(200, { "Content-Type": "text/plain" });
      res.end("NO-ACAO-SECRET");
    });
    await new Promise((r) => cdnSrv.listen(0, "127.0.0.1", r));
    const cdnPort = cdnSrv.address().port;

    const mw = createVeilBreakMiddleware({
      mode: "monitor",
      secret: "pass44-chrome-cors-secret-32byte!",
      protectedPaths: ["/api"],
      requireFetchMetadata: false,
      bindIp: false,
    });
    let report = null;
    let resolveReport = null;
    const reportP = new Promise((r) => { resolveReport = r; });
    const appSrv = httpMod.createServer(async (req, res) => {
      if (req.url === "/api/dl-allow" || req.url === "/api/dl-deny") {
        const origWh = res.writeHead.bind(res);
        res.writeHead = function (...args) {
          const status = args[0];
          const hArg = typeof args[1] === "string" ? args[2] : args[1];
          const readH = (name) => {
            if (hArg && typeof hArg === "object") {
              for (const [k, v] of Object.entries(hArg)) {
                if (k.toLowerCase() === name) return v;
              }
            }
            return res.getHeader(name);
          };
          originHandoffs.push({
            url: req.url,
            reqHandoffOptIn: req.headers["x-vb-handoff"],
            reqTicketPresent: Boolean(req.headers["x-vb-ticket"]),
            reqAttestPresent: Boolean(req.headers["x-vb-attest"]),
            statusCode: status,
            handoffUrl: readH("x-vb-handoff-url"),
          });
          return origWh(...args);
        };
      }
      const handled = await mw(req, res);
      if (handled) return;
      if (req.url === "/page") {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(`<!doctype html><html><head><script src="/__veilbreak/gate.js"></script></head><body><script>
(async () => {
  const out = {};
  try {
    const rOk = await fetch("/api/dl-allow");
    out.allowStatus = rOk.status;
    out.allowText = await rOk.text();
  } catch (e) { out.allowErr = e.name + ":" + e.message; }
  try {
    const rNo = await fetch("/api/dl-deny");
    out.denyStatus = rNo.status;
    out.denyText = await rNo.text();
  } catch (e) { out.denyErr = e.name; }
  await fetch("/report", { method: "POST", body: JSON.stringify(out) });
})();
</script></body></html>`);
        return;
      }
      if (req.url === "/api/dl-allow") {
        res.writeHead(302, { Location: `http://127.0.0.1:${cdnPort}/allow` });
        res.end();
        return;
      }
      if (req.url === "/api/dl-deny") {
        res.writeHead(302, { Location: `http://127.0.0.1:${cdnPort}/deny` });
        res.end();
        return;
      }
      if (req.url === "/report") {
        let body = "";
        req.on("data", (c) => { body += c; });
        req.on("end", () => {
          try { report = JSON.parse(body); } catch {}
          res.writeHead(204);
          res.end();
          if (resolveReport) resolveReport();
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => appSrv.listen(0, "127.0.0.1", r));
    const appPort = appSrv.address().port;
    const profDir = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p44_chrome_cors_"));
    const ch = spawn(
      chromeBin,
      ["--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-background-networking", `--user-data-dir=${profDir}`, `http://127.0.0.1:${appPort}/page`],
      { stdio: "ignore", detached: process.platform !== "win32" }
    );
    let launchErr = null;
    let resolveLaunchFail = null;
    const launchFailP = new Promise((r) => { resolveLaunchFail = r; });
    const closeP = new Promise((r) => {
      ch.once("close", r);
      ch.once("error", (err) => { launchErr = err; if (resolveLaunchFail) resolveLaunchFail(); r(); });
    });
    try {
      let tm = null;
      await Promise.race([reportP, launchFailP, new Promise((r) => { tm = setTimeout(r, 30000); })]);
      if (tm) clearTimeout(tm);
      if (launchErr) throw new Error(`Chrome launch failed cleanly: ${launchErr.message}`);
      assert.ok(report, "Pass-44 #6: Real Chrome CORS allow/deny handoff test MUST report outcome");
      assert.equal(originHandoffs.length, 2, `Pass-45 #11: Both origin requests MUST execute handoff translation (got ${JSON.stringify(originHandoffs)})`);
      const allowHo = originHandoffs.find((h) => h.url === "/api/dl-allow");
      const denyHo = originHandoffs.find((h) => h.url === "/api/dl-deny");
      assert.ok(allowHo && allowHo.reqHandoffOptIn === "1" && allowHo.reqTicketPresent && allowHo.reqAttestPresent, `Pass-45 #11: /api/dl-allow MUST opt in with SDK attestation + X-VB-Handoff:1 (got ${JSON.stringify(allowHo)})`);
      assert.equal(allowHo.statusCode, 200, "Pass-45 #11: /api/dl-allow MUST emit translated 200 handoff response");
      assert.equal(allowHo.handoffUrl, `http://127.0.0.1:${cdnPort}/allow`);
      assert.ok(denyHo && denyHo.reqHandoffOptIn === "1" && denyHo.reqTicketPresent && denyHo.reqAttestPresent, `Pass-45 #11: /api/dl-deny MUST opt in with SDK attestation + X-VB-Handoff:1 (got ${JSON.stringify(denyHo)})`);
      assert.equal(denyHo.statusCode, 200, "Pass-45 #11: /api/dl-deny MUST emit translated 200 handoff response");
      assert.equal(denyHo.handoffUrl, `http://127.0.0.1:${cdnPort}/deny`);
      assert.deepEqual(cdnHits.map((h) => h.url), ["/allow", "/deny"], "Pass-45 #11: Browser MUST follow translated handoffs to both CDN paths");
      assert.equal(report.allowStatus, 200);
      assert.equal(report.allowText, "REAL-CHROME-CORS-OK", `Pass-44 #6: Real Chrome MUST complete CDN handoff when ACAO is present (got ${JSON.stringify(report)})`);
      assert.equal(report.denyErr, "TypeError", `Pass-44 #6: Real Chrome MUST reject CDN handoff with CORS TypeError when ACAO is absent (got ${JSON.stringify(report)})`);
      assert.equal(report.denyText, undefined);
      for (const hit of cdnHits) {
        assert.equal(hit.headers["x-vb-ticket"], undefined, "Pass-44 #6: Real Chrome CDN handoff MUST NOT leak X-VB-Ticket");
        assert.equal(hit.headers["x-vb-attest"], undefined, "Pass-44 #6: Real Chrome CDN handoff MUST NOT leak X-VB-Attest");
      }
    } finally {
      await terminateChromeProcessGroup(ch, closeP);
      await new Promise((r) => appSrv.close(r));
      await new Promise((r) => cdnSrv.close(r));
      fsMod.rmSync(profDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });
});

// =========================================================================
// Test 75: Pass-45 Audit Regressions (CDP allowFullScan cache bypass,
//          multipart normalized field-name size bound, Blob fallback charset,
//          aborted Fetch during pending verification, >2^31-1 XHR timeout cap,
//          balanced default allowDevTools=true weight=1, middleware Trailer strip,
//          failed converted writeHead full state restoration, proxy hop-by-hop
//          Location stripping before handoff, symlink-before-.. output resolution,
//          and ERR_PACKAGE_PATH_NOT_EXPORTED rejection without NODE_PATH swap)
// =========================================================================
test("75. Pass-45 audit regressions: SDK CDP/multipart/charset/abort/timeout/balanced, middleware Trailer/writeHead/proxy-handoff & benchmark path/export safety", async (t) => {
  const vm = require("vm");
  const fsMod = require("fs");
  const osMod = require("os");
  const pathMod = require("path");
  const httpMod = require("http");
  const nodeCrypto = require("crypto");
  const cpMod = require("child_process");

  const mkSdkVm = ({
    mode = "strict",
    antiCdp = false,
    allowDevTools = undefined,
    consoleDebug = null,
    workerClass = undefined,
    fetchImpl = async () => new Response("ok", { status: 200 }),
    nowFn = null,
    setTimeoutFn = null,
    clearTimeoutFn = null,
    blockDomParser = false,
    onCreateObjectUrl = null,
  } = {}) => {
    const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"], antiCdp, allowDevTools });
    class Ev { constructor(ty) { this.type = ty; } }
    class PEv extends Ev { constructor(ty, o = {}) { super(ty); Object.assign(this, o); } }
    class ET {
      constructor() { this._l = new Map(); }
      addEventListener(ty, fn, o) { const a = this._l.get(ty) || []; a.push({ fn, once: Boolean(o && o.once) }); this._l.set(ty, a); }
      removeEventListener(ty, fn) { const a = this._l.get(ty); if (a) this._l.set(ty, a.filter((x) => x.fn !== fn)); }
      dispatchEvent(ev) {
        const h = this["on" + ev.type]; if (typeof h === "function") h.call(this, ev);
        for (const it of (this._l.get(ev.type) || []).slice()) { if (it.once) this.removeEventListener(ev.type, it.fn); it.fn.call(this, ev); }
        return true;
      }
    }
    const blobStore = new Map();
    let blobSeq = 0;
    const MockURL = class extends URL {
      static createObjectURL(blob) {
        const u = `blob:https://app.example/${++blobSeq}`;
        blobStore.set(u, blob);
        if (onCreateObjectUrl) onCreateObjectUrl(blob, u);
        return u;
      }
      static revokeObjectURL(u) { blobStore.delete(u); }
    };
    class StubXhr extends ET {
      constructor() { super(); this.readyState = 0; this.status = 0; this.responseType = ""; this.response = null; this.responseText = ""; this.responseXML = null; this.timeout = 0; this.withCredentials = false; this.upload = new ET(); }
      open(m, u) { this._m = m; this._u = u; this.readyState = 1; }
      setRequestHeader() {}
      overrideMimeType() {}
      abort() { this.readyState = 0; }
      send() {
        this.readyState = 4;
        this.status = 200;
        if (this.responseType === "document" && typeof this._u === "string" && this._u.startsWith("blob:")) {
          const b = blobStore.get(this._u);
          this.response = { nodeType: 9, contentType: b ? b.type : "", getElementsByTagName: () => [], getElementsByTagNameNS: () => [] };
        }
        queueMicrotask(() => {
          this.dispatchEvent(new Ev("readystatechange"));
          this.dispatchEvent(new PEv("load"));
          this.dispatchEvent(new PEv("loadend"));
        });
      }
    }
    class MockDomParser {
      parseFromString(str, mime) {
        if (blockDomParser) throw new TypeError("TrustedHTML required");
        return { nodeType: 9, contentType: mime, _raw: str, getElementsByTagName: () => [] };
      }
    }
    const debugFn = consoleDebug ? ({ debug(a) { return consoleDebug(a); } }).debug : ({ debug() {} }).debug;
    const ctxObj = {
      window: null, self: null, globalThis: null,
      console: { log() {}, warn() {}, error() {}, debug: debugFn },
      setTimeout: setTimeoutFn || setTimeout,
      clearTimeout: clearTimeoutFn || clearTimeout,
      queueMicrotask,
      URL: MockURL, URLSearchParams, Headers, Request, Response, Blob, FormData, ReadableStream, AbortController, DOMException, TextEncoder, TextDecoder,
      Event: Ev, ProgressEvent: PEv, EventTarget: ET, XMLHttpRequest: StubXhr, DOMParser: MockDomParser,
      crypto: { subtle: nodeCrypto.webcrypto.subtle, getRandomValues: (b) => nodeCrypto.randomFillSync(b) },
      location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
      navigator: { userAgent: CHROME_UA, webdriver: false, languages: ["en-US"], platform: "Linux x86_64", hardwareConcurrency: 8, deviceMemory: 8 },
      performance: { now: () => (nowFn ? nowFn() : Date.now()), getEntriesByType: () => [] },
      document: { baseURI: "https://app.example/home", readyState: "complete", createElement: () => ({ getContext: () => null, style: {} }), addEventListener() {}, removeEventListener() {} },
      addEventListener() {}, removeEventListener() {},
      fetch: fetchImpl,
      __mockDebugFn: debugFn,
    };
    if (workerClass) ctxObj.Worker = workerClass;
    const ctx = vm.createContext(ctxObj);
    ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
    vm.runInContext(
      `(() => {
        const origFts = Function.prototype.toString;
        const mockDbg = globalThis.__mockDebugFn;
        delete globalThis.__mockDebugFn;
        const patched = function toString() {
          if (this === mockDbg) return "function debug() { [native code] }";
          if (this === patched) return "function toString() { [native code] }";
          return origFts.call(this);
        };
        Function.prototype.toString = patched;
      })();`,
      ctx
    );
    vm.runInContext(src, ctx);
    const api = ctx[Symbol.for("__VEILBREAK_INTERNAL__")] || ctx.__VEILBREAK__;
    return { ctx, api };
  };

  await t.test("75.1 (#1, #2, #3, #4, #6, #7) Browser SDK fixes", async () => {
    // (#1) detectCdpActive({ allowFullScan: true }) bypasses cached inactive result while allowFullScan: false keeps cache
    {
      let nowMs = 1000;
      const { ctx, api } = mkSdkVm({ mode: "strict", antiCdp: true, nowFn: () => nowMs });
      const first = api.detectCdpActive({ allowFullScan: false });
      assert.equal(first.active, false);
      // Inject a suspicious automation global outside _FAST_AUTOMATION_KEYS within cache TTL!
      ctx.cdc_pass45_late_probe = 1;
      nowMs = 1100;
      const cached = api.detectCdpActive({ allowFullScan: false });
      assert.equal(cached.active, false, "Pass-45 #1: Non-full-scan call within TTL MUST retain cache behavior");
      const full = api.detectCdpActive({ allowFullScan: true });
      assert.equal(full.active, true, "Pass-45 #1: allowFullScan:true MUST bypass cached inactive result");
      assert.equal(full.automationGlobals, true);
    }

    // (#2) Multipart field name newline normalization (+5 bytes per isolated LF -> %0D%0A) bounds replayability in Fetch & XHR
    {
      let fetchHits = 0;
      let xhrHits = 0;
      let ctrlHits = 0;
      const { ctx } = mkSdkVm({
        mode: "strict",
        fetchImpl: async (input) => {
          const u = input instanceof Request ? input.url : String(input);
          if (u.endsWith("/__veilbreak/ticket")) {
            return new Response(JSON.stringify({ ok: true, ticket: "tk_mp45", challenge: "c", difficulty: 0 }), {
              status: 200, headers: { "content-type": "application/json" },
            });
          }
          if (u.endsWith("/api/mp-over-fetch")) fetchHits += 1;
          else if (u.endsWith("/api/mp-over-xhr")) xhrHits += 1;
          else if (u.endsWith("/api/mp-under-ctrl")) ctrlHits += 1;
          return new Response(JSON.stringify({ ok: false }), {
            status: 403, headers: { "content-type": "application/json", "x-vb-retry-ticket": "1" },
          });
        },
      });
      // 1024 isolated LFs expand to 6144 bytes (vs 3072 unnormalized); with blob = 4 MiB - 5000, normalized > 4 MiB while unnormalized < 4 MiB!
      const mkOverFd = () => {
        const fd = new FormData();
        fd.append("\n".repeat(1024), new Blob([new Uint8Array(4 * 1024 * 1024 - 5000)]), "a.bin");
        return fd;
      };
      const rf = await ctx.fetch("/api/mp-over-fetch", { method: "POST", body: mkOverFd() });
      assert.equal(rf.status, 403);
      assert.equal(fetchHits, 1, `Pass-45 #2: Fetch multipart with normalized field name exceeding 4 MiB MUST NOT retry (got ${fetchHits})`);

      await new Promise((resolve) => {
        const x = new ctx.XMLHttpRequest();
        x.addEventListener("loadend", resolve, { once: true });
        x.open("POST", "/api/mp-over-xhr");
        x.send(mkOverFd());
      });
      assert.equal(xhrHits, 1, `Pass-45 #2: XHR multipart with normalized field name exceeding 4 MiB MUST NOT retry (got ${xhrHits})`);

      const ctrlFd = new FormData();
      ctrlFd.append("clean", new Blob([new Uint8Array(1024)]), "a.bin");
      await ctx.fetch("/api/mp-under-ctrl", { method: "POST", body: ctrlFd });
      assert.equal(ctrlHits, 2, `Pass-45 #2 control: Small FormData MUST still retry once (got ${ctrlHits})`);
    }

    // (#3) Blob fallback in document parsing carries response charset when override omits charset, and preserves explicit override charset
    {
      const seenBlobTypes = [];
      const { ctx } = mkSdkVm({
        mode: "strict",
        blockDomParser: true,
        onCreateObjectUrl: (blob) => seenBlobTypes.push(blob.type),
        fetchImpl: async (input) => {
          const u = input instanceof Request ? input.url : String(input);
          if (u.endsWith("/__veilbreak/ticket")) {
            return new Response(JSON.stringify({ ok: true, ticket: "tk_cs45", challenge: "c", difficulty: 0 }), {
              status: 200, headers: { "content-type": "application/json" },
            });
          }
          return new Response(new Uint8Array([0x3c, 0x70, 0x3e, 0x63, 0x61, 0x66, 0xe9, 0x3c, 0x2f, 0x70, 0x3e]), {
            status: 200,
            headers: { "content-type": "text/html; charset=windows-1252" },
          });
        },
      });
      const runDoc = (overrideMime) => new Promise((resolve) => {
        const x = new ctx.XMLHttpRequest();
        x.addEventListener("loadend", () => resolve(x.response), { once: true });
        x.open("GET", "/api/doc-cs");
        x.responseType = "document";
        if (overrideMime) x.overrideMimeType(overrideMime);
        x.send();
      });
      await runDoc("text/html");
      await runDoc("text/html; charset=utf-8");
      assert.equal(seenBlobTypes.length, 2, `Pass-45 #3: Expected 2 Blob fallback parses (got ${JSON.stringify(seenBlobTypes)})`);
      assert.match(seenBlobTypes[0], /^text\/html;\s*charset=windows-1252$/i, `Pass-45 #3: Override without charset MUST inherit response charset (got ${seenBlobTypes[0]})`);
      assert.match(seenBlobTypes[1], /^text\/html;\s*charset=utf-8$/i, `Pass-45 #3: Explicit override charset MUST be preserved (got ${seenBlobTypes[1]})`);
    }

    // (#4) Aborting caller signal while verification is pending rejects immediately, releases reserved body, and does NOT break shared probe for sibling request
    {
      let workerDone = null;
      let workerCount = 0;
      let workerTerminated = false;
      class SlowWorker {
        constructor() {
          workerCount += 1;
          const selfW = this;
          workerDone = () => {
            if (typeof selfW._onmsg === "function") {
              selfW._onmsg({ data: { ua: CHROME_UA, pl: "Linux x86_64", hw: 8, wd: false, oc: 1, wr: "" } });
            }
          };
        }
        get onmessage() { return this._onmsg || null; }
        set onmessage(fn) { this._onmsg = fn; }
        get onerror() { return this._onerr || null; }
        set onerror(fn) { this._onerr = fn; }
        postMessage() {}
        terminate() { workerTerminated = true; }
      }
      let apiHits = 0;
      let tkResolves = 0;
      let markBothTkSent = null;
      const bothTkSentP = new Promise((r) => { markBothTkSent = r; });
      const { ctx } = mkSdkVm({
        mode: "strict",
        workerClass: SlowWorker,
        fetchImpl: async (input) => {
          const u = input instanceof Request ? input.url : String(input);
          if (u.endsWith("/__veilbreak/ticket")) {
            tkResolves += 1;
            if (tkResolves === 2 && markBothTkSent) markBothTkSent();
            return new Response(JSON.stringify({ ok: true, ticket: `tk_ab45_${tkResolves}`, challenge: "c", difficulty: 0 }), {
              status: 200, headers: { "content-type": "application/json" },
            });
          }
          apiHits += 1;
          return new Response("ok-sibling", { status: 200 });
        },
      });
      let streamCanceled = false;
      const slowBody = new ReadableStream({
        pull() {},
        cancel() { streamCanceled = true; },
      });
      const ac = new AbortController();
      const customReason = new Error("PASS45_CALLER_ABORT_DURING_VERIFY");
      const abortedP = ctx.fetch("/api/abort-verify", { method: "POST", body: slowBody, duplex: "half", signal: ac.signal });
      const siblingP = ctx.fetch("/api/sibling-verify");
      await bothTkSentP;
      // Give microtasks a turn so both /ticket responses resolve and both requests await the single shared verify() probe
      await new Promise((r) => setImmediate(r));
      await new Promise((r) => setImmediate(r));
      assert.equal(workerCount, 1, `Pass-45 #4: Both concurrent requests MUST share a single verification worker (got ${workerCount})`);
      assert.equal(typeof workerDone, "function", "Pass-45 #4: Shared worker probe MUST still be pending");
      ac.abort(customReason);
      await assert.rejects(abortedP, (err) => err === customReason, "Pass-45 #4: Aborted Fetch MUST reject immediately with caller signal.reason while verify() is pending");
      assert.equal(streamCanceled, true, "Pass-45 #4: Reserved ReadableStream body MUST be released/canceled on abort during verify()");
      assert.equal(workerTerminated, false, "Pass-45 #4: Aborting one request MUST NOT cancel shared verification probes");
      assert.equal(workerCount, 1, "Pass-45 #4: Aborting first request MUST NOT spawn a second worker");
      // Release shared probe -> sibling request MUST still complete cleanly!
      workerDone();
      const sibResp = await siblingP;
      assert.equal(sibResp.status, 200);
      assert.equal(await sibResp.text(), "ok-sibling");
      assert.equal(apiHits, 1, "Pass-45 #4: Only non-aborted sibling request should reach API");
    }

    // (#6) XHR timeout > 2^31-1 ms caps setTimeout delay at 2147483647 and rechecks deadlineAt before expiring
    {
      let nowMs = 1000;
      const timers = [];
      let tSeq = 0;
      let markFetch = null;
      const fetchP = new Promise((r) => { markFetch = r; });
      const { ctx } = mkSdkVm({
        mode: "strict",
        nowFn: () => nowMs,
        setTimeoutFn: (fn, ms) => {
          const id = ++tSeq;
          timers.push({ id, ms, fn, cleared: false });
          return id;
        },
        clearTimeoutFn: (id) => {
          const e = timers.find((t) => t.id === id);
          if (e) e.cleared = true;
        },
        fetchImpl: (input) => {
          const u = input instanceof Request ? input.url : String(input);
          if (u.endsWith("/__veilbreak/ticket")) {
            return Promise.resolve(new Response(JSON.stringify({ ok: true, ticket: "tk_tmo45", challenge: "c", difficulty: 0 }), {
              status: 200, headers: { "content-type": "application/json" },
            }));
          }
          if (markFetch) markFetch();
          return new Promise(() => {});
        },
      });
      const x = new ctx.XMLHttpRequest();
      const evs = [];
      for (const e of ["timeout", "loadend"]) x.addEventListener(e, () => evs.push(e));
      x.open("GET", "/api/huge-timeout");
      x.timeout = 3_000_000_000;
      x.send();
      await fetchP;
      const firstTimer = timers.find((t) => t.ms > 1_000_000);
      assert.ok(firstTimer, `Pass-45 #6: Expected long XHR timer (got ${JSON.stringify(timers.map((t) => t.ms))})`);
      assert.equal(firstTimer.ms, 2147483647, "Pass-45 #6: XHR timer delay MUST be capped at 2147483647 (signed 32-bit max)");
      // Simulate timer waking after 2147483647ms while absolute deadline (1000 + 3_000_000_000) has NOT passed!
      nowMs = 1000 + 2147483647;
      firstTimer.fn();
      assert.deepEqual(evs, [], "Pass-45 #6: Waking before absolute deadlineAt MUST reschedule without expiring XHR");
      const secondTimer = timers[timers.length - 1];
      assert.notEqual(secondTimer.id, firstTimer.id);
      assert.equal(secondTimer.ms, 3_000_000_000 - 2147483647, "Pass-45 #6: Rescheduled timer MUST wait for remaining time until deadlineAt");
      // Now advance past absolute deadline and fire rescheduled timer -> MUST expire!
      nowMs = 1000 + 3_000_000_000;
      secondTimer.fn();
      assert.deepEqual(evs, ["timeout", "loadend"], "Pass-45 #6: Reaching deadlineAt MUST expire XHR with timeout + loadend");
    }

    // (#7) Balanced mode defaults allowDevTools=true -> runtimeEnable scores 1 (< threshold 4, allowed),
    //      while explicit allowDevTools:false scores 4 (blocked, matching resolvePreset server parity)
    {
      const mkCleanCdpVm = ({ mode, allowDevTools = undefined }) => {
        const src = buildBrowserGateScript({ defaultMode: mode, protectedPaths: ["/api"], antiCdp: true, allowDevTools });
        const cdpDebug = ({ debug(arg) { if (arg && typeof arg === "object") void arg.stack; } }).debug;
        const nativeRefs = new Set([Headers, Headers.prototype.set, Headers.prototype.get, Headers.prototype.delete, TextEncoder, TextEncoder.prototype.encode, cdpDebug, setTimeout, clearTimeout, queueMicrotask]);
        const ifrCtx = vm.createContext({ console: { debug: cdpDebug }, _nativeRefs: nativeRefs });
        const ifrWin = vm.runInContext(
          `(() => {
            const orig = Function.prototype.toString;
            const ok = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get contentWindow", "contentWindow", "get documentElement", "getAttribute", "Event", "get isTrusted", "debug", "webdriver", "platform", "userAgent", "now", "fetch", "encode", "set", "get", "json", "remove", "removeChild", "setTimeout", "clearTimeout"]);
            Function.prototype.toString = function toString() {
              if (typeof this === "function" && (_nativeRefs.has(this) || ok.has(this.name))) return "function " + this.name + "() { [native code] }";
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
        class Node { appendChild(c) { return c; } }
        class ShadowRoot extends Node {}
        class HTMLIFrameElement { constructor() { this.style = {}; } get contentWindow() { return ifrWin; } remove() {} }
        class Element extends Node {
          constructor() { super(); }
          getAttribute() { return null; }
          attachShadow() { return new ShadowRoot(); }
          remove() {}
        }
        class Document extends Node {
          constructor() { super(); this.baseURI = "https://app.example/"; this._el = new Element(); this.readyState = "complete"; }
          get documentElement() { return this._el; }
          createElement(t) { return t === "iframe" ? new HTMLIFrameElement() : new Element(); }
        }
        class Navigator {}
        Object.defineProperty(Navigator.prototype, "webdriver", { get: function webdriver() { return false; }, configurable: true });
        Object.defineProperty(Navigator.prototype, "platform", { get: function platform() { return "Linux x86_64"; }, configurable: true });
        Object.defineProperty(Navigator.prototype, "userAgent", { get: function userAgent() { return CHROME_UA; }, configurable: true });
        const nav = Object.create(Navigator.prototype);
        const VmEvent = class Event { constructor(t, tr = false) { this.type = t; this._tr = tr; } get isTrusted() { return this._tr; } };
        const ctx = vm.createContext({
          window: null, self: null, globalThis: null,
          document: new Document(), Document, Node, Element, HTMLIFrameElement, ShadowRoot,
          location: { origin: "https://app.example", href: "https://app.example/home", pathname: "/home", protocol: "https:" },
          navigator: nav, Navigator,
          console: { log() {}, warn() {}, error() {}, debug: cdpDebug },
          setTimeout, clearTimeout, queueMicrotask,
          performance: { now: function now() { return Date.now(); }, getEntriesByType: () => [] },
          URL, URLSearchParams, TextEncoder, TextDecoder, Headers, Request, Response,
          Event: VmEvent,
          crypto: { subtle: nodeCrypto.webcrypto.subtle, getRandomValues: (b) => nodeCrypto.randomFillSync(b) },
          addEventListener() {}, removeEventListener() {},
          fetch: async function fetch() { return new Response("ok", { status: 200 }); },
          _nativeRefs: nativeRefs,
        });
        ctx.window = ctx; ctx.self = ctx; ctx.globalThis = ctx;
        vm.runInContext(
          `(() => {
            const orig = Function.prototype.toString;
            const ok = new Set(["TextEncoder", "Headers", "delete", "has", "createObjectURL", "Blob", "Worker", "MutationObserver", "observe", "takeRecords", "toString", "createElement", "appendChild", "attachShadow", "get contentWindow", "get documentElement", "getAttribute", "Event", "get isTrusted", "debug", "webdriver", "platform", "userAgent", "now", "fetch", "encode", "set", "get", "json", "remove", "removeChild"]);
            Function.prototype.toString = function toString() {
              if (typeof this === "function" && (_nativeRefs.has(this) || ok.has(this.name))) return "function " + this.name + "() { [native code] }";
              return orig.call(this);
            };
          })();`,
          ctx
        );
        vm.runInContext(src, ctx);
        return ctx[Symbol.for("__VEILBREAK_INTERNAL__")] || ctx.__VEILBREAK__;
      };
      const balDefApi = mkCleanCdpVm({ mode: "balanced" });
      const rBalDef = await balDefApi.verify();
      assert.equal(rBalDef.details.cdpRuntimeEnable, true, `Pass-45 #7: Fixture MUST trip cdpRuntimeEnable (got ${JSON.stringify(rBalDef)})`);
      assert.equal(rBalDef.score, 1, `Pass-45 #7: Default balanced mode MUST score runtimeEnable at 1 (got ${rBalDef.score}, reasons=${JSON.stringify(rBalDef.reasons)})`);
      assert.equal(rBalDef.blocked, false, "Pass-45 #7: Default balanced mode MUST NOT block on solo runtimeEnable");

      const strictBaseApi = mkCleanCdpVm({ mode: "strict" });
      const rVerifyBal = await strictBaseApi.verify({ mode: "balanced" });
      assert.equal(rVerifyBal.score, 1, `Pass-45 #7: verify({ mode: "balanced" }) without allowDevTools MUST default to weight 1 (got ${rVerifyBal.score})`);
      assert.equal(rVerifyBal.blocked, false);

      const balExplicitFalseApi = mkCleanCdpVm({ mode: "balanced", allowDevTools: false });
      const rBalFalse = await balExplicitFalseApi.verify();
      assert.equal(rBalFalse.score, 4, `Pass-45 #7 parity: Explicit allowDevTools:false in balanced MUST score 4 (got ${rBalFalse.score})`);
      assert.equal(rBalFalse.blocked, true);

      const rStrict = await strictBaseApi.verify();
      assert.equal(rStrict.score, 4, `Pass-45 #7 parity: Strict mode MUST retain weight 4 (got ${rStrict.score})`);
      assert.equal(rStrict.blocked, true);
    }
  });

  await t.test("75.2 (#13, #14, #15) Middleware Trailer stripping, failed writeHead full state restoration, and proxy hop-by-hop Location filtering", async () => {
    const mw = createVeilBreakMiddleware({
      mode: "monitor",
      secret: "pass45-mw-secret-32bytes-minimum!",
      protectedPaths: ["/api"],
      requireFetchMetadata: false,
      bindIp: false,
    });
    const srv = httpMod.createServer(async (req, res) => {
      const handled = await mw(req, res);
      if (handled) return;
      if (req.url === "/api/trailer-cross") {
        res.writeHead(302, {
          Location: "https://cdn.example/with-trailer",
          "Transfer-Encoding": "chunked",
          Trailer: "X-Checksum",
        });
        res.end("redirecting");
        return;
      }
      if (req.url === "/api/trailer-same") {
        res.writeHead(302, {
          Location: "/local-dest",
          "Transfer-Encoding": "chunked",
          Trailer: "X-Checksum",
        });
        res.end("same-origin");
        return;
      }
      if (req.url === "/api/bad-status-msg") {
        res.setHeader("Location", "https://cdn.example/fail-status");
        res.statusCode = 302;
        res.statusMessage = "Bad\r\nMessage";
        try {
          res.writeHead(302);
          res.end("never");
        } catch {
          res.statusMessage = "Internal Server Error";
          res.removeHeader("Location");
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ recovered: true, body: "full-payload" }));
        }
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const port = srv.address().port;
    try {
      const hoHdrs = { ...makeBrowserHeaders(), "x-vb-handoff": "1", "x-vb-attest": "{}" };
      // (#15) Cross-origin chunked 302 with Trailer MUST convert to 200 handoff cleanly without ERR_HTTP_TRAILER_INVALID!
      const rCross = await globalThis.fetch(`http://127.0.0.1:${port}/api/trailer-cross`, { headers: hoHdrs, redirect: "manual" });
      assert.equal(rCross.status, 200, "Pass-45 #15: Cross-origin 302 with Trailer MUST convert to 200 handoff");
      assert.equal(rCross.headers.get("x-vb-handoff-url"), "https://cdn.example/with-trailer");
      assert.equal(rCross.headers.get("trailer"), null, "Pass-45 #15: Trailer header MUST be stripped on bodyless handoff");
      assert.equal(rCross.headers.get("content-length"), "0");

      // (#15 control) Same-origin 302 with Trailer MUST retain original 302 + Trailer framing!
      const rSame = await globalThis.fetch(`http://127.0.0.1:${port}/api/trailer-same`, { headers: hoHdrs, redirect: "manual" });
      assert.equal(rSame.status, 302);
      assert.equal(rSame.headers.get("trailer"), "X-Checksum", "Pass-45 #15 control: Same-origin 302 MUST preserve Trailer");

      // (#13) Failed converted writeHead (invalid cached statusMessage) MUST restore prior state & strip added Content-Length:0 / X-VB-Handoff-URL
      const rRec = await globalThis.fetch(`http://127.0.0.1:${port}/api/bad-status-msg`, { headers: hoHdrs, redirect: "manual" });
      assert.equal(rRec.status, 500);
      assert.equal(rRec.headers.get("x-vb-handoff-url"), null, "Pass-45 #13: Fallback 500 MUST NOT retain X-VB-Handoff-URL");
      assert.notEqual(rRec.headers.get("content-length"), "0", "Pass-45 #13: Fallback 500 MUST NOT retain Content-Length: 0");
      assert.deepEqual(await rRec.json(), { recovered: true, body: "full-payload" });
    } finally {
      await new Promise((r) => srv.close(r));
    }

    // (#14) Reverse proxy MUST strip hop-by-hop Connection: Location BEFORE resolving handoff URL, while normal Location still hands off!
    const up = httpMod.createServer((req, res) => {
      if (req.url === "/api/hop-loc") {
        res.writeHead(302, { Connection: "Location", Location: "https://cdn.example/hop-only" });
        res.end("hop-body");
        return;
      }
      if (req.url === "/api/e2e-loc") {
        res.writeHead(302, { Location: "https://cdn.example/e2e-ok" });
        res.end("e2e-body");
        return;
      }
      res.writeHead(200);
      res.end("ok");
    });
    await new Promise((r) => up.listen(0, "127.0.0.1", r));
    const upPort = up.address().port;
    const proxy = createVeilBreakServer({
      target: `http://127.0.0.1:${upPort}`,
      mode: "monitor",
      secret: "pass45-proxy-secret-32bytes-min!!",
      protectedPaths: ["/api"],
      requireFetchMetadata: false,
      bindIp: false,
    });
    await proxy.listen(0, "127.0.0.1");
    const pxPort = proxy.server.address().port;
    try {
      const hoHdrs = { ...makeBrowserHeaders(), "x-vb-handoff": "1", "x-vb-attest": "{}" };
      const rHop = await globalThis.fetch(`http://127.0.0.1:${pxPort}/api/hop-loc`, { headers: hoHdrs, redirect: "manual" });
      assert.equal(rHop.status, 302, "Pass-45 #14: Hop-by-hop Connection: Location MUST NOT trigger 200 handoff");
      assert.equal(rHop.headers.get("x-vb-handoff-url"), null);
      assert.equal(rHop.headers.get("location"), null, "Pass-45 #14: Hop-by-hop Location MUST remain stripped");

      const rE2e = await globalThis.fetch(`http://127.0.0.1:${pxPort}/api/e2e-loc`, { headers: hoHdrs, redirect: "manual" });
      assert.equal(rE2e.status, 200, "Pass-45 #14 control: End-to-end Location MUST still produce 200 handoff");
      assert.equal(rE2e.headers.get("x-vb-handoff-url"), "https://cdn.example/e2e-ok");
    } finally {
      await proxy.close();
      await new Promise((r) => up.close(r));
    }
  });

  await t.test("75.3 (#16, #19) Benchmark runner: symlink-before-.. output resolution & ERR_PACKAGE_PATH_NOT_EXPORTED rejection", async () => {
    const { resolveCanonicalFsPath, writeBenchResultsFile, ESM_IMPORT_HELPER } = require("../benchmarks/run_live_benchmark.js");
    const tmpRoot = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_p45_bench_"));
    try {
      // (#16) Linux/POSIX: /tmp/.../run/selected.json -> slot/../report.json with slot -> ../other/sub resolves to other/report.json (both existing & missing)!
      if (process.platform !== "win32") {
        const realTmp = fsMod.realpathSync.native(tmpRoot);
        const runDir = pathMod.join(realTmp, "run");
        const otherDir = pathMod.join(realTmp, "other");
        const otherSub = pathMod.join(otherDir, "sub");
        fsMod.mkdirSync(runDir, { recursive: true });
        fsMod.mkdirSync(otherSub, { recursive: true });
        const runReport = pathMod.join(runDir, "report.json");
        const otherReport = pathMod.join(otherDir, "report.json");
        fsMod.writeFileSync(runReport, "RUN_ORIG");
        fsMod.writeFileSync(otherReport, "OTHER_ORIG");
        fsMod.symlinkSync(otherSub, pathMod.join(runDir, "slot"));
        const selectedLink = pathMod.join(runDir, "selected.json");
        fsMod.symlinkSync("slot/../report.json", selectedLink);
        const missingSelectedLink = pathMod.join(runDir, "missing-selected.json");
        fsMod.symlinkSync("slot/../new-report.json", missingSelectedLink);

        assert.equal(resolveCanonicalFsPath(selectedLink), otherReport, "Pass-45 #16: Existing symlink target with slot/.. MUST resolve via slot target parent");
        assert.equal(resolveCanonicalFsPath(missingSelectedLink), pathMod.join(otherDir, "new-report.json"), "Pass-45 #16: Missing symlink target with slot/.. MUST resolve via slot target parent");
        writeBenchResultsFile(selectedLink, '{"updated":"other"}\n');
        assert.equal(fsMod.readFileSync(otherReport, "utf8"), '{"updated":"other"}\n', "Pass-45 #16: writeBenchResultsFile MUST update other/report.json");
        assert.equal(fsMod.readFileSync(runReport, "utf8"), "RUN_ORIG", "Pass-45 #16: run/report.json MUST remain untouched");
      }

      // (#19) Local broken cloakbrowser missing root "." export (ERR_PACKAGE_PATH_NOT_EXPORTED) MUST fail, NOT swap in NODE_PATH copy!
      const localDir = pathMod.join(tmpRoot, "local_proj");
      const localBrokenPkg = pathMod.join(localDir, "node_modules", "cloakbrowser");
      fsMod.mkdirSync(localBrokenPkg, { recursive: true });
      fsMod.writeFileSync(pathMod.join(localBrokenPkg, "package.json"), JSON.stringify({
        name: "cloakbrowser",
        version: "0.0.1",
        type: "module",
        exports: { "./subonly": "./sub.mjs" },
      }));
      fsMod.writeFileSync(pathMod.join(localBrokenPkg, "sub.mjs"), "export const src = 'local';\n");

      const nodePathRoot = pathMod.join(tmpRoot, "fallback_node_path");
      const workingPkg = pathMod.join(nodePathRoot, "cloakbrowser");
      fsMod.mkdirSync(workingPkg, { recursive: true });
      fsMod.writeFileSync(pathMod.join(workingPkg, "package.json"), JSON.stringify({
        name: "cloakbrowser",
        version: "0.0.2",
        type: "module",
        main: "./index.mjs",
      }));
      fsMod.writeFileSync(pathMod.join(workingPkg, "index.mjs"), "export const src = 'node_path_replacement';\n");

      const probeFile = pathMod.join(localDir, "probe_p45.cjs");
      fsMod.writeFileSync(
        probeFile,
        `(async () => {\n${ESM_IMPORT_HELPER}\nconst mod = await importConfiguredPkg("cloakbrowser");\nconsole.log(JSON.stringify({ src: mod.src }));\n})().catch((e) => { console.error(e && e.code ? e.code : String(e)); process.exit(1); });\n`
      );
      const res = cpMod.spawnSync(process.execPath, [probeFile], {
        cwd: localDir,
        env: { ...process.env, NODE_PATH: nodePathRoot },
        encoding: "utf8",
      });
      assert.notEqual(res.status, 0, `Pass-45 #19: Broken local cloakbrowser MUST NOT silently fall back to NODE_PATH (stdout=${res.stdout})`);
      assert.match(res.stderr, /VB_BROKEN_INTEGRATION.*(?:No "exports" main defined|ERR_PACKAGE_PATH_NOT_EXPORTED)|ERR_PACKAGE_PATH_NOT_EXPORTED/i, `Pass-45 #19: Must surface broken root export (stderr=${res.stderr})`);
    } finally {
      fsMod.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  await t.test("75.4 (Pass-46 Major #1) Fetch integrity applies to final handoff download (not empty 200 handoff) AND stays enforced on direct responses", async () => {
    const cdnBody = "VERIFIED-CDN-ARTIFACT-BYTES";
    const cdnHash = "sha256-" + nodeCrypto.createHash("sha256").update(cdnBody).digest("base64");
    const directBody = "DIRECT-ORIGIN-BYTES";
    const directHash = "sha256-" + nodeCrypto.createHash("sha256").update(directBody).digest("base64");
    const wrongHash = "sha256-" + nodeCrypto.createHash("sha256").update("WRONG").digest("base64");
    const seenIntegrity = [];
    const { ctx } = mkSdkVm({
      mode: "strict",
      fetchImpl: async (input, init) => {
        const u = input instanceof Request ? input.url : String(input);
        const integ = (init && init.integrity !== undefined) ? init.integrity : (input instanceof Request ? input.integrity : "");
        if (u.endsWith("/__veilbreak/ticket")) {
          return new Response(JSON.stringify({ ok: true, ticket: "tk_sri46", challenge: "c", difficulty: 0 }), {
            status: 200, headers: { "content-type": "application/json" },
          });
        }
        seenIntegrity.push({ url: u, integrity: integ });
        if (u === "https://app.example/api/dl-sri") {
          // Simulate browser enforcing integrity on empty 200 handoff if caller integrity was mistakenly left on origin hop!
          if (integ) throw new TypeError("Browser rejected empty 200 handoff response due to integrity mismatch");
          return new Response("", {
            status: 200,
            headers: { "content-length": "0", "x-vb-handoff-url": "https://cdn.example/artifact.bin" },
          });
        }
        if (u === "https://cdn.example/artifact.bin") {
          if (integ && integ !== cdnHash) {
            throw new TypeError("Failed to fetch: Subresource Integrity mismatch on CDN handoff");
          }
          return new Response(cdnBody, { status: 200, headers: { "content-type": "application/octet-stream" } });
        }
        if (u === "https://app.example/api/direct-sri") {
          return new Response(directBody, { status: 200, headers: { "content-type": "text/plain" } });
        }
        return new Response("ok", { status: 200 });
      },
    });
    // 1) Handoff download with integrity succeeds: origin gets integrity="" while CDN fetch gets exact caller integrity!
    const rHo = await ctx.fetch("/api/dl-sri", { integrity: cdnHash });
    assert.equal(rHo.status, 200);
    assert.equal(await rHo.text(), cdnBody);
    assert.deepEqual(
      seenIntegrity.slice(0, 2),
      [
        { url: "https://app.example/api/dl-sri", integrity: "" },
        { url: "https://cdn.example/artifact.bin", integrity: cdnHash },
      ],
      "Pass-46 Major #1: Origin handoff hop MUST omit integrity while CDN download receives caller's exact integrity"
    );
    // 2) Handoff download with mismatched integrity MUST reject with TypeError at the CDN transport!
    await assert.rejects(
      ctx.fetch("/api/dl-sri", { integrity: wrongHash }),
      (err) => err && err.name === "TypeError" && /integrity/i.test(err.message),
      "CDN handoff download with mismatched integrity MUST reject with TypeError"
    );
    // 3) Direct non-handoff response with matching integrity succeeds
    const rDirOk = await ctx.fetch("/api/direct-sri", { integrity: directHash });
    assert.equal(rDirOk.status, 200);
    assert.equal(await rDirOk.text(), directBody);
    // 4) Direct non-handoff response with mismatched integrity MUST reject with TypeError!
    await assert.rejects(
      ctx.fetch("/api/direct-sri", { integrity: wrongHash }),
      (err) => err && err.name === "TypeError" && /integrity/i.test(err.message),
      "Pass-46 Major #1: Direct response with mismatched integrity MUST still reject"
    );
  });

  await t.test("75.5 (Pass-46 Minors) Off-center ZERO_TRAJECTORY_INSTANT_CLICK without double-counting, no-referrer handoff policy, and malformed XML DOCTYPE rejection", async () => {
    const handoffOpts = [];
    const mockXmlImpl = {
      createDocumentType(name, publicId = "", systemId = "") {
        return { nodeType: 10, name, publicId, systemId };
      },
      createDocument() {
        const mkEl = (ns, tag) => ({ nodeType: 1, namespaceURI: ns, tagName: tag, children: [], attrs: new Map(), appendChild(c) { this.children.push(c); return c; }, setAttributeNS(_ns, k, v) { this.attrs.set(k, v); } });
        return {
          nodeType: 9,
          implementation: mockXmlImpl,
          contentType: "application/xml",
          children: [],
          appendChild(c) { this.children.push(c); return c; },
          createElementNS: mkEl,
          createTextNode(t) { return { nodeType: 3, textContent: t }; },
          createComment(t) { return { nodeType: 8, textContent: t }; },
          get doctype() { return this.children.find((c) => c.nodeType === 10) || null; },
          get documentElement() { return this.children.find((c) => c.nodeType === 1) || null; },
        };
      },
    };
    const { ctx, api } = mkSdkVm({
      mode: "strict",
      blockDomParser: true,
      fetchImpl: async (input, init) => {
        const u = input instanceof Request ? input.url : String(input);
        if (u.endsWith("/__veilbreak/ticket")) {
          return new Response(JSON.stringify({ ok: true, ticket: "tk_m46", challenge: "c", difficulty: 0 }), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (u.startsWith("https://cdn.example/")) {
          handoffOpts.push({ url: u, referrerPolicy: init && init.referrerPolicy });
          return new Response("CDN_OK", { status: 200 });
        }
        if (u.endsWith("/api/ho-ref")) {
          return new Response("", { status: 200, headers: { "content-length": "0", "x-vb-handoff-url": "https://cdn.example/dl.bin" } });
        }
        if (u.endsWith("/api/bad-dtd")) {
          return new Response("<!DOCTYPE><root/>", { status: 200, headers: { "content-type": "application/xml" } });
        }
        if (u.endsWith("/api/good-dtd")) {
          return new Response('<!DOCTYPE root SYSTEM "root.dtd"><root/>', { status: 200, headers: { "content-type": "application/xml" } });
        }
        if (u.endsWith("/api/simple-dtd")) {
          return new Response("<!DOCTYPE note><note>hello</note>", { status: 200, headers: { "content-type": "application/xml" } });
        }
        return new Response("ok", { status: 200 });
      },
    });
    ctx.document.implementation = mockXmlImpl;
    // Remove URL.createObjectURL so XML responses under Trusted Types stay on local pXD fallback!
    ctx.URL.createObjectURL = undefined;

    // 1) Off-center zero-trajectory 5ms mouse click scores +4 ZERO_TRAJECTORY_INSTANT_CLICK; center hit scores +4 (not +8!)
    const rOffCenter = await api.verify({
      mode: "strict",
      interactionSnap: { isTrusted: true, detail: 1, pointerType: "mouse", pointerMoves: 0, dwellMs: 5, hitExactCenter: false, passive: false, ts: Date.now() },
    });
    assert.ok(rOffCenter.interaction.reasons.includes("ZERO_TRAJECTORY_INSTANT_CLICK"), `Pass-46 Minor: Off-center 0-move 5ms click MUST score ZERO_TRAJECTORY_INSTANT_CLICK (got ${JSON.stringify(rOffCenter.interaction)})`);
    assert.equal(rOffCenter.interaction.score, 4);

    const rBoth = await api.verify({
      mode: "strict",
      interactionSnap: { isTrusted: true, detail: 1, pointerType: "mouse", pointerMoves: 0, dwellMs: 5, hitExactCenter: true, passive: false, ts: Date.now() },
    });
    assert.equal(rBoth.interaction.score, 4, "Pass-46 Minor: Click matching both center teleport and zero-trajectory MUST NOT double-count (+4 total)");

    // 2) Both Fetch and XHR cross-origin handoffs enforce referrerPolicy: "no-referrer"
    await ctx.fetch("/api/ho-ref");
    await new Promise((r) => {
      const x = new ctx.XMLHttpRequest();
      x.addEventListener("loadend", r, { once: true });
      x.open("GET", "/api/ho-ref");
      x.send();
    });
    assert.equal(handoffOpts.length, 2);
    assert.equal(handoffOpts[0].referrerPolicy, "no-referrer", "Pass-46 Minor: Fetch handoff MUST set referrerPolicy: 'no-referrer'");
    assert.equal(handoffOpts[1].referrerPolicy, "no-referrer", "Pass-46 Minor: XHR handoff MUST set referrerPolicy: 'no-referrer'");

    // 3) Malformed <!DOCTYPE><root/> returns null document in XML fallback, while valid external SYSTEM DOCTYPE succeeds
    const runXml = (u) => new Promise((r) => {
      const x = new ctx.XMLHttpRequest();
      x.addEventListener("loadend", () => r(x.responseXML), { once: true });
      x.open("GET", u);
      x.responseType = "document";
      x.send();
    });
    assert.equal(await runXml("/api/bad-dtd"), null, "Pass-46 Minor: Malformed <!DOCTYPE><root/> MUST return null in pXD fallback");
    const okDoc = await runXml("/api/good-dtd");
    assert.ok(okDoc && okDoc.documentElement && okDoc.documentElement.tagName === "root", "Pass-46 Minor: Valid SYSTEM DOCTYPE XML MUST still parse cleanly");
    assert.ok(okDoc.doctype && okDoc.doctype.name === "root" && okDoc.doctype.systemId === "root.dtd", "pXD fallback MUST attach DocumentType node on responseXML.doctype");
    const simpleDoc = await runXml("/api/simple-dtd");
    assert.ok(simpleDoc && simpleDoc.doctype && simpleDoc.doctype.name === "note" && simpleDoc.doctype.publicId === "" && simpleDoc.doctype.systemId === "", "Accepted <!DOCTYPE name> MUST populate non-null responseXML.doctype");

    // 4) Strict NodeNext tsc consumer check for { regex } rules without flags via veilbreak/browser-sdk
    const tscBin = resolvePortableTscBin(fsMod, pathMod);
    if (tscBin) {
      const tmpTsc = fsMod.mkdtempSync(pathMod.join(osMod.tmpdir(), "vb_tsc_flags_"));
      try {
        const nmDir = pathMod.join(tmpTsc, "node_modules");
        fsMod.mkdirSync(pathMod.join(nmDir, "@types"), { recursive: true });
        const symType = process.platform === "win32" ? "junction" : "dir";
        fsMod.symlinkSync(pathMod.resolve(__dirname, ".."), pathMod.join(nmDir, "veilbreak"), symType);
        if (linkTypePackagesForTsc(fsMod, pathMod, tscBin, nmDir)) {
          fsMod.writeFileSync(
            pathMod.join(tmpTsc, "package.json"),
            JSON.stringify({ name: "vb-tsc-consumer", private: true, type: "module" })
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
              include: ["consumer.ts"],
            })
          );
          fsMod.writeFileSync(
            pathMod.join(tmpTsc, "consumer.ts"),
            [
              'import { buildBrowserGateScript } from "veilbreak/browser-sdk";',
              "const s: string = buildBrowserGateScript({",
              '  protectedPaths: [{ regex: "^/api(?:/|$)" }, { regex: "^/auth", flags: "i" }],',
              '  protectedRules: [{ regex: "^/v2(?:/|$)" }],',
              "});",
              "void s;",
            ].join("\n")
          );
          const tscRes = cpMod.spawnSync(tscBin, ["-p", pathMod.join(tmpTsc, "tsconfig.json")], {
            encoding: "utf8",
            shell: process.platform === "win32" && /\.cmd$/i.test(tscBin),
          });
          assert.equal(tscRes.status, 0, `Pass-46 Minor: { regex } without flags MUST typecheck under strict NodeNext tsc (stdout=${tscRes.stdout}, stderr=${tscRes.stderr})`);
        }
      } finally {
        fsMod.rmSync(tmpTsc, { recursive: true, force: true });
      }
    }
  });
});
