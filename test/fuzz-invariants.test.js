"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const vm = require("node:vm");

const vb = require("../src/index.js");

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

test("1. Runtime exports & package.json subpaths match .d.ts declarations 1:1", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, "../package.json"), "utf8"));
  for (const [subpath, entry] of Object.entries(pkg.exports)) {
    if (subpath === "./package.json") continue;
    assert.ok(fs.existsSync(path.join(__dirname, "..", entry.default)), `Missing JS subpath ${entry.default}`);
    assert.ok(fs.existsSync(path.join(__dirname, "..", entry.types)), `Missing .d.ts subpath ${entry.types}`);
  }
  const dtsFiles = ["presets.d.ts", "probes.d.ts", "middleware.d.ts", "browser-sdk.d.ts", "nl.d.ts", "rate-limit.d.ts"];
  const declared = new Set();
  for (const f of dtsFiles) {
    const src = fs.readFileSync(path.join(__dirname, "../src", f), "utf8");
    for (const m of src.matchAll(/^export\s+(?:declare\s+)?(?:const|function|let|var)\s+([A-Za-z0-9_$]+)/gm)) {
      declared.add(m[1]);
    }
  }
  for (const name of Object.keys(vb)) {
    assert.ok(declared.has(name), `Runtime export '${name}' missing from src/*.d.ts`);
  }
});

test("2. Cross-platform & Social In-App Browser golden matrix (0-FP + anti-spoof)", () => {
  // Extract the exact emitted worker-UA coherence helper from the built browser SDK and verify in VM
  const sdkSrc = vb.buildBrowserGateScript({ defaultMode: "strict", unified: true, embedded: true });
  const mOs = sdkSrc.match(/const _uO=\(s\)=>[^;]+;/);
  const mOk = sdkSrc.match(/const _uK=\(h,u\)=>\{[^}]+\};/);
  assert.ok(mOs && mOk, "Expected mobile/social-IAB-coherent worker UA helper in browser SDK");
  const evalCoherence = (httpUa, workerUa, maxTouchPoints = 0) => {
    const ctx = { navigator: { maxTouchPoints }, httpUa, workerUa, out: false };
    vm.runInNewContext(`${mOs[0]}\n${mOk[0]}\nout = Boolean(_uK(httpUa, workerUa));`, ctx);
    return ctx.out;
  };

  // Real desktop & mobile browsers + Social Media In-App Browsers MUST pass (0-FP)
  const legitimatePairs = [
    [
      "Desktop Chrome (exact)",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      0,
    ],
    [
      "Desktop Chrome (UA reduction minor drift)",
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.6778.86 Safari/537.36",
      0,
    ],
    [
      "iOS Instagram WKWebView (worker strips Instagram suffix)",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22B83 Instagram 358.0.0.21.90",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22B83",
      5,
    ],
    [
      "iOS Facebook/WhatsApp/LinkedIn/X WKWebView",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22A3354 [FBAN/FBIOS;FBAV/480.0.0.0]",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22A3354",
      5,
    ],
    [
      "iPadOS desktop-mode WKWebView",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 LinkedInApp",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
      5,
    ],
    [
      "Android Facebook WebView (wv)",
      "Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/131.0.6778.135 Mobile Safari/537.36 [FBAN/FB4A;FBAV/490.0]",
      "Mozilla/5.0 (Linux; Android 14; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
      5,
    ],
  ];
  for (const [label, h, w, mtp] of legitimatePairs) {
    assert.equal(evalCoherence(h, w, mtp), true, `${label} MUST pass worker UA coherence`);
  }

  // Cross-OS / Cross-Engine / Major-version spoofing MUST be rejected
  const spoofedPairs = [
    [
      "Linux attacker spoofing iOS Instagram UA",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22B83 Instagram 358.0",
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      0,
    ],
    [
      "Linux attacker spoofing Windows Chrome UA",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      0,
    ],
    [
      "Chromium spoofing Firefox UA",
      "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      0,
    ],
    [
      "Desktop Chrome major mismatch",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      0,
    ],
    [
      "HeadlessChrome worker hiding behind Chrome main UA",
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36",
      0,
    ],
    [
      "macOS Chrome with touch emulation spoofing iPadOS WKWebView",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
      5,
    ],
    [
      "Unknown/custom worker OS spoofing iOS WKWebView",
      "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22B83",
      "CustomBot/1.0 AppleWebKit/537.36",
      5,
    ],
    [
      "Android Chrome major mismatch",
      "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
      "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
      5,
    ],
  ];
  for (const [label, h, w, mtp] of spoofedPairs) {
    assert.equal(evalCoherence(h, w, mtp), false, `${label} MUST fail worker UA coherence`);
  }

  // Audio witness emission is gated on silentAudioNonZeroSamples === 0 (Brave Shields 0-FP!)
  const keyedSdk = vb.buildBrowserGateScript({ defaultMode: "strict", attestSecret: "test-secret-32b" });
  assert.ok(keyedSdk.includes("d0.silentAudioNonZeroSamples===0"), "wa witness must require zero silent audio noise");
  assert.ok(keyedSdk.includes("!wc&&!wa&&d0.webglClearUniqueColors===1"), "Brave/Firefox/iOS empty wc+wa must fall back to clean wg witness");
});

test("3. Deterministic fuzzing of path bypasses, NL port-0 guard & commented-out gate HTML", () => {
  const rules = vb.compileProtectedPathRules(["/api"]);
  const bypasses = [
    "//api/secret",
    "//evil.example/api/secret",
    "///evil.example/api/secret",
    "/\\evil.example/api/secret",
    "\\/evil.example/api/secret",
    "//evil.example/api#frag",
    "http:///evil.example/api/secret",
    "http:/\\evil.example/api/secret",
    "https:\\/evil.example/api/secret",
    "/public/..%20/api/secret",
    "/public/%2e%2e%20/api/secret",
    "/API/v1/secret",
    "/api%00/secret",
  ];
  for (const u of bypasses) {
    assert.equal(vb.isProtectedPath(u, rules, true), true, `Must protect bypass URL: ${u}`);
  }

  const rand = mulberry32(0x7e1b0001);
  const alphabet = ["/", "\\", ".", "%2e", "%20", "%2f", "%00", "?", "#", ";", "a", "p", "i", "x", ":"];
  for (let i = 0; i < 250; i++) {
    let u = "";
    const len = 1 + Math.floor(rand() * 20);
    for (let j = 0; j < len; j++) u += alphabet[Math.floor(rand() * alphabet.length)];
    const norm = vb.normalizePathname(u);
    assert.equal(typeof norm, "string");
    assert.ok(norm.startsWith("/"));
    assert.equal(typeof vb.isProtectedPath(u, rules, true), "boolean");
  }

  // NL compiler must reject port 0 in both bare localhost and explicit scheme URLs
  assert.throws(() => vb.compileNaturalLanguage("protect localhost:0"), /Invalid target port/i);
  assert.throws(() => vb.compileNaturalLanguage("protect http://127.0.0.1:0"), /Invalid target port/i);

  // Long percent-encoded whitespace path MUST stay strictly linear-time (no trailing-\s+ ReDoS)
  const wsPath = "/api/" + "%20".repeat(4000) + "x";
  const tWs = performance.now();
  assert.equal(vb.isProtectedPath(wsPath, rules, true), true);
  assert.ok(performance.now() - tWs < 50, "Whitespace-heavy path expansion must remain O(N)");

  // Commented-out AND comment-stitched <script src="/__veilbreak/gate.js"> MUST NOT suppress injection,
  // while "<!--" inside quoted attributes or raw-text <script> MUST NOT hide an active gate script
  const commentedHtml = '<!doctype html><html><head><!-- <script src="/__veilbreak/gate.js"></script> --></head><body>hi</body></html>';
  const injected = vb.injectGateIntoHtml(commentedHtml, "/__veilbreak", "strict", true, true);
  assert.notEqual(injected, commentedHtml);
  assert.match(injected, /<head><script src="\/__veilbreak\/gate\.js"/);
  const stitchedHtml = '<!doctype html><html><head><scr<!-- -->ipt src="/__veilbreak/gate.js"></script></head><body>hi</body></html>';
  assert.notEqual(vb.injectGateIntoHtml(stitchedHtml, "/__veilbreak", "strict", true, true), stitchedHtml);
  const attrCommentHtml = '<!doctype html><html><head><div data-marker="<!--"></div><script src="/__veilbreak/gate.js"></script></head><body>hi</body></html>';
  assert.equal(vb.injectGateIntoHtml(attrCommentHtml, "/__veilbreak", "strict", true, true), attrCommentHtml);
  const inlineScriptCommentHtml = '<!doctype html><html><head><script>const x="<!--";</script><script src="/__veilbreak/gate.js"></script></head><body>hi</body></html>';
  assert.equal(vb.injectGateIntoHtml(inlineScriptCommentHtml, "/__veilbreak", "strict", true, true), inlineScriptCommentHtml);
});

test("4. Rate-limiter IP counter reset, IPv6 ULA/link-local exclusion & persistence safety", () => {
  assert.equal(vb.extractSubnetKey("fc00::1"), "");
  assert.equal(vb.extractSubnetKey("fd12:3456:789a::1"), "");
  assert.equal(vb.extractSubnetKey("fe80::1"), "");
  assert.equal(vb.extractSubnetKey("2001:db8:abcd::1"), "2001:db8:abcd::/48");

  // After IP lockout expires, nextIpTrials/nextIpHard were reset so 1 soft failure from another UA does NOT re-ban the whole IP
  const rl = vb.createTrialRateLimiter({
    windowMs: 60_000,
    uaLockoutThreshold: 3,
    ipHardThreshold: 2,
    maxTrialsPerWindow: 4,
    lockoutScheduleMs: [5_000, 15_000],
  });
  const t = 2_000_000;
  rl.recordFailure({ ip: "198.51.100.88", userAgent: "ua-1", hard: true, reason: "CDP", now: t });
  const ban1 = rl.recordFailure({ ip: "198.51.100.88", userAgent: "ua-2", hard: true, reason: "CDP", now: t + 100 });
  assert.equal(ban1.blocked, true);
  assert.equal(ban1.scope, "ip");
  // Wait for 5s lockout to expire (still within 60s windowMs); benign soft failure from ua-3 must NOT trigger IP ban!
  const softAfter = rl.recordFailure({ ip: "198.51.100.88", userAgent: "ua-3", hard: false, reason: "SOFT", now: t + 6_000 });
  assert.equal(softAfter.blocked, false);
  assert.equal(softAfter.scope, "none");

  // Poisoned persistence & subnet canonicalization
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vb-fuzz-rl-"));
  try {
    const poisoned = path.join(tmpDir, "poisoned.json");
    fs.writeFileSync(
      poisoned,
      JSON.stringify({ v: 2, ipBans: [["198.51.100.9", { exp: null, tier: 1 }]], ipState: [], subnetBans: [], subnetOffenders: [] })
    );
    const rl2 = vb.createTrialRateLimiter({ persistPath: poisoned, persistDebounceMs: 25 });
    assert.equal(rl2.check({ ip: "198.51.100.9" }).allowed, true);
    assert.equal(rl2.ban({ subnet: "garbage", ttlMs: 30_000 }).ok, false);
    rl2.ban({ subnet: "2001:0db8:0000::/48", ttlMs: 30_000 });
    assert.equal(rl2.check({ ip: "2001:db8:0::7" }).blocked, true);
    rl2.unban({ subnet: "2001:db8:0::/48" });
    assert.equal(rl2.check({ ip: "2001:db8:0::7" }).allowed, true);
    rl2.flush();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
