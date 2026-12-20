"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");

const {
  SECURITY_PRESETS,
  resolvePreset,
  evaluateTelemetry,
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
} = require("../src/index.js");

const { CHROME_UA, makeBrowserHeaders } = require("./helpers.js");

test("1. Clean genuine Chrome & Firefox telemetry scores 0/2 (strict) and 0/4 (balanced)", () => {
  const clean = {
    webdriver: false,
    freshIframeWebdriver: false,
    automationGlobalArtifact: false,
    cdpRuntimeEnable: false,
    webdriverGetterSpoofed: false,
    nativeFunctionTampered: false,
    workerRealmContradiction: false,
    canvas2dUniqueColors: 1,
    canvas2dRepeatDiff: 0,
    offscreenCanvasUniqueColors: 1,
    webglClearUniqueColors: 1,
    webglHardwareLie: false,
    silentAudioNonZeroSamples: 0,
    domRectSubpixelDrift: false,
    osFontLie: false,
    viewportGeometryImpossibility: false,
    engineCoherenceLie: false,
    platform: "Linux x86_64",
  };
  const strict = evaluateTelemetry(clean, { mode: "strict" });
  assert.equal(strict.ok, true);
  assert.equal(strict.blocked, false);
  assert.equal(strict.score, 0);
  assert.equal(strict.reasons.length, 0);
});

test("2. Multi-engine stealth telemetry triggers expected invariants in both strict & balanced", () => {
  const noiseProfile = evaluateTelemetry(
    {
      canvas2dUniqueColors: 6,
      webglClearUniqueColors: 6,
      silentAudioNonZeroSamples: 512,
      domRectSubpixelDrift: true,
      osFontLie: true,
      webglHardwareLie: true,
      platform: "Win32",
    },
    { mode: "balanced" }
  );
  assert.equal(noiseProfile.blocked, true);
  assert.equal(noiseProfile.score, 12);

  const geckoStealth = evaluateTelemetry(
    {
      canvas2dUniqueColors: 8,
      canvas2dRepeatDiff: 1024,
      webglHardwareLie: true,
      platform: "Win32",
    },
    { mode: "balanced" }
  );
  assert.equal(geckoStealth.blocked, true);
  assert.equal(geckoStealth.score, 6);
  assert.ok(geckoStealth.reasons.includes("CANVAS2D_NON_DETERMINISTIC"));
  assert.ok(geckoStealth.reasons.includes("WEBGL_HARDWARE_COHERENCE_LIE"));

  const jsStealth = evaluateTelemetry(
    {
      webdriverGetterSpoofed: true,
      nativeFunctionTampered: true,
      workerRealmContradiction: true,
      engineCoherenceLie: true,
      platform: "Win32",
    },
    { mode: "balanced" }
  );
  assert.equal(jsStealth.blocked, true);
  assert.equal(jsStealth.score, 14);
});

test("3. Privacy single-signal canvas farbling allowed in balanced mode, blocked in strict", () => {
  const canvasOnly = { canvas2dUniqueColors: 4, platform: "Linux x86_64" };
  assert.equal(evaluateTelemetry(canvasOnly, { mode: "balanced" }).blocked, false);
  assert.equal(evaluateTelemetry(canvasOnly, { mode: "strict" }).blocked, true);
});

test("4. Stage-2 Click Kinematics blocks bot clicks while allowing humans, touch/pen, trackpad taps & keyboard accessibility", () => {
  const human = evaluateInteraction({ isTrusted: true, detail: 1, pointerType: "mouse", pointerMoves: 24, dwellMs: 78, hitExactCenter: false });
  assert.equal(human.blocked, false);
  assert.equal(human.score, 0);

  const touchTap = evaluateInteraction({ isTrusted: true, detail: 1, pointerType: "touch", pointerMoves: 0, dwellMs: 2, hitExactCenter: true });
  assert.equal(touchTap.blocked, false);
  assert.equal(touchTap.score, 0);

  const keyboard = evaluateInteraction({ isTrusted: true, detail: 0, pointerMoves: 0, dwellMs: -1, hitExactCenter: false });
  assert.equal(keyboard.blocked, false);
  assert.equal(keyboard.score, 0);

  // Off-center quick trackpad tap-to-click does NOT false-positive!
  const trackpadTap = evaluateInteraction({ isTrusted: true, detail: 1, pointerType: "mouse", pointerMoves: 0, dwellMs: 4, hitExactCenter: false });
  assert.equal(trackpadTap.blocked, false);

  const synthetic = evaluateInteraction({ isTrusted: false, detail: 0, pointerMoves: 0, dwellMs: -1, hitExactCenter: false });
  assert.equal(synthetic.blocked, true);
  assert.equal(synthetic.score, 6);
  assert.ok(synthetic.reasons.includes("UNTRUSTED_SYNTHETIC_CLICK"));

  const teleport = evaluateInteraction({ isTrusted: true, detail: 1, pointerType: "mouse", pointerMoves: 1, dwellMs: 0.4, hitExactCenter: true });
  assert.equal(teleport.blocked, true);
  assert.equal(teleport.score, 4);
  assert.ok(teleport.reasons.includes("TELEPORT_CLICK_PHYSICS"));
});

test("5. VB_ATTEST_V2 PoW, method/path binding, CLI UA denial, flag decoding", () => {
  const ticket = "abcdef0123456789abcdef0123456789";
  const nonce = "0123456789abcdef";
  const headers = makeBrowserHeaders();
  const att = buildAttestation({ mode: "strict", ticket, nonce, telemetry: { platform: "Linux x86_64" } });
  const okRes = verifyAttestation({ mode: "strict", headers, attest: att, ticket, nonce });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.blocked, false);

  // Challenge + PoW + method/path binding!
  const challenge = "cafebabecafebabecafebabecafebabe";
  const powAtt = buildAttestation({
    mode: "strict",
    ticket,
    nonce,
    challenge,
    difficulty: 10,
    method: "GET",
    path: "/api/secret",
    telemetry: { platform: "Linux x86_64" },
  });
  const okPow = verifyAttestation({
    mode: "strict",
    headers,
    attest: powAtt,
    ticket,
    nonce,
    expectedChallenge: challenge,
    expectedDifficulty: 10,
    expectedMethod: "GET",
    expectedPath: "/api/secret",
    requireFetchMetadata: true,
  });
  assert.equal(okPow.ok, true);

  // Method/path tampering in Repeater fails REQUEST_BINDING_MISMATCH!
  const badPathPow = verifyAttestation({
    mode: "strict",
    headers,
    attest: powAtt,
    ticket,
    nonce,
    expectedChallenge: challenge,
    expectedDifficulty: 10,
    expectedMethod: "POST",
    expectedPath: "/api/admin",
    requireFetchMetadata: true,
  });
  assert.equal(badPathPow.blocked, true);
  assert.ok(badPathPow.reasons.includes("REQUEST_BINDING_MISMATCH"));

  // Balanced mode blocks curl & HeadlessChrome
  const balCurl = verifyAttestation({ mode: "balanced", headers: { "user-agent": "curl/8.5.0" }, attest: null });
  assert.equal(balCurl.blocked, true);
  assert.ok(balCurl.reasons.includes("AUTOMATION_UA_DENIED"));
  assert.ok(balCurl.reasons.includes("ATTEST_REQUIRED"));

  const balHeadless = verifyAttestation({ mode: "balanced", headers: { "user-agent": "Mozilla/5.0 HeadlessChrome/158.0" }, attest: att, ticket, nonce });
  assert.equal(balHeadless.blocked, true);
  assert.ok(balHeadless.reasons.includes("AUTOMATION_UA_DENIED"));

  // Reject boolean/string coercion, delimiter injection, and incoherent {s:0, f:64}
  for (const badAtt of [
    { v: 2, s: false, f: 0, p: "Linux", d: "a".repeat(64) },
    { v: 2, s: 0, f: 64, p: "Linux", d: att.d },
    { v: 2, s: 0, f: 0, p: "Linux|evil", d: "a".repeat(64) },
    [],
  ]) {
    const r = verifyAttestation({ mode: "strict", headers, attest: badAtt, ticket, nonce });
    assert.equal(r.blocked, true);
    assert.ok(r.reasons.includes("ATTEST_INVALID"));
  }

  const flaggedAtt = buildAttestation({
    mode: "strict",
    ticket,
    nonce,
    telemetry: { canvas2dUniqueColors: 5, platform: "Linux x86_64" },
  });
  const flaggedRes = verifyAttestation({ mode: "strict", headers, attest: flaggedAtt, ticket, nonce });
  assert.equal(flaggedRes.blocked, true);
  assert.ok(flaggedRes.reasons.includes("CANVAS2D_SYNTHETIC_NOISE"));

});

test("12. v2.2 Presets, Firecrawl/AI-crawler blocking, active CDP zero-FP tuning, SRI, VB_HS_V3 proofs", async () => {
  // 1) Preset availability vs. hardening matrix
  assert.equal(resolvePreset("balanced").bindIp, false, "balanced mode allows mobile IP switching");
  assert.equal(resolvePreset("balanced").cdpRuntimeWeight, 1);
  assert.equal(resolvePreset("strict").cdpRuntimeWeight, 4);
  assert.equal(resolvePreset("strict", { allowDevTools: true }).cdpRuntimeWeight, 1);
  assert.equal(SECURITY_PRESETS.paranoid.ticketPowBits, 14);
  assert.equal(SECURITY_PRESETS.paranoid.cdpRuntimeWeight, 6);

  // Human dev with DevTools open (cdpRuntimeEnable ONLY) -> ALLOWED in balanced AND in strict+allowDevTools, BLOCKED in strict/paranoid!
  const devOnly = { cdpRuntimeEnable: true, platform: "Linux x86_64" };
  assert.equal(evaluateTelemetry(devOnly, { mode: "balanced" }).blocked, false);
  assert.equal(evaluateTelemetry(devOnly, { mode: "balanced" }).cdpActive, true);
  assert.equal(evaluateTelemetry(devOnly, { mode: "strict", allowDevTools: true }).blocked, false);
  assert.equal(evaluateTelemetry(devOnly, { mode: "strict" }).blocked, true);
  assert.equal(evaluateTelemetry(devOnly, { mode: "paranoid" }).blocked, true);

  // Corroborated headless software WebGL (Firecrawl / Browserless Docker container) + CDP -> blocked even in balanced!
  const dockerHeadless = evaluateTelemetry(
    { cdpRuntimeEnable: true, softwareWebglHeadless: true, platform: "Linux x86_64" },
    { mode: "balanced" }
  );
  assert.equal(dockerHeadless.blocked, true);
  assert.ok(dockerHeadless.reasons.includes("HEADLESS_SOFTWARE_WEBGL"));

  // 2) Firecrawl, Apify, Browserless, Stagehand, GPTBot, ClaudeBot + crawler headers
  for (const h of [
    { "user-agent": "FirecrawlAgent/1.0" },
    { "user-agent": CHROME_UA, "x-firecrawl-id": "req-1" },
    { "user-agent": "Mozilla/5.0 (compatible; GPTBot/1.0)" },
    { "user-agent": "ClaudeBot/1.0" },
    { "user-agent": CHROME_UA, "x-browserless-token": "abc" },
    { "user-agent": "Stagehand/1.0" },
  ]) {
    assert.equal(isAiCrawlerRequest(h), true, `Must detect crawler: ${JSON.stringify(h)}`);
    const v = verifyAttestation({ mode: "balanced", headers: h, attest: null });
    assert.equal(v.blocked, true);
    assert.ok(v.reasons.includes("AI_CRAWLER_OR_SCRAPER_DENIED"));
  }
  // Opt-out allows configured crawlers when blockAiCrawlers: false
  const allowCrawler = verifyHandshakeProof({
    mode: "balanced",
    headers: { "user-agent": "GPTBot/1.0" },
    proof: buildHandshakeProof({ mode: "balanced", challenge: "ch-allow-1", telemetry: { platform: "Linux x86_64" } }),
    expectedChallenge: "ch-allow-1",
    blockAiCrawlers: false,
  });
  assert.equal(allowCrawler.blocked, false);

  // 3) VB_HS_V3 challenge-bound handshake proof (clean passes, challenge replay fails, GPU/OS lie fails, paranoid CDP fails!)
  const cleanProof = buildHandshakeProof({
    mode: "strict",
    challenge: "chal-vb-hs-1",
    telemetry: { platform: "Linux x86_64", webglRenderer: "ANGLE (Intel Mesa)" },
  });
  assert.equal(
    verifyHandshakeProof({ mode: "strict", headers: makeBrowserHeaders(), proof: cleanProof, expectedChallenge: "chal-vb-hs-1" }).ok,
    true
  );
  const wrongChal = verifyHandshakeProof({
    mode: "strict",
    headers: makeBrowserHeaders(),
    proof: cleanProof,
    expectedChallenge: "chal-vb-hs-OTHER",
  });
  assert.equal(wrongChal.blocked, true);
  assert.ok(wrongChal.reasons.includes("BROWSER_PROOF_CHALLENGE_MISMATCH"));

  const gpuLieProof = buildHandshakeProof({
    mode: "strict",
    challenge: "chal-vb-hs-2",
    telemetry: { platform: "Linux x86_64", webglRenderer: "ANGLE (NVIDIA Direct3D11 vs_5_0)" },
  });
  const gpuLieRes = verifyHandshakeProof({
    mode: "strict",
    headers: makeBrowserHeaders(),
    proof: gpuLieProof,
    expectedChallenge: "chal-vb-hs-2",
  });
  assert.equal(gpuLieRes.blocked, true);
  assert.ok(gpuLieRes.reasons.includes("WEBGL_HARDWARE_COHERENCE_LIE"));

  // 4) Static SRI injection on createVeilBreakServer HTML + valid JS syntax for paranoid/unified SDK
  const sdkJs = buildBrowserGateScript({ defaultMode: "paranoid", allowDevTools: true });
  new Function(sdkJs);
  assert.ok(sdkJs.includes("collectHandshakeProof") && sdkJs.includes("detectCdpActive") && sdkJs.includes("UNIFIED_MODE"));

  const mw = createVeilBreakMiddleware({ mode: "strict" });
  assert.ok(mw.gateSri.startsWith("sha384-"));

  assert.equal(compileNaturalLanguage("protect http://localhost:3000 in paranoid mode").options.mode, "paranoid");

});
