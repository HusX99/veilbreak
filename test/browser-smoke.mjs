#!/usr/bin/env node
/**
 * Real headless Chromium smoke test for VeilBreak (`/__veilbreak/gate.js`).
 *
 * Boots `node bin/veilbreak.js demo` on an ephemeral 127.0.0.1 port, launches
 * real headless Chromium via Playwright (resolved from NODE_PATH or local
 * node_modules without adding any package.json dependency), and verifies:
 *   1. Stock headless Chromium is rejected at the HTTP layer (403, no secret leak).
 *   2. Even with spoofed Chrome User-Agent + Sec-CH-UA headers, `/__veilbreak/gate.js`
 *      loads with HTTP 200, passes SRI, executes with zero pageerror / JS / CSP errors,
 *      replaces the page with `#veilbreak-blocked`, and blocks PoW-attested `/api/secret`.
 *   3. `/__veilbreak/playground` loads `/__veilbreak/gate.js` cleanly with zero errors
 *      and blocks headless Chromium in both `VeilBreak.verify()` and `<veil-break>`.
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HARD_TIMEOUT_MS = 60_000;
const CSP_RE = /content security policy|\bcsp\b|refused to (?:load|execute|connect|eval|apply)/i;
const EXPECTED_403_LOG_RE = /^Failed to load resource:.*status of 403\b/i;

let activeServer = null;
const hardTimer = setTimeout(() => {
  console.error(`[veilbreak:browser-smoke] FAIL: hard process timeout (${HARD_TIMEOUT_MS}ms) exceeded`);
  try {
    activeServer?.child?.kill("SIGKILL");
  } catch {}
  process.exit(1);
}, HARD_TIMEOUT_MS);
hardTimer.unref();

async function loadPlaywright() {
  const req = createRequire(import.meta.url);
  let resolved;
  try {
    resolved = req.resolve("playwright");
  } catch {
    return import("playwright");
  }
  return import(pathToFileURL(resolved).href);
}

function startDemoServer(timeoutMs = 15_000) {
  const cliPath = path.join(ROOT, "bin", "veilbreak.js");
  const child = spawn(process.execPath, [cliPath, "demo", "--host", "127.0.0.1", "--port", "0"], {
    cwd: ROOT,
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stdout = "";
  let stderr = "";
  let settled = false;

  const ready = new Promise((resolve, reject) => {
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn(val);
    };

    const timer = setTimeout(() => {
      finish(
        reject,
        new Error(`Timed out waiting for veilbreak demo server.\nstdout:\n${stdout}\nstderr:\n${stderr}`)
      );
    }, timeoutMs);
    timer.unref?.();

    child.stdout.on("data", (chunk) => {
      if (settled) return;
      stdout += chunk.toString("utf8");
      const match = stdout.match(/Demo active at (http:\/\/127\.0\.0\.1:\d+)/);
      if (match) finish(resolve, match[1]);
    });

    child.stderr.on("data", (chunk) => {
      if (!settled) stderr += chunk.toString("utf8");
    });

    child.once("error", (err) => finish(reject, err));
    child.once("exit", (code, signal) => {
      finish(
        reject,
        new Error(`veilbreak demo exited early (code=${code}, signal=${signal}).\nstdout:\n${stdout}\nstderr:\n${stderr}`)
      );
    });
  });

  const stop = async () => {
    if (child.exitCode !== null || child.signalCode !== null) return;
    const exited = new Promise((resolve) => child.once("exit", resolve));
    child.kill("SIGTERM");
    let killTimer;
    const timedOut = await Promise.race([
      exited.then(() => false),
      new Promise((resolve) => {
        killTimer = setTimeout(() => resolve(true), 3_000);
        killTimer.unref?.();
      }),
    ]);
    clearTimeout(killTimer);
    if (timedOut && child.exitCode === null && child.signalCode === null) {
      child.kill("SIGKILL");
      await exited;
    }
  };

  return { ready, stop, child };
}

function attachPageMonitors(page) {
  const pageErrors = [];
  const consoleErrors = [];
  const cspMessages = [];
  const gateResponses = [];
  const ticketResponses = [];

  page.on("pageerror", (err) => {
    pageErrors.push(err?.stack || String(err));
  });
  page.on("console", (msg) => {
    const text = msg.text();
    if (CSP_RE.test(text)) cspMessages.push(`[${msg.type()}] ${text}`);
    if (msg.type() === "error") consoleErrors.push(text);
  });
  page.on("response", (res) => {
    let pathname = "";
    try {
      pathname = new URL(res.url()).pathname;
    } catch {
      return;
    }
    if (pathname === "/__veilbreak/gate.js") {
      gateResponses.push({
        status: res.status(),
        contentType: res.headers()["content-type"] || "",
        contentLength: Number(res.headers()["content-length"] || 0),
        url: res.url(),
      });
    } else if (pathname === "/__veilbreak/ticket") {
      ticketResponses.push({ status: res.status(), url: res.url() });
    }
  });

  return { pageErrors, consoleErrors, cspMessages, gateResponses, ticketResponses };
}

async function main() {
  let server = null;
  let browser = null;

  try {
    const pw = await loadPlaywright();
    const chromium = pw?.chromium || pw?.default?.chromium;
    assert.ok(chromium && typeof chromium.launch === "function", "Resolved playwright module does not export chromium.launch()");

    server = startDemoServer();
    activeServer = server;
    const baseUrl = await server.ready;
    browser = await chromium.launch({ headless: true });
    const browserVersion = browser.version();
    const chromeMajor = (browserVersion.match(/^(\d+)/) || [, "131"])[1];

    // 1. Stock headless Chromium must be blocked at the HTTP gate with zero secret leakage.
    {
      const ctx = await browser.newContext();
      try {
        const page = await ctx.newPage();
        const rootResp = await page.goto(`${baseUrl}/`, { waitUntil: "domcontentloaded" });
        assert.ok(rootResp, "Expected HTTP response for GET /");
        assert.equal(rootResp.status(), 403, `Stock headless Chromium on / must receive 403, got ${rootResp.status()}`);
        const rootText = await rootResp.text();
        assert.doesNotMatch(rootText, /REAL_BROWSER_CONTENT_MOUNTED|WC_SECRET_VISIBLE/);
        const rootJson = JSON.parse(rootText);
        assert.equal(rootJson.ok, false);
        assert.equal(rootJson.error, "VEILBREAK_DENIED");

        const apiResp = await ctx.request.get(`${baseUrl}/api/secret`);
        assert.equal(apiResp.status(), 403, `Stock headless Chromium on /api/secret must receive 403, got ${apiResp.status()}`);
        const apiText = await apiResp.text();
        assert.doesNotMatch(apiText, /REAL_BROWSER_ONLY_API_DATA/);
      } finally {
        await ctx.close();
      }
    }

    // 2. Spoofed Chrome UA + Client Hints: verify /__veilbreak/gate.js loads (HTTP 200),
    //    executes with zero pageerror/JS/CSP errors, blocks the page, and rejects /api/secret.
    let gateSummary;
    {
      const ctx = await browser.newContext({
        locale: "en-US",
        userAgent: `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${chromeMajor}.0.0.0 Safari/537.36`,
        extraHTTPHeaders: {
          "sec-ch-ua": `"Chromium";v="${chromeMajor}", "Google Chrome";v="${chromeMajor}", "Not-A.Brand";v="99"`,
          "accept-language": "en-US,en;q=0.9",
        },
      });
      try {
        const page = await ctx.newPage();
        const mon = attachPageMonitors(page);

        const resp = await page.goto(`${baseUrl}/`, { waitUntil: "domcontentloaded" });
        assert.ok(resp, "Expected HTTP response for protected demo page /");
        assert.equal(resp.status(), 200, `Expected 200 for header-spoofed demo HTML, got ${resp.status()}`);
        const navHtml = await resp.text();
        assert.match(
          navHtml,
          /<script\b[^>]*\bsrc="\/__veilbreak\/gate\.js(?:\?[^"]*)?"[^>]*\bintegrity="sha384-[A-Za-z0-9+/=]{64}"/i,
          "Protected demo HTML must inject /__veilbreak/gate.js with sha384 SRI metadata"
        );

        assert.ok(mon.gateResponses.length >= 1, "Expected /__veilbreak/gate.js to be fetched");
        const gate = mon.gateResponses[0];
        assert.equal(gate.status, 200, `Expected /__veilbreak/gate.js HTTP 200, got ${gate.status}`);
        assert.match(gate.contentType, /javascript/i, `Unexpected gate.js content-type: ${gate.contentType}`);
        assert.ok(gate.contentLength > 1024, `Unexpectedly small gate.js Content-Length: ${gate.contentLength}`);

        await page.waitForSelector("#veilbreak-blocked", { timeout: 10_000 });

        assert.deepEqual(mon.pageErrors, [], `Uncaught pageerror(s) during gate.js execution: ${mon.pageErrors.join("; ")}`);
        assert.deepEqual(mon.consoleErrors, [], `Console error(s) during gate.js load: ${mon.consoleErrors.join("; ")}`);
        assert.deepEqual(mon.cspMessages, [], `CSP violation(s) detected: ${mon.cspMessages.join("; ")}`);

        const snap = await page.evaluate(() => ({
          hasVerify: typeof window.VeilBreak?.verify === "function",
          result: window.__VEILBREAK_RESULT__ || null,
          hasBlockedBanner: Boolean(document.getElementById("veilbreak-blocked")),
          hasPageSecret: Boolean(document.getElementById("page-secret")),
          hasWcInner: Boolean(document.getElementById("wc-inner")),
          bodyText: document.body?.textContent || "",
        }));

        assert.equal(snap.hasVerify, true, "window.VeilBreak.verify must be initialized");
        assert.ok(snap.result, "window.__VEILBREAK_RESULT__ must be populated");
        assert.equal(snap.result.ok, false);
        assert.equal(snap.result.blocked, true, "Headless Chromium must be blocked by gate.js");
        assert.ok(
          Number.isFinite(snap.result.score) && snap.result.score >= snap.result.threshold,
          `Expected score >= threshold, got ${snap.result.score}/${snap.result.threshold}`
        );
        assert.ok(Array.isArray(snap.result.reasons) && snap.result.reasons.length > 0, "Expected non-empty detection reasons");
        assert.equal(snap.hasBlockedBanner, true, "Expected #veilbreak-blocked overlay");
        assert.equal(snap.hasPageSecret, false, "Protected #page-secret must be removed when blocked");
        assert.equal(snap.hasWcInner, false, "Protected #wc-inner must be removed when blocked");
        assert.match(snap.bodyText, /VEILBREAK_DENIED/);
        assert.doesNotMatch(snap.bodyText, /REAL_BROWSER_CONTENT_MOUNTED|WC_SECRET_VISIBLE/);

        // Exercise gate.js-instrumented fetch() -> /__veilbreak/ticket + WebCrypto PoW + X-VB-Attest -> /api/secret.
        const apiRes = await page.evaluate(async () => {
          const r = await fetch("/api/secret");
          return { status: r.status, text: await r.text() };
        });

        assert.ok(
          mon.ticketResponses.some((t) => t.status === 200),
          `Expected /__veilbreak/ticket HTTP 200 for PoW attestation handshake, got ${JSON.stringify(mon.ticketResponses)}`
        );
        assert.equal(apiRes.status, 403, `Expected 403 for headless fetch('/api/secret'), got ${apiRes.status}`);
        assert.doesNotMatch(apiRes.text, /REAL_BROWSER_ONLY_API_DATA/);
        const apiJson = JSON.parse(apiRes.text);
        assert.equal(apiJson.ok, false);
        assert.equal(apiJson.error, "VEILBREAK_DENIED");
        assert.ok(apiJson.score >= apiJson.threshold, `Expected server verdict score >= threshold, got ${apiJson.score}/${apiJson.threshold}`);

        assert.deepEqual(mon.pageErrors, [], `Uncaught pageerror(s) during attested fetch: ${mon.pageErrors.join("; ")}`);
        assert.deepEqual(mon.cspMessages, [], `CSP violation(s) during attested fetch: ${mon.cspMessages.join("; ")}`);
        const unexpectedConsoleErrors = mon.consoleErrors.filter((m) => !EXPECTED_403_LOG_RE.test(m));
        assert.deepEqual(
          unexpectedConsoleErrors,
          [],
          `Unexpected console error(s) during attested fetch: ${unexpectedConsoleErrors.join("; ")}`
        );

        gateSummary = {
          gateBytes: gate.contentLength,
          score: snap.result.score,
          threshold: snap.result.threshold,
          reasons: snap.result.reasons,
          apiReasons: apiJson.reasons,
        };
      } finally {
        await ctx.close();
      }
    }

    // 3. Diagnostic playground: verify /__veilbreak/gate.js + <veil-break> Web Component on stock headless Chromium.
    let playgroundRows = 0;
    {
      const ctx = await browser.newContext();
      try {
        const page = await ctx.newPage();
        const mon = attachPageMonitors(page);

        const resp = await page.goto(`${baseUrl}/__veilbreak/playground`, { waitUntil: "domcontentloaded" });
        assert.ok(resp, "Expected HTTP response for /__veilbreak/playground");
        assert.equal(resp.status(), 200, `Expected 200 for /__veilbreak/playground, got ${resp.status()}`);

        await page.waitForFunction(
          () => {
            const sum = document.getElementById("summary")?.textContent || "";
            const wc = document.getElementById("demo-gate");
            return sum.includes("Verdict:") && Boolean(wc?.dataset?.veilbreakStatus);
          },
          undefined,
          { timeout: 10_000 }
        );

        assert.ok(mon.gateResponses.length >= 1 && mon.gateResponses[0].status === 200, "Expected gate.js HTTP 200 on playground");
        assert.deepEqual(mon.pageErrors, [], `Uncaught pageerror(s) on playground: ${mon.pageErrors.join("; ")}`);
        assert.deepEqual(mon.consoleErrors, [], `Console error(s) on playground: ${mon.consoleErrors.join("; ")}`);
        assert.deepEqual(mon.cspMessages, [], `CSP violation(s) on playground: ${mon.cspMessages.join("; ")}`);

        const pg = await page.evaluate(() => ({
          summary: document.getElementById("summary")?.textContent || "",
          wcStatus: document.getElementById("demo-gate")?.dataset?.veilbreakStatus || "",
          wcChildren: document.getElementById("demo-gate")?.children?.length ?? -1,
          rowCount: document.querySelectorAll("#rows tr").length,
        }));

        assert.match(pg.summary, /VEILBREAK_DENIED \(BLOCKED\)/);
        assert.equal(pg.wcStatus, "blocked", "Expected <veil-break> Web Component to block headless Chromium");
        assert.equal(pg.wcChildren, 0, "Expected <veil-break> to strip protected light-DOM children when blocked");
        assert.ok(pg.rowCount >= 15, `Expected >= 15 diagnostic invariant rows, got ${pg.rowCount}`);
        playgroundRows = pg.rowCount;
      } finally {
        await ctx.close();
      }
    }

    console.log(
      `[veilbreak:browser-smoke] PASS chromium=${browserVersion} gate.js=200(${gateSummary.gateBytes}B) ` +
        `score=${gateSummary.score}/${gateSummary.threshold} reasons=${gateSummary.reasons.join(",")} ` +
        `api_fetch=403(${gateSummary.apiReasons.join(",")}) playground_rows=${playgroundRows}`
    );
  } finally {
    if (browser) {
      await browser.close().catch(() => {});
    }
    if (server) {
      await server.stop().catch(() => {});
    }
    activeServer = null;
    clearTimeout(hardTimer);
  }
}

main().catch((err) => {
  console.error("[veilbreak:browser-smoke] FAIL:", err?.stack || err);
  process.exit(1);
});
