# Beginner's Guide

[Back to README](../README.md) | [Browser Checks & Threat Model](./invariants-and-threat-model.md) | [Packaging Guide](./PACKAGING.md)

You do not need to memorize flags to protect an app with VeilBreak. Describe what you want in plain English using `explain` (safe preview) or `ask` (run immediately).

## 1. Plain-English CLI recipes

Requires Node.js 20+ (zero external dependencies):

```bash
# Preview safely without starting anything
npx veilbreak explain "block stealth browsers on http://localhost:3000 on port 8080"

# Protect a public site in balanced mode (mobile, Brave, and DevTools safe)
npx veilbreak ask "protect http://localhost:3000 on port 8080 in balanced mode"

# Watch and score traffic without blocking (recommended first rollout)
npx veilbreak ask "watch for anti-detect browsers without blocking on http://localhost:3000"

# Protect behind Nginx, Caddy, or a cloud load balancer
npx veilbreak ask "block stealth browsers on http://localhost:3000 on port 8080 behind nginx"
```

When run as a reverse proxy (`protect`), VeilBreak injects `/__veilbreak/gate.js` into HTML responses (including compressed HTML) and wraps `window.fetch()` and async `XMLHttpRequest` (Axios, jQuery, HTMX, Angular `HttpClient`) automatically.

## 2. Try the interactive playground

1. Start the demo server:

   ```bash
   npx veilbreak demo --port 8089 --mode strict
   ```

   *(Pass `--allow-devtools`—or `--no-anti-cdp` to disable active Chrome DevTools Protocol checks—if you want to keep browser DevTools open while testing.)*
2. Open `http://127.0.0.1:8089/__veilbreak/playground` in regular Chrome or Firefox (with DevTools closed). All 20 checks should show `CLEAN` (`score = 0`), `<veil-break>` mounts cleanly, and **Verify Protected Action** returns `200 OK`.
3. Try `curl "http://127.0.0.1:8089/api/secret"` or visit the same URL with Playwright or Puppeteer to see the triggered signals and `403` response in real time.

## 3. Express middleware and `<veil-break>` Web Component

Install VeilBreak in your Node.js app (`npm install veilbreak`) and mount the middleware directly:

```js
const express = require("express");
const { createVeilBreakMiddleware } = require("veilbreak/middleware");

const app = express();
app.use(createVeilBreakMiddleware({
  mode: "balanced",
  hardness: "hardened", // escalating bans for repeat offenders (relaxed -> fortress)
  protectedPaths: ["/api"],
  trustProxy: ["127.0.0.1", "10.0.0.0/8"],
  enablePlayground: false,
  exposeDebugHeaders: false,
  trialRateLimit: { persistPath: "./bans.json" },
}));
```

Direct middleware does not rewrite HTML responses automatically, so add the gate script tag to your HTML templates (and optionally wrap individual UI widgets with `<veil-break>`):

```html
<script src="/__veilbreak/gate.js" data-mode="balanced" data-block-page="false"></script>
<veil-break mode="balanced"><my-pricing-widget></my-pricing-widget></veil-break>
```

For signed upstream handoff (`X-VeilBreak-Verified`) when running `veilbreak protect` in front of a backend service, see [Browser Checks & Threat Model](./invariants-and-threat-model.md#signed-upstream-handoff-x-veilbreak-verified--vb_verified_v1).

## 4. CLI subcommands and key flags

| Command | Purpose & key flags |
| :--- | :--- |
| `npx veilbreak protect --target <url>` | Reverse proxy with automatic HTML gate injection (`--port`, `--host`, `--mode`, `--paths`, `--trust-proxy`, `--pow-bits`, `--allow-devtools`, `--no-anti-cdp`, `--stealth`, `--hardness`, `--ban-file`, `--upstream-sign-key` / `VEILBREAK_UPSTREAM_SIGN_KEY`, `--no-playground`, `--no-debug-headers`, `--no-inject`) |
| `npx veilbreak demo` | Local interactive diagnostic playground (`--port 8089`, `--host`, `--mode`, `--allow-devtools`, `--no-anti-cdp`) |
| `npx veilbreak gate` | Emit a standalone browser gate bundle (`--mode`, `--paths`, `--base-path /__veilbreak`, `--allow-devtools`, `--no-anti-cdp`, `--sri`, `--out <file>`) |
| `npx veilbreak snippet` | Print ready-to-paste HTML, `<veil-break>`, and Express setup snippets (`--mode`, `--allow-devtools`) |
| `npx veilbreak explain "<text>"` | Translate plain English into an exact CLI command without starting a server (`--json`) |
| `npx veilbreak ask "<text>"` | Translate and run from plain English (alias: `do`; `--dry-run`, `--json`) |

## 5. Safe production rollout checklist

1. **Start in `monitor` mode:** Inspect `onDetect` logs before switching to `balanced` (recommended default for public sites) or `strict`.
2. **Disable dev diagnostics and set ban escalation:** Pass `--hardness hardened` (escalating repeat-offender bans from `relaxed` to `fortress`) plus `--no-playground --no-debug-headers` on the CLI (or set `enablePlayground: false` and `exposeDebugHeaders: false` in middleware).
3. **Configure `--trust-proxy` behind a reverse proxy:** Pass your proxy IP or IP range in CIDR notation (for example `127.0.0.1,10.0.0.0/8`) so ban lists apply to real client IPs rather than your proxy.
4. **Persist bans to disk:** Pass `--ban-file /var/lib/veilbreak/bans.json` (or `trialRateLimit: { persistPath }` in middleware) inside a writable service directory so lockouts survive restarts.
5. **Pair with replay defense and server-side auth:** Use [ProxySnare](https://github.com/HusX99/proxysnare) to stop request replay and tampering, and keep sensitive business rules behind server-side authorization.

To run unit tests or reproduce the multi-browser benchmark from a source checkout, see [Browser Checks & Threat Model](./invariants-and-threat-model.md#reproducing-tests-and-benchmarks).
