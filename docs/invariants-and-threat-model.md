# Browser Checks, Scoring & Threat Model

[Back to README](../README.md) | [Beginner's Guide](./getting-started-beginners.md) | [Packaging Guide](./PACKAGING.md)

VeilBreak runs **20 browser consistency checks** (passive + active CDP) plus **click behavior checks**, tied to short-lived single-use server tickets (`VB_ATTEST_V2`), or bound directly into ProxySnare's handshake (`VB_HS_V3`, or keyed `VB_HS_V4` in stealth mode).

## 1. Mode presets and HTTP status codes

| Preset | Score to block | PoW bits | IP bind | Open DevTools weight | Auto-block DOM | Best for |
| :--- | :-: | :-: | :-: | :-: | :-: | :--- |
| `off` | Disabled | 0 | Off | 0 | Off | Local dev and automated tests |
| `monitor` (`observe`) | Logs only | 0 | Off | +1 | Off | First rollout and audit logging |
| `balanced` | `>= 4` | 10 | Off (mobile safe) | +1 (`allowDevTools: true` default) | Off | Public consumer sites (mobile, Brave, DevTools safe) |
| `strict` *(default)* | `>= 2` | 12 | On (auto-retries roam) | +4 (+1 with `allowDevTools: true`) | On (`>= 4`) | Protected APIs and anti-scraping |
| `paranoid` | `>= 2` | 14 | On | +6 (blocks immediately unless `allowDevTools: true`) | On (`>= 4`) | Maximum Chrome DevTools Protocol (CDP) and software-WebGL hardening |

Operational HTTP status codes:

- `403`: Blocked browser, invalid or replayed ticket, or failed PoW.
- `429`: Per-IP `/__veilbreak/ticket` rate limit or `--hardness` / `trialRateLimit` lockout (`TRIAL_RATE_LIMITED`) exceeded.
- `503`: Ticket store reached capacity (fails closed).

## 2. Ban strictness presets (`--hardness`)

Control repeat-offender IP and subnet bans independently of mode using `--hardness <level>` or `createTrialRateLimiter({ hardness, persistPath })`:

| Hardness | Repeat IP ban schedule | IP hard / UA strikes | `/24` & `/48` subnet ban | Hammering extension | Response delay (tarpit) |
| :--- | :--- | :-: | :-: | :-: | :-: |
| `relaxed` | 30s -> 2m -> 10m | 3 / 4 | Off | Off | 0 ms |
| `standard` | 2m -> 15m -> 1h -> 6h | 2 / 2 | Off | Off | 0 ms |
| `strict` | 10m -> 1h -> 6h -> 24h | 1 / 2 | 4 offenders | +60s | 0 ms |
| `hardened` | 15m -> 2h -> 24h -> 7d | 1 / 1 | 3 offenders | +120s | 0 ms |
| `fortress` | 1h -> 24h -> 7d -> 30d | 1 / 1 | 2 offenders | +300s | 650 ms |

CLI override flags: `--hardness`, `--ban-file <path>`, `--ban-schedule 15m,2h,24h,7d`, `--ip-hard-threshold <n>`, `--subnet-threshold <n>`, `--tarpit-ms <ms>`.

In Node.js/Express middleware, pass `hardness: "hardened"` and `trialRateLimit: { persistPath: "/var/lib/veilbreak/bans.json" }` (saves bans atomically with `0600` permissions).

## 3. Passive and active-CDP browser consistency checks (20 invariants)

| Code | Weight | What it checks | Main targets |
| :--- | :-: | :--- | :--- |
| `WEBDRIVER_FLAG` | +4 | `navigator.webdriver` is `true` in main window or fresh iframe | Playwright, Selenium, Puppeteer |
| `AUTOMATION_GLOBAL_ARTIFACT` | +4 | Known automation globals (`$cdc_*`, `$wdc_*`, hex-patched ChromeDriver, `__playwright*`, `__puppeteer*`, `domAutomation*`) | SeleniumBase UC, Chromedriver, Playwright |
| `CDP_RUNTIME_ENABLE` | +1 / +4 / +6 | Active Chrome DevTools Protocol (`Runtime.enable`) via native `console.debug` + Worker probe (Sentry/Datadog safe) | Active CDP scrapers |
| `WEBDRIVER_GETTER_SPOOFED` | +4 | Tampered `navigator.webdriver` property or non-native getter | `playwright-stealth`, JS spoofers |
| `NATIVE_FUNCTION_TAMPERED` | +4 | Core browser functions (`Math.sqrt`, `RegExp[Symbol.split]`, `matchMedia`, `CSS.supports`, `SubtleCrypto`, `SVGPathElement`) fail native-code check against an isolated iframe | `playwright-stealth`, JS wrappers |
| `WORKER_REALM_CONTRADICTION` | +4 | Web Worker reports different OS, CPU count, `deviceMemory`, primary language, IANA timezone, `userAgentData.platform`, JS engine stack format, UA, GPU family, or `webdriver` than main tab (Android Desktop-Site & iPadOS Desktop-Mode safe) | `puppeteer-extra-plugin-stealth`, Camoufox, anti-detect profiles |
| `CANVAS2D_SYNTHETIC_NOISE` / `NON_DETERMINISTIC` | +2 / +4 | Solid `#808080` Canvas fill adds synthetic noise or changes between renders (Firefox privacy protections, Safari tracking protection, and Brave Shields exempted) | CloakBrowser, Camoufox, noise forks |
| `WEBGL_CLEAR_SYNTHETIC_NOISE` | +2 | Solid WebGL clear readback adds synthetic noise (clean privacy browsers exempted) | CloakBrowser, WebGL-noise forks |
| `WEBGL_HARDWARE_COHERENCE_LIE` | +2 (+4 unified) | Impossible GPU/OS/extension combinations (for example D3D11 on claimed Linux or fake RTX missing extensions) | Camoufox, CloakBrowser, stealth plugins |
| `SILENT_AUDIO_SYNTHETIC_NOISE` | +2 | Silent `OfflineAudioContext` outputs non-zero audio samples | CloakBrowser, audio-noise forks |
| `DOMRECT_SUBPIXEL_POISONING` | +2 | Fixed integer box shifts by fractional pixels at whole-number display scaling (`devicePixelRatio`); zoom and Safari safe | CloakBrowser, DOMRect spoofers |
| `OS_CORE_FONT_LIE` | +2 | Claims desktop Windows or macOS with zero core system fonts (Firefox custom-font & privacy mode safe) | CloakBrowser, cross-OS spoofers |
| `VIEWPORT_GEOMETRY_IMPOSSIBILITY` | +2 | Default automation viewport (`1280x720` / `800x600`) with zero window borders or toolbars (Wayland, PWA, F11 safe) | Patchright, Rebrowser, Playwright |
| `ENGINE_COHERENCE_LIE` | +2 | `Notification.permission` contradicts `permissions.query` | Broken permission spoofers |
| `HEADLESS_SOFTWARE_WEBGL` | +3 (+6 unified) | Software WebGL (`SwiftShader`/`llvmpipe`) combined with automation or CDP signals (blocked directly in `paranoid`) | Firecrawl, Browserless, Docker headless |
| `ENGINE_IDENTITY_CONTRADICTION` | +4 | Claimed Blink/Gecko/WebKit UA contradicts real CSS engine support (`-webkit-app-region`, `-moz-appearance`), `eval` native formatting, `Error.stack` dialect, `mozInnerScreenX`/`oscpu`, or SVG cubic Bezier geometry | Lightpanda, Linkedom, Happy-DOM, Blink-spoofing-iOS/Firefox, Camoufox-spoofing-Chrome |
| `UA_DATA_LIE` | +4 | `navigator.userAgentData` exposes automation brands, outdated GREASE, >=2 major version drift from UA, main-vs-iframe platform/mobile tampering, or impossible OS/mobile contradictions (unfolded Android foldables & `; wv` WebViews safe) | Patchright, CloakBrowser, Rebrowser, anti-detect spoofing |
| `MEDIA_GEOMETRY_CONTRADICTION` | +2 | CSS `matchMedia` viewport width, `dppx` resolution, or desktop-only fine-pointer/hover media queries contradict JS window geometry or claimed touch smartphone UA (zoom, DeX, Firefox desktop-override safe) | Camoufox, Playwright mobile emulation, CDP viewport spoofers |
| `RUNTIME_INJECTION_LEAK` | +4 | Driverless/AI-agent or stealth runtime globals/attributes (`__camoufox`, `__lightpanda`, `__patchright`, `__rebrowser`, `__pwInitScripts`, `__stagehand`, `browserUse`, `selenium`, `webdriver` DOM attrs) | Lightpanda, Camoufox, Patchright, Rebrowser, Stagehand, Browser-Use, Nodriver |
| `HARDWARE_SPEC_LIE` | +2 | Impossible `deviceMemory` buckets, out-of-range `hardwareConcurrency`, UTC `Intl` timezone with non-zero `getTimezoneOffset()`, or cross-vendor/cross-OS WebGL GPU contradictions (Windows ARM Adreno, Intel Mac NVIDIA, Android Shield Tegra safe) | Anti-detect browsers, GPU/TZ/hardware spoofers |

## 4. Click behavior checks

When a user clicks a control before calling a protected API, VeilBreak checks basic click physics (reset per click):

- `UNTRUSTED_SYNTHETIC_CLICK` (`+6`): `event.isTrusted === false` (catches synthetic DOM clicks, Nodriver, SeleniumBase UC).
- `TELEPORT_CLICK_PHYSICS` (`+4`): Instant mouse click (`pointerMoves <= 3`, `dwellMs < 12 ms`, exact center hit `< 0.75 px`).
- `ZERO_TRAJECTORY_INSTANT_CLICK` (`+4`, client `gate.js` only): `pointerMoves === 0` with `0 < dwellMs < 8 ms`.
- `LINEAR_ROBOTIC_TRAJECTORY` (`+4`): Trusted mouse click (`dwellMs !== 0`, exact center hit `< 0.75 px`) preceded by a multi-point (`>= 6` points, `>= 120 px` span with `|dx| >= 25 px` and `|dy| >= 25 px`) mathematically collinear (`< 0.25 px` max perpendicular deviation, path/chord ratio `< 1.0005`) straight-line drag (horizontal, vertical, and 45-degree accessibility Mouse Keys paths exempted).
- **Per-click cap & passive vs. explicit evaluation:** `TELEPORT_CLICK_PHYSICS`, `ZERO_TRAJECTORY_INSTANT_CLICK`, and `LINEAR_ROBOTIC_TRAJECTORY` share a single capped `+4` per click. For passive page-level click tracking (`evInt`), `balanced` disables all three physics penalties, and `strict`/`paranoid` require at least two consecutive exact-center teleport/robotic clicks on distinct elements within `4000 ms` before scoring. Calling `evaluateClick()` directly scores each matching click individually.
- **Always exempted (`0` penalty):** Keyboard activation (`Enter`/`Space`), screen readers (VoiceOver/NVDA/JAWS), trackpad taps, and touch/pen input.

## 5. One-time tickets and server-side checks (`src/probes.js` & `src/middleware.js`)

1. `GET /__veilbreak/ticket` rejects CLI/scraper UAs, cross-site requests, and rate-limit bursts (`429`), returning a single-use ticket bound to IP and User-Agent plus a fast Proof-of-Work challenge (~1 to 2 ms).
2. `gate.js` binds the probe score, flags, platform, PoW nonce, HTTP method, and request path into `VB_ATTEST_V2` (`X-VB-Ticket`, `X-VB-Nonce`, `X-VB-Attest`) on `fetch()` and async `XMLHttpRequest`.
3. In unified mode with [ProxySnare](https://github.com/HusX99/proxysnare), VeilBreak supplies `VB_HS_V3` (or keyed `VB_HS_V4` in stealth mode) directly inside ProxySnare's handshake so no extra `/ticket` round trip is needed.
4. Rejected requests return HTTP `403` with `error: "VEILBREAK_DENIED"`, including client invariant failure summaries (`BROWSER_INVARIANTS_FAILED`) and individual signal codes below.

### Server-side enforcement signals

| Signal code | Weight | What triggered it |
| :--- | :-: | :--- |
| `CL_TE_SMUGGLING` | `+10` | Request sent both `Content-Length` and `Transfer-Encoding` |
| `METHOD_OVERRIDE_DENIED` | `+6` | Conflicting or multiple HTTP method-override headers |
| `AI_CRAWLER_OR_SCRAPER_DENIED` | `+6` | Known AI crawler/scraper UA or header (Firecrawl, Apify, Browserless, GPTBot, ClaudeBot) |
| `AUTOMATION_UA_DENIED` | `+6` | Missing UA or CLI/proxy/automation UA (`curl`, `HeadlessChrome`, Burp, Caido, Playwright) |
| `PROXY_HEADER_LEAK` | `+6` | Explicit intercepting proxy header (`Proxy-Connection`, `X-Burp-*`, `X-Caido-*`, `X-Mitmproxy`) |
| `PROXY_PATH_OVERRIDE_HEADER` | `+6` | `X-Original-URL` or `X-Rewrite-URL` pointed at a protected route |
| `CROSS_SITE_REQUEST_DENIED` | `+6` | `Sec-Fetch-Site: cross-site` sent to a protected route |
| `TICKET_REPLAYED_OR_INVALID` | `+6` | Missing, unknown, expired, or already-used ticket |
| `TICKET_BINDING_MISMATCH` | `+6` | Client IP or User-Agent changed between `/ticket` and the API call |
| `POW_INVALID` | `+6` | Proof-of-Work nonce missing or failed difficulty check |
| `REQUEST_BINDING_MISMATCH` | `+6` | Attested HTTP method or path does not match the actual request |
| `ATTEST_REQUIRED` / `INVALID` / `DIGEST_MISMATCH` | `+6` | Missing, malformed, or tampered `VB_ATTEST_V2` digest |
| `BROWSER_WITNESS_REQUIRED` / `MISMATCH` | `+6` | Missing or invalid `VB_HS_V4` witness in unified stealth mode (`--stealth`) |
| `CDP_ACTIVE_DENIED` | `+6` | Unified handshake (`verifyHandshakeProof`) under `paranoid` when `antiCdp` is enabled and automation/injection flags or `cdpActive` (with `allowDevTools: false`) fire (standalone `/ticket` mode hard-fails via `CDP_RUNTIME_ENABLE`) |
| `FETCH_METADATA_MISSING` | `+4` | Modern browser UA missing `Sec-Fetch-Site` or `Sec-Fetch-Mode` |
| `OS_HEADER_CONTRADICTION` / `OS_PLATFORM_CONTRADICTION` | `+4` | User-Agent OS disagrees with `Sec-CH-UA-Platform` or `navigator.platform` |
| `SEC_CH_UA_GREASE_LIE` | `+2` | Chrome 115+ sent an outdated GREASE brand header |
| `SEC_CH_UA_VERSION_LIE` | `+2` | `Sec-CH-UA` Chromium/Chrome brand major version disagrees with `User-Agent` by `>= 2` majors |

### Signed upstream handoff (`X-VeilBreak-Verified` / `VB_VERIFIED_V1`)

When `veilbreak protect` (or `createVeilBreakServer`) fronts an upstream service, configure a shared `>= 32`-byte UTF-8 HMAC secret so the backend can cryptographically prove a request passed VeilBreak:

- **Configuration:** Set `VEILBREAK_UPSTREAM_SIGN_KEY` in the environment (strongly recommended over `--upstream-sign-key <secret>` so secrets never appear in `ps` / `/proc/*/cmdline`; `--upstream-sign-key` overrides the env var if both are set), or pass `upstreamSignKey` (`string | Buffer | Uint8Array`) to `createVeilBreakServer()`. Keys shorter than 32 UTF-8 bytes fail closed.
- **Wire format (`VB_VERIFIED_V1`):** Header `X-VeilBreak-Verified` (`UPSTREAM_VERIFIED_HEADER`) carries `v1.<unixSec>.<hmacSha256Hex>`, where the MAC covers `VB_VERIFIED_V1|<unixSec>|<UPPER_METHOD>|<forwardedPathOnly>` (query strings and request bodies are excluded; includes any target base path).
- **Scope boundary:** `VB_VERIFIED_V1` proves only that the request transited VeilBreak within the 30-second skew window—it does **not** replace user authentication, query/body signing, or replay prevention.
- **Strip & signing invariants:** Any client-supplied `X-VeilBreak-Verified` header (regardless of casing) is stripped unconditionally on every proxied request, even when no signing key is configured. VeilBreak attaches a fresh signature only for verified requests in enforcing modes (`balanced`, `strict`, `paranoid`)—never on unprotected paths, CORS preflights, wildcard HTML/static probes, or `monitor`/`off` modes. Calling `server.close()` zeroizes the internal key buffer.

Generate one shared secret and export it to **both** the VeilBreak proxy and your upstream backend service:

```bash
export VEILBREAK_UPSTREAM_SIGN_KEY="$(openssl rand -hex 32)"

# Start your upstream backend with the same VEILBREAK_UPSTREAM_SIGN_KEY in its environment, then start VeilBreak:
npx veilbreak protect --target "http://127.0.0.1:3000" --port 8080 --mode strict
```

Verify the header on your upstream server (`UPSTREAM_VERIFIED_HEADER`, `signUpstreamVerifiedHeader`, and `verifyUpstreamVerifiedHeader` are exported from `veilbreak` and `veilbreak/middleware`):

```js
const { UPSTREAM_VERIFIED_HEADER, verifyUpstreamVerifiedHeader } = require("veilbreak");

const upstreamSignKey = process.env.VEILBREAK_UPSTREAM_SIGN_KEY;
if (!upstreamSignKey || Buffer.byteLength(upstreamSignKey, "utf8") < 32) {
  throw new Error("VEILBREAK_UPSTREAM_SIGN_KEY (>= 32 bytes) must be configured");
}

const check = verifyUpstreamVerifiedHeader(
  upstreamSignKey,
  req.headers[UPSTREAM_VERIFIED_HEADER.toLowerCase()],
  req.method,
  req.url
);
if (!check.ok) return res.status(403).end();
```

`verifyUpstreamVerifiedHeader` uses constant-time comparison and returns `{ ok: true, ts }` or `{ ok: false, reason }` (`MISSING_HEADER`, `MALFORMED_HEADER`, `MAC_MISMATCH`, `TIMESTAMP_EXPIRED`, `TIMESTAMP_FUTURE`, default `maxSkewSec = 30`).

## 6. Benchmarks

### Live `reverse-engineer-anything` (REA) capture benchmark (`v2.6.1`, `strict` mode, `rea-agents` v6.9.0, 2026-12-27)

Tested against a local SPA (`/` + `/app.js` fetching `/api/secret-catalog?tier=enterprise` returning `ACME-MARGIN-SECRET-991`):

| Attack Vector | Unprotected Origin | VeilBreak (`strict`) | Secrets Leaked |
| :--- | :--- | :--- | :-: |
| REA Launch Mode (default headless Chromium via `capture_browser_scenario`) | `HTTP 200` on `/`, `/app.js`, `/api/secret-catalog` | **Blocked on `GET /` (`HTTP 403 VEILBREAK_DENIED`, score `6`, `AUTOMATION_UA_DENIED`)** | **`0`** |
| REA Connect Mode (desktop Chrome UA + `--disable-blink-features=AutomationControlled` over CDP) | `HTTP 200` — full DOM, JS & API captured | **Blocked on `/api/secret-catalog` (`HTTP 403 VEILBREAK_DENIED`, score `10`: `CDP_RUNTIME_ENABLE`, `UA_DATA_LIE`, `SEC_CH_UA_VERSION_LIE`, `BROWSER_INVARIANTS_FAILED`)** | **`0`** |
| Direct HTTP request (`curl`) | `HTTP 200` | **Blocked (`HTTP 403`, score `18`)** | **`0`** |

### Archived 19-browser matrix ([`benchmarks/results.json`](../benchmarks/results.json), `v2.0.0` baseline, `strict` mode, 2026-11-24)

Measured against a live VeilBreak server in `strict` mode (`2 / 2` clean Linux desktop controls allowed, `15 / 17` automation tools blocked passively at `19.7 ms` median probe time across 14 JS-evaluated runs, `17 / 17` blocked with Stage-2 clicks):

| Browser / Tool | Category | Stage 1 | Stage 2 | Triggered signals |
| :--- | :--- | :-: | :-: | :--- |
| Google Chrome 158 (Clean Desktop) | Control | ALLOW (0) | ALLOW (+0) | `CLEAN` (`10.1 ms`) |
| Mozilla Firefox 153 ESR (Clean Desktop) | Control | ALLOW (0) | ALLOW (+0) | `CLEAN` (`53.0 ms`) |
| `curl` / Python `urllib` | Tier 1 | BLOCK (6) | n/a | `ATTEST_REQUIRED`, `TICKET_REPLAYED_OR_INVALID` |
| Playwright Chromium (Headless / Headed) | Tier 2 | BLOCK (6 / 6) | n/a / BLOCK (+4) | `AUTOMATION_UA_DENIED` / `WEBDRIVER_FLAG`, `VIEWPORT_GEOMETRY_IMPOSSIBILITY`, `TELEPORT_CLICK` |
| Playwright Firefox 151 (Headless / Headed) | Tier 2 | BLOCK (8 / 8) | BLOCK (+4) | `WEBDRIVER_FLAG`, `VIEWPORT_GEOMETRY_IMPOSSIBILITY`, `ENGINE_COHERENCE_LIE`, `TELEPORT_CLICK` |
| Playwright + `playwright-stealth` | Tier 3 | BLOCK (6) | n/a | `AUTOMATION_UA_DENIED` |
| Puppeteer + `puppeteer-extra-stealth` | Tier 3 | BLOCK (12) | BLOCK (+4) | `WORKER_REALM`, `WEBGL_HARDWARE`, `OS_FONT`, `VIEWPORT_GEOMETRY_IMPOSSIBILITY`, `ENGINE_COHERENCE_LIE`, `TELEPORT_CLICK` |
| CloakBrowser 146 (Headless / Headed) | Tier 4a | BLOCK (12 / 10) | BLOCK (+4) | `CANVAS2D`, `WEBGL_CLEAR`, `AUDIO`, `DOMRECT`, `OS_FONT`, `WEBGL_HARDWARE_COHERENCE_LIE` *(headless)*, `TELEPORT_CLICK` |
| Camoufox 158 (Headless) | Tier 4a | BLOCK (4) | BLOCK (+4) | `CANVAS2D_NON_DETERMINISTIC`, `TELEPORT_CLICK` |
| Camoufox 158 (Headed, clean profile) | Tier 4a | ALLOW (0) | BLOCK (+4) | `TELEPORT_CLICK` (caught at Stage 2) |
| Patchright (Headless / Headed) | Tier 4b | BLOCK (6 / 2) | n/a / BLOCK (+4) | `AUTOMATION_UA_DENIED` / `VIEWPORT_GEOMETRY`, `TELEPORT_CLICK` |
| Rebrowser-Playwright (Headless / Headed) | Tier 4b | BLOCK (6 / 2) | n/a / BLOCK (+4) | `AUTOMATION_UA_DENIED` / `VIEWPORT_GEOMETRY`, `TELEPORT_CLICK` |
| SeleniumBase UC Mode (Headed) | Tier 4b | BLOCK (6) | BLOCK (+6) | `AUTOMATION_GLOBAL`, `VIEWPORT_GEOMETRY`, `UNTRUSTED_CLICK` |
| Nodriver (Headed) | Tier 4b | ALLOW (0) | BLOCK (+6) | `UNTRUSTED_SYNTHETIC_CLICK` (caught at Stage 2) |

*Clean controls tested on Linux Xvfb desktop; Windows, macOS, Safari/WebKit, Lightpanda, Firecrawl, and mobile browsers are covered by invariants and unit tests rather than this automated 19-browser run.*

**Reconciling `strict` benchmarks vs. `balanced` mode:** Both benchmark tables above ran in `strict` mode (`threshold >= 2`, `CDP_RUNTIME_ENABLE = +4`). Under `balanced` mode (`threshold >= 4`), `CDP_RUNTIME_ENABLE` scores `+1` so developer DevTools stay open without blocking (a clean matching-UA desktop Chrome attached via CDP is allowed on its own), single-signal score-`2` headed forks (`Patchright Headed`, `Rebrowser-Playwright Headed`) do not reach `>= 4` passively, and passive page-level click physics penalties are disabled (affecting passive detection of `Camoufox Headed`). Use `strict` for high-value APIs and anti-REA/CDP enforcement, and `balanced` for public consumer sites where developer DevTools tolerance matters.

### Reproducing tests and benchmarks

From a git source checkout (`benchmarks/` is excluded from the npm tarball):

```bash
# Run unit and integration tests
npm test
```

The live multi-browser benchmark runner (`benchmarks/run_live_benchmark.js`) enforces OS process-tree isolation—Linux kernel `>= 5.14` with delegated cgroup v2 (`cgroup.procs` / `cgroup.kill`) or Windows Job Objects via `powershell.exe` (macOS is not supported):

```bash
# Verify Linux cgroup v2 delegation, or run inside a delegated systemd user scope
node -e 'require("./benchmarks/run_live_benchmark.js").assertLinuxContainmentReady()'
systemd-run --user --scope -p Delegate=yes \
  node benchmarks/run_live_benchmark.js --out benchmarks/local-results.json
```

When already inside a delegated scope (or on Windows), run `node benchmarks/run_live_benchmark.js --out benchmarks/local-results.json`. Desktop controls on Linux require `google-chrome`/`firefox` (or `VB_CHROME_BIN`/`VB_FIREFOX_BIN`), `xvfb-run`, `xauth`, and `xdotool`. Missing optional engines are reported as `SKIPPED_MISSING_TOOL` (never faked as `403`), and the runner refuses to overwrite the archived `benchmarks/results.json`.

## 7. Honest boundaries and operational caveats

### Security limits

Because browser checks run in client JavaScript, a dedicated attacker who reverse-engineers `gate.js`, spoofs desktop headers, solves PoW, and submits fake `score = 0` JSON sits at the client-side limit. Likewise, a real browser driven with human-like OS mouse motion can pass Stage 2. Always pair VeilBreak with [ProxySnare](https://github.com/HusX99/proxysnare), server-side auth, and rate limiting.

### Browser and app edge cases

- **Open DevTools:** `balanced` scores open DevTools at only `+1` (does not block on its own). In `strict` or `paranoid`, pass `allowDevTools: true` (or `antiCdp: false`) when developers keep DevTools open.
- **Multi-signal privacy browsers:** Clean Brave Shields, Firefox privacy modes, and Safari Private Browsing consistent privacy noise are exempted. Profiles that randomize Canvas, WebGL, and Audio together (such as Tor Browser) can still hit `score >= 4`; test with `monitor` mode first if Tor users visit your site.
- **Plain HTML `<form>` posts & sync XHR:** `gate.js` wraps `fetch()` and async `XMLHttpRequest`. Plain HTML `<form>` submissions and legacy sync XHR cannot attach async tickets; convert them to `fetch()` or keep those paths outside `protectedPaths`.
- **Protected XHR uploads, cross-origin downloads & strict Trusted Types:**
  - Protected `fetch()` and async XHR use `mode: "same-origin"` so `X-VB-*` headers never leak across cross-origin redirects.
  - For cross-origin `GET`/`HEAD` redirects (such as CDN downloads), `gate.js` sends `X-VB-Handoff: 1`; VeilBreak's server/middleware returns `200` + `X-VB-Handoff-URL`, which `gate.js` fetches cleanly without credentials or `X-VB-*` headers.
  - Upload progress events (`xhr.upload`) complete when response headers arrive (`window.VeilBreak.xhrUploadSemantics === "response-coupled"`). Keep endpoints that need streaming upload progress bars outside `protectedPaths` and `protectedRules`.
  - Under strict Trusted Types CSP without a `defaultPolicy`, XHR HTML and XML responses parse locally through a temporary `blob:` URL (no extra network request). Allow `blob:` in `connect-src`, add a `defaultPolicy`, or exempt those routes if needed.

### Deployment notes

- **Direct middleware & multi-worker scaling:** Unlike `protect`, `createVeilBreakMiddleware` does not auto-inject HTML; add `<script src="/__veilbreak/gate.js"></script>` to your templates. Across multiple Node workers, pass an async `store` adapter (`{ get, set, take, delete }`, such as Redis) or enable sticky sessions.
- **`<veil-break>` Web Component:** Dispatches `veilbreak-allowed` and `veilbreak-denied` CustomEvents. Child elements inside `<veil-break>` still appear in the raw HTML before JavaScript runs, so keep confidential data behind protected `/api/*` routes.

Modular subpath imports (with bundled `.d.ts` types): `veilbreak/presets`, `veilbreak/probes`, `veilbreak/middleware`, `veilbreak/browser-sdk`, `veilbreak/rate-limit`, and `veilbreak/nl`.
