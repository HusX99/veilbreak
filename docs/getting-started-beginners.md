# VeilBreak — Natural-Language Beginner's Guide

[← Back to README](../README.md) · [15 Invariants & Threat Model](./invariants-and-threat-model.md)

You do not need to memorize flags to protect an app with VeilBreak. Describe what you want in plain English using `explain` (safe preview, zero side effects) or `ask` (run immediately).

---

## Everyday Natural-Language Recipes

From a cloned `veilbreak` directory (zero npm dependencies, Node.js >= 20):

```bash
# 1. Preview safely first (dry-run — prints the exact command and why)
node bin/veilbreak.js explain "block stealth browsers on http://localhost:3000 on port 8080"

# 2. Protect your app in strict mode (maximum protection across Chromium & Gecko)
node bin/veilbreak.js ask "block stealth browsers on http://localhost:3000 on port 8080"

# 3. Protect behind Nginx / Caddy / ALB (enables IPv4/IPv6 CIDR --trust-proxy)
node bin/veilbreak.js ask "block stealth browsers on http://localhost:3000 on port 8080 behind nginx"

# 4. Balanced mode (allows single-signal Canvas farbling while still enforcing IP/UA/PoW tickets)
node bin/veilbreak.js ask "protect http://localhost:3000 on port 8080 in balanced mode"

# 5. Monitor & score traffic without blocking anyone (recommended initial rollout)
node bin/veilbreak.js ask "watch for anti-detect browsers without blocking on http://localhost:3000"

# 6. Print ready-to-paste HTML, <veil-break> Web Component, and Express snippets
node bin/veilbreak.js ask "give me html and web component snippet"

# 7. Launch the interactive 15-invariant diagnostic playground
node bin/veilbreak.js ask "show me a demo"
```

The reverse-proxy shield automatically injects `/__veilbreak/gate.js` into HTML responses (including gzip/deflate/brotli upstream HTML) and transparently instruments both `window.fetch()` and async `XMLHttpRequest` (Axios, jQuery, HTMX, Angular HttpClient).

---

## Testing Live in Your Own Browsers

1. Start the interactive diagnostic playground:
   ```bash
   node bin/veilbreak.js demo --port 8089 --mode strict
   ```
   *(If you want to keep browser DevTools open while testing, pass `--no-anti-cdp`.)*
2. Open `http://127.0.0.1:8089/__veilbreak/playground` in **unmodified Google Chrome** or **Mozilla Firefox** (with DevTools closed) — all 15 invariants report `CLEAN` (`score = 0`), `<veil-break>` mounts cleanly, and clicking **Verify Protected Action** returns `HTTP 200`.
3. Try `curl http://127.0.0.1:8089/api/protected` or open the playground from any automated/stealth browser (Playwright, Puppeteer-Stealth, Patchright, Rebrowser, CloakBrowser, Camoufox, SeleniumBase UC, or Nodriver) to see the specific invariants and `403` enforcement trigger in real time.

---

## Reproducing the Multi-Browser Live Benchmark

> **Linux startup prerequisite:** On Linux, the benchmark runner requires a **writable delegated cgroup v2 hierarchy** (Linux >= 5.14 with writable `cgroup.procs` and `cgroup.kill`) and aborts during startup before launching the benchmark server if delegation is unavailable. On systemd-based Linux systems whose login shell is not already inside a delegated scope, launch the runner inside a delegated user scope:
> ```bash
> systemd-run --user --scope -p Delegate=yes node benchmarks/run_live_benchmark.js --out benchmarks/local-results.json
> ```

When your shell already has writable cgroup v2 delegation (or on Windows):

```bash
node benchmarks/run_live_benchmark.js --out benchmarks/local-results.json
```

The runner is supported on **Linux and Windows** (where kernel-level process-tree containment is available via delegated Linux cgroup v2 or creation-time Windows Job Objects; unsupported platforms such as macOS fail fast before starting the benchmark server, and on Linux without a writable delegated cgroup v2 hierarchy startup aborts immediately before the server starts and no report is written). Native **Windows** runs the HTTP cases and supported headless browser benchmark cases (marking `xvfb-run`/`xdotool`-dependent desktop controls and headed X11 cases as `SKIPPED_MISSING_TOOL`), while **Linux** (with `xvfb-run`, `xauth`, and `xdotool`) is required for the full clean desktop control and headed integration matrix. On **Windows**, all browser cases require **Windows PowerShell (`powershell.exe`)** to be available to the runner for Job Object setup; if Node cannot resolve `powershell.exe`, every attempted browser case returns `ERROR` even when the integration and browser are installed (distinct from `SKIPPED_MISSING_TOOL` for a missing browser integration), while HTTP cases can still complete and produce a report. It starts `benchmarks/bench_server.js`, discovers `google-chrome`/`chromium`/`firefox` from `PATH` (or via `VB_CHROME_BIN` / `VB_FIREFOX_BIN`), requires `xvfb-run`, `xauth`, and `xdotool` for clean desktop control runs (Chrome/Firefox), and requires `xvfb-run` and `xauth` only (no `xdotool`) for headed Node.js automation integrations (HTTP cases still run when `xvfb-run` or `xdotool` is missing, while missing `xauth` causes `xvfb-run` to fail with `ERROR`), runs supported Node.js automation integrations installed in your environment (Playwright, `playwright-extra` stealth, Puppeteer Stealth, CloakBrowser, Camoufox JS, Patchright, and Rebrowser-Playwright — omitting unsupported Python frameworks such as SeleniumBase UC and Nodriver from its output), marks supported integrations whose required tools or packages are missing as `SKIPPED_MISSING_TOOL` (never fabricating blocks), and writes machine-readable results to the path passed to `--out` (refusing to overwrite the archived `benchmarks/results.json` baseline). Separate from the base runner's Node.js >= 20 requirement, the CloakBrowser 0.7.3 JavaScript wrapper requires Node.js 20.19.x or later in the 20.x series, or Node.js 22.12 or later (neither license setup nor a cached binary satisfies that Node.js version requirement). Because the runner launches CloakBrowser through its Playwright entrypoint, you must also install a compatible `playwright-core` package alongside `cloakbrowser` in a location CloakBrowser can resolve (neither license setup nor a cached browser binary supplies `playwright-core`). In addition, CloakBrowser 0.7 cannot complete its interactive first-run license prompt inside the noninteractive benchmark child process, and licensing alone does not pre-download the browser binary; set `CLOAKBROWSER_LICENSE_KEY` or run `npx cloakbrowser login`, and if you do not already have the binary cached run `npx cloakbrowser install` beforehand so the download does not run inside the 55-second benchmark case timeout. Similarly, the recommended `camoufox-js` 0.13.0 wrapper declares **Node.js >= 22** (separate from the base runner's Node.js >= 20 requirement), and installing `camoufox-js` alone does not pre-download the Camoufox browser binary; run `npx camoufox-js fetch` beforehand to prefetch the browser binary outside the 55-second timed benchmark case (without a cached binary, launch may attempt to download it during the timed case, succeeding if the download finishes in time or reporting `ERROR` if it exceeds the 55-second timeout rather than `SKIPPED_MISSING_TOOL`).
