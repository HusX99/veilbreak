# Beginner's Guide

[Back to README](../README.md) | [Browser Checks & Threat Model](./invariants-and-threat-model.md) | [Packaging Guide](./PACKAGING.md)

You do not need to memorize flags to protect an app with VeilBreak. Describe what you want in plain English using `explain` (safe preview) or `ask` (run immediately).

## 1. Plain-English CLI recipes

From a cloned `veilbreak` folder (zero dependencies, Node.js 20+):

```bash
# 1. Preview safely without starting anything
node bin/veilbreak.js explain "block stealth browsers on http://localhost:3000 on port 8080"

# 2. Protect your app in strict mode
node bin/veilbreak.js ask "block stealth browsers on http://localhost:3000 on port 8080"

# 3. Protect behind Nginx, Caddy, or a cloud load balancer
node bin/veilbreak.js ask "block stealth browsers on http://localhost:3000 on port 8080 behind nginx"

# 4. Balanced mode (best default for public consumer sites)
node bin/veilbreak.js ask "protect http://localhost:3000 on port 8080 in balanced mode"

# 5. Watch and score traffic without blocking (safe first rollout)
node bin/veilbreak.js ask "watch for anti-detect browsers without blocking on http://localhost:3000"

# 6. Print ready-to-paste HTML, <veil-break> Web Component, and Express snippets
node bin/veilbreak.js ask "give me html and web component snippet"

# 7. Launch the local interactive playground
node bin/veilbreak.js ask "show me a demo"
```

When run as a reverse proxy (`protect`), VeilBreak injects `/__veilbreak/gate.js` into HTML responses (including compressed HTML) and wraps `window.fetch()` and async `XMLHttpRequest` (Axios, jQuery, HTMX, Angular HttpClient) automatically.

## 2. Try the interactive playground

1. Start the demo server:
   ```bash
   node bin/veilbreak.js demo --port 8089 --mode strict
   ```
   *(Pass `--no-anti-cdp` if you want to keep DevTools open while testing.)*
2. Open `http://127.0.0.1:8089/__veilbreak/playground` in regular Chrome or Firefox (with DevTools closed). All 15 checks should show `CLEAN` (`score = 0`), `<veil-break>` mounts cleanly, and **Verify Protected Action** returns `200 OK`.
3. Try `curl http://127.0.0.1:8089/api/secret` or open the same URL from Playwright, Puppeteer, CloakBrowser, or Camoufox to see the triggered checks and `403` response in real time.

## 3. Safe production rollout checklist

1. **Start in `monitor` mode:** Check `onDetect` logs before switching to `balanced` (best default for public sites) or `strict`.
2. **Disable dev diagnostics in production:** Set `enablePlayground: false` and `exposeDebugHeaders: false` (or pass CLI `--no-playground --no-debug-headers`).
3. **Configure `--trust-proxy` behind Nginx/Caddy/Cloudflare:** Pass your proxy IP or IP range (CIDR) so client IPs and ban lists apply to real visitors rather than your proxy.
4. **Persist bans to disk:** Pass `--ban-file` (or `trialRateLimit: { persistPath }` in middleware) inside a writable service directory so lockouts survive restarts.
5. **Pair with ProxySnare and server-side auth:** Use [ProxySnare](https://github.com/HusX99/proxysnare) for API replay defense and keep sensitive rules behind server-side authorization.

## 4. Running tests and reproducing the live benchmark (advanced)

### Unit and integration tests

```bash
npm test
```

### Reproducing the multi-browser benchmark (`benchmarks/run_live_benchmark.js`)

Run from a repository checkout (`benchmarks/` is not included in the npm package tarball). To make sure spawned browser processes are always cleaned up cleanly, the runner uses OS process-tree isolation:

- **Supported platforms:** Linux (kernel `>= 5.14` with delegated cgroup v2 `cgroup.procs` and `cgroup.kill`) and Windows (Job Object containment via `powershell.exe`). macOS is not supported by the live benchmark runner.
- **Linux preflight check:** Verify cgroup v2 delegation before running, or wrap with `systemd-run`:
  ```bash
  # Check if your current shell already has writable cgroup v2 delegation
  node -e 'require("./benchmarks/run_live_benchmark.js").assertLinuxContainmentReady()'

  # Run inside a delegated systemd user scope if needed
  systemd-run --user --scope -p Delegate=yes \
    node benchmarks/run_live_benchmark.js --out benchmarks/local-results.json
  ```
- **When already inside a delegated scope (or on Windows):**
  ```bash
  node benchmarks/run_live_benchmark.js --out benchmarks/local-results.json
  ```
- **Optional browser tools:**
  - Desktop control runs on Linux need `google-chrome`/`firefox` (or `VB_CHROME_BIN`/`VB_FIREFOX_BIN`), `xvfb-run`, `xauth`, and `xdotool`. Headed Node.js cases need `xvfb-run` and `xauth`.
  - Missing third-party automation packages are reported as `SKIPPED_MISSING_TOOL` (never faked as `403`).
  - If testing `cloakbrowser`, use Node `20.19+` or `22.12+`, install `playwright-core`, configure `CLOAKBROWSER_LICENSE_KEY` (or run `npx cloakbrowser login`), and pre-download the browser via `npx cloakbrowser install`.
  - If testing `camoufox-js`, use Node `22+` and pre-download the browser via `npx camoufox-js fetch`.
  - The runner writes to `--out` and refuses to overwrite the archived `benchmarks/results.json`.
