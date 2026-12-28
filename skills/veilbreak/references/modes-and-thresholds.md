# VeilBreak Modes, Thresholds & Hardness Reference

## Mode Presets

| Mode | Block Threshold | Real-Browser & DevTools Posture |
| :--- | :--- | :--- |
| `monitor` / `observe` | Never blocks (`Infinity`) | Telemetry scoring only; ideal first step in staging |
| `balanced` | `score >= 4` | Safe for Chrome, Firefox (including `privacy.resistFingerprinting`), Safari, Brave Shields, mobile, and iOS/Android social in-app browsers |
| `strict` *(default)* | `score >= 2` | Enforces active debugger / CDP detection and tighter cross-engine consistency |
| `paranoid` | `score >= 2` | Highest enforcement for high-risk endpoints |
| `off` | Disabled | Pass-through (diagnostics only) |

## Hardness Presets (`--hardness`)

`--hardness` configures VeilBreak's trial rate-limiter and progressive IP/subnet ban escalation (`429` lockouts with owner-only `0600` persistence when `--ban-file` is set):

| Preset | Lockout Schedule | `/24` & `/48` Subnet Ban | Adaptive PoW Range | Best For |
| :--- | :--- | :--- | :--- | :--- |
| `relaxed` | `30s -> 2m -> 10m` | Off | `12..16` bits | Staging, internal apps, corporate VDI |
| `standard` | `2m -> 15m -> 1h -> 6h` | Off | `14..18` bits | General SaaS with broad hardware mix |
| `strict` | `10m -> 1h -> 6h -> 24h` | At `4` distinct IPs | `15..20` bits | Authenticated APIs, paid portals |
| `hardened` | `15m -> 2h -> 24h -> 7d` | At `3` distinct IPs | `16..20` bits | Recommended public production posture |
| `fortress` | `1h -> 24h -> 7d -> 30d` | At `2` distinct IPs + tarpit | `18..22` bits *(rate-limit profile)* | Active scraping siege |

`--pow-bits` sets the baseline `ticketPowBits` (`0..22`). Inside `createVeilBreakMiddleware`, adaptive PoW escalation is hard-capped at `20` bits (`Math.min(20, Math.max(ticketPowBits, 18))`) even when the underlying `rate-limit.js` `fortress` profile defines `18..22`.

## Honest Security Boundary

VeilBreak verifies browser `fetch()` and async XHR traffic against automated, headless, and patched stealth browsers. It does not stop manual edits inside an intercepting proxy or high-volume unique-request floods — pair with ProxySnare (`proxysnare/unified`) plus server-side auth and rate limiting.
