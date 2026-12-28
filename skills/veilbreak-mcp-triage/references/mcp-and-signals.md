# VeilBreak MCP Parameters & 21-Bit Signal Triage Reference

## MCP Tool Inputs

- **`veilbreak_audit_workspace`**: Optional `path` (confined inside `--root`), `max_files`, and `min_severity`.
- **`veilbreak_inspect_bans`**: `path` (inside `--root` or explicitly allowlisted via `--allow-ban-file <ABS_PATH>`), plus optional `filter_ip`, `include_raw_ips` (default `false`), `limit`, and `now_ms`.
- **`veilbreak_plan_config`**: Strict schema (`additionalProperties: false`) accepting `mode`, `hardness`, `target`, `host`, `port`, `base_path`, `paths`, `trust_proxy`, `ban_file`, `pow_bits`, `allow_devtools`, `anti_cdp`, `stealth`, and `upstream_handoff`.
- **`veilbreak_evaluate_signals`**: Evaluates 21 defined flag bits (`0..20`, bounded by `DEFINED_FLAG_MASK = 0x1fffff`) across 20 cross-engine browser checks against mode thresholds (`>= 2` for `strict`/`paranoid`, `>= 4` for `balanced`, non-blocking for `monitor`).

## False-Positive Triage Workflow

1. **Check the active mode**: If real visitors on Firefox `privacy.resistFingerprinting`, Brave Shields, Safari Lockdown, or social in-app webviews hit blocks under `strict` (threshold `2`), switch public routes to `balanced` (threshold `4`) or stage under `monitor` first.
2. **Inspect active lockouts**: Run `veilbreak_inspect_bans` to verify whether a shared NAT or reverse-proxy IP triggered `/24` escalation — a missing or overly narrow `--trust-proxy` allowlist is the most common cause of proxy-IP self-bans.
3. **Verify header & CDP rules**: If developers intentionally browse with DevTools open on staging, pass `--allow-devtools` (or `--mode "balanced"`) in staging while keeping production `--stealth --no-debug-headers --no-playground`.
4. **Re-run deterministic checks**: Confirm posture changes with `veilbreak_audit_workspace` and `npm test` from a source checkout.
