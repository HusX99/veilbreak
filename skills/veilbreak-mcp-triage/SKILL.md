---
name: veilbreak-mcp-triage
description: >-
  Operator playbook for VeilBreak's read-only Rust stdio MCP server
  (veilbreak-mcp), 20 cross-engine browser invariant triage, false-positive
  investigation, and persistent ban inspection. Use when building or connecting
  veilbreak-mcp in an IDE, auditing workspace configs, inspecting ban files, or
  evaluating browser signal flags offline.
compatibility: Requires Rust toolchain to build mcp/Cargo.toml from a source checkout (excluded from the zero-dependency npm tarball).
license: Apache-2.0
---

# VeilBreak Read-Only MCP Server & Signal Triage

Build and connect VeilBreak's standalone `#![forbid(unsafe_code)]`, Apache-2.0 Rust stdio MCP server (`2025-11-25` stateful + `2026-07-28` `server/discover` and `_meta` stateless parity) for workspace audits, ban inspection, config planning, and offline signal triage.

## Build & Connect (`veilbreak-mcp`)

```bash
# Build from a VeilBreak source checkout (produces mcp/target/release/veilbreak-mcp)
cargo build --locked --release --manifest-path "mcp/Cargo.toml"
```

```json
{
  "mcpServers": {
    "veilbreak": {
      "command": "/path/to/veilbreak/mcp/target/release/veilbreak-mcp",
      "args": ["--root", "/absolute/path/to/project"]
    }
  }
}
```

Pass `"--allow-ban-file", "/var/lib/veilbreak/veilbreak-bans.json"` only when inspecting a persistent ban file stored outside `--root`.

## Strictly Read-Only MCP Tools

| Tool | Purpose |
| :--- | :--- |
| `veilbreak_audit_workspace` | Audit workspace code and configs for missing `--trust-proxy`, debug leaks, or unsafe defaults |
| `veilbreak_inspect_bans` | Inspect active IP and `/24` / `/48` lockouts in a persistent `0600` ban file |
| `veilbreak_plan_config` | Generate safe VeilBreak CLI/middleware configuration recommendations |
| `veilbreak_evaluate_signals` | Score 20 cross-engine browser checks across 21 defined flag bits (`0x1fffff`) offline against `balanced` / `strict` / `paranoid` thresholds |

## MCP vs CLI Boundary

- **Canonical `--root` jail & masked IPs**: Every file argument must resolve strictly inside `--root` (symlinks and `..` traversal are rejected), and `veilbreak_inspect_bans` masks raw client IPs by default (`include_raw_ips: false`).
- **Zero secrets in MCP arguments**: Never pass `VEILBREAK_UPSTREAM_SIGN_KEY` or raw HMAC keys to MCP tools.
- **Keep daemons in CLI**: Run `veilbreak protect` and `veilbreak demo` in CLI/systemd workflows, never through MCP.

See [references/mcp-and-signals.md](references/mcp-and-signals.md) for 21-bit `DEFINED_FLAG_MASK` (`0x1fffff`) triage and false-positive diagnosis steps.
