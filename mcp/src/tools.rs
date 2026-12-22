//! Static Draft 2020-12 tool catalog (4 read-only `veilbreak_*` tools) & dispatch.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::domain::{
    audit_workspace, build_plan_config, evaluate_signals, inspect_bans_file, EvaluateSignalsInput,
    InspectBansOptions, PlanConfigInput,
};
use crate::fs_jail::WorkspaceJail;
use crate::protocol::{CallToolResult, ToolAnnotations, ToolDefinition, ERR_INVALID_PARAMS};

const SCHEMA_DRAFT: &str = "https://json-schema.org/draft/2020-12/schema";

#[derive(Debug, Clone)]
pub struct ToolContext {
    pub jail: WorkspaceJail,
}

pub fn is_known_tool(name: &str) -> bool {
    matches!(
        name,
        "veilbreak_audit_workspace"
            | "veilbreak_inspect_bans"
            | "veilbreak_plan_config"
            | "veilbreak_evaluate_signals"
    )
}

pub fn list_tools() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "veilbreak_audit_workspace",
            title: "Audit VeilBreak Integration & Anti-Stealth Hygiene",
            description: "Read-only 10-rule static audit (VB001-VB010) inside --root checking mode posture, VEILBREAK_UPSTREAM_SIGN_KEY hygiene, trustProxy CIDRs, ALLOW_PLAYWRIGHT leaks, <script> gate wiring, shared ban-file collisions, and stealth/<veil-break> conflicts.",
            input_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "path": { "type": "string", "default": "." },
                    "max_files": { "type": "integer", "minimum": 1, "maximum": 5000, "default": 2000 },
                    "min_severity": { "type": "string", "enum": ["low", "medium", "high"], "default": "low" }
                }
            }),
            output_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "required": ["ok", "root_rel", "files_scanned", "total_findings", "truncated", "counts", "findings"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "root_rel": { "type": "string" },
                    "files_scanned": { "type": "integer" },
                    "total_findings": { "type": "integer" },
                    "truncated": { "type": "boolean" },
                    "counts": { "type": "object" },
                    "findings": { "type": "array", "items": { "type": "object" } }
                }
            }),
            annotations: ToolAnnotations {
                title: "Audit VeilBreak Integration & Anti-Stealth Hygiene",
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "veilbreak_inspect_bans",
            title: "Inspect VeilBreak v2 Ban Ledger",
            description: "Read-only inspector for VeilBreak v2 bans.json files (O_NOFOLLOW/O_NONBLOCK, <=16 MiB). Masks client IPs by default, checks 0600 permissions, detects private/CGNAT trustProxy misconfigs, and checks IP/subnet ban status.",
            input_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "additionalProperties": false,
                "required": ["path"],
                "properties": {
                    "path": { "type": "string", "description": "Workspace-relative bans.json path (or startup-pinned --allow-ban-file)." },
                    "filter_ip": { "type": "string", "description": "Optional IPv4/IPv6 to check IP ban, strikes, and /24 or /48 subnet quarantine." },
                    "include_raw_ips": { "type": "boolean", "default": false, "description": "Opt-in to include unmasked client IPs (masked by default)." },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 25 },
                    "now_ms": { "type": "integer", "minimum": 0 }
                }
            }),
            output_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "required": ["ok", "file", "bytes", "ips_masked", "active_ip_bans", "active_subnet_bans", "top_ip_bans", "top_subnet_bans", "warnings"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "file": { "type": "string" },
                    "schema_version": { "type": ["integer", "null"] },
                    "saved_at_ms": { "type": ["integer", "null"] },
                    "bytes": { "type": "integer" },
                    "mode_octal": { "type": ["string", "null"] },
                    "perms_ok_0600": { "type": ["boolean", "null"] },
                    "ips_masked": { "type": "boolean" },
                    "active_ip_bans": { "type": "integer" },
                    "expired_ip_bans": { "type": "integer" },
                    "active_subnet_bans": { "type": "integer" },
                    "expired_subnet_bans": { "type": "integer" },
                    "tracked_ip_states": { "type": "integer" },
                    "tracked_subnet_offenders": { "type": "integer" },
                    "malformed_entries": { "type": "integer" },
                    "tier_histogram": { "type": "array", "items": { "type": "object" } },
                    "top_ip_bans": { "type": "array", "items": { "type": "object" } },
                    "top_subnet_bans": { "type": "array", "items": { "type": "object" } },
                    "ip_lookup": { "type": ["object", "null"] },
                    "warnings": { "type": "array", "items": { "type": "string" } }
                }
            }),
            annotations: ToolAnnotations {
                title: "Inspect VeilBreak v2 Ban Ledger",
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "veilbreak_plan_config",
            title: "Plan VeilBreak Preset & Deployment Snippets",
            description: "Deterministically resolve VeilBreak SECURITY_PRESETS and HARDNESS_PROFILES and emit strictly escaped CLI, Express middleware, HTML gate tag, and optional VB_VERIFIED_V1 handoff snippets (env-only secrets, never argv).",
            input_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "mode": { "type": "string", "enum": ["off", "monitor", "observe", "balanced", "strict", "paranoid"], "default": "strict" },
                    "hardness": { "type": "string", "enum": ["none", "relaxed", "standard", "strict", "hardened", "fortress"], "default": "hardened" },
                    "target": { "type": "string", "default": "http://127.0.0.1:3000" },
                    "host": { "type": "string", "default": "127.0.0.1" },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "default": 8080 },
                    "base_path": { "type": "string", "default": "/__veilbreak" },
                    "paths": { "type": "array", "maxItems": 64, "items": { "type": "string" } },
                    "trust_proxy": { "type": "array", "maxItems": 32, "items": { "type": "string" } },
                    "ban_file": { "type": "string" },
                    "pow_bits": { "type": "integer", "minimum": 0, "maximum": 22 },
                    "allow_devtools": { "type": "boolean" },
                    "anti_cdp": { "type": "boolean" },
                    "stealth": { "type": "boolean", "default": true },
                    "upstream_handoff": { "type": "boolean", "default": false }
                }
            }),
            output_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "required": ["ok", "preset", "cli_command", "express_snippet", "html_snippet", "warnings"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "preset": { "type": "object" },
                    "hardness": { "type": ["object", "null"] },
                    "cli_command": { "type": "string" },
                    "express_snippet": { "type": "string" },
                    "html_snippet": { "type": "string" },
                    "handoff_snippet": { "type": ["string", "null"] },
                    "warnings": { "type": "array", "items": { "type": "string" } }
                }
            }),
            annotations: ToolAnnotations {
                title: "Plan VeilBreak Preset & Deployment Snippets",
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
        ToolDefinition {
            name: "veilbreak_evaluate_signals",
            title: "Evaluate VeilBreak 21-Bit Signals & Coherence",
            description: "Offline deterministic evaluator for VeilBreak's 21-bit DEFINED_FLAG_MASK (0x1fffff), named signals, and header/OS/Client-Hints/Fetch-Metadata/WebGL coherence rules with Brave, Safari, and iOS WKWebView false-positive guidance.",
            input_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "mode": { "type": "string", "enum": ["off", "monitor", "observe", "balanced", "strict", "paranoid"], "default": "strict" },
                    "flags": { "type": "integer", "minimum": 0, "default": 0 },
                    "signals": {
                        "type": "array",
                        "maxItems": 32,
                        "description": "Named VeilBreak FLAG or behavioral signal identifiers",
                        "items": {
                            "type": "string",
                            "enum": [
                                "CANVAS2D_SYNTHETIC_NOISE",
                                "WEBGL_CLEAR_SYNTHETIC_NOISE",
                                "SILENT_AUDIO_SYNTHETIC_NOISE",
                                "DOMRECT_SUBPIXEL_POISONING",
                                "OS_CORE_FONT_LIE",
                                "WEBGL_HARDWARE_COHERENCE_LIE",
                                "WEBDRIVER_FLAG",
                                "CDP_RUNTIME_ENABLE",
                                "AUTOMATION_GLOBAL_ARTIFACT",
                                "WEBDRIVER_GETTER_SPOOFED",
                                "NATIVE_FUNCTION_TAMPERED",
                                "WORKER_REALM_CONTRADICTION",
                                "VIEWPORT_GEOMETRY_IMPOSSIBILITY",
                                "ENGINE_COHERENCE_LIE",
                                "SYNTHETIC_INTERACTION",
                                "HEADLESS_SOFTWARE_WEBGL",
                                "ENGINE_IDENTITY_CONTRADICTION",
                                "UA_DATA_LIE",
                                "MEDIA_GEOMETRY_CONTRADICTION",
                                "RUNTIME_INJECTION_LEAK",
                                "HARDWARE_SPEC_LIE",
                                "CANVAS2D_NON_DETERMINISTIC",
                                "UNTRUSTED_SYNTHETIC_CLICK",
                                "TELEPORT_CLICK_PHYSICS",
                                "LINEAR_ROBOTIC_TRAJECTORY"
                            ]
                        }
                    },
                    "anti_cdp": { "type": "boolean" },
                    "allow_devtools": { "type": "boolean" },
                    "block_software_webgl": { "type": "boolean", "default": false },
                    "user_agent": { "type": "string" },
                    "sec_ch_ua": { "type": "string" },
                    "sec_ch_ua_platform": { "type": "string" },
                    "platform": { "type": "string" },
                    "webgl_renderer": { "type": "string" },
                    "sec_fetch_site": { "type": "string" },
                    "sec_fetch_mode": { "type": "string" }
                }
            }),
            output_schema: json!({
                "$schema": SCHEMA_DRAFT,
                "type": "object",
                "required": ["ok", "blocked", "mode", "score", "min_flag_score", "flags", "invalid_flag_bits", "cdp_active", "hard_fail", "reasons", "breakdown", "fp_notes"],
                "properties": {
                    "ok": { "type": "boolean" },
                    "blocked": { "type": "boolean" },
                    "mode": { "type": "string" },
                    "score": { "type": "integer" },
                    "min_flag_score": { "type": "integer" },
                    "threshold": { "type": ["integer", "null"] },
                    "flags": { "type": "integer" },
                    "invalid_flag_bits": { "type": "integer" },
                    "cdp_active": { "type": "boolean" },
                    "hard_fail": { "type": "boolean" },
                    "reasons": { "type": "array", "items": { "type": "string" } },
                    "breakdown": { "type": "array", "items": { "type": "object" } },
                    "fp_notes": { "type": "array", "items": { "type": "string" } }
                }
            }),
            annotations: ToolAnnotations {
                title: "Evaluate VeilBreak 21-Bit Signals & Coherence",
                read_only_hint: true,
                destructive_hint: false,
                idempotent_hint: true,
                open_world_hint: false,
            },
        },
    ]
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditArgs {
    #[serde(default = "default_dot")]
    path: String,
    #[serde(default = "default_max_files")]
    max_files: usize,
    #[serde(default = "default_low")]
    min_severity: String,
}

fn default_dot() -> String {
    ".".into()
}
fn default_max_files() -> usize {
    2000
}
fn default_low() -> String {
    "low".into()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InspectBansArgs {
    path: String,
    #[serde(default)]
    filter_ip: Option<String>,
    #[serde(default)]
    include_raw_ips: bool,
    #[serde(default = "default_ban_limit")]
    limit: usize,
    #[serde(default)]
    now_ms: Option<u64>,
}

fn default_ban_limit() -> usize {
    25
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanArgs {
    #[serde(default = "default_strict")]
    mode: String,
    #[serde(default = "default_hardened")]
    hardness: String,
    #[serde(default = "default_target")]
    target: String,
    #[serde(default = "default_host")]
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default = "default_base_path")]
    base_path: String,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    trust_proxy: Vec<String>,
    #[serde(default)]
    ban_file: Option<String>,
    #[serde(default)]
    pow_bits: Option<u8>,
    #[serde(default)]
    allow_devtools: Option<bool>,
    #[serde(default)]
    anti_cdp: Option<bool>,
    #[serde(default = "default_true")]
    stealth: bool,
    #[serde(default)]
    upstream_handoff: bool,
}

fn default_strict() -> String {
    "strict".into()
}
fn default_hardened() -> String {
    "hardened".into()
}
fn default_target() -> String {
    "http://127.0.0.1:3000".into()
}
fn default_host() -> String {
    "127.0.0.1".into()
}
fn default_port() -> u16 {
    8080
}
fn default_base_path() -> String {
    "/__veilbreak".into()
}
fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvalArgs {
    #[serde(default = "default_strict")]
    mode: String,
    #[serde(default)]
    flags: u32,
    #[serde(default)]
    signals: Vec<String>,
    #[serde(default)]
    anti_cdp: Option<bool>,
    #[serde(default)]
    allow_devtools: Option<bool>,
    #[serde(default)]
    block_software_webgl: bool,
    #[serde(default)]
    user_agent: Option<String>,
    #[serde(default)]
    sec_ch_ua: Option<String>,
    #[serde(default)]
    sec_ch_ua_platform: Option<String>,
    #[serde(default)]
    platform: Option<String>,
    #[serde(default)]
    webgl_renderer: Option<String>,
    #[serde(default)]
    sec_fetch_site: Option<String>,
    #[serde(default)]
    sec_fetch_mode: Option<String>,
}

pub fn dispatch_tool(
    ctx: &ToolContext,
    name: &str,
    arguments: Value,
    cancel: &Arc<AtomicBool>,
) -> Result<CallToolResult, (i64, String)> {
    match name {
        "veilbreak_audit_workspace" => {
            let args: AuditArgs = match serde_json::from_value(arguments) {
                Ok(a) => a,
                Err(_) => {
                    return Ok(CallToolResult::tool_error(
                        "INVALID_PARAMS",
                        "Invalid veilbreak_audit_workspace parameters (expected optional path, max_files, min_severity).",
                        None,
                    ));
                }
            };
            let (canon, rel) = match ctx.jail.resolve_existing(&args.path) {
                Ok(v) => v,
                Err(e) => return Ok(CallToolResult::tool_error(e.code(), e.message(), None)),
            };
            match audit_workspace(
                &ctx.jail,
                &canon,
                &rel,
                args.max_files,
                &args.min_severity,
                cancel,
            ) {
                Ok(out) => serialize_ok(out),
                Err(e) => Ok(CallToolResult::tool_error(
                    classify_domain_error(&e, cancel),
                    e,
                    None,
                )),
            }
        }
        "veilbreak_inspect_bans" => {
            let args: InspectBansArgs = match serde_json::from_value(arguments) {
                Ok(a) => a,
                Err(_) => {
                    return Ok(CallToolResult::tool_error(
                        "INVALID_PARAMS",
                        "Invalid veilbreak_inspect_bans parameters (expected path, optional filter_ip, include_raw_ips, limit, now_ms).",
                        None,
                    ));
                }
            };
            let (canon, rel) = match ctx.jail.resolve_ban_file(&args.path) {
                Ok(v) => v,
                Err(e) => {
                    return Ok(CallToolResult::tool_error(
                        e.code(),
                        e.message(),
                        Some("Pass a workspace-relative bans.json path or launch with `--allow-ban-file <ABSOLUTE_PATH>`."),
                    ));
                }
            };
            match inspect_bans_file(
                &ctx.jail,
                &canon,
                InspectBansOptions {
                    display_label: &rel,
                    filter_ip: args.filter_ip.as_deref(),
                    include_raw_ips: args.include_raw_ips,
                    limit: args.limit,
                    now_ms: args.now_ms,
                },
                cancel,
            ) {
                Ok(out) => serialize_ok(out),
                Err(e) => Ok(CallToolResult::tool_error(
                    classify_domain_error(&e, cancel),
                    e,
                    None,
                )),
            }
        }
        "veilbreak_plan_config" => {
            let args: PlanArgs = match serde_json::from_value(arguments) {
                Ok(a) => a,
                Err(_) => {
                    return Ok(CallToolResult::tool_error(
                        "INVALID_PARAMS",
                        "Invalid veilbreak_plan_config parameters.",
                        None,
                    ));
                }
            };
            match build_plan_config(PlanConfigInput {
                mode: args.mode,
                hardness: args.hardness,
                target: args.target,
                host: args.host,
                port: args.port,
                base_path: args.base_path,
                paths: args.paths,
                trust_proxy: args.trust_proxy,
                ban_file: args.ban_file,
                pow_bits: args.pow_bits,
                allow_devtools: args.allow_devtools,
                anti_cdp: args.anti_cdp,
                stealth: args.stealth,
                upstream_handoff: args.upstream_handoff,
            }) {
                Ok(out) => serialize_ok(out),
                Err(e) => Ok(CallToolResult::tool_error("INVALID_PARAMS", e, None)),
            }
        }
        "veilbreak_evaluate_signals" => {
            let args: EvalArgs = match serde_json::from_value(arguments) {
                Ok(a) => a,
                Err(_) => {
                    return Ok(CallToolResult::tool_error(
                        "INVALID_PARAMS",
                        "Invalid veilbreak_evaluate_signals parameters.",
                        None,
                    ));
                }
            };
            match evaluate_signals(EvaluateSignalsInput {
                mode: args.mode,
                flags: args.flags,
                signals: args.signals,
                anti_cdp: args.anti_cdp,
                allow_devtools: args.allow_devtools,
                block_software_webgl: args.block_software_webgl,
                user_agent: args.user_agent,
                sec_ch_ua: args.sec_ch_ua,
                sec_ch_ua_platform: args.sec_ch_ua_platform,
                platform: args.platform,
                webgl_renderer: args.webgl_renderer,
                sec_fetch_site: args.sec_fetch_site,
                sec_fetch_mode: args.sec_fetch_mode,
            }) {
                Ok(out) => serialize_ok(out),
                Err(e) => Ok(CallToolResult::tool_error("INVALID_PARAMS", e, None)),
            }
        }
        _ => Err((ERR_INVALID_PARAMS, "unknown tool name".into())),
    }
}

fn classify_domain_error(msg: &str, cancel: &AtomicBool) -> &'static str {
    if cancel.load(Ordering::Acquire) || msg.contains("cancelled") {
        "CANCELLED"
    } else if msg.contains("safety cap") || msg.contains("exceeds") {
        "LIMIT_EXCEEDED"
    } else {
        "INVALID_PARAMS"
    }
}

fn serialize_ok<T: serde::Serialize>(val: T) -> Result<CallToolResult, (i64, String)> {
    match serde_json::to_value(val) {
        Ok(v) => match CallToolResult::success(v) {
            Ok(ok) => Ok(ok),
            Err(e) => Ok(CallToolResult::tool_error("LIMIT_EXCEEDED", e, None)),
        },
        Err(_) => Ok(CallToolResult::tool_error(
            "INTERNAL",
            "failed to encode tool response",
            None,
        )),
    }
}
