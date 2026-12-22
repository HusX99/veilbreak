//! Pure-Rust VeilBreak domain logic (`#![forbid(unsafe_code)]`):
//! - Exact `SECURITY_PRESETS` + `HARDNESS_PROFILES` + snippet/command planner
//! - 10-rule workspace integration & anti-stealth hygiene auditor (`VB001`–`VB010`)
//! - PII-safe `bans.json` (`v: 2`) ledger inspector (`O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC`, `<= 16 MiB`)
//! - Exact 21-bit `DEFINED_FLAG_MASK = 0x1fffff` + OS/header/Client-Hints/GPU signal evaluator

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use serde_json::Value;

use crate::fs_jail::WorkspaceJail;
use crate::sanitize::{
    escape_html_attr, sanitize_untrusted_text, shell_quote_strict, validate_ban_file_arg,
    validate_base_path, validate_protected_path, validate_target_url,
};

pub const MAX_PERSIST_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_AUDIT_FILE_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_AUDIT_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
pub const MAX_AUDIT_DEPTH: usize = 16;
pub const MAX_AUDIT_DIRS: usize = 4096;
pub const MAX_AUDIT_ENTRIES: usize = 65_536;
const MAX_AUDIT_HIGH_FINDINGS: usize = 500;
const MAX_AUDIT_MED_FINDINGS: usize = 250;
const MAX_AUDIT_LOW_FINDINGS: usize = 250;
const MAX_EVAL_STRING_BYTES: usize = 4096;
pub const MAX_TRACKER_ENTRIES: usize = 64;
pub const MAX_SUBNET_IPS: usize = 4096;
pub const MAX_BAN_ENTRIES_WARN: usize = 20_000;
const MAX_TIER_HISTOGRAM: usize = 64;
const MAX_WARNINGS: usize = 32;

pub const DEFINED_FLAG_MASK: u32 = 0x001f_ffff;

pub const FLAG_REASONS: [(&str, u32); 21] = [
    ("CANVAS2D_SYNTHETIC_NOISE", 2),
    ("WEBGL_CLEAR_SYNTHETIC_NOISE", 2),
    ("SILENT_AUDIO_SYNTHETIC_NOISE", 2),
    ("DOMRECT_SUBPIXEL_POISONING", 2),
    ("OS_CORE_FONT_LIE", 2),
    ("WEBGL_HARDWARE_COHERENCE_LIE", 2),
    ("WEBDRIVER_FLAG", 4),
    ("CDP_RUNTIME_ENABLE", 1),
    ("AUTOMATION_GLOBAL_ARTIFACT", 4),
    ("WEBDRIVER_GETTER_SPOOFED", 4),
    ("NATIVE_FUNCTION_TAMPERED", 4),
    ("WORKER_REALM_CONTRADICTION", 4),
    ("VIEWPORT_GEOMETRY_IMPOSSIBILITY", 2),
    ("ENGINE_COHERENCE_LIE", 2),
    ("SYNTHETIC_INTERACTION", 4),
    ("HEADLESS_SOFTWARE_WEBGL", 3),
    ("ENGINE_IDENTITY_CONTRADICTION", 4),
    ("UA_DATA_LIE", 4),
    ("MEDIA_GEOMETRY_CONTRADICTION", 2),
    ("RUNTIME_INJECTION_LEAK", 4),
    ("HARDWARE_SPEC_LIE", 2),
];

#[derive(Debug, Clone, Serialize)]
pub struct VeilBreakPreset {
    pub mode: &'static str,
    pub threshold: Option<u32>,
    pub ticket_pow_bits: u8,
    pub adaptive_pow_cap: u8,
    pub bind_ip: bool,
    pub require_fetch_metadata: bool,
    pub block_ai_crawlers: bool,
    pub anti_cdp: bool,
    pub allow_devtools: bool,
    pub cdp_runtime_weight: u8,
    pub auto_block_page: bool,
    pub sri: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct VeilBreakHardness {
    pub level: &'static str,
    pub pow_bits: u8,
    pub pow_step_bits: u8,
    pub max_pow_bits: u8,
    pub window_ms: u64,
    pub ban_memory_ms: u64,
    pub ua_lockout_threshold: u32,
    pub ip_hard_threshold: u32,
    pub max_trials_per_window: u32,
    pub subnet_hard_threshold: u32,
    pub lockout_schedule_ms: Vec<u64>,
    pub penalize_banned_hits: bool,
    pub ban_hit_extend_ms: u64,
    pub tarpit_ms: u64,
}

pub fn normalize_mode_strict(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "off" => Ok("off"),
        "monitor" | "observe" => Ok("monitor"),
        "balanced" => Ok("balanced"),
        "strict" => Ok("strict"),
        "paranoid" => Ok("paranoid"),
        _ => Err(
            "invalid mode (expected: off | monitor | observe | balanced | strict | paranoid)"
                .into(),
        ),
    }
}

pub fn resolve_preset(
    raw_mode: &str,
    anti_cdp_override: Option<bool>,
    allow_devtools_override: Option<bool>,
    pow_bits_override: Option<u8>,
) -> Result<VeilBreakPreset, String> {
    let mode = normalize_mode_strict(raw_mode)?;
    let (
        threshold,
        base_pow,
        bind_ip,
        require_fetch_metadata,
        block_ai_crawlers,
        base_anti_cdp,
        base_allow_devtools,
        base_cdp_weight,
        auto_block_page,
        sri,
    ) = match mode {
        "off" => (None, 0, false, false, false, false, true, 0, false, false),
        "monitor" => (None, 0, false, false, true, true, true, 1, false, true),
        "balanced" => (Some(4), 10, false, false, true, true, true, 1, false, true),
        "strict" => (Some(2), 12, true, true, true, true, false, 4, true, true),
        "paranoid" => (Some(2), 14, true, true, true, true, false, 6, true, true),
        _ => unreachable!(),
    };

    let anti_cdp = anti_cdp_override.unwrap_or(base_anti_cdp);
    let allow_devtools = allow_devtools_override.unwrap_or(base_allow_devtools);
    let cdp_runtime_weight = if !anti_cdp || mode == "off" {
        0
    } else if allow_devtools && matches!(mode, "strict" | "paranoid") {
        1
    } else if !allow_devtools && mode == "balanced" {
        4
    } else {
        base_cdp_weight
    };

    let ticket_pow_bits = match pow_bits_override {
        Some(p) if p <= 22 => p,
        Some(_) => return Err("pow_bits must be between 0 and 22".into()),
        None => base_pow,
    };
    let adaptive_pow_cap = ticket_pow_bits.clamp(18, 20);

    Ok(VeilBreakPreset {
        mode,
        threshold,
        ticket_pow_bits,
        adaptive_pow_cap,
        bind_ip,
        require_fetch_metadata,
        block_ai_crawlers,
        anti_cdp,
        allow_devtools,
        cdp_runtime_weight,
        auto_block_page,
        sri,
    })
}

pub fn resolve_hardness_strict(raw: &str) -> Result<Option<VeilBreakHardness>, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "none" => Ok(None),
        "relaxed" => Ok(Some(VeilBreakHardness {
            level: "relaxed",
            pow_bits: 12,
            pow_step_bits: 1,
            max_pow_bits: 16,
            window_ms: 10 * 60_000,
            ban_memory_ms: 60 * 60_000,
            ua_lockout_threshold: 4,
            ip_hard_threshold: 3,
            max_trials_per_window: 16,
            subnet_hard_threshold: 0,
            lockout_schedule_ms: vec![30_000, 120_000, 600_000],
            penalize_banned_hits: false,
            ban_hit_extend_ms: 0,
            tarpit_ms: 0,
        })),
        "standard" => Ok(Some(VeilBreakHardness {
            level: "standard",
            pow_bits: 14,
            pow_step_bits: 2,
            max_pow_bits: 18,
            window_ms: 30 * 60_000,
            ban_memory_ms: 12 * 3_600_000,
            ua_lockout_threshold: 2,
            ip_hard_threshold: 2,
            max_trials_per_window: 10,
            subnet_hard_threshold: 0,
            lockout_schedule_ms: vec![120_000, 900_000, 3_600_000, 21_600_000],
            penalize_banned_hits: false,
            ban_hit_extend_ms: 0,
            tarpit_ms: 0,
        })),
        "strict" => Ok(Some(VeilBreakHardness {
            level: "strict",
            pow_bits: 15,
            pow_step_bits: 2,
            max_pow_bits: 20,
            window_ms: 60 * 60_000,
            ban_memory_ms: 48 * 3_600_000,
            ua_lockout_threshold: 2,
            ip_hard_threshold: 1,
            max_trials_per_window: 6,
            subnet_hard_threshold: 4,
            lockout_schedule_ms: vec![600_000, 3_600_000, 21_600_000, 86_400_000],
            penalize_banned_hits: true,
            ban_hit_extend_ms: 60_000,
            tarpit_ms: 0,
        })),
        "hardened" => Ok(Some(VeilBreakHardness {
            level: "hardened",
            pow_bits: 16,
            pow_step_bits: 2,
            max_pow_bits: 20,
            window_ms: 4 * 3_600_000,
            ban_memory_ms: 7 * 86_400_000,
            ua_lockout_threshold: 1,
            ip_hard_threshold: 1,
            max_trials_per_window: 4,
            subnet_hard_threshold: 3,
            lockout_schedule_ms: vec![900_000, 7_200_000, 86_400_000, 604_800_000],
            penalize_banned_hits: true,
            ban_hit_extend_ms: 120_000,
            tarpit_ms: 0,
        })),
        "fortress" => Ok(Some(VeilBreakHardness {
            level: "fortress",
            pow_bits: 18,
            pow_step_bits: 2,
            max_pow_bits: 22,
            window_ms: 24 * 3_600_000,
            ban_memory_ms: 30 * 86_400_000,
            ua_lockout_threshold: 1,
            ip_hard_threshold: 1,
            max_trials_per_window: 3,
            subnet_hard_threshold: 2,
            lockout_schedule_ms: vec![3_600_000, 86_400_000, 604_800_000, 2_592_000_000],
            penalize_banned_hits: true,
            ban_hit_extend_ms: 300_000,
            tarpit_ms: 650,
        })),
        _ => Err(
            "invalid hardness (expected: none | relaxed | standard | strict | hardened | fortress)"
                .into(),
        ),
    }
}

pub struct PlanConfigInput {
    pub mode: String,
    pub hardness: String,
    pub target: String,
    pub host: String,
    pub port: u16,
    pub base_path: String,
    pub paths: Vec<String>,
    pub trust_proxy: Vec<String>,
    pub ban_file: Option<String>,
    pub pow_bits: Option<u8>,
    pub allow_devtools: Option<bool>,
    pub anti_cdp: Option<bool>,
    pub stealth: bool,
    pub upstream_handoff: bool,
}

#[derive(Debug, Serialize)]
pub struct PlanConfigOutput {
    pub ok: bool,
    pub preset: VeilBreakPreset,
    pub hardness: Option<VeilBreakHardness>,
    pub cli_command: String,
    pub express_snippet: String,
    pub html_snippet: String,
    pub handoff_snippet: Option<String>,
    pub warnings: Vec<String>,
}

fn validate_cidr_or_ip(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s == "*" || s == "0.0.0.0/0" || s == "::/0" {
        return Err(
            "wildcard trust_proxy ('*', '0.0.0.0/0', '::/0') is forbidden; pass explicit IP/CIDR allowlists".into(),
        );
    }
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let ip: IpAddr = ip_part
            .parse()
            .map_err(|_| "invalid IP address in trust_proxy entry".to_string())?;
        let prefix: u8 = prefix_part
            .parse()
            .map_err(|_| "invalid CIDR prefix in trust_proxy entry".to_string())?;
        let max_bits = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix == 0 || prefix > max_bits {
            return Err("invalid CIDR prefix range in trust_proxy entry".into());
        }
        Ok(format!("{ip}/{prefix}"))
    } else {
        let ip: IpAddr = s
            .parse()
            .map_err(|_| "invalid IP address in trust_proxy entry".to_string())?;
        Ok(ip.to_string())
    }
}

pub fn build_plan_config(input: PlanConfigInput) -> Result<PlanConfigOutput, String> {
    if input.port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    let preset = resolve_preset(
        &input.mode,
        input.anti_cdp,
        input.allow_devtools,
        input.pow_bits,
    )?;
    let hardness = resolve_hardness_strict(&input.hardness)?;
    let target = validate_target_url(&input.target)?;
    let base_path = validate_base_path(&input.base_path)?;

    let host_ip: IpAddr = input.host.trim().parse().map_err(|_| {
        "host must be a valid IPv4 or IPv6 bind address (e.g. 127.0.0.1)".to_string()
    })?;
    let host_str = host_ip.to_string();

    let mut clean_paths = Vec::new();
    let raw_paths = if input.paths.is_empty() {
        vec!["/api".to_string()]
    } else {
        input.paths
    };
    if raw_paths.len() > 64 {
        return Err("paths exceeds maximum of 64 entries".into());
    }
    for p in &raw_paths {
        clean_paths.push(validate_protected_path(p)?);
    }

    if input.trust_proxy.len() > 32 {
        return Err("trust_proxy exceeds maximum of 32 entries".into());
    }
    let mut clean_trust = Vec::with_capacity(input.trust_proxy.len());
    for tp in &input.trust_proxy {
        clean_trust.push(validate_cidr_or_ip(tp)?);
    }

    let clean_ban_file = match input.ban_file {
        Some(ref bf) => Some(validate_ban_file_arg(bf)?),
        None => None,
    };

    let mut warnings = Vec::new();
    if host_ip.is_unspecified() {
        warnings.push(
            "Binding to 0.0.0.0 / :: exposes the proxy on all interfaces; prefer 127.0.0.1 behind a reverse proxy.".into(),
        );
    }
    if preset.mode == "off" {
        warnings.push(
            "mode='off' disables all anti-stealth protection; use only in local tests.".into(),
        );
    } else if preset.mode == "monitor" {
        warnings.push("mode='monitor' logs telemetry without blocking; switch to 'balanced' or 'strict' for enforcement.".into());
    }
    if matches!(preset.mode, "strict" | "paranoid") {
        warnings.push(
            "For public consumer sites, mobile roaming, Brave Shields, and iOS/Android social in-app browsers, prefer mode='balanced' to avoid false positives.".into(),
        );
    }
    if preset.mode == "balanced" && input.allow_devtools == Some(false) {
        warnings.push(
            "Setting allow_devtools=false in balanced mode raises CDP_RUNTIME_ENABLE weight to 4, blocking developers with DevTools open; also note `veilbreak protect` CLI defaults balanced mode to allow-devtools (enforce via createVeilBreakMiddleware).".into(),
        );
    }

    let mut cli = String::new();
    if input.upstream_handoff {
        cli.push_str(
            "VEILBREAK_UPSTREAM_SIGN_KEY=\"${VEILBREAK_UPSTREAM_SIGN_KEY:?Set shared >=32-byte handoff secret}\" ",
        );
    }
    cli.push_str("veilbreak protect --target ");
    cli.push_str(&shell_quote_strict(&target).map_err(str::to_string)?);
    cli.push_str(&format!(
        " --host {host_str} --port {} --mode {}",
        input.port, preset.mode
    ));
    if let Some(ref h) = hardness {
        cli.push_str(&format!(" --hardness {}", h.level));
    }
    if base_path != "/__veilbreak" {
        cli.push_str(" --base-path ");
        cli.push_str(&shell_quote_strict(&base_path).map_err(str::to_string)?);
    }
    let joined_paths = clean_paths.join(",");
    cli.push_str(" --paths ");
    cli.push_str(&shell_quote_strict(&joined_paths).map_err(str::to_string)?);
    if !clean_trust.is_empty() {
        cli.push_str(" --trust-proxy ");
        cli.push_str(&shell_quote_strict(&clean_trust.join(",")).map_err(str::to_string)?);
    }
    if let Some(ref bf) = clean_ban_file {
        cli.push_str(" --ban-file ");
        cli.push_str(&shell_quote_strict(bf).map_err(str::to_string)?);
    }
    if input.pow_bits.is_some() {
        cli.push_str(&format!(" --pow-bits {}", preset.ticket_pow_bits));
    }
    if preset.allow_devtools && matches!(preset.mode, "strict" | "paranoid") {
        cli.push_str(" --allow-devtools");
    }
    if !preset.anti_cdp {
        cli.push_str(" --no-anti-cdp");
    }
    if input.stealth {
        cli.push_str(" --stealth");
    }
    cli.push_str(" --no-playground --no-debug-headers");

    let paths_json = serde_json::to_string(&clean_paths).map_err(|e| e.to_string())?;
    let base_json = serde_json::to_string(&base_path).map_err(|e| e.to_string())?;
    let trust_line = if clean_trust.is_empty() {
        String::new()
    } else {
        let tj = serde_json::to_string(&clean_trust).map_err(|e| e.to_string())?;
        format!("  trustProxy: {tj},\n")
    };
    let hardness_line = match hardness {
        Some(ref h) => format!("  hardness: \"{}\",\n", h.level),
        None => String::new(),
    };
    let ban_line = match clean_ban_file {
        Some(ref bf) => {
            let bj = serde_json::to_string(bf).map_err(|e| e.to_string())?;
            format!("  trialRateLimit: {{ persistPath: {bj} }},\n")
        }
        None => String::new(),
    };
    let pow_line = if input.pow_bits.is_some() {
        format!("  ticketPowBits: {},\n", preset.ticket_pow_bits)
    } else {
        String::new()
    };
    let express_snippet = if input.upstream_handoff {
        let target_json = serde_json::to_string(&target).map_err(|e| e.to_string())?;
        let host_json = serde_json::to_string(&host_str).map_err(|e| e.to_string())?;
        warnings.push(
            "Generate a shared >=32-byte secret once during provisioning (e.g. `export VEILBREAK_UPSTREAM_SIGN_KEY=\"$(openssl rand -hex 32)\"`) and pass the identical key to both VeilBreak (`VEILBREAK_UPSTREAM_SIGN_KEY`) and the upstream verifier (`VS_VEILBREAK_KEY`). upstream_handoff=true uses createVeilBreakServer (reverse proxy) because createVeilBreakMiddleware alone does not sign X-VeilBreak-Verified headers.".into(),
        );
        format!(
            "const {{ createVeilBreakServer }} = require(\"veilbreak/middleware\");\n\
const server = createVeilBreakServer({{\n\
  target: {target_json},\n\
  mode: \"{}\",\n\
{hardness_line}  basePath: {base_json},\n\
  protectedPaths: {paths_json},\n\
{trust_line}{ban_line}{pow_line}  antiCdp: {},\n\
  allowDevTools: {},\n\
  upstreamSignKey: process.env.VEILBREAK_UPSTREAM_SIGN_KEY,\n\
  stealthMode: {},\n\
  enablePlayground: false,\n\
  exposeDebugHeaders: false,\n\
}});\n\
server.listen({}, {host_json});",
            preset.mode, preset.anti_cdp, preset.allow_devtools, input.stealth, input.port
        )
    } else {
        format!(
            "const {{ createVeilBreakMiddleware }} = require(\"veilbreak/middleware\");\n\
app.use(createVeilBreakMiddleware({{\n\
  mode: \"{}\",\n\
{hardness_line}  basePath: {base_json},\n\
  protectedPaths: {paths_json},\n\
{trust_line}{ban_line}{pow_line}  antiCdp: {},\n\
  allowDevTools: {},\n\
  stealthMode: {},\n\
  enablePlayground: false,\n\
  exposeDebugHeaders: false,\n\
}}));",
            preset.mode, preset.anti_cdp, preset.allow_devtools, input.stealth
        )
    };

    let esc_src = escape_html_attr(&format!("{base_path}/gate.js"));
    let esc_mode = escape_html_attr(preset.mode);
    let block_page_str = if preset.auto_block_page {
        "true"
    } else {
        "false"
    };
    let mut extra_attrs = String::new();
    if !preset.anti_cdp {
        extra_attrs.push_str(" data-anti-cdp=\"false\"");
    }
    if preset.allow_devtools && matches!(preset.mode, "strict" | "paranoid") {
        extra_attrs.push_str(" data-allow-devtools=\"true\"");
    }
    let html_snippet = if input.stealth {
        format!(
            "<script src=\"{esc_src}\" data-mode=\"{esc_mode}\" data-block-page=\"{block_page_str}\"{extra_attrs}></script>"
        )
    } else {
        format!(
            "<script src=\"{esc_src}\" data-mode=\"{esc_mode}\" data-block-page=\"{block_page_str}\"{extra_attrs}></script>\n\
<!-- Optional: gate a single UI widget (only when stealthMode is false) -->\n\
<veil-break mode=\"{esc_mode}\"><my-widget></my-widget></veil-break>"
        )
    };

    let handoff_snippet = if input.upstream_handoff {
        Some(
            "const { UPSTREAM_VERIFIED_HEADER, verifyUpstreamVerifiedHeader } = require(\"veilbreak\");\n\
const check = verifyUpstreamVerifiedHeader(\n\
  process.env.VEILBREAK_UPSTREAM_SIGN_KEY,\n\
  req.headers[UPSTREAM_VERIFIED_HEADER.toLowerCase()],\n\
  req.method,\n\
  req.url\n\
);\n\
if (!check.ok) return res.status(403).end();"
                .to_string(),
        )
    } else {
        None
    };

    Ok(PlanConfigOutput {
        ok: true,
        preset,
        hardness,
        cli_command: cli,
        express_snippet,
        html_snippet,
        handoff_snippet,
        warnings,
    })
}

/// Canonicalize IPv4 / IPv6 addresses (stripping `[...]` brackets & `%zone`, unwrapping IPv4-mapped `::ffff:x.x.x.x`).
pub fn canonicalize_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    let stripped = unbracketed.split('%').next()?.trim();
    let ip: IpAddr = stripped.parse().ok()?;
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                Some(IpAddr::V4(v4))
            } else {
                Some(IpAddr::V6(v6))
            }
        }
        v4 => Some(v4),
    }
}

/// Exact parity with `veilbreak/src/rate-limit.js:parseAddressKeys` local exclusion
/// (excludes `0/8`, `10/8`, `127/8`, `169.254/16`, `172.16/12`, `192.168/16`, `::`, `::1`,
/// `fc00::/7`, `fe80::/10`; INCLUDES CGNAT `100.64/10` so `/24` subnet keys match live JS!).
fn is_local_ip_for_subnet(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            a == 0
                || a == 10
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00)
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Non-public IP check used for operator proxy-trust warnings (ALSO flags CGNAT `100.64/10` & multicast).
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    if is_local_ip_for_subnet(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            v4.is_multicast() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => v6.is_multicast(),
    }
}

pub fn derive_subnet_key(ip: IpAddr) -> Option<String> {
    if is_local_ip_for_subnet(ip) {
        return None;
    }
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
        }
    }
}

/// Strictly parse & canonicalize a persisted `/24` IPv4 or `/48` IPv6 subnet ban key.
/// Rejects private/loopback/link-local subnets (parity with `normalizePersistedSubnetKey` in `src/rate-limit.js`).
fn canonicalize_subnet_key(raw: &str) -> Option<String> {
    let (addr_part, prefix_part) = raw.trim().split_once('/')?;
    let ip = canonicalize_ip(addr_part)?;
    if is_local_ip_for_subnet(ip) {
        return None;
    }
    let prefix: u8 = prefix_part.parse().ok()?;
    match (ip, prefix) {
        (IpAddr::V4(v4), 24) => {
            let [a, b, c, _] = v4.octets();
            Some(format!("{a}.{b}.{c}.0/24"))
        }
        (IpAddr::V6(v6), 48) => {
            let s = v6.segments();
            Some(format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2]))
        }
        _ => None,
    }
}

fn parse_json_ts_ms(val: Option<&Value>) -> Option<u64> {
    let v = val?;
    if let Some(u) = v.as_u64() {
        return Some(u);
    }
    if let Some(f) = v.as_f64() {
        if f.is_finite() && f >= 0.0 && f <= (u64::MAX as f64) {
            return Some(f.trunc() as u64);
        }
    }
    None
}

fn parse_json_u32_clamped(val: Option<&Value>) -> u32 {
    parse_json_ts_ms(val)
        .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
        .unwrap_or(0)
}

pub fn mask_ip_for_llm(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.x")
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}::/48", s[0], s[1], s[2])
        }
    }
}

#[derive(Debug, Serialize)]
pub struct TierCount {
    pub tier: u32,
    pub count: usize,
}

#[derive(Debug, Serialize)]
pub struct BanEntryView {
    pub ip: String,
    pub subnet: Option<String>,
    pub tier: u32,
    pub hits: u32,
    pub untrusted_reason: String,
    pub remaining_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct SubnetBanView {
    pub subnet: String,
    pub tier: u32,
    pub untrusted_reason: String,
    pub remaining_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct IpLookupView {
    pub ip: String,
    pub subnet: Option<String>,
    pub ip_banned: bool,
    pub subnet_banned: bool,
    pub tier: u32,
    pub hard_strikes: u32,
    pub trials: u32,
    pub remaining_ms: u64,
    pub untrusted_ip_reason: Option<String>,
    pub untrusted_subnet_reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct InspectBansOutput {
    pub ok: bool,
    pub file: String,
    pub schema_version: Option<u64>,
    pub saved_at_ms: Option<u64>,
    pub bytes: u64,
    pub mode_octal: Option<String>,
    pub perms_ok_0600: Option<bool>,
    pub ips_masked: bool,
    pub active_ip_bans: usize,
    pub expired_ip_bans: usize,
    pub active_subnet_bans: usize,
    pub expired_subnet_bans: usize,
    pub tracked_ip_states: usize,
    pub tracked_subnet_offenders: usize,
    pub malformed_entries: usize,
    pub tier_histogram: Vec<TierCount>,
    pub top_ip_bans: Vec<BanEntryView>,
    pub top_subnet_bans: Vec<SubnetBanView>,
    pub ip_lookup: Option<IpLookupView>,
    pub warnings: Vec<String>,
}

fn extract_entries<'a>(val: Option<&'a Value>, malformed: &mut usize) -> Vec<(&'a str, &'a Value)> {
    let mut out = Vec::new();
    match val {
        Some(Value::Array(arr)) => {
            for item in arr {
                if let Some(pair) = item.as_array() {
                    if pair.len() == 2 {
                        if let Some(k) = pair[0].as_str() {
                            out.push((k, &pair[1]));
                            continue;
                        }
                    }
                }
                *malformed += 1;
            }
        }
        Some(Value::Object(map)) => {
            for (k, v) in map {
                out.push((k.as_str(), v));
            }
        }
        Some(Value::Null) | None => {}
        Some(_) => {
            *malformed += 1;
        }
    }
    out
}

fn push_bounded_warning(warnings: &mut Vec<String>, msg: String) {
    if warnings.len() < MAX_WARNINGS {
        warnings.push(msg);
    }
}

pub struct InspectBansOptions<'a> {
    pub display_label: &'a str,
    pub filter_ip: Option<&'a str>,
    pub include_raw_ips: bool,
    pub limit: usize,
    pub now_ms: Option<u64>,
}

pub fn inspect_bans_file(
    jail: &WorkspaceJail,
    path: &Path,
    opts: InspectBansOptions<'_>,
    cancel: &AtomicBool,
) -> Result<InspectBansOutput, String> {
    let InspectBansOptions {
        display_label,
        filter_ip,
        include_raw_ips,
        limit,
        now_ms,
    } = opts;
    if cancel.load(Ordering::Acquire) {
        return Err("inspection cancelled".into());
    }
    let (raw_bytes, meta) = jail.read_regular_file_confined(path, MAX_PERSIST_BYTES)?;
    let now = now_ms.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    });

    #[cfg(unix)]
    let (mode_octal, perms_ok_0600) = {
        let mode = meta.permissions().mode() & 0o777;
        (Some(format!("{mode:04o}")), Some((mode & 0o077) == 0))
    };
    #[cfg(not(unix))]
    let (mode_octal, perms_ok_0600) = (None, None);

    let parsed: Value = serde_json::from_slice(&raw_bytes)
        .map_err(|_| "ban file is not valid JSON (raw contents suppressed)".to_string())?;
    drop(raw_bytes);

    let Some(obj) = parsed.as_object() else {
        return Err("ban file root must be a JSON object".into());
    };

    let mut warnings = Vec::new();
    if perms_ok_0600 == Some(false) {
        push_bounded_warning(
            &mut warnings,
            "Ban file has group/other permissions; run `chmod 600`.".into(),
        );
    }
    let schema_version = obj.get("v").and_then(Value::as_u64);
    if schema_version != Some(2) {
        push_bounded_warning(
            &mut warnings,
            format!(
                "Unexpected schema version {:?} (VeilBreak expects v: 2).",
                schema_version
            ),
        );
    }
    let saved_at_ms = parse_json_ts_ms(obj.get("savedAt"));

    let filter_canon = match filter_ip {
        Some(raw) => Some(
            canonicalize_ip(raw)
                .ok_or_else(|| "filter_ip is not a valid IPv4 or IPv6 address".to_string())?,
        ),
        None => None,
    };

    let mut malformed_entries = 0usize;
    let mut non_public_ban_count = 0usize;
    let filter_subnet = filter_canon.and_then(derive_subnet_key);

    // Deduplicate ipBans by canonical IP, keeping max(exp) / max(tier) / max(hits).
    struct DedupIpBan {
        exp: u64,
        tier: u32,
        hits: u32,
        reason: String,
    }
    let mut dedup_ip_bans: BTreeMap<IpAddr, DedupIpBan> = BTreeMap::new();
    let ip_bans = extract_entries(obj.get("ipBans"), &mut malformed_entries);
    if ip_bans.len() > MAX_BAN_ENTRIES_WARN {
        push_bounded_warning(
            &mut warnings,
            format!(
                "ipBans contains {} entries (above 20,000 cap).",
                ip_bans.len()
            ),
        );
    }
    for (raw_ip, entry) in ip_bans {
        if cancel.load(Ordering::Acquire) {
            return Err("inspection cancelled".into());
        }
        let Some(ip) = canonicalize_ip(raw_ip) else {
            malformed_entries += 1;
            continue;
        };
        let Some(eobj) = entry.as_object() else {
            malformed_entries += 1;
            continue;
        };
        let Some(exp) = parse_json_ts_ms(eobj.get("exp").or_else(|| eobj.get("until"))) else {
            malformed_entries += 1;
            continue;
        };
        let tier = parse_json_u32_clamped(eobj.get("tier"));
        let hits = parse_json_u32_clamped(eobj.get("hits"));
        let reason = sanitize_untrusted_text(
            eobj.get("reason").and_then(Value::as_str).unwrap_or(""),
            120,
        );
        dedup_ip_bans
            .entry(ip)
            .and_modify(|prev| {
                if exp >= prev.exp {
                    prev.exp = exp;
                    prev.reason = reason.clone();
                }
                prev.tier = prev.tier.max(tier);
                prev.hits = prev.hits.max(hits);
            })
            .or_insert(DedupIpBan {
                exp,
                tier,
                hits,
                reason,
            });
    }

    let cap = limit.clamp(1, 100);
    let mut active_ip_bans = 0usize;
    let mut expired_ip_bans = 0usize;
    let mut tier_hist: BTreeMap<u32, usize> = BTreeMap::new();
    let mut all_active_ips: Vec<BanEntryView> = Vec::with_capacity(cap.min(64));
    let mut lookup_ip_banned = false;
    let mut lookup_ip_tier = 0u32;
    let mut lookup_ip_rem = 0u64;
    let mut lookup_ip_reason: Option<String> = None;

    for (ip, rec) in dedup_ip_bans {
        if rec.exp > now {
            if is_non_public_ip(ip) {
                non_public_ban_count += 1;
            }
            active_ip_bans += 1;
            let rem = rec.exp.saturating_sub(now);
            if tier_hist.len() < MAX_TIER_HISTOGRAM || tier_hist.contains_key(&rec.tier) {
                *tier_hist.entry(rec.tier).or_insert(0) += 1;
            }
            if filter_canon == Some(ip) {
                lookup_ip_banned = true;
                lookup_ip_tier = rec.tier;
                lookup_ip_rem = rem;
                if !rec.reason.is_empty() {
                    lookup_ip_reason = Some(rec.reason.clone());
                }
            }
            let shown_ip = if include_raw_ips {
                ip.to_string()
            } else {
                mask_ip_for_llm(ip)
            };
            all_active_ips.push(BanEntryView {
                ip: shown_ip,
                subnet: derive_subnet_key(ip),
                tier: rec.tier,
                hits: rec.hits,
                untrusted_reason: rec.reason,
                remaining_ms: rem,
            });
            if all_active_ips.len() > cap * 4 {
                all_active_ips.sort_by(|a, b| {
                    b.tier
                        .cmp(&a.tier)
                        .then_with(|| b.remaining_ms.cmp(&a.remaining_ms))
                        .then_with(|| a.ip.cmp(&b.ip))
                });
                all_active_ips.truncate(cap);
            }
        } else {
            expired_ip_bans += 1;
        }
    }

    // Deduplicate ipState and skip expired records (respecting both memExp/exp and sliding trialExp).
    struct DedupIpState {
        hard_strikes: u32,
        trials: u32,
        tier: u32,
    }
    let mut dedup_ip_states: BTreeMap<IpAddr, DedupIpState> = BTreeMap::new();
    let ip_states = extract_entries(obj.get("ipState"), &mut malformed_entries);
    for (raw_ip, st) in ip_states {
        if cancel.load(Ordering::Acquire) {
            return Err("inspection cancelled".into());
        }
        let Some(ip) = canonicalize_ip(raw_ip) else {
            malformed_entries += 1;
            continue;
        };
        let Some(sobj) = st.as_object() else {
            malformed_entries += 1;
            continue;
        };
        // Skip expired state entries if an explicit expiry/reset timestamp has elapsed.
        if let Some(state_exp) = parse_json_ts_ms(sobj.get("exp").or_else(|| sobj.get("memExp"))) {
            if state_exp <= now {
                continue;
            }
        }
        let trial_expired = parse_json_ts_ms(sobj.get("trialExp")).is_some_and(|te| te <= now);
        let hard_strikes = if trial_expired {
            0
        } else {
            parse_json_u32_clamped(sobj.get("hardStrikes"))
        };
        let trials = if trial_expired {
            0
        } else {
            parse_json_u32_clamped(sobj.get("trials"))
        };
        let tier = parse_json_u32_clamped(sobj.get("tier"));
        dedup_ip_states
            .entry(ip)
            .and_modify(|prev| {
                prev.hard_strikes = prev.hard_strikes.max(hard_strikes);
                prev.trials = prev.trials.max(trials);
                prev.tier = prev.tier.max(tier);
            })
            .or_insert(DedupIpState {
                hard_strikes,
                trials,
                tier,
            });
    }
    let tracked_ip_states = dedup_ip_states.len();
    let mut lookup_hard_strikes = 0u32;
    let mut lookup_trials = 0u32;
    if let Some(target_ip) = filter_canon {
        if let Some(st) = dedup_ip_states.get(&target_ip) {
            lookup_hard_strikes = st.hard_strikes;
            lookup_trials = st.trials;
            if lookup_ip_tier == 0 {
                lookup_ip_tier = st.tier;
            }
        }
    }

    // Deduplicate & strictly validate subnetBans.
    struct DedupSubnetBan {
        exp: u64,
        tier: u32,
        reason: String,
    }
    let mut dedup_sub_bans: BTreeMap<String, DedupSubnetBan> = BTreeMap::new();
    let sub_bans = extract_entries(obj.get("subnetBans"), &mut malformed_entries);
    for (raw_sub, entry) in sub_bans {
        if cancel.load(Ordering::Acquire) {
            return Err("inspection cancelled".into());
        }
        let Some(sub) = canonicalize_subnet_key(raw_sub) else {
            malformed_entries += 1;
            continue;
        };
        let Some(eobj) = entry.as_object() else {
            malformed_entries += 1;
            continue;
        };
        let Some(exp) = parse_json_ts_ms(eobj.get("exp").or_else(|| eobj.get("until"))) else {
            malformed_entries += 1;
            continue;
        };
        let tier = parse_json_u32_clamped(eobj.get("tier"));
        let reason = sanitize_untrusted_text(
            eobj.get("reason").and_then(Value::as_str).unwrap_or(""),
            120,
        );
        dedup_sub_bans
            .entry(sub)
            .and_modify(|prev| {
                if exp >= prev.exp {
                    prev.exp = exp;
                    prev.reason = reason.clone();
                }
                prev.tier = prev.tier.max(tier);
            })
            .or_insert(DedupSubnetBan { exp, tier, reason });
    }

    let mut active_subnet_bans = 0usize;
    let mut expired_subnet_bans = 0usize;
    let mut all_active_subnets: Vec<SubnetBanView> = Vec::with_capacity(cap.min(64));
    let mut lookup_subnet_banned = false;
    let mut lookup_subnet_reason: Option<String> = None;

    for (sub, rec) in dedup_sub_bans {
        if rec.exp > now {
            active_subnet_bans += 1;
            let rem = rec.exp.saturating_sub(now);
            if filter_subnet.as_deref() == Some(sub.as_str()) {
                lookup_subnet_banned = true;
                lookup_ip_tier = lookup_ip_tier.max(rec.tier);
                lookup_ip_rem = lookup_ip_rem.max(rem);
                if !rec.reason.is_empty() {
                    lookup_subnet_reason = Some(rec.reason.clone());
                }
            }
            all_active_subnets.push(SubnetBanView {
                subnet: sub,
                tier: rec.tier,
                untrusted_reason: rec.reason,
                remaining_ms: rem,
            });
            if all_active_subnets.len() > cap * 4 {
                all_active_subnets.sort_by(|a, b| {
                    b.tier
                        .cmp(&a.tier)
                        .then_with(|| b.remaining_ms.cmp(&a.remaining_ms))
                        .then_with(|| a.subnet.cmp(&b.subnet))
                });
                all_active_subnets.truncate(cap);
            }
        } else {
            expired_subnet_bans += 1;
        }
    }

    let sub_off = extract_entries(obj.get("subnetOffenders"), &mut malformed_entries);
    let mut dedup_sub_offenders: BTreeMap<String, BTreeSet<IpAddr>> = BTreeMap::new();
    for (raw_sub, v) in sub_off {
        if cancel.load(Ordering::Acquire) {
            return Err("inspection cancelled".into());
        }
        let Some(sub) = canonicalize_subnet_key(raw_sub) else {
            malformed_entries += 1;
            continue;
        };
        let Some(sobj) = v.as_object() else {
            malformed_entries += 1;
            continue;
        };
        if let Some(exp) = parse_json_ts_ms(sobj.get("exp").or_else(|| sobj.get("until"))) {
            if exp <= now {
                continue;
            }
        }
        let Some(arr) = sobj.get("ips").and_then(Value::as_array) else {
            malformed_entries += 1;
            continue;
        };
        let entry = dedup_sub_offenders.entry(sub).or_default();
        for item in arr {
            if let Some(ip) = item.as_str().and_then(canonicalize_ip) {
                if entry.len() <= MAX_SUBNET_IPS {
                    entry.insert(ip);
                }
            } else {
                malformed_entries += 1;
            }
        }
    }
    drop(parsed);

    let tracked_subnet_offenders = dedup_sub_offenders.len();
    for (sub, ips) in &dedup_sub_offenders {
        if ips.len() > MAX_SUBNET_IPS {
            push_bounded_warning(
                &mut warnings,
                format!(
                    "Subnet '{}' exceeds MAX_SUBNET_IPS ({MAX_SUBNET_IPS}).",
                    sanitize_untrusted_text(sub, 64)
                ),
            );
        }
    }

    if non_public_ban_count > 0 {
        push_bounded_warning(
            &mut warnings,
            format!(
                "Found {non_public_ban_count} private/loopback/CGNAT IP ban(s); verify --trust-proxy CIDRs so reverse-proxy IPs are not being banned."
            ),
        );
    }

    all_active_ips.sort_by(|a, b| {
        b.tier
            .cmp(&a.tier)
            .then_with(|| b.remaining_ms.cmp(&a.remaining_ms))
            .then_with(|| a.ip.cmp(&b.ip))
    });
    all_active_subnets.sort_by(|a, b| {
        b.tier
            .cmp(&a.tier)
            .then_with(|| b.remaining_ms.cmp(&a.remaining_ms))
            .then_with(|| a.subnet.cmp(&b.subnet))
    });

    all_active_ips.truncate(cap);
    all_active_subnets.truncate(cap);

    let ip_lookup = filter_canon.map(|ip| IpLookupView {
        ip: if include_raw_ips {
            ip.to_string()
        } else {
            mask_ip_for_llm(ip)
        },
        subnet: filter_subnet,
        ip_banned: lookup_ip_banned,
        subnet_banned: lookup_subnet_banned,
        tier: lookup_ip_tier,
        hard_strikes: lookup_hard_strikes,
        trials: lookup_trials,
        remaining_ms: lookup_ip_rem,
        untrusted_ip_reason: lookup_ip_reason,
        untrusted_subnet_reason: lookup_subnet_reason,
    });

    let tier_histogram = tier_hist
        .into_iter()
        .map(|(tier, count)| TierCount { tier, count })
        .collect();

    Ok(InspectBansOutput {
        ok: true,
        file: sanitize_untrusted_text(display_label, 128),
        schema_version,
        saved_at_ms,
        bytes: meta.len(),
        mode_octal,
        perms_ok_0600,
        ips_masked: !include_raw_ips,
        active_ip_bans,
        expired_ip_bans,
        active_subnet_bans,
        expired_subnet_bans,
        tracked_ip_states,
        tracked_subnet_offenders,
        malformed_entries,
        tier_histogram,
        top_ip_bans: all_active_ips,
        top_subnet_bans: all_active_subnets,
        ip_lookup,
        warnings,
    })
}

pub struct EvaluateSignalsInput {
    pub mode: String,
    pub flags: u32,
    pub signals: Vec<String>,
    pub anti_cdp: Option<bool>,
    pub allow_devtools: Option<bool>,
    pub block_software_webgl: bool,
    pub user_agent: Option<String>,
    pub sec_ch_ua: Option<String>,
    pub sec_ch_ua_platform: Option<String>,
    pub platform: Option<String>,
    pub webgl_renderer: Option<String>,
    pub sec_fetch_site: Option<String>,
    pub sec_fetch_mode: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct SignalBreakdownItem {
    pub bit: Option<u8>,
    pub reason: &'static str,
    pub weight: u32,
}

#[derive(Debug, Serialize)]
pub struct EvaluateSignalsOutput {
    pub ok: bool,
    pub blocked: bool,
    pub mode: &'static str,
    pub score: u32,
    pub min_flag_score: u32,
    pub threshold: Option<u32>,
    pub flags: u32,
    pub invalid_flag_bits: u32,
    pub cdp_active: bool,
    pub hard_fail: bool,
    pub reasons: Vec<&'static str>,
    pub breakdown: Vec<SignalBreakdownItem>,
    pub fp_notes: Vec<String>,
}

fn is_software_webgl(renderer: &str) -> bool {
    let low = renderer.to_ascii_lowercase();
    [
        "swiftshader",
        "subzero",
        "llvmpipe",
        "mesa offscreen",
        "software rasterizer",
        "microsoft basic render driver",
    ]
    .iter()
    .any(|needle| low.contains(needle))
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn contains_word_bounded_prefix(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    for (idx, _) in haystack.match_indices(needle) {
        if idx == 0 || !is_word_byte(bytes[idx - 1]) {
            return true;
        }
    }
    false
}

fn is_automation_ua(ua: &str) -> bool {
    let low = ua.to_ascii_lowercase();
    if ["rquest/", "primp/", "impit/"]
        .iter()
        .any(|n| contains_word_bounded_prefix(&low, n))
    {
        return true;
    }
    [
        "headlesschrome",
        "playwright",
        "puppeteer",
        "phantomjs",
        "slimerjs",
        "lightpanda",
        "chromedp",
        "go-rod",
        "nodriver",
        "zendriver",
        "patchright",
        "seleniumbase",
        "drissionpage",
        "botasaurus",
        "pydoll",
        "camoufox",
        "cloakbrowser",
        "botbrowser",
        "headlessx",
        "curl-impersonate",
        "cycletls",
        "splash/",
        "curl/",
        "wget/",
        "python-requests",
        "python-urllib",
        "python-httpx",
        "aiohttp",
        "go-http-client",
        "httpie",
        "libwww-perl",
        "java/",
        "okhttp",
        "axios/",
        "node-fetch",
        "undici",
        "burp",
        "caido",
        "mitmproxy",
        "insomnia",
        "postman",
        "sqlmap",
        "ffuf",
        "nuclei",
    ]
    .iter()
    .any(|n| low.contains(n))
}

fn is_ai_crawler_ua(ua: &str) -> bool {
    let low = ua.to_ascii_lowercase();
    if contains_word_bounded_prefix(&low, "katana/") {
        return true;
    }
    [
        "firecrawl",
        "mendable",
        "apify",
        "crawlee",
        "browserless",
        "scrapingbee",
        "zenrows",
        "brightdata",
        "oxylabs",
        "stagehand",
        "browser-use",
        "browseruse",
        "steel-browser",
        "steelbrowser",
        "crawl4ai",
        "scrapling",
        "skyvern",
        "anchorbrowser",
        "multion",
        "agentql",
        "oai-operator",
        "chatgpt-agent",
        "claude-agent",
        "mistralai-user",
        "cohere-ai",
        "amazonbot",
        "timpibot",
        "youbot",
        "spider-rs",
        "feroxbuster",
        "gptbot",
        "oai-searchbot",
        "chatgpt-user",
        "claudebot",
        "claude-web",
        "anthropic-ai",
        "perplexitybot",
        "ccbot",
        "bytespider",
        "diffbot",
        "scrapy",
        "colly",
        "zyte",
        "phantombuster",
        "hyperbrowser",
        "browserbase",
    ]
    .iter()
    .any(|n| low.contains(n))
}

fn is_sec_ch_ua_automation(sec_ch_ua: &str) -> bool {
    let low = sec_ch_ua.to_ascii_lowercase();
    ["headlesschrome", "playwright", "puppeteer", "lightpanda"]
        .iter()
        .any(|n| low.contains(n))
}

fn extract_token_major(haystack: &str, token: &str) -> Option<u32> {
    let low = haystack.to_ascii_lowercase();
    let idx = low.find(token)?;
    let tail = &haystack[idx + token.len()..];
    let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

fn extract_sec_ch_chrome_major(sec_ch_ua: &str) -> Option<u32> {
    let low = sec_ch_ua.to_ascii_lowercase();
    let mut best: Option<(usize, u32)> = None;
    for marker in ["\"chromium\";v=\"", "\"google chrome\";v=\""] {
        for (pos, _) in low.match_indices(marker) {
            let tail = &sec_ch_ua[pos + marker.len()..];
            let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(v) = digits.parse::<u32>() {
                if best.is_none_or(|(bp, _)| pos < bp) {
                    best = Some((pos, v));
                }
                break;
            }
        }
    }
    best.map(|(_, v)| v)
}

#[derive(Debug, Clone, Copy, Default)]
struct UaOs {
    linux: bool,
    win: bool,
    mac: bool,
    ios: bool,
    android: bool,
}

fn parse_ua_os(ua: &str) -> UaOs {
    let low = ua.to_ascii_lowercase();
    let ios = low.contains("iphone") || low.contains("ipad") || low.contains("ipod");
    let android = low.contains("android");
    let linux = ua.contains("Linux") && !android;
    let win = ua.contains("Windows NT");
    let mac = ua.contains("Macintosh");
    UaOs {
        linux,
        win,
        mac,
        ios,
        android,
    }
}

/// Normalize `Sec-CH-UA-Platform` (parity with `probes.js`: check `darwin` BEFORE `win`!).
fn normalize_sec_ch_platform(p: &str) -> Option<&'static str> {
    let low = p.trim().trim_matches('"').to_ascii_lowercase();
    if low.is_empty() {
        return None;
    }
    if low == "macos" || low.contains("mac") || low.contains("darwin") {
        Some("macos")
    } else if low == "windows" || low.contains("win") {
        Some("windows")
    } else if low == "ios" || low.contains("iphone") || low.contains("ipad") || low.contains("ipod")
    {
        Some("ios")
    } else if low == "android" || low.contains("android") {
        Some("android")
    } else if low == "linux" || low.contains("linux") || low.contains("x11") {
        Some("linux")
    } else {
        None
    }
}

fn has_os_header_contradiction(os: UaOs, ch: Option<&str>) -> bool {
    let Some(c) = ch else {
        return false;
    };
    (os.linux && matches!(c, "windows" | "macos" | "ios"))
        || (os.win && matches!(c, "linux" | "macos" | "android" | "ios"))
        || (os.mac && matches!(c, "windows" | "linux" | "android" | "ios"))
        || (os.ios && matches!(c, "windows" | "linux" | "macos" | "android"))
        || (os.android && matches!(c, "windows" | "linux" | "macos" | "ios"))
}

fn has_os_platform_contradiction(os: UaOs, ch: Option<&str>, nav_plat: &str) -> bool {
    let p = nav_plat.trim();
    if p.is_empty() {
        return false;
    }
    let ch_linux = ch == Some("linux");
    let ch_win = ch == Some("windows");
    let ch_mac = ch == Some("macos");
    let ch_and = ch == Some("android");
    let ch_ios = ch == Some("ios");
    let p_win = p.starts_with("Win");
    let p_linux = p.starts_with("Linux");
    let p_mac_ios = matches!(p, "MacIntel" | "iPhone" | "iPad");
    ((os.linux || ch_linux) && (p_win || p_mac_ios))
        || ((os.win || ch_win) && (p_linux || p_mac_ios))
        || ((os.mac || ch_mac) && (p_win || p_linux))
        || ((os.ios || ch_ios) && (p_win || p_linux))
        || ((os.android || ch_and) && (p_win || p_mac_ios))
}

fn contains_apple_m_digit(gl_low: &str) -> bool {
    for (idx, _) in gl_low.match_indices("apple m") {
        if gl_low
            .as_bytes()
            .get(idx + 7)
            .is_some_and(u8::is_ascii_digit)
        {
            return true;
        }
    }
    false
}

fn contains_rtx_or_gtx_digit(gl_low: &str) -> bool {
    for prefix in ["rtx", "gtx"] {
        for (idx, _) in gl_low.match_indices(prefix) {
            let tail = gl_low[idx + 3..].trim_start();
            if tail.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                return true;
            }
        }
    }
    false
}

fn contains_nvidia_desktop_gpu(gl_low: &str) -> bool {
    for (idx, _) in gl_low.match_indices("nvidia") {
        let tail = gl_low[idx + 6..].trim_start();
        if ["geforce", "rtx", "gtx", "quadro", "tesla", "titan"]
            .iter()
            .any(|k| tail.starts_with(k))
        {
            return true;
        }
    }
    false
}

fn contains_radeon_rx(gl_low: &str) -> bool {
    for (idx, _) in gl_low.match_indices("radeon") {
        let rest = &gl_low[idx + 6..];
        if rest.as_bytes().first().is_some_and(u8::is_ascii_whitespace)
            && rest.trim_start().starts_with("rx")
        {
            return true;
        }
    }
    false
}

pub fn evaluate_signals(input: EvaluateSignalsInput) -> Result<EvaluateSignalsOutput, String> {
    if input.signals.len() > 32 {
        return Err("signals exceeds maximum of 32 entries".into());
    }
    for s in [
        input.user_agent.as_deref(),
        input.sec_ch_ua.as_deref(),
        input.sec_ch_ua_platform.as_deref(),
        input.platform.as_deref(),
        input.webgl_renderer.as_deref(),
        input.sec_fetch_site.as_deref(),
        input.sec_fetch_mode.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        if s.len() > MAX_EVAL_STRING_BYTES {
            return Err("signal string field exceeds 4096 byte safety limit".into());
        }
    }
    let preset = resolve_preset(&input.mode, input.anti_cdp, input.allow_devtools, None)?;
    if preset.mode == "off" {
        return Ok(EvaluateSignalsOutput {
            ok: true,
            blocked: false,
            mode: preset.mode,
            score: 0,
            min_flag_score: 0,
            threshold: None,
            flags: 0,
            invalid_flag_bits: input.flags & !DEFINED_FLAG_MASK,
            cdp_active: false,
            hard_fail: false,
            reasons: Vec::new(),
            breakdown: Vec::new(),
            fp_notes: vec!["mode='off' disables all probe evaluation and enforcement.".into()],
        });
    }
    let enforcing = matches!(preset.mode, "balanced" | "strict" | "paranoid");
    let mut flags = input.flags;
    let mut breakdown: Vec<SignalBreakdownItem> = Vec::new();
    let mut reasons_seen: BTreeSet<&'static str> = BTreeSet::new();
    let mut fp_notes: Vec<String> = Vec::new();
    let mut hard_fail = false;

    let mut extra_signals: Vec<(&'static str, u32)> = Vec::new();
    for sig in &input.signals {
        let up = sig.trim().to_ascii_uppercase();
        if let Some(bit_idx) = FLAG_REASONS.iter().position(|(name, _)| *name == up) {
            flags |= 1u32 << bit_idx;
        } else {
            match up.as_str() {
                "CANVAS2D_NON_DETERMINISTIC" => {
                    extra_signals.push(("CANVAS2D_NON_DETERMINISTIC", 4))
                }
                "UNTRUSTED_SYNTHETIC_CLICK" => extra_signals.push(("UNTRUSTED_SYNTHETIC_CLICK", 6)),
                "TELEPORT_CLICK_PHYSICS" => extra_signals.push(("TELEPORT_CLICK_PHYSICS", 4)),
                "LINEAR_ROBOTIC_TRAJECTORY" => extra_signals.push(("LINEAR_ROBOTIC_TRAJECTORY", 4)),
                _ => {
                    return Err(
                        "unknown signal name; pass valid VeilBreak FLAG reason names".into(),
                    );
                }
            }
        }
    }

    let invalid_flag_bits = flags & !DEFINED_FLAG_MASK;
    let valid_flags = flags & DEFINED_FLAG_MASK;
    let mut score: u32 = 0;
    let mut min_flag_score: u32 = 0;

    let mut record = |bit: Option<u8>, reason: &'static str, weight: u32| {
        if reasons_seen.insert(reason) {
            score = score.saturating_add(weight);
            breakdown.push(SignalBreakdownItem {
                bit,
                reason,
                weight,
            });
        } else if let Some(existing) = breakdown.iter_mut().find(|item| item.reason == reason) {
            if weight > existing.weight {
                score = score.saturating_add(weight - existing.weight);
                existing.weight = weight;
            }
        }
    };

    if invalid_flag_bits != 0 {
        hard_fail = true;
        record(None, "ATTEST_INVALID", 6);
    }

    // min_flag_score matches `minScoreForFlags(valid_flags, preset.cdpRuntimeWeight)` in probes.js:92-104.
    // antiCdp gates scoring of bits 6, 7, 8, 15, 19 (probes.js:681-700); bit 15 itself always has weight 3.
    for (i, &(reason, base_w)) in FLAG_REASONS.iter().enumerate() {
        if (valid_flags & (1u32 << i)) == 0 {
            continue;
        }
        let min_w = if i == 7 {
            u32::from(preset.cdp_runtime_weight)
        } else {
            base_w
        };
        min_flag_score = min_flag_score.saturating_add(min_w);
        let gated_by_cdp = matches!(i, 6 | 7 | 8 | 15 | 19);
        if (gated_by_cdp && !preset.anti_cdp) || min_w == 0 {
            continue;
        }
        record(Some(i as u8), reason, min_w);
    }

    for (reason, w) in extra_signals {
        record(None, reason, w);
    }

    // Hoisted header/OS/Client-Hints/WebGL checks (exact parity with probes.js:938-1169, 1560-1595).
    let ua_ref = input.user_agent.as_deref();
    let ua_os = ua_ref.map(parse_ua_os).unwrap_or_default();
    let ch_os = input
        .sec_ch_ua_platform
        .as_deref()
        .and_then(normalize_sec_ch_platform);
    let mut is_cli_ua = false;

    if let Some(ua) = ua_ref {
        if preset.block_ai_crawlers && is_ai_crawler_ua(ua) {
            hard_fail = true;
            record(None, "AI_CRAWLER_OR_SCRAPER_DENIED", 6);
        }
        if ua.trim().is_empty() || is_automation_ua(ua) {
            is_cli_ua = true;
            if enforcing {
                hard_fail = true;
                record(None, "AUTOMATION_UA_DENIED", 6);
            }
        }
    }

    if let Some(ref ch_ua) = input.sec_ch_ua {
        if preset.block_ai_crawlers && is_ai_crawler_ua(ch_ua) {
            hard_fail = true;
            record(None, "AI_CRAWLER_OR_SCRAPER_DENIED", 6);
        }
        if is_sec_ch_ua_automation(ch_ua) {
            is_cli_ua = true;
            if enforcing {
                hard_fail = true;
                record(None, "AUTOMATION_UA_DENIED", 6);
            }
        }
        if let Some(ua) = ua_ref {
            if let Some(ua_major) = extract_token_major(ua, "chrome/") {
                if ua_major >= 115 && ch_ua.contains("\" Not A;Brand\";v=\"99\"") {
                    record(None, "SEC_CH_UA_GREASE_LIE", 2);
                }
                if let Some(ch_major) = extract_sec_ch_chrome_major(ch_ua) {
                    if ua_major.abs_diff(ch_major) >= 2 {
                        record(None, "SEC_CH_UA_VERSION_LIE", 2);
                    }
                }
            }
        }
    }

    if has_os_header_contradiction(ua_os, ch_os) {
        record(None, "OS_HEADER_CONTRADICTION", 4);
    }

    if let Some(ref nav_plat) = input.platform {
        if nav_plat.trim().is_empty() {
            // Exact parity with probes.js:1565: empty platform triggers in strict/paranoid for non-iOS UAs.
            if matches!(preset.mode, "strict" | "paranoid")
                && (ua_os.linux || ua_os.win || ua_os.mac || ua_os.android)
            {
                record(None, "OS_PLATFORM_CONTRADICTION", 4);
            }
        } else if has_os_platform_contradiction(ua_os, ch_os, nav_plat) {
            record(None, "OS_PLATFORM_CONTRADICTION", 4);
        }
    }

    // Fetch Metadata checks (exact parity with probes.js:1147-1162).
    if let Some(ref sfs_raw) = input.sec_fetch_site {
        let sfs = sfs_raw.trim().to_ascii_lowercase();
        if sfs.contains("cross-site") {
            hard_fail = true;
            record(None, "CROSS_SITE_REQUEST_DENIED", 6);
        }
    }
    if preset.require_fetch_metadata && !is_cli_ua {
        if let Some(ua) = ua_ref {
            let claims_modern = extract_token_major(ua, "chrome/").is_some_and(|v| v >= 80)
                || extract_token_major(ua, "firefox/").is_some_and(|v| v >= 90);
            if claims_modern {
                let sfs = input
                    .sec_fetch_site
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let sfm = input
                    .sec_fetch_mode
                    .as_deref()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if (sfs != "same-origin" && sfs != "same-site") || sfm.is_empty() {
                    record(None, "FETCH_METADATA_MISSING", 4);
                }
            }
        }
    }

    let mut sw_webgl_hint = false;
    if let Some(ref gl) = input.webgl_renderer {
        if is_software_webgl(gl) {
            if input.block_software_webgl || preset.mode == "paranoid" {
                record(None, "HEADLESS_SOFTWARE_WEBGL", 6);
            } else {
                sw_webgl_hint = true;
            }
        }
        let gl_low = gl.to_ascii_lowercase();
        let ch_win = ch_os == Some("windows");
        let ch_linux = ch_os == Some("linux");
        let ch_mac = ch_os == Some("macos");
        let ch_ios = ch_os == Some("ios");
        let ch_and = ch_os == Some("android");
        let impossible = ((ua_os.win || ch_win)
            && (gl_low.contains("intel iris opengl engine")
                || gl_low.contains("apple gpu")
                || contains_apple_m_digit(&gl_low)))
            || ((ua_os.linux || ua_os.mac || ch_linux || ch_mac)
                && (gl_low.contains("direct3d11")
                    || gl_low.contains("d3d11")
                    || gl_low.contains("direct3d9")))
            || ((ua_os.ios || ch_ios || ua_os.android || ch_and)
                && (contains_nvidia_desktop_gpu(&gl_low)
                    || gl_low.contains("geforce")
                    || contains_rtx_or_gtx_digit(&gl_low)
                    || gl_low.contains("direct3d11")
                    || gl_low.contains("d3d11")
                    || gl_low.contains("direct3d9")
                    || contains_radeon_rx(&gl_low)))
            || ((ua_os.ios || ch_ios)
                && (gl_low.contains("adreno")
                    || gl_low.contains("mali-")
                    || gl_low.contains("intel(r)")
                    || gl_low.contains("mesa")
                    || gl_low.contains("llvmpipe")
                    || gl_low.contains("swiftshader")))
            || ((ua_os.android || ch_and)
                && (gl_low.contains("apple gpu") || contains_apple_m_digit(&gl_low)));
        if impossible {
            record(None, "WEBGL_HARDWARE_COHERENCE_LIE", 4);
        }
    }

    let auto_cdp_flags = (valid_flags & ((1u32 << 6) | (1u32 << 8) | (1u32 << 19))) != 0;
    let cdp_active = preset.anti_cdp && (auto_cdp_flags || (valid_flags & (1u32 << 7)) != 0);
    if preset.mode == "paranoid"
        && preset.anti_cdp
        && (auto_cdp_flags || (!preset.allow_devtools && cdp_active))
    {
        hard_fail = true;
        record(None, "CDP_ACTIVE_DENIED", 6);
    }
    if sw_webgl_hint && !reasons_seen.contains("HEADLESS_SOFTWARE_WEBGL") {
        fp_notes.push(
            "Software WebGL renderer detected in webgl_renderer; in live strict-mode browsers the client probe also sets bit 15 (HEADLESS_SOFTWARE_WEBGL, weight 3), or pass block_software_webgl=true to enforce server-side.".into(),
        );
    }
    if (input.block_software_webgl || preset.mode == "paranoid")
        && reasons_seen.contains("HEADLESS_SOFTWARE_WEBGL")
    {
        hard_fail = true;
    }
    if matches!(preset.mode, "strict" | "paranoid")
        && (reasons_seen.contains("NATIVE_FUNCTION_TAMPERED")
            || reasons_seen.contains("WORKER_REALM_CONTRADICTION")
            || reasons_seen.contains("ENGINE_IDENTITY_CONTRADICTION")
            || reasons_seen.contains("RUNTIME_INJECTION_LEAK"))
    {
        hard_fail = true;
    }

    let blocked = match preset.threshold {
        None => false,
        Some(t) => hard_fail || score >= t,
    };

    if (valid_flags & 1) != 0 && preset.mode == "strict" && score == 2 {
        fp_notes.push(
            "Single CANVAS2D_SYNTHETIC_NOISE (weight 2) can trigger on Brave Shields strict fingerprinting protection; mode='balanced' (threshold 4) allows Brave while blocking multi-signal stealth forks.".into(),
        );
    }
    if cdp_active && !preset.allow_devtools {
        fp_notes.push(
            "CDP_RUNTIME_ENABLE fires when DevTools is open in strict/paranoid mode; enable allowDevTools or use mode='balanced' for developer/public traffic.".into(),
        );
    }
    if preset.bind_ip {
        fp_notes.push(
            "Current mode binds tickets to client IP (bindIp=true); mobile roaming and iOS Private Relay may require mode='balanced'.".into(),
        );
    }

    Ok(EvaluateSignalsOutput {
        ok: !blocked,
        blocked,
        mode: preset.mode,
        score,
        min_flag_score,
        threshold: preset.threshold,
        flags: valid_flags,
        invalid_flag_bits,
        cdp_active,
        hard_fail,
        reasons: reasons_seen.into_iter().collect(),
        breakdown,
        fp_notes,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditFinding {
    pub rule: &'static str,
    pub severity: &'static str,
    pub file: String,
    pub line: Option<usize>,
    pub message: &'static str,
    pub remediation: &'static str,
}

#[derive(Debug, Serialize)]
pub struct AuditCounts {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
}

#[derive(Debug, Serialize)]
pub struct AuditWorkspaceOutput {
    pub ok: bool,
    pub root_rel: String,
    pub files_scanned: usize,
    pub total_findings: usize,
    pub truncated: bool,
    pub counts: AuditCounts,
    pub findings: Vec<AuditFinding>,
}

fn is_skipped_audit_dir(name: &str, is_workspace_root: bool) -> bool {
    (name.starts_with('.') && !(is_workspace_root && name == ".github"))
        || matches!(
            name,
            "node_modules" | "target" | "dist" | "vendor" | "build" | "coverage"
        )
}

fn is_lockfile_name(fname_low: &str) -> bool {
    matches!(
        fname_low,
        "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "cargo.lock"
            | "composer.lock"
            | "poetry.lock"
            | "bun.lock"
    )
}

fn is_reverse_proxy_filename(fname_low: &str) -> bool {
    fname_low == "caddyfile"
        || fname_low == "haproxy.cfg"
        || fname_low.starts_with("nginx") && fname_low.ends_with(".conf")
        || fname_low.starts_with("traefik.")
}

fn is_scannable_ext(path: &Path) -> bool {
    let Some(fname_raw) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if fname_raw.starts_with('.') {
        return false;
    }
    let fname = fname_raw.to_ascii_lowercase();
    if is_lockfile_name(&fname) {
        return false;
    }
    if fname == "dockerfile"
        || fname.starts_with("dockerfile.")
        || fname.ends_with(".dockerfile")
        || is_reverse_proxy_filename(&fname)
    {
        return true;
    }
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some(
            "js" | "cjs"
                | "mjs"
                | "ts"
                | "tsx"
                | "jsx"
                | "html"
                | "htm"
                | "vue"
                | "svelte"
                | "astro"
                | "ejs"
                | "hbs"
                | "json"
                | "yml"
                | "yaml"
                | "sh"
                | "bash"
                | "service"
                | "conf"
                | "toml"
        )
    )
}

fn is_test_path(rel: &str) -> bool {
    let low = rel.to_ascii_lowercase();
    let segments: Vec<&str> = low.split('/').collect();
    if segments.iter().any(|s| {
        matches!(
            *s,
            "test"
                | "tests"
                | "__tests__"
                | "__mocks__"
                | "fixtures"
                | "mocks"
                | "e2e"
                | "playwright"
                | "cypress"
        )
    }) {
        return true;
    }
    let fname = segments.last().copied().unwrap_or("");
    fname.contains(".test.") || fname.contains(".spec.")
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "high" => 0,
        "medium" => 1,
        _ => 2,
    }
}

/// Normalize exec-form JSON arrays (`CMD ["veilbreak", "protect", ...]`, `command: [...]`) into space-separated text.
fn normalize_exec_array(trimmed: &str) -> String {
    let low = trimmed.to_ascii_lowercase();
    let is_exec_prefix = low.starts_with("cmd ")
        || low.starts_with("entrypoint ")
        || low.starts_with("command:")
        || low.starts_with("entrypoint:")
        || low.starts_with("args:");
    if is_exec_prefix {
        if let (Some(open), Some(close)) = (trimmed.find('['), trimmed.rfind(']')) {
            if close > open {
                if let Ok(Value::Array(items)) =
                    serde_json::from_str::<Value>(&trimmed[open..=close])
                {
                    let toks: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
                    if !toks.is_empty() && toks.len() == items.len() {
                        return toks.join(" ");
                    }
                }
            }
        }
    }
    trimmed.to_string()
}

/// Strip quotes around JSON object keys before `:` (`"mode":"off"` -> `mode:"off"`) while preserving value quotes.
fn normalize_compact_props(low: &str) -> String {
    let compact: String = low.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let bytes = compact.as_bytes();
    let mut out = String::with_capacity(compact.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            if let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == q) {
                let end = i + 1 + rel_end;
                let inner = &compact[i + 1..end];
                if bytes.get(end + 1) == Some(&b':')
                    && !inner.is_empty()
                    && inner
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                {
                    out.push_str(inner);
                    i = end + 1;
                    continue;
                }
            }
        }
        let ch = compact[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CommentStyle {
    /// JS/TS/CSS/JSON: `//`, `/* ... */`, and multiline backtick template literals.
    CStyle,
    /// HTML/Vue/Svelte/Astro: `<!-- ... -->`, `//`, `/* ... */`, and backtick template literals.
    Html,
    /// Shell/YAML/TOML/Dockerfile/conf/service: `#` line comments only (preserves `public/*` globs).
    HashOnly,
}

fn comment_style_for_path(path: &Path) -> CommentStyle {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "css" | "json") => CommentStyle::CStyle,
        Some("html" | "htm" | "vue" | "svelte" | "astro" | "ejs" | "hbs") => CommentStyle::Html,
        _ => CommentStyle::HashOnly,
    }
}

fn find_closing_backtick(rest: &str) -> usize {
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let mut escaped = false;
    while i < bytes.len() {
        if escaped {
            escaped = false;
        } else if bytes[i] == b'\\' {
            escaped = true;
        } else if bytes[i] == b'`' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn line_has_vb_call(low: &str) -> bool {
    low.contains("createveilbreak")
        || low.contains("<veil-break")
        || low.contains("veilbreak protect")
        || low.contains("veilbreak.js protect")
}

fn line_has_ps_call(low: &str) -> bool {
    low.contains("createproxysnare")
        || low.contains("createunified")
        || low.contains("proxysnare protect")
        || low.contains("proxysnare.js protect")
}

/// Strip comments on one line using language-appropriate syntax while preserving quoted strings
/// and multiline JS template literals, handling line comments before block/HTML comment openers.
fn strip_line_comments(
    line: &str,
    style: CommentStyle,
    in_block_comment: &mut bool,
    in_html_comment: &mut bool,
    in_template: &mut bool,
) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    while i < bytes.len() {
        if *in_block_comment {
            if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                *in_block_comment = false;
                out.push(' ');
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if *in_html_comment {
            if i + 2 < bytes.len()
                && bytes[i] == b'-'
                && bytes[i + 1] == b'-'
                && bytes[i + 2] == b'>'
            {
                *in_html_comment = false;
                out.push(' ');
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        if *in_template {
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == b'`' {
                *in_template = false;
            }
            i += ch.len_utf8();
            continue;
        }
        if let Some(q) = quote {
            let ch = line[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            if escaped {
                escaped = false;
            } else if bytes[i] == b'\\' {
                escaped = true;
            } else if bytes[i] == q {
                quote = None;
            }
            i += ch.len_utf8();
            continue;
        }
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            quote = Some(bytes[i]);
            out.push(bytes[i] as char);
            i += 1;
            continue;
        }
        if style == CommentStyle::CStyle && bytes[i] == b'`' {
            *in_template = true;
            out.push('`');
            i += 1;
            continue;
        }
        // Discard line comments before their contents can open block or HTML comments.
        if style == CommentStyle::HashOnly
            && bytes[i] == b'#'
            && (i == 0 || bytes[i - 1].is_ascii_whitespace())
        {
            break;
        }
        if style == CommentStyle::CStyle
            && i + 1 < bytes.len()
            && bytes[i] == b'/'
            && bytes[i + 1] == b'/'
            && !(i > 0 && matches!(bytes[i - 1], b':' | b'\\'))
        {
            break;
        }
        if style == CommentStyle::CStyle
            && i + 1 < bytes.len()
            && bytes[i] == b'/'
            && bytes[i + 1] == b'*'
            && !(i > 0 && bytes[i - 1] == b'\\')
        {
            *in_block_comment = true;
            i += 2;
            continue;
        }
        if style == CommentStyle::Html && i + 3 < bytes.len() && &bytes[i..i + 4] == b"<!--" {
            *in_html_comment = true;
            i += 4;
            continue;
        }
        let ch = line[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Fold shell `\` line continuations, exec-form arrays, and YAML `command:`/`entrypoint:`/`args:` blocks
/// while stripping comments using language-appropriate syntax.
fn collect_logical_lines(text: &str, is_yaml: bool, style: CommentStyle) -> Vec<(usize, String)> {
    let raw_lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::with_capacity(raw_lines.len());
    let mut in_block_comment = false;
    let mut in_html_comment = false;
    let mut in_template = false;
    let mut i = 0usize;

    while i < raw_lines.len() {
        let start_ln = i + 1;
        let line = raw_lines[i];
        let uncommented = strip_line_comments(
            line,
            style,
            &mut in_block_comment,
            &mut in_html_comment,
            &mut in_template,
        );
        let trimmed = uncommented.trim();

        if trimmed.is_empty() {
            i += 1;
            continue;
        }

        // Fold backslash line continuations while advancing lexical comment/template state
        // through every consumed physical line.
        if trimmed.ends_with('\\') {
            let mut acc = trimmed.trim_end_matches('\\').trim_end().to_string();
            i += 1;
            let mut joined = 0usize;
            while i < raw_lines.len() && joined < 16 {
                let next_uncommented = strip_line_comments(
                    raw_lines[i],
                    style,
                    &mut in_block_comment,
                    &mut in_html_comment,
                    &mut in_template,
                );
                let next_t = next_uncommented.trim();
                let cont = next_t.ends_with('\\');
                let piece = next_t.trim_end_matches('\\').trim();
                if !piece.is_empty() {
                    acc.push(' ');
                    acc.push_str(piece);
                }
                i += 1;
                joined += 1;
                if !cont {
                    break;
                }
            }
            out.push((start_ln, acc));
            continue;
        }

        // Fold YAML list/multiline `command:` / `entrypoint:` / `args:` entries into a single logical line.
        let yaml_block_key = is_yaml
            && ["command:", "entrypoint:", "args:"].iter().any(|k| {
                trimmed == *k
                    || trimmed.strip_prefix(k).is_some_and(|rest| {
                        rest.trim_start().starts_with('|') || rest.trim_start().starts_with('>')
                    })
            });
        if yaml_block_key {
            let base_indent = line.len() - line.trim_start().len();
            let mut acc = String::new();
            i += 1;
            let mut joined = 0usize;
            while i < raw_lines.len() && joined < 24 {
                let nl = raw_lines[i];
                let nt = nl.trim();
                if nt.is_empty() || nt.starts_with('#') {
                    i += 1;
                    continue;
                }
                let n_indent = nl.len() - nl.trim_start().len();
                if n_indent <= base_indent {
                    break;
                }
                let piece = nt
                    .strip_prefix("- ")
                    .unwrap_or(nt)
                    .trim_matches(|c| c == '"' || c == '\'');
                if !acc.is_empty() {
                    acc.push(' ');
                }
                acc.push_str(piece);
                i += 1;
                joined += 1;
            }
            if !acc.is_empty() {
                out.push((start_ln, acc));
            }
            continue;
        }

        out.push((start_ln, normalize_exec_array(trimmed)));
        i += 1;
    }

    out
}

fn line_has_non_enforcing_mode(low: &str, compact: &str) -> bool {
    low.contains("--mode off")
        || low.contains("--mode monitor")
        || low.contains("--mode observe")
        || low.contains("--mode=off")
        || low.contains("--mode=monitor")
        || low.contains("--mode=observe")
        || compact.contains("mode:\"off\"")
        || compact.contains("mode:'off'")
        || compact.contains("mode:\"monitor\"")
        || compact.contains("mode:'monitor'")
        || compact.contains("mode:\"observe\"")
        || compact.contains("mode:'observe'")
}

fn line_has_active_trust_proxy(low: &str, compact: &str) -> bool {
    if low.contains("--trust-proxy") {
        return true;
    }
    if let Some(pos) = compact.find("trustproxy:") {
        let val = &compact[pos + "trustproxy:".len()..];
        if val.starts_with("false") || val.starts_with("null") || val.starts_with("[]") {
            return false;
        }
        return true;
    }
    false
}

/// Static 10-rule (`VB001`–`VB010`) VeilBreak integration & anti-stealth hygiene auditor.
/// Pure linear scanning (zero regexes), never echoes raw secret values or raw code lines.
pub fn audit_workspace(
    jail: &WorkspaceJail,
    target_path: &Path,
    rel_label: &str,
    max_files: usize,
    min_severity: &str,
    cancel: &AtomicBool,
) -> Result<AuditWorkspaceOutput, String> {
    let min_rank = match min_severity {
        "high" => 0u8,
        "medium" => 1u8,
        "low" => 2u8,
        _ => return Err("min_severity must be 'low', 'medium', or 'high'".into()),
    };

    let cap_files = max_files.clamp(1, 5000);
    let mut files_scanned = 0usize;
    let mut dirs_visited = 0usize;
    let mut entries_visited = 0usize;
    let mut total_bytes = 0u64;
    let mut truncated = false;

    // Separate per-severity buckets prevent medium/low floods from starving high findings.
    let mut high_findings: Vec<AuditFinding> = Vec::new();
    let mut med_findings: Vec<AuditFinding> = Vec::new();
    let mut low_findings: Vec<AuditFinding> = Vec::new();
    let mut total_high = 0usize;

    let mut push_finding = |f: AuditFinding, trunc: &mut bool| match f.severity {
        "high" => {
            total_high += 1;
            if high_findings.len() < MAX_AUDIT_HIGH_FINDINGS {
                high_findings.push(f);
            } else {
                *trunc = true;
            }
        }
        "medium" => {
            if med_findings.len() < MAX_AUDIT_MED_FINDINGS {
                med_findings.push(f);
            } else {
                *trunc = true;
            }
        }
        _ => {
            if low_findings.len() < MAX_AUDIT_LOW_FINDINGS {
                low_findings.push(f);
            } else {
                *trunc = true;
            }
        }
    };

    let mut direct_mw_sites: Vec<(String, usize)> = Vec::new();
    let mut has_gate_script_tag = false;
    let mut vb_ban_files: Vec<(String, String, usize)> = Vec::new();
    let mut ps_ban_files: BTreeSet<String> = BTreeSet::new();
    let mut sign_key_sites: Vec<(String, usize)> = Vec::new();
    let mut has_verify_handoff = false;
    let mut has_reverse_proxy = false;
    let mut has_veilbreak_usage = false;
    let mut has_trust_proxy = false;
    let mut stealth_sites: Vec<(String, usize)> = Vec::new();
    let mut protect_missing_stealth_only: Vec<(String, usize)> = Vec::new();
    let mut has_custom_element = false;

    let mut stack: Vec<(std::path::PathBuf, usize)> = Vec::new();
    let mut files_to_scan: Vec<std::path::PathBuf> = Vec::new();
    if target_path.is_file() {
        files_to_scan.push(target_path.to_path_buf());
    } else {
        stack.push((target_path.to_path_buf(), 0));
        while let Some((dir, depth)) = stack.pop() {
            if cancel.load(Ordering::Acquire) {
                return Err("audit cancelled".into());
            }
            if dirs_visited >= MAX_AUDIT_DIRS || entries_visited >= MAX_AUDIT_ENTRIES {
                truncated = true;
                break;
            }
            // Re-verify queued directory is still a non-symlink real dir before read_dir.
            let Ok(dmeta) = fs::symlink_metadata(&dir) else {
                truncated = true;
                continue;
            };
            if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
                continue;
            }
            dirs_visited += 1;
            let Ok(rd) = fs::read_dir(&dir) else {
                truncated = true;
                continue;
            };
            let is_workspace_root = dir == jail.root();
            let mut entries = Vec::new();
            for item in rd {
                if cancel.load(Ordering::Acquire) {
                    return Err("audit cancelled".into());
                }
                if entries_visited >= MAX_AUDIT_ENTRIES {
                    truncated = true;
                    break;
                }
                entries_visited += 1;
                match item {
                    Ok(ent) => entries.push(ent),
                    Err(_) => truncated = true,
                }
            }
            entries.sort_by_key(|e| e.file_name());
            let mut subdirs = Vec::new();
            for ent in entries {
                let Ok(ft) = ent.file_type() else {
                    truncated = true;
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let p = ent.path();
                if ft.is_dir() {
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        if !is_skipped_audit_dir(name, is_workspace_root) {
                            if depth >= MAX_AUDIT_DEPTH
                                || dirs_visited + stack.len() + subdirs.len() >= MAX_AUDIT_DIRS
                            {
                                truncated = true;
                            } else {
                                subdirs.push((p, depth + 1));
                            }
                        }
                    }
                } else if ft.is_file() && is_scannable_ext(&p) {
                    if files_to_scan.len() >= cap_files {
                        truncated = true;
                        break;
                    }
                    files_to_scan.push(p);
                }
            }
            for sub in subdirs.into_iter().rev() {
                stack.push(sub);
            }
            if truncated
                && (files_to_scan.len() >= cap_files || entries_visited >= MAX_AUDIT_ENTRIES)
            {
                break;
            }
        }
    }

    for file_path in files_to_scan {
        if cancel.load(Ordering::Acquire) {
            return Err("audit cancelled".into());
        }
        let Ok((bytes, _)) = jail.read_regular_file_confined(&file_path, MAX_AUDIT_FILE_BYTES)
        else {
            truncated = true;
            continue;
        };
        if total_bytes.saturating_add(bytes.len() as u64) > MAX_AUDIT_TOTAL_BYTES {
            truncated = true;
            break;
        }
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        let Ok(text) = std::str::from_utf8(&bytes) else {
            truncated = true;
            continue;
        };
        files_scanned += 1;
        let rel = sanitize_untrusted_text(&jail.relative_posix(&file_path), 256);
        let fname_low = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        let is_pkg_json = fname_low == "package.json";
        let is_test_file = is_test_path(&rel);
        let is_yaml = matches!(
            file_path
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("yml" | "yaml")
        );

        if !is_test_file && is_reverse_proxy_filename(&fname_low) {
            has_reverse_proxy = true;
        }

        let comment_style = comment_style_for_path(&file_path);
        let logical_lines = collect_logical_lines(text, is_yaml, comment_style);
        let file_mentions_vb = logical_lines.iter().any(|(_, t)| {
            let l = t.to_ascii_lowercase();
            l.contains("veilbreak") || l.contains("<veil-break")
        });
        let file_mentions_ps = logical_lines
            .iter()
            .any(|(_, t)| t.to_ascii_lowercase().contains("proxysnare"));
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum BlockOwner {
            VeilBreak,
            ProxySnare,
        }
        let mut last_vb_ctx_line: Option<usize> = None;
        let mut active_owner: Option<BlockOwner> = None;

        for (ln, trimmed) in logical_lines {
            let low = trimmed.to_ascii_lowercase();
            let compact = normalize_compact_props(&low);

            if !is_test_file {
                let line_is_ps = line_has_ps_call(&low);
                let line_is_vb = line_has_vb_call(&low);
                if line_is_ps && !line_is_vb {
                    active_owner = Some(BlockOwner::ProxySnare);
                } else if line_is_vb && !line_is_ps {
                    active_owner = Some(BlockOwner::VeilBreak);
                }
                if low.contains("veilbreak") || low.contains("<veil-break") {
                    has_veilbreak_usage = true;
                    last_vb_ctx_line = Some(ln);
                }
                if !is_pkg_json
                    && (low.contains("proxy_pass")
                        || low.contains("reverse_proxy")
                        || low.contains("nginx")
                        || low.contains("caddy")
                        || low.contains("traefik")
                        || low.contains("haproxy")
                        || low.contains("cloudflared"))
                {
                    has_reverse_proxy = true;
                }
                if low.contains("/gate.js") && low.contains("<script") {
                    has_gate_script_tag = true;
                }
                if low.contains("verifyupstreamverifiedheader")
                    || low.contains("vs_veilbreak_key")
                    || low.contains("--require-veilbreak-key")
                {
                    has_verify_handoff = true;
                }
                if low.contains("<veil-break") {
                    has_custom_element = true;
                }
                if line_has_active_trust_proxy(&low, &compact) {
                    has_trust_proxy = true;
                }
            }

            // VB001: mode off/monitor/observe in non-test VeilBreak config (scoped to nearby VeilBreak context)
            let in_vb_ctx = low.contains("veilbreak")
                || last_vb_ctx_line.is_some_and(|l| ln.saturating_sub(l) <= 15);
            if !is_test_file && in_vb_ctx && line_has_non_enforcing_mode(&low, &compact) {
                push_finding(
                    AuditFinding {
                        rule: "VB001",
                        severity: "high",
                        file: rel.clone(),
                        line: Some(ln),
                        message: "VeilBreak is configured in non-enforcing mode (off/monitor/observe).",
                        remediation: "Switch production configs to --mode balanced (public/mobile) or --mode strict (protected APIs).",
                    },
                    &mut truncated,
                );
            }

            // VB002: --upstream-sign-key on argv or literal string at upstreamSignKey: value position
            let has_literal_sign_key = compact.match_indices("upstreamsignkey:").any(|(idx, _)| {
                let val_pos = idx + "upstreamsignkey:".len();
                match compact.as_bytes().get(val_pos) {
                    Some(b'"' | b'\'') => true,
                    Some(b'`') => {
                        let rest = &compact[val_pos + 1..];
                        let end = find_closing_backtick(rest);
                        !rest[..end].contains("${")
                    }
                    _ => false,
                }
            });
            if !is_test_file && (low.contains("--upstream-sign-key") || has_literal_sign_key) {
                push_finding(
                    AuditFinding {
                        rule: "VB002",
                        severity: "high",
                        file: rel.clone(),
                        line: Some(ln),
                        message: "Upstream signing key appears on CLI argv or as a hardcoded literal.",
                        remediation: "Pass a >=32-byte key exclusively via the VEILBREAK_UPSTREAM_SIGN_KEY environment variable.",
                    },
                    &mut truncated,
                );
            }

            // VB003: Wildcard trustProxy (gated to non-test + proxy-trust context to avoid nginx/firewall FPs)
            let has_trust_ctx = low.contains("trustproxy")
                || compact.contains("trustproxy:")
                || low.contains("--trust-proxy")
                || low.contains("trust proxy");
            if !is_test_file
                && has_trust_ctx
                && (compact.contains("trustproxy:true")
                    || compact.contains("trustproxy:\"*\"")
                    || compact.contains("trustproxy:'*'")
                    || low.contains("--trust-proxy *")
                    || low.contains("--trust-proxy=*")
                    || low.contains("0.0.0.0/0")
                    || low.contains("::/0")
                    || (file_mentions_vb
                        && (compact.contains("trustproxy',true")
                            || compact.contains("trustproxy\",true"))))
            {
                push_finding(
                    AuditFinding {
                        rule: "VB003",
                        severity: "high",
                        file: rel.clone(),
                        line: Some(ln),
                        message: "Wildcard proxy trust allows attackers to spoof X-Forwarded-For and bypass IP bans.",
                        remediation: "Configure explicit reverse-proxy IP/CIDR allowlists (e.g. 127.0.0.1,10.0.0.0/8).",
                    },
                    &mut truncated,
                );
            }

            // VB004: ALLOW_PLAYWRIGHT dev bypass outside tests
            if !is_test_file && trimmed.contains("ALLOW_PLAYWRIGHT") {
                push_finding(
                    AuditFinding {
                        rule: "VB004",
                        severity: "high",
                        file: rel.clone(),
                        line: Some(ln),
                        message: "ALLOW_PLAYWRIGHT dev bypass reference detected in non-test code.",
                        remediation: "Remove all Playwright/headless bypass flags from production code and deployment configs.",
                    },
                    &mut truncated,
                );
            }

            // VB005 tracker: direct createVeilBreakMiddleware usage
            if !is_test_file
                && trimmed.contains("createVeilBreakMiddleware")
                && direct_mw_sites.len() < MAX_TRACKER_ENTRIES
            {
                direct_mw_sites.push((rel.clone(), ln));
            }

            // VB006 tracker: --ban-file / persistPath / banStorePath across veilbreak vs proxysnare
            if !is_test_file {
                let bf_opt = extract_flag_value(&trimmed, "--ban-file")
                    .or_else(|| extract_js_prop_string(&trimmed, "persistPath"))
                    .or_else(|| extract_js_prop_string(&trimmed, "banStorePath"));
                if let Some(bf) = bf_opt {
                    let owner = if line_has_ps_call(&low) && !line_has_vb_call(&low) {
                        Some(BlockOwner::ProxySnare)
                    } else if line_has_vb_call(&low) && !line_has_ps_call(&low) {
                        Some(BlockOwner::VeilBreak)
                    } else if active_owner.is_some() {
                        active_owner
                    } else if file_mentions_ps && !file_mentions_vb {
                        Some(BlockOwner::ProxySnare)
                    } else if file_mentions_vb && !file_mentions_ps {
                        Some(BlockOwner::VeilBreak)
                    } else {
                        None
                    };
                    match owner {
                        Some(BlockOwner::ProxySnare)
                            if ps_ban_files.len() < MAX_TRACKER_ENTRIES =>
                        {
                            ps_ban_files.insert(bf);
                        }
                        Some(BlockOwner::VeilBreak) if vb_ban_files.len() < MAX_TRACKER_ENTRIES => {
                            vb_ban_files.push((bf, rel.clone(), ln));
                        }
                        _ => {}
                    }
                }
            }

            // VB007: veilbreak protect missing --no-playground, --no-debug-headers, or --stealth
            let is_vb_protect = low.contains("veilbreak")
                && (low.contains(" protect ") || low.ends_with(" protect"));
            if !is_test_file && is_vb_protect {
                let missing_core =
                    !low.contains("--no-playground") || !low.contains("--no-debug-headers");
                let missing_stealth = !low.contains("--stealth");
                if missing_core {
                    push_finding(
                        AuditFinding {
                            rule: "VB007",
                            severity: "medium",
                            file: rel.clone(),
                            line: Some(ln),
                            message: "Production `veilbreak protect` command is missing --stealth, --no-playground, or --no-debug-headers.",
                            remediation: "Add `--stealth --no-playground --no-debug-headers` to hide client globals, disable playground, and suppress debug headers.",
                        },
                        &mut truncated,
                    );
                } else if missing_stealth
                    && protect_missing_stealth_only.len() < MAX_TRACKER_ENTRIES
                {
                    protect_missing_stealth_only.push((rel.clone(), ln));
                }
            }

            // VB008 tracker: upstream signing enabled
            if !is_test_file
                && (trimmed.contains("VEILBREAK_UPSTREAM_SIGN_KEY")
                    || trimmed.contains("upstreamSignKey"))
                && sign_key_sites.len() < MAX_TRACKER_ENTRIES
            {
                sign_key_sites.push((rel.clone(), ln));
            }

            // VB010 tracker: stealth mode enabled
            if !is_test_file
                && (low.contains("--stealth") || compact.contains("stealthmode:true"))
                && (low.contains("veilbreak") || file_mentions_vb)
                && stealth_sites.len() < MAX_TRACKER_ENTRIES
            {
                stealth_sites.push((rel.clone(), ln));
            }
        }
    }

    // Only flag missing --stealth on `veilbreak protect` when <veil-break> custom elements are NOT used (avoids VB007/VB010 catch-22).
    if !has_custom_element {
        for (file, ln) in protect_missing_stealth_only {
            push_finding(
                AuditFinding {
                    rule: "VB007",
                    severity: "medium",
                    file,
                    line: Some(ln),
                    message: "Production `veilbreak protect` command is missing --stealth.",
                    remediation: "Add `--stealth` to hide client globals and enable silent block handling (unless using `<veil-break>` widgets).",
                },
                &mut truncated,
            );
        }
    }

    if !direct_mw_sites.is_empty() && !has_gate_script_tag {
        for (file, ln) in direct_mw_sites.into_iter().take(5) {
            push_finding(
                AuditFinding {
                    rule: "VB005",
                    severity: "high",
                    file,
                    line: Some(ln),
                    message: "Direct createVeilBreakMiddleware detected without a <script src=\"/__veilbreak/gate.js\"> tag in HTML templates.",
                    remediation: "Direct middleware does not auto-inject HTML; add `<script src=\"/__veilbreak/gate.js\" data-mode=\"balanced\" data-block-page=\"false\"></script>`.",
                },
                &mut truncated,
            );
        }
    }

    for (bf, file, ln) in vb_ban_files {
        if ps_ban_files.contains(&bf) {
            push_finding(
                AuditFinding {
                    rule: "VB006",
                    severity: "high",
                    file,
                    line: Some(ln),
                    message: "VeilBreak and ProxySnare share the same --ban-file path, which causes atomic-rename clobbering.",
                    remediation: "Assign distinct --ban-file paths (e.g. veilbreak-bans.json and proxysnare-bans.json).",
                },
                &mut truncated,
            );
        }
    }

    if !sign_key_sites.is_empty() && !has_verify_handoff {
        if let Some((file, ln)) = sign_key_sites.first() {
            push_finding(
                AuditFinding {
                    rule: "VB008",
                    severity: "medium",
                    file: file.clone(),
                    line: Some(*ln),
                    message: "VEILBREAK_UPSTREAM_SIGN_KEY is configured without upstream X-VeilBreak-Verified verification.",
                    remediation: "Verify X-VeilBreak-Verified on the upstream via verifyUpstreamVerifiedHeader() or `vibe-slayer serve --require-veilbreak-key`.",
                },
                &mut truncated,
            );
        }
    }

    if has_veilbreak_usage && has_reverse_proxy && !has_trust_proxy {
        push_finding(
            AuditFinding {
                rule: "VB009",
                severity: "medium",
                file: sanitize_untrusted_text(rel_label, 128),
                line: None,
                message: "Reverse proxy config detected alongside VeilBreak without explicit trustProxy IP/CIDR allowlists.",
                remediation: "Pass explicit proxy CIDRs via `--trust-proxy 127.0.0.1,10.0.0.0/8` or `trustProxy: [...]`.",
            },
            &mut truncated,
        );
    }

    if !stealth_sites.is_empty() && has_custom_element {
        if let Some((file, ln)) = stealth_sites.first() {
            push_finding(
                AuditFinding {
                    rule: "VB010",
                    severity: "low",
                    file: file.clone(),
                    line: Some(*ln),
                    message: "Stealth mode is enabled alongside <veil-break> custom elements, which stealth mode disables.",
                    remediation: "Either remove <veil-break> tags in stealth mode or disable --stealth when gating widgets via <veil-break>.",
                },
                &mut truncated,
            );
        }
    }

    let mut findings = high_findings;
    findings.extend(med_findings);
    findings.extend(low_findings);
    findings.sort_by(|a, b| {
        severity_rank(a.severity)
            .cmp(&severity_rank(b.severity))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.unwrap_or(0).cmp(&b.line.unwrap_or(0)))
            .then_with(|| a.rule.cmp(b.rule))
    });

    let filtered: Vec<AuditFinding> = findings
        .into_iter()
        .filter(|f| severity_rank(f.severity) <= min_rank)
        .collect();
    let mut high = 0usize;
    let mut medium = 0usize;
    let mut low = 0usize;
    for f in &filtered {
        match f.severity {
            "high" => high += 1,
            "medium" => medium += 1,
            _ => low += 1,
        }
    }
    let total_findings = filtered.len();
    let capped: Vec<AuditFinding> = filtered.into_iter().take(100).collect();
    if total_findings > capped.len() {
        truncated = true;
    }

    Ok(AuditWorkspaceOutput {
        ok: total_high == 0,
        root_rel: sanitize_untrusted_text(rel_label, 128),
        files_scanned,
        total_findings,
        truncated,
        counts: AuditCounts { high, medium, low },
        findings: capped,
    })
}

fn extract_flag_value(line: &str, flag: &str) -> Option<String> {
    let idx = line.find(flag)?;
    let rest = line[idx + flag.len()..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let tok = if let Some(q) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
        let after = &rest[1..];
        let end = after.find(q)?;
        after[..end].trim()
    } else {
        rest.split_whitespace()
            .next()?
            .trim_matches(|c| matches!(c, ',' | ';'))
    };
    if tok.is_empty() {
        None
    } else {
        Some(tok.to_string())
    }
}

fn extract_js_prop_string(line: &str, key: &str) -> Option<String> {
    let idx = line.find(key)?;
    let mut rest = line[idx + key.len()..].trim_start();
    if let Some(after_q) = rest.strip_prefix('"').or_else(|| rest.strip_prefix('\'')) {
        rest = after_q.trim_start();
    }
    let rest = rest.strip_prefix(':')?.trim_start();
    let quote = rest.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let inner = &rest[1..];
    let end = inner.find(quote)?;
    let val = inner[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}
