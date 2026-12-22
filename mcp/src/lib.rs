//! `veilbreak-mcp` — High-performance, 100% read-only, `#![forbid(unsafe_code)]`
//! Rust Model Context Protocol (MCP) server for VeilBreak.

#![forbid(unsafe_code)]

pub mod domain;
pub mod fs_jail;
pub mod protocol;
pub mod sanitize;
pub mod server;
pub mod tools;
pub mod transport;

pub use server::{serve_stdio, McpConfig, ProtocolEngine};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
