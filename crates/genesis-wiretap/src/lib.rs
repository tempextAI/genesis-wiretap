#![recursion_limit = "256"]

//! genesis-wiretap — the official protocol debugging tool for Genesis and
//! opencode TUI, web UI, and agent applications.
//!
//! One canonical service core, transport adapters, and one wire-event schema
//! (`log::WireEvent`, JSONL). Primary surfaces include:
//! - **proxy**: transparent capture proxy between any client and a server,
//!   with a live scrollable console at `/__wiretap/`;
//! - **console**: serve a replay console over an existing capture file;
//! - **compare**: replay a request list against two servers and diff every
//!   response with the WP-A4 comparator semantics (canonical JSON, decoded
//!   cursors, header allowlist).
//! - **service adapters**: CLI, MCP stdio, and a TLS-capable HTTP/OpenAPI plus
//!   Streamable HTTP MCP sidecar.
//!
//! Logs from the TS capture tooling
//! (`packages/opencode/test/port-capture/dual-wire-capture.ts`) share the
//! schema and replay in the same console.

pub mod atomic_io;
pub(crate) mod bounded_io;
pub mod capture;
mod child_io;
pub mod compare;
pub mod compare_runner;
pub mod connectors;
pub mod contracts;
pub mod doctor;
pub mod export;
pub mod http_client;
pub mod inspect;
pub mod intercept;
pub mod log;
#[cfg(feature = "gmcp-sidecar")]
pub mod mcp;
pub mod mcp_client;
#[cfg(feature = "gmcp-sidecar")]
pub mod mcp_provider;
pub mod output;
pub mod plugin_fixture;
pub mod plugin_host;
pub mod plugin_sdk;
pub mod provider_streams;
pub mod proxy;
pub mod replay;
pub mod rules;
pub mod runner;
pub mod sanitize;
mod schema;
pub mod security;
pub mod server;
pub mod service;
#[cfg(feature = "gmcp-sidecar")]
pub mod sidecar;
pub mod stdio;
pub mod tail;
pub mod tls_ca;
#[cfg(feature = "tui")]
pub mod tui;
