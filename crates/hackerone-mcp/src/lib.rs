//! hackerone-mcp: a read-only HackerOne MCP server (rmcp, modern
//! protocol era only — 2026-07-28) serving the qompassai/redteam
//! workflow.
//!
//! Seven tools, all reads: four keyless against HackerOne's public
//! GraphQL endpoint and the public report JSON resource, three
//! keyed against the Hacker API for the account's own programs and
//! reports. The keyed tools exist in the catalog only while
//! credentials are configured; credentials live in `pass` and are
//! never logged. There is no mutation path anywhere in the server:
//! no tool submits, edits, or deletes anything on HackerOne.

pub mod app;
pub mod client;
pub mod creds;
pub mod guard;
pub mod server;
pub mod tools;
