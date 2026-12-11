# buccaneer

mcp-name: ai.qompass/buccaneer
<a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="License: Apache 2.0"></a>
<a href="https://crates.io/crates/buccaneer"><img src="https://img.shields.io/crates/v/buccaneer.svg" alt="crates.io"></a>
<a href="https://registry.modelcontextprotocol.io/v0/servers/ai.qompass%2Fbuccaneer/versions"><img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fregistry.modelcontextprotocol.io%2Fv0%2Fservers%2Fai.qompass%252Fbuccaneer%2Fversions&query=%24.servers%5B0%5D.server.version&label=MCP%20Registry" alt="MCP Registry"></a>

An autonomous AI penetration-testing agent written in Rust —
rose-local models by default, a deterministic authorization gate
over declared scope, MCP-native tooling, and no telemetry.

Status: the name is reserved on crates.io (v0.1.0); implementation
is in development. Releases publish via crates.io Trusted
Publishing (OpenID Connect) from this repository.

## Repository layout

- `src/` — the `buccaneer` crate itself (name reservation;
  implementation in development).
- `crates/hackerone-mcp/` — buccaneer's HackerOne data arm: a
  read-only MCP server (7 tools, rmcp, protocol 2026-07-28) for
  public program/scope reads, disclosed-report search, and the
  account's own programs/reports behind `pass`-held credentials.
  No tool submits, edits, or deletes anything on HackerOne.

License: Apache-2.0
