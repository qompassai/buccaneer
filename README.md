# buccaneer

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
