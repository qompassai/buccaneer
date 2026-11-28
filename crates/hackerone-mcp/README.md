# hackerone-mcp

A read-only HackerOne MCP server for the qompassai/redteam
workflow, written in Rust on the fleet's rmcp pin (D-113,
modern protocol era only — 2026-07-28).

It lives in the buccaneer repository (`crates/hackerone-mcp`) as
buccaneer's HackerOne data arm — public program/scope reads and
disclosed-report search for scope declaration and findings work,
plus the account's own programs/reports behind credentials
(Owner ruling 2026-11-28: the connector belongs in buccaneer; it
was briefly a standalone repo the same morning).

Seven tools, all reads. Four are keyless, against HackerOne's
public GraphQL endpoint and the public report JSON resource:

| Tool | Purpose |
|---|---|
| `search_disclosed_reports` | Hacktivity disclosed-report search (duplicate checks, technique precedent); capped at 50 results per call |
| `get_program` | A public program's bounty figures and state |
| `get_program_scope` | A public program's structured scope and policy text |
| `get_report` | A disclosed report's write-up body and public metadata |

Three are keyed, against the Hacker API, and are listed only
while credentials are configured:

| Tool | Purpose |
|---|---|
| `list_my_programs` | Programs the account can see, private invitations included |
| `get_my_program` | One program's policy and full scope as the account sees it |
| `list_my_reports` | The account's own reports and their states |

There is no mutation path anywhere in the server: no tool
submits, edits, or deletes anything on HackerOne.

## Credentials

The Hacker API identifier + token pair lives in `pass`. Entries
are tried in order: `HACKERONE_PASS_ENTRY` when set (exclusive),
then `hackerone/api`, then `api/h1`. Accepted layouts: one line
`identifier:token`; two lines (identifier, then token); or a
labelled identifier line plus a bare token line. An entry holding
one bare line is read as the token alone (the store's current
entries are in this shape); the identifier then comes from the
`HACKERONE_API_IDENTIFIER` environment variable.

When no pair can be loaded — a missing entry or a locked GPG
agent, the normal state of a non-interactive session — the
server still starts and serves the four keyless tools; the
keyed tools stay unlisted, and a keyed call that somehow arrives
gets a structured refusal. Credential values are never logged.

## Build and run

```bash
# from the buccaneer repository root:
cargo build --release -p hackerone-mcp
cargo test -p hackerone-mcp
./target/release/hackerone-mcp            # serve MCP on stdio
./target/release/hackerone-mcp --version
```

Sessions open with `server/discover`. Legacy `initialize`
contact is refused at the stdio front door with the typed
`-32022` unsupported-version error naming 2026-07-28.
