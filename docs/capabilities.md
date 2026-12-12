# Capability doc — buccaneer

- **Server:** hackerone 0.1.0 (`ai.qompass/buccaneer`)
  - **Naming, plainly:** the fleet name and registry name are **buccaneer** (`ai.qompass/buccaneer`, `/opt/buccaneer`); the live server names itself **hackerone** in `server/discover`; the binary and the crate are **hackerone-mcp**; the agent card's display name is "Hackerone".
  - This doc uses *buccaneer* for the server as a fleet member and *hackerone* where it quotes the live surface.
- **Implementation:** rmcp
- **Protocol era:** 2026-07-28
- **Transport:** stdio
- **Surface of record:**
  - The installed server at `/opt/buccaneer/bin/hackerone-mcp` (gunsmith specs generated from source commit `5eac27c`)
  - This repo's source (`crates/hackerone-mcp/` in the buccaneer repo; `main` tip `76c3180` carries the `5eac27c` landing merge, and its shape-cure commit states no code change)
- **Probe basis: LIVE** (2026-12-11)
  - `server/discover`, `tools/list`, `prompts/list`, `resources/list`, and `resources/templates/list` were sent to the installed binary over stdio; list/discover calls only — no report searches were run.
  - The probe ran without configured HackerOne credentials, so the live `tools/list` is the four-tool public catalog; the three credential-gated tools are documented from source (`crates/hackerone-mcp/src/server.rs`, `tool_definitions(configured)`) and are marked as such wherever they appear.
- **Evidence rule:** every claim below traces to that live probe or to source in this tree — file named where it matters.
- **Scope:** this doc is descriptive and prescriptive only; it changes no code.

---

## Format spec — the fixed section set for every fleet capability doc

- Every fleet MCP server carries one capability doc in its repo's docs, following this exact section set, in this order:
  - **0. Header**
    - Server name, version, registry name, implementation, protocol era, transport
    - The surface of record (installed binary / card / specs) and the date of the probe the doc rests on
    - Example:
    ```markdown
    # Capability doc — buccaneer

    - **Server:** hackerone 0.1.0 (`ai.qompass/buccaneer`)
    - **Implementation:** rmcp
    - **Protocol era:** 2026-07-28
    - **Transport:** stdio
    - **Surface of record:** the installed server at `/opt/buccaneer/bin/hackerone-mcp` (probe date 2026-12-11)
    ```
  - **1. Instructions**
    - The server's `instructions` string, drafted to the surveyed pattern (see the fleet instructions survey)
    - First line ≤ 250 chars carrying the key rule (some clients show only the first 250 chars of a deferred server's first line)
    - Call rules paired with skip rules
    - Failure behaviour stated
    - Total ≤ 2,048 chars (the known client truncation ceiling)
    - The doc prints the string verbatim and its two counts
    - Example (excerpt — the string as entered, first and last lines shown):
    ```json
    "instructions": "Use buccaneer for HackerOne data only: search disclosed reports before writing a report and check a program's scope before touching any asset — this server is read-only, so no submission or change ever goes through it.\n…\nEvery failure returns as an isError result carrying {\"error\": message} — read the message and stop."
    ```
  - **2. Capability declarations**
    - Field by field, alphabetical (completions, experimental, extensions, logging, prompts, resources, tools)
    - Current declaration (from a live discover/probe or the code)
    - Recommended declaration
    - The behaviour that backs it — or why it stays undeclared
    - No recommended declaration without the behaviour that backs it
    - Example (one field, entered as buccaneer enters it):
    ```json
    "resources": {}
    ```
    - Example (the field's doc entry):
    ```markdown
    - **Current:** declared `{}`
    - **Recommended:** keep `{}`
    - **Why:** `resources/list` returns exactly one resource and `read_resource` renders it from live state; no `subscribe` (no update notifications exist) and no `listChanged` (the list is static per build).
    ```
  - **3. Per-tool annotations**
    - A table over *every* tool from a live `tools/list`
    - The four hints (readOnly, destructive, idempotent, openWorld)
    - Current value (or "unset → spec default") and recommended value
    - Each justified by what the tool does in code
    - The meaning of each hint, with its spec citation
    - Example (one tool's row, and the profile it comes from):
    ```markdown
    | get_program | T | F | T | T | A public program's bounty figures and state, read from HackerOne's public GraphQL. |
    ```
    ```json
    "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": true }
    ```
  - **4. Completions candidates**
    - Which prompt arguments / resource-template variables should complete, and from which server-held set
    - If no surface exists where completions apply, the doc says so plainly, with the evidence
    - Example (the exchange a candidate would serve):
    ```json
    → { "method": "completion/complete",
        "params": {
          "ref": { "type": "ref/prompt", "name": "triage" },
          "argument": { "name": "program", "value": "git" } } }

    ← { "result": { "completion": {
          "values": ["gitlab"],
          "total": 1, "hasMore": false } } }
    ```
    - Example (the no-surface verdict, as this doc states it in §4):
    ```markdown
    - **Verdict: none.** Live `prompts/list` answers `-32601` (no prompts exist) and `resources/templates/list` answers `-32601`; the single resource is a fixed URI with no template variables — there is no argument surface a `completion/complete` handler could serve.
    ```
  - **5. Structured-output candidates**
    - Which tools should declare `outputSchema` and return `structuredContent` (schema shape sketched for the top candidates)
    - Which stay text, and why
    - Example (one candidate's declaration):
    ```json
    "outputSchema": { "type": "object", "properties": { "total_matches": { "type": "integer" }, "returned": { "type": "integer" }, "reports": { "type": "array" } }, "required": ["returned", "reports"] }
    ```
  - **6. Gaps summary**
    - The delta between current and recommended, ordered by value
    - The implementation backlog this doc creates
    - Example (one gap entry):
    ```markdown
    - **1. No `instructions`.**
      - The highest-leverage gap: every client session currently meets buccaneer as a bare tool list, and the catalog itself changes with credential state without any explanation on the wire.
      - Fix: set the §1 string in `get_info`. One string, no surface change.
    ```

---

## 1. Instructions

- **Current state: none.**
  - A live `server/discover` against the installed server returns `supportedVersions`, `capabilities`, and server info under `_meta` (`io.modelcontextprotocol/serverInfo`: name `hackerone`, version `0.1.0`) — no `instructions`.
  - In source, `get_info` (`crates/hackerone-mcp/src/server.rs`, `impl ServerHandler for HackerOneServer`) sets protocol version, capabilities, and server info only; no instructions are set anywhere in the tree.
- **Counts:** 1,579 chars total; first line 218 chars.
- **Cite:** [MCP schema — `instructions` on the discover/initialize result](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter:**

```json
"instructions": "Use buccaneer for HackerOne data only: search disclosed reports before writing a report and check a program's scope before touching any asset — this server is read-only, so no submission or change ever goes through it.\nBuccaneer is the estate HackerOne MCP server (live server name: hackerone; registry name: ai.qompass/buccaneer). Four tools are always listed: search_disclosed_reports, get_program, get_program_scope, get_report. Three more — list_my_programs, get_my_program, list_my_reports — appear only while a HackerOne credential pair is configured from pass; their absence means credentials are unavailable, not that the tools do not exist.\nCall search_disclosed_reports before drafting a report on a program, to catch duplicates and find disclosed precedent for a bug class; call get_program_scope before touching any asset, and get_program for a program's bounty figures and state; call get_report for one disclosed report, by exactly one of id or url, never both.\nIf the question is not about HackerOne programs, scope, or reports, do not call this server at all.\nProgram handles and report ids are exact values from HackerOne or from a prior result of this server. If a handle or id does not resolve, re-check it at the source; never invent, guess, or approximate one.\nEvery failure returns as an isError result carrying {\"error\": message} — read the message and stop. A \"HackerOne credentials unavailable\" refusal names the expected pass entries (hackerone/api, then api/h1) and the reason; do not retry it in a loop and never attempt a keyed call by another route."
```

- **Drafting notes** — each forced by the live surface or the source:
  - The catalog is credential-dependent by construction (`tool_definitions(configured)` in `src/server.rs`; unit tests `catalog_without_credentials_is_the_four_public_tools` / `catalog_with_credentials_is_all_seven`): the string states the rule, because a client otherwise cannot tell a four-tool server from a seven-tool one.
  - The read-only rule is the server's founding constraint: dispatch answers any mutation-shaped name (`submit_report`, `create_report`, `update_report`, `delete_report`, `close_report`, `add_comment`) as an `unknown tool` error (test `no_mutation_shaped_tool_exists`).
  - The credential refusal shape is quoted from `call_tool` in `src/server.rs`: `{"error": "HackerOne credentials unavailable", "detail": …, "expected_pass_entries": ["hackerone/api", "api/h1"]}` (the `DEFAULT_ENTRIES` in `src/creds.rs`).

## 2. Capability declarations

- **Source:** the live `server/discover` result (installed server, 2026-12-11).
- **Current declarations, as returned:**

```json
"capabilities": {
  "extensions": { "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] } },
  "resources": {},
  "tools": {}
}
```

- **Net:**
  - The declared set is honest for the surface the probe could see.
  - Two qualifications, both in §6: the `tools` object carries no `listChanged` although the catalog varies with credential state, and `prompts/list` / `resources/templates/list` answer `-32601` instead of empty lists.
  - The capability-class gap proper is not in this object — it is the missing `instructions` (§1), which the era carries on the discover result, not inside `capabilities`.

### completions

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - No surface exists for completions to attach to: live `prompts/list` answers `-32601` and `resources/templates/list` answers `-32601` (see §4).
  - Declaring it would promise a handler with nothing to complete.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (only if a surface existed — buccaneer enters nothing):

```json
"completions": {}
```

### experimental

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server offers no experimental, non-standard capability.
  - Everything it does is in the era's core surface or the one declared extension.
- **Cite:** [MCP schema — `experimental` capability map](https://modelcontextprotocol.io/specification/2026-07-28/schema)
- **What you enter** (buccaneer enters nothing):

```json
"experimental": {}
```

### extensions

- **Current:** `io.modelcontextprotocol/ui` with `mimeTypes: ["text/html;profile=mcp-app"]`
- **Recommended:** keep, unchanged
- **Why:**
  - Backed in code: `crates/hackerone-mcp/src/app.rs` serves the triage board as the `ui://hackerone/triage-board` resource.
  - `search_disclosed_reports`' tool definition carries the `_meta.ui.resourceUri` link (verified live in `tools/list`).
  - Verified live: the resource is in `resources/list`, with an empty-domain CSP in its `_meta.ui`.
- **Cite:** [MCP — Extensions overview](https://modelcontextprotocol.io/extensions/overview)
- **What you enter:**

```json
"extensions": { "io.modelcontextprotocol/ui": { "mimeTypes": ["text/html;profile=mcp-app"] } }
```

### logging

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server emits no `notifications/message`; its diagnostics go to stderr.
  - Logging is also deprecated in the 2026-07-28 era.
  - Nothing to declare.
- **Cite:** [MCP — Logging](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/logging)
- **What you enter** (buccaneer enters nothing):

```json
"logging": {}
```

### prompts

- **Current:** undeclared
- **Recommended:** stay undeclared
- **Why:**
  - The server defines no prompts; the handler does not implement `list_prompts`, so a live `prompts/list` answers `-32601` ("method not found") rather than an empty list — a wire-shape defect, not a declaration defect (see §6).
  - Its guidance to callers belongs in `instructions` (§1), not in prompt templates it does not have.
- **Cite:** [MCP — Prompts](https://modelcontextprotocol.io/specification/2026-07-28/server/prompts)
- **What you enter** (buccaneer enters nothing):

```json
"prompts": { "listChanged": false }
```

### resources

- **Current:** declared `{}`
- **Recommended:** keep `{}`
- **Why:**
  - Backed: `list_resources` returns exactly one resource (the triage board, `ui://hackerone/triage-board`) and `read_resource` renders it at read time from a bounded triage snapshot; any other URI is an `invalid_params` error naming the URI.
  - No `subscribe` — no resource-update notifications exist.
  - No `listChanged` — the list is one static entry per build; both flags correctly absent.
- **Cite:** [MCP — Resources](https://modelcontextprotocol.io/specification/2026-07-28/server/resources)
- **What you enter:**

```json
"resources": {}
```

### tools

- **Current:** declared `{}`
- **Recommended:** keep `{}`, with the §6 qualification recorded
- **Why:**
  - Backed: tools are served from compiled-in definitions (`tool_definitions()` in `src/server.rs`).
  - Qualification: unlike most fleet servers, this catalog is *not* fixed per build — it is a function of credential state (four public tools, plus three keyed tools while a credential pair is configured), and `list_tools` re-evaluates that state on every call.
  - No `listChanged` is declared and no list-changed notification is sent, so a client that caches `tools/list` can hold a stale catalog across a credential-state change; the declaration is accurate about notifications, and §6 carries the fix options.
- **Cite:** [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter:**

```json
"tools": {}
```

## 3. Per-tool annotations

- **Source:** live `tools/list` against the installed server — **4 tools** in the uncredentialed probe, every one carrying all four hints explicitly — plus the 3 credential-gated tools from source, which the same code path defines.
- **In source:** one blanket helper in `crates/hackerone-mcp/src/server.rs`:
  - `read_only()` = readOnly T / destructive F / idempotent T / openWorld T, applied to every tool by the `tool()` constructor.
  - The test `every_tool_is_annotated_read_only` asserts the profile over the full seven-tool catalog.
- **Defaults:** "spec default" never applies, because nothing is unset.
- **Cite:** [MCP — Tools (annotations)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)
- **What you enter — the one profile this server has:**

```json
"annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": true }
```

- **What each hint means** (spec wording, [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)):
  - **`readOnlyHint`** — if true, the tool does not modify its environment.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`destructiveHint`** — if true, the tool may perform destructive updates to its environment; if false, the tool performs only additive updates.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`idempotentHint`** — if true, calling the tool repeatedly with the same arguments will have no additional effect on its environment.
    - Meaningful only when `readOnlyHint` is false.
    - Default when omitted: **false**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **`openWorldHint`** — if true, the tool may interact with an "open world" of external entities; if false, the tool's domain of interaction is closed.
    - The schema's own example: the world of a web search tool is open, whereas that of a memory tool is not.
    - Default when omitted: **true**.
    - Cite: [MCP schema — `ToolAnnotations`](https://modelcontextprotocol.io/specification/2026-07-28/schema)
  - **Standing caveat (the schema's own note):** all annotation properties are *hints* — they are not guaranteed to faithfully describe tool behaviour, and clients should never make tool-use decisions based on annotations received from untrusted servers.
    - Cite: [MCP — Tools](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

### Public tools (live-verified)

- **Verdict:** the current profile is correct for all four; no change recommended.
- **Why:** each is a pure read against HackerOne's public surface (the public GraphQL endpoint and the public report JSON), with no side effects on any system — so readOnly T, destructive F, and idempotent T are exact, and openWorld T is exact because the domain is HackerOne's live public data, an open external set, not server-held state.

| Tool | readOnly | destructive | idempotent | openWorld | Justification (from the tool definitions) |
|---|---|---|---|---|---|
| search_disclosed_reports | T | F | T | T | Searches HackerOne Hacktivity's disclosed reports by query, optional program, severity filter, and sort; also the triage board's backing tool (the `_meta.ui` link is not an annotation concern). |
| get_program | T | F | T | T | A public program's bounty figures: base bounty, average bounty range, resolved report count, launch date and state. |
| get_program_scope | T | F | T | T | A public program's structured scope (in/out assets, bounty eligibility, max severity, per-asset instructions) and, by default, its policy text. |
| get_report | T | F | T | T | One disclosed report's full public write-up body and public metadata, by exactly one of `id` or `url`. |

### Keyed tools (source-verified; listed only while credentials are configured)

- **Verdict:** the same profile is correct for all three; no change recommended.
- **Why:** each is a pure read against the Hacker API as the configured account; nothing is submitted, edited, or deleted, and a repeat call has no additional effect. openWorld T for the same reason as the public tools.

| Tool | readOnly | destructive | idempotent | openWorld | Justification |
|---|---|---|---|---|---|
| list_my_programs | T | F | T | T | Programs the configured account can see through the Hacker API, including invited private programs. |
| get_my_program | T | F | T | T | One program's policy and full structured scope as the account sees it, private programs included. |
| list_my_reports | T | F | T | T | The account's own reports with their state, optionally for one program. |

- **Structural note:** because every tool takes the one blanket profile and the whole catalog is read-only by construction, there is no mis-annotated tool on this surface — the fleet's usual annotation gap does not exist here.

## 4. Completions candidates

- **Verdict: none — plainly, with the evidence.**
- **Why:**
  - Completions attach to prompt arguments and resource-template variables.
  - Live probes of the installed server return `-32601` for both `prompts/list` and `resources/templates/list`: no prompts and no resource templates exist.
  - The single resource is a fixed URI (`ui://hackerone/triage-board`) with no template variables.
  - There is no argument surface a `completion/complete` handler could serve, so the `completions` capability stays undeclared (§2).
- **The near-miss worth recording:**
  - The `program` argument shared by five of the seven tools is chosen from a server-reachable set (HackerOne program handles; for the keyed tools, the account's own programs from `list_my_programs`), which *looks* like a completions candidate.
  - But completions do not apply to tool arguments — only to prompt arguments and resource-template variables.
  - If buccaneer ever grows prompts (e.g. a "triage" prompt taking a program argument), that argument becomes the first real candidate, completing from the account's program list.
  - Until then: nothing to build.
- **Cite:** [MCP — Completion](https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/completion)
- **What you enter** (the exchange shape, for when a surface exists — buccaneer serves none today):

```json
→ { "method": "completion/complete",
    "params": {
      "ref": { "type": "ref/prompt", "name": "triage" },
      "argument": { "name": "program", "value": "git" } } }

← { "result": { "completion": {
      "values": ["gitlab"],
      "total": 1, "hasMore": false } } }
```

## 5. Structured-output candidates

- **The finding:**
  - No tool returns `structuredContent`, and none declares an `outputSchema`.
  - Every handler in `crates/hackerone-mcp/src/tools.rs` already builds a stable, self-describing JSON `Value`; the generic wrapper in `src/server.rs` (`text_result`) serialises that value into a single text block and discards the structure.
  - Failures are `isError` results carrying `{"error": message}` as text — by design, and correctly so.
- **Recommendation:** return `structuredContent` alongside the text and declare `outputSchema` — the payload discipline already exists; only the wrapper and the declarations are missing.
- **Cite:** [MCP — Tools (`outputSchema` / `structuredContent`)](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)

- **Candidate 1 — search_disclosed_reports** (the query surface every caller uses first)
  - Envelope and per-report fields as built in `tools::search_disclosed_reports` (`src/tools.rs`).
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "total_matches": { "type": "integer" }, "returned": { "type": "integer" }, "reports": { "type": "array", "items": { "type": "object", "properties": { "title": { "type": "string" }, "url": { "type": "string" }, "program": { "type": "string" }, "severity": { "type": "string" }, "cwe": { "type": "string" }, "bounty": { "type": "number" }, "votes": { "type": "integer" }, "reporter": { "type": "string" } } } } }, "required": ["returned", "reports"] }
```

- **Candidate 2 — get_program_scope / get_my_program** (the scope verdict a caller acts on)
  - Envelope as built in `tools::get_program_scope` / `tools::get_my_program`; the asset arrays' item shape to be pinned from the handlers at implementation time.
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "program": { "type": "string" }, "name": { "type": "string" }, "scope_total": { "type": "integer" }, "in_scope": { "type": "array" }, "out_of_scope": { "type": "array" } }, "required": ["program", "in_scope", "out_of_scope"] }
```

- **Candidate 3 — get_program** (the small fixed-shape read)
  - Fields as built in `tools::get_program`.
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "program": { "type": "string" }, "name": { "type": "string" }, "state": { "type": "string" }, "offers_bounties": { "type": "boolean" }, "base_bounty": { "type": "number" }, "resolved_reports": { "type": "integer" }, "launched_at": { "type": "string" } }, "required": ["program"] }
```

- **Candidate 4 — list_my_programs / list_my_reports** (the account listings)
  - Both already return the `{ "returned": n, "<items>": [...] }` envelope (`src/tools.rs`).
  - **What you enter:**

```json
"outputSchema": { "type": "object", "properties": { "returned": { "type": "integer" }, "programs": { "type": "array" } }, "required": ["returned"] }
```

- **Candidate 5 — get_report** (lower urgency: the body is prose)
  - The metadata envelope (`id`, `url`, `title`, `severity`, `substate`, `is_published`, `disclosed_at`, `body_len`) is schema-shaped; the `body` field itself is free text a client reads, not validates.
  - Declare once the four candidates above are done.
- **What stays text: error results, deliberately.**
  - A refusal is a sentence with a shape the caller reads — the credential refusal's `detail` and `expected_pass_entries` fields are guidance for a human or agent recovering the session, not a contract a client validates against.
  - The `isError` flag already carries the machine-readable part.
  - The triage board resource likewise stays as it is: it is an HTML App resource, not a tool result, and `structuredContent` does not apply to it.

## 6. Gaps summary — the backlog this doc creates, ordered by value

- **1. No `instructions`.**
  - The highest-leverage gap: every client session currently meets buccaneer as a bare tool list, and this server's non-obvious rules are exactly what the field exists to carry — read-only by construction, scope-before-touching, duplicate-search before drafting, and a tool catalog that changes with credential state with no on-wire explanation.
  - Fix: set the §1 string in `get_info`. One string, no surface change.
- **2. `outputSchema` declared on 0 of 7 tools, and no `structuredContent` on any result.**
  - Every handler already returns a stable JSON value; `text_result` flattens it to text at the last step, so clients must re-parse prose-shaped JSON to consume data the server held as data.
  - Fix: set `structured_content` in the one wrapper and declare the §5 schemas, search and scope first. Declaration-plus-wrapper work against an existing behaviour.
- **3. The credential-dependent catalog has no `listChanged` story.**
  - `tools/list` re-evaluates credential state on every call, so the catalog can legitimately differ between two calls in one session (four tools, then seven when the pass agent unlocks) — but `tools: {}` declares no `listChanged` and no notification is ever sent, so a caching client can miss the keyed tools appearing, or keep offering them after they vanish.
  - Fix: either declare `listChanged` and emit the notification on a credential-state transition, or pin the catalog at session start; the §1 string carries the rule in the meantime.
- **4. `prompts/list` and `resources/templates/list` answer `-32601` instead of empty lists.**
  - The capabilities are honestly undeclared, but a client that probes the standard list methods meets a method-not-found error rather than the era's empty-list answer; other fleet servers share this defect, and the fix is the same handler stub.
  - Fix: implement both list methods returning empty lists.
- **5. Three names for one server, none of them wrong, none reconciled on the wire.**
  - The registry and fleet name are buccaneer (`ai.qompass/buccaneer`); the live `serverInfo` name is `hackerone`; the binary/crate are `hackerone-mcp`; the agent card's display name is "Hackerone".
  - A client correlating its session with the fleet census has to know the mapping from outside the protocol; §1's string and this doc's header now state it, which is the cheap cure — renaming any surface is an Owner call, not part of this backlog.
- **Everything else probed needs no work:**
  - The capability declarations (extensions backed live; resources backed live)
  - All seven tools' annotations — one correct blanket read-only profile, test-asserted
  - The absence of completions and prompts
