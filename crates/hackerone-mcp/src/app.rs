//! The MCP Apps surface (SEP-1865, `io.modelcontextprotocol/ui`).
//!
//! One read-only App: the report / program triage board. The
//! server advertises the Apps extension in its capabilities,
//! declares the board as an ordinary `ui://` resource carrying
//! the Apps MIME type, and links it from
//! `search_disclosed_reports` via the tool's
//! `_meta.ui.resourceUri`. The HTML is a single self-contained
//! file (no external origins — the resource's `_meta.ui.csp`
//! allows none) rendered at read time from a bounded triage
//! snapshot (see [`triage_snapshot`]).
//!
//! Read-only means read-only here too: the board is built only
//! from the server's existing read tools
//! (`search_disclosed_reports`, `list_my_programs`,
//! `list_my_reports`, `get_program_scope`). There is no
//! mutation path anywhere in this module.
//!
//! Graceful degradation is structural, not a fallback path:
//! every backing tool keeps returning its complete result as
//! ordinary text whether or not the client declared the
//! extension. The App is an enhancement for hosts that render
//! it, never the only path to the data.

use rmcp::model::{MetaObject, Resource};
use serde_json::{Map, Value, json};

use crate::client::Client;
use crate::creds::{CredCache, CredState};
use crate::tools;

/// The Apps extension identifier (SEP-1865).
pub const UI_EXTENSION_ID: &str = "io.modelcontextprotocol/ui";

/// The one Apps resource this server serves.
pub const BOARD_URI: &str = "ui://hackerone/triage-board";

/// The Apps profile MIME type the board is served as.
pub const APP_MIME_TYPE: &str = "text/html;profile=mcp-app";

/// Bounds for a board read: the snapshot never asks any backing
/// tool for more than this, and the scope/search sections cover
/// exactly one program (the first of the account's programs).
const BOARD_LIST_LIMIT: usize = 25;

/// The settings object advertised for the extension: the MIME
/// types this server can serve as Apps.
pub fn extension_settings() -> Map<String, Value> {
    let mut settings = Map::new();
    settings.insert(
        "mimeTypes".to_string(),
        json!(["text/html;profile=mcp-app"]),
    );
    settings
}

/// The resource-level `_meta` for the board: the Apps `ui`
/// object. The page is fully self-contained, so the CSP allows
/// no external origins of any kind and no host permissions are
/// requested.
pub fn resource_ui_meta() -> MetaObject {
    let mut meta = MetaObject::new();
    meta.insert(
        "ui".to_string(),
        json!({
            "csp": {
                "connectDomains": [],
                "resourceDomains": [],
                "frameDomains": [],
                "baseUriDomains": [],
            },
            "permissions": {},
        }),
    );
    meta
}

/// The tool-level `_meta` linking a tool to its App resource.
pub fn tool_ui_meta() -> MetaObject {
    let mut meta = MetaObject::new();
    meta.insert("ui".to_string(), json!({"resourceUri": BOARD_URI}));
    meta
}

/// The board as a listable resource.
pub fn board_resource() -> Resource {
    let mut resource = Resource::new(BOARD_URI, "triage-board");
    resource.title = Some("HackerOne report / program triage board".to_string());
    resource.description = Some(
        "Disclosed-report search results and program scope in one board, \
         rendered at read time from hackerone-mcp's read tools \
         (search_disclosed_reports, list_my_programs, list_my_reports, \
         get_program_scope). The same data is available as ordinary text \
         from those tools."
            .to_string(),
    );
    resource.mime_type = Some(APP_MIME_TYPE.to_string());
    resource.meta = Some(resource_ui_meta());
    resource
}

fn section(result: Result<Value, String>) -> Value {
    match result {
        Ok(v) => v,
        Err(e) => json!({"error": e}),
    }
}

/// A fresh triage snapshot, taken at resource-read time from the
/// server's own read tools. Bounded by construction: at most
/// four backing calls — the account's programs and reports
/// (each capped at [`BOARD_LIST_LIMIT`]), plus, when the account
/// has at least one program, a disclosed-report search and a
/// scope read for the first program only. When credentials are
/// unavailable no network call is attempted at all: the keyed
/// sections carry the structured unavailable state, exactly as
/// the tools themselves report it.
pub fn triage_snapshot(client: &Client, creds: &CredCache) -> Value {
    let state = creds.state();
    let (configured, detail) = match &state {
        CredState::Configured(_) => (true, Value::Null),
        CredState::Unavailable(reason) => (false, json!(reason)),
    };
    let mut payload = json!({
        "board": "hackerone-triage",
        "credentials": {"configured": configured, "detail": detail},
        "my_programs": {"error": "HackerOne credentials unavailable"},
        "my_reports": {"error": "HackerOne credentials unavailable"},
        "disclosed_search": {"note": "no program available to search disclosures for"},
        "program_scope": {"note": "no program available to read scope for"},
        "generated_by": "hackerone-mcp triage-board (MCP Apps)",
    });
    let Some(c) = state.credentials() else {
        return payload;
    };
    let programs = tools::list_my_programs(client, c, &json!({"limit": BOARD_LIST_LIMIT}));
    let first_handle = programs.as_ref().ok().and_then(|p| {
        p["programs"]
            .as_array()
            .and_then(|a| a.first())
            .and_then(|row| row["program"].as_str())
            .map(str::to_string)
    });
    payload["my_programs"] = section(programs);
    payload["my_reports"] = section(tools::list_my_reports(
        client,
        c,
        &json!({"limit": BOARD_LIST_LIMIT}),
    ));
    if let Some(handle) = first_handle {
        payload["disclosed_search"] = section(tools::search_disclosed_reports(
            client,
            &json!({"program": handle, "limit": BOARD_LIST_LIMIT}),
        ));
        payload["program_scope"] = section(tools::get_program_scope(
            client,
            &json!({"program": handle, "include_policy": false}),
        ));
    }
    payload
}

/// Render the board HTML from a triage snapshot.
pub fn render_board(payload: &Value) -> String {
    embed_payload(payload)
}

/// Embed a JSON payload in the page. The payload rides in a
/// `application/json` script block; `<` is escaped so a report
/// title or program name can never close the block early.
fn embed_payload(payload: &Value) -> String {
    let raw = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    let safe = raw.replace('<', "\\u003c");
    PAGE.replace("__TRIAGE_PAYLOAD__", &safe)
}

const PAGE: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>HackerOne — triage board</title>
<style>
  body { font-family: system-ui, sans-serif; margin: 1rem; color: #1a1a1a; }
  h1 { font-size: 1.15rem; margin: 0 0 .25rem; }
  h2 { font-size: 1rem; margin: 1.1rem 0 .4rem; }
  .sub { color: #555; font-size: .85rem; margin-bottom: .75rem; }
  table { border-collapse: collapse; width: 100%; font-size: .85rem; }
  th, td { border-bottom: 1px solid #ddd; text-align: left; padding: .3rem .45rem; vertical-align: top; }
  .err { color: #b3261e; font-size: .85rem; }
  .note { color: #555; font-size: .85rem; }
  .sev-critical { color: #b3261e; }
  .sev-high { color: #9a6a00; }
</style>
</head>
<body>
<h1>Report / program triage board</h1>
<div class="sub" id="sub">Loading triage snapshot…</div>
<h2>My programs</h2>
<div id="programs"></div>
<h2>My reports</h2>
<div id="reports"></div>
<h2>Disclosed reports — first program</h2>
<div id="disclosed"></div>
<h2>Program scope — first program</h2>
<div id="scope"></div>
<script type="application/json" id="triage-data">__TRIAGE_PAYLOAD__</script>
<script>
"use strict";
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c];
  });
}
function sectionBox(id, section) {
  var box = document.getElementById(id);
  if (!section) { box.innerHTML = '<div class="note">no data</div>'; return null; }
  if (section.error) {
    box.innerHTML = '<div class="err">' + esc(section.error) +
      (section.detail ? " — " + esc(section.detail) : "") + "</div>";
    return null;
  }
  if (section.note) {
    box.innerHTML = '<div class="note">' + esc(section.note) + "</div>";
    return null;
  }
  return box;
}
function table(box, head, rows) {
  var html = "<table><thead><tr>" + head.map(function (h) { return "<th>" + esc(h) + "</th>"; }).join("") + "</tr></thead><tbody>";
  rows.forEach(function (cells) {
    html += "<tr>" + cells.map(function (c) { return "<td>" + c + "</td>"; }).join("") + "</tr>";
  });
  box.innerHTML = html + "</tbody></table>";
}
function render(payload) {
  var creds = payload.credentials || {};
  document.getElementById("sub").textContent =
    creds.configured ? "Account credentials configured." :
      "Account credentials unavailable" + (creds.detail ? ": " + creds.detail : ".");
  var box = sectionBox("programs", payload.my_programs);
  if (box) table(box, ["Program", "Name", "State", "Submissions"], (payload.my_programs.programs || []).map(function (p) {
    return [esc(p.program), esc(p.name), esc(p.state), esc(p.submission_state)];
  }));
  box = sectionBox("reports", payload.my_reports);
  if (box) table(box, ["Id", "Title", "State", "Program"], (payload.my_reports.reports || []).map(function (r) {
    return [esc(r.id), esc(r.title), esc(r.state), esc(r.program)];
  }));
  box = sectionBox("disclosed", payload.disclosed_search);
  if (box) table(box, ["Title", "Severity", "Bounty", "Votes"], (payload.disclosed_search.reports || []).map(function (r) {
    return [esc(r.title), '<span class="sev-' + esc(r.severity) + '">' + esc(r.severity) + "</span>", esc(r.bounty), esc(r.votes)];
  }));
  box = sectionBox("scope", payload.program_scope);
  if (box) {
    var rows = [];
    (payload.program_scope.in_scope || []).forEach(function (s) { rows.push(["in", esc(s.asset_type), esc(s.asset_identifier)]); });
    (payload.program_scope.out_of_scope || []).forEach(function (s) { rows.push(["out", esc(s.asset_type), esc(s.asset_identifier)]); });
    table(box, ["", "Type", "Asset"], rows);
  }
}
var initial = JSON.parse(document.getElementById("triage-data").textContent);
render(initial);
// MCP Apps bridge (SEP-1865): when a host renders this page, it
// answers ui/initialize over postMessage; the app may then ask
// the host to call list_my_programs and push the fresh result
// back as ui/notifications/tool-result. If no host answers, the
// embedded snapshot above stands — degradation is the default.
(function () {
  if (window.parent === window) return;
  var nextId = 1;
  var pending = {};
  window.addEventListener("message", function (ev) {
    var msg = ev.data;
    if (!msg || msg.jsonrpc !== "2.0") return;
    if (msg.id != null && pending[msg.id]) {
      var done = pending[msg.id];
      delete pending[msg.id];
      done(msg.result);
    }
  });
  function send(method, params) {
    return new Promise(function (resolve) {
      var id = nextId++;
      pending[id] = resolve;
      window.parent.postMessage({jsonrpc: "2.0", id: id, method: method, params: params}, "*");
    });
  }
  send("ui/initialize", {
    protocolVersion: "2026-01-26",
    appInfo: {name: "hackerone-triage-board", version: "0.1.0"},
    appCapabilities: {}
  }).then(function () {
    window.parent.postMessage({jsonrpc: "2.0", method: "ui/notifications/initialized", params: {}}, "*");
    return send("tools/call", {name: "list_my_programs", arguments: {limit: 25}});
  }).then(function () { /* fresh data arrives via tool-result pushes; snapshot stands otherwise */ })
    .catch(function () { /* keep the embedded snapshot */ });
})();
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_payload() -> Value {
        json!({
            "board": "hackerone-triage",
            "credentials": {"configured": true, "detail": null},
            "my_programs": {"returned": 1, "programs": [
                {"program": "fixture-program", "name": "Fixture Program", "state": "public", "submission_state": "open"}
            ]},
            "my_reports": {"returned": 0, "reports": []},
            "disclosed_search": {"total_matches": 0, "returned": 0, "reports": []},
            "program_scope": {"program": "fixture-program", "in_scope": [], "out_of_scope": []},
        })
    }

    #[test]
    fn board_renders_the_fixture_snapshot() {
        let page = render_board(&fixture_payload());
        assert!(page.contains("triage board"), "title in page");
        assert!(
            page.contains("\"program\":\"fixture-program\""),
            "fixture program inside the payload"
        );
        assert!(page.contains("id=\"triage-data\""), "payload block present");
    }

    #[test]
    fn payload_cannot_close_the_script_block() {
        let mut payload = fixture_payload();
        payload["my_programs"]["programs"][0]["name"] = json!("</script><script>alert(1)</script>");
        let page = render_board(&payload);
        assert_eq!(
            page.matches("</script>").count(),
            2,
            "only the template's own closing tags are literal"
        );
        assert!(page.contains("\\u003c/script>"), "payload '<' is escaped");
    }

    #[test]
    fn board_resource_carries_the_apps_shape() {
        let resource = board_resource();
        assert_eq!(resource.uri, BOARD_URI);
        assert_eq!(resource.mime_type.as_deref(), Some(APP_MIME_TYPE));
        let meta = resource.meta.expect("resource meta");
        let csp = &meta["ui"]["csp"];
        for key in [
            "connectDomains",
            "resourceDomains",
            "frameDomains",
            "baseUriDomains",
        ] {
            assert_eq!(csp[key], json!([]), "{key} empty");
        }
        assert_eq!(meta["ui"]["permissions"], json!({}));
    }

    #[test]
    fn extension_settings_name_the_apps_mime_type() {
        assert_eq!(
            extension_settings()["mimeTypes"],
            json!(["text/html;profile=mcp-app"])
        );
    }
}
