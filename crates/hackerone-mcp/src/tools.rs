//! The seven tools. Each takes parsed JSON arguments and returns
//! a JSON value; failures are `String` messages the server wraps
//! as `isError` content. All argument validation happens here,
//! before any network call, and every function is a read — the
//! keyed tools take credentials as a parameter so an unconfigured
//! server cannot reach them by construction.
//!
//! GraphQL documents are authored with variables (never string
//! interpolation of caller input), so a hostile handle or query
//! string cannot break out of its argument.

use serde_json::{Value, json};

use crate::client::Client;
use crate::creds::Credentials;

/// Cap on disclosed-report search results per call.
pub const SEARCH_CAP: usize = 50;
/// Cap on the account-side list tools per call.
pub const KEYED_LIST_CAP: usize = 500;
/// Report bodies shorter than this are flagged as thin.
const THIN_BODY: usize = 200;
const SEVERITIES: [&str; 5] = ["none", "low", "medium", "high", "critical"];

// ─── Argument helpers ───────────────────────────────────────────

fn limit(args: &Value, default: usize, cap: usize) -> Result<usize, String> {
    let raw = args.get("limit");
    let n: i64 = match raw {
        None | Some(Value::Null) => return Ok(default.min(cap).max(1)),
        Some(v) => v
            .as_i64()
            .or_else(|| v.as_u64().and_then(|u| i64::try_from(u).ok()))
            .ok_or_else(|| "limit must be a whole number".to_string())?,
    };
    if n < 1 {
        return Ok(1);
    }
    Ok((n as usize).min(cap))
}

/// A program handle, validated tightly enough to be safe both as
/// a GraphQL variable and as a Hacker API path segment.
fn program_handle(args: &Value) -> Result<String, String> {
    let handle = args
        .get("program")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if handle.is_empty() {
        return Err("program (the HackerOne handle, e.g. 'gitlab') is required".to_string());
    }
    let valid = handle.len() <= 100
        && handle
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
        && handle
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !valid {
        return Err(format!("invalid program handle '{handle}'"));
    }
    Ok(handle)
}

/// Exactly one of `id` / `url`, reduced to a numeric report id.
/// The digit check is ASCII-only on purpose: `char::is_digit`
/// admits other scripts' digits, which would reparse to a
/// different number than the caller wrote.
fn report_id(args: &Value) -> Result<u64, String> {
    let id = args.get("id").filter(|v| !v.is_null());
    let url = args
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let text: String = match (id, url) {
        (Some(v), None) => match v {
            Value::Number(n) => n.to_string(),
            Value::String(s) => s.trim().to_string(),
            _ => return Err("report id must be numeric".to_string()),
        },
        (None, Some(u)) => u
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_string(),
        _ => return Err("get_report needs exactly one of 'id' or 'url'".to_string()),
    };
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("report id must be numeric".to_string());
    }
    let n: u64 = text
        .parse()
        .map_err(|_| "report id out of range".to_string())?;
    if n == 0 {
        return Err("report id must be positive".to_string());
    }
    Ok(n)
}

fn field(v: &Value, key: &str) -> Value {
    v.get(key).cloned().unwrap_or(Value::Null)
}

fn upper_currency(v: &Value) -> String {
    v.as_str().unwrap_or("usd").to_uppercase()
}

// ─── Keyless tools (public GraphQL + report JSON) ───────────────

const SEARCH_FIELDS: &str = "
    total_count
    nodes {
      ... on HacktivityDocument {
        severity_rating cwe cve_ids total_awarded_amount currency votes
        reporter { username }
        team { handle }
        report { title url }
      }
    }";

fn search_query(sort: &str) -> String {
    let sort_arg = match sort {
        "votes" => ", sort: {field: \"votes\", direction: DESC}",
        "bounty" => ", sort: {field: \"total_awarded_amount\", direction: DESC}",
        _ => "",
    };
    format!(
        "query DisclosedSearch($queryString: String!, $first: Int!) {{
           search(index: CompleteHacktivityReportIndex, query_string: $queryString, first: $first{sort_arg}) {{
             {SEARCH_FIELDS}
           }}
         }}"
    )
}

pub fn search_disclosed_reports(client: &Client, args: &Value) -> Result<Value, String> {
    let query = args
        .get("query")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let program = args
        .get("program")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if query.is_empty() && program.is_empty() {
        return Err("Give a query, a program, or both.".to_string());
    }
    let mut terms: Vec<String> = Vec::new();
    if !query.is_empty() {
        terms.push(format!("({query})"));
    }
    if !program.is_empty() {
        terms.push(format!("team_handle:{program}"));
    }
    let sort = args
        .get("sort")
        .and_then(Value::as_str)
        .unwrap_or("relevance");
    if !matches!(sort, "relevance" | "votes" | "bounty") {
        return Err(format!(
            "unknown sort '{sort}' (expected relevance, votes, or bounty)"
        ));
    }
    let mut severities: Vec<String> = Vec::new();
    if let Some(list) = args.get("severity").and_then(Value::as_array) {
        for s in list {
            let s = s.as_str().unwrap_or("").to_lowercase();
            if !SEVERITIES.contains(&s.as_str()) {
                return Err(format!(
                    "unknown severity '{s}' (expected one of {})",
                    SEVERITIES.join(", ")
                ));
            }
            severities.push(s);
        }
    }
    let limit = limit(args, 10, SEARCH_CAP)?;

    let data = client
        .graphql(
            &search_query(sort),
            json!({"queryString": terms.join(" AND "), "first": SEARCH_CAP}),
        )
        .map_err(|e| e.to_string())?;
    let search = data.get("search").cloned().unwrap_or(Value::Null);

    let mut reports = Vec::new();
    for node in search
        .get("nodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
    {
        let report = field(&node, "report");
        if report.is_null() {
            continue;
        }
        let rating = node
            .get("severity_rating")
            .and_then(Value::as_str)
            .unwrap_or("none")
            .to_lowercase();
        if !severities.is_empty() && !severities.contains(&rating) {
            continue;
        }
        reports.push(json!({
            "title": field(&report, "title"),
            "url": field(&report, "url"),
            "program": node.get("team").map(|t| field(t, "handle")).unwrap_or(Value::Null),
            "severity": rating,
            "cwe": field(&node, "cwe"),
            "cve_ids": field(&node, "cve_ids"),
            "bounty": field(&node, "total_awarded_amount"),
            "currency": upper_currency(&field(&node, "currency")),
            "votes": node.get("votes").and_then(Value::as_i64).unwrap_or(0),
            "reporter": node.get("reporter").map(|r| field(r, "username")).unwrap_or(Value::Null),
        }));
        if reports.len() >= limit {
            break;
        }
    }
    Ok(json!({
        "total_matches": field(&search, "total_count"),
        "returned": reports.len(),
        "reports": reports,
    }))
}

const TEAM_QUERY: &str = "
    query ProgramPublic($handle: String!) {
      team(handle: $handle) {
        handle name url state offers_bounties currency base_bounty
        resolved_report_count average_bounty_lower_amount
        average_bounty_upper_amount launched_at
      }
    }";

pub fn get_program(client: &Client, args: &Value) -> Result<Value, String> {
    let handle = program_handle(args)?;
    let data = client
        .graphql(TEAM_QUERY, json!({"handle": handle}))
        .map_err(|e| e.to_string())?;
    let team = data.get("team").filter(|t| !t.is_null()).ok_or_else(|| {
        format!("No public program '{handle}'. Private programs need the logged-in tools.")
    })?;
    Ok(json!({
        "program": field(team, "handle"),
        "name": field(team, "name"),
        "url": field(team, "url"),
        "state": field(team, "state"),
        "offers_bounties": field(team, "offers_bounties"),
        "currency": upper_currency(&field(team, "currency")),
        "base_bounty": field(team, "base_bounty"),
        "average_bounty_range": [
            field(team, "average_bounty_lower_amount"),
            field(team, "average_bounty_upper_amount"),
        ],
        "resolved_reports": field(team, "resolved_report_count"),
        "launched_at": team.get("launched_at").and_then(Value::as_str).unwrap_or("").chars().take(10).collect::<String>(),
    }))
}

fn scope_query(include_policy: bool) -> String {
    let policy = if include_policy { " policy" } else { "" };
    format!(
        "query ProgramScope($handle: String!) {{
           team(handle: $handle) {{
             handle name{policy}
             structured_scopes(first: 100, archived: false) {{
               total_count
               nodes {{ asset_type asset_identifier eligible_for_bounty
                        eligible_for_submission max_severity instruction }}
             }}
           }}
         }}"
    )
}

pub fn get_program_scope(client: &Client, args: &Value) -> Result<Value, String> {
    let handle = program_handle(args)?;
    let include_policy = args
        .get("include_policy")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let data = client
        .graphql(&scope_query(include_policy), json!({"handle": handle}))
        .map_err(|e| e.to_string())?;
    let team = data.get("team").filter(|t| !t.is_null()).ok_or_else(|| {
        format!("No public program '{handle}'. Private programs need the logged-in tools.")
    })?;
    let scopes = field(team, "structured_scopes");
    let nodes = scopes
        .get("nodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let in_scope: Vec<Value> = nodes
        .iter()
        .filter(|s| {
            s.get("eligible_for_submission")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    let out_of_scope: Vec<Value> = nodes
        .iter()
        .filter(|s| {
            !s.get("eligible_for_submission")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    let mut out = json!({
        "program": field(team, "handle"),
        "name": field(team, "name"),
        "scope_total": field(&scopes, "total_count"),
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
    });
    if include_policy {
        out["policy"] = field(team, "policy");
    }
    Ok(out)
}

pub fn get_report(client: &Client, args: &Value) -> Result<Value, String> {
    let id = report_id(args)?;
    let d = client.report_json(id).map_err(|e| match e {
        crate::client::H1Error::NotFound { .. } => "report not found or not disclosed".to_string(),
        other => other.to_string(),
    })?;
    let body = d
        .get("vulnerability_information")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let mut out = json!({
        "id": field(&d, "id"),
        "url": field(&d, "url"),
        "title": field(&d, "title"),
        "severity": field(&d, "severity_rating"),
        "substate": field(&d, "substate"),
        "is_published": field(&d, "is_published"),
        "disclosed_at": field(&d, "disclosed_at"),
        "body": body,
        "body_len": body.chars().count(),
    });
    if d.get("has_bounty?")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        out["bounty"] = field(&d, "formatted_bounty");
    }
    if body.chars().count() < THIN_BODY {
        out["note"] = json!("no/thin public body in the disclosed write-up");
    }
    Ok(out)
}

// ─── Keyed tools (Hacker API, the account's own view) ───────────

pub fn list_my_programs(
    client: &Client,
    creds: &Credentials,
    args: &Value,
) -> Result<Value, String> {
    let limit = limit(args, 100, KEYED_LIST_CAP)?;
    let rows = client
        .hacker_pages("/programs", limit, creds)
        .map_err(|e| e.to_string())?;
    let programs: Vec<Value> = rows
        .iter()
        .map(|item| {
            let a = field(item, "attributes");
            json!({
                "program": field(&a, "handle"),
                "name": field(&a, "name"),
                "state": field(&a, "state"),
                "offers_bounties": field(&a, "offers_bounties"),
                "submission_state": field(&a, "submission_state"),
                "started_accepting_at": field(&a, "started_accepting_at"),
            })
        })
        .collect();
    Ok(json!({"returned": programs.len(), "programs": programs}))
}

pub fn get_my_program(client: &Client, creds: &Credentials, args: &Value) -> Result<Value, String> {
    let handle = program_handle(args)?;
    let doc = client
        .hacker_get(&format!("/programs/{handle}"), creds)
        .map_err(|e| e.to_string())?;
    // JSON:API nests the resource under `data`; accept a bare
    // resource too, so a shape drift upstream degrades to nulls
    // in the output rather than a hard failure.
    let item = doc.get("data").unwrap_or(&doc);
    let a = field(item, "attributes");
    let scope_rows = item
        .get("relationships")
        .and_then(|r| r.get("structured_scopes"))
        .and_then(|s| s.get("data"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    const KEEP: [&str; 6] = [
        "asset_type",
        "asset_identifier",
        "eligible_for_bounty",
        "eligible_for_submission",
        "max_severity",
        "instruction",
    ];
    let scopes: Vec<Value> = scope_rows
        .iter()
        .map(|s| {
            let attrs = field(s, "attributes");
            let mut slim = serde_json::Map::new();
            for k in KEEP {
                slim.insert(k.to_string(), field(&attrs, k));
            }
            Value::Object(slim)
        })
        .collect();
    let in_scope: Vec<Value> = scopes
        .iter()
        .filter(|s| {
            s.get("eligible_for_submission")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    let out_of_scope: Vec<Value> = scopes
        .iter()
        .filter(|s| {
            !s.get("eligible_for_submission")
                .and_then(Value::as_bool)
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    Ok(json!({
        "program": field(&a, "handle"),
        "name": field(&a, "name"),
        "state": field(&a, "state"),
        "offers_bounties": field(&a, "offers_bounties"),
        "submission_state": field(&a, "submission_state"),
        "in_scope": in_scope,
        "out_of_scope": out_of_scope,
        "policy": field(&a, "policy"),
    }))
}

pub fn list_my_reports(
    client: &Client,
    creds: &Credentials,
    args: &Value,
) -> Result<Value, String> {
    let program = args
        .get("program")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let limit = limit(args, 50, KEYED_LIST_CAP)?;
    // With a program filter we must page past non-matching rows;
    // collect a deeper window, then filter and truncate.
    let want = if program.is_empty() { limit } else { 1000 };
    let rows = client
        .hacker_pages("/me/reports", want, creds)
        .map_err(|e| e.to_string())?;
    let mut reports = Vec::new();
    for item in &rows {
        let a = field(item, "attributes");
        let handle = item
            .get("relationships")
            .and_then(|r| r.get("program"))
            .and_then(|p| p.get("data"))
            .and_then(|d| d.get("attributes"))
            .and_then(|at| at.get("handle"))
            .and_then(Value::as_str)
            .map(str::to_string);
        if !program.is_empty() && handle.as_deref().unwrap_or("").to_lowercase() != program {
            continue;
        }
        reports.push(json!({
            "id": field(item, "id"),
            "title": field(&a, "title"),
            "state": field(&a, "state"),
            "program": handle,
            "created_at": field(&a, "created_at"),
            "disclosed_at": field(&a, "disclosed_at"),
        }));
        if reports.len() >= limit {
            break;
        }
    }
    Ok(json!({"returned": reports.len(), "reports": reports}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Serve one canned JSON response per connection on a
    /// loopback port (each tool call opens its own request).
    fn serve_json(body: &'static str) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 16384];
                let _ = sock.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });
        port
    }

    fn fixture_client(port: u16) -> Client {
        let base = format!("http://127.0.0.1:{port}");
        Client::with_bases(
            &format!("{base}/graphql"),
            &base,
            &format!("{base}/v1/hackers"),
            crate::client::MAX_BODY_BYTES,
        )
    }

    fn fixture_creds() -> Credentials {
        crate::creds::parse_entry("fixture-identifier:fixture-token").expect("creds")
    }

    #[test]
    fn limit_clamps_and_validates() {
        assert_eq!(limit(&json!({}), 10, 50).unwrap(), 10);
        assert_eq!(limit(&json!({"limit": 0}), 10, 50).unwrap(), 1);
        assert_eq!(limit(&json!({"limit": 999}), 10, 50).unwrap(), 50);
        assert!(limit(&json!({"limit": "ten"}), 10, 50).is_err());
        assert!(limit(&json!({"limit": 2.5}), 10, 50).is_err());
    }

    #[test]
    fn handle_validation() {
        assert_eq!(
            program_handle(&json!({"program": "gitlab"})).unwrap(),
            "gitlab"
        );
        assert!(program_handle(&json!({})).is_err());
        assert!(program_handle(&json!({"program": "  "})).is_err());
        // Path-shaped input must never reach the API path.
        assert!(program_handle(&json!({"program": "../programs"})).is_err());
        assert!(program_handle(&json!({"program": "a/b"})).is_err());
        assert!(program_handle(&json!({"program": "a?b"})).is_err());
    }

    #[test]
    fn report_id_parsing() {
        assert_eq!(report_id(&json!({"id": 826361})).unwrap(), 826361);
        assert_eq!(
            report_id(&json!({"url": "https://hackerone.com/reports/826361"})).unwrap(),
            826361
        );
        assert_eq!(
            report_id(&json!({"url": "https://hackerone.com/reports/826361/?x=1"})).unwrap(),
            826361
        );
        assert!(report_id(&json!({})).is_err());
        assert!(report_id(&json!({"id": 1, "url": "https://hackerone.com/reports/1"})).is_err());
        assert!(report_id(&json!({"id": 0})).is_err());
        assert!(report_id(&json!({"id": "abc"})).is_err());
        // Adversarial: non-ASCII digits must not reparse.
        assert!(report_id(&json!({"id": "٨٢٦٣٦١"})).is_err());
        assert!(report_id(&json!({"id": "²"})).is_err());
    }

    #[test]
    fn search_requires_query_or_program() {
        let client = fixture_client(1);
        assert!(search_disclosed_reports(&client, &json!({})).is_err());
        assert!(
            search_disclosed_reports(&client, &json!({"query": "x", "severity": ["bogus"]}))
                .is_err()
        );
        assert!(
            search_disclosed_reports(&client, &json!({"query": "x", "sort": "newest"})).is_err()
        );
    }

    #[test]
    fn get_program_shapes_public_stats() {
        let port = serve_json(
            r#"{"data":{"team":{"handle":"gitlab","name":"GitLab","url":"https://hackerone.com/gitlab","state":"public_mode","offers_bounties":true,"currency":"usd","base_bounty":100,"resolved_report_count":42,"average_bounty_lower_amount":50,"average_bounty_upper_amount":500,"launched_at":"2015-01-01T00:00:00.000Z"}}}"#,
        );
        let client = fixture_client(port);
        let out = get_program(&client, &json!({"program": "gitlab"})).expect("program");
        assert_eq!(out["program"], "gitlab");
        assert_eq!(out["currency"], "USD");
        assert_eq!(out["average_bounty_range"], json!([50, 500]));
        assert_eq!(out["launched_at"], "2015-01-01");
        assert_eq!(out["resolved_reports"], 42);
    }

    #[test]
    fn get_program_scope_splits_on_submission_eligibility() {
        let port = serve_json(
            r#"{"data":{"team":{"handle":"gitlab","name":"GitLab","policy":"be nice","structured_scopes":{"total_count":2,"nodes":[{"asset_type":"URL","asset_identifier":"*.gitlab.com","eligible_for_bounty":true,"eligible_for_submission":true,"max_severity":"critical","instruction":null},{"asset_type":"URL","asset_identifier":"status.gitlab.com","eligible_for_bounty":false,"eligible_for_submission":false,"max_severity":"none","instruction":"out"}]}}}}"#,
        );
        let client = fixture_client(port);
        let out = get_program_scope(&client, &json!({"program": "gitlab"})).expect("scope");
        assert_eq!(out["in_scope"].as_array().unwrap().len(), 1);
        assert_eq!(out["out_of_scope"].as_array().unwrap().len(), 1);
        assert_eq!(out["in_scope"][0]["asset_identifier"], "*.gitlab.com");
        assert_eq!(out["policy"], "be nice");
    }

    #[test]
    fn get_report_shapes_and_flags_thin_body() {
        let port = serve_json(
            r#"{"id":826361,"url":"https://hackerone.com/reports/826361","title":"T","severity_rating":"high","substate":"resolved","is_published":true,"disclosed_at":"2020-01-01","vulnerability_information":"short"}"#,
        );
        let client = fixture_client(port);
        let out = get_report(&client, &json!({"id": 826361})).expect("report");
        assert_eq!(out["severity"], "high");
        assert_eq!(out["body_len"], 5);
        assert!(out.get("note").is_some());
    }

    #[test]
    fn list_my_reports_shapes_and_filters() {
        let body: &'static str = r#"{"data":[{"id":"11","type":"report","attributes":{"title":"A","state":"resolved","created_at":"2024-01-01","disclosed_at":null},"relationships":{"program":{"data":{"id":"1","type":"program","attributes":{"handle":"gitlab"}}}}},{"id":"12","type":"report","attributes":{"title":"B","state":"new","created_at":"2024-02-01","disclosed_at":null},"relationships":{"program":{"data":{"id":"2","type":"program","attributes":{"handle":"other"}}}}}],"links":{}}"#;
        // The fixture server answers exactly one request; each call gets its own.
        let creds = fixture_creds();
        let client = fixture_client(serve_json(body));
        let all = list_my_reports(&client, &creds, &json!({})).expect("all");
        assert_eq!(all["returned"], 2);
        let client = fixture_client(serve_json(body));
        let one = list_my_reports(&client, &creds, &json!({"program": "gitlab"})).expect("one");
        assert_eq!(one["returned"], 1);
        assert_eq!(one["reports"][0]["title"], "A");
        assert_eq!(one["reports"][0]["program"], "gitlab");
    }

    #[test]
    fn get_my_program_splits_scopes() {
        let port = serve_json(
            r#"{"data":{"id":"1","type":"program","attributes":{"handle":"gitlab","name":"GitLab","state":"public_mode","offers_bounties":true,"submission_state":"open","policy":"p"},"relationships":{"structured_scopes":{"data":[{"id":"9","type":"structured-scope","attributes":{"asset_type":"URL","asset_identifier":"a.example","eligible_for_bounty":true,"eligible_for_submission":true,"max_severity":"high","instruction":null,"extra":"dropped"}}]}}}}"#,
        );
        let client = fixture_client(port);
        let out = get_my_program(&client, &fixture_creds(), &json!({"program": "gitlab"}))
            .expect("program");
        assert_eq!(out["in_scope"].as_array().unwrap().len(), 1);
        assert_eq!(out["out_of_scope"].as_array().unwrap().len(), 0);
        // Only the six scope fields are kept.
        assert!(out["in_scope"][0].get("extra").is_none());
    }
}
