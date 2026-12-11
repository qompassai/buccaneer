//! The rmcp server: the seven HackerOne tools.
//!
//! Framing follows the fleet pattern: the era guard owns the
//! stdio front door (see `guard.rs`), the handler pins
//! `supported_protocol_versions` to 2026-07-28 so
//! `server/discover` advertises exactly one version, and domain
//! failures return as `isError` content carrying `{"error": msg}`.
//! Handlers run synchronously on a blocking thread — the tools
//! shell out to `pass` and make bounded HTTP reads, neither of
//! which belongs on the runtime.
//!
//! The catalog is a function of credential state: the three
//! keyed tools are listed only while a credential pair is
//! configured, and a keyed call that arrives while unconfigured
//! gets a structured refusal naming the expected pass entries —
//! never a crash, never a network attempt.

use std::borrow::Cow;
use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, ExtensionCapabilities,
    Implementation, InitializeResult, ListResourcesResult, ListToolsResult, PaginatedRequestParams,
    ProtocolVersion, ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult,
    ResourceContents, ServerCapabilities, Tool, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer, ServerHandler};
use serde_json::{Value, json};

use crate::app;
use crate::client::Client;
use crate::creds::{CredCache, CredState};
use crate::tools;

pub const PUBLIC_TOOLS: [&str; 4] = [
    "search_disclosed_reports",
    "get_program",
    "get_program_scope",
    "get_report",
];
pub const KEYED_TOOLS: [&str; 3] = ["list_my_programs", "get_my_program", "list_my_reports"];

fn read_only() -> ToolAnnotations {
    ToolAnnotations::from_raw(None, Some(true), Some(false), Some(true), Some(true))
}

fn tool(name: &'static str, description: &'static str, schema: Value) -> Tool {
    let Value::Object(map) = schema else {
        unreachable!("catalog schemas are objects");
    };
    let mut t = Tool::new(name, description, map);
    t.annotations = Some(read_only());
    t
}

/// The catalog. `configured` gates the keyed half: with no
/// credential pair available, those tools do not exist as far as
/// any client can see.
pub fn tool_definitions(configured: bool) -> Vec<Tool> {
    let program_prop =
        json!({"type": "string", "description": "HackerOne program handle, e.g. 'gitlab'."});
    let mut defs = vec![
        tool(
            "search_disclosed_reports",
            "Search HackerOne Hacktivity's disclosed reports. Run it before writing a report to check for duplicates on the same program, and to find disclosed techniques for a bug class. The query is matched by HackerOne's search (supports AND / OR); program narrows to one program's disclosures.",
            json!({"type": "object", "properties": {
                "query": {"type": "string", "description": "Keywords, e.g. 'ssrf', 'oauth AND redirect_uri'."},
                "program": program_prop.clone(),
                "severity": {"type": "array", "items": {"type": "string", "enum": ["none", "low", "medium", "high", "critical"]}, "description": "Keep only these severities."},
                "sort": {"type": "string", "enum": ["relevance", "votes", "bounty"], "default": "relevance"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 50, "default": 10}
            }}),
        ),
        tool(
            "get_program",
            "A public HackerOne program's bounty figures: base bounty, average bounty range, resolved report count, launch date and state.",
            json!({"type": "object", "properties": {"program": program_prop.clone()}, "required": ["program"]}),
        ),
        tool(
            "get_program_scope",
            "A public HackerOne program's structured scope (in-scope and out-of-scope assets, bounty eligibility, max severity, per-asset instructions) and its policy text. Check this before touching any asset.",
            json!({"type": "object", "properties": {
                "program": program_prop.clone(),
                "include_policy": {"type": "boolean", "default": true, "description": "Include the full policy text (can be long)."}
            }, "required": ["program"]}),
        ),
        tool(
            "get_report",
            "Fetch a disclosed HackerOne report's full write-up body and public metadata by id or url. Use it when testing a vuln class to read the real precedent report's reproduction steps and bypasses before mirroring them on a live target. Returns a note when the public body is thin or empty.",
            json!({"type": "object", "properties": {
                "id": {"type": "integer", "description": "Report id, e.g. 826361."},
                "url": {"type": "string", "description": "Report url, e.g. https://hackerone.com/reports/826361."}
            }}),
        ),
    ];
    // The MCP Apps link (SEP-1865): the triage board's primary
    // backing tool carries `_meta.ui.resourceUri` on its
    // DEFINITION (tools/list). Nothing about its results changes.
    defs[0].meta = Some(app::tool_ui_meta());
    if configured {
        defs.push(tool(
            "list_my_programs",
            "Programs your HackerOne account can see through the Hacker API, including private programs you are invited to. Read-only.",
            json!({"type": "object", "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 100}
            }}),
        ));
        defs.push(tool(
            "get_my_program",
            "One program's policy and full structured scope as your account sees it, private programs included. Read-only.",
            json!({"type": "object", "properties": {"program": program_prop.clone()}, "required": ["program"]}),
        ));
        defs.push(tool(
            "list_my_reports",
            "Your own HackerOne reports with their state, optionally for one program. Use it to check you have not already reported something. Read-only.",
            json!({"type": "object", "properties": {
                "program": program_prop,
                "limit": {"type": "integer", "minimum": 1, "maximum": 500, "default": 50}
            }}),
        ));
    }
    defs
}

fn text_result(value: &Value, is_error: bool) -> CallToolResult {
    let content = vec![ContentBlock::text(value.to_string())];
    if is_error {
        CallToolResult::error(content)
    } else {
        CallToolResult::success(content)
    }
}

fn err_result(msg: &str) -> CallToolResult {
    text_result(&json!({"error": msg}), true)
}

fn outcome(result: Result<Value, String>) -> CallToolResult {
    match result {
        Ok(v) => text_result(&v, false),
        Err(e) => err_result(&e),
    }
}

fn call_tool(client: &Client, creds: &CredCache, name: &str, args: &Value) -> CallToolResult {
    match name {
        "search_disclosed_reports" => outcome(tools::search_disclosed_reports(client, args)),
        "get_program" => outcome(tools::get_program(client, args)),
        "get_program_scope" => outcome(tools::get_program_scope(client, args)),
        "get_report" => outcome(tools::get_report(client, args)),
        "list_my_programs" | "get_my_program" | "list_my_reports" => match creds.state() {
            CredState::Configured(c) => {
                let c = &c;
                outcome(match name {
                    "list_my_programs" => tools::list_my_programs(client, c, args),
                    "get_my_program" => tools::get_my_program(client, c, args),
                    _ => tools::list_my_reports(client, c, args),
                })
            }
            CredState::Unavailable(reason) => text_result(
                &json!({
                    "error": "HackerOne credentials unavailable",
                    "detail": reason,
                    "expected_pass_entries": crate::creds::DEFAULT_ENTRIES,
                }),
                true,
            ),
        },
        _ => err_result("unknown tool"),
    }
}

pub struct HackerOneServer {
    client: Arc<Client>,
    creds: Arc<CredCache>,
}

impl HackerOneServer {
    pub fn new(client: Client, creds: CredCache) -> Self {
        HackerOneServer {
            client: Arc::new(client),
            creds: Arc::new(creds),
        }
    }
}

impl ServerHandler for HackerOneServer {
    fn get_info(&self) -> InitializeResult {
        let mut server_info = Implementation::default();
        server_info.name = "hackerone".to_string();
        server_info.version = env!("CARGO_PKG_VERSION").to_string();
        let mut info = InitializeResult::default();
        info.protocol_version = ProtocolVersion::V_2026_07_28;
        let mut capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .build();
        let mut extensions = ExtensionCapabilities::new();
        extensions.insert(app::UI_EXTENSION_ID.to_string(), app::extension_settings());
        capabilities.extensions = Some(extensions);
        info.capabilities = capabilities;
        info.server_info = server_info;
        info
    }

    fn supported_protocol_versions(&self) -> Cow<'static, [ProtocolVersion]> {
        Cow::Borrowed(&[ProtocolVersion::V_2026_07_28])
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        // Credential state decides the catalog; the check shells
        // out to pass, so it runs on a blocking thread.
        let creds = Arc::clone(&self.creds);
        let configured = tokio::task::spawn_blocking(move || creds.state().credentials().is_some())
            .await
            .unwrap_or(false);
        Ok(ListToolsResult {
            tools: tool_definitions(configured),
            ..Default::default()
        })
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        Ok(ListResourcesResult {
            resources: vec![app::board_resource()],
            ..Default::default()
        })
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, ErrorData> {
        if request.uri != app::BOARD_URI {
            return Err(ErrorData::invalid_params(
                format!("unknown resource: {}", request.uri),
                None,
            ));
        }
        let client = Arc::clone(&self.client);
        let creds = Arc::clone(&self.creds);
        // Render at read time from a bounded triage snapshot;
        // the snapshot's backing calls are bounded reads (see
        // app::triage_snapshot) and never run on the runtime.
        let outcome =
            tokio::task::spawn_blocking(move || app::triage_snapshot(&client, &creds)).await;
        match outcome {
            Ok(payload) => {
                Ok(
                    ReadResourceResult::new(vec![ResourceContents::TextResourceContents {
                        uri: app::BOARD_URI.to_string(),
                        mime_type: Some(app::APP_MIME_TYPE.to_string()),
                        text: app::render_board(&payload),
                        meta: Some(app::resource_ui_meta()),
                    }])
                    .into(),
                )
            }
            Err(join) => Err(ErrorData::internal_error(
                format!("render task failed: {join}"),
                None,
            )),
        }
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let name = request.name.to_string();
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        let client = Arc::clone(&self.client);
        let creds = Arc::clone(&self.creds);
        let outcome =
            tokio::task::spawn_blocking(move || call_tool(&client, &creds, &name, &arguments))
                .await;
        match outcome {
            Ok(result) => Ok(result.into()),
            Err(join) => Err(ErrorData::internal_error(
                format!("tool task failed: {join}"),
                None,
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_without_credentials_is_the_four_public_tools() {
        let defs = tool_definitions(false);
        let names: Vec<String> = defs.iter().map(|t| t.name.to_string()).collect();
        assert_eq!(names, PUBLIC_TOOLS);
    }

    #[test]
    fn catalog_with_credentials_is_all_seven() {
        let defs = tool_definitions(true);
        let names: Vec<String> = defs.iter().map(|t| t.name.to_string()).collect();
        let mut expected: Vec<String> = PUBLIC_TOOLS.iter().map(|s| s.to_string()).collect();
        expected.extend(KEYED_TOOLS.iter().map(|s| s.to_string()));
        assert_eq!(names, expected);
    }

    #[test]
    fn capabilities_advertise_the_apps_extension() {
        let server = HackerOneServer::new(Client::new(), CredCache::new());
        let info = server.get_info();
        assert!(info.capabilities.tools.is_some(), "tools kept");
        assert!(info.capabilities.resources.is_some(), "resources present");
        let extensions = info.capabilities.extensions.expect("extensions map");
        let settings = extensions.get(app::UI_EXTENSION_ID).expect("ui extension");
        assert_eq!(settings["mimeTypes"], json!(["text/html;profile=mcp-app"]));
    }

    #[test]
    fn search_tool_definition_links_the_board() {
        let defs = tool_definitions(false);
        let meta = defs[0].meta.as_ref().expect("search tool meta");
        assert_eq!(meta["ui"]["resourceUri"], app::BOARD_URI);
        for t in &defs[1..] {
            assert!(t.meta.is_none(), "{} carries no ui link", t.name);
        }
    }

    #[test]
    fn every_tool_is_annotated_read_only() {
        for t in tool_definitions(true) {
            let a = t.annotations.expect("annotations");
            assert_eq!(a.read_only_hint, Some(true), "{}", t.name);
            assert_eq!(a.destructive_hint, Some(false), "{}", t.name);
            assert!(t.input_schema.get("type").is_some(), "{}", t.name);
        }
    }

    #[test]
    fn no_mutation_shaped_tool_exists() {
        // Adversarial: the surface must give a mutation attempt
        // nowhere to land — the catalog is exactly the seven
        // reads, and dispatch answers anything else as unknown.
        for name in [
            "submit_report",
            "create_report",
            "update_report",
            "delete_report",
            "close_report",
            "add_comment",
        ] {
            let cache = CredCache::new();
            let result = call_tool(&Client::new(), &cache, name, &json!({}));
            assert!(result.is_error.unwrap_or(false), "{name}");
        }
    }

    #[test]
    fn keyed_call_without_credentials_refuses_structured() {
        // The test environment has no usable pass entry for the
        // fixture override, so the state is Unavailable; the call
        // must refuse with the structured payload, and crucially
        // must not panic or attempt the network.
        // SAFETY: env mutation is process-global; this test owns
        // the variable name outright and no other test reads it.
        unsafe {
            std::env::set_var(crate::creds::ENTRY_ENV, "h1-test-definitely-absent");
        }
        let cache = CredCache::new();
        let result = call_tool(&Client::new(), &cache, "list_my_programs", &json!({}));
        assert!(result.is_error.unwrap_or(false));
        let wire = serde_json::to_value(&result).expect("serialize result");
        let text = wire["content"][0]["text"].as_str().expect("text content");
        let payload: Value = serde_json::from_str(text).expect("json payload");
        assert_eq!(payload["error"], "HackerOne credentials unavailable");
        assert_eq!(
            payload["expected_pass_entries"],
            json!(["hackerone/api", "api/h1"])
        );
        unsafe {
            std::env::remove_var(crate::creds::ENTRY_ENV);
        }
    }
}
