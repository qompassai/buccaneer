//! The MCP Apps protocol proof (SEP-1865) for the triage board.
//!
//! A scripted client drives the real binary over stdio through
//! two sessions, with a fake `pass` that always fails (no
//! credentials, ever — so no keyed call and no board read can
//! reach the network; the board renders its structured
//! unavailable sections):
//! - Session A declares `io.modelcontextprotocol/ui` in its
//!   client capabilities: discover must advertise the extension
//!   back, the board must be listable and readable as a `ui://`
//!   resource with the Apps MIME type and empty CSP, and
//!   `search_disclosed_reports` must carry the
//!   `_meta.ui.resourceUri` link on its tools/list definition.
//! - Session B withholds the extension: `list_my_programs`
//!   (deterministic without credentials — a structured refusal,
//!   no network) must return text byte-identical to session A's.
//!
//! Plus adversarial reads: an unknown `ui://` URI is a typed
//! refusal, and a URI-less `resources/read` is refused at the
//! era guard.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use serde_json::{Value, json};

struct Session {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
}

impl Session {
    fn spawn(envs: &[(&str, &str)]) -> Session {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_hackerone-mcp"));
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn server");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        });
        Session {
            child,
            stdin,
            lines: rx,
        }
    }

    fn send(&mut self, frame: &Value) {
        let mut line = serde_json::to_string(frame).expect("frame");
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).expect("write");
        self.stdin.flush().expect("flush");
    }

    fn recv(&self) -> Value {
        let line = self
            .lines
            .recv_timeout(Duration::from_secs(15))
            .expect("server response within 15s");
        serde_json::from_str(&line).expect("response is JSON")
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!(
            "hackerone-mcp-apps-{}-{tag}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create tempdir");
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A PATH whose `pass` always fails: no credentials, ever.
fn failing_pass_path() -> (TempDir, String) {
    let dir = TempDir::new("nopass");
    let script = dir.0.join("pass");
    std::fs::write(&script, "#!/bin/sh\nexit 1\n").expect("write fake pass");
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(&script).expect("meta").permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&script, perms).expect("chmod");
    let path = format!(
        "{}:{}",
        dir.0.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    (dir, path)
}

/// Modern-era frame. `caps` is the clientCapabilities object —
/// session A declares the Apps extension, session B withholds it.
fn modern_frame(id: i64, method: &str, params: Value, caps: Value) -> Value {
    let mut params = params;
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": caps,
    });
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn ui_caps() -> Value {
    json!({"extensions": {"io.modelcontextprotocol/ui": {"mimeTypes": ["text/html;profile=mcp-app"]}}})
}

fn no_caps() -> Value {
    json!({})
}

fn spawn_failing() -> (TempDir, Session) {
    let (dir, path) = failing_pass_path();
    let session = Session::spawn(&[("PATH", &path), ("HACKERONE_PASS_ENTRY", "hackerone/api")]);
    (dir, session)
}

fn call_list_my_programs(s: &mut Session, id: i64, caps: Value) -> String {
    s.send(&modern_frame(
        id,
        "tools/call",
        json!({"name": "list_my_programs", "arguments": {}}),
        caps,
    ));
    let resp = s.recv();
    assert_eq!(
        resp["result"]["isError"], true,
        "refusal without credentials"
    );
    resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text content")
        .to_string()
}

#[test]
fn apps_session_negotiates_fetches_and_falls_back() {
    let (_dir, mut a) = spawn_failing();

    // Discover advertises the extension back, with resources.
    a.send(&modern_frame(1, "server/discover", json!({}), ui_caps()));
    let discover = a.recv();
    let caps = &discover["result"]["capabilities"];
    assert!(caps["tools"].is_object(), "tools capability present");
    assert!(
        caps["resources"].is_object(),
        "resources capability present"
    );
    assert_eq!(
        caps["extensions"]["io.modelcontextprotocol/ui"]["mimeTypes"],
        json!(["text/html;profile=mcp-app"])
    );

    // resources/list: exactly the one board, Apps MIME, empty CSP.
    a.send(&modern_frame(2, "resources/list", json!({}), ui_caps()));
    let list = a.recv();
    let resources = list["result"]["resources"]
        .as_array()
        .expect("resources array");
    assert_eq!(resources.len(), 1, "exactly one surface");
    assert_eq!(resources[0]["uri"], "ui://hackerone/triage-board");
    assert_eq!(resources[0]["mimeType"], "text/html;profile=mcp-app");
    let csp = &resources[0]["_meta"]["ui"]["csp"];
    for key in [
        "connectDomains",
        "resourceDomains",
        "frameDomains",
        "baseUriDomains",
    ] {
        assert_eq!(csp[key], json!([]), "{key} empty");
    }
    assert_eq!(resources[0]["_meta"]["ui"]["permissions"], json!({}));

    // resources/read: the rendered board with its payload block.
    a.send(&modern_frame(
        3,
        "resources/read",
        json!({"uri": "ui://hackerone/triage-board"}),
        ui_caps(),
    ));
    let read = a.recv();
    let contents = read["result"]["contents"]
        .as_array()
        .expect("contents array");
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["mimeType"], "text/html;profile=mcp-app");
    let html = contents[0]["text"].as_str().expect("html text");
    assert!(html.contains("triage board"), "board title in page");
    assert!(html.contains("id=\"triage-data\""), "payload block present");
    assert!(
        html.contains("\"credentials\":{\"configured\":false"),
        "live snapshot shows the unavailable credential state"
    );
    assert_eq!(
        contents[0]["_meta"]["ui"]["csp"]["connectDomains"],
        json!([]),
        "content item carries the same CSP"
    );

    // tools/list: the backing tool's DEFINITION carries the link.
    a.send(&modern_frame(4, "tools/list", json!({}), ui_caps()));
    let tools = a.recv();
    let search = tools["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .find(|t| t["name"] == "search_disclosed_reports")
        .expect("search tool listed")
        .clone();
    assert_eq!(
        search["_meta"]["ui"]["resourceUri"],
        "ui://hackerone/triage-board"
    );

    // Session A backing-tool text.
    let text_a = call_list_my_programs(&mut a, 5, ui_caps());

    // Session B withholds the extension: byte-identical text.
    let (_dir_b, mut b) = spawn_failing();
    b.send(&modern_frame(1, "server/discover", json!({}), no_caps()));
    let _ = b.recv();
    let text_b = call_list_my_programs(&mut b, 2, no_caps());
    assert_eq!(
        text_a, text_b,
        "text result byte-identical with/without negotiation"
    );
}

#[test]
fn unknown_resource_read_is_a_typed_refusal() {
    let (_dir, mut s) = spawn_failing();
    s.send(&modern_frame(1, "server/discover", json!({}), ui_caps()));
    let _ = s.recv();
    s.send(&modern_frame(
        2,
        "resources/read",
        json!({"uri": "ui://hackerone/nope"}),
        ui_caps(),
    ));
    let resp = s.recv();
    assert_eq!(resp["error"]["code"], -32602);
    assert!(
        resp["error"]["message"]
            .as_str()
            .expect("message")
            .contains("ui://hackerone/nope"),
        "refusal names the URI: {resp}"
    );
}

#[test]
fn read_without_uri_is_refused_at_the_guard() {
    let (_dir, mut s) = spawn_failing();
    s.send(&modern_frame(1, "server/discover", json!({}), ui_caps()));
    let _ = s.recv();
    s.send(&modern_frame(2, "resources/read", json!({}), ui_caps()));
    let resp = s.recv();
    assert_eq!(resp["error"]["code"], -32602);
    assert_eq!(resp["error"]["message"], "resources/read requires a uri");
}
