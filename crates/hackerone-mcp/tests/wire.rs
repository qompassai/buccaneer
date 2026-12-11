//! Wire-level integration tests: the built binary spoken to over
//! stdio with raw JSON-RPC frames, exactly as a client (or a
//! probe) would. Credential state is controlled with a fake
//! `pass` on PATH, so both catalog shapes are deterministic and
//! no real store is ever touched.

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

    fn send_raw(&mut self, raw: &str) {
        self.stdin.write_all(raw.as_bytes()).expect("write");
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

/// Minimal self-cleaning temp directory (avoids a dev-dependency
/// for one helper).
struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let dir = std::env::temp_dir().join(format!(
            "hackerone-mcp-test-{}-{tag}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("create tempdir");
        TempDir(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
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
    let script = dir.path().join("pass");
    std::fs::write(&script, "#!/bin/sh\nexit 1\n").expect("write fake pass");
    make_executable(&script);
    let path = format!(
        "{}:{}",
        dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    (dir, path)
}

/// A PATH whose `pass` serves an invented fixture pair. The
/// values are fixtures; if a bug ever sent them to HackerOne the
/// API would simply refuse them.
fn fixture_pass_path() -> (TempDir, String) {
    let dir = TempDir::new("fakepass");
    let script = dir.path().join("pass");
    std::fs::write(
        &script,
        "#!/bin/sh\nprintf 'fixture-identifier\\nfixture-token\\n'\n",
    )
    .expect("write fake pass");
    make_executable(&script);
    let path = format!(
        "{}:{}",
        dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    (dir, path)
}

/// A PATH whose `pass` serves a bare token only — the shape the
/// real store's entries are in (identifier stored nowhere).
fn token_only_pass_path() -> (TempDir, String) {
    let dir = TempDir::new("tokenpass");
    let script = dir.path().join("pass");
    std::fs::write(&script, "#!/bin/sh\nprintf 'fixture-token\\n'\n").expect("write fake pass");
    make_executable(&script);
    let path = format!(
        "{}:{}",
        dir.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    (dir, path)
}

fn make_executable(p: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(p).expect("meta").permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(p, perms).expect("chmod");
}

/// Modern-era frame: per-request `_meta` inside params carries the
/// namespaced protocolVersion + clientCapabilities (fleet shape,
/// mirrored from broadside's integration tests).
fn modern_frame(id: i64, method: &str, params: Value) -> Value {
    let mut params = params;
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn discover(s: &mut Session, id: i64) -> Value {
    s.send(&modern_frame(id, "server/discover", json!({})));
    s.recv()
}

fn tools_list(s: &mut Session, id: i64) -> Vec<String> {
    s.send(&modern_frame(id, "tools/list", json!({})));
    let resp = s.recv();
    resp["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name").to_string())
        .collect()
}

#[test]
fn discover_advertises_exactly_the_modern_era() {
    let (_dir, path) = failing_pass_path();
    let mut s = Session::spawn(&[("PATH", &path)]);
    let resp = discover(&mut s, 1);
    assert_eq!(resp["result"]["supportedVersions"], json!(["2026-07-28"]));
    assert_eq!(
        resp["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "hackerone"
    );
}

#[test]
fn legacy_initialize_is_refused_and_the_server_survives() {
    let (_dir, path) = failing_pass_path();
    let mut s = Session::spawn(&[("PATH", &path)]);
    s.send(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "probe", "version": "0"}}
    }));
    let refusal = s.recv();
    assert_eq!(refusal["error"]["code"], -32022);
    assert_eq!(refusal["error"]["data"]["supported"], json!(["2026-07-28"]));
    assert_eq!(refusal["error"]["data"]["requested"], "2025-06-18");
    // The process stays up and answers modern frames afterwards.
    let resp = discover(&mut s, 2);
    assert_eq!(resp["result"]["supportedVersions"], json!(["2026-07-28"]));
}

#[test]
fn malformed_line_gets_parse_error_and_the_server_survives() {
    let (_dir, path) = failing_pass_path();
    let mut s = Session::spawn(&[("PATH", &path)]);
    s.send_raw("{not json\n");
    let err = s.recv();
    assert_eq!(err["error"]["code"], -32700);
    assert_eq!(err["id"], Value::Null);
    let resp = discover(&mut s, 1);
    assert_eq!(resp["result"]["supportedVersions"], json!(["2026-07-28"]));
}

#[test]
fn catalog_without_credentials_lists_only_public_tools() {
    let (_dir, path) = failing_pass_path();
    let mut s = Session::spawn(&[("PATH", &path), ("HACKERONE_PASS_ENTRY", "hackerone/api")]);
    discover(&mut s, 1);
    let names = tools_list(&mut s, 2);
    assert_eq!(
        names,
        vec![
            "search_disclosed_reports",
            "get_program",
            "get_program_scope",
            "get_report"
        ]
    );
}

#[test]
fn catalog_with_credentials_lists_all_seven_tools() {
    let (_dir, path) = fixture_pass_path();
    let mut s = Session::spawn(&[("PATH", &path), ("HACKERONE_PASS_ENTRY", "hackerone/api")]);
    discover(&mut s, 1);
    let names = tools_list(&mut s, 2);
    assert_eq!(names.len(), 7);
    for keyed in ["list_my_programs", "get_my_program", "list_my_reports"] {
        assert!(names.iter().any(|n| n == keyed), "missing {keyed}");
    }
}

#[test]
fn keyed_call_without_credentials_is_a_structured_refusal() {
    let (_dir, path) = failing_pass_path();
    let mut s = Session::spawn(&[("PATH", &path), ("HACKERONE_PASS_ENTRY", "hackerone/api")]);
    discover(&mut s, 1);
    s.send(&modern_frame(
        2,
        "tools/call",
        json!({"name": "list_my_programs", "arguments": {}}),
    ));
    let resp = s.recv();
    assert_eq!(resp["result"]["isError"], true);
    let text = resp["result"]["content"][0]["text"].as_str().expect("text");
    let payload: Value = serde_json::from_str(text).expect("payload json");
    assert_eq!(payload["error"], "HackerOne credentials unavailable");
}

#[test]
fn token_only_entry_plus_identifier_env_configures() {
    let (_dir, path) = token_only_pass_path();
    let mut s = Session::spawn(&[
        ("PATH", &path),
        ("HACKERONE_PASS_ENTRY", "hackerone/api"),
        ("HACKERONE_API_IDENTIFIER", "fixture-identifier"),
    ]);
    discover(&mut s, 1);
    let names = tools_list(&mut s, 2);
    assert_eq!(names.len(), 7);
}

#[test]
fn token_only_entry_without_identifier_stays_unconfigured() {
    let (_dir, path) = token_only_pass_path();
    let mut s = Session::spawn(&[
        ("PATH", &path),
        ("HACKERONE_PASS_ENTRY", "hackerone/api"),
        ("HACKERONE_API_IDENTIFIER", ""),
    ]);
    discover(&mut s, 1);
    let names = tools_list(&mut s, 2);
    assert_eq!(names.len(), 4);
    s.send(&modern_frame(
        3,
        "tools/call",
        json!({"name": "list_my_programs", "arguments": {}}),
    ));
    let resp = s.recv();
    assert_eq!(resp["result"]["isError"], true);
    let text = resp["result"]["content"][0]["text"].as_str().expect("text");
    assert!(
        text.contains("HACKERONE_API_IDENTIFIER"),
        "refusal names the missing half: {text}"
    );
}

#[test]
fn mutation_shaped_calls_have_nowhere_to_land() {
    let (_dir, path) = fixture_pass_path();
    let mut s = Session::spawn(&[("PATH", &path), ("HACKERONE_PASS_ENTRY", "hackerone/api")]);
    discover(&mut s, 1);
    for (i, name) in ["submit_report", "delete_report", "update_program"]
        .iter()
        .enumerate()
    {
        s.send(&modern_frame(
            10 + i as i64,
            "tools/call",
            json!({"name": name, "arguments": {}}),
        ));
        let resp = s.recv();
        assert_eq!(resp["result"]["isError"], true, "{name}");
        let text = resp["result"]["content"][0]["text"].as_str().expect("text");
        assert!(text.contains("unknown tool"), "{name}: {text}");
    }
}
