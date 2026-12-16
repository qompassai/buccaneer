//! HackerOne API credentials, sourced from `pass`.
//!
//! The Hacker API authenticates with an identifier + token pair
//! (HTTP Basic). Both halves are pass-class secrets: this module
//! reads them with `pass show` and from nowhere else. Entry names,
//! in the order tried: the `HACKERONE_PASS_ENTRY` override when
//! set (exclusive), then the XDG config file's `pass_entry`
//! (exclusive) or `pass_entries` list
//! ($XDG_CONFIG_HOME/buccaneer/buccaneer.toml, else
//! ~/.config/buccaneer/buccaneer.toml), then `hackerone/api`,
//! then `api/h1`. The config file names entries only — credential
//! values never enter it; they come from `pass` alone.
//!
//! Accepted entry layouts (first that parses wins):
//!   * one line: `identifier:token`
//!   * two lines: identifier on line 1, token on line 2
//!   * a labelled identifier line (`identifier:`, `username:`,
//!     `user:`, `api_id:`) plus one bare token line
//!   * one bare line: the token alone. The store's current
//!     entries are in this shape, so the identifier — a username,
//!     not a secret of the token's class — is taken from the
//!     `HACKERONE_API_IDENTIFIER` environment variable instead.
//!     Without it the pair is incomplete and the state stays
//!     Unavailable, with the reason naming the variable.
//!
//! Failure is a value, not a panic: a missing entry, a locked GPG
//! agent (the normal state of a non-interactive session), or an
//! unparseable entry all yield [`CredState::Unavailable`] with a
//! human reason, and the keyed tools stay unlisted. Credential
//! values are never written to logs, errors, or debug output —
//! the `Debug` implementation is redacted by construction.

use std::fmt;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Pass entries tried when no override is set, in order.
pub const DEFAULT_ENTRIES: [&str; 2] = ["hackerone/api", "api/h1"];
/// Environment variable naming a single pass entry to use instead.
pub const ENTRY_ENV: &str = "HACKERONE_PASS_ENTRY";
/// Environment variable supplying the API identifier when a pass
/// entry holds the token alone.
pub const IDENTIFIER_ENV: &str = "HACKERONE_API_IDENTIFIER";
/// How long an Unavailable result is cached before a retry. A
/// locked agent is the common case; retrying on every tools/list
/// would shell out to gpg each time for nothing.
const RETRY_AFTER: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct Credentials {
    identifier: String,
    token: String,
}

impl Credentials {
    pub fn identifier(&self) -> &str {
        &self.identifier
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    /// The `Authorization` header value for the Hacker API:
    /// `Basic base64(identifier:token)`, built on demand so the
    /// pair is never kept in a second stored form.
    pub fn basic_header(&self) -> String {
        use base64::Engine as _;
        let raw = format!("{}:{}", self.identifier, self.token);
        format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(raw.as_bytes())
        )
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(<redacted>)")
    }
}

#[derive(Clone, Debug)]
pub enum CredState {
    Configured(Credentials),
    Unavailable(String),
}

impl CredState {
    pub fn credentials(&self) -> Option<&Credentials> {
        match self {
            CredState::Configured(c) => Some(c),
            CredState::Unavailable(_) => None,
        }
    }
}

/// Parse one pass entry's content into a credential pair. Pure:
/// fixture-tested without touching a real store.
pub fn parse_entry(content: &str) -> Option<Credentials> {
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    // A labelled identifier line plus one bare token line.
    let mut identifier: Option<String> = None;
    let mut bare: Vec<&str> = Vec::new();
    for line in &lines {
        let lower = line.to_ascii_lowercase();
        let label = ["identifier:", "username:", "user:", "api_id:", "api-id:"]
            .iter()
            .find(|p| lower.starts_with(**p));
        match label {
            Some(p) => identifier = Some(line[p.len()..].trim().to_string()),
            None => bare.push(line),
        }
    }
    if let Some(id) = identifier {
        if !id.is_empty()
            && let Some(tok) = bare.first()
        {
            return Some(Credentials {
                identifier: id,
                token: tok.to_string(),
            });
        }
        return None;
    }

    match lines.len() {
        // `identifier:token` on one line.
        1 => {
            let (id, tok) = lines[0].split_once(':')?;
            let (id, tok) = (id.trim(), tok.trim());
            if id.is_empty() || tok.is_empty() {
                None
            } else {
                Some(Credentials {
                    identifier: id.to_string(),
                    token: tok.to_string(),
                })
            }
        }
        // Identifier on line 1, token on line 2.
        2 => {
            let (id, tok) = (lines[0], lines[1]);
            if id.is_empty() || tok.is_empty() || id.contains(':') {
                None
            } else {
                Some(Credentials {
                    identifier: id.to_string(),
                    token: tok.to_string(),
                })
            }
        }
        _ => None,
    }
}

/// The outcome of parsing one entry's content: a complete pair,
/// a token with no identifier stored beside it, or nothing
/// usable at all.
pub enum EntryParse {
    Pair(Credentials),
    TokenOnly(String),
    Invalid,
}

/// [`parse_entry`], plus the token-only shape the store's
/// current entries actually use.
pub fn parse_entry_partial(content: &str) -> EntryParse {
    if let Some(c) = parse_entry(content) {
        return EntryParse::Pair(c);
    }
    let lines: Vec<&str> = content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() == 1 && !lines[0].contains(':') {
        return EntryParse::TokenOnly(lines[0].to_string());
    }
    EntryParse::Invalid
}

fn pass_show(entry: &str) -> Result<String, String> {
    let out = Command::new("pass")
        .args(["show", entry])
        .output()
        .map_err(|e| format!("cannot run pass: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "pass show {entry} failed (missing entry or locked agent)"
        ));
    }
    String::from_utf8(out.stdout).map_err(|_| format!("pass entry {entry} is not UTF-8"))
}

/// The XDG config file's recognised keys. Unknown keys are
/// refused (a typo must not silently drop a setting). Only entry
/// NAMES and the API identifier live here — never credential
/// values.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub pass_entries: Option<Vec<String>>,
    pub pass_entry: Option<String>,
    pub api_identifier: Option<String>,
}

/// Where the config file lives:
/// `$XDG_CONFIG_HOME/buccaneer/buccaneer.toml`, else
/// `~/.config/buccaneer/buccaneer.toml`.
fn config_path() -> Option<std::path::PathBuf> {
    let base = match std::env::var("XDG_CONFIG_HOME") {
        Ok(dir) if !dir.is_empty() => std::path::PathBuf::from(dir),
        _ => std::path::PathBuf::from(std::env::var("HOME").ok()?).join(".config"),
    };
    Some(base.join("buccaneer").join("buccaneer.toml"))
}

/// Load the config file when one exists. A missing file is not
/// an error; a malformed file is reported as a load failure
/// reason (fail-closed, never a panic).
pub fn load_file_config() -> Result<FileConfig, String> {
    let Some(path) = config_path() else {
        return Ok(FileConfig::default());
    };
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(FileConfig::default());
        }
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    toml::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", path.display()))
}

/// The pass entries to try, in order. The environment override
/// and the file's `pass_entry` are each exclusive (they name the
/// one entry to use); the file's `pass_entries` list replaces
/// the defaults as a list; otherwise the defaults apply.
pub fn resolve_entries(file: &FileConfig) -> Vec<String> {
    if let Ok(e) = std::env::var(ENTRY_ENV)
        && !e.trim().is_empty()
    {
        return vec![e.trim().to_string()];
    }
    resolve_entries_with_env(file, None)
}

fn resolve_entries_with_env(file: &FileConfig, env_entry: Option<&str>) -> Vec<String> {
    if let Some(e) = env_entry
        && !e.trim().is_empty()
    {
        return vec![e.trim().to_string()];
    }
    if let Some(e) = &file.pass_entry
        && !e.trim().is_empty()
    {
        return vec![e.trim().to_string()];
    }
    if let Some(list) = &file.pass_entries
        && !list.is_empty()
    {
        return list.clone();
    }
    DEFAULT_ENTRIES.iter().map(|s| s.to_string()).collect()
}

/// The API identifier: environment over config file.
fn resolve_identifier(file: &FileConfig) -> Option<String> {
    if let Ok(id) = std::env::var(IDENTIFIER_ENV) {
        let id = id.trim();
        if !id.is_empty() {
            return Some(id.to_string());
        }
    }
    file.api_identifier
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Try each configured entry in order. The override, when set,
/// is exclusive — it names the one entry to use, which keeps
/// tests and alternate stores deterministic. Never panics; every
/// failure mode lands in the returned reason string.
pub fn load() -> CredState {
    let file = match load_file_config() {
        Ok(f) => f,
        Err(e) => return CredState::Unavailable(format!("buccaneer config: {e}")),
    };
    let entries = resolve_entries(&file);

    let mut reasons = Vec::new();
    let mut token_only: Option<String> = None;
    for entry in &entries {
        match pass_show(entry) {
            Ok(content) => match parse_entry_partial(&content) {
                EntryParse::Pair(c) => return CredState::Configured(c),
                EntryParse::TokenOnly(t) => {
                    reasons.push(format!("{entry}: token only, no identifier stored"));
                    if token_only.is_none() {
                        token_only = Some(t);
                    }
                }
                EntryParse::Invalid => reasons.push(format!("{entry}: unrecognized layout")),
            },
            Err(r) => reasons.push(r),
        }
    }
    // A token without its identifier is half a credential pair:
    // the identifier may arrive as plain configuration.
    if let Some(token) = token_only {
        if let Some(id) = resolve_identifier(&file) {
            return CredState::Configured(Credentials {
                identifier: id,
                token,
            });
        }
        reasons.push(format!(
            "set {IDENTIFIER_ENV} to the HackerOne API identifier to complete the pair"
        ));
    }
    CredState::Unavailable(reasons.join("; "))
}

/// Process-lifetime cache over [`load`]: a Configured result is
/// kept; an Unavailable result is retried only after
/// [`RETRY_AFTER`], so an agent unlocked mid-session is picked up
/// without hammering gpg on every call.
pub struct CredCache {
    inner: Mutex<Option<(Instant, CredState)>>,
}

impl CredCache {
    pub fn new() -> Self {
        CredCache {
            inner: Mutex::new(None),
        }
    }

    pub fn state(&self) -> CredState {
        {
            let guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((at, state)) = &*guard {
                match state {
                    CredState::Configured(_) => return state.clone(),
                    CredState::Unavailable(_) if at.elapsed() < RETRY_AFTER => {
                        return state.clone();
                    }
                    _ => {}
                }
            }
        }
        let fresh = load();
        *self.inner.lock().unwrap_or_else(|p| p.into_inner()) =
            Some((Instant::now(), fresh.clone()));
        fresh
    }
}

impl Default for CredCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixture values are invented for these tests; they are not
    // and must never become real credentials.
    const ID: &str = "fixture-identifier";
    const TOK: &str = "fixture-token-0123456789";

    #[test]
    fn parses_one_line_colon_layout() {
        let c = parse_entry(&format!("{ID}:{TOK}\n")).expect("parse");
        assert_eq!(c.identifier(), ID);
        assert_eq!(c.token(), TOK);
    }

    #[test]
    fn parses_two_line_layout() {
        let c = parse_entry(&format!("{ID}\n{TOK}\n")).expect("parse");
        assert_eq!(c.identifier(), ID);
        assert_eq!(c.token(), TOK);
    }

    #[test]
    fn parses_labelled_identifier_layout() {
        let c = parse_entry(&format!("username: {ID}\n{TOK}\n")).expect("parse");
        assert_eq!(c.identifier(), ID);
        assert_eq!(c.token(), TOK);
    }

    #[test]
    fn rejects_token_only_and_empty() {
        assert!(parse_entry(TOK).is_none());
        assert!(parse_entry("").is_none());
        assert!(parse_entry("\n\n").is_none());
        assert!(parse_entry(&format!("{ID}:")).is_none());
        assert!(parse_entry(&format!(":{TOK}")).is_none());
    }

    #[test]
    fn partial_parse_recognizes_token_only() {
        match parse_entry_partial(&format!("{TOK}\n")) {
            EntryParse::TokenOnly(t) => assert_eq!(t, TOK),
            _ => panic!("expected TokenOnly"),
        }
        // A colon-bearing single line that failed the pair parse
        // is invalid, not a token.
        assert!(matches!(
            parse_entry_partial(&format!("{ID}:")),
            EntryParse::Invalid
        ));
        assert!(matches!(
            parse_entry_partial(&format!("{ID}:{TOK}")),
            EntryParse::Pair(_)
        ));
        assert!(matches!(parse_entry_partial(""), EntryParse::Invalid));
    }

    #[test]
    fn rejects_three_bare_lines() {
        assert!(parse_entry(&format!("{ID}\n{TOK}\nextra\n")).is_none());
    }

    #[test]
    fn debug_output_is_redacted() {
        let c = parse_entry(&format!("{ID}:{TOK}")).expect("parse");
        let dbg = format!("{c:?}");
        assert!(!dbg.contains(ID), "identifier leaked into Debug");
        assert!(!dbg.contains(TOK), "token leaked into Debug");
    }

    #[test]
    fn basic_header_carries_the_pair() {
        use base64::Engine as _;
        let c = parse_entry(&format!("{ID}:{TOK}")).expect("parse");
        let header = c.basic_header();
        let b64 = header.strip_prefix("Basic ").expect("prefix");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .expect("base64");
        assert_eq!(String::from_utf8(raw).expect("utf8"), format!("{ID}:{TOK}"));
    }

    #[test]
    fn file_config_parses_and_refuses_unknown_keys() {
        let cfg: FileConfig = toml::from_str(
            "pass_entries = [\"a/b\", \"c/d\"]\napi_identifier = \"fixture-id\"\n",
        )
        .expect("parse");
        assert_eq!(cfg.pass_entries.as_deref(), Some(&["a/b".to_string(), "c/d".to_string()][..]));
        assert!(toml::from_str::<FileConfig>("token = \"x\"\n").is_err());
    }

    #[test]
    fn entry_resolution_precedence() {
        let mut file = FileConfig::default();
        assert_eq!(resolve_entries_with_env(&file, None), DEFAULT_ENTRIES.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        file.pass_entries = Some(vec!["x/1".to_string(), "x/2".to_string()]);
        assert_eq!(resolve_entries_with_env(&file, None), vec!["x/1", "x/2"]);
        file.pass_entry = Some("only/this".to_string());
        assert_eq!(resolve_entries_with_env(&file, None), vec!["only/this"]);
        assert_eq!(
            resolve_entries_with_env(&file, Some("env/wins")),
            vec!["env/wins"]
        );
    }
}
