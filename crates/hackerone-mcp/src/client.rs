//! Bounded HTTP access to HackerOne's three read surfaces:
//! the public GraphQL endpoint (keyless), the public report JSON
//! resource (keyless), and the Hacker API (keyed, Basic auth).
//!
//! Every request is a read. GraphQL operations are queries sent
//! as POST bodies; everything else is a GET. There is no mutation
//! path in this client because there is none in the tool surface.
//!
//! Bounds, so a misbehaving or hostile upstream cannot hang or
//! flood the server: 10 s connect / 25 s receive timeouts, an
//! 8 MiB body bound enforced while reading, and pagination capped
//! at [`MAX_PAGES`] pages with an empty-page stop. Errors name the
//! surface and the HTTP status only — never headers, never
//! response bodies, never credential material.
//!
//! The credential is attached only to requests built from
//! `api_base`. Pagination follows the API's `links.next` by
//! extracting its path+query and rebuilding against `api_base`,
//! so a forged `next` pointing at another host is dropped, never
//! followed with the Authorization header attached.

use std::io::Read as _;
use std::time::Duration;

use serde_json::{Value, json};

use crate::creds::Credentials;

pub const GRAPHQL_URL: &str = "https://hackerone.com/graphql";
pub const WEB_BASE: &str = "https://hackerone.com";
pub const API_BASE: &str = "https://api.hackerone.com/v1/hackers";
/// Response body bound; the largest legitimate scope documents
/// and report bodies sit far below this.
pub const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
/// Hard pagination cap: at page[size]=100 this is 5,000 records,
/// well past any tool limit.
pub const MAX_PAGES: usize = 50;

const USER_AGENT: &str = concat!(
    "hackerone-mcp/",
    env!("CARGO_PKG_VERSION"),
    " (qompassai redteam workflow)"
);

#[derive(Debug)]
pub enum H1Error {
    /// Non-success HTTP status on a named surface.
    Http { surface: &'static str, status: u16 },
    /// Transport failure (DNS, connect, TLS, mid-body read).
    Transport {
        surface: &'static str,
        message: String,
    },
    /// Body exceeded the configured bound while reading.
    TooLarge { surface: &'static str },
    /// GraphQL returned an `errors` array.
    Graphql(String),
    /// Body was not the JSON shape the surface promises.
    Parse { surface: &'static str },
    /// The Hacker API refused the configured credentials (401/403).
    CredentialsRefused { status: u16 },
    /// 404 on a named surface.
    NotFound { surface: &'static str },
}

impl std::fmt::Display for H1Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            H1Error::Http { surface, status } => {
                write!(f, "HackerOne {surface} returned HTTP {status}")
            }
            H1Error::Transport { surface, message } => {
                write!(f, "HackerOne {surface} request failed: {message}")
            }
            H1Error::TooLarge { surface } => {
                write!(f, "HackerOne {surface} response exceeded the size bound")
            }
            H1Error::Graphql(m) => write!(f, "HackerOne GraphQL error: {m}"),
            H1Error::Parse { surface } => {
                write!(f, "HackerOne {surface} returned an unexpected body shape")
            }
            H1Error::CredentialsRefused { status } => {
                write!(
                    f,
                    "HackerOne refused the configured credentials (HTTP {status})"
                )
            }
            H1Error::NotFound { surface } => {
                write!(f, "HackerOne {surface}: not found, or not visible")
            }
        }
    }
}

impl std::error::Error for H1Error {}

#[derive(Clone)]
pub struct Client {
    /// Keyless agent; redirects allowed (the web surface 301s
    /// between host spellings).
    public_agent: ureq::Agent,
    /// Keyed agent; redirects refused, so the Authorization
    /// header can never be re-sent to a redirect target.
    api_agent: ureq::Agent,
    graphql_url: String,
    web_base: String,
    api_base: String,
    max_body: usize,
}

impl Client {
    pub fn new() -> Self {
        Self::with_bases(GRAPHQL_URL, WEB_BASE, API_BASE, MAX_BODY_BYTES)
    }

    /// Bases are parameters so tests can point the client at a
    /// loopback fixture server.
    pub fn with_bases(graphql_url: &str, web_base: &str, api_base: &str, max_body: usize) -> Self {
        let build = |redirects: u32| {
            let config = ureq::Agent::config_builder()
                .timeout_connect(Some(Duration::from_secs(10)))
                .timeout_recv_response(Some(Duration::from_secs(25)))
                .timeout_recv_body(Some(Duration::from_secs(25)))
                .http_status_as_error(false)
                .max_redirects(redirects)
                .user_agent(USER_AGENT)
                .build();
            ureq::Agent::new_with_config(config)
        };
        Client {
            public_agent: build(5),
            api_agent: build(0),
            graphql_url: graphql_url.to_string(),
            web_base: web_base.to_string(),
            api_base: api_base.to_string(),
            max_body,
        }
    }

    fn read_body(
        &self,
        response: &mut ureq::http::Response<ureq::Body>,
        surface: &'static str,
    ) -> Result<Value, H1Error> {
        let mut buf = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take((self.max_body + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| H1Error::Transport {
                surface,
                message: e.to_string(),
            })?;
        if buf.len() > self.max_body {
            return Err(H1Error::TooLarge { surface });
        }
        serde_json::from_slice(&buf).map_err(|_| H1Error::Parse { surface })
    }

    /// Run one GraphQL query document with variables; returns the
    /// `data` object. Keyless.
    pub fn graphql(&self, query: &str, variables: Value) -> Result<Value, H1Error> {
        const SURFACE: &str = "GraphQL";
        let mut response = self
            .public_agent
            .post(&self.graphql_url)
            .send_json(json!({"query": query, "variables": variables}))
            .map_err(|e| H1Error::Transport {
                surface: SURFACE,
                message: e.to_string(),
            })?;
        let status = response.status().as_u16();
        if status == 404 {
            return Err(H1Error::NotFound { surface: SURFACE });
        }
        if status != 200 {
            return Err(H1Error::Http {
                surface: SURFACE,
                status,
            });
        }
        let doc = self.read_body(&mut response, SURFACE)?;
        if let Some(errors) = doc.get("errors").and_then(Value::as_array)
            && !errors.is_empty()
        {
            let messages: Vec<String> = errors
                .iter()
                .map(|e| {
                    e.get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown error")
                        .to_string()
                })
                .collect();
            return Err(H1Error::Graphql(messages.join("; ")));
        }
        Ok(doc.get("data").cloned().unwrap_or(Value::Null))
    }

    /// Fetch the public report JSON resource. Keyless.
    pub fn report_json(&self, id: u64) -> Result<Value, H1Error> {
        const SURFACE: &str = "report";
        let url = format!("{}/reports/{id}.json", self.web_base);
        let mut response = self
            .public_agent
            .get(&url)
            .call()
            .map_err(|e| H1Error::Transport {
                surface: SURFACE,
                message: e.to_string(),
            })?;
        let status = response.status().as_u16();
        if status == 404 {
            return Err(H1Error::NotFound { surface: SURFACE });
        }
        if status != 200 {
            return Err(H1Error::Http {
                surface: SURFACE,
                status,
            });
        }
        self.read_body(&mut response, SURFACE)
    }

    /// One authenticated GET against the Hacker API; `path` is a
    /// path+query under `api_base` (e.g. `/programs?page[size]=100`).
    pub fn hacker_get(&self, path: &str, creds: &Credentials) -> Result<Value, H1Error> {
        const SURFACE: &str = "Hacker API";
        let url = format!("{}{}", self.api_base, path);
        let mut response = self
            .api_agent
            .get(&url)
            .header("Authorization", creds.basic_header())
            .header("Accept", "application/json")
            .call()
            .map_err(|e| H1Error::Transport {
                surface: SURFACE,
                message: e.to_string(),
            })?;
        let status = response.status().as_u16();
        match status {
            200 => self.read_body(&mut response, SURFACE),
            401 | 403 => Err(H1Error::CredentialsRefused { status }),
            404 => Err(H1Error::NotFound { surface: SURFACE }),
            _ => Err(H1Error::Http {
                surface: SURFACE,
                status,
            }),
        }
    }

    /// Collect up to `limit` JSON:API resources from a Hacker API
    /// collection path, following `links.next`. Bounded by
    /// [`MAX_PAGES`], by `limit`, and by an empty-page stop (an
    /// empty `data` with a non-null `next` would otherwise loop).
    pub fn hacker_pages(
        &self,
        path: &str,
        limit: usize,
        creds: &Credentials,
    ) -> Result<Vec<Value>, H1Error> {
        let sep = if path.contains('?') { '&' } else { '?' };
        let mut next: Option<String> = Some(format!("{path}{sep}page[size]=100"));
        let mut out: Vec<Value> = Vec::new();
        for _ in 0..MAX_PAGES {
            let Some(p) = next.take() else { break };
            if out.len() >= limit {
                break;
            }
            let page = self.hacker_get(&p, creds)?;
            let rows = page
                .get("data")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if rows.is_empty() {
                break;
            }
            out.extend(rows);
            next = page
                .get("links")
                .and_then(|l| l.get("next"))
                .and_then(Value::as_str)
                .and_then(|n| next_page_path(n, &self.api_base));
        }
        out.truncate(limit);
        Ok(out)
    }
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

/// Reduce a `links.next` URL to the path+query under `api_base`,
/// or `None` when it points anywhere else. The Authorization
/// header is only ever sent to URLs this function has vetted
/// (same scheme, host, and API path prefix as `api_base`).
pub fn next_page_path(next: &str, api_base: &str) -> Option<String> {
    let (base_scheme, base_rest) = api_base.split_once("://")?;
    let (base_host, base_path) = base_rest.split_once('/')?;
    let base_path = format!("/{base_path}");

    let (scheme, rest) = next.split_once("://")?;
    if scheme != base_scheme {
        return None;
    }
    let (host, path) = rest.split_once('/')?;
    if host != base_host {
        return None;
    }
    let path = format!("/{path}");
    let tail = path.strip_prefix(&base_path)?;
    if tail.is_empty() || tail.starts_with('/') || tail.starts_with('?') {
        Some(tail.to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Serve one canned HTTP response on a loopback port; returns
    /// the port. The request is drained so the client never sees
    /// a reset mid-response.
    fn serve_once(status: u16, body: String) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = listener.local_addr().expect("addr").port();
        std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let mut buf = [0u8; 8192];
                let _ = sock.read(&mut buf);
                let reason = if status == 200 { "OK" } else { "Status" };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes());
            }
        });
        port
    }

    fn loopback_client(port: u16, max_body: usize) -> Client {
        let base = format!("http://127.0.0.1:{port}");
        Client::with_bases(
            &format!("{base}/graphql"),
            &base,
            &format!("{base}/v1/hackers"),
            max_body,
        )
    }

    fn fixture_creds() -> Credentials {
        crate::creds::parse_entry("fixture-identifier:fixture-token").expect("creds")
    }

    #[test]
    fn next_page_path_accepts_same_host_api_url() {
        let next = "https://api.hackerone.com/v1/hackers/programs?page%5Bnumber%5D=2";
        assert_eq!(
            next_page_path(next, API_BASE).as_deref(),
            Some("/programs?page%5Bnumber%5D=2")
        );
    }

    #[test]
    fn next_page_path_rejects_foreign_hosts_and_paths() {
        // A forged next must never carry the Authorization header.
        assert!(
            next_page_path("https://evil.example/v1/hackers/programs?page=2", API_BASE).is_none()
        );
        assert!(
            next_page_path(
                "http://api.hackerone.com/v1/hackers/programs?page=2",
                API_BASE
            )
            .is_none()
        );
        assert!(
            next_page_path("https://api.hackerone.com/other/programs?page=2", API_BASE).is_none()
        );
        assert!(next_page_path("not a url", API_BASE).is_none());
    }

    #[test]
    fn graphql_data_round_trips() {
        let port = serve_once(200, r#"{"data":{"team":{"handle":"gitlab"}}}"#.to_string());
        let client = loopback_client(port, MAX_BODY_BYTES);
        let data = client
            .graphql("{ team { handle } }", json!({}))
            .expect("graphql");
        assert_eq!(data["team"]["handle"], "gitlab");
    }

    #[test]
    fn graphql_errors_surface_as_errors() {
        let port = serve_once(
            200,
            r#"{"errors":[{"message":"Field 'nope' doesn't exist"}]}"#.to_string(),
        );
        let client = loopback_client(port, MAX_BODY_BYTES);
        let err = client.graphql("{ nope }", json!({})).unwrap_err();
        assert!(matches!(err, H1Error::Graphql(_)), "got {err:?}");
    }

    #[test]
    fn oversized_body_is_bounded_not_read() {
        // Adversarial: an upstream that streams far past the
        // bound must produce TooLarge, never an unbounded read.
        let big = "x".repeat(64 * 1024);
        let port = serve_once(200, format!(r#"{{"data":"{big}"}}"#));
        let client = loopback_client(port, 1024);
        let err = client.graphql("{ x }", json!({})).unwrap_err();
        assert!(matches!(err, H1Error::TooLarge { .. }), "got {err:?}");
    }

    #[test]
    fn hacker_api_refusal_is_typed() {
        let port = serve_once(401, "{}".to_string());
        let client = loopback_client(port, MAX_BODY_BYTES);
        let err = client
            .hacker_get("/programs", &fixture_creds())
            .unwrap_err();
        assert!(
            matches!(err, H1Error::CredentialsRefused { status: 401 }),
            "got {err:?}"
        );
        // The error text must never carry credential material.
        assert!(!err.to_string().contains("fixture-token"));
    }

    #[test]
    fn hacker_pages_collects_and_stops() {
        // Two rows, no next link: collection ends with the page.
        let body = r#"{"data":[{"id":"1"},{"id":"2"}],"links":{}}"#.to_string();
        let port = serve_once(200, body);
        let client = loopback_client(port, MAX_BODY_BYTES);
        let rows = client
            .hacker_pages("/programs", 100, &fixture_creds())
            .expect("pages");
        assert_eq!(rows.len(), 2);
    }
}
