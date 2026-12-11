//! hackerone-mcp — read-only HackerOne MCP server (stdio) for
//! the qompassai/redteam workflow.
//!
//! Seven tools: four keyless reads against HackerOne's public
//! GraphQL endpoint and report JSON resource, three keyed reads
//! against the Hacker API for the account's own programs and
//! reports. Keyed tools are listed only while a credential pair
//! is available from `pass` (entries `hackerone/api`, then
//! `api/h1`; override with HACKERONE_PASS_ENTRY). Nothing in the
//! server submits, edits, or deletes anything on HackerOne.
//!
//! Modern protocol era only (2026-07-28): sessions open with
//! `server/discover`; legacy `initialize` contact is refused at
//! the stdio front door (see `guard`) with the typed `-32022`
//! unsupported-version error naming 2026-07-28.
//!
//! Usage:
//!   hackerone-mcp            serve MCP on stdio
//!   hackerone-mcp --version  print the version and exit

#![forbid(unsafe_code)]

use hackerone_mcp::client::Client;
use hackerone_mcp::creds::CredCache;
use hackerone_mcp::{guard, server};

use std::process::ExitCode;
use std::sync::Arc;

use rmcp::ServiceExt;
use rmcp::transport::async_rw::AsyncRwTransport;
use tokio::sync::Mutex;

/// Duplex buffer between the era guard and the SDK service.
const DUPLEX_BUFFER_BYTES: usize = 1024 * 1024;

/// Wire the serve loop: the guard owns stdio, the SDK service
/// sits behind an in-process duplex, and a pump copies responses
/// back (the fleet pattern, unchanged).
async fn run() -> std::io::Result<()> {
    let (client_side, server_side) = tokio::io::duplex(DUPLEX_BUFFER_BYTES);
    let (server_read, server_write) = tokio::io::split(server_side);
    let (client_read, client_write) = tokio::io::split(client_side);
    let stdout: guard::SharedStdout = Arc::new(Mutex::new(tokio::io::stdout()));

    let ordering = guard::Ordering::new();
    let handler = server::HackerOneServer::new(Client::new(), CredCache::new());
    let serve = tokio::spawn(async move {
        let transport = AsyncRwTransport::new_server(server_read, server_write);
        match handler.serve(transport).await {
            Ok(running) => running
                .waiting()
                .await
                .map(|_| ())
                .map_err(|e| std::io::Error::other(e.to_string())),
            Err(rmcp::service::ServerInitializeError::ConnectionClosed(_)) => Ok(()),
            Err(e) => Err(std::io::Error::other(e.to_string())),
        }
    });
    let mut pump = tokio::spawn(guard::pump(
        client_read,
        Arc::clone(&stdout),
        Arc::clone(&ordering),
    ));

    let guard_result = guard::run(tokio::io::stdin(), client_write, stdout, ordering).await;
    let serve_result = match serve.await {
        Ok(result) => result,
        Err(e) => Err(std::io::Error::other(e.to_string())),
    };
    if tokio::time::timeout(std::time::Duration::from_secs(2), &mut pump)
        .await
        .is_err()
    {
        pump.abort();
    }
    guard_result.and(serve_result)
}

fn main() -> ExitCode {
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("hackerone-mcp {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            other => eprintln!("hackerone-mcp: ignoring unknown arg {other}"),
        }
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("hackerone-mcp: cannot start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hackerone-mcp: serve loop ended: {e}");
            ExitCode::FAILURE
        }
    }
}
