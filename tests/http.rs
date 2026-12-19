//! HTTP transport integration suite; no Docker required.
//!
//! Spawns the real binary on an ephemeral port (sqlite `:memory:` backend)
//! and drives MCP over streamable HTTP with reqwest: bearer-auth rejections
//! first, then a full initialize, initialized, tools/call round-trip, for
//! each configured api key, then per-key read-only and session-binding
//! enforcement against a file-backed database.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::time::timeout;

mod common;
use common::{
    HttpServer, bearer_mcp_initialize, bearer_mcp_post, bearer_mcp_sql, ensure_refused,
    initialize_request, response_payload, sized_sql_call, startup_with_config, tool_is_error,
    tool_text, write_cfg,
};

const TOKEN_A: &str = "test-token-aaaaaaaaaaaaaaaaaaaaaaaa";
const TOKEN_B: &str = "test-token-bbbbbbbbbbbbbbbbbbbbbbbb";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

// Read the first status line without finishing the upload. This also
// catches an unwanted 100 Continue before a header-based rejection.
async fn assert_first_status(
    url: &str,
    session: &str,
    headers_and_body: &str,
    status: u16,
) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let addr = url.strip_prefix("http://").context("loopback HTTP URL")?;
    let mut socket = tokio::net::TcpStream::connect(addr).await?;
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN_A}\r\n\
         Mcp-Session-Id: {session}\r\n{headers_and_body}"
    );
    socket.write_all(request.as_bytes()).await?;
    let mut first_line = String::new();
    timeout(
        Duration::from_secs(5),
        BufReader::new(socket).read_line(&mut first_line),
    )
    .await??;
    ensure!(
        first_line.starts_with(&format!("HTTP/1.1 {status} ")),
        "{first_line}"
    );
    Ok(())
}

#[tokio::test]
async fn http_request_limits() -> Result<()> {
    let tmp = TempDir::new()?;
    let config = write_cfg(
        tmp.path(),
        "http-limits.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\nmax_request_bytes = 128\n\
             [http]\nlisten = \"127.0.0.1:0\"\nrequest_body_timeout = 1\n\
             [http.api_key.a]\nkey = \"{TOKEN_A}\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = reqwest::Client::new();
    // The initialization handshake has its own independent 64 KiB cap.
    ensure!(initialize_request().to_string().len() > 128);
    let session = bearer_mcp_initialize(&client, &server.url, TOKEN_A).await?;
    let post =
        |body: Value| bearer_mcp_post(&client, &server.url, TOKEN_A, Some(&session), &body).send();
    let tools = post(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).await?;
    let tools = response_payload(tools, 2).await?;
    let description = tools["result"]["tools"][0]["description"].as_str().unwrap();
    ensure!(description.contains("128 bytes per serialized request"));
    ensure!(description.contains("1 second to upload a request"));
    ensure!(server.startup_log.contains("1s request body timeout"));

    // Reject an oversize declaration, count chunks and time out a stalled body.
    for (framing, status) in [
        (
            "Content-Length: 129\r\nExpect: 100-continue\r\n\r\n".to_owned(),
            413,
        ),
        (
            format!(
                "Transfer-Encoding: chunked\r\n\r\n80\r\n{}\r\n1\r\nx\r\n",
                "x".repeat(128)
            ),
            413,
        ),
        ("Content-Length: 128\r\n\r\n{".to_owned(), 408),
    ] {
        let headers = format!(
            "Content-Type: application/json\r\n\
             Accept: application/json, text/event-stream\r\n{framing}"
        );
        assert_first_status(&server.url, &session, &headers, status).await?;
    }
    let rejected = post(sized_sql_call(3, 129)).await?;
    ensure!(rejected.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    let accepted = response_payload(post(sized_sql_call(4, 128)).await?, 4).await?;
    ensure!(tool_text(&accepted).contains("[[42]]"), "{accepted}");
    server.stop().await
}

#[tokio::test]
async fn http_overrides_rmcp_body_limit() -> Result<()> {
    let tmp = TempDir::new()?;
    let client = reqwest::Client::new();
    // Exercise both the default and the opt-out above rmcp's 4 MiB default.
    let call = sized_sql_call(2, 4 * 1024 * 1024 + 1);
    for setting in ["", "max_request_bytes = 0"] {
        let config = write_cfg(
            tmp.path(),
            "large.toml",
            &format!(
                "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\n{setting}\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.api_key.a]\nkey = \"{TOKEN_A}\"\n"
            ),
            0o600,
        )?;
        let mut server = HttpServer::start(&config).await?;
        let session = bearer_mcp_initialize(&client, &server.url, TOKEN_A).await?;
        let res = bearer_mcp_post(&client, &server.url, TOKEN_A, Some(&session), &call)
            .send()
            .await?;
        ensure!(res.status().is_success(), "large call: {}", res.status());
        let result = response_payload(res, 2).await?;
        ensure!(tool_text(&result).contains("[[42]]"), "{result}");
        server.stop().await?;
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_suite() -> Result<()> {
    let tmp = TempDir::new().context("create http-test tempdir")?;

    // Binary-level config refusal: listen without any auth must never serve.
    let no_auth = write_cfg(
        tmp.path(),
        "no-auth.toml",
        "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\n\
         [http]\nlisten = \"127.0.0.1:0\"\n",
        0o600,
    )?;
    let output = startup_with_config(&no_auth, &[], &[]).await?;
    ensure_refused(output, &["no authentication configured", "openssl rand"])
        .context("no-auth refusal")?;

    let missing_oauth_db = tmp.path().join("missing-oauth-only.db");
    let oauth_store = tmp.path().join("oauth-only.store.db");
    let oauth_only_missing = write_cfg(
        tmp.path(),
        "oauth-only-missing-sqlite.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = {missing_oauth_db:?}\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = \"https://db.example\"\nstore = {oauth_store:?}\n\
             [http.oauth.users.alice]\npassword = \"pw\"\n"
        ),
        0o600,
    )?;
    let output = startup_with_config(&oauth_only_missing, &[], &[]).await?;
    ensure_refused(output, &["does not exist", "create = true"])
        .context("oauth-only sqlite missing-file refusal")?;

    let config = write_cfg(
        tmp.path(),
        "http.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.api_key.agent-a]\nkey = \"{TOKEN_A}\"\n\
             [http.api_key.agent-b]\nkey = \"{TOKEN_B}\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = reqwest::Client::new();

    test_auth_rejections(&client, &server.url)
        .await
        .context("bearer auth rejections")?;
    test_no_session_post_body_limit(&client, &server.url)
        .await
        .context("no-session initialize body limit")?;
    test_mcp_round_trip(&client, &server.url, TOKEN_A)
        .await
        .context("MCP round-trip with token A")?;
    test_mcp_round_trip(&client, &server.url, TOKEN_B)
        .await
        .context("MCP round-trip with token B")?;
    test_session_isolation(&client, &server.url)
        .await
        .context("database session isolation")?;

    server.stop().await?;

    test_principal_binding(tmp.path()).await?;
    test_lru_and_capacity(tmp.path()).await?;
    test_session_timeout(tmp.path()).await
}

async fn test_no_session_post_body_limit(client: &reqwest::Client, url: &str) -> Result<()> {
    let oversized = json!({
        "jsonrpc": "2.0",
        "id": 900,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {
                "name": "rust-live-test",
                "version": "0",
                "padding": "x".repeat(70 * 1024),
            },
        },
    });
    let response = timeout(
        HTTP_TIMEOUT,
        client
            .post(url)
            .header("authorization", format!("Bearer {TOKEN_A}"))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(oversized.to_string())
            .send(),
    )
    .await??;
    ensure!(
        response.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE,
        "oversized no-session initialize returned {}",
        response.status()
    );
    Ok(())
}

/// Per-key read-only enforcement and session-to-principal binding, against a
/// file database both keys share: the read-only key's connection cannot write,
/// and one key's MCP session cannot be resumed with the other key.
async fn test_principal_binding(dir: &Path) -> Result<()> {
    let db = dir.join("binding.db");
    let config = write_cfg(
        dir,
        "http-binding.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = {db:?}\ncreate = true\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.api_key.ro]\nkey = \"{TOKEN_A}\"\nread_only = true\n\
             [http.api_key.rw]\nkey = \"{TOKEN_B}\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = reqwest::Client::new();

    let rw = bearer_mcp_initialize(&client, &server.url, TOKEN_B).await?;
    let written = bearer_mcp_sql(
        &client,
        &server.url,
        TOKEN_B,
        &rw,
        50,
        "CREATE TABLE bound(i); INSERT INTO bound VALUES(7)",
    )
    .await?;
    ensure!(!tool_is_error(&written), "rw key write failed: {written}");

    let ro = bearer_mcp_initialize(&client, &server.url, TOKEN_A).await?;
    let seen = bearer_mcp_sql(
        &client,
        &server.url,
        TOKEN_A,
        &ro,
        51,
        "SELECT i FROM bound",
    )
    .await?;
    ensure!(
        tool_text(&seen).contains("[[7]]"),
        "ro key cannot read shared data: {seen}"
    );
    let denied = bearer_mcp_sql(
        &client,
        &server.url,
        TOKEN_A,
        &ro,
        52,
        "INSERT INTO bound VALUES(8)",
    )
    .await?;
    ensure!(
        tool_is_error(&denied) && tool_text(&denied).contains("readonly"),
        "ro key write was not refused: {denied}"
    );

    // Key B's credential on key A's session: refused before reaching MCP.
    let hijack = bearer_mcp_post(
        &client,
        &server.url,
        TOKEN_B,
        Some(&ro),
        &json!({"jsonrpc":"2.0","id":53,"method":"ping"}),
    )
    .send()
    .await?;
    ensure!(
        hijack.status() == reqwest::StatusCode::FORBIDDEN,
        "cross-principal session reuse: expected 403, got {}",
        hijack.status()
    );
    // The rightful owner still works after the rejected attempt.
    let alive = bearer_mcp_sql(&client, &server.url, TOKEN_A, &ro, 54, "SELECT 1").await?;
    ensure!(
        tool_text(&alive).contains("[[1]]"),
        "owner locked out: {alive}"
    );

    server.stop().await
}

async fn test_auth_rejections(client: &reqwest::Client, url: &str) -> Result<()> {
    // (header value, label)
    let cases: [(Option<String>, &str); 4] = [
        (None, "missing Authorization"),
        (Some(format!("Bearer {TOKEN_A}x")), "wrong token"),
        (
            Some(format!("Bearer {}", &TOKEN_A[..TOKEN_A.len() - 1])),
            "token prefix",
        ),
        (Some(format!("Basic {TOKEN_A}")), "wrong scheme"),
    ];
    for (auth, label) in cases {
        let mut request = client
            .post(url)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(initialize_request().to_string());
        if let Some(auth) = auth {
            request = request.header("authorization", auth);
        }
        let response = timeout(HTTP_TIMEOUT, request.send()).await??;
        ensure!(
            response.status() == reqwest::StatusCode::UNAUTHORIZED,
            "{label}: expected 401, got {}",
            response.status()
        );
    }
    // Auth applies to every method, not just POST.
    let response = timeout(HTTP_TIMEOUT, client.get(url).send()).await??;
    ensure!(response.status() == reqwest::StatusCode::UNAUTHORIZED);
    Ok(())
}

async fn test_mcp_round_trip(client: &reqwest::Client, url: &str, token: &str) -> Result<()> {
    let post = |body: Value, session: Option<String>| {
        bearer_mcp_post(client, url, token, session.as_deref(), &body).send()
    };

    let response = timeout(HTTP_TIMEOUT, post(initialize_request(), None)).await??;
    ensure!(
        response.status().is_success(),
        "initialize: {}",
        response.status()
    );
    let session = response
        .headers()
        .get("mcp-session-id")
        .context("missing mcp-session-id header")?
        .to_str()?
        .to_string();
    let init = response_payload(response, 1)
        .await
        .context("initialize response")?;
    ensure!(
        init["result"]["serverInfo"]["name"].is_string(),
        "unexpected initialize result: {init}"
    );

    let response = timeout(
        HTTP_TIMEOUT,
        post(
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
            Some(session.clone()),
        ),
    )
    .await??;
    ensure!(
        response.status() == reqwest::StatusCode::ACCEPTED,
        "initialized notification: {}",
        response.status()
    );

    let response = timeout(
        HTTP_TIMEOUT,
        post(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "sql_exec", "arguments": {"sql": "SELECT 6 * 7 AS answer"}},
            }),
            Some(session),
        ),
    )
    .await??;
    ensure!(
        response.status().is_success(),
        "tools/call: {}",
        response.status()
    );
    let call = response_payload(response, 2)
        .await
        .context("tools/call response")?;
    let text = call["result"]["content"][0]["text"]
        .as_str()
        .context("tool text content")?;
    let payload: Value = serde_json::from_str(text)?;
    ensure!(
        payload["result_sets"][0]["rows"] == json!([[42]]),
        "unexpected sql result: {payload}"
    );
    Ok(())
}

async fn test_session_isolation(client: &reqwest::Client, url: &str) -> Result<()> {
    let a = bearer_mcp_initialize(client, url, TOKEN_A).await?;
    test_mcp_post_headers(url, &a).await?;
    let b = bearer_mcp_initialize(client, url, TOKEN_A).await?;
    bearer_mcp_sql(
        client,
        url,
        TOKEN_A,
        &a,
        10,
        "CREATE TEMP TABLE private_t(i); INSERT INTO private_t VALUES(7)",
    )
    .await?;
    let seen = bearer_mcp_sql(client, url, TOKEN_A, &a, 11, "SELECT i FROM private_t").await?;
    ensure!(
        tool_text(&seen).contains("[[7]]"),
        "same-session state: {seen}"
    );
    let hidden = bearer_mcp_sql(client, url, TOKEN_A, &b, 12, "SELECT i FROM private_t").await?;
    ensure!(
        tool_is_error(&hidden) && tool_text(&hidden).contains("no such table"),
        "cross-session temp table leaked: {hidden}"
    );
    Ok(())
}

async fn test_mcp_post_headers(url: &str, session: &str) -> Result<()> {
    for (accept, content_type, status) in [
        ("application/json", "application/json", 406),
        ("application/json, text/event-stream", "text/plain", 415),
    ] {
        let headers = format!(
            "Content-Type: {content_type}\r\n\
             Accept: {accept}\r\nExpect: 100-continue\r\nContent-Length: 1000000\r\n\r\n"
        );
        assert_first_status(url, session, &headers, status).await?;
    }
    Ok(())
}

async fn test_lru_and_capacity(dir: &Path) -> Result<()> {
    let config = write_cfg(
        dir,
        "http-lru.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             max_sessions = 2\neviction_grace = 1\n\
             [http.api_key.a]\nkey = \"{TOKEN_A}\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = reqwest::Client::new();
    let a = bearer_mcp_initialize(&client, &server.url, TOKEN_A).await?;
    let b = bearer_mcp_initialize(&client, &server.url, TOKEN_A).await?;
    let c = bearer_mcp_initialize(&client, &server.url, TOKEN_A).await?;
    bearer_mcp_sql(&client, &server.url, TOKEN_A, &a, 20, "SELECT 1").await?;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    bearer_mcp_sql(&client, &server.url, TOKEN_A, &b, 21, "SELECT 2").await?;
    bearer_mcp_sql(&client, &server.url, TOKEN_A, &c, 22, "SELECT 3").await?;
    let lost = bearer_mcp_sql(&client, &server.url, TOKEN_A, &a, 23, "SELECT 4").await?;
    ensure!(
        tool_text(&lost).contains("evicted") && tool_text(&lost).contains("not executed"),
        "victim did not receive state-loss error: {lost}"
    );
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let fresh = bearer_mcp_sql(&client, &server.url, TOKEN_A, &a, 24, "SELECT 4").await?;
    ensure!(
        tool_text(&fresh).contains("[[4]]"),
        "victim did not reconnect: {fresh}"
    );
    server.stop().await?;

    let config = write_cfg(
        dir,
        "http-capacity.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             max_sessions = 1\neviction_grace = 3600\n\
             [http.api_key.a]\nkey = \"{TOKEN_A}\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let a = bearer_mcp_initialize(&client, &server.url, TOKEN_A).await?;
    let b = bearer_mcp_initialize(&client, &server.url, TOKEN_A).await?;
    bearer_mcp_sql(&client, &server.url, TOKEN_A, &a, 30, "SELECT 1").await?;
    let full = bearer_mcp_sql(&client, &server.url, TOKEN_A, &b, 31, "SELECT 2").await?;
    ensure!(
        tool_text(&full).contains("connection slots are in use")
            && tool_text(&full).contains("not executed"),
        "unexpected capacity response: {full}"
    );
    let deleted = client
        .delete(&server.url)
        .header("authorization", format!("Bearer {TOKEN_A}"))
        .header("mcp-session-id", &a)
        .header("mcp-protocol-version", "2025-06-18")
        .send()
        .await?;
    ensure!(deleted.status() == reqwest::StatusCode::ACCEPTED);
    tokio::time::sleep(Duration::from_millis(20)).await;
    let admitted = bearer_mcp_sql(&client, &server.url, TOKEN_A, &b, 32, "SELECT 2").await?;
    ensure!(
        tool_text(&admitted).contains("[[2]]"),
        "DELETE did not release the connection slot: {admitted}"
    );
    server.stop().await
}

async fn test_session_timeout(dir: &Path) -> Result<()> {
    let path = dir.join("timeout.db");
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch("CREATE TABLE writes(i)")?;
    let config = write_cfg(
        dir,
        "http-timeout.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = {path:?}\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             session_idle_timeout = 1\nmax_sessions = 1\n\
             [http.api_key.a]\nkey = \"{TOKEN_A}\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = reqwest::Client::new();
    let unknown = bearer_mcp_post(
        &client,
        &server.url,
        TOKEN_A,
        Some("definitely-not-a-session"),
        &json!({"jsonrpc":"2.0","id":39,"method":"ping"}),
    )
    .send()
    .await?;
    ensure!(
        unknown.status() == reqwest::StatusCode::NOT_FOUND,
        "unknown session id should let clients reinitialize, got {}",
        unknown.status()
    );

    let session = bearer_mcp_initialize(&client, &server.url, TOKEN_A).await?;
    tokio::time::sleep(Duration::from_millis(700)).await;
    let ping = bearer_mcp_post(
        &client,
        &server.url,
        TOKEN_A,
        Some(&session),
        &json!({"jsonrpc":"2.0","id":40,"method":"ping"}),
    )
    .send()
    .await?;
    ensure!(ping.status().is_success());
    response_payload(ping, 40).await?;
    tokio::time::sleep(Duration::from_millis(700)).await;
    let alive = bearer_mcp_sql(&client, &server.url, TOKEN_A, &session, 41, "SELECT 1").await?;
    ensure!(tool_text(&alive).contains("[[1]]"));
    // Hold the first statement until the MCP session times out and its
    // response stream closes. Only that in-flight write may finish.
    db.execute_batch("BEGIN IMMEDIATE")?;
    let batch = bearer_mcp_post(
        &client,
        &server.url,
        TOKEN_A,
        Some(&session),
        &json!({
            "jsonrpc":"2.0", "id":42, "method":"tools/call",
            "params":{"name":"sql_exec","arguments":{"sql":
                "INSERT INTO writes VALUES (1); INSERT INTO writes VALUES (2)"}}
        }),
    )
    .send()
    .await?;
    ensure!(batch.status().is_success());
    timeout(Duration::from_secs(4), batch.bytes()).await??;
    // The client must be able to reinitialize now, while the old worker's
    // in-flight statement still holds the only connection.
    let ping = bearer_mcp_post(
        &client,
        &server.url,
        TOKEN_A,
        Some(&session),
        &json!({"jsonrpc":"2.0","id":43,"method":"ping"}),
    )
    .send()
    .await?;
    ensure!(
        ping.status() == reqwest::StatusCode::NOT_FOUND,
        "ping during idle session cleanup: {}",
        ping.status()
    );
    let next = bearer_mcp_initialize(&client, &server.url, TOKEN_A).await?;
    db.execute_batch("ROLLBACK")?;
    // Wait for that slot, so the batch has finished when we inspect its writes.
    timeout(HTTP_TIMEOUT, async {
        loop {
            let result = bearer_mcp_sql(
                &client,
                &server.url,
                TOKEN_A,
                &next,
                44,
                "SELECT count(*) FROM writes WHERE i = 2",
            )
            .await?;
            if !tool_text(&result).contains("database session unavailable") {
                ensure!(
                    tool_text(&result).contains("[[0]]"),
                    "writes after idle timeout: {result}"
                );
                return Ok::<_, anyhow::Error>(());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await??;
    server.stop().await
}
