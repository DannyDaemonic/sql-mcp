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
use common::*;

const TOKEN_A: &str = "test-token-aaaaaaaaaaaaaaaaaaaaaaaa";
const TOKEN_B: &str = "test-token-bbbbbbbbbbbbbbbbbbbbbbbb";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

// Read the first status line without finishing the upload. This also
// catches an unwanted 100 Continue before a header-based rejection.
async fn assert_first_status(url: &str, headers_and_body: &str, status: u16) -> Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let addr = url.strip_prefix("http://").context("loopback HTTP URL")?;
    let mut socket = tokio::net::TcpStream::connect(addr).await?;
    let request = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {TOKEN_A}\r\n\
         {headers_and_body}"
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
    // The same limit applies to initialization and ordinary calls.
    ensure!(initialize_request().to_string().len() > 128);
    let post = |body: Value| bearer_mcp_post(&client, &server.url, TOKEN_A, &body).send();
    ensure!(post(initialize_request()).await?.status() == reqwest::StatusCode::PAYLOAD_TOO_LARGE);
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
        assert_first_status(&server.url, &headers, status).await?;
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
        let res = bearer_mcp_post(&client, &server.url, TOKEN_A, &call)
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
    test_large_initialize(&client, &server.url)
        .await
        .context("large initialize")?;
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

async fn test_large_initialize(client: &reqwest::Client, url: &str) -> Result<()> {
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
    ensure!(response.status().is_success(), "{}", response.status());
    let init = response_payload(response, 900).await?;
    ensure!(init["result"]["serverInfo"]["name"].is_string(), "{init}");
    Ok(())
}

/// Per-key read-only enforcement and session-to-principal binding, against a
/// file database both keys share: the read-only key's connection cannot write,
/// and one key's SQL session cannot be resumed with the other key.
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

    let rw = bearer_mcp_open(&client, &server.url, TOKEN_B).await?;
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

    let ro = bearer_mcp_open(&client, &server.url, TOKEN_A).await?;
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

    // A different principal cannot distinguish the ID from an unknown one.
    for id in [&ro, &rw] {
        let token = if id == &ro { TOKEN_B } else { TOKEN_A };
        let hijack = bearer_mcp_sql(
            &client,
            &server.url,
            token,
            id,
            53,
            "INSERT INTO bound VALUES (9)",
        )
        .await?;
        let unknown =
            bearer_mcp_sql(&client, &server.url, token, "missing", 53, "SELECT 1").await?;
        ensure!(tool_is_error(&hijack) && hijack == unknown, "{hijack}");
        for action in ["status", "close"] {
            let result = bearer_mcp_tool(
                &client,
                &server.url,
                token,
                54,
                "sql_session",
                json!({"action":action,"connection_id":id}),
            )
            .await?;
            ensure!(
                tool_is_error(&result) && tool_text(&result).contains("no longer open"),
                "{result}"
            );
        }
    }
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

fn modern_post(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    mut body: Value,
) -> reqwest::RequestBuilder {
    let version = "2026-07-28";
    body["params"]["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion":version,
        "io.modelcontextprotocol/clientInfo":{"name":"test-client","version":"1"},
        "io.modelcontextprotocol/clientCapabilities":{}
    });
    let mut request = bearer_mcp_post(client, url, token, &body)
        .header("mcp-protocol-version", version)
        .header("mcp-method", body["method"].as_str().unwrap());
    if let Some(name) = body["params"]["name"].as_str() {
        request = request.header("mcp-name", name);
    }
    request
}

async fn test_mcp_round_trip(client: &reqwest::Client, url: &str, token: &str) -> Result<()> {
    for version in ["2025-06-18", "2025-11-25", "2026-07-28"] {
        let modern = version == "2026-07-28";
        let post = |body: Value| {
            if modern {
                modern_post(client, url, token, body)
            } else {
                bearer_mcp_post(client, url, token, &body).header("mcp-protocol-version", version)
            }
            .send()
        };
        if modern {
            let discover =
                post(json!({"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}))
                    .await?;
            let info = response_payload(discover, 1).await?;
            ensure!(
                info["result"]["supportedVersions"]
                    .as_array()
                    .is_some_and(|versions| versions.contains(&json!(version))),
                "{info}"
            );
        } else {
            let mut request = initialize_request();
            request["params"]["protocolVersion"] = json!(version);
            let init = response_payload(post(request).await?, 1).await?;
            ensure!(init["result"]["protocolVersion"] == version, "{init}");
            let initialized =
                post(json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await?;
            ensure!(initialized.status() == reqwest::StatusCode::ACCEPTED);
        }
        let tools = post(json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})).await?;
        assert_tool_schemas(&response_payload(tools, 2).await?, true)?;
        let call = post(tool_request(
            3,
            "sql_exec",
            json!({"sql":"SELECT 6 * 7 AS answer"}),
        ))
        .await?;
        let result = tool_payload(&response_payload(call, 3).await?)?;
        ensure!(first_rows(&result)[0][0] == 42, "{result}");
        // The same connection works across protocol generations.
        let opened = post(tool_request(4, "sql_session", json!({"action":"open"}))).await?;
        let opened = tool_payload(&response_payload(opened, 4).await?)?;
        let handle = opened["connection_id"].as_str().context("connection_id")?;
        tool_payload(
            &bearer_mcp_sql(
                client,
                url,
                token,
                handle,
                5,
                "CREATE TEMP TABLE t AS SELECT 7",
            )
            .await?,
        )?;
        let call = post(tool_request(
            6,
            "sql_exec",
            json!({"sql":"SELECT * FROM t","connection_id":handle}),
        ))
        .await?;
        ensure!(first_rows(&tool_payload(&response_payload(call, 6).await?)?)[0][0] == 7);
        let closed = post(tool_request(
            7,
            "sql_session",
            json!({"action":"close","connection_id":handle}),
        ))
        .await?;
        ensure!(tool_payload(&response_payload(closed, 7).await?)? == json!({"closed":true}));
    }
    Ok(())
}

async fn test_session_isolation(client: &reqwest::Client, url: &str) -> Result<()> {
    let a = bearer_mcp_open(client, url, TOKEN_A).await?;
    test_mcp_post_headers(url).await?;
    let b = bearer_mcp_open(client, url, TOKEN_A).await?;
    bearer_mcp_sql(
        client,
        url,
        TOKEN_A,
        &a,
        10,
        "CREATE TEMP TABLE private_t(i); INSERT INTO private_t VALUES(7)",
    )
    .await?;
    for args in invalid_session_args(&a) {
        let result = bearer_mcp_tool(client, url, TOKEN_A, 11, "sql_session", args).await?;
        ensure!(tool_is_error(&result), "{result}");
    }
    for args in [
        json!({"sql":"SELECT * FROM private_t"}),
        json!({"sql":"SELECT * FROM private_t","connection_id":null}),
    ] {
        let result = bearer_mcp_tool(client, url, TOKEN_A, 11, "sql_exec", args).await?;
        ensure!(
            tool_is_error(&result) && tool_text(&result).contains("no such table"),
            "{result}"
        );
    }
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

async fn test_mcp_post_headers(url: &str) -> Result<()> {
    for (accept, content_type, status) in [
        ("application/json", "application/json", 406),
        ("application/json, text/event-stream", "text/plain", 415),
    ] {
        let headers = format!(
            "Content-Type: {content_type}\r\n\
             Accept: {accept}\r\nExpect: 100-continue\r\nContent-Length: 1000000\r\n\r\n"
        );
        assert_first_status(url, &headers, status).await?;
    }
    Ok(())
}

async fn sqlite_http(dir: &Path, settings: &str) -> Result<HttpServer> {
    let config = write_cfg(
        dir,
        "http-sessions.toml",
        &format!(
            "[database]\ndriver = 'sqlite'\n{settings}\n\
             [http]\nlisten = '127.0.0.1:0'\n\
             [http.api_key.a]\nkey = '{TOKEN_A}'\n"
        ),
        0o600,
    )?;
    HttpServer::start(&config).await
}

#[tokio::test]
async fn http_persistence_disabled() -> Result<()> {
    let tmp = TempDir::new()?;
    let mut server = sqlite_http(
        tmp.path(),
        "path = ':memory:'\nallow_persistent_connections = false",
    )
    .await?;
    let client = reqwest::Client::new();
    let request = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    let list = bearer_mcp_post(&client, &server.url, TOKEN_A, &request)
        .send()
        .await?;
    assert_tool_schemas(&response_payload(list, 1).await?, false)?;
    for id in [json!(null), json!("new")] {
        let result = bearer_mcp_tool(
            &client,
            &server.url,
            TOKEN_A,
            2,
            "sql_exec",
            json!({"sql":"SELECT 1","connection_id":id}),
        )
        .await?;
        ensure!(tool_is_error(&result), "{result}");
    }
    let open = bearer_mcp_tool(
        &client,
        &server.url,
        TOKEN_A,
        3,
        "sql_session",
        json!({"action":"open"}),
    )
    .await?;
    ensure!(
        open.get("error").is_some() || tool_is_error(&open),
        "{open}"
    );
    let result = bearer_mcp_tool(
        &client,
        &server.url,
        TOKEN_A,
        4,
        "sql_exec",
        json!({"sql":"SELECT 1"}),
    )
    .await?;
    tool_payload(&result)?;
    server.stop().await
}

async fn test_lru_and_capacity(dir: &Path) -> Result<()> {
    let mut server = sqlite_http(
        dir,
        "path = ':memory:'\nmax_sessions = 2\neviction_grace = 1",
    )
    .await?;
    let client = reqwest::Client::new();
    let a = bearer_mcp_open(&client, &server.url, TOKEN_A).await?;
    let b = bearer_mcp_open(&client, &server.url, TOKEN_A).await?;
    tool_payload(&bearer_mcp_sql(&client, &server.url, TOKEN_A, &a, 20, "SELECT 1").await?)?;
    // Even at capacity, the handshake and discovery don't need a slot.
    bearer_mcp_initialize(&client, &server.url, TOKEN_A).await?;
    let list = bearer_mcp_post(
        &client,
        &server.url,
        TOKEN_A,
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .send()
    .await?;
    assert_tool_schemas(&response_payload(list, 1).await?, true)?;
    for (name, args) in [
        ("sql_session", json!({"action":"open"})),
        ("sql_exec", json!({"sql":"SELECT 2"})),
    ] {
        let full = bearer_mcp_tool(&client, &server.url, TOKEN_A, 21, name, args).await?;
        ensure!(
            tool_is_error(&full) && tool_text(&full).contains("connection slots are in use"),
            "{full}"
        );
    }
    tokio::time::sleep(Duration::from_millis(1100)).await;
    tool_payload(&bearer_mcp_sql(&client, &server.url, TOKEN_A, &b, 22, "SELECT 2").await?)?;
    let c = bearer_mcp_open(&client, &server.url, TOKEN_A).await?;
    for id in 23..26 {
        let lost = bearer_mcp_sql(&client, &server.url, TOKEN_A, &a, id, "SELECT 4").await?;
        ensure!(
            tool_is_error(&lost) && tool_text(&lost).contains("not executed"),
            "{lost}"
        );
    }
    let closed = bearer_mcp_tool(
        &client,
        &server.url,
        TOKEN_A,
        26,
        "sql_session",
        json!({"action":"close","connection_id":c}),
    )
    .await?;
    ensure!(tool_payload(&closed)? == json!({"closed":true}), "{closed}");
    let fresh = bearer_mcp_tool(
        &client,
        &server.url,
        TOKEN_A,
        27,
        "sql_exec",
        json!({"sql":"SELECT 4"}),
    )
    .await?;
    ensure!(first_rows(&tool_payload(&fresh)?)[0][0] == 4, "{fresh}");
    server.stop().await
}

async fn test_session_timeout(dir: &Path) -> Result<()> {
    let path = dir.join("timeout.db");
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch("CREATE TABLE writes(i)")?;
    let mut server = sqlite_http(
        dir,
        &format!("path = {path:?}\nsession_idle_timeout = 1\nmax_sessions = 1"),
    )
    .await?;
    let client = reqwest::Client::new();
    let handle = bearer_mcp_open(&client, &server.url, TOKEN_A).await?;
    tool_payload(
        &bearer_mcp_sql(
            &client,
            &server.url,
            TOKEN_A,
            &handle,
            1,
            "BEGIN IMMEDIATE; INSERT INTO writes VALUES (1)",
        )
        .await?,
    )?;
    tokio::time::sleep(Duration::from_millis(600)).await;
    let probe = bearer_mcp_tool(
        &client,
        &server.url,
        TOKEN_A,
        2,
        "sql_session",
        json!({"action":"status","connection_id":handle}),
    )
    .await?;
    ensure!(tool_payload(&probe)? == json!({"status":"idle"}), "{probe}");
    // No further request triggers the release of this write lock.
    tokio::time::sleep(Duration::from_millis(1600)).await;
    db.busy_timeout(Duration::ZERO)?;
    db.execute_batch("BEGIN IMMEDIATE; COMMIT")?;
    ensure!(
        db.query_row("SELECT count(*) FROM writes", [], |row| row
            .get::<_, i64>(0))?
            == 0
    );
    for id in 3..5 {
        let lost = bearer_mcp_sql(&client, &server.url, TOKEN_A, &handle, id, "COMMIT").await?;
        ensure!(
            tool_is_error(&lost) && tool_text(&lost).contains("not executed"),
            "{lost}"
        );
    }
    server.stop().await
}

async fn wait_for_status(
    client: &reqwest::Client,
    url: &str,
    handle: &str,
    expected: &str,
) -> Result<()> {
    timeout(Duration::from_secs(2), async {
        loop {
            let probe = bearer_mcp_tool(
                client,
                url,
                TOKEN_A,
                99,
                "sql_session",
                json!({"action":"status","connection_id":handle}),
            )
            .await?;
            if tool_text(&probe).contains(expected) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?
}

#[tokio::test]
async fn http_close_drains_sqlite_and_skips_queued_sql() -> Result<()> {
    let dir = TempDir::new()?;
    let path = dir.path().join("closing.db");
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch("CREATE TABLE writes(i); BEGIN IMMEDIATE")?;
    let mut server = sqlite_http(
        dir.path(),
        &format!("path = {path:?}\nsession_idle_timeout = 1\nmax_sessions = 1"),
    )
    .await?;
    let client = reqwest::Client::new();
    let url = &server.url;
    let handle = bearer_mcp_open(&client, url, TOKEN_A).await?;
    let insert = |id, sql| {
        bearer_mcp_post(
            &client,
            url,
            TOKEN_A,
            &tool_request(id, "sql_exec", json!({"sql":sql,"connection_id":handle})),
        )
        .send()
    };
    let batch = insert(
        1,
        "INSERT INTO writes VALUES (1); INSERT INTO writes VALUES (2)",
    )
    .await?;
    wait_for_status(&client, url, &handle, "busy").await?;
    // A query longer than the idle timeout must finish its entire batch.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let queued = insert(2, "INSERT INTO writes VALUES (3)").await?;
    let closing = bearer_mcp_post(
        &client,
        url,
        TOKEN_A,
        &tool_request(
            3,
            "sql_session",
            json!({"action":"close","connection_id":handle}),
        ),
    )
    .send()
    .await?;
    wait_for_status(&client, url, &handle, "no longer open").await?;
    let rejected = response_payload(queued, 2).await?;
    ensure!(
        tool_is_error(&rejected) && tool_text(&rejected).contains("not executed"),
        "{rejected}"
    );
    let mut close = std::pin::pin!(response_payload(closing, 3));
    ensure!(
        timeout(Duration::from_millis(50), &mut close)
            .await
            .is_err()
    );
    let full = bearer_mcp_tool(
        &client,
        url,
        TOKEN_A,
        4,
        "sql_session",
        json!({"action":"open"}),
    )
    .await?;
    ensure!(tool_text(&full).contains("slots are in use"), "{full}");
    db.execute_batch("COMMIT")?;
    let done = tool_payload(&response_payload(batch, 1).await?)?;
    ensure!(
        done["result_sets"]
            .as_array()
            .is_some_and(|sets| sets.len() == 2),
        "{done}"
    );
    ensure!(tool_payload(&close.await?)? == json!({"closed":true}));
    let next = bearer_mcp_open(&client, url, TOKEN_A).await?;
    let result = bearer_mcp_sql(
        &client,
        url,
        TOKEN_A,
        &next,
        5,
        "SELECT i FROM writes ORDER BY i",
    )
    .await?;
    ensure!(
        tool_payload(&result)?["result_sets"][0]["rows"] == json!([[1], [2]]),
        "{result}"
    );
    server.stop().await
}

#[tokio::test]
async fn modern_http_disconnect_retires_interrupted_connection_after_worker_finishes() -> Result<()>
{
    let dir = TempDir::new()?;
    let path = dir.path().join("disconnect.db");
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch("CREATE TABLE writes(i); BEGIN IMMEDIATE")?;
    let mut server = sqlite_http(dir.path(), &format!("path = {path:?}\nmax_sessions = 1")).await?;
    let client = reqwest::Client::new();
    let url = &server.url;
    let handle = bearer_mcp_open(&client, url, TOKEN_A).await?;
    let request = tool_request(
        1,
        "sql_exec",
        json!({
            "sql":"INSERT INTO writes VALUES (1); INSERT INTO writes VALUES (2)",
            "connection_id":handle
        }),
    );
    // The 2026 binding waits for the first message before sending the
    // HTTP status. Disconnect while the first statement is blocked.
    let pending = tokio::spawn(modern_post(&client, url, TOKEN_A, request).send());
    wait_for_status(&client, url, &handle, "busy").await?;
    tokio::time::sleep(Duration::from_millis(100)).await;
    pending.abort();
    ensure!(pending.await.is_err_and(|error| error.is_cancelled()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let full = bearer_mcp_tool(
        &client,
        url,
        TOKEN_A,
        2,
        "sql_session",
        json!({"action":"open"}),
    )
    .await?;
    ensure!(tool_text(&full).contains("slots are in use"), "{full}");
    db.execute_batch("COMMIT")?;
    wait_for_status(&client, url, &handle, "no longer open").await?;
    let next = open_after_cleanup(&client, url, TOKEN_A).await?;
    let result = bearer_mcp_sql(&client, url, TOKEN_A, &next, 3, "SELECT i FROM writes").await?;
    ensure!(
        tool_payload(&result)?["result_sets"][0]["rows"] == json!([[1]]),
        "{result}"
    );
    server.stop().await
}
