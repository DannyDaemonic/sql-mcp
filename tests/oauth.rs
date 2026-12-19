//! OAuth integration suite; no Docker required.
//!
//! Two servers are exercised: a postgres config pointing at a dead port
//! (proving the endpoints, registration, PKCE, CSRF, and that the database
//! really is the password authority), and a sqlite file database carrying the
//! full end-to-end flow - dynamic registration, sign-in form, code exchange,
//! MCP calls as the signed-in user, per-user read-only, refresh rotation, and
//! the at-rest property that the store never contains a live secret.
//! The against-a-real-database counterpart lives in tests/postgres.rs.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use rusqlite::Connection;
use serde_json::{Value, json};
use tempfile::TempDir;

mod common;
use common::{
    HttpServer, REDIRECT_URI, bearer_mcp_initialize, bearer_mcp_open, bearer_mcp_post,
    bearer_mcp_sql, fetch_sign_in_form, no_redirect_client, obtain_tokens, pkce_challenge,
    post_sign_in, register_oauth_client, write_cfg,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_suite() -> Result<()> {
    let tmp = TempDir::new().context("create oauth-test tempdir")?;

    test_endpoints_against_dead_database(tmp.path())
        .await
        .context("endpoints against an unreachable database")?;
    test_forced_read_only_form(tmp.path())
        .await
        .context("forced read-only form variant")?;
    test_memory_sign_in(tmp.path())
        .await
        .context("in-memory sign-in and failed duplicate startup")?;
    test_existing_read_only_sqlite_file(tmp.path())
        .await
        .context("existing read-only sqlite file")?;
    test_oauth_floor_applies_to_persisted_state(tmp.path())
        .await
        .context("read-only floor on persisted oauth state")?;
    test_user_policy_applies_to_persisted_tokens(tmp.path())
        .await
        .context("user policy on persisted oauth tokens")?;
    test_read_only_key_with_writable_oauth_user(tmp.path())
        .await
        .context("read-only api key alongside a writable oauth user")?;
    test_revoked_session_identity_is_not_reissued(tmp.path())
        .await
        .context("revoked oauth session identity is not reissued")?;
    test_old_refresh_token_still_revokes(tmp.path())
        .await
        .context("a long-superseded refresh token still revokes")?;
    test_session_lifetime_bounds_refreshing(tmp.path())
        .await
        .context("session_lifetime bounds refreshing")?;
    test_resource_indicator(tmp.path())
        .await
        .context("RFC 8707 resource indicator")?;
    test_full_sqlite_flow(tmp.path())
        .await
        .context("full sqlite OAuth flow")?;
    test_rate_limit(tmp.path()).await.context("rate limiting")
}

/// A listener that accepts connections and never answers, so every network
/// verification against it stalls until the sign-in deadline.
struct StalledDatabase {
    port: u16,
    connections: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl StalledDatabase {
    async fn start() -> Result<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let connections = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = std::sync::Arc::clone(&connections);
        let task = tokio::spawn(async move {
            let mut open = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                open.push(stream);
                count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        });
        Ok(Self {
            port,
            connections,
            task,
        })
    }

    fn connections(&self) -> usize {
        self.connections.load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn wait_for_connections(&self, count: usize) -> Result<()> {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while self.connections() < count {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .with_context(|| format!("{} of {count} verifications started", self.connections()))
    }
}

impl Drop for StalledDatabase {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// POST a sign-in that must fail with a retry form once the network
/// deadline has passed, whether it stalled on the database or was refused.
async fn expect_failure_at_deadline(
    client: reqwest::Client,
    url: String,
    csrf: String,
    username: String,
) -> Result<()> {
    use std::time::{Duration, Instant};

    let start = Instant::now();
    let response = post_sign_in(&client, &url, &csrf, &username, "pw", true).await?;
    ensure!(
        response.status().is_success(),
        "{username}: {}",
        response.status()
    );
    let page = response.text().await?;
    ensure!(page.contains("sign-in failed"), "{username}");
    ensure!(common::csrf_from_page(&page).is_some());
    ensure!(
        (Duration::from_secs(3)..Duration::from_secs(5)).contains(&start.elapsed()),
        "{username} returned after {:?}",
        start.elapsed()
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_stalled_network_verifications_share_a_deadline_and_capacity() -> Result<()> {
    let stalled = StalledDatabase::start().await?;
    let temp = TempDir::new()?;
    let usernames: Vec<_> = (0..10).map(|i| format!("alice{i}")).collect();
    let config = network_pg_config(temp.path(), "stalled.toml", "", stalled.port, &usernames)?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;
    let mut pending = Vec::new();
    for username in usernames {
        let (csrf, _) = fetch_sign_in_form(&client, &server.url, &client_id).await?;
        pending.push((csrf, username));
    }
    let (unknown_csrf, _) = fetch_sign_in_form(&client, &server.url, &client_id).await?;

    let mut posts = tokio::task::JoinSet::new();
    for (csrf, username) in pending {
        posts.spawn(expect_failure_at_deadline(
            client.clone(),
            server.url.clone(),
            csrf,
            username,
        ));
    }
    stalled.wait_for_connections(8).await?;
    // An unknown name answers on the same deadline. Sent only once every
    // slot is taken: it reserves one briefly before the whitelist check, and
    // could otherwise make the socket count below racy.
    posts.spawn(expect_failure_at_deadline(
        client.clone(),
        server.url.clone(),
        unknown_csrf,
        "unknown".into(),
    ));
    while let Some(result) = posts.join_next().await {
        result??;
    }
    ensure!(
        stalled.connections() == 8,
        "{} verification sockets were opened",
        stalled.connections()
    );
    server.stop().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_busy_pool_refusals_do_not_count_as_failures() -> Result<()> {
    let stalled = StalledDatabase::start().await?;
    let temp = TempDir::new()?;
    let holders: Vec<_> = (0..8).map(|i| format!("alice{i}")).collect();
    let users: Vec<_> = holders.iter().cloned().chain(["bob".into()]).collect();
    let config = network_pg_config(temp.path(), "busy.toml", "", stalled.port, &users)?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;

    // Hold every verification slot with a stalled sign-in.
    let mut posts = tokio::task::JoinSet::new();
    for username in holders {
        let (csrf, _) = fetch_sign_in_form(&client, &server.url, &client_id).await?;
        posts.spawn(expect_failure_at_deadline(
            client.clone(),
            server.url.clone(),
            csrf,
            username,
        ));
    }
    stalled.wait_for_connections(8).await?;

    // Bob uses his whole failure budget while the pool is full. In-flight
    // attempts count toward it, so a sixth concurrent one would be throttled.
    for _ in 0..5 {
        let (csrf, _) = fetch_sign_in_form(&client, &server.url, &client_id).await?;
        posts.spawn(expect_failure_at_deadline(
            client.clone(),
            server.url.clone(),
            csrf,
            "bob".into(),
        ));
    }
    while let Some(result) = posts.join_next().await {
        result??;
    }
    ensure!(
        stalled.connections() == 8,
        "a declined sign-in reached the database"
    );

    // None of those were charged, so the next attempt is verified, not 429.
    let (csrf, _) = fetch_sign_in_form(&client, &server.url, &client_id).await?;
    expect_failure_at_deadline(client.clone(), server.url.clone(), csrf, "bob".into())
        .await
        .context("busy-pool refusals were counted as failed passwords")?;
    ensure!(stalled.connections() == 9);
    server.stop().await
}

fn dead_pg_config(dir: &Path, name: &str, extra_database: &str) -> Result<std::path::PathBuf> {
    network_pg_config(dir, name, extra_database, 1, &["alice".to_string()])
}

fn network_pg_config(
    dir: &Path,
    name: &str,
    extra_database: &str,
    port: u16,
    users: &[String],
) -> Result<std::path::PathBuf> {
    write_cfg(
        dir,
        name,
        &format!(
            "[database]\ndriver = \"postgres\"\nhost = \"127.0.0.1\"\nport = {port}\n{extra_database}\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = \"http://127.0.0.1:1\"\n\
             insecure_http_loopback = true\n\
             store = {store:?}\n\
             users = {users:?}\n",
            store = dir.join(format!("{name}.store.db")),
        ),
        0o600,
    )
}

#[tokio::test]
async fn oauth_checks_local_tls_settings_before_opening_the_store() -> Result<()> {
    let dir = TempDir::new()?;
    let ca = dir.path().join("ca.pem");
    let store = dir.path().join("state.db");
    let config = |driver: &str, host: &str| {
        write_cfg(
            dir.path(),
            "offline.toml",
            &format!(
                "[database]\ndriver = {driver:?}\nhost = {host:?}\nport = 1\n\
                 tls = true\ntls_ca = {ca:?}\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.oauth]\nissuer = \"https://mcp.example\"\nstore = {store:?}\nusers = [\"alice\"]\n"
            ),
            0o600,
        )
    };
    for (driver, contents) in [
        ("postgres", None),
        ("mysql", Some("")),
        ("mariadb", Some("invalid")),
    ] {
        if let Some(contents) = contents {
            fs::write(&ca, contents)?;
        }
        let error = HttpServer::start(&config(driver, "127.0.0.1")?)
            .await
            .err()
            .with_context(|| format!("{driver} accepted an unusable CA file"))?;
        ensure!(format!("{error:#}").contains("tls_ca"), "{error:#}");
        ensure!(!store.exists());
    }
    common::write_test_certs(dir.path(), "test")?;
    #[cfg(unix)]
    {
        let error = HttpServer::start(&config("postgres", "/var/run/postgresql")?)
            .await
            .err()
            .context("accepted PostgreSQL OAuth TLS over a Unix socket")?;
        ensure!(format!("{error:#}").contains("TLS"), "{error:#}");
        ensure!(!store.exists());
    }
    // A valid CA must work even with no database listening.
    HttpServer::start(&config("postgres", "127.0.0.1")?)
        .await?
        .stop()
        .await
}

async fn test_endpoints_against_dead_database(dir: &Path) -> Result<()> {
    let config = dead_pg_config(dir, "oauth-pg.toml", "")?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let url = &server.url;

    // RFC 8414 / 9728 metadata, built from the issuer, not the Host header.
    let metadata: Value = client
        .get(format!("{url}/.well-known/oauth-authorization-server"))
        .header("host", "evil.example")
        .send()
        .await?
        .json()
        .await?;
    ensure!(
        metadata["issuer"] == json!("http://127.0.0.1:1"),
        "{metadata}"
    );
    ensure!(
        metadata["authorization_endpoint"] == json!("http://127.0.0.1:1/authorize"),
        "host header must not shape metadata: {metadata}"
    );
    ensure!(
        metadata["code_challenge_methods_supported"] == json!(["S256"]),
        "{metadata}"
    );
    let resource: Value = client
        .get(format!("{url}/.well-known/oauth-protected-resource"))
        .send()
        .await?
        .json()
        .await?;
    ensure!(
        resource["authorization_servers"] == json!(["http://127.0.0.1:1"]),
        "{resource}"
    );

    // A 401 on the MCP endpoint must advertise the resource metadata.
    let unauthorized = client.post(url).body("{}").send().await?;
    ensure!(unauthorized.status() == reqwest::StatusCode::UNAUTHORIZED);
    let challenge = unauthorized
        .headers()
        .get("www-authenticate")
        .context("missing WWW-Authenticate")?
        .to_str()?;
    ensure!(
        challenge.contains("resource_metadata=") && challenge.contains("oauth-protected-resource"),
        "{challenge}"
    );

    // Registration rejects what the AS cannot honor.
    for (body, needle) in [
        (json!({}), "redirect_uris"),
        (
            json!({"redirect_uris": ["http://evil.example/cb"]}),
            "loopback",
        ),
        (
            json!({"redirect_uris": [REDIRECT_URI], "token_endpoint_auth_method": "client_secret_basic"}),
            "public clients",
        ),
        (
            json!({"redirect_uris": [REDIRECT_URI], "token_endpoint_auth_method": false}),
            "token_endpoint_auth_method",
        ),
        (
            json!({"redirect_uris": [REDIRECT_URI], "grant_types": "authorization_code"}),
            "grant_types",
        ),
        (
            json!({"redirect_uris": [REDIRECT_URI], "response_types": {}}),
            "response_types",
        ),
        (
            json!({"redirect_uris": [REDIRECT_URI], "client_name": null}),
            "client_name",
        ),
    ] {
        let response = client
            .post(format!("{url}/register"))
            .json(&body)
            .send()
            .await?;
        ensure!(response.status() == reqwest::StatusCode::BAD_REQUEST);
        let error: Value = response.json().await?;
        ensure!(
            error["error"] == json!("invalid_client_metadata"),
            "{error}"
        );
        ensure!(
            error["error_description"]
                .as_str()
                .is_some_and(|description| description.contains(needle)),
            "{error}"
        );
    }

    let unnamed = client
        .post(format!("{url}/register"))
        .json(&json!({"redirect_uris": [REDIRECT_URI]}))
        .send()
        .await?;
    ensure!(unnamed.status() == reqwest::StatusCode::CREATED);
    let unnamed: Value = unnamed.json().await?;
    ensure!(unnamed.get("client_name").is_none(), "{unnamed}");

    // Native clients can register a placeholder until they know their
    // actual loopback port. Only the latter can receive an authorization.
    let placeholder = "http://127.0.0.1:0/callback";
    let registration = client
        .post(format!("{url}/register"))
        .json(&json!({"client_name": "oauth-suite", "redirect_uris": [placeholder]}))
        .send()
        .await?;
    ensure!(registration.status() == reqwest::StatusCode::CREATED);
    let client_id = registration.json::<Value>().await?["client_id"]
        .as_str()
        .context("missing client_id")?
        .to_owned();

    // An oversized authorize query is refused outright: the sign-in form has to
    // carry `state` back in a size-limited body.
    let response = client
        .get(format!("{url}/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("state", &"s".repeat(8192)),
            ("code_challenge", &pkce_challenge()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::URI_TOO_LONG,
        "an oversized authorize query was accepted: {}",
        response.status()
    );

    // A state that fits the query cap but is still far larger than a nonce is
    // refused with a page, since an over-long state cannot be echoed back.
    let response = client
        .get(format!("{url}/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("state", &"s".repeat(1024)),
            ("code_challenge", &pkce_challenge()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::BAD_REQUEST,
        "an oversized state was accepted: {}",
        response.status()
    );

    // A normal state still round-trips.
    let (csrf, _) = fetch_sign_in_form(&client, url, &client_id).await?;
    ensure!(!csrf.is_empty());

    // Authorize validates the client and redirect before anything else...
    let response = client
        .get(format!("{url}/authorize"))
        .query(&[("client_id", "unknown"), ("redirect_uri", REDIRECT_URI)])
        .send()
        .await?;
    ensure!(response.status() == reqwest::StatusCode::BAD_REQUEST);
    let response = client
        .get(format!("{url}/authorize"))
        .query(&[
            ("client_id", client_id.as_str()),
            ("redirect_uri", "http://127.0.0.1:49152/other"),
        ])
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::BAD_REQUEST,
        "unregistered redirect must never be redirected to"
    );
    // A userinfo authority whose host portion echoes the registered loopback
    // address must not match: `127.0.0.1:49152@evil.example` is userinfo, not
    // the host, so a browser would deliver the code to evil.example.
    let response = client
        .get(format!("{url}/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            (
                "redirect_uri",
                "http://127.0.0.1:49152@evil.example/callback",
            ),
            ("code_challenge", &pkce_challenge()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::BAD_REQUEST,
        "a userinfo redirect must be refused, not redirected to (got {})",
        response.status()
    );
    for invalid in ["http://127.0.0.1:/callback", placeholder] {
        let response = client
            .get(format!("{url}/authorize"))
            .query(&[
                ("response_type", "code"),
                ("client_id", client_id.as_str()),
                ("redirect_uri", invalid),
                ("code_challenge", &pkce_challenge()),
                ("code_challenge_method", "S256"),
            ])
            .send()
            .await?;
        ensure!(
            response.status() == reqwest::StatusCode::BAD_REQUEST,
            "invalid loopback callback {invalid} got {}",
            response.status()
        );
    }

    // ...and missing PKCE is a protocol error sent back to the (vetted) client.
    let response = client
        .get(format!("{url}/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", REDIRECT_URI),
        ])
        .send()
        .await?;
    ensure!(response.status() == reqwest::StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get("location")
        .context("missing Location")?
        .to_str()?;
    ensure!(
        location.contains("error=invalid_request") && location.contains("S256"),
        "{location}"
    );
    let response = client
        .get(format!("{url}/authorize"))
        .query(&[
            ("response_type", "code"),
            ("client_id", &client_id),
            ("redirect_uri", REDIRECT_URI),
            ("code_challenge", "short"),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await?;
    ensure!(response.status() == reqwest::StatusCode::SEE_OTHER);
    let location = response
        .headers()
        .get("location")
        .context("missing Location")?
        .to_str()?;
    ensure!(
        location.contains("error=invalid_request") && location.contains("code_challenge"),
        "{location}"
    );

    // The sign-in form renders with an optional read-only checkbox.
    let (csrf, page) = fetch_sign_in_form(&client, url, &client_id).await?;
    ensure!(page.contains("oauth-suite"), "client name missing: {page}");
    ensure!(page.contains("name=\"read_only\""), "checkbox missing");

    // A browser submission from a different origin must be rejected
    // even with a genuine form token.
    for path in ["/authorize", "/"] {
        let response = client
            .post(format!("{url}{path}"))
            .header("origin", "https://unrelated.example")
            .form(&[("csrf", &csrf)])
            .send()
            .await?;
        ensure!(response.status() == reqwest::StatusCode::FORBIDDEN);
    }

    // A bogus CSRF token is refused outright.
    let response = client
        .post(format!("{url}/authorize"))
        .header("origin", "http://127.0.0.1:1")
        .form(&[("csrf", "bogus")])
        .send()
        .await?;
    ensure!(response.status() == reqwest::StatusCode::BAD_REQUEST);
    ensure!(response.text().await?.contains("expired"));

    // Whitelist miss and DB-refused credentials produce the same uniform
    // error: the form is not a username oracle. (The database is down, so
    // every path exercises the failure rendering.)
    let mut messages = Vec::new();
    for username in ["alice", "mallory"] {
        let (csrf, _) = fetch_sign_in_form(&client, url, &client_id).await?;
        let started = std::time::Instant::now();
        let response = post_sign_in(&client, url, &csrf, username, "pw", true).await?;
        ensure!(response.status().is_success(), "{}", response.status());
        ensure!(started.elapsed() >= std::time::Duration::from_secs(3));
        let page = response.text().await?;
        ensure!(
            page.contains("name=\"read_only\" value=\"1\" checked"),
            "read-only checkbox was reset"
        );
        let message = page
            .split("class=\"error\"")
            .nth(1)
            .and_then(|rest| rest.split('>').nth(1))
            .and_then(|rest| rest.split('<').next())
            .context("error message missing from re-rendered form")?
            .to_string();
        messages.push(message);
    }
    ensure!(
        messages[0] == messages[1],
        "sign-in failures must be uniform: {messages:?}"
    );
    ensure!(messages[0].contains("sign-in failed"), "{messages:?}");

    // The form carries the request itself, so altering it (here, where the code
    // would be sent) must break its signature.
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let (payload, signature) = csrf.split_once('.').context("unsigned form")?;
    let payload = String::from_utf8(URL_SAFE_NO_PAD.decode(payload)?)?;
    ensure!(payload.contains(REDIRECT_URI), "{payload}");
    ensure!(!payload.contains("peer"), "{payload}");
    let altered = URL_SAFE_NO_PAD.encode(payload.replace(REDIRECT_URI, "https://evil.example/cb"));
    let altered = format!("{altered}.{signature}");
    let response = post_sign_in(&client, url, &altered, "alice", "pw", false).await?;
    ensure!(
        response.status() == reqwest::StatusCode::BAD_REQUEST,
        "an altered form was accepted: {}",
        response.status()
    );

    server.stop().await
}

async fn test_forced_read_only_form(dir: &Path) -> Result<()> {
    let config = dead_pg_config(dir, "oauth-pg-ro.toml", "read_only = true\n")?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;
    let (_, page) = fetch_sign_in_form(&client, &server.url, &client_id).await?;
    ensure!(
        page.contains("checked disabled"),
        "forced read-only checkbox must render disabled: {page}"
    );
    ensure!(
        !page.contains("name=\"read_only\""),
        "forced read-only must not be client-controllable"
    );
    server.stop().await
}

#[tokio::test]
async fn long_client_name_stays_out_of_the_signed_form() -> Result<()> {
    let dir = TempDir::new()?;
    let store = dir.path().join("state.db");
    let config = write_cfg(
        dir.path(),
        "client-name.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = \"https://mcp.example\"\nstore = {store:?}\n\
             [http.oauth.users.alice]\npassword = \"pw\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let url = &server.url;
    // Fits the registration JSON, but base64 encoding it would exceed 64 KiB.
    let name = "  /\\_/\\  \n ( o.o ) \n".repeat(2500);
    let registration: Value = client
        .post(format!("{url}/register"))
        .json(&json!({"client_name": name, "redirect_uris": [REDIRECT_URI]}))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let id = registration["client_id"]
        .as_str()
        .context("missing client ID")?;
    let (csrf, page) = fetch_sign_in_form(&client, url, id).await?;
    ensure!(page.matches(&name).count() == 1 && csrf.len() < 1024);
    let retry = post_sign_in(&client, url, &csrf, "alice", "wrong", false)
        .await?
        .error_for_status()?
        .text()
        .await?;
    ensure!(retry.contains(&name) && retry.contains("sign-in failed"));
    let retry_csrf = common::csrf_from_page(&retry).context("missing retry form")?;
    ensure!(retry_csrf == csrf);
    let response = post_sign_in(&client, url, &retry_csrf, "alice", "pw", false).await?;
    ensure!(response.status() == reqwest::StatusCode::SEE_OTHER);
    server.stop().await
}

async fn test_memory_sign_in(dir: &Path) -> Result<()> {
    let store = dir.join("oauth-memory.store.db");
    let config = write_cfg(
        dir,
        "oauth-memory.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = \"http://127.0.0.1:1\"\n\
             insecure_http_loopback = true\n\
             store = {store:?}\n\
             [http.oauth.limits]\nclients = 1\n[http.oauth.users.alice]\npassword = \"pw\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;

    // While read-only is unavailable, never silently grant read-write instead.
    let (csrf, page) = fetch_sign_in_form(&client, &server.url, &client_id).await?;
    ensure!(!page.contains("name=\"read_only\""));
    let blocked = client
        .post(format!("{}/register", server.url))
        .json(&json!({"redirect_uris": [REDIRECT_URI]}))
        .send()
        .await?;
    ensure!(
        blocked.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE,
        "registration displaced a client with an open sign-in form"
    );
    let response = post_sign_in(&client, &server.url, &csrf, "alice", "pw", true).await?;
    ensure!(response.status() == reqwest::StatusCode::BAD_REQUEST);

    // A well-formed but incorrect proof spends the code. The genuine
    // verifier must no longer work on a second attempt.
    let code = sign_in_code(&client, &server.url, &client_id, "alice", "pw").await?;
    for proof in [
        format!("{}x", common::PKCE_VERIFIER),
        common::PKCE_VERIFIER.to_owned(),
    ] {
        let answer = client
            .post(format!("{}/token", server.url))
            .form(&[
                ("grant_type", "authorization_code"),
                ("client_id", client_id.as_str()),
                ("code", code.as_str()),
                ("code_verifier", proof.as_str()),
            ])
            .send()
            .await?;
        ensure!(answer.status() == reqwest::StatusCode::BAD_REQUEST);
        ensure!(answer.json::<Value>().await?["error"] == "invalid_grant");
    }
    let (access, _) = obtain_tokens(&client, &server.url, &client_id, "alice", "pw", false).await?;

    // Failing to bind a second instance must leave this one's grants valid.
    let occupied = server
        .url
        .strip_prefix("http://")
        .context("server URL")?
        .trim_end_matches('/');
    let duplicate = write_cfg(
        dir,
        "duplicate.toml",
        &fs::read_to_string(&config)?.replace("127.0.0.1:0", occupied),
        0o600,
    )?;
    let output = common::startup_with_config(&duplicate, &[], &[]).await?;
    common::ensure_refused(output, &["failed to bind"])?;
    let session = bearer_mcp_open(&client, &server.url, &access).await?;
    let written = bearer_mcp_sql(
        &client,
        &server.url,
        &access,
        &session,
        1,
        "CREATE TABLE scratch(i); INSERT INTO scratch VALUES(1)",
    )
    .await?;
    ensure!(
        !common::tool_is_error(&written),
        "memory sign-in failed: {written}"
    );

    server.stop().await
}

async fn test_existing_read_only_sqlite_file(dir: &Path) -> Result<()> {
    let db = dir.join("oauth-existing-ro.db");
    {
        let conn = Connection::open(&db)?;
        conn.execute_batch("CREATE TABLE existing(i INTEGER); INSERT INTO existing VALUES(9);")?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&db)?.permissions();
        perms.set_mode(0o400);
        fs::set_permissions(&db, perms)?;
    }

    let store = dir.join("oauth-existing-ro.store.db");
    let config = write_cfg(
        dir,
        "oauth-existing-ro.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = {db:?}\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = \"http://127.0.0.1:1\"\n\
             insecure_http_loopback = true\n\
             store = {store:?}\n\
             [http.oauth.users.alice]\npassword = \"pw\"\nread_only = true\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;

    let (access, _) = obtain_tokens(&client, &server.url, &client_id, "alice", "pw", false).await?;
    let session = bearer_mcp_open(&client, &server.url, &access).await?;
    let seen = bearer_mcp_sql(
        &client,
        &server.url,
        &access,
        &session,
        2,
        "SELECT i FROM existing",
    )
    .await?;
    ensure!(
        common::tool_text(&seen).contains("[[9]]"),
        "read-only existing file was not readable: {seen}"
    );

    server.stop().await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&db)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&db, perms)?;
    }
    Ok(())
}

async fn test_oauth_floor_applies_to_persisted_state(dir: &Path) -> Result<()> {
    let db = dir.join("oauth-floor.db");
    {
        let conn = Connection::open(&db)?;
        conn.execute_batch("CREATE TABLE floor(i INTEGER); INSERT INTO floor VALUES(1);")?;
    }
    let store = dir.join("oauth-floor.store.db");
    let config = |name: &str, read_only_floor: bool| {
        write_cfg(
            dir,
            name,
            &format!(
                "[database]\ndriver = \"sqlite\"\npath = {db:?}\nread_only = {read_only_floor}\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.oauth]\nissuer = \"http://127.0.0.1:1\"\n\
                 insecure_http_loopback = true\n\
                 store = {store:?}\n\
                 [http.oauth.users.bob]\npassword = \"pw\"\n"
            ),
            0o600,
        )
    };
    let writable_config = config("oauth-floor-rw.toml", false)?;
    let read_only_config = config("oauth-floor-ro.toml", true)?;

    let mut server = HttpServer::start(&writable_config).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;
    let (old_access, _) = obtain_tokens(&client, &server.url, &client_id, "bob", "pw", false)
        .await
        .context("mint writable-era access token")?;
    let (untouched_access, _) = obtain_tokens(&client, &server.url, &client_id, "bob", "pw", false)
        .await
        .context("mint untouched writable-era access token")?;
    let old_code = sign_in_code(&client, &server.url, &client_id, "bob", "pw").await?;
    let untouched_code = sign_in_code(&client, &server.url, &client_id, "bob", "pw").await?;
    server.stop().await?;

    let mut server = HttpServer::start(&read_only_config).await?;
    let old_session = bearer_mcp_open(&client, &server.url, &old_access).await?;
    let denied = bearer_mcp_sql(
        &client,
        &server.url,
        &old_access,
        &old_session,
        80,
        "INSERT INTO floor VALUES(2)",
    )
    .await?;
    ensure!(
        common::tool_is_error(&denied) && common::tool_text(&denied).contains("readonly"),
        "writable-era access token bypassed read-only floor: {denied}"
    );

    let response = exchange_code(&client, &server.url, &client_id, &old_code).await?;
    ensure!(
        response.status().is_success(),
        "old code exchange under floor: {} {}",
        response.status(),
        response.text().await.unwrap_or_default()
    );
    let body: Value = response.json().await?;
    let access = body["access_token"]
        .as_str()
        .context("access_token")?
        .to_string();
    let session = bearer_mcp_open(&client, &server.url, &access).await?;
    let denied = bearer_mcp_sql(
        &client,
        &server.url,
        &access,
        &session,
        81,
        "INSERT INTO floor VALUES(3)",
    )
    .await?;
    ensure!(
        common::tool_is_error(&denied) && common::tool_text(&denied).contains("readonly"),
        "writable-era auth code bypassed read-only floor: {denied}"
    );
    server.stop().await?;

    // Switching back to writable gives existing tokens and codes the access
    // they were signed in with, like undoing any other setting.
    let mut server = HttpServer::start(&writable_config).await?;
    let untouched_session = bearer_mcp_open(&client, &server.url, &untouched_access).await?;
    let wrote = bearer_mcp_sql(
        &client,
        &server.url,
        &untouched_access,
        &untouched_session,
        82,
        "INSERT INTO floor VALUES(4)",
    )
    .await?;
    ensure!(
        !common::tool_is_error(&wrote),
        "writable-era token stayed read-only after floor relaxed: {wrote}"
    );

    let response = exchange_code(&client, &server.url, &client_id, &untouched_code).await?;
    ensure!(
        response.status().is_success(),
        "untouched code exchange after floor relaxed: {} {}",
        response.status(),
        response.text().await.unwrap_or_default()
    );
    let body: Value = response.json().await?;
    let exchanged_access = body["access_token"]
        .as_str()
        .context("access_token")?
        .to_string();
    let exchanged_session = bearer_mcp_open(&client, &server.url, &exchanged_access).await?;
    let wrote = bearer_mcp_sql(
        &client,
        &server.url,
        &exchanged_access,
        &exchanged_session,
        83,
        "INSERT INTO floor VALUES(5)",
    )
    .await?;
    ensure!(
        !common::tool_is_error(&wrote),
        "writable-era auth code stayed read-only after floor relaxed: {wrote}"
    );

    let (fresh_access, _) = obtain_tokens(&client, &server.url, &client_id, "bob", "pw", false)
        .await
        .context("fresh writable sign-in after floor relaxed")?;
    let fresh_session = bearer_mcp_open(&client, &server.url, &fresh_access).await?;
    let wrote = bearer_mcp_sql(
        &client,
        &server.url,
        &fresh_access,
        &fresh_session,
        84,
        "INSERT INTO floor VALUES(6)",
    )
    .await?;
    ensure!(
        !common::tool_is_error(&wrote),
        "fresh sign-in should write after floor relaxed: {wrote}"
    );

    server.stop().await
}

/// `create = true` with a read-only api key and a writable OAuth user: config
/// accepts it because the OAuth user could create the file, but that principal
/// only exists at sign-in, so nothing would have created the file by the time
/// the read-only key is validated at startup.
async fn test_read_only_key_with_writable_oauth_user(dir: &Path) -> Result<()> {
    let db = dir.join("oauth-create-order.db");
    let store = dir.join("oauth-create-order.store.db");
    ensure!(!db.exists(), "the database file must start out missing");
    let config = write_cfg(
        dir,
        "oauth-create-order.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = {db:?}\ncreate = true\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.api_key.reader]\nkey = \"read-only-key-aaaaaaaaaaaaaaaaaa\"\n\
             read_only = true\n\
             [http.oauth]\nissuer = \"http://127.0.0.1:1\"\n\
             insecure_http_loopback = true\n\
             store = {store:?}\n\
             [http.oauth.users.writer]\npassword = \"pw\"\n"
        ),
        0o600,
    )?;

    let mut server = HttpServer::start(&config).await?;
    ensure!(db.exists(), "startup did not create the database file");

    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;
    let (access, _) =
        obtain_tokens(&client, &server.url, &client_id, "writer", "pw", false).await?;
    let session = bearer_mcp_open(&client, &server.url, &access).await?;
    let written = bearer_mcp_sql(
        &client,
        &server.url,
        &access,
        &session,
        95,
        "CREATE TABLE created(i); INSERT INTO created VALUES(1)",
    )
    .await?;
    ensure!(
        !common::tool_is_error(&written),
        "writable oauth user could not write to the created file: {written}"
    );

    server.stop().await
}

/// A revoked session frees its sqlite rowid, and the next sign-in gets that same
/// rowid back. Binding connections to it would let the next user inherit
/// the previous holder's database connections.
async fn test_revoked_session_identity_is_not_reissued(dir: &Path) -> Result<()> {
    let db = dir.join("oauth-reissue.db");
    let store = dir.join("oauth-reissue.store.db");
    let config = write_cfg(
        dir,
        "oauth-reissue.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = {db:?}\ncreate = true\n\
             session_idle_timeout = 0\nmax_sessions = 2\n[http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = \"http://127.0.0.1:1\"\n\
             insecure_http_loopback = true\n\
             store = {store:?}\n\
             [http.oauth.users.alice]\npassword = \"alice-pw\"\n\
             [http.oauth.users.bob]\npassword = \"bob-pw\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;

    // Alice signs in and opens two SQL connections, then has her OAuth session
    // revoked by replaying a rotated refresh token.
    let (alice_access, alice_refresh) =
        obtain_tokens(&client, &server.url, &client_id, "alice", "alice-pw", false).await?;
    let alice_handle = bearer_mcp_open(&client, &server.url, &alice_access).await?;
    let unused = bearer_mcp_open(&client, &server.url, &alice_access).await?;
    let locked = bearer_mcp_sql(
        &client,
        &server.url,
        &alice_access,
        &alice_handle,
        38,
        "BEGIN IMMEDIATE",
    )
    .await?;
    ensure!(
        !common::tool_is_error(&locked),
        "Alice could not start a transaction: {locked}"
    );
    let independent = Connection::open(&db)?;
    independent.busy_timeout(std::time::Duration::ZERO)?;
    ensure!(
        independent
            .execute_batch("BEGIN IMMEDIATE")
            .unwrap_err()
            .sqlite_error_code()
            == Some(rusqlite::ErrorCode::DatabaseBusy),
        "expected Alice to hold the database write lock"
    );
    let refreshed = client
        .post(format!("{}/token", server.url))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &alice_refresh),
            ("client_id", &client_id),
        ])
        .send()
        .await?;
    ensure!(refreshed.status().is_success(), "{}", refreshed.status());
    let replayed = client
        .post(format!("{}/token", server.url))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &alice_refresh),
            ("client_id", &client_id),
        ])
        .send()
        .await?;
    ensure!(
        replayed.status() == reqwest::StatusCode::BAD_REQUEST,
        "replay should be refused: {}",
        replayed.status()
    );

    // No request from the revoked client and no pool pressure. Its SQL
    // connection must roll back and release the write lock on its own.
    independent.busy_timeout(std::time::Duration::from_secs(4))?;
    independent
        .execute_batch("BEGIN IMMEDIATE; ROLLBACK;")
        .context("revocation did not release Alice's transaction")?;

    // Bob signs in next and lands on the freed row.
    let (bob_access, _) =
        obtain_tokens(&client, &server.url, &client_id, "bob", "bob-pw", false).await?;
    for id in [&alice_handle, &unused] {
        let stolen = bearer_mcp_sql(&client, &server.url, &bob_access, id, 40, "SELECT 1").await?;
        ensure!(
            common::tool_is_error(&stolen) && common::tool_text(&stolen).contains("no longer open"),
            "{stolen}"
        );
    }

    // Both slots must be available again.
    let bob_handle = common::open_after_cleanup(&client, &server.url, &bob_access).await?;
    common::open_after_cleanup(&client, &server.url, &bob_access).await?;
    let ok = bearer_mcp_sql(
        &client,
        &server.url,
        &bob_access,
        &bob_handle,
        41,
        "SELECT 1",
    )
    .await?;
    ensure!(
        common::tool_text(&ok).contains("[[1]]"),
        "bob's own session broke: {ok}"
    );

    server.stop().await
}

/// Reuse detection must not age out: the very first refresh token of a chain is
/// still recognized as that chain's after many rotations, and replaying it
/// revokes the session. This is what the token family buys over keeping a
/// bounded list of spent hashes.
async fn test_old_refresh_token_still_revokes(dir: &Path) -> Result<()> {
    let db = dir.join("oauth-family.db");
    let store = dir.join("oauth-family.store.db");
    let config = write_cfg(
        dir,
        "oauth-family.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = {db:?}\ncreate = true\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = \"http://127.0.0.1:1\"\n\
             insecure_http_loopback = true\n\
             store = {store:?}\n\
             [http.oauth.users.carol]\npassword = \"pw\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;
    let (_, first_refresh) =
        obtain_tokens(&client, &server.url, &client_id, "carol", "pw", false).await?;

    // Rotate well past any history a bounded spent-hash list would have kept.
    let mut current = first_refresh.clone();
    let mut latest_access = String::new();
    for round in 0..40 {
        let response = client
            .post(format!("{}/token", server.url))
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &current),
                ("client_id", &client_id),
            ])
            .send()
            .await?;
        ensure!(
            response.status().is_success(),
            "rotation {round} failed: {}",
            response.status()
        );
        let body: Value = response.json().await?;
        current = body["refresh_token"]
            .as_str()
            .context("refresh_token")?
            .to_string();
        latest_access = body["access_token"]
            .as_str()
            .context("access_token")?
            .to_string();
    }

    // The live pair works right up until the ancient token is replayed.
    let session = bearer_mcp_open(&client, &server.url, &latest_access).await?;
    let replay = client
        .post(format!("{}/token", server.url))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &first_refresh),
            ("client_id", &client_id),
        ])
        .send()
        .await?;
    ensure!(
        replay.status() == reqwest::StatusCode::BAD_REQUEST,
        "a 40-rotations-old token was not refused: {}",
        replay.status()
    );
    let body: Value = replay.json().await?;
    ensure!(body["error"] == json!("invalid_grant"), "{body}");
    // The diagnosis matters, not just the outcome: this is a sequential replay of
    // a long-superseded token, recognized by its family. Falling through to the
    // concurrent-use branch would revoke too, but for the wrong stated reason,
    // and on a network backend the DEK unwrap would fail first and not revoke at
    // all.
    ensure!(
        body["error_description"]
            .as_str()
            .is_some_and(|text| text.contains("already rotated") && text.contains("revoked")),
        "an aged replay must be diagnosed as a rotated-away token: {body}"
    );

    let after = bearer_mcp_post(
        &client,
        &server.url,
        &latest_access,
        &common::tool_request(
            50,
            "sql_exec",
            json!({"sql":"SELECT 1","connection_id":session}),
        ),
    )
    .send()
    .await?;
    ensure!(
        after.status() == reqwest::StatusCode::UNAUTHORIZED,
        "the session survived a detected replay: {}",
        after.status()
    );

    server.stop().await
}

/// `session_lifetime` is the ceiling refreshing cannot push past: without it a
/// client that keeps refreshing renews its session forever, and so does anyone
/// holding a stolen refresh token that was never detected.
async fn test_session_lifetime_bounds_refreshing(dir: &Path) -> Result<()> {
    let db = dir.join("oauth-lifetime.db");
    let store = dir.join("oauth-lifetime.store.db");
    let config = write_cfg(
        dir,
        "oauth-lifetime.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = {db:?}\ncreate = true\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = \"http://127.0.0.1:1\"\n\
             insecure_http_loopback = true\n\
             store = {store:?}\n\
             access_token_ttl = 3\n\
             refresh_token_ttl = 3600\n\
             session_lifetime = 3\n\
             [http.oauth.users.dana]\npassword = \"pw\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;
    // Leave one code unexchanged while the other grant goes through refresh.
    let stale = sign_in_code(&client, &server.url, &client_id, "dana", "pw").await?;
    let code = sign_in_code(&client, &server.url, &client_id, "dana", "pw").await?;
    // Relax policy before redeeming either code. The original deadline
    // still applies to the code, initial tokens and all rotations.
    server.stop().await?;
    fs::write(
        &config,
        fs::read_to_string(&config)?.replace("session_lifetime = 3", ""),
    )?;
    let mut server = HttpServer::start(&config).await?;
    let response = exchange_code(&client, &server.url, &client_id, &code).await?;
    ensure!(
        response.status().is_success(),
        "code grant: {}",
        response.status()
    );
    let tokens = response.json::<Value>().await?;
    let access = tokens["access_token"]
        .as_str()
        .context("missing access token")?;
    let refresh = tokens["refresh_token"]
        .as_str()
        .context("missing refresh token")?;
    ensure!((1..=3).contains(&tokens["expires_in"].as_i64().unwrap_or_default()));

    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    // A public client must name itself; refusing that leaves the token live.
    let anonymous = client
        .post(format!("{}/token", server.url))
        .form(&[("grant_type", "refresh_token"), ("refresh_token", refresh)])
        .send()
        .await?;
    ensure!(anonymous.status() == reqwest::StatusCode::BAD_REQUEST);
    let anonymous = anonymous.json::<Value>().await?;
    ensure!(anonymous["error"] == "invalid_request", "{anonymous}");
    let refresh_response = client
        .post(format!("{}/token", server.url))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", &client_id),
        ])
        .send()
        .await?;
    ensure!(
        refresh_response.status().is_success(),
        "refresh: {}",
        refresh_response.status()
    );
    let rotated = refresh_response.json::<Value>().await?;
    let access = rotated["access_token"].as_str().unwrap_or(access);
    let refresh = rotated["refresh_token"].as_str().unwrap_or(refresh);
    ensure!((1..=2).contains(&rotated["expires_in"].as_i64().unwrap_or_default()));
    let conn = Connection::open(&store)?;
    let expiry = conn.query_row(
        "SELECT created_at, deadline, access_expires_at, refresh_expires_at FROM sessions",
        [],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
            ))
        },
    )?;
    ensure!(expiry.0 + 3 == expiry.1 && expiry.1 == expiry.2 && expiry.1 == expiry.3);
    drop(conn);
    let session = bearer_mcp_open(&client, &server.url, access).await?;
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;

    let refused = bearer_mcp_post(
        &client,
        &server.url,
        access,
        &common::tool_request(
            60,
            "sql_exec",
            json!({"sql":"SELECT 1","connection_id":session}),
        ),
    )
    .send()
    .await?;
    ensure!(
        refused.status() == reqwest::StatusCode::UNAUTHORIZED,
        "a token past session_lifetime still authenticated: {}",
        refused.status()
    );

    let response = client
        .post(format!("{}/token", server.url))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", &client_id),
        ])
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::BAD_REQUEST,
        "refreshing past session_lifetime succeeded: {}",
        response.status()
    );
    let body: Value = response.json().await?;
    ensure!(body["error"] == "invalid_grant", "{body}");

    // Still within the usual two-minute code TTL, but past sign-in expiry.
    let response = exchange_code(&client, &server.url, &client_id, &stale).await?;
    ensure!(response.status() == reqwest::StatusCode::BAD_REQUEST);
    ensure!(response.json::<Value>().await?["error"] == "invalid_grant");
    server.stop().await
}

/// RFC 8707: a `resource` naming a different server is always refused, an absent
/// one is tolerated by default, and `require_resource` makes it mandatory.
async fn test_resource_indicator(dir: &Path) -> Result<()> {
    let db = dir.join("oauth-resource.db");
    let cfg = |name: &str, require: bool| {
        write_cfg(
            dir,
            name,
            &format!(
                "[database]\ndriver = \"sqlite\"\npath = {db:?}\ncreate = true\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.oauth]\nissuer = \"https://DB.Example:443/\"\n\
                 require_resource = {require}\n\
                 store = {store:?}\n\
                 [http.oauth.users.erin]\npassword = \"pw\"\n",
                store = dir.join(format!("{name}.store.db")),
            ),
            0o600,
        )
    };

    // Lenient (the default): no `resource` at all still works.
    let mut server = HttpServer::start(&cfg("oauth-resource-lenient.toml", false)?).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;
    let (access, _) = obtain_tokens(&client, &server.url, &client_id, "erin", "pw", false).await?;
    ensure!(!access.is_empty());

    let metadata: Value = client
        .get(format!(
            "{}/.well-known/oauth-authorization-server",
            server.url
        ))
        .send()
        .await?
        .json()
        .await?;
    ensure!(
        metadata["resource_indicators_supported"] == json!(true),
        "{metadata}"
    );

    ensure!(metadata["issuer"] == "https://db.example", "{metadata}");
    let local = "https://db.example/";
    let foreign = "https://not-this-server.example";
    let challenge = pkce_challenge();
    let authorize = |extra: &[(&str, &str)]| {
        client
            .get(format!("{}/authorize", server.url))
            .query(&[
                ("response_type", "code"),
                ("client_id", client_id.as_str()),
                ("redirect_uri", REDIRECT_URI),
                ("code_challenge", &challenge),
                ("code_challenge_method", "S256"),
            ])
            .query(extra)
    };
    for (extra, expected) in [
        (vec![("resource", foreign)], "invalid_target"),
        (
            vec![("resource", "https://db.example:444/")],
            "invalid_target",
        ),
        (
            vec![("resource", "https://user@db.example")],
            "invalid_target",
        ),
        (
            vec![("resource", "https://db.example/a/..")],
            "invalid_target",
        ),
        (
            vec![("resource", "https://db.example/?x")],
            "invalid_target",
        ),
        (
            vec![("resource", "https://db.example/#x")],
            "invalid_target",
        ),
        (
            vec![("resource", foreign), ("resource", local)],
            "invalid_target",
        ),
        (
            vec![("resource", local), ("resource", foreign)],
            "invalid_target",
        ),
        (vec![("scope", "read")], "invalid_scope"),
        (vec![("response_type", "code")], "invalid_request"),
    ] {
        let response = authorize(&extra).send().await?;
        ensure!(response.status() == reqwest::StatusCode::SEE_OTHER);
        let location = response
            .headers()
            .get("location")
            .context("missing Location")?
            .to_str()?;
        ensure!(
            location.contains(&format!("error={expected}")),
            "{location}"
        );
    }
    ensure!(
        authorize(&[("resource", local), ("resource", "https://DB.Example:443")])
            .send()
            .await?
            .status()
            .is_success()
    );
    let ambiguous = authorize(&[("redirect_uri", REDIRECT_URI)]).send().await?;
    ensure!(ambiguous.status() == reqwest::StatusCode::BAD_REQUEST);
    ensure!(!ambiguous.headers().contains_key("location"));

    for (extra, expected) in [
        (
            vec![("resource", foreign), ("resource", local)],
            "invalid_target",
        ),
        (
            vec![("resource", local), ("resource", foreign)],
            "invalid_target",
        ),
        (vec![("scope", "read")], "invalid_scope"),
        (
            vec![("grant_type", "authorization_code")],
            "invalid_request",
        ),
    ] {
        let mut fields = vec![("grant_type", "refresh_token"), ("refresh_token", "unused")];
        fields.extend(extra);
        let response = client
            .post(format!("{}/token", server.url))
            .form(&fields)
            .send()
            .await?;
        ensure!(response.status() == reqwest::StatusCode::BAD_REQUEST);
        ensure!(response.json::<Value>().await?["error"] == expected);
    }

    // The ordinary flow (no resource) still reaches the sign-in form.
    let (csrf, _) = fetch_sign_in_form(&client, &server.url, &client_id).await?;
    ensure!(!csrf.is_empty());
    server.stop().await?;

    // Strict: the same flow without a `resource` is now refused.
    let mut server = HttpServer::start(&cfg("oauth-resource-strict.toml", true)?).await?;
    let client_id = register_oauth_client(&client, &server.url).await?;
    let response = client
        .get(format!("{}/authorize", server.url))
        .query(&[
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", REDIRECT_URI),
            ("code_challenge", &pkce_challenge()),
            ("code_challenge_method", "S256"),
        ])
        .send()
        .await?;
    let location = response
        .headers()
        .get("location")
        .context("missing Location")?
        .to_str()?
        .to_string();
    ensure!(
        location.contains("error=invalid_target"),
        "require_resource did not demand a resource: {location}"
    );

    server.stop().await
}

/// Tokens outlive the config that minted them, so `[http.oauth.users]` is
/// re-read when one is presented. Tightening or removing a user applies to
/// their existing logins, and undoing it gives access back; changing the
/// password ends those logins for good.
async fn test_user_policy_applies_to_persisted_tokens(dir: &Path) -> Result<()> {
    let db = dir.join("oauth-policy.db");
    {
        let conn = Connection::open(&db)?;
        conn.execute_batch("CREATE TABLE policy(i INTEGER); INSERT INTO policy VALUES(1);")?;
    }
    let store = dir.join("oauth-policy.store.db");
    let config = |name: &str, users: &str| {
        write_cfg(
            dir,
            name,
            &format!(
                "[database]\ndriver = \"sqlite\"\npath = {db:?}\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.oauth]\nissuer = \"http://127.0.0.1:1\"\n\
                 insecure_http_loopback = true\n\
                 store = {store:?}\n\
                 {users}"
            ),
            0o600,
        )
    };
    let writable = config(
        "oauth-policy-rw.toml",
        "[http.oauth.users.carol]\npassword = \"pw\"\n",
    )?;
    let tightened = config(
        "oauth-policy-ro.toml",
        "[http.oauth.users.carol]\npassword = \"pw\"\nread_only = true\n",
    )?;
    // carol is gone; dave keeps the section non-empty, which config requires.
    let removed = config(
        "oauth-policy-gone.toml",
        "[http.oauth.users.dave]\npassword = \"pw\"\n",
    )?;

    let mut server = HttpServer::start(&writable).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;
    let (access, refresh) = obtain_tokens(&client, &server.url, &client_id, "carol", "pw", false)
        .await
        .context("mint writable-era tokens")?;
    let (chosen, _) = obtain_tokens(&client, &server.url, &client_id, "carol", "pw", true)
        .await
        .context("mint a token carol chose to be read-only")?;
    let session = bearer_mcp_open(&client, &server.url, &access).await?;
    let wrote = bearer_mcp_sql(
        &client,
        &server.url,
        &access,
        &session,
        90,
        "INSERT INTO policy VALUES(2)",
    )
    .await?;
    ensure!(
        !common::tool_is_error(&wrote),
        "writable session should write before the config tightens: {wrote}"
    );
    let code = sign_in_code(&client, &server.url, &client_id, "carol", "pw").await?;
    server.stop().await?;

    // Same store, same token, carol now read-only.
    let mut server = HttpServer::start(&tightened).await?;
    let session = bearer_mcp_open(&client, &server.url, &access).await?;
    let denied = bearer_mcp_sql(
        &client,
        &server.url,
        &access,
        &session,
        91,
        "INSERT INTO policy VALUES(3)",
    )
    .await?;
    ensure!(
        common::tool_is_error(&denied) && common::tool_text(&denied).contains("readonly"),
        "writable-era token ignored the user's new read_only: {denied}"
    );
    server.stop().await?;

    // Relaxing carol again restores the login she had, but not write access to
    // the one she made read-only herself.
    let mut server = HttpServer::start(&writable).await?;
    for (token, writes) in [(&access, true), (&chosen, false)] {
        let session = bearer_mcp_open(&client, &server.url, token).await?;
        let answer = bearer_mcp_sql(
            &client,
            &server.url,
            token,
            &session,
            92,
            "INSERT INTO policy VALUES(4)",
        )
        .await?;
        ensure!(
            common::tool_is_error(&answer) != writes,
            "after relaxing read_only, expected writes = {writes}: {answer}"
        );
    }
    server.stop().await?;

    // Same store, carol removed: none of her tokens work.
    let mut server = HttpServer::start(&removed).await?;
    let refused = refresh_tokens(&client, &server.url, &client_id, &refresh).await?;
    ensure!(refused.status() == reqwest::StatusCode::BAD_REQUEST);
    let response = bearer_mcp_post(&client, &server.url, &access, &common::initialize_request())
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::UNAUTHORIZED,
        "token of a removed user still authenticated: {}",
        response.status()
    );
    server.stop().await?;

    // Putting her back as she was is enough to resume, refreshing included.
    let mut server = HttpServer::start(&writable).await?;
    bearer_mcp_initialize(&client, &server.url, &access)
        .await
        .context("carol's login did not survive her removal")?;
    let refreshed = refresh_tokens(&client, &server.url, &client_id, &refresh).await?;
    ensure!(
        refreshed.status().is_success(),
        "refresh after being put back: {}",
        refreshed.status()
    );
    let refreshed: Value = refreshed.json().await?;
    let token = |name: &str| refreshed[name].as_str().map(str::to_owned).context("token");
    let (access, refresh) = (token("access_token")?, token("refresh_token")?);
    server.stop().await?;

    // A new password ends every login made with the old one, including a code
    // that has yet to be exchanged.
    let readded = config(
        "oauth-policy-readded.toml",
        "[http.oauth.users.carol]\npassword = \"new-password\"\n",
    )?;
    let mut server = HttpServer::start(&readded).await?;
    let response = refresh_tokens(&client, &server.url, &client_id, &refresh).await?;
    ensure!(
        response.status() == reqwest::StatusCode::BAD_REQUEST,
        "refresh after a password change should fail: {}",
        response.status()
    );
    let body: Value = response.json().await?;
    ensure!(
        body["error"] == "invalid_grant",
        "unexpected refresh error: {body}"
    );

    let response = exchange_code(&client, &server.url, &client_id, &code).await?;
    ensure!(response.status() == reqwest::StatusCode::BAD_REQUEST);
    ensure!(response.json::<Value>().await?["error"] == "invalid_grant");
    let response = bearer_mcp_post(&client, &server.url, &access, &common::initialize_request())
        .send()
        .await?;
    ensure!(response.status() == reqwest::StatusCode::UNAUTHORIZED);
    obtain_tokens(
        &client,
        &server.url,
        &client_id,
        "carol",
        "new-password",
        false,
    )
    .await?;
    server.stop().await
}

async fn refresh_tokens(
    client: &reqwest::Client,
    url: &str,
    client_id: &str,
    refresh: &str,
) -> Result<reqwest::Response> {
    Ok(client
        .post(format!("{url}/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh),
            ("client_id", client_id),
        ])
        .send()
        .await?)
}

async fn sign_in_code(
    client: &reqwest::Client,
    url: &str,
    client_id: &str,
    user: &str,
    password: &str,
) -> Result<String> {
    let (csrf, _) = fetch_sign_in_form(client, url, client_id).await?;
    let response = post_sign_in(client, url, &csrf, user, password, false).await?;
    ensure!(
        response.status() == reqwest::StatusCode::SEE_OTHER,
        "sign-in: {}",
        response.status()
    );
    let location = response
        .headers()
        .get("location")
        .context("missing redirect")?
        .to_str()?;
    let (_, query) = location.split_once('?').context("redirect has no query")?;
    form_urlencoded::parse(query.as_bytes())
        .find_map(|(key, value)| (key == "code").then(|| value.into_owned()))
        .context("redirect has no code")
}

async fn exchange_code(
    client: &reqwest::Client,
    url: &str,
    client_id: &str,
    code: &str,
) -> Result<reqwest::Response> {
    Ok(client
        .post(format!("{url}/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", client_id),
            ("code_verifier", common::PKCE_VERIFIER),
        ])
        .send()
        .await?)
}

#[tokio::test]
async fn store_binding_covers_the_issuer_and_network_database() -> Result<()> {
    let dir = TempDir::new()?;
    let store = dir.path().join("state.db");
    let config = |issuer: &str, host: &str, database: &str| {
        write_cfg(
            dir.path(),
            "network.toml",
            &format!(
                "[database]\ndriver = \"postgres\"\nhost = {host:?}\ndatabase = {database:?}\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = {issuer:?}\nstore = {store:?}\nusers = [\"alice\"]\n"
            ),
            0o600,
        )
    };
    let issuer = "https://mcp.example";
    let host = "db.example";
    HttpServer::start(&config(issuer, "DB.Example", "first")?)
        .await?
        .stop()
        .await?;
    for (url, hostname, name) in [
        ("https://other.example", host, "first"),
        (issuer, "other-db.example", "first"),
        (issuer, host, "second"),
    ] {
        let error = HttpServer::start(&config(url, hostname, name)?)
            .await
            .err()
            .context("accepted a different grant binding")?;
        ensure!(format!("{error:#}").contains("bound to a different OAuth"));
    }
    // A failed startup must leave the original binding usable.
    HttpServer::start(&config(issuer, host, "first")?)
        .await?
        .stop()
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_oauth_grants_follow_the_configured_path_across_restores() -> Result<()> {
    let tmp = TempDir::new()?;
    let db = tmp.path().join("database.db");
    let store = tmp.path().join("oauth.store.db");
    let cfg = write_cfg(
        tmp.path(),
        "oauth.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = {db:?}\ncreate = true\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = \"http://127.0.0.1:1\"\ninsecure_http_loopback = true\n\
             store = {store:?}\n[http.oauth.users.alice]\npassword = \"pw\"\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&cfg).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;
    let (access, refresh) =
        obtain_tokens(&client, &server.url, &client_id, "alice", "pw", false).await?;
    let code = sign_in_code(&client, &server.url, &client_id, "alice", "pw").await?;

    // No application connection has been opened yet. Replacing the
    // closed file must not invalidate a pending code or an issued token.
    let original = tmp.path().join("original.db");
    fs::rename(&db, &original)?;
    Connection::open(&db)?
        .execute_batch("CREATE TABLE sample(n); INSERT INTO sample VALUES(42)")?;
    let exchanged = exchange_code(&client, &server.url, &client_id, &code).await?;
    ensure!(exchanged.status().is_success(), "{}", exchanged.status());
    let session = bearer_mcp_open(&client, &server.url, &access).await?;
    let result = bearer_mcp_sql(
        &client,
        &server.url,
        &access,
        &session,
        2,
        "SELECT n FROM sample",
    )
    .await?;
    ensure!(common::tool_text(&result).contains("[[42]]"), "{result}");
    let rotated = refresh_tokens(&client, &server.url, &client_id, &refresh).await?;
    ensure!(rotated.status().is_success(), "{}", rotated.status());
    let tokens = rotated.json::<Value>().await?;
    let access = tokens["access_token"]
        .as_str()
        .context("missing access token")?;
    let refresh = tokens["refresh_token"]
        .as_str()
        .context("missing refresh token")?;

    // Stop before restoring over a file that now has open connections.
    server.stop().await?;
    fs::rename(&db, tmp.path().join("snapshot.db"))?;
    fs::rename(&original, &db)?;
    let other = write_cfg(
        tmp.path(),
        "different-path.toml",
        &fs::read_to_string(&cfg)?.replace("database.db", "snapshot.db"),
        0o600,
    )?;
    let error = HttpServer::start(&other)
        .await
        .err()
        .context("accepted another database path")?;
    ensure!(format!("{error:#}").contains("bound to a different OAuth"));

    let mut server = HttpServer::start(&cfg).await?;
    bearer_mcp_initialize(&client, &server.url, access).await?;
    let refreshed = refresh_tokens(&client, &server.url, &client_id, refresh).await?;
    ensure!(refreshed.status().is_success(), "{}", refreshed.status());
    server.stop().await
}

/// Guessing at an account must not lock out a browser its owner has used, and
/// nothing but a genuine cookie for that account may escape the shared limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oauth_remembered_browsers_survive_a_lockout() -> Result<()> {
    use reqwest::StatusCode;

    let tmp = TempDir::new()?;
    let config = |name: &str, users: &[&str]| {
        let users: String = users
            .iter()
            .map(|user| format!("[http.oauth.users.{user}]\npassword = \"pw\"\n"))
            .collect();
        write_cfg(
            tmp.path(),
            name,
            &format!(
                "[database]\ndriver = \"sqlite\"\npath = {:?}\ncreate = true\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.oauth]\nissuer = \"http://127.0.0.1:1\"\n\
                 insecure_http_loopback = true\nstore = {:?}\n{users}",
                tmp.path().join("app.db"),
                tmp.path().join("oauth.db"),
            ),
            0o600,
        )
    };
    let both = config("both.toml", &["alice", "bob"])?;
    let client = no_redirect_client();
    let sign_in = async |url: &str, form: &str, user: &str, password: &str, cookie: &str| {
        client
            .post(format!("{url}/authorize"))
            .header("cookie", format!("theme=dark; {cookie}"))
            .form(&[("csrf", form), ("username", user), ("password", password)])
            .send()
            .await
    };
    let cookie_from = |response: &reqwest::Response| -> Result<String> {
        ensure!(
            response.status() == StatusCode::SEE_OTHER,
            "{}",
            response.status()
        );
        let cookie = response
            .headers()
            .get("set-cookie")
            .context("sign-in set no cookie")?
            .to_str()?;
        let (value, attributes) = cookie.split_once(';').context("bare cookie")?;
        for attribute in ["HttpOnly", "SameSite=Lax", "Path=/authorize"] {
            ensure!(attributes.contains(attribute), "{attributes}");
        }
        ensure!(value.starts_with("sql_mcp_browser_"), "{value}");
        Ok(value.to_string())
    };

    let mut server = HttpServer::start(&both).await?;
    let client_id = register_oauth_client(&client, &server.url).await?;
    let (form, _) = fetch_sign_in_form(&client, &server.url, &client_id).await?;
    // Open forms hold nothing, so any number can be open at once.
    for _ in 0..50 {
        fetch_sign_in_form(&client, &server.url, &client_id).await?;
    }
    let alice = cookie_from(&sign_in(&server.url, &form, "alice", "pw", "").await?)?;
    let bob = cookie_from(&sign_in(&server.url, &form, "bob", "pw", "").await?)?;

    // A new made-up cookie for every guess still draws on one allowance.
    let exhaust = async |url: &str, form: &str| -> Result<()> {
        for i in 0..5 {
            let guess = sign_in(
                url,
                form,
                "alice",
                "wrong",
                &format!("sql_mcp_browser_1={i}.{i}"),
            )
            .await?;
            ensure!(guess.status() == StatusCode::OK, "{}", guess.status());
            ensure!(guess.headers().get("set-cookie").is_none());
        }
        Ok(())
    };
    exhaust(&server.url, &form).await?;
    let (payload, signature) = alice.split_once('.').context("unsigned cookie")?;
    {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let (name, payload) = payload.split_once('=').context("cookie name")?;
        let payload = String::from_utf8(URL_SAFE_NO_PAD.decode(payload)?)?;
        ensure!(
            !name.contains("alice") && !payload.contains("alice"),
            "the cookie names its user: {name} {payload}"
        );
    }
    let altered = format!("{payload}x.{signature}");
    let (alice_name, _) = alice.split_once('=').context("cookie name")?;
    let (_, bob_value) = bob.split_once('=').context("cookie name")?;
    let renamed = format!("{alice_name}={bob_value}");
    let form_as_cookie = format!("{alice_name}={form}");
    for (label, cookie) in [
        ("none", ""),
        ("made up", "sql_mcp_browser_1=9.9"),
        ("altered", altered.as_str()),
        ("another user's", bob.as_str()),
        ("another user's, renamed", renamed.as_str()),
        ("a sign-in form", form_as_cookie.as_str()),
    ] {
        let status = sign_in(&server.url, &form, "alice", "pw", cookie)
            .await?
            .status();
        ensure!(status == StatusCode::TOO_MANY_REQUESTS, "{label}: {status}");
    }
    // Bob signing in here later must not make the browser forget alice.
    let shared = format!("{bob}; {alice}");
    let alice = cookie_from(&sign_in(&server.url, &form, "alice", "pw", &shared).await?)
        .context("alice was locked out of her own browser")?;
    ensure!(alice.starts_with(&format!("{alice_name}=")), "{alice}");
    server.stop().await?;

    // The cookie outlives a restart; an open form does not.
    let mut server = HttpServer::start(&both).await?;
    let stale = sign_in(&server.url, &form, "alice", "pw", &alice).await?;
    ensure!(stale.status() == StatusCode::BAD_REQUEST);
    let (form, _) = fetch_sign_in_form(&client, &server.url, &client_id).await?;
    exhaust(&server.url, &form).await?;
    cookie_from(&sign_in(&server.url, &form, "alice", "pw", &alice).await?)
        .context("cookie lost in the restart")?;
    server.stop().await?;

    // A removed user's cookie earns no allowance.
    let mut server = HttpServer::start(&config("bob.toml", &["bob"])?).await?;
    let (form, _) = fetch_sign_in_form(&client, &server.url, &client_id).await?;
    exhaust(&server.url, &form).await?;
    let removed = sign_in(&server.url, &form, "alice", "pw", &alice).await?;
    ensure!(
        removed.status() == StatusCode::TOO_MANY_REQUESTS,
        "a removed user's cookie still worked: {}",
        removed.status()
    );
    server.stop().await
}

/// Run `sql-mcp hash-password` with the password piped in, exactly as the
/// docs suggest (`echo 'pw' | sql-mcp hash-password`): the trailing newline
/// the shell adds must be forgiven, and stdout must carry only the hash.
async fn hash_password_via_binary(password: &str) -> Result<String> {
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    let mut child = Command::new(env!("CARGO_BIN_EXE_sql-mcp"))
        .arg("hash-password")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .context("spawn sql-mcp hash-password")?;
    let mut stdin = child.stdin.take().context("child stdin")?;
    stdin.write_all(format!("{password}\n").as_bytes()).await?;
    drop(stdin);
    let output = child.wait_with_output().await?;
    ensure!(
        output.status.success(),
        "hash-password failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let hash = String::from_utf8(output.stdout)?.trim().to_string();
    ensure!(hash.starts_with("$argon2id$"), "unexpected output: {hash}");
    Ok(hash)
}

#[tokio::test]
async fn sqlite_warns_once_only_when_plaintext_is_configured() -> Result<()> {
    let dir = TempDir::new()?;
    let hash = hash_password_via_binary("hashed-password").await?;
    let store = dir.path().join("store.db");
    let config = format!(
        "[database]\ndriver = 'sqlite'\npath = ':memory:'\n\
         [http]\nlisten = '127.0.0.1:0'\n\
         [http.oauth]\nissuer = 'https://db.example'\nstore = {store:?}\n\
         [http.oauth.users.hashed]\npassword_hash = '{hash}'\n"
    );
    let path = write_cfg(dir.path(), "hash.toml", &config, 0o600)?;
    let mut server = HttpServer::start(&path).await?;
    ensure!(!server.startup_log.contains("plaintext SQLite OAuth"));
    server.stop().await?;

    let mixed = config
        + "[http.oauth.users.first]\npassword = 'first-secret'\n\
                          [http.oauth.users.second]\npassword = 'second-secret'\n";
    let path = write_cfg(dir.path(), "mixed.toml", &mixed, 0o600)?;
    let mut server = HttpServer::start(&path).await?;
    let log = &server.startup_log;
    ensure!(log.matches("plaintext SQLite OAuth").count() == 1);
    ensure!(log.contains("sql-mcp hash-password") && log.contains("password_hash"));
    ensure!(
        !log.contains("first-secret") && !log.contains("second-secret") && !log.contains(&hash)
    );
    server.stop().await
}

async fn test_full_sqlite_flow(dir: &Path) -> Result<()> {
    let db = dir.join("oauth-app.db");
    let store = dir.join("oauth-sqlite.store.db");

    // An empty piped password is refused rather than hashed.
    let empty = tokio::process::Command::new(env!("CARGO_BIN_EXE_sql-mcp"))
        .arg("hash-password")
        .stdin(std::process::Stdio::null())
        .output()
        .await?;
    ensure!(!empty.status.success(), "empty password must be refused");

    // Alice's password goes in as the hash the binary itself produced; her
    // sign-in below proves the full generate-configure-verify loop.
    let alice_hash = hash_password_via_binary("alices-password").await?;
    // Imported hashes can encode an empty password even though our CLI
    // refuses to generate one.
    use argon2::password_hash::PasswordHasher;
    let empty_hash = argon2::Argon2::default()
        .hash_password(b"")
        .unwrap()
        .to_string();
    let config = write_cfg(
        dir,
        "oauth-sqlite.toml",
        &format!(
            "[database]\ndriver = \"sqlite\"\npath = {db:?}\ncreate = true\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = \"http://127.0.0.1:1\"\n\
             insecure_http_loopback = true\n\
             store = {store:?}\n\
             [http.oauth.users.imported]\npassword_hash = \"{empty_hash}\"\n\
             [http.oauth.users.bob]\npassword = \"bobs-password\"\n\
             [http.oauth.users.alice]\npassword_hash = \"{alice_hash}\"\nread_only = true\n"
        ),
        0o600,
    )?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let url = server.url.clone();
    let client_id = register_oauth_client(&client, &url).await?;

    for (user, password) in [("bob", "wrong"), ("imported", "")] {
        let (csrf, _) = fetch_sign_in_form(&client, &url, &client_id).await?;
        let response = post_sign_in(&client, &url, &csrf, user, password, false).await?;
        ensure!(response.status().is_success());
        ensure!(response.text().await?.contains("sign-in failed"));
    }

    // Alice is a read-only user and signs in before any writable user has
    // touched the create=true database file. Sign-in/session use must create
    // the file first, then reopen read-only.
    let (alice_access, _) =
        obtain_tokens(&client, &url, &client_id, "alice", "alices-password", false).await?;
    // A store lookup failure must allow this same access token to work once
    // the store recovers, without challenging the client to sign in again.
    let store_connection = Connection::open(&store)?;
    store_connection.execute("ALTER TABLE sessions RENAME TO unavailable_sessions", [])?;
    let unavailable = bearer_mcp_post(&client, &url, &alice_access, &common::initialize_request())
        .send()
        .await?;
    ensure!(unavailable.status() == reqwest::StatusCode::INTERNAL_SERVER_ERROR);
    ensure!(!unavailable.headers().contains_key("www-authenticate"));
    store_connection.execute("ALTER TABLE unavailable_sessions RENAME TO sessions", [])?;
    drop(store_connection);
    let alice_session = bearer_mcp_open(&client, &url, &alice_access).await?;
    let probe = bearer_mcp_sql(&client, &url, &alice_access, &alice_session, 9, "SELECT 1").await?;
    ensure!(
        common::tool_text(&probe).contains("[[1]]"),
        "read-only first sign-in could not open created database: {probe}"
    );

    // Bob (read-write) signs in, connects, and writes.
    let (bob_access, bob_refresh) =
        obtain_tokens(&client, &url, &client_id, "bob", "bobs-password", false).await?;
    let ping = bearer_mcp_post(
        &client,
        &url,
        &bob_access,
        &json!({"jsonrpc":"2.0","id":7,"method":"ping"}),
    )
    .send()
    .await?;
    ensure!(common::response_payload(ping, 7).await?["result"].is_object());
    let bob_session = bearer_mcp_open(&client, &url, &bob_access).await?;
    let written = bearer_mcp_sql(
        &client,
        &url,
        &bob_access,
        &bob_session,
        10,
        "CREATE TABLE flow(i); INSERT INTO flow VALUES(42); CREATE TEMP TABLE local_copy AS SELECT * FROM flow",
    )
    .await?;
    ensure!(
        !common::tool_is_error(&written),
        "bob write failed: {written}"
    );

    // Bob may opt into read-only access for one grant even though his
    // other grant can write. Alice's account always requires it.
    let (reader_access, _) =
        obtain_tokens(&client, &url, &client_id, "bob", "bobs-password", true).await?;
    let reader_session = bearer_mcp_open(&client, &url, &reader_access).await?;
    for (access, session) in [
        (&alice_access, &alice_session),
        (&reader_access, &reader_session),
    ] {
        let seen = bearer_mcp_sql(&client, &url, access, session, 20, "SELECT i FROM flow").await?;
        ensure!(common::tool_text(&seen).contains("[[42]]"), "read: {seen}");
        let denied = bearer_mcp_sql(
            &client,
            &url,
            access,
            session,
            21,
            "INSERT INTO flow VALUES(1)",
        )
        .await?;
        ensure!(
            common::tool_is_error(&denied) && common::tool_text(&denied).contains("readonly"),
            "read-only write not refused: {denied}"
        );
    }

    // A second OAuth sign-in by the same person is a distinct owner.
    for access in [&alice_access, &reader_access] {
        let result = bearer_mcp_sql(
            &client,
            &url,
            access,
            &bob_session,
            22,
            "INSERT INTO flow VALUES(99)",
        )
        .await?;
        ensure!(
            common::tool_is_error(&result) && common::tool_text(&result).contains("no longer open"),
            "{result}"
        );
    }

    // Wait for the server to accept the headers, then rotate before
    // sending the SQL. The old token must not authorize the delayed body.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{Duration, timeout};
    let addr = url.strip_prefix("http://").context("loopback HTTP URL")?;
    let mut delayed = tokio::net::TcpStream::connect(addr).await?;
    let sql_body = json!({
        "jsonrpc":"2.0", "id":29, "method":"tools/call",
        "params":{"name":"sql_exec","arguments":{"sql":"INSERT INTO flow VALUES(99)","connection_id":bob_session}}
    })
    .to_string();
    let headers = format!(
        "POST / HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bob_access}\r\n\
         Content-Type: application/json\r\n\
         Accept: application/json, text/event-stream\r\nExpect: 100-continue\r\n\
         Connection: close\r\nContent-Length: {}\r\n\r\n",
        sql_body.len()
    );
    delayed.write_all(headers.as_bytes()).await?;
    let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
    let mut received = vec![0; interim.len()];
    timeout(Duration::from_secs(5), delayed.read_exact(&mut received)).await??;
    ensure!(received == interim, "expected HTTP 100 Continue");

    // Refresh rotation: new pair works, old pair is fully dead, and the
    // rotated access token continues Bob's existing SQL connection.
    let response = client
        .post(format!("{url}/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &bob_refresh),
            ("client_id", &client_id),
        ])
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "refresh: {}",
        response.status()
    );
    let body: Value = response.json().await?;
    let new_access = body["access_token"]
        .as_str()
        .context("access_token")?
        .to_string();
    let new_refresh = body["refresh_token"].as_str().context("refresh_token")?;

    delayed.write_all(sql_body.as_bytes()).await?;
    let mut response = String::new();
    timeout(
        Duration::from_secs(5),
        delayed.read_to_string(&mut response),
    )
    .await??;
    ensure!(
        response.starts_with("HTTP/1.1 401 "),
        "delayed SQL was not rejected"
    );

    let stale = bearer_mcp_post(
        &client,
        &url,
        &bob_access,
        &common::tool_request(
            30,
            "sql_exec",
            json!({"sql":"SELECT 1","connection_id":bob_session}),
        ),
    )
    .send()
    .await?;
    ensure!(
        stale.status() == reqwest::StatusCode::UNAUTHORIZED,
        "rotated-out access token still works: {}",
        stale.status()
    );
    ensure!(new_refresh != bob_refresh, "refresh token must rotate");

    let resumed = bearer_mcp_sql(
        &client,
        &url,
        &new_access,
        &bob_session,
        31,
        "SELECT i FROM local_copy INTERSECT SELECT i FROM flow",
    )
    .await?;
    ensure!(
        common::tool_text(&resumed).contains("[[42]]"),
        "rotated token lost its SQL connection: {resumed}"
    );

    // Replaying the superseded refresh token is treated as theft, not as a
    // clumsy retry: the whole session goes, including the live pair that
    // rotation had just issued.
    let replay = client
        .post(format!("{url}/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", &bob_refresh),
        ])
        .send()
        .await?;
    ensure!(replay.status() == reqwest::StatusCode::BAD_REQUEST);
    let replay: Value = replay.json().await?;
    ensure!(replay["error"] == json!("invalid_grant"), "{replay}");

    let revoked = bearer_mcp_post(
        &client,
        &url,
        &new_access,
        &common::tool_request(
            32,
            "sql_exec",
            json!({"sql":"SELECT 1","connection_id":bob_session}),
        ),
    )
    .send()
    .await?;
    ensure!(
        revoked.status() == reqwest::StatusCode::UNAUTHORIZED,
        "refresh-token reuse did not revoke the live access token: {}",
        revoked.status()
    );
    let revoked_refresh = client
        .post(format!("{url}/token"))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", new_refresh),
        ])
        .send()
        .await?;
    ensure!(
        revoked_refresh.status() == reqwest::StatusCode::BAD_REQUEST,
        "refresh-token reuse did not revoke the rotated refresh token: {}",
        revoked_refresh.status()
    );

    server.stop().await?;

    // At rest: the store (and its WAL) must contain none of the live secrets.
    let mut bytes = fs::read(&store)?;
    for sidecar in ["-wal", "-shm"] {
        let path = store.with_file_name(format!(
            "{}{sidecar}",
            store.file_name().unwrap().to_string_lossy()
        ));
        if path.exists() {
            bytes.extend(fs::read(&path)?);
        }
    }
    // The refresh token's family half gets its own entry: it is a literal
    // component of every token in the chain, so leaving it readable would let
    // anyone with a store dump assemble `<family>.<anything>` and trip the
    // replay branch to revoke a session at will.
    let family = bob_refresh
        .split_once('.')
        .map(|(family, _)| family)
        .context("refresh token carries no family")?;
    for (label, secret) in [
        ("bob's password", "bobs-password".as_bytes()),
        ("alice's password", "alices-password".as_bytes()),
        ("bob's original access token", bob_access.as_bytes()),
        ("bob's original refresh token", bob_refresh.as_bytes()),
        ("the rotated access token", new_access.as_bytes()),
        ("the rotated refresh token", new_refresh.as_bytes()),
        ("the refresh token family", family.as_bytes()),
    ] {
        ensure!(
            !bytes.windows(secret.len()).any(|window| window == secret),
            "{label} appears in plaintext in the oauth store"
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&store)?.permissions().mode() & 0o777;
        ensure!(mode == 0o600, "store must be 0600, is {mode:o}");
    }
    Ok(())
}

/// Runs last: tripping the global limiter blocks sign-ins for a minute.
async fn test_rate_limit(dir: &Path) -> Result<()> {
    let config = dead_pg_config(dir, "oauth-pg-limit.toml", "")?;
    let mut server = HttpServer::start(&config).await?;
    let client = no_redirect_client();
    let client_id = register_oauth_client(&client, &server.url).await?;

    // Hammer one username: the per-user window (5 failures) trips first.
    let mut throttled = None;
    for _ in 0..8 {
        let (csrf, _) = fetch_sign_in_form(&client, &server.url, &client_id).await?;
        let response = post_sign_in(&client, &server.url, &csrf, "alice", "wrong", true).await?;
        if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            throttled = Some(response);
            break;
        }
        ensure!(response.status().is_success(), "{}", response.status());
    }
    let throttled = throttled.context("rate limiter never tripped")?;

    // The throttled page has to carry a live form, or only a fresh authorize
    // round-trip could revive the sign-in. Re-posting it must therefore be
    // throttled again rather than rejected as expired.
    let page = throttled.text().await?;
    ensure!(page.contains("oauth-suite"), "missing client name on retry");
    ensure!(
        page.contains("name=\"read_only\" value=\"1\" checked"),
        "read-only checkbox was reset after throttling"
    );
    let csrf = common::csrf_from_page(&page).context("429 page carries no CSRF token")?;
    // An already throttled request should not need a write to the shared store.
    let db = Connection::open(dir.join("oauth-pg-limit.toml.store.db"))?;
    db.execute_batch("BEGIN IMMEDIATE")?;
    let retry = post_sign_in(&client, &server.url, &csrf, "alice", "wrong", false).await?;
    db.execute_batch("ROLLBACK")?;
    ensure!(
        retry.status() == reqwest::StatusCode::TOO_MANY_REQUESTS,
        "the re-armed form was not accepted back: {}",
        retry.status()
    );

    server.stop().await
}
