//! Shared integration-test harness: drives the compiled sql-mcp binary over
//! stdio JSON-RPC. Used by every suite (`mod common;`), with and without
//! Docker, so keep this file backend-agnostic.
#![allow(dead_code)] // each suite compiles its own copy; not all use every helper

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::time::{sleep, timeout};

pub const MCP_TIMEOUT: Duration = Duration::from_secs(30);

pub struct CertPaths {
    pub ca: PathBuf,
    pub server_cert: PathBuf,
    pub server_key: PathBuf,
    pub wrong_ca: PathBuf,
}

/// Generate a throwaway CA, a server certificate it signs (SANs: localhost
/// and 127.0.0.1, so rustls hostname verification passes against the test
/// container), and an unrelated "wrong CA" for negative verification tests.
pub fn write_test_certs(dir: &Path, server_cn: &str) -> Result<CertPaths> {
    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "sqlmcp-test-ca");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_cert = ca_params.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca_params, ca_key);

    let server_key = KeyPair::generate()?;
    let mut server_params =
        CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])?;
    server_params
        .distinguished_name
        .push(DnType::CommonName, server_cn);
    let server_cert = server_params.signed_by(&server_key, &issuer)?;

    let wrong_ca_key = KeyPair::generate()?;
    let mut wrong_ca_params = CertificateParams::new(Vec::<String>::new())?;
    wrong_ca_params
        .distinguished_name
        .push(DnType::CommonName, "wrong-ca");
    wrong_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    wrong_ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let wrong_ca_cert = wrong_ca_params.self_signed(&wrong_ca_key)?;

    let ca = dir.join("ca.pem");
    let server_cert_path = dir.join("server-cert.pem");
    let server_key_path = dir.join("server-key.pem");
    let wrong_ca = dir.join("wrong-ca.pem");
    fs::write(&ca, ca_cert.pem())?;
    fs::write(&server_cert_path, server_cert.pem())?;
    fs::write(&server_key_path, server_key.serialize_pem())?;
    fs::write(&wrong_ca, wrong_ca_cert.pem())?;
    #[cfg(unix)]
    set_mode(&server_key_path, 0o600)?;

    Ok(CertPaths {
        ca,
        server_cert: server_cert_path,
        server_key: server_key_path,
        wrong_ca,
    })
}

pub fn write_cfg(dir: &Path, name: &str, contents: &str, mode: u32) -> Result<PathBuf> {
    let path = dir.join(name);
    fs::write(&path, contents)?;
    #[cfg(unix)]
    set_mode(&path, mode)?;
    #[cfg(not(unix))]
    let _ = mode;
    Ok(path)
}

#[cfg(unix)]
pub fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(mode);
    fs::set_permissions(path, perms)?;
    Ok(())
}

pub struct McpSession {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Lines<BufReader<ChildStdout>>,
    stderr: Option<ChildStderr>,
    next_id: u64,
    instructions: String,
}

impl McpSession {
    pub async fn start(config: &Path) -> Result<Self> {
        Self::start_with(config, &[], &[]).await
    }

    pub fn spawn(config: &Path, args: &[&str], envs: &[(&str, &str)]) -> Result<Self> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sql-mcp"));
        cmd.arg("-c")
            .arg(config)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_remove("SQL_MCP_MODE");
        for (key, value) in envs {
            cmd.env(key, value);
        }
        let mut child = cmd.spawn().context("spawn sql-mcp")?;
        let stdin = child.stdin.take().context("child stdin")?;
        let stdout = child.stdout.take().context("child stdout")?;
        let stderr = child.stderr.take().context("child stderr")?;
        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout: BufReader::new(stdout).lines(),
            stderr: Some(stderr),
            next_id: 2,
            instructions: String::new(),
        })
    }

    pub async fn start_with(config: &Path, args: &[&str], envs: &[(&str, &str)]) -> Result<Self> {
        let mut session = Self::spawn(config, args, envs)?;
        session.send(initialize_request()).await?;
        let response = session.read_response(MCP_TIMEOUT).await?;
        ensure!(
            response.get("error").is_none(),
            "initialize failed: {response}"
        );
        // The introspection hint lives in the initialize `instructions`, not in
        // the tool description; suites assert it here.
        session.instructions = response["result"]["instructions"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        session
            .send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await?;
        Ok(session)
    }

    pub async fn send(&mut self, value: Value) -> Result<()> {
        let line = serde_json::to_string(&value)?;
        let stdin = self.stdin.as_mut().context("child stdin already closed")?;
        stdin.write_all(line.as_bytes()).await?;
        stdin.write_all(b"\n").await?;
        stdin.flush().await?;
        Ok(())
    }

    pub async fn request(&mut self, request: Value) -> Result<Value> {
        self.send(request).await?;
        self.read_response(MCP_TIMEOUT).await
    }

    pub fn instructions(&self) -> &str {
        &self.instructions
    }

    pub async fn tools_list(&mut self) -> Result<Value> {
        self.request(json!({"jsonrpc":"2.0","id":self.next_id,"method":"tools/list"}))
            .await
    }

    pub async fn tool(&mut self, name: &str, arguments: Value) -> Result<Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.request(tool_request(id, name, arguments)).await
    }

    pub async fn open(&mut self) -> Result<String> {
        connection_id(&self.tool("sql_session", json!({"action":"open"})).await?)
    }

    pub async fn close_connection(&mut self, handle: &str) -> Result<()> {
        let result = self
            .tool(
                "sql_session",
                json!({"action":"close","connection_id":handle}),
            )
            .await?;
        ensure!(tool_payload(&result)? == json!({"closed":true}), "{result}");
        Ok(())
    }

    pub async fn call(&mut self, sql: &str) -> Result<Value> {
        self.tool("sql_exec", json!({"sql":sql})).await
    }

    pub async fn exec(&mut self, handle: &str, sql: &str) -> Result<Value> {
        self.tool("sql_exec", json!({"sql":sql, "connection_id":handle}))
            .await
    }

    pub async fn call_with_rss(
        &mut self,
        handle: &str,
        sql: &str,
        response_timeout: Duration,
    ) -> Result<(Value, u64)> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(json!({
            "jsonrpc":"2.0",
            "id":id,
            "method":"tools/call",
            "params":{"name":"sql_exec","arguments":{"sql":sql, "connection_id":handle}},
        }))
        .await?;

        let pid = self.child.id();
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicU64::new(0));
        let sampler = pid.map(|pid| {
            let stop = Arc::clone(&stop);
            let peak = Arc::clone(&peak);
            tokio::spawn(async move {
                while !stop.load(Ordering::Relaxed) {
                    if let Some(rss) = rss_kb(pid) {
                        peak.fetch_max(rss, Ordering::Relaxed);
                    }
                    sleep(Duration::from_millis(50)).await;
                }
            })
        });

        let response = self.read_response(response_timeout).await;
        stop.store(true, Ordering::Relaxed);
        if let Some(sampler) = sampler {
            let _ = sampler.await;
        }
        response.map(|value| (value, peak.load(Ordering::Relaxed)))
    }

    pub async fn read_response(&mut self, response_timeout: Duration) -> Result<Value> {
        let line = match timeout(response_timeout, self.stdout.next_line()).await {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) => {
                let stderr = self.finish_after_eof().await.unwrap_or_default();
                bail!("EOF before MCP response. stderr:\n{stderr}");
            }
            Ok(Err(err)) => return Err(err).context("read MCP stdout"),
            Err(_) => {
                self.kill().await?;
                bail!("hang: no MCP response within {response_timeout:?}");
            }
        };
        serde_json::from_str(&line).with_context(|| format!("invalid JSON-RPC response: {line}"))
    }

    pub async fn close(mut self) -> Result<String> {
        drop(self.stdin.take());
        let status = timeout(Duration::from_secs(10), self.child.wait())
            .await
            .context("hang: sql-mcp did not exit after stdin EOF")??;
        let mut stderr = String::new();
        if let Some(mut stream) = self.stderr.take() {
            stream.read_to_string(&mut stderr).await?;
        }
        ensure!(
            !stderr.to_lowercase().contains("panic"),
            "panic observed on stderr: {stderr}"
        );
        ensure!(
            status.success(),
            "sql-mcp exited with {status}; stderr:\n{stderr}"
        );
        Ok(stderr)
    }

    pub async fn finish_after_eof(&mut self) -> Result<String> {
        let _ = timeout(Duration::from_secs(5), self.child.wait()).await;
        let mut stderr = String::new();
        if let Some(mut stream) = self.stderr.take() {
            stream.read_to_string(&mut stderr).await?;
        }
        Ok(stderr)
    }

    pub async fn kill(&mut self) -> Result<()> {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
        Ok(())
    }
}

pub struct HttpServer {
    child: Child,
    pub url: String,
    pub startup_log: String,
}

impl HttpServer {
    /// Spawn the binary and parse the ephemeral port from its stderr banner.
    pub async fn start(config: &Path) -> Result<Self> {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sql-mcp"))
            .kill_on_drop(true)
            .arg("-c")
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .env_remove("SQL_MCP_MODE")
            .spawn()
            .context("spawn sql-mcp")?;
        let stderr = child.stderr.take().context("child stderr")?;
        let mut lines = BufReader::new(stderr).lines();

        let mut startup_log = Vec::new();
        let url = loop {
            let line = timeout(MCP_TIMEOUT, lines.next_line())
                .await
                .context("hang: no http banner on stderr")??
                .with_context(|| {
                    format!(
                        "sql-mcp exited before the http banner; stderr:\n{}",
                        startup_log.join("\n")
                    )
                })?;
            startup_log.push(line.clone());
            if let Some(rest) = line.split("http listening on ").nth(1)
                && let Some(url) = rest.split_whitespace().next()
            {
                break url.trim_end_matches(['.', ',']).to_string();
            }
        };

        // Keep draining stderr so the child never blocks on a full pipe.
        tokio::spawn(async move { while let Ok(Some(_)) = lines.next_line().await {} });
        Ok(Self {
            child,
            url,
            startup_log: startup_log.join("\n"),
        })
    }

    pub async fn stop(&mut self) -> Result<()> {
        if let Some(status) = self.child.try_wait()? {
            bail!("sql-mcp exited prematurely: {status}");
        }
        self.child.kill().await?;
        Ok(())
    }
}

/// Extract the JSON-RPC response with the given id from a streamable-HTTP
/// response: either a plain JSON body or an SSE stream whose `data:` events
/// may include priming/keep-alive events before the actual response.
pub async fn response_payload(response: reqwest::Response, id: u64) -> Result<Value> {
    use futures_util::StreamExt;

    ensure!(!response.headers().contains_key("mcp-session-id"));
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();

    if content_type.starts_with("application/json") {
        let value: Value = serde_json::from_slice(&response.bytes().await?)?;
        ensure!(value["id"] == json!(id), "unexpected response id: {value}");
        return Ok(value);
    }
    ensure!(
        content_type.starts_with("text/event-stream"),
        "unexpected content-type {content_type}"
    );

    let mut stream = response.bytes_stream();
    let mut buf = String::new();
    let deadline = tokio::time::Instant::now() + MCP_TIMEOUT;
    loop {
        let chunk = timeout(deadline - tokio::time::Instant::now(), stream.next())
            .await
            .context("hang: SSE stream produced no response")?
            .context("SSE stream ended before the response")??;
        buf.push_str(&String::from_utf8_lossy(&chunk));

        // Scan complete lines only (a trailing partial line stays in `buf`).
        while let Some(newline) = buf.find('\n') {
            let line: String = buf.drain(..=newline).collect();
            let line = line.trim_end();
            if let Some(data) = line.strip_prefix("data: ")
                && let Ok(value) = serde_json::from_str::<Value>(data)
                && value["id"] == json!(id)
            {
                return Ok(value);
            }
        }
    }
}

// ---- OAuth flow helpers (tests/oauth.rs and the docker suites) ----

/// The loopback redirect URI test clients register; nothing listens there,
/// so authorization codes are read from the Location header (see
/// `no_redirect_client`).
pub const REDIRECT_URI: &str = "http://127.0.0.1:49152/callback";
pub const PKCE_VERIFIER: &str = "test-verifier-test-verifier-test-verifier-1";

pub fn pkce_challenge() -> String {
    use base64::Engine;
    use sha2::Digest;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(sha2::Sha256::digest(PKCE_VERIFIER.as_bytes()))
}

/// A client that never follows redirects: the authorization code must be
/// read out of the Location header, not chased to a dead callback port.
pub fn no_redirect_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("build reqwest client")
}

pub async fn register_oauth_client(client: &reqwest::Client, url: &str) -> Result<String> {
    let response = client
        .post(format!("{url}/register"))
        .json(&json!({
            "client_name": "oauth-suite",
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": "none",
        }))
        .send()
        .await?;
    ensure!(
        response.status() == reqwest::StatusCode::CREATED,
        "register: {}",
        response.status()
    );
    let body: Value = response.json().await?;
    body["client_id"]
        .as_str()
        .map(str::to_owned)
        .context("client_id missing from registration response")
}

pub fn sign_in_form_request(
    client: &reqwest::Client,
    url: &str,
    client_id: &str,
) -> reqwest::RequestBuilder {
    client.get(format!("{url}/authorize")).query(&[
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", REDIRECT_URI),
        ("state", "test-state"),
        ("code_challenge", &pkce_challenge()),
        ("code_challenge_method", "S256"),
    ])
}

/// GET /authorize and pull the CSRF token out of the sign-in form.
pub async fn fetch_sign_in_form(
    client: &reqwest::Client,
    url: &str,
    client_id: &str,
) -> Result<(String, String)> {
    let response = sign_in_form_request(client, url, client_id).send().await?;
    ensure!(
        response.status().is_success(),
        "authorize form: {}",
        response.status()
    );
    let page = response.text().await?;
    let csrf = csrf_from_page(&page).context("csrf token missing from sign-in form")?;
    Ok((csrf, page))
}

/// Pull the CSRF token out of a rendered sign-in page.
pub fn csrf_from_page(page: &str) -> Option<String> {
    page.split("name=\"csrf\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .map(str::to_string)
}

pub async fn post_sign_in(
    client: &reqwest::Client,
    url: &str,
    csrf: &str,
    username: &str,
    password: &str,
    read_only: bool,
) -> Result<reqwest::Response> {
    let mut fields = vec![
        ("csrf", csrf.to_string()),
        ("username", username.to_string()),
        ("password", password.to_string()),
    ];
    if read_only {
        fields.push(("read_only", "1".to_string()));
    }
    Ok(client
        .post(format!("{url}/authorize"))
        .form(&fields)
        .send()
        .await?)
}

/// Sign in and exchange the resulting code for tokens - the full front half
/// of the flow - also proving the code is single-use.
pub async fn obtain_tokens(
    client: &reqwest::Client,
    url: &str,
    client_id: &str,
    username: &str,
    password: &str,
    read_only: bool,
) -> Result<(String, String)> {
    let (csrf, _) = fetch_sign_in_form(client, url, client_id).await?;
    let response = post_sign_in(client, url, &csrf, username, password, read_only).await?;
    ensure!(
        response.status() == reqwest::StatusCode::SEE_OTHER,
        "sign-in did not redirect: {} {}",
        response.status(),
        response.text().await.unwrap_or_default()
    );
    let location = response
        .headers()
        .get("location")
        .context("missing Location")?
        .to_str()?
        .to_string();
    ensure!(
        location.starts_with(REDIRECT_URI) && location.contains("state=test-state"),
        "unexpected redirect: {location}"
    );
    let code = location
        .split("code=")
        .nth(1)
        .and_then(|rest| rest.split('&').next())
        .context("code missing from redirect")?;

    let malformed_verifier = client
        .post(format!("{url}/token"))
        .form(&[
            ("grant_type", "authorization_code".to_string()),
            ("code", code.to_string()),
            ("client_id", client_id.to_string()),
            ("redirect_uri", REDIRECT_URI.to_string()),
            ("code_verifier", "short".to_string()),
        ])
        .send()
        .await?;
    ensure!(malformed_verifier.status() == reqwest::StatusCode::BAD_REQUEST);
    let malformed_verifier: Value = malformed_verifier.json().await?;
    ensure!(
        malformed_verifier["error"] == json!("invalid_request"),
        "{malformed_verifier}"
    );

    let exchange = |code: String| {
        client
            .post(format!("{url}/token"))
            .form(&[
                ("grant_type", "authorization_code".to_string()),
                ("code", code),
                ("client_id", client_id.to_string()),
                ("redirect_uri", REDIRECT_URI.to_string()),
                ("code_verifier", PKCE_VERIFIER.to_string()),
            ])
            .send()
    };
    let response = exchange(code.to_string()).await?;
    ensure!(
        response.status().is_success(),
        "token exchange: {} {}",
        response.status(),
        response.text().await.unwrap_or_default()
    );
    let body: Value = response.json().await?;
    ensure!(body["token_type"] == json!("Bearer"), "{body}");
    ensure!(body["expires_in"].is_i64(), "{body}");

    // A spent code must never work again.
    let replay = exchange(code.to_string()).await?;
    ensure!(replay.status() == reqwest::StatusCode::BAD_REQUEST);
    let replay: Value = replay.json().await?;
    ensure!(replay["error"] == json!("invalid_grant"), "{replay}");

    Ok((
        body["access_token"]
            .as_str()
            .context("access_token")?
            .to_string(),
        body["refresh_token"]
            .as_str()
            .context("refresh_token")?
            .to_string(),
    ))
}

pub fn tool_request(id: u64, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc":"2.0", "id":id, "method":"tools/call",
        "params":{"name":name,"arguments":arguments}
    })
}

pub fn invalid_session_args(id: &str) -> Vec<Value> {
    vec![
        json!({}),
        json!({"action":"open","connection_id":null}),
        json!({"action":"open","name":"abc"}),
        json!({"action":"open","connection_id":id}),
        json!({"action":"close","connection_id":id,"sql":"SELECT 1"}),
        json!({"action":"close"}),
        json!({"action":"status","connection_id":null}),
        json!({"action":"status","connection_id":""}),
        json!({"action":"list"}),
        json!({"action":0}),
        json!({"action":{"open":null}}),
        json!({"action":{"status":null},"connection_id":id}),
        json!({"action":{"close":null},"connection_id":id}),
    ]
}

fn connection_id(response: &Value) -> Result<String> {
    let payload = tool_payload(response)?;
    let id = payload["connection_id"]
        .as_str()
        .context("missing connection_id")?;
    ensure!(
        !id.is_empty() && payload == json!({"connection_id":id}),
        "{payload}"
    );
    Ok(id.to_owned())
}

pub fn bearer_mcp_post(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    body: &Value,
) -> reqwest::RequestBuilder {
    client
        .post(url)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(body.to_string())
}

pub async fn bearer_mcp_initialize(client: &reqwest::Client, url: &str, token: &str) -> Result<()> {
    let response = bearer_mcp_post(client, url, token, &initialize_request())
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "initialize: {}",
        response.status()
    );
    let init = response_payload(response, 1).await?;
    ensure!(init["result"]["protocolVersion"] == "2025-06-18", "{init}");
    let initialized = bearer_mcp_post(
        client,
        url,
        token,
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .send()
    .await?;
    ensure!(initialized.status() == reqwest::StatusCode::ACCEPTED);
    Ok(())
}

pub async fn bearer_mcp_tool(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    id: u64,
    name: &str,
    arguments: Value,
) -> Result<Value> {
    let response = bearer_mcp_post(client, url, token, &tool_request(id, name, arguments))
        .send()
        .await?;
    ensure!(
        response.status().is_success(),
        "tools/call: {} {}",
        response.status(),
        response.text().await?
    );
    response_payload(response, id).await
}

async fn open_response(client: &reqwest::Client, url: &str, token: &str) -> Result<Value> {
    bearer_mcp_tool(
        client,
        url,
        token,
        1,
        "sql_session",
        json!({"action":"open"}),
    )
    .await
}

pub async fn bearer_mcp_open(client: &reqwest::Client, url: &str, token: &str) -> Result<String> {
    connection_id(&open_response(client, url, token).await?)
}

/// Cancellation and grant retirement invalidate IDs before asynchronous
/// shutdown releases their slots. Explicit close must still work immediately.
pub async fn open_after_cleanup(
    client: &reqwest::Client,
    url: &str,
    token: &str,
) -> Result<String> {
    timeout(Duration::from_secs(5), async {
        loop {
            let response = open_response(client, url, token).await?;
            if tool_is_error(&response)
                && tool_text(&response).contains("connection slots are in use")
            {
                sleep(Duration::from_millis(10)).await;
                continue;
            }
            return connection_id(&response);
        }
    })
    .await
    .context("waiting for the previous connection to release its slot")?
}

pub async fn bearer_mcp_sql(
    client: &reqwest::Client,
    url: &str,
    token: &str,
    handle: &str,
    id: u64,
    sql: &str,
) -> Result<Value> {
    bearer_mcp_tool(
        client,
        url,
        token,
        id,
        "sql_exec",
        json!({"sql":sql,"connection_id":handle}),
    )
    .await
}

pub fn rss_kb(pid: u32) -> Option<u64> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix("VmRSS:").and_then(|value| {
            value
                .split_whitespace()
                .next()
                .and_then(|number| number.parse().ok())
        })
    })
}

pub async fn run_startup(args: &[&str], envs: &[(&str, &str)]) -> Result<(i32, String, String)> {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sql-mcp"));
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("SQL_MCP_MODE");
    for (key, value) in envs {
        cmd.env(key, value);
    }
    let output = timeout(Duration::from_secs(20), cmd.output())
        .await
        .context("hang: sql-mcp startup did not exit")??;
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    ensure!(
        !stderr.to_lowercase().contains("panic"),
        "panic observed on stderr: {stderr}"
    );
    Ok((output.status.code().unwrap_or(-1), stdout, stderr))
}

pub fn initialize_request() -> Value {
    json!({
        "jsonrpc":"2.0",
        "id":1,
        "method":"initialize",
        "params":{
            "protocolVersion":"2025-06-18",
            "capabilities":{},
            "clientInfo":{"name":"rust-live-test","version":"0"},
        },
    })
}

/// Pad a valid call to an exact JSON byte count, excluding any line ending.
pub fn sized_sql_call(id: u64, bytes: usize) -> Value {
    let mut call = json!({
        "jsonrpc":"2.0", "id":id, "method":"tools/call",
        "params":{"name":"sql_exec","arguments":{"sql":"SELECT 42"}}
    });
    let padding = bytes - call.to_string().len();
    call["params"]["arguments"]["sql"] = json!(format!("SELECT 42{}", " ".repeat(padding)));
    call
}

pub fn tool_text(response: &Value) -> String {
    response
        .pointer("/result/content")
        .and_then(Value::as_array)
        .map(|content| {
            content
                .iter()
                .filter_map(|item| item.get("text").and_then(Value::as_str))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_else(|| response.to_string())
}

pub fn tool_is_error(response: &Value) -> bool {
    response
        .pointer("/result/isError")
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

pub fn tool_payload(response: &Value) -> Result<Value> {
    ensure!(
        !tool_is_error(response),
        "tool returned error: {}",
        tool_text(response)
    );
    serde_json::from_str(&tool_text(response)).context("parse tool JSON text")
}

pub fn first_rows(payload: &Value) -> &Vec<Value> {
    payload["result_sets"][0]["rows"]
        .as_array()
        .expect("rows array")
}

/// Every backend suite asserts the same three things about a fresh session: the
/// tool description mentions the backend and the configured caps, the initialize
/// `instructions` carry the introspection pointer, and the stderr banner names
/// the backend. Only the needles differ per backend.
pub async fn assert_description_and_banner(
    config: &Path,
    backend: &str,
    description_needles: &[&str],
    instruction_needles: &[&str],
) -> Result<()> {
    let mut mcp = McpSession::start(config).await?;
    let response = mcp.tools_list().await?;
    let instructions = mcp.instructions().to_string();
    let stderr = mcp.close().await?;
    let description = response["result"]["tools"][0]["description"]
        .as_str()
        .context("tool description")?;
    for needle in description_needles {
        ensure!(
            description.contains(needle),
            "description missing {needle:?}: {description}"
        );
    }
    // The introspection pointer moved from the tool description into the
    // initialize instructions; assert it where it now lives.
    for needle in instruction_needles {
        ensure!(
            instructions.contains(needle),
            "instructions missing {needle:?}: {instructions}"
        );
    }
    ensure!(
        stderr.contains(&format!("serving sql_exec for {backend}")),
        "{stderr}"
    );
    Ok(())
}

pub async fn startup_with_config(
    config: &Path,
    extra_args: &[&str],
    envs: &[(&str, &str)],
) -> Result<(i32, String, String)> {
    let config_arg = config
        .to_str()
        .with_context(|| format!("non-UTF-8 config path: {}", config.display()))?;
    let mut args = vec!["-c", config_arg];
    args.extend_from_slice(extra_args);
    run_startup(&args, envs).await
}

pub fn ensure_refused(output: (i32, String, String), needles: &[&str]) -> Result<()> {
    let (code, stdout, stderr) = output;
    let combined = stdout + &stderr;
    ensure!(
        code != 0,
        "expected refusal, got exit 0 and output:\n{combined}"
    );
    for needle in needles {
        ensure!(
            combined.contains(needle),
            "refusal output missing {needle:?}:\n{combined}"
        );
    }
    Ok(())
}

pub fn ensure_eq_json(actual: &Value, expected: &Value, label: &str) -> Result<()> {
    ensure!(
        actual == expected,
        "{label} mismatch:\nactual: {actual}\nexpected: {expected}"
    );
    Ok(())
}

pub fn assert_tool_schemas(response: &Value, enabled: bool) -> Result<()> {
    let tools = response["result"]["tools"]
        .as_array()
        .context("tools/list")?;
    ensure!(tools.len() == if enabled { 2 } else { 1 }, "{response}");
    let exec = &tools[0];
    ensure!(exec["name"] == "sql_exec");
    let schema = &exec["inputSchema"];
    ensure!(
        schema["required"] == json!(["sql"]) && schema["additionalProperties"] == false,
        "{schema}"
    );
    let props = schema["properties"].as_object().context("properties")?;
    ensure!(props["sql"]["type"] == "string");
    if enabled {
        ensure!(
            props.len() == 2 && props["connection_id"]["type"] == json!(["string", "null"]),
            "{schema}"
        );
        let session = &tools[1];
        ensure!(session["name"] == "sql_session");
        let schema = &session["inputSchema"];
        ensure!(
            schema["required"] == json!(["action"]) && schema["additionalProperties"] == false,
            "{schema}"
        );
        let props = &schema["properties"];
        ensure!(
            props["action"]["enum"] == json!(["open", "status", "close"]),
            "{schema}"
        );
        let id = &props["connection_id"];
        ensure!(
            id["type"] == "string" && id.get("default").is_none(),
            "{schema}"
        );
    } else {
        ensure!(
            props.len() == 1 && !exec.to_string().contains("connection_id"),
            "{exec}"
        );
        ensure!(!exec.to_string().contains("sql_session"));
    }
    Ok(())
}
