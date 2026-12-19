mod config;
mod driver;
mod http;
mod oauth;

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::ToolCallContext;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::*;
use rmcp::service::RequestContext;
use rmcp::transport::{async_rw::AsyncRwTransport, stdio};
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler, ServiceExt, schemars, tool, tool_router,
};
use secrecy::ExposeSecret;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::config::{Credentials, OAuthUsers, Transport};
use crate::driver::{ConnectionPool, Driver, DriverFactory, Limits, SessionAccess};

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SqlExecArgs {
    sql: String,
}

#[derive(Clone, Copy)]
struct ServerLimits {
    max_request_bytes: Option<NonZeroUsize>,
    request_body_timeout: Option<Duration>,
    output: Limits,
}

impl ServerLimits {
    // Both rmcp transports take a byte count even when the cap is disabled.
    fn request_byte_limit(self) -> usize {
        self.max_request_bytes.map_or(usize::MAX, NonZeroUsize::get)
    }
}

#[derive(Clone)]
pub struct SqlServer {
    driver: Arc<dyn Driver>,
    read_only: bool,
    limits: ServerLimits,
    tool_router: ToolRouter<Self>,
    access: SessionAccess,
}

#[derive(Clone)]
pub struct SqlServerFactory {
    driver: Arc<DriverFactory>,
    pool: Arc<ConnectionPool>,
    limits: ServerLimits,
}

impl SqlServerFactory {
    fn new(driver: Arc<DriverFactory>, pool: Arc<ConnectionPool>, limits: ServerLimits) -> Self {
        Self {
            driver,
            pool,
            limits,
        }
    }

    /// Build the MCP session for the request currently being served, as the
    /// principal http.rs authenticated and bound to the task. Fails closed:
    /// no bound identity means no session, never a session with someone
    /// else's credentials.
    fn new_session(
        &self,
        oauth: Option<&oauth::endpoints::OAuthRuntime>,
    ) -> Result<SqlServer, std::io::Error> {
        let (identity, cancel) = http::current_session().ok_or_else(|| {
            std::io::Error::other(
                "no authenticated identity is bound to this request; refusing to create \
                 an MCP session",
            )
        })?;
        let grant = match &identity.principal {
            http::PrincipalKey::ApiKey(_) => None,
            http::PrincipalKey::OAuthSession(id) => {
                let runtime =
                    oauth.ok_or_else(|| std::io::Error::other("missing OAuth runtime"))?;
                Some(runtime.session_grant(id.clone(), identity.read_only))
            }
        };
        Ok(SqlServer::new(
            self.driver.new_http_session(
                Arc::clone(&self.pool),
                identity.principal,
                identity.read_only,
            ),
            identity.read_only,
            self.limits,
            SessionAccess {
                cancel,
                grant,
                ..Default::default()
            },
        ))
    }
}

#[tool_router]
impl SqlServer {
    fn new(
        driver: Arc<dyn Driver>,
        read_only: bool,
        limits: ServerLimits,
        access: SessionAccess,
    ) -> Self {
        Self {
            driver,
            read_only,
            limits,
            tool_router: Self::tool_router(),
            access,
        }
    }

    #[tool(description = "Execute SQL against the configured database.")]
    async fn sql_exec(
        &self,
        Parameters(args): Parameters<SqlExecArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let mut access = self.access.for_request(context.ct);
        access.login = context.extensions.get::<http::RequestLogin>().cloned();
        match self
            .driver
            .exec(&args.sql, self.limits.output, &access)
            .await
        {
            Ok(output) => {
                let json = serde_json::to_string(&output).unwrap_or_else(|e| {
                    format!("{{\"error\":\"failed to serialize result: {e}\"}}")
                });
                Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
            }

            Err(e) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "SQL error: {e}"
            ))])),
        }
    }

    fn tool_description(&self) -> String {
        let mut caps = Vec::new();
        if let Some(bytes) = self.limits.max_request_bytes {
            caps.push(format!(
                "{bytes} bytes per serialized request including JSON overhead"
            ));
        }
        if let Some(timeout) = self.limits.request_body_timeout {
            let seconds = timeout.as_secs();
            let unit = if seconds == 1 { "second" } else { "seconds" };
            caps.push(format!("{seconds} {unit} to upload a request"));
        }
        let output = self.limits.output;
        if output.max_rows != 0 {
            caps.push(format!("{} rows per result set", output.max_rows));
        }
        if output.max_cell_bytes != 0 {
            caps.push(format!("{} bytes per value", output.max_cell_bytes));
        }
        if output.max_response_bytes != 0 {
            caps.push(format!("~{} bytes per response", output.max_response_bytes));
        }
        let mut notes = String::new();
        if !caps.is_empty() {
            notes.push_str(&format!(" Limits: {}.", caps.join(", ")));
        }
        if self.limits.max_request_bytes.is_some() {
            notes.push_str(" Database-specific limits may be lower.");
        }
        if output.max_rows != 0 || output.max_response_bytes != 0 {
            notes.push_str(" Truncated result sets include \"truncated\": true.");
        }
        if output.max_cell_bytes != 0 {
            notes.push_str(" Cut strings end in \u{2026}[truncated; N bytes total].");
        }
        format!(
            "Run SQL against the configured {} database. Multiple statements are allowed. \
             Returns JSON: {{\"result_sets\": [...]}}; each entry is {{columns, rows}} \
             or {{rows_affected, last_insert_id}}. Later statement errors are returned \
             as \"error\" with earlier results.{}{notes}",
            self.driver.name(),
            self.driver.exec_notes(),
        )
    }
}

impl ServerHandler for SqlServer {
    fn get_info(&self) -> ServerConfig {
        let mode = if self.read_only {
            " Read-only mode is enabled."
        } else {
            ""
        };
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::from_build_env())
            .with_instructions(format!(
                "Runs SQL against a {} database via the tool `sql_exec`. \
                 There are no schema tools; use SQL introspection directly, \
                 e.g. {}.{mode}",
                self.driver.name(),
                self.driver.introspection_hint(),
            ))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        self.tool_router
            .call(ToolCallContext::new(self, request, context))
            .await
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        let mut tools = self.tool_router.list_all();
        for tool in &mut tools {
            if tool.name == "sql_exec" {
                tool.description = Some(self.tool_description().into());
            }
        }
        Ok(ListToolsResult {
            tools,
            ..Default::default()
        })
    }
}

/// Connect as one principal to prove the credentials work, and when the
/// principal is read-only, that its account is provably incapable of mutation.
async fn validate_principal(
    factory: &Arc<DriverFactory>,
    label: &str,
    credentials: Option<&Credentials>,
    read_only: bool,
) -> Result<Arc<dyn Driver>> {
    factory
        .with_setup_deadline(async {
            let driver = factory
                .connect_as(credentials, read_only)
                .await
                .with_context(|| format!("validating {label}"))?;
            if read_only {
                if driver.enforces_read_only_at_connection() {
                    eprintln!(
                        "[sql-mcp] {label}: {} enforces read-only at the connection.",
                        driver.name()
                    );
                } else {
                    driver
                        .assert_read_only()
                        .await
                        .with_context(|| format!("refusing read-only {label}"))?;
                    eprintln!("[sql-mcp] {label}: account verified incapable of mutation.");
                }
            }
            Ok(driver)
        })
        .await
}

/// `sql-mcp hash-password`: print an argon2id PHC string for a
/// `[http.oauth.users.<name>].password_hash` entry. Piped stdin is read to
/// EOF (scriptable: `echo -n 'pw' | sql-mcp hash-password`, one trailing
/// newline forgiven); a terminal gets an echo-off prompt with confirmation.
fn hash_password() -> Result<()> {
    use argon2::password_hash::PasswordHasher;
    use std::io::{IsTerminal, Read};

    // Prompts go to stderr: stdout carries only the hash, so
    // `sql-mcp hash-password > hash.txt` stays clean.
    let prompt = |label: &str| -> Result<Zeroizing<String>> {
        use std::io::Write;
        eprint!("{label}");
        std::io::stderr().flush().ok();
        rpassword::read_password()
            .map(Zeroizing::new)
            .context("reading password from terminal")
    };
    let password = if std::io::stdin().is_terminal() {
        let password = prompt("Password: ")?;
        let confirm = prompt("Confirm: ")?;
        if password != confirm {
            anyhow::bail!("passwords do not match");
        }
        password
    } else {
        let mut buffer = Zeroizing::new(String::new());
        std::io::stdin()
            .read_to_string(&mut buffer)
            .context("reading password from stdin")?;
        if buffer.ends_with('\n') {
            buffer.pop();
        }
        if buffer.ends_with('\r') {
            buffer.pop();
        }
        buffer
    };
    if password.is_empty() {
        anyhow::bail!("password is empty");
    }

    let hash = oauth::crypto::WipingArgon2
        .hash_password(password.as_bytes())
        .map_err(|error| anyhow::anyhow!("hashing failed: {error}"))?;
    drop(password);
    println!("{hash}");
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("hash-password") {
        if std::env::args_os().nth(2).is_some() {
            anyhow::bail!(
                "hash-password takes no arguments; enter the password at the prompt or pipe it via stdin"
            );
        }
        return hash_password();
    }

    let config = config::load()?;

    let database = config.database;
    let limits = ServerLimits {
        max_request_bytes: NonZeroUsize::new(database.max_request_bytes),
        request_body_timeout: match &config.transport {
            Transport::Stdio(_) => None,
            Transport::Http(http) => Some(http.request_body_timeout),
        },
        output: Limits {
            max_rows: database.max_rows,
            max_cell_bytes: database.max_cell_bytes,
            max_response_bytes: database.max_response_bytes,
        },
    };
    let factory = Arc::new(DriverFactory::new(database.backend));

    let cap = |n: u64| {
        if n == 0 {
            "off".to_string()
        } else {
            n.to_string()
        }
    };
    eprintln!(
        "[sql-mcp] serving sql_exec for {} over {}{} (caps: {} bytes/request, {} rows/set, {} bytes/value, {} bytes/response).",
        factory.name(),
        match &config.transport {
            Transport::Stdio(_) => "stdio",
            Transport::Http(_) => "http",
        },
        if database.read_only {
            " (read-only)"
        } else {
            ""
        },
        cap(database.max_request_bytes as u64),
        cap(limits.output.max_rows),
        cap(limits.output.max_cell_bytes),
        cap(limits.output.max_response_bytes),
    );

    match config.transport {
        Transport::Stdio(config) => {
            let driver = validate_principal(
                &factory,
                "[stdio]",
                config.credentials.as_ref(),
                config.read_only,
            )
            .await?;
            let driver = factory.stdio_session(driver, config.credentials, config.read_only)?;
            let server = SqlServer::new(driver, config.read_only, limits, SessionAccess::default());
            let (input, output) = stdio();
            let transport = AsyncRwTransport::new_server(input, output)
                .with_max_line_length(limits.request_byte_limit());
            let service = server
                .serve(transport)
                .await
                .context("failed to start MCP server")?;
            service.waiting().await?;
        }
        Transport::Http(mut http) => {
            // Claim the address before changing the running server's grants.
            let listener = tokio::net::TcpListener::bind(http.listen)
                .await
                .with_context(|| format!("failed to bind {}", http.listen))?;

            // For sqlite `:memory:` the keeper both creates the shared database
            // and holds it alive for the process lifetime; it must open before
            // any validation connection tries to join it.
            let keeper = match factory.requires_lifetime_keeper() {
                true => Some(
                    factory
                        .connect_as(None, false)
                        .await
                        .context("opening the shared in-memory database")?,
                ),
                false => None,
            };

            // Validate every distinct startup principal, writable ones first so
            // a `create = true` database file exists before a read-only account
            // tries to open it. OAuth users are validated at sign-in instead:
            // their passwords are not in the config.
            let mut principals: Vec<(&str, Option<&Credentials>, bool)> = Vec::new();
            for key in &http.api_keys {
                let principal = (key.name.as_str(), key.credentials.as_ref(), key.read_only);
                if !principals.iter().any(|(_, creds, ro)| {
                    let same = match (*creds, principal.1) {
                        (None, None) => true,
                        (Some(a), Some(b)) => {
                            a.user == b.user
                                && a.password.expose_secret() == b.password.expose_secret()
                        }
                        _ => false,
                    };
                    same && *ro == principal.2
                }) {
                    principals.push(principal);
                }
            }
            principals.sort_by_key(|(_, _, read_only)| *read_only);
            let validated_startup_principal = !principals.is_empty();

            // Sorting writable-first only helps when a writable api key exists.
            // The config layer also accepts a writable OAuth user as the
            // creator of a `create = true` file, and that principal has no
            // startup validation to hang the creation off, so do it here or the
            // read-only keys below abort on a file that does not exist yet.
            let writable_api_key = http.api_keys.iter().any(|key| !key.read_only);
            let writable_oauth_user = http.oauth.as_ref().is_some_and(|oauth| {
                matches!(&oauth.users, OAuthUsers::Sqlite(users) if users.iter().any(|user| !user.read_only))
            });
            if factory.should_create_sqlite_file() && !writable_api_key && writable_oauth_user {
                factory
                    .connect_as(None, false)
                    .await
                    .context("creating the sqlite database file for a writable OAuth user")?;
            }
            for (name, credentials, read_only) in principals {
                validate_principal(
                    &factory,
                    &format!("[http.api_key.{name}]"),
                    credentials,
                    read_only,
                )
                .await?;
            }

            if factory.sqlite_config().is_some()
                && !validated_startup_principal
                && http.oauth.is_some()
            {
                validate_principal(
                    &factory,
                    "[http.oauth sqlite database]",
                    None,
                    database.read_only,
                )
                .await?;
            }

            // Unlimited is the default because capping sessions logs people out
            // on a schedule, which not every deployment wants. Say so once at
            // startup rather than leaving it an undocumented default.
            if let Some(oauth) = &http.oauth
                && oauth.session_lifetime.is_none()
            {
                eprintln!(
                    "[sql-mcp] oauth: sessions renew indefinitely while a client keeps \
                     refreshing. Set [http.oauth] session_lifetime to bound how long one \
                     sign-in can be kept alive; a stolen refresh token that is never \
                     detected lives as long as the session does."
                );
            }

            // Network OAuth users are the one class of principal with no startup
            // validation (their passwords arrive at sign-in), so a network
            // oauth-only server must start even with the database down. SQLite has
            // no database credentials, so its file path/create intent is checked
            // above even when OAuth is the only HTTP auth mode.
            let pool = ConnectionPool::new(http.max_sessions, http.eviction_grace);
            let oauth = match http.oauth.take() {
                Some(config) => Some(Arc::new(oauth::endpoints::OAuthRuntime::new(
                    config,
                    Arc::clone(&factory),
                    Arc::clone(&pool),
                    database.read_only,
                )?)),
                None => None,
            };

            let servers = SqlServerFactory::new(factory, pool, limits);
            let _keeper = keeper;
            http::serve(listener, servers, *http, oauth).await?
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::QueryOutput;
    use std::sync::Mutex as StdMutex;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::sync::{Mutex, Notify};

    struct BlockingDriver {
        lock: Mutex<()>,
        first_entered: Notify,
        release_first: Notify,
        cancelled: Notify,
        executed: StdMutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl Driver for BlockingDriver {
        fn name(&self) -> &'static str {
            "mock"
        }

        fn introspection_hint(&self) -> &'static str {
            "SELECT 1"
        }

        fn exec_notes(&self) -> &'static str {
            ""
        }

        async fn assert_read_only(&self) -> Result<()> {
            Ok(())
        }

        async fn exec(
            &self,
            sql: &str,
            _limits: Limits,
            access: &SessionAccess,
        ) -> Result<QueryOutput> {
            let _guard = tokio::select! {
                biased;
                error = access.cancelled() => {
                    self.cancelled.notify_one();
                    return Err(error);
                },
                guard = self.lock.lock() => guard,
            };
            self.executed.lock().unwrap().push(sql.to_owned());
            if sql == "FIRST" {
                self.first_entered.notify_one();
                self.release_first.notified().await;
            }
            Ok(QueryOutput {
                result_sets: Vec::new(),
                error: None,
            })
        }
    }

    #[tokio::test]
    async fn mcp_cancelled_notification_stops_queued_sql_exec() -> Result<()> {
        let driver = Arc::new(BlockingDriver {
            lock: Mutex::new(()),
            first_entered: Notify::new(),
            release_first: Notify::new(),
            cancelled: Notify::new(),
            executed: StdMutex::default(),
        });
        let limits = ServerLimits {
            max_request_bytes: None,
            request_body_timeout: None,
            output: Limits {
                max_rows: 0,
                max_cell_bytes: 0,
                max_response_bytes: 0,
            },
        };
        let server = SqlServer::new(
            Arc::clone(&driver) as Arc<dyn Driver>,
            false,
            limits,
            SessionAccess::default(),
        );
        // The request context must stay out of the tool schema.
        let tools = server.tool_router.list_all();
        let sql_tool = tools.iter().find(|tool| tool.name == "sql_exec").unwrap();
        let props = sql_tool.input_schema["properties"].as_object().unwrap();
        assert_eq!(props.len(), 1);
        assert!(props.contains_key("sql"));

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let (server_read, server_write) = tokio::io::split(server_io);
        let (client_read, mut client_write) = tokio::io::split(client_io);
        let mut client_lines = BufReader::new(client_read).lines();

        let service_task = tokio::spawn(async move {
            let service = server.serve((server_read, server_write)).await?;
            service.waiting().await?;
            Ok::<_, anyhow::Error>(())
        });

        async fn send(
            writer: &mut tokio::io::WriteHalf<tokio::io::DuplexStream>,
            msg: serde_json::Value,
        ) -> std::io::Result<()> {
            let line = format!("{msg}\n");
            writer.write_all(line.as_bytes()).await?;
            writer.flush().await
        }

        send(
            &mut client_write,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "test", "version": "1"}
                }
            }),
        )
        .await?;
        let init_line =
            tokio::time::timeout(std::time::Duration::from_secs(2), client_lines.next_line())
                .await
                .context("waiting for initialize response")??
                .unwrap();
        let init_msg: serde_json::Value = serde_json::from_str(&init_line)?;
        assert_eq!(init_msg["id"], 1);

        send(
            &mut client_write,
            serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        )
        .await?;

        // Call 1 blocks inside the driver while holding the connection lock.
        send(
            &mut client_write,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "sql_exec", "arguments": {"sql": "FIRST"}}
            }),
        )
        .await?;
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            driver.first_entered.notified(),
        )
        .await
        .context("waiting for FIRST to enter driver")?;

        // Call 2 queues behind Call 1, then gets cancelled via MCP notifications/cancelled.
        send(
            &mut client_write,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "sql_exec", "arguments": {"sql": "CANCELLED_WRITE"}}
            }),
        )
        .await?;
        send(
            &mut client_write,
            serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/cancelled",
                "params": {"requestId": 3, "reason": "client aborted"}
            }),
        )
        .await?;

        // rmcp drops replies to cancelled requests. Observe cancellation in
        // the driver while the first call still holds the connection lock.
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            driver.cancelled.notified(),
        )
        .await
        .context("waiting for queued SQL to stop")?;

        // Release Call 1 and verify Call 2 never ran, while a follow-up Call 3 succeeds.
        driver.release_first.notify_one();
        let first_line =
            tokio::time::timeout(std::time::Duration::from_secs(2), client_lines.next_line())
                .await
                .context("waiting for FIRST response")??
                .unwrap();
        let first_msg: serde_json::Value = serde_json::from_str(&first_line)?;
        assert_eq!(first_msg["id"], 2);
        assert_ne!(first_msg["result"]["isError"], true);

        send(
            &mut client_write,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "sql_exec", "arguments": {"sql": "AFTER"}}
            }),
        )
        .await?;
        let after_line =
            tokio::time::timeout(std::time::Duration::from_secs(2), client_lines.next_line())
                .await
                .context("waiting for AFTER response")??
                .unwrap();
        let after_msg: serde_json::Value = serde_json::from_str(&after_line)?;
        assert_eq!(after_msg["id"], 4);
        assert_ne!(after_msg["result"]["isError"], true);

        assert_eq!(*driver.executed.lock().unwrap(), vec!["FIRST", "AFTER"]);

        client_write.shutdown().await?;
        drop(client_write);
        drop(client_lines);
        tokio::time::timeout(std::time::Duration::from_secs(2), service_task)
            .await
            .context("waiting for service task to exit")???;
        Ok(())
    }
}
