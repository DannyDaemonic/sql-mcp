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
use crate::driver::{
    ConnectionPool, Driver, DriverFactory, Identity, Limits, PrincipalKey, SessionAccess,
    SessionDriver,
};

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SqlExecArgs {
    sql: String,
    connection_id: Option<String>,
}

// Require a JSON string. Serde's default enum representation also accepts
// objects such as {"close": null}, which must never retire a connection.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(field_identifier, rename_all = "lowercase")]
#[schemars(inline)]
enum SessionAction {
    Open,
    Status,
    Close,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SqlSessionArgs {
    action: SessionAction,
    /// Required for status and close. Omit for open.
    #[serde(
        default,
        deserialize_with = "present_id",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(with = "String")]
    connection_id: Option<String>,
}

// Only sql_exec accepts an explicit null. For session actions, distinguish
// omission from an ID that was supplied with the wrong type.
fn present_id<'de, D: serde::Deserializer<'de>>(value: D) -> Result<Option<String>, D::Error> {
    String::deserialize(value).map(Some)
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
    driver: Arc<SessionDriver>,
    limits: ServerLimits,
    tool_router: ToolRouter<Self>,
    access: SessionAccess,
}

#[derive(Clone)]
pub struct SqlServerFactory {
    driver: Arc<DriverFactory>,
    pool: Arc<ConnectionPool>,
    limits: ServerLimits,
    allow_persistent_connections: bool,
}

impl SqlServerFactory {
    fn server(
        &self,
        owner: Identity,
        credentials: Option<Arc<Credentials>>,
        access: SessionAccess,
    ) -> SqlServer {
        let mut server = SqlServer {
            driver: Arc::new(SessionDriver {
                factory: self.driver.clone(),
                pool: self.pool.clone(),
                owner,
                credentials,
            }),
            limits: self.limits,
            tool_router: SqlServer::tool_router(),
            access,
        };
        let description = server.tool_description(self.allow_persistent_connections);
        let tool = &mut server
            .tool_router
            .map
            .get_mut("sql_exec")
            .expect("sql_exec route")
            .attr;
        tool.description = Some(description.into());
        if !self.allow_persistent_connections {
            Arc::make_mut(&mut tool.input_schema)["properties"]
                .as_object_mut()
                .unwrap()
                .remove("connection_id");
            server.tool_router.remove_route("sql_session");
        }
        server
    }
}

#[tool_router]
impl SqlServer {
    #[tool(description = "Execute SQL against the configured database.")]
    async fn sql_exec(
        &self,
        Parameters(args): Parameters<SqlExecArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let access = self.access.for_request(context.ct);
        match self
            .driver
            .exec(
                args.sql,
                args.connection_id.as_deref(),
                self.limits.output,
                access,
            )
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

    #[tool(
        description = "Open a persistent SQL connection for use across sql_exec calls, check its status (idle or busy), or close it. Open takes no ID and returns a connection_id. Pass that exact ID for status or close. Commit or roll back explicitly before closing."
    )]
    async fn sql_session(
        &self,
        Parameters(args): Parameters<SqlSessionArgs>,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, McpError> {
        let access = self.access.for_request(context.ct);
        if !matches!(args.action, SessionAction::Open)
            && let Some(login) = &access.login
        {
            login.discard();
        }
        let result = match (args.action, args.connection_id.as_deref()) {
            (SessionAction::Open, None) => self
                .driver
                .open(&access)
                .await
                .map(|id| serde_json::json!({"connection_id": id})),
            (SessionAction::Open, Some(_)) => Err(anyhow::anyhow!("open takes no connection_id")),
            (_, None | Some("")) => Err(anyhow::anyhow!(
                "status and close require a nonempty connection_id"
            )),
            (SessionAction::Status, Some(id)) => self
                .driver
                .status(id, &access)
                .await
                .map(|status| serde_json::json!({"status": status})),
            (SessionAction::Close, Some(id)) => self
                .driver
                .close(id, &access)
                .await
                .map(|()| serde_json::json!({"closed": true})),
        };
        Ok(match result {
            Ok(value) => CallToolResult::success(vec![ContentBlock::text(value.to_string())]),
            Err(error) => CallToolResult::error(vec![ContentBlock::text(error.to_string())]),
        })
    }

    fn tool_description(&self, persistent: bool) -> String {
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
        if persistent {
            notes.push_str(" Omit connection_id or pass null for a fresh connection. For transactions, temporary tables or settings across calls, open a connection with sql_session and pass its connection_id unchanged to every call.");
        } else {
            notes.push_str(" Each call uses a fresh connection.");
        }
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
            self.driver.factory.name(),
            self.driver.factory.exec_notes(),
        )
    }
}

impl ServerHandler for SqlServer {
    fn get_info(&self) -> ServerConfig {
        let mode = if self.driver.owner.read_only {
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
                self.driver.factory.name(),
                self.driver.factory.introspection_hint(),
            ))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        if request.name == "sql_exec"
            && !self.tool_router.has_route("sql_session")
            && request
                .arguments
                .as_ref()
                .is_some_and(|args| args.contains_key("connection_id"))
        {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "connection_id is disabled for this server",
            )])
            .into());
        }
        self.tool_router
            .call(ToolCallContext::new(self, request, context))
            .await
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.tool_router.get(name).cloned()
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        Ok(ListToolsResult {
            tools: self.tool_router.list_all(),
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
    let pool = ConnectionPool::new(
        database.max_sessions,
        config::secs_or_none(database.eviction_grace),
        config::secs_or_none(database.session_idle_timeout),
    );
    if database.allow_persistent_connections {
        tokio::spawn(pool.clone().expire_idle());
    }
    let servers = SqlServerFactory {
        driver: factory.clone(),
        pool: pool.clone(),
        limits,
        allow_persistent_connections: database.allow_persistent_connections,
    };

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
            // Keep the shared in-memory database alive between fresh calls.
            let _keeper = factory.requires_lifetime_keeper().then_some(driver);
            let server = servers.server(
                Identity {
                    principal: PrincipalKey::Stdio,
                    read_only: config.read_only,
                },
                config.credentials.map(Arc::new),
                SessionAccess::default(),
            );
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
            let oauth = match http.oauth.take() {
                Some(config) => Some(Arc::new(oauth::endpoints::OAuthRuntime::new(
                    config,
                    Arc::clone(&factory),
                    Arc::clone(&pool),
                    database.read_only,
                )?)),
                None => None,
            };

            let _keeper = keeper;
            http::serve(listener, servers, *http, oauth).await?
        }
    }
    Ok(())
}
