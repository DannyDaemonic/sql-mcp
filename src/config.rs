use std::fs;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::oauth::crypto::SqliteVerifier;
use anyhow::{Context, Result, bail};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::sync::Arc;

use crate::oauth::url::{authority_host, is_header_value_safe, is_loopback_host, root_origin};

/// Treat a `0` seconds setting as "disabled" (`None`), otherwise a `Duration`.
pub(crate) fn secs_or_none(secs: u64) -> Option<Duration> {
    (secs != 0).then(|| Duration::from_secs(secs))
}

// ---------------------------------------------------------------------------
// Resolved configuration: what the rest of the program consumes. Produced from
// the serde input structs below by `resolve()`, with every cross-field rule
// already checked and the read-only floor already OR-ed into each principal.
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct Config {
    pub database: DatabaseConfig,
    pub transport: Transport,
}

/// Exactly one transport per process: a config with neither section, or with
/// both, is a startup error.
#[derive(Debug)]
pub enum Transport {
    Stdio(StdioConfig),
    /// Boxed: `HttpConfig` is several times the size of `StdioConfig`, and
    /// every `Transport` would otherwise carry the larger footprint.
    Http(Box<HttpConfig>),
}

#[derive(Debug, Clone, Deserialize)]
pub struct DatabaseConfig {
    #[serde(flatten)]
    pub backend: BackendConfig,

    /// The read-only floor: per-principal read_only flags OR on top of this,
    /// never below it.
    #[serde(default)]
    pub read_only: bool,

    #[serde(default = "default_allow_persistent_connections")]
    pub allow_persistent_connections: bool,
    #[serde(default = "default_max_sessions")]
    pub max_sessions: usize,
    #[serde(default = "default_session_idle_timeout")]
    pub session_idle_timeout: u64,
    #[serde(default = "default_eviction_grace")]
    pub eviction_grace: u64,

    #[serde(default = "default_max_request_bytes")]
    pub max_request_bytes: usize,

    #[serde(default = "default_max_rows")]
    pub max_rows: u64,

    #[serde(default = "default_max_cell_bytes")]
    pub max_cell_bytes: u64,

    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: u64,
}

/// A database account. Lives in the auth sections ([stdio], [http.api_key.*]),
/// never in [database]: [database] describes the server, principals bring
/// their own credentials.
#[derive(Deserialize)]
pub struct Credentials {
    pub user: String,
    pub password: SecretString,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("user", &self.user)
            .field("password", &"<redacted>")
            .finish()
    }
}

#[derive(Debug)]
pub struct StdioConfig {
    /// `None` only for sqlite, which has no accounts.
    pub credentials: Option<Credentials>,
    /// Effective (floor already OR-ed in).
    pub read_only: bool,
}

#[derive(Debug)]
pub struct HttpConfig {
    pub listen: SocketAddr,
    pub trusted_proxy_headers: bool,
    /// Lowercased header name carrying api keys. "authorization" means the
    /// standard `Bearer <key>` scheme; any other header carries the raw key.
    pub api_header: String,
    pub api_keys: Vec<ApiKey>,
    pub oauth: Option<OAuthConfig>,
    pub request_body_timeout: Duration,
}

pub struct ApiKey {
    pub name: String,
    pub key: SecretString,
    /// `None` only for sqlite.
    pub credentials: Option<Credentials>,
    /// Effective (floor already OR-ed in).
    pub read_only: bool,
}

impl std::fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiKey")
            .field("name", &self.name)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

pub const MAX_USERNAME_BYTES: usize = 256;
const MAX_OAUTH_TOKEN_TTL_SECS: u64 = i64::MAX as u64 / 2;

#[derive(Debug, Clone)]
pub struct OAuthConfig {
    /// Normalized: no trailing slash. https unless the load-time
    /// `insecure_http_loopback` override accepted a local-development issuer.
    pub issuer: String,
    pub store: PathBuf,
    pub access_token_ttl: Duration,
    pub refresh_token_ttl: Duration,
    /// Hard ceiling on how long one sign-in can be kept alive by refreshing.
    /// `None` means unlimited: refreshing renews indefinitely, so a stolen
    /// refresh token that is never detected never expires either.
    pub session_lifetime: Option<Duration>,
    /// Require RFC 8707 `resource` on authorization and token requests. Off by
    /// default: a mismatched value is always refused, but an absent one is
    /// tolerated so clients predating the requirement keep working.
    pub require_resource: bool,
    /// Live sign-ins, in total and per account. One sign-in is one refresh
    /// chain holding one set of encrypted credentials, so this is blast radius
    /// as much as storage.
    pub max_sign_ins: i64,
    pub max_sign_ins_per_user: i64,
    pub limits: OAuthLimits,
    pub users: OAuthUsers,
}

/// Resolved abuse ceilings. Counts are `usize` because every consumer indexes or
/// compares against a collection length.
#[derive(Debug, Clone)]
pub struct OAuthLimits {
    pub clients: i64,
    pub pending_ttl: Duration,
    pub sign_in_failures: usize,
    pub sign_in_per_peer: usize,
    pub sign_in_global: usize,
    pub register_per_peer: usize,
    pub register_global: usize,
    pub authorize_per_peer: usize,
    pub authorize_global: usize,
    pub token_per_peer: usize,
    pub token_global: usize,
    pub password_hashes: usize,
}

/// Who may sign in, shaped per driver: network databases validate passwords
/// themselves, so the config only whitelists account names; sqlite has no
/// accounts, so the config is the password authority.
#[derive(Debug, Clone)]
pub enum OAuthUsers {
    Network(Vec<String>),
    Sqlite(Vec<SqliteOAuthUser>),
}

#[derive(Debug, Clone)]
pub struct SqliteOAuthUser {
    pub name: String,
    pub verifier: Arc<SqliteVerifier>,
    /// Effective (floor already OR-ed in).
    pub read_only: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "driver", rename_all = "lowercase")]
pub enum BackendConfig {
    Mysql(NetParams),
    Mariadb(NetParams),
    Postgres(NetParams),
    Sqlite(SqliteConfig),
}

impl BackendConfig {
    fn is_sqlite(&self) -> bool {
        matches!(self, BackendConfig::Sqlite(_))
    }

    fn driver_name(&self) -> &'static str {
        match self {
            BackendConfig::Mysql(_) => "mysql",
            BackendConfig::Mariadb(_) => "mariadb",
            BackendConfig::Postgres(_) => "postgres",
            BackendConfig::Sqlite(_) => "sqlite",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SqliteConfig {
    pub path: PathBuf,

    #[serde(default)]
    pub create: bool,
}

impl SqliteConfig {
    pub fn is_memory(&self) -> bool {
        self.path.as_os_str() == ":memory:"
    }
}

/// Where and how to reach the database server; credentials live with each
/// principal, not here.
#[derive(Debug, Clone, Deserialize)]
pub struct NetParams {
    pub host: String,

    #[serde(default)]
    pub port: Option<u16>,

    #[serde(default)]
    pub database: Option<String>,

    #[serde(default)]
    pub tls: bool,

    #[serde(default)]
    pub tls_ca: Option<PathBuf>,

    #[serde(default)]
    pub tls_insecure: bool,

    #[serde(default)]
    pub require_scram: bool,

    #[serde(default)]
    pub require_channel_binding: bool,
}

impl NetParams {
    fn validate(&self) -> Result<()> {
        if self.host.is_empty() || self.host.contains('\0') {
            bail!("database.host must be nonempty and contain no NUL bytes");
        }
        if self.port == Some(0) {
            bail!("database.port must be between 1 and 65535");
        }
        if self.require_channel_binding && (!self.tls || self.tls_insecure) {
            bail!(
                "require_channel_binding needs verified PostgreSQL TLS (tls = true, tls_insecure = false)"
            );
        }
        if !self.tls && self.tls_ca.is_some() {
            bail!("tls_ca is set but tls = false; set tls = true (or remove tls_ca)");
        }
        if !self.tls && self.tls_insecure {
            bail!(
                "tls_insecure = true but tls = false: the connection would be plaintext, \
                 not insecure-TLS; set tls = true (or remove tls_insecure)"
            );
        }
        if self.tls_insecure && self.tls_ca.is_some() {
            bail!(
                "tls_ca and tls_insecure are mutually exclusive: tls_insecure skips the \
                 certificate verification tls_ca would configure; pick one"
            );
        }
        if self.tls {
            rustls::pki_types::ServerName::try_from(self.host.as_str())
                .context("database TLS requires a valid hostname or IP address")?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Serde input structs: the raw TOML shape, before cross-field validation.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct ConfigInput {
    database: DatabaseConfig,

    #[serde(default)]
    stdio: Option<StdioInput>,

    #[serde(default)]
    http: Option<HttpInput>,
}

#[derive(Deserialize)]
struct StdioInput {
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    password: Option<SecretString>,
    #[serde(default)]
    read_only: bool,
}

#[derive(Deserialize)]
struct HttpInput {
    listen: String,
    #[serde(default)]
    trusted_proxy_headers: bool,
    #[serde(default = "default_request_body_timeout")]
    request_body_timeout: u64,
    #[serde(default)]
    api_key: Option<toml::Table>,
    #[serde(default)]
    oauth: Option<OAuthInput>,
}

#[derive(Deserialize)]
struct OAuthInput {
    issuer: String,
    store: PathBuf,
    #[serde(default = "default_access_token_ttl")]
    access_token_ttl: u64,
    #[serde(default = "default_refresh_token_ttl")]
    refresh_token_ttl: u64,
    #[serde(default)]
    session_lifetime: u64,
    #[serde(default)]
    require_resource: bool,
    #[serde(default)]
    max_sign_ins: Option<u32>,
    #[serde(default)]
    max_sign_ins_per_user: Option<u32>,
    #[serde(default)]
    insecure_http_loopback: bool,
    #[serde(default)]
    limits: OAuthLimitsInput,
    users: toml::Value,
}

/// Every abuse ceiling the OAuth endpoints enforce. All optional; the defaults
/// are what ships. `None` here means "unset", so the default lives in one place
/// (`OAuthLimits::from`) rather than being repeated as a serde attribute.
#[derive(Debug, Default, Deserialize)]
struct OAuthLimitsInput {
    #[serde(default)]
    clients: Option<u32>,
    #[serde(default)]
    pending_ttl: Option<u64>,
    #[serde(default)]
    sign_in_failures: Option<u32>,
    #[serde(default)]
    sign_in_per_peer: Option<u32>,
    #[serde(default)]
    sign_in_global: Option<u32>,
    #[serde(default)]
    register_per_peer: Option<u32>,
    #[serde(default)]
    register_global: Option<u32>,
    #[serde(default)]
    authorize_per_peer: Option<u32>,
    #[serde(default)]
    authorize_global: Option<u32>,
    #[serde(default)]
    token_per_peer: Option<u32>,
    #[serde(default)]
    token_global: Option<u32>,
    #[serde(default)]
    password_hashes: Option<u32>,
}

#[derive(Deserialize)]
struct ApiKeyEntryInput {
    key: SecretString,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    password: Option<SecretString>,
    #[serde(default)]
    read_only: bool,
}

#[derive(Deserialize)]
struct OAuthUserInput {
    #[serde(default)]
    password: Option<SecretString>,
    #[serde(default)]
    password_hash: Option<SecretString>,
    #[serde(default)]
    read_only: bool,
}

// ---------------------------------------------------------------------------
// Resolution: input -> validated Config.
// ---------------------------------------------------------------------------

fn resolve(input: ConfigInput, force_read_only: bool) -> Result<Config> {
    let mut database = input.database;
    database.read_only = database.read_only || force_read_only;
    let floor = database.read_only;

    if database.max_sessions == 0 {
        bail!("database.max_sessions must be at least 1");
    }
    if database.allow_persistent_connections
        && database.session_idle_timeout == 0
        && database.eviction_grace == 0
    {
        bail!(
            "database.session_idle_timeout and database.eviction_grace cannot both be 0 \
             when persistent connections are enabled. Idle connections could occupy every slot indefinitely"
        );
    }

    match &mut database.backend {
        BackendConfig::Mysql(net) | BackendConfig::Mariadb(net) | BackendConfig::Postgres(net) => {
            // PostgreSQL also accepts case-sensitive Unix socket directories.
            if !net.host.starts_with('/') {
                net.host.make_ascii_lowercase();
            }
            net.validate()?
        }
        BackendConfig::Sqlite(sqlite) => {
            // SQLite opens a private temporary database for an empty name.
            // Its committed data would disappear with the first fresh call.
            if sqlite.path.as_os_str().is_empty() {
                bail!(
                    "database.path cannot be empty for SQLite. Use a file path, or set \
                     path = \":memory:\" and omit create"
                );
            }
            if sqlite.is_memory() && sqlite.create {
                bail!("create = true is meaningless with path = \":memory:\"; remove it");
            }
            if floor && sqlite.create {
                bail!(
                    "create = true contradicts read-only mode: a read-only connection \
                     cannot create a database; pick one"
                );
            }
            if floor && sqlite.is_memory() {
                bail!(
                    "path = \":memory:\" contradicts read-only mode: this database is created \
                     empty when the process starts and is gone when it stops, so there is never \
                     any pre-existing data for a read-only connection to serve"
                );
            }
        }
    }

    let transport = match (input.stdio, input.http) {
        (None, None) => bail!(
            "config has neither [stdio] nor [http]; a transport section is required: add \
             [stdio] (local agent over stdin/stdout) or [http] (remote agents over \
             streamable HTTP)"
        ),
        (Some(_), Some(_)) => bail!(
            "[stdio] and [http] are both configured. sql-mcp serves one transport per \
             process. Remove one section."
        ),
        (Some(stdio), None) => Transport::Stdio(resolve_stdio(stdio, &database.backend, floor)?),
        (None, Some(http)) => {
            Transport::Http(Box::new(resolve_http(http, &database.backend, floor)?))
        }
    };

    if let BackendConfig::Sqlite(sqlite) = &database.backend {
        validate_sqlite_principals(sqlite, &transport)?;
    }

    Ok(Config {
        database,
        transport,
    })
}

fn resolve_stdio(stdio: StdioInput, backend: &BackendConfig, floor: bool) -> Result<StdioConfig> {
    let credentials = if backend.is_sqlite() {
        // user/password keys are already rejected for sqlite before serde runs.
        None
    } else {
        let Some(user) = stdio.user else {
            bail!(
                "[stdio] is missing `user`: the stdio transport connects with its own \
                 {} account",
                backend.driver_name()
            );
        };
        Some(Credentials {
            user,
            password: stdio.password.unwrap_or_default(),
        })
    };
    Ok(StdioConfig {
        credentials,
        read_only: floor || stdio.read_only,
    })
}

fn resolve_http(http: HttpInput, backend: &BackendConfig, floor: bool) -> Result<HttpConfig> {
    let listen: SocketAddr = http.listen.parse().with_context(|| {
        format!(
            "http.listen {:?} is not an IP:port address (e.g. \"127.0.0.1:8650\")",
            http.listen
        )
    })?;
    if http.request_body_timeout == 0 {
        bail!("http.request_body_timeout must be at least 1 second");
    }
    if http.trusted_proxy_headers && !listen.ip().is_loopback() {
        bail!(
            "http.trusted_proxy_headers = true requires http.listen to be loopback; otherwise \
             clients could spoof X-Forwarded-For/X-Real-IP directly"
        );
    }

    let (api_header, api_keys) = resolve_api_keys(http.api_key, backend, floor)?;
    let oauth = http
        .oauth
        .map(|oauth| resolve_oauth(oauth, backend, floor, &listen))
        .transpose()?;

    if api_keys.is_empty() && oauth.is_none() {
        bail!(
            "[http] has no authentication configured; HTTP always requires auth (stdio is \
             the no-auth local transport): add [http.api_key.<name>] entries (generate keys \
             with: openssl rand -hex 32), [http.oauth], or both"
        );
    }

    Ok(HttpConfig {
        listen,
        trusted_proxy_headers: http.trusted_proxy_headers,
        api_header,
        api_keys,
        oauth,
        request_body_timeout: Duration::from_secs(http.request_body_timeout),
    })
}

fn resolve_api_keys(
    table: Option<toml::Table>,
    backend: &BackendConfig,
    floor: bool,
) -> Result<(String, Vec<ApiKey>)> {
    let mut header = "authorization".to_string();
    let mut api_keys: Vec<ApiKey> = Vec::new();
    let Some(table) = table else {
        return Ok((header, api_keys));
    };

    for (name, value) in table {
        if name == "header" {
            let value = value
                .as_str()
                .context("http.api_key.header must be a string")?;
            header = validate_api_key_header(value)?;
            continue;
        }

        let entry: ApiKeyEntryInput = value
            .try_into()
            .with_context(|| format!("parsing [http.api_key.{name}]"))?;
        if !is_header_value_safe(entry.key.expose_secret()) {
            bail!("[http.api_key.{name}].key must be visible ASCII without whitespace");
        }
        if entry.key.expose_secret().len() < 32 {
            bail!(
                "[http.api_key.{name}].key is shorter than 32 characters; refusing a \
                 guessable credential (generate one: openssl rand -hex 32)"
            );
        }
        if let Some(other) = api_keys
            .iter()
            .find(|existing| existing.key.expose_secret() == entry.key.expose_secret())
        {
            bail!(
                "[http.api_key.{}] and [http.api_key.{name}] share the same key; each \
                 agent should get its own revocable key",
                other.name
            );
        }

        let credentials = if backend.is_sqlite() {
            // user/password keys are already rejected for sqlite before serde runs.
            None
        } else {
            let Some(user) = entry.user else {
                bail!(
                    "[http.api_key.{name}] is missing `user`: each api key connects with \
                     its own {} account",
                    backend.driver_name()
                );
            };
            Some(Credentials {
                user,
                password: entry.password.unwrap_or_default(),
            })
        };

        api_keys.push(ApiKey {
            name,
            key: entry.key,
            credentials,
            read_only: floor || entry.read_only,
        });
    }

    Ok((header, api_keys))
}

fn validate_api_key_header(value: &str) -> Result<String> {
    if http::header::HeaderName::from_bytes(value.as_bytes()).is_err() {
        bail!("http.api_key.header {value:?} is not a valid HTTP header name");
    }
    let header = value.to_ascii_lowercase();
    // `authorization` is deliberately absent: carrying the key as
    // `Authorization: Bearer <key>` is a supported choice.
    const RESERVED: &[&str] = &[
        "accept",
        "connection",
        "content-length",
        "content-type",
        "host",
        "origin",
        // Reserved for MCP protocol and routing metadata.
        "mcp-protocol-version",
        "mcp-session-id",
        "mcp-method",
        "mcp-name",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        // Read for rate-limit peer identity, and rewritten by proxies.
        "x-forwarded-for",
        "x-real-ip",
    ];
    if RESERVED.contains(&header.as_str()) || header.starts_with("mcp-param-") {
        bail!("http.api_key.header {value:?} is reserved for HTTP/MCP protocol handling");
    }
    Ok(header)
}

fn resolve_oauth(
    oauth: OAuthInput,
    backend: &BackendConfig,
    floor: bool,
    listen: &SocketAddr,
) -> Result<OAuthConfig> {
    let issuer = validate_issuer(&oauth.issuer, oauth.insecure_http_loopback, listen)?;
    if oauth.access_token_ttl == 0 {
        bail!("oauth.access_token_ttl must be at least 1 second (access tokens must expire)");
    }
    if oauth.refresh_token_ttl == 0 {
        bail!("oauth.refresh_token_ttl must be at least 1 second (refresh tokens must expire)");
    }
    if oauth.access_token_ttl > MAX_OAUTH_TOKEN_TTL_SECS {
        bail!("oauth.access_token_ttl is too large; max is {MAX_OAUTH_TOKEN_TTL_SECS} seconds");
    }
    if oauth.refresh_token_ttl > MAX_OAUTH_TOKEN_TTL_SECS {
        bail!("oauth.refresh_token_ttl is too large; max is {MAX_OAUTH_TOKEN_TTL_SECS} seconds");
    }
    if oauth.session_lifetime > MAX_OAUTH_TOKEN_TTL_SECS {
        bail!("oauth.session_lifetime is too large; max is {MAX_OAUTH_TOKEN_TTL_SECS} seconds");
    }

    if oauth.session_lifetime > 0 && oauth.session_lifetime < oauth.access_token_ttl {
        bail!(
            "oauth.session_lifetime ({}) is shorter than oauth.access_token_ttl ({}), so every \
             session would die before its first access token expired",
            oauth.session_lifetime,
            oauth.access_token_ttl
        );
    }
    if oauth.refresh_token_ttl < oauth.access_token_ttl {
        bail!(
            "oauth.refresh_token_ttl must be greater than or equal to \
             oauth.access_token_ttl, so an access token cannot outlive its session row"
        );
    }
    validate_oauth_store_path(&oauth.store)?;
    if let BackendConfig::Sqlite(sqlite) = backend
        && !sqlite.is_memory()
    {
        assert_store_is_not_the_database(&oauth.store, &sqlite.path)?;
    }

    let max_sign_ins = oauth.max_sign_ins.unwrap_or(1000);
    let max_sign_ins_per_user = oauth.max_sign_ins_per_user.unwrap_or(10);
    if max_sign_ins == 0 || max_sign_ins_per_user == 0 {
        bail!("oauth.max_sign_ins and oauth.max_sign_ins_per_user must be at least 1");
    }
    if max_sign_ins_per_user > max_sign_ins {
        bail!(
            "oauth.max_sign_ins_per_user ({max_sign_ins_per_user}) exceeds \
             oauth.max_sign_ins ({max_sign_ins}), so it could never be reached"
        );
    }
    let (max_sign_ins, max_sign_ins_per_user) =
        (i64::from(max_sign_ins), i64::from(max_sign_ins_per_user));

    let users = resolve_oauth_users(oauth.users, backend, floor)?;

    Ok(OAuthConfig {
        issuer,
        store: oauth.store,
        access_token_ttl: Duration::from_secs(oauth.access_token_ttl),
        refresh_token_ttl: Duration::from_secs(oauth.refresh_token_ttl),
        session_lifetime: (oauth.session_lifetime > 0)
            .then(|| Duration::from_secs(oauth.session_lifetime)),
        require_resource: oauth.require_resource,
        max_sign_ins,
        max_sign_ins_per_user,
        limits: resolve_oauth_limits(oauth.limits)?,
        users,
    })
}

/// Check literal paths at config load and actual files once both exist, before
/// writing the store. Let the filesystem decide which spellings alias a file.
pub(crate) fn assert_store_is_not_the_database(store: &Path, database: &Path) -> Result<()> {
    if path_has_sqlite_uri_scheme(database) {
        bail!("database.path must be a literal file path when using OAuth, not a SQLite URI");
    }
    let store_files = sqlite_filename_set(store)?;
    let database_files = sqlite_filename_set(database)?;
    if store_files.iter().any(|key| database_files.contains(key)) {
        bail!(
            "http.oauth.store ({}) must be a different file than the sqlite database path ({}) and its journal/WAL/SHM sidecar paths",
            store.display(),
            database.display()
        );
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum PathCollisionKey {
    #[cfg(unix)]
    Existing {
        device: u64,
        inode: u64,
    },
    #[cfg(windows)]
    Existing(file_id::FileId),
    Missing(PathBuf),
}

fn sqlite_filename_set(path: &Path) -> Result<Vec<PathCollisionKey>> {
    let resolved = resolve_path_for_collision(path)?;
    let mut files = vec![path_collision_key(&resolved)?];
    for suffix in ["-journal", "-wal", "-shm"] {
        files.push(path_collision_key(&sqlite_sidecar_path(&resolved, suffix))?);
        // Also account for VFSes that keep the configured filename spelling.
        if path != resolved {
            files.push(path_collision_key(&sqlite_sidecar_path(path, suffix))?);
        }
    }
    Ok(files)
}

fn sqlite_sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(suffix);
    PathBuf::from(path)
}

fn path_has_sqlite_uri_scheme(path: &Path) -> bool {
    path.as_os_str()
        .to_string_lossy()
        .as_bytes()
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"file:"))
}

pub(crate) fn validate_oauth_store_path(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() || path.as_os_str() == ":memory:" {
        bail!("oauth.store must be a file path for the OAuth state database");
    }
    if path_has_sqlite_uri_scheme(path) {
        bail!("oauth.store must be a literal file path, not a SQLite URI");
    }
    Ok(())
}

fn path_collision_key(path: &Path) -> Result<PathCollisionKey> {
    match fs::metadata(path) {
        #[cfg(unix)]
        Ok(metadata) => {
            use std::os::unix::fs::MetadataExt;
            Ok(PathCollisionKey::Existing {
                device: metadata.dev(),
                inode: metadata.ino(),
            })
        }
        #[cfg(windows)]
        Ok(_) => file_id::get_high_res_file_id(path)
            .map(PathCollisionKey::Existing)
            .with_context(|| format!("identifying file {}", path.display())),
        #[cfg(not(any(unix, windows)))]
        Ok(_) => bail!(
            "cannot verify file identity for {} on this platform",
            path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(PathCollisionKey::Missing(resolve_missing_path(path, 0)?))
        }
        Err(error) => {
            Err(error).with_context(|| format!("reading file metadata for {}", path.display()))
        }
    }
}

fn resolve_path_for_collision(path: &Path) -> Result<PathBuf> {
    match path.canonicalize() {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => resolve_missing_path(path, 0),
        Err(error) => Err(error).with_context(|| format!("canonicalizing {}", path.display())),
    }
}

fn resolve_missing_path(path: &Path, symlink_depth: usize) -> Result<PathBuf> {
    let path = std::path::absolute(path)?;
    // A dangling link can point to the file SQLite is about to create.
    if path.is_symlink() {
        if symlink_depth >= 16 {
            bail!(
                "too many symbolic-link hops while comparing sqlite database and oauth.store paths"
            );
        }
        let target =
            fs::read_link(&path).with_context(|| format!("reading symlink {}", path.display()))?;
        return resolve_missing_path(&path.with_file_name(target), symlink_depth + 1);
    }

    // Let the filesystem resolve symlinks and `..` through the nearest
    // existing directory. Only the missing suffix needs lexical handling.
    for parent in path.ancestors().skip(1) {
        let mut resolved = match parent.canonicalize() {
            Ok(dir) => dir,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).with_context(|| format!("canonicalizing {}", parent.display()));
            }
        };
        for component in path.strip_prefix(parent)?.components() {
            if component == Component::ParentDir {
                resolved.pop();
            } else {
                resolved.push(component);
            }
        }
        return Ok(resolved);
    }
    Ok(path)
}

fn validate_oauth_username(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("oauth.users contains an empty name; remove it");
    }
    if name.len() > MAX_USERNAME_BYTES || name.contains(['\0', '\r', '\n']) {
        bail!(
            "oauth.users names must fit the sign-in form ({MAX_USERNAME_BYTES} bytes, no NUL or line breaks)"
        );
    }
    Ok(())
}

fn resolve_oauth_users(
    users: toml::Value,
    backend: &BackendConfig,
    floor: bool,
) -> Result<OAuthUsers> {
    if backend.is_sqlite() {
        let toml::Value::Table(table) = users else {
            bail!(
                "oauth users must be per-user tables for the sqlite driver \
                 ([http.oauth.users.<name>] with password or password_hash): sqlite has \
                 no accounts, so the config is the password authority"
            );
        };
        if table.is_empty() {
            bail!("oauth has no users; add [http.oauth.users.<name>] tables");
        }
        let mut resolved = Vec::new();
        let mut first_hash = None;
        for (name, value) in table {
            validate_oauth_username(&name)?;
            let user: OAuthUserInput = value
                .try_into()
                .with_context(|| format!("parsing [http.oauth.users.{name}]"))?;
            let verifier = match (user.password, user.password_hash) {
                (Some(_), Some(_)) => bail!(
                    "[http.oauth.users.{name}] sets both `password` and `password_hash`; \
                     pick one"
                ),
                (None, None) => bail!(
                    "[http.oauth.users.{name}] must set `password` or `password_hash` \
                     (generate a hash with: sql-mcp hash-password)"
                ),
                (Some(password), None) => {
                    if password.expose_secret().is_empty() {
                        bail!(
                            "[http.oauth.users.{name}].password is empty; use a non-empty password"
                        );
                    }
                    SqliteVerifier::from_password(password.expose_secret())
                }
                (None, Some(hash)) => {
                    let cost = validate_password_hash(hash.expose_secret()).map_err(|reason| {
                        anyhow::anyhow!(
                            "[http.oauth.users.{name}].password_hash is not a valid \
                             argon2id PHC string ({reason}); generate one with: \
                             sql-mcp hash-password"
                        )
                    })?;
                    // Unknown accounts get a dummy verification. To conceal account
                    // membership, every configured hash must cost the same to check.
                    let (first, expected) = first_hash.get_or_insert_with(|| (name.clone(), cost));
                    if cost != *expected {
                        let (m, t, p) = cost;
                        let (em, et, ep) = *expected;
                        bail!(
                            "[http.oauth.users.{name}].password_hash uses argon2 parameters \
                             (m={m}, t={t}, p={p}) that differ from \
                             [http.oauth.users.{first}].password_hash (m={em}, t={et}, p={ep}); \
                             re-hash them all with: sql-mcp hash-password"
                        );
                    }
                    SqliteVerifier::PasswordHash(hash)
                }
            };
            resolved.push(SqliteOAuthUser {
                name,
                verifier: Arc::new(verifier),
                read_only: floor || user.read_only,
            });
        }
        Ok(OAuthUsers::Sqlite(resolved))
    } else {
        let driver = backend.driver_name();
        let toml::Value::Array(names) = users else {
            bail!(
                "oauth users must be a list of allowed account names for the {driver} \
                 driver (users = [\"alice\"]); the database is the password authority, \
                 so per-user tables with passwords are rejected here"
            );
        };
        if names.is_empty() {
            bail!("oauth.users is empty; list the {driver} account names allowed to sign in");
        }
        let mut resolved: Vec<String> = Vec::new();
        for name in names {
            let toml::Value::String(name) = name else {
                bail!("oauth.users entries must be strings (account names)");
            };
            validate_oauth_username(&name)?;
            if resolved.contains(&name) {
                bail!("oauth.users lists {name:?} twice; remove the duplicate");
            }
            resolved.push(name);
        }
        Ok(OAuthUsers::Network(resolved))
    }
}

/// Resolve the limits table, filling in the shipped defaults and refusing values
/// that would disable a protection rather than tune it.
fn resolve_oauth_limits(input: OAuthLimitsInput) -> Result<OAuthLimits> {
    // A zero here reads like "off", but off means unbounded, and every one of
    // these exists to bound something. Refusing is clearer than silently
    // treating 0 as a very small number or as infinity.
    fn count(value: Option<u32>, default: u32, key: &str) -> Result<usize> {
        let value = value.unwrap_or(default);
        if value == 0 {
            bail!(
                "http.oauth.limits.{key} must be at least 1; these are ceilings, so 0 would \
                 mean nothing is allowed rather than that the limit is off"
            );
        }
        Ok(value as usize)
    }

    let pending_ttl = input.pending_ttl.unwrap_or(600);
    if pending_ttl == 0 {
        bail!("http.oauth.limits.pending_ttl must be at least 1 second");
    }

    Ok(OAuthLimits {
        clients: count(input.clients, 100, "clients")? as i64,
        pending_ttl: Duration::from_secs(pending_ttl),
        sign_in_failures: count(input.sign_in_failures, 5, "sign_in_failures")?,
        sign_in_per_peer: count(input.sign_in_per_peer, 20, "sign_in_per_peer")?,
        sign_in_global: count(input.sign_in_global, 240, "sign_in_global")?,
        register_per_peer: count(input.register_per_peer, 20, "register_per_peer")?,
        register_global: count(input.register_global, 240, "register_global")?,
        authorize_per_peer: count(input.authorize_per_peer, 300, "authorize_per_peer")?,
        authorize_global: count(input.authorize_global, 1200, "authorize_global")?,
        token_per_peer: count(input.token_per_peer, 120, "token_per_peer")?,
        token_global: count(input.token_global, 1200, "token_global")?,
        password_hashes: count(input.password_hashes, 4, "password_hashes")?,
    })
}

/// Ceilings on an imported hash's work factors. 256 MiB is roughly thirteen
/// times the shipped `m`, and with the four concurrent verifications the sign-in
/// path allows it bounds argon2's memory at about a gigabyte.
const MAX_ARGON2_M_COST: u32 = 262_144;
const MAX_ARGON2_T_COST: u32 = 16;
const MAX_ARGON2_P_COST: u32 = 16;

/// A full PHC parse at load time, so a corrupted or hand-edited hash fails at
/// startup instead of locking the user out at sign-in.
fn validate_password_hash(hash: &str) -> std::result::Result<(u32, u32, u32), String> {
    let parsed =
        argon2::password_hash::phc::PasswordHash::new(hash).map_err(|error| error.to_string())?;
    if parsed.algorithm.as_str() != "argon2id" {
        return Err("expected argon2id".into());
    }
    // Salt and output are optional in the PHC grammar, so a truncated hash
    // parses cleanly and then fails every sign-in. Reject it here instead.
    if parsed.salt.is_none() {
        return Err("no salt; the hash is truncated".into());
    }
    if parsed.hash.is_none() {
        return Err("no hash output; the hash is truncated".into());
    }
    let params = argon2::Params::try_from(&parsed)
        .map_err(|error| format!("argon2 parameters are unusable: {error}"))?;
    // Argon2's own maxima are astronomical (`m` reaches into terabytes), and a
    // hash imported from somewhere else carries whatever cost that system chose.
    // Every unauthenticated sign-in naming this user pays it, several at once, so
    // an unreviewed hash would otherwise be a remote way to exhaust the machine.
    // The ceilings are far above the shipped cost (m=19456, t=2, p=1) and exist
    // to keep a mistake from becoming a denial of service.
    if params.m_cost() > MAX_ARGON2_M_COST
        || params.t_cost() > MAX_ARGON2_T_COST
        || params.p_cost() > MAX_ARGON2_P_COST
    {
        return Err(format!(
            "argon2 cost is too high for a server that hashes on unauthenticated sign-in \
             (m={}, t={}, p={}; limits are m<={MAX_ARGON2_M_COST}, t<={MAX_ARGON2_T_COST}, \
             p<={MAX_ARGON2_P_COST}); re-hash with `sql-mcp hash-password`",
            params.m_cost(),
            params.t_cost(),
            params.p_cost()
        ));
    }
    // `Params` ignores the version field. An absent one is fine (argon2 assumes
    // the current version, and such a hash does verify), but a version this
    // build cannot produce would fail every sign-in.
    if let Some(version) = parsed.version
        && argon2::Version::try_from(version).is_err()
    {
        return Err(format!(
            "argon2 version {version} is not supported; re-hash with `sql-mcp hash-password`"
        ));
    }
    Ok((params.m_cost(), params.t_cost(), params.p_cost()))
}

/// The issuer is the public base URL OAuth metadata and redirects are built
/// from. It must be https because the sign-in form carries a real database
/// password; `insecure_http_loopback` narrowly re-opens plain http for local
/// development, and only when nothing leaves the machine.
fn validate_issuer(
    issuer: &str,
    insecure_http_loopback: bool,
    listen: &SocketAddr,
) -> Result<String> {
    let origin = root_origin(issuer).context("invalid oauth.issuer")?;
    if let Some(authority) = origin.strip_prefix("http://") {
        if !insecure_http_loopback {
            bail!(
                "oauth.issuer uses plain http; OAuth requires https because the sign-in form \
                 carries a database password. Use an https issuer behind a TLS-terminating \
                 proxy, or for local development only set insecure_http_loopback = true \
                 (requires a loopback listen address and issuer host)"
            );
        }
        let host = authority_host(authority);
        if !is_loopback_host(host) {
            bail!(
                "insecure_http_loopback = true but oauth.issuer host {host:?} is not \
                 loopback; this switch exists only for local development on this machine"
            );
        }
        if !listen.ip().is_loopback() {
            bail!(
                "insecure_http_loopback = true but http.listen {listen} is not a loopback \
                 address; this switch exists only for local development on this machine"
            );
        }
    } else if insecure_http_loopback {
        bail!(
            "insecure_http_loopback = true but oauth.issuer is already https; \
             remove insecure_http_loopback"
        );
    }
    Ok(origin)
}

/// The rules that need every principal in hand: per-principal read-only against
/// `:memory:`, and
/// `create = true` needing at least one account that could ever create the file.
fn validate_sqlite_principals(sqlite: &SqliteConfig, transport: &Transport) -> Result<()> {
    // (principal label, effective read_only) for every configured principal.
    let principals: Vec<(String, bool)> = match transport {
        Transport::Stdio(stdio) => vec![("[stdio]".to_string(), stdio.read_only)],
        Transport::Http(http) => {
            let mut all: Vec<(String, bool)> = http
                .api_keys
                .iter()
                .map(|key| (format!("[http.api_key.{}]", key.name), key.read_only))
                .collect();
            if let Some(oauth) = &http.oauth
                && let OAuthUsers::Sqlite(users) = &oauth.users
            {
                all.extend(
                    users
                        .iter()
                        .map(|user| (format!("[http.oauth.users.{}]", user.name), user.read_only)),
                );
            }
            all
        }
    };

    if sqlite.is_memory()
        && let Some((label, _)) = principals.iter().find(|(_, read_only)| *read_only)
    {
        bail!(
            "{label} sets read_only = true but path = \":memory:\". Per-user read-only access requires a file-backed database."
        );
    }

    if sqlite.create && principals.iter().all(|(_, read_only)| *read_only) {
        bail!(
            "create = true but every configured account is read-only, so nothing could \
             ever create the database file; drop create or make one principal writable"
        );
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Loading and strict key checking.
// ---------------------------------------------------------------------------

fn default_max_request_bytes() -> usize {
    64 * 1024 * 1024
}

fn default_max_rows() -> u64 {
    1000
}

fn default_max_cell_bytes() -> u64 {
    16 * 1024
}

fn default_max_response_bytes() -> u64 {
    256 * 1024
}

fn default_allow_persistent_connections() -> bool {
    true
}

fn default_max_sessions() -> usize {
    16
}

fn default_request_body_timeout() -> u64 {
    120
}

fn default_session_idle_timeout() -> u64 {
    28_800
}

fn default_eviction_grace() -> u64 {
    300
}

fn default_access_token_ttl() -> u64 {
    3600
}

fn default_refresh_token_ttl() -> u64 {
    2_592_000
}

pub fn load() -> Result<Config> {
    let mut path: Option<PathBuf> = std::env::var_os("SQL_MCP_CONFIG").map(PathBuf::from);
    let mut force_read_only = false;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--read-only" | "--ro" => force_read_only = true,
            "-c" | "--config" => {
                let v = args.next().context("--config requires a path argument")?;
                path = Some(PathBuf::from(v));
            }
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            other if other.starts_with("--config=") => {
                path = Some(PathBuf::from(&other["--config=".len()..]));
            }
            other => bail!("unknown argument: {other} (try --help)"),
        }
    }

    if let Ok(mode) = std::env::var("SQL_MCP_MODE") {
        match mode.as_str() {
            "ro" | "read-only" => force_read_only = true,
            other => bail!(
                "SQL_MCP_MODE has unrecognized value {other:?}; valid values are \
                 \"ro\" or \"read-only\" (refusing to guess what you meant)"
            ),
        }
    }

    let path = path.unwrap_or_else(|| PathBuf::from("sql-mcp.toml"));
    check_permissions(&path)?;

    let text = std::fs::read_to_string(&path)
        .map(zeroize::Zeroizing::new)
        .with_context(|| format!("reading config file {}", path.display()))?;
    parse_and_resolve(&text, force_read_only)
        .with_context(|| format!("in config file {}", path.display()))
}

/// Parse, strictly check keys, and resolve a config from TOML text. The entry
/// point tests use; `load()` adds the file, flag, and permission handling.
pub(crate) fn parse_and_resolve(text: &str, force_read_only: bool) -> Result<Config> {
    // The default TOML display includes the whole source line, which may
    // contain a password, API key or hash. Report its location instead.
    let table: toml::Table = toml::from_str(text).map_err(|err: toml::de::Error| {
        let line = err.span().map_or(1, |span| {
            1 + text.as_bytes()[..span.start]
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
        });
        // Even message() can quote an invalid numeric password or API key.
        anyhow::anyhow!("parsing TOML at line {line}: invalid TOML")
    })?;
    reject_unknown_keys(&table)?;
    let input: ConfigInput = toml::Value::Table(table)
        .try_into()
        .context("parsing config")?;
    resolve(input, force_read_only)
}

const ROOT_KEYS: &[&str] = &["database", "stdio", "http"];

const DATABASE_KEYS: &[&str] = &[
    "driver",
    "read_only",
    "allow_persistent_connections",
    "max_sessions",
    "session_idle_timeout",
    "eviction_grace",
    "max_request_bytes",
    "max_rows",
    "max_cell_bytes",
    "max_response_bytes",
];

const NET_PARAM_KEYS: &[&str] = &["host", "port", "database", "tls", "tls_ca", "tls_insecure"];

const SQLITE_KEYS: &[&str] = &["path", "create"];

const STDIO_NET_KEYS: &[&str] = &["user", "password", "read_only"];

const STDIO_SQLITE_KEYS: &[&str] = &["read_only"];

const HTTP_KEYS: &[&str] = &[
    "listen",
    "trusted_proxy_headers",
    "request_body_timeout",
    "api_key",
    "oauth",
];

const API_KEY_NET_KEYS: &[&str] = &["key", "user", "password", "read_only"];

const API_KEY_SQLITE_KEYS: &[&str] = &["key", "read_only"];

const OAUTH_KEYS: &[&str] = &[
    "issuer",
    "store",
    "access_token_ttl",
    "refresh_token_ttl",
    "session_lifetime",
    "require_resource",
    "max_sign_ins",
    "max_sign_ins_per_user",
    "insecure_http_loopback",
    "limits",
    "users",
];

const OAUTH_LIMITS_KEYS: &[&str] = &[
    "clients",
    "pending_ttl",
    "sign_in_failures",
    "sign_in_per_peer",
    "sign_in_global",
    "register_per_peer",
    "register_global",
    "authorize_per_peer",
    "authorize_global",
    "token_per_peer",
    "token_global",
    "password_hashes",
];

const OAUTH_USER_KEYS: &[&str] = &["password", "password_hash", "read_only"];

/// Keys with exactly one home, used to point a misplaced key at its section.
/// Keys legal in several sections (user, password, read_only, key) are absent
/// on purpose: a generic hint would guess, and the moved-key messages cover
/// the cases that matter.
const HINT_SECTIONS: &[(&str, &[&str])] = &[
    ("[database]", DATABASE_KEYS),
    ("[database]", NET_PARAM_KEYS),
    ("[database]", SQLITE_KEYS),
    ("[http]", HTTP_KEYS),
    ("[http.oauth]", OAUTH_KEYS),
];

/// Section-specific messages for keys that used to live there or that a user
/// would plausibly put there; checked before the generic unknown-key error.
const DATABASE_MOVED: &[(&str, &str)] = &[
    (
        "user",
        "`user` moved: [database] now describes only the server; credentials live with \
         each principal, in [stdio] or a [http.api_key.<name>] entry",
    ),
    (
        "password",
        "`password` moved: [database] now describes only the server; credentials live \
         with each principal, in [stdio] or a [http.api_key.<name>] entry",
    ),
];

const HTTP_MOVED: &[(&str, &str)] = &[
    (
        "token",
        "`token` was removed: bearer tokens are now named api keys, each connecting with \
         its own database account; create a [http.api_key.<name>] table with key = \"...\"",
    ),
    (
        "tokens",
        "`tokens` was removed: bearer tokens are now named api keys, each connecting with \
         its own database account; create a [http.api_key.<name>] table per agent",
    ),
];

const SQLITE_NO_ACCOUNTS: &[(&str, &str)] = &[
    (
        "user",
        "`user` is not accepted here for the sqlite driver: sqlite has no accounts; \
         remove it",
    ),
    (
        "password",
        "`password` is not accepted here for the sqlite driver: sqlite has no accounts; \
         remove it",
    ),
];

fn reject_unknown_keys(table: &toml::Table) -> Result<()> {
    reject_keys("the config top level", table, ROOT_KEYS, &[])?;

    let Some(database_value) = table.get("database") else {
        bail!("config is missing the required [database] table");
    };
    let database = database_value.as_table().context(
        "top-level `database` must be a [database] table; if this is a database name, put \
         `database = ...` under [database]",
    )?;
    let driver = database.get("driver").and_then(|v| v.as_str()).context(
        "[database] is missing the required `driver` key (\"mysql\", \"mariadb\", \
         \"postgres\", or \"sqlite\")",
    )?;
    let sqlite = match driver {
        "mysql" | "mariadb" | "postgres" => false,
        "sqlite" => true,
        other => {
            bail!("unknown driver {other:?}; supported drivers: mysql, mariadb, postgres, sqlite")
        }
    };
    let backend_keys: &[&str] = if sqlite { SQLITE_KEYS } else { NET_PARAM_KEYS };
    let mut allowed: Vec<&str> = DATABASE_KEYS.iter().chain(backend_keys).copied().collect();
    if driver == "postgres" {
        allowed.extend(["require_scram", "require_channel_binding"]);
    }
    reject_keys("[database]", database, &allowed, DATABASE_MOVED)?;

    if let Some(stdio) = table.get("stdio") {
        let stdio = stdio
            .as_table()
            .context("stdio must be a TOML table (`[stdio]`)")?;
        let (keys, moved): (&[&str], &[(&str, &str)]) = if sqlite {
            (STDIO_SQLITE_KEYS, SQLITE_NO_ACCOUNTS)
        } else {
            (STDIO_NET_KEYS, &[])
        };
        reject_keys("[stdio]", stdio, keys, moved)?;
    }

    if let Some(http) = table.get("http") {
        let http = http
            .as_table()
            .context("http must be a TOML table (`[http]`)")?;
        reject_keys("[http]", http, HTTP_KEYS, HTTP_MOVED)?;

        if let Some(api_key) = http.get("api_key") {
            let api_key = api_key
                .as_table()
                .context("http.api_key must be a TOML table (`[http.api_key.<name>]`)")?;
            for (name, value) in api_key {
                if name == "header" {
                    continue; // type-checked during resolution
                }
                let entry = value.as_table().with_context(|| {
                    format!(
                        "http.api_key.{name} must be a table \
                         (`[http.api_key.{name}]` with key = \"...\")"
                    )
                })?;
                let (keys, moved): (&[&str], &[(&str, &str)]) = if sqlite {
                    (API_KEY_SQLITE_KEYS, SQLITE_NO_ACCOUNTS)
                } else {
                    (API_KEY_NET_KEYS, &[])
                };
                reject_keys(&format!("[http.api_key.{name}]"), entry, keys, moved)?;
            }
        }

        if let Some(oauth) = http.get("oauth") {
            let oauth = oauth
                .as_table()
                .context("http.oauth must be a TOML table (`[http.oauth]`)")?;
            reject_keys("[http.oauth]", oauth, OAUTH_KEYS, &[])?;

            if let Some(limits) = oauth.get("limits") {
                let limits = limits
                    .as_table()
                    .context("http.oauth.limits must be a TOML table (`[http.oauth.limits]`)")?;
                reject_keys("[http.oauth.limits]", limits, OAUTH_LIMITS_KEYS, &[])?;
            }

            if sqlite && let Some(toml::Value::Table(users)) = oauth.get("users") {
                for (name, value) in users {
                    let user = value.as_table().with_context(|| {
                        format!(
                            "http.oauth.users.{name} must be a table \
                             (`[http.oauth.users.{name}]` with password or password_hash)"
                        )
                    })?;
                    reject_keys(
                        &format!("[http.oauth.users.{name}]"),
                        user,
                        OAUTH_USER_KEYS,
                        &[],
                    )?;
                }
                // A non-table `users` is rejected with a driver-shaped message
                // during resolution.
            }
        }
    }

    Ok(())
}

fn reject_keys(
    label: &str,
    table: &toml::Table,
    known: &[&str],
    moved: &[(&str, &str)],
) -> Result<()> {
    for (key, value) in table {
        let key = key.as_str();
        if known.contains(&key) {
            // Serde's type errors can include the rejected value. Check
            // secrets here so even unquoted passwords stay out of logs.
            if matches!(key, "password" | "password_hash" | "key") && !value.is_str() {
                bail!("{label}.{key} must be a quoted string");
            }
            continue;
        }
        if let Some((_, message)) = moved.iter().find(|(moved_key, _)| *moved_key == key) {
            bail!("{message}");
        }
        if let Some((destination, _)) = HINT_SECTIONS
            .iter()
            .find(|(destination, keys)| *destination != label && keys.contains(&key))
        {
            bail!("`{key}` belongs under {destination}; move it there");
        }
        let suggestion = known
            .iter()
            .min_by_key(|known| edit_distance(key, known))
            .filter(|known| edit_distance(key, known) <= 2)
            .map(|known| format!(" (did you mean {known:?}?)"))
            .unwrap_or_default();
        bail!(
            "unknown key {key:?} in {label}{suggestion}; unknown keys are rejected so a \
             typo'd setting can never be silently ignored"
        );
    }
    Ok(())
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut current = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            current.push((prev[j] + cost).min(prev[j + 1] + 1).min(current[j] + 1));
        }
        prev = current;
    }
    prev[b.len()]
}

#[cfg(unix)]
fn check_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let meta = std::fs::metadata(path)
        .with_context(|| format!("config file {} not found or unreadable", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "config file {} is accessible by group/other (mode {:o}); it holds credentials.\n\
             Fix it: chmod 600 {}",
            path.display(),
            mode,
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn print_help() {
    eprintln!(concat!(
        "sql-mcp: minimal MCP server for sql_exec(sql) with optional SQL sessions.\n",
        "\n",
        "USAGE:\n",
        "    sql-mcp [--config <path>] [--read-only]\n",
        "    sql-mcp hash-password\n",
        "\n",
        "SUBCOMMANDS:\n",
        "    hash-password         Read a password (piped stdin, or an echo-off\n",
        "                          prompt on a terminal) and print the argon2id\n",
        "                          hash for [http.oauth.users.<name>].password_hash.\n",
        "\n",
        "OPTIONS:\n",
        "    -c, --config <path>   Path to the TOML config file.\n",
        "                          Default: ./sql-mcp.toml or $SQL_MCP_CONFIG.\n",
        "                          The file must be mode 0600.\n",
        "        --read-only       Refuse to serve unless every account is provably\n",
        "                          incapable of mutation. Also via SQL_MCP_MODE=ro.\n",
        "    -h, --help            Show this help.\n",
        "\n",
        "The config file has a required [database] table holding driver\n",
        "(mysql/mariadb/postgres/sqlite) plus server settings: host/port/database/tls\n",
        "for network backends, or path (and optional create = true, or\n",
        "path = \":memory:\") for sqlite. Optional read_only = true and caps\n",
        "(max_request_bytes, max_rows, max_cell_bytes, max_response_bytes).\n",
        "Each call uses a fresh connection by default. To disable sql_session,\n",
        "set allow_persistent_connections = false under [database].\n",
        "Requests default to 64 MiB. Set any cap to 0 to disable it.\n",
        "\n",
        "Exactly one transport section is required. [stdio] serves a local agent over\n",
        "stdin/stdout and holds that principal's user/password (empty table for\n",
        "sqlite). [http] serves remote agents over streamable HTTP and authenticates\n",
        "them with named api keys ([http.api_key.<name>] tables holding key, user,\n",
        "password, optional read_only) and/or OAuth ([http.oauth]). Each principal\n",
        "brings its own database account; per-principal read_only tightens the\n",
        "[database] floor, never loosens it. Set [http] request_body_timeout in\n",
        "seconds for all MCP uploads (default 120, minimum 1).\n",
        "\n",
        "Unknown keys are an error. Store API keys and static credentials in this\n",
        "0600 file. OAuth users enter their credentials on the sign-in page.",
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config> {
        parse_and_resolve(text, false)
    }

    fn parse_err(text: &str) -> String {
        format!("{:#}", parse(text).unwrap_err())
    }

    const KEY: &str = "0123456789abcdef0123456789abcdef";

    fn http_config(config: Config) -> HttpConfig {
        match config.transport {
            Transport::Http(http) => *http,
            other => panic!("expected http transport, got {other:?}"),
        }
    }

    fn stdio_config(config: Config) -> StdioConfig {
        match config.transport {
            Transport::Stdio(stdio) => stdio,
            other => panic!("expected stdio transport, got {other:?}"),
        }
    }

    #[test]
    fn preserves_postgres_socket_directory_case() {
        let config = parse(
            "[database]\ndriver = \"postgres\"\nhost = \"/run/PG/Main\"\n[stdio]\nuser = \"u\"",
        )
        .unwrap();
        let BackendConfig::Postgres(net) = config.database.backend else {
            panic!("wrong backend");
        };
        assert_eq!(net.host, "/run/PG/Main");
    }

    #[test]
    fn parses_network_stdio_config() {
        let config = parse(
            r#"
            [database]
            driver = "mariadb"
            host = "127.0.0.1"
            port = 3307
            database = "app"
            read_only = true
            max_request_bytes = 0
            max_rows = 50
            tls = true

            [stdio]
            user = "ro"
            password = "secret"
            "#,
        )
        .unwrap();
        assert!(config.database.read_only);
        assert_eq!(config.database.max_request_bytes, 0);
        assert_eq!(config.database.max_rows, 50);
        let BackendConfig::Mariadb(net) = &config.database.backend else {
            panic!("wrong backend");
        };
        assert_eq!(net.port, Some(3307));
        assert!(net.tls);
        assert_eq!(net.database.as_deref(), Some("app"));
        let stdio = stdio_config(config);
        let creds = stdio.credentials.unwrap();
        assert_eq!(creds.user, "ro");
        assert_eq!(creds.password.expose_secret(), "secret");
        // The floor is read-only, so the principal is too.
        assert!(stdio.read_only);
    }

    #[test]
    fn defaults_apply() {
        let config =
            parse("[database]\ndriver = \"mysql\"\nhost = \"h\"\n[stdio]\nuser = \"u\"").unwrap();
        assert!(!config.database.read_only);
        assert_eq!(config.database.max_request_bytes, 64 * 1024 * 1024);
        assert!(config.database.allow_persistent_connections);
        assert_eq!(config.database.max_sessions, 16);
        assert_eq!(config.database.session_idle_timeout, 28_800);
        assert_eq!(config.database.eviction_grace, 300);
        assert_eq!(config.database.max_rows, 1000);
        assert_eq!(config.database.max_cell_bytes, 16 * 1024);
        assert_eq!(config.database.max_response_bytes, 256 * 1024);
        let stdio = stdio_config(config);
        assert!(!stdio.read_only);
        assert_eq!(stdio.credentials.unwrap().password.expose_secret(), "");
    }

    #[test]
    fn exactly_one_transport_is_required() {
        let err = parse_err("[database]\ndriver = \"sqlite\"\npath = \"/a.db\"");
        assert!(err.contains("neither [stdio] nor [http]"), "{err}");

        let err = parse_err(&format!(
            "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n[stdio]\n\
             [http]\nlisten = \"127.0.0.1:0\"\n[http.api_key.a]\nkey = \"{KEY}\""
        ));
        assert!(err.contains("one transport per process"), "{err}");
    }

    #[test]
    fn stdio_shapes_follow_the_driver() {
        // sqlite: an empty [stdio] table is complete.
        let config = parse("[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n[stdio]").unwrap();
        assert!(stdio_config(config).credentials.is_none());

        // sqlite rejects account keys.
        let err =
            parse_err("[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n[stdio]\nuser = \"u\"");
        assert!(err.contains("sqlite has no accounts"), "{err}");

        // network requires user.
        let err = parse_err("[database]\ndriver = \"postgres\"\nhost = \"h\"\n[stdio]");
        assert!(err.contains("[stdio] is missing `user`"), "{err}");

        // per-principal read_only tightens a writable floor.
        let config = parse(
            "[database]\ndriver = \"postgres\"\nhost = \"h\"\n\
             [stdio]\nuser = \"u\"\nread_only = true",
        )
        .unwrap();
        assert!(stdio_config(config).read_only);
    }

    #[test]
    fn moved_keys_name_their_new_home() {
        let err =
            parse_err("[database]\ndriver = \"postgres\"\nhost = \"h\"\nuser = \"u\"\n[stdio]");
        assert!(err.contains("`user` moved"), "{err}");
        assert!(err.contains("[stdio]"), "{err}");

        let err =
            parse_err("[database]\ndriver = \"postgres\"\nhost = \"h\"\npassword = \"p\"\n[stdio]");
        assert!(err.contains("`password` moved"), "{err}");

        let err = parse_err(&format!(
            "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\ntoken = \"{KEY}\""
        ));
        assert!(err.contains("`token` was removed"), "{err}");
        assert!(err.contains("[http.api_key.<name>]"), "{err}");

        let err = parse_err(&format!(
            "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\ntokens = [\"{KEY}\"]"
        ));
        assert!(err.contains("`tokens` was removed"), "{err}");
    }

    #[test]
    fn api_keys_parse_with_per_key_credentials() {
        let config = parse(&format!(
            r#"
            [database]
            driver = "postgres"
            host = "h"

            [http]
            listen = "127.0.0.1:8650"

            [http.api_key.agent-a]
            key = "{KEY}"
            user = "svc_ro"
            password = "pw"
            read_only = true

            [http.api_key.agent-b]
            key = "{KEY}2extra"
            user = "svc_rw"
            "#
        ))
        .unwrap();
        let http = http_config(config);
        assert_eq!(http.listen.port(), 8650);
        assert_eq!(http.api_header, "authorization");
        assert_eq!(http.api_keys.len(), 2);
        let a = &http.api_keys[0];
        assert_eq!(a.name, "agent-a");
        assert!(a.read_only);
        assert_eq!(a.credentials.as_ref().unwrap().user, "svc_ro");
        let b = &http.api_keys[1];
        assert!(!b.read_only);
        assert_eq!(b.credentials.as_ref().unwrap().password.expose_secret(), "");
        assert_eq!(http.request_body_timeout, Duration::from_secs(120));
    }

    #[test]
    fn syntax_error_does_not_print_a_line_containing_a_secret() {
        let error = parse_err("[stdio]\npassword = \"test-secret");
        assert!(
            error.contains("line 2") && !error.contains("test-secret"),
            "{error}"
        );
    }

    #[test]
    fn parser_diagnostics_do_not_echo_malformed_secrets() {
        let digits = "12345678901234567890123456789012";
        for field in ["[stdio]\npassword", "[http.api_key.agent]\nkey"] {
            let error = parse_err(&format!("{field} = {digits}"));
            assert!(
                error.contains("line 2") && !error.contains(digits),
                "{error}"
            );
        }
        let error = parse_err(
            r#"[database]
driver = "sqlite"
path = ":memory:"
[http]
listen = "127.0.0.1:0"
[http.oauth]
issuer = "https://db.example"
store = "/tmp/oauth.db"
[http.oauth.users.alice]
password_hash = "$sentinel-secret"
"#,
        );
        assert!(
            error.contains("expected argon2id") && !error.contains("sentinel-secret"),
            "{error}"
        );
    }

    #[test]
    fn require_scram_is_postgres_only() {
        for driver in ["mysql", "mariadb", "sqlite"] {
            let error = parse_err(&format!(
                "[database]\ndriver = {driver:?}\nrequire_scram = true\n[stdio]"
            ));
            assert!(error.contains("require_scram"), "{error}");
        }
    }

    #[test]
    fn channel_binding_requires_verified_postgres_tls() {
        for (driver, tls) in [
            ("postgres", "tls = false"),
            ("postgres", "tls = true\ntls_insecure = true"),
            ("mysql", "tls = true"),
            ("mariadb", "tls = true"),
        ] {
            let error = parse_err(&format!(
                "[database]\ndriver = {driver:?}\nhost = 'h'\n{tls}\nrequire_channel_binding = true\n[stdio]\nuser = 'u'"
            ));
            assert!(error.contains("require_channel_binding"), "{error}");
        }
    }

    #[test]
    fn secret_type_errors_report_only_the_field() {
        for (driver, section, field) in [
            ("postgres", "stdio", "password"),
            ("postgres", "http.api_key.a", "password"),
            ("sqlite", "http.api_key.a", "key"),
            ("sqlite", "http.oauth.users.a", "password"),
            ("sqlite", "http.oauth.users.a", "password_hash"),
        ] {
            let error = parse_err(&format!(
                "[database]\ndriver = {driver:?}\n[{section}]\n{field} = 7654321"
            ));
            assert!(error.contains(&format!("[{section}].{field}")), "{error}");
            assert!(!error.contains("7654321"), "{error}");
        }
    }

    #[test]
    fn api_key_validation_matrix() {
        let cfg = |body: &str| -> String {
            parse_err(&format!(
                "[database]\ndriver = \"postgres\"\nhost = \"h\"\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n{body}"
            ))
        };

        for bad in [format!(" {KEY}"), format!("{KEY}\n"), format!("{KEY}é")] {
            let err = cfg(&format!("[http.api_key.a]\nkey = {bad:?}\nuser = \"u\""));
            assert!(err.contains("visible ASCII") && !err.contains(KEY), "{err}");
        }
        let err = cfg("[http.api_key.a]\nkey = \"short\"\nuser = \"u\"");
        assert!(err.contains("shorter than 32 characters"), "{err}");

        let err = cfg(&format!("[http.api_key.a]\nkey = \"{KEY}\""));
        assert!(err.contains("[http.api_key.a] is missing `user`"), "{err}");

        let err = cfg(&format!(
            "[http.api_key.a]\nkey = \"{KEY}\"\nuser = \"u\"\n\
             [http.api_key.b]\nkey = \"{KEY}\"\nuser = \"v\""
        ));
        assert!(err.contains("share the same key"), "{err}");

        let err = cfg(&format!(
            "[http.api_key.a]\nkey = \"{KEY}\"\nuser = \"u\"\ntoken = \"x\""
        ));
        assert!(err.contains("unknown key \"token\""), "{err}");

        // [http] with no auth at all is refused; HTTP always requires auth.
        let err = cfg("");
        assert!(err.contains("no authentication configured"), "{err}");
    }

    #[test]
    fn api_key_header_is_shared_and_validated() {
        let base = format!(
            "[database]\ndriver = \"postgres\"\nhost = \"h\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.api_key]\nheader = \"X-Api-Key\"\n\
             [http.api_key.a]\nkey = \"{KEY}\"\nuser = \"u\""
        );
        let http = http_config(parse(&base).unwrap());
        assert_eq!(http.api_header, "x-api-key");
        assert_eq!(http.api_keys.len(), 1);

        let err = parse_err(&base.replace("X-Api-Key", "bad header"));
        assert!(err.contains("not a valid HTTP header name"), "{err}");

        for reserved in [
            "mcp-session-id",
            "Mcp-Method",
            "mcp-name",
            "mcp-param-sql",
            "accept",
            "content-type",
            // Sent on every MCP request, so an api key here can never match.
            "mcp-protocol-version",
            // Consulted for rate-limit peer identity and rewritten by proxies.
            "x-forwarded-for",
            "x-real-ip",
        ] {
            let err = parse_err(&base.replace("X-Api-Key", reserved));
            assert!(err.contains("reserved"), "{reserved}: {err}");
        }

        // Carrying the key as `Authorization: Bearer <key>` stays supported.
        let http = http_config(parse(&base.replace("X-Api-Key", "Authorization")).unwrap());
        assert_eq!(http.api_header, "authorization");
    }

    #[test]
    fn sqlite_api_keys_take_no_account() {
        let config = parse(&format!(
            "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.api_key.a]\nkey = \"{KEY}\"\nread_only = true"
        ))
        .unwrap();
        let http = http_config(config);
        assert!(http.api_keys[0].credentials.is_none());
        assert!(http.api_keys[0].read_only);

        let err = parse_err(&format!(
            "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.api_key.a]\nkey = \"{KEY}\"\nuser = \"u\""
        ));
        assert!(err.contains("sqlite has no accounts"), "{err}");
    }

    #[test]
    fn oauth_users_shape_follows_the_driver() {
        let network = |users: &str| {
            parse(&format!(
                "[database]\ndriver = \"postgres\"\nhost = \"h\"\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.oauth]\nissuer = \"https://db.example\"\nstore = \"/tmp/oauth.db\"\n\
                 {users}"
            ))
        };

        let config = network("users = [\"alice\", \"bob\"]").unwrap();
        let http = http_config(config);
        let oauth = http.oauth.unwrap();
        assert_eq!(oauth.issuer, "https://db.example");
        assert_eq!(oauth.access_token_ttl.as_secs(), 3600);
        assert_eq!(oauth.refresh_token_ttl.as_secs(), 2_592_000);
        let OAuthUsers::Network(users) = oauth.users else {
            panic!("wrong users shape");
        };
        assert_eq!(users, ["alice", "bob"]);

        // The database is the password authority for network drivers.
        let err = format!(
            "{:#}",
            network("[http.oauth.users.alice]\npassword = \"pw\"").unwrap_err()
        );
        assert!(err.contains("password authority"), "{err}");

        let err = format!("{:#}", network("users = []").unwrap_err());
        assert!(err.contains("users is empty"), "{err}");

        let err = format!(
            "{:#}",
            network("users = [\"alice\", \"alice\"]").unwrap_err()
        );
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn sqlite_oauth_users_have_verifiers() {
        let sqlite = |users: &str| {
            parse(&format!(
                "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.oauth]\nissuer = \"https://db.example\"\nstore = \"/tmp/oauth.db\"\n\
                 {users}"
            ))
        };

        let hash = {
            use argon2::password_hash::PasswordHasher;
            argon2::Argon2::default()
                .hash_password(b"pw")
                .unwrap()
                .to_string()
        };
        let config = sqlite(&format!(
            "[http.oauth.users.alice]\n\
             password_hash = \"{hash}\"\n\
             read_only = true\n\
             [http.oauth.users.bob]\npassword = \"hunter22\""
        ))
        .unwrap();
        let oauth = http_config(config).oauth.unwrap();
        let OAuthUsers::Sqlite(users) = oauth.users else {
            panic!("wrong users shape");
        };
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].name, "alice");
        assert!(users[0].read_only);
        assert!(matches!(
            *users[0].verifier,
            SqliteVerifier::PasswordHash(_)
        ));
        assert!(!users[1].read_only);
        assert!(users[1].verifier.verify("hunter22").is_some());

        let err = format!("{:#}", sqlite("users = [\"alice\"]").unwrap_err());
        assert!(err.contains("config is the password authority"), "{err}");

        let err = format!("{:#}", sqlite("[http.oauth.users.alice]").unwrap_err());
        assert!(
            err.contains("must set `password` or `password_hash`"),
            "{err}"
        );

        let err = format!(
            "{:#}",
            sqlite("[http.oauth.users.\"\"]\npassword = \"pw\"").unwrap_err()
        );
        assert!(err.contains("empty name"), "{err}");

        let err = format!(
            "{:#}",
            sqlite("[http.oauth.users.alice]\npassword = \"\"").unwrap_err()
        );
        assert!(err.contains("password is empty"), "{err}");

        let err = format!(
            "{:#}",
            sqlite(
                "[http.oauth.users.alice]\npassword = \"a\"\n\
                 password_hash = \"$argon2id$x\""
            )
            .unwrap_err()
        );
        assert!(err.contains("pick one"), "{err}");

        let err = format!(
            "{:#}",
            sqlite("[http.oauth.users.alice]\npassword_hash = \"$2b$10$notargon\"").unwrap_err()
        );
        assert!(err.contains("argon2id"), "{err}");
        assert!(err.contains("hash-password"), "{err}");

        // Salt and output are optional in the PHC grammar, so a truncated hash
        // parses; it could never verify, so it must not reach sign-in.
        let err = format!(
            "{:#}",
            sqlite(
                "[http.oauth.users.alice]\n\
                 password_hash = \"$argon2id$v=19$m=19456,t=2,p=1\""
            )
            .unwrap_err()
        );
        assert!(err.contains("truncated"), "{err}");

        let salt_only = hash.split('$').take(5).collect::<Vec<_>>().join("$");
        let err = format!(
            "{:#}",
            sqlite(&format!(
                "[http.oauth.users.alice]\npassword_hash = \"{salt_only}\""
            ))
            .unwrap_err()
        );
        assert!(err.contains("truncated"), "{err}");

        // The PHC parser rejects salts shorter than eight decoded bytes.
        let short_salt = hash.split('$').nth(4).unwrap();
        let err = format!(
            "{:#}",
            sqlite(&format!(
                "[http.oauth.users.alice]\npassword_hash = \"{}\"",
                hash.replace(short_salt, "YWJjZGVmZw")
            ))
            .unwrap_err()
        );
        assert!(err.contains("salt too short"), "{err}");

        // A version argon2 cannot use parses and carries a full salt and output,
        // but verifies against nothing.
        let err = format!(
            "{:#}",
            sqlite(&format!(
                "[http.oauth.users.alice]\npassword_hash = \"{}\"",
                hash.replace("$v=19", "$v=20")
            ))
            .unwrap_err()
        );
        assert!(err.contains("version 20"), "{err}");

        // Work factors an operator could import from another system, which every
        // unauthenticated sign-in naming this user would then pay.
        for (label, params) in [
            ("memory", format!("m={},t=2,p=1", MAX_ARGON2_M_COST + 1)),
            ("time", format!("m=19456,t={},p=1", MAX_ARGON2_T_COST + 1)),
            (
                "parallelism",
                format!("m=19456,t=2,p={}", MAX_ARGON2_P_COST + 1),
            ),
        ] {
            let err = format!(
                "{:#}",
                sqlite(&format!(
                    "[http.oauth.users.alice]\npassword_hash = \"{}\"",
                    hash.replacen("m=19456,t=2,p=1", &params, 1)
                ))
                .unwrap_err()
            );
            assert!(err.contains("cost is too high"), "{label}: {err}");
        }
        let pair = |other: &str| {
            sqlite(&format!(
                "[http.oauth.users.alice]\npassword_hash = {hash:?}\n\
                 [http.oauth.users.bob]\npassword_hash = {other:?}"
            ))
        };
        assert!(pair(&hash).is_ok());
        let err = pair(&hash.replacen("t=2", "t=3", 1)).unwrap_err();
        assert!(format!("{err:#}").contains("that differ from"));

        // At the ceiling exactly, it is accepted.
        assert!(
            sqlite(&format!(
                "[http.oauth.users.alice]\npassword_hash = \"{}\"",
                hash.replacen(
                    "m=19456,t=2,p=1",
                    &format!("m={MAX_ARGON2_M_COST},t={MAX_ARGON2_T_COST},p=1"),
                    1
                )
            ))
            .is_ok()
        );

        // An absent version is fine: argon2 assumes the current one and such a
        // hash does verify, so rejecting it would lock out a working config.
        assert!(
            sqlite(&format!(
                "[http.oauth.users.alice]\npassword_hash = \"{}\"",
                hash.replace("$v=19", "")
            ))
            .is_ok()
        );
    }

    #[test]
    fn oauth_limits_default_and_validate() {
        let cfg = |extra: &str| {
            parse(&format!(
                "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.oauth]\nissuer = \"https://db.example\"\nstore = \"/tmp/oauth.db\"\n\
                 {extra}\
                 [http.oauth.users.alice]\npassword = \"pw\"\n"
            ))
        };

        let oauth = http_config(cfg("").unwrap()).oauth.unwrap();
        assert_eq!(oauth.max_sign_ins, 1000);
        assert_eq!(oauth.max_sign_ins_per_user, 10);
        assert_eq!(oauth.limits.clients, 100);
        assert_eq!(oauth.limits.pending_ttl, Duration::from_secs(600));
        assert_eq!(oauth.limits.password_hashes, 4);

        let oauth = http_config(
            cfg("max_sign_ins = 50\nmax_sign_ins_per_user = 5\n                 [http.oauth.limits]\npending_ttl = 120\nclients = 7\n")
            .unwrap(),
        )
        .oauth
        .unwrap();
        assert_eq!(oauth.max_sign_ins, 50);
        assert_eq!(oauth.limits.clients, 7);
        assert_eq!(oauth.limits.pending_ttl, Duration::from_secs(120));

        // A ceiling of zero would mean "nothing allowed", not "no limit".
        let err = format!(
            "{:#}",
            cfg("[http.oauth.limits]\nsign_in_per_peer = 0\n").unwrap_err()
        );
        assert!(err.contains("must be at least 1"), "{err}");

        // A per-account quota above the total can never be reached.
        let err = format!(
            "{:#}",
            cfg("max_sign_ins = 5\nmax_sign_ins_per_user = 50\n").unwrap_err()
        );
        assert!(err.contains("could never be reached"), "{err}");

        // Typos in the limits table are refused like everywhere else.
        let err = format!(
            "{:#}",
            cfg("[http.oauth.limits]\ntoken_per_pear = 5\n").unwrap_err()
        );
        assert!(err.contains("token_per_pear"), "{err}");
    }

    #[test]
    fn sqlite_store_case_sensitivity_follows_the_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("app.db");
        let store = dir.path().join("App.db");
        let alternate_wal = dir.path().join("App.db-WAL");
        assert_store_is_not_the_database(&store, &db).unwrap();
        std::fs::write(&db, b"").unwrap();
        if store.exists() {
            assert!(assert_store_is_not_the_database(&store, &db).is_err());
        } else {
            std::fs::write(&store, b"").unwrap();
            assert_store_is_not_the_database(&store, &db).unwrap();
        }
        std::fs::write(&alternate_wal, b"").unwrap();
        assert_eq!(
            assert_store_is_not_the_database(&alternate_wal, &db).is_err(),
            dir.path().join("app.db-wal").exists()
        );
    }

    #[test]
    fn sqlite_oauth_store_must_not_be_the_app_database() {
        let cfg = |db: &str, store: &str, create: bool| {
            parse(&format!(
                "[database]\ndriver = \"sqlite\"\npath = {db:?}\ncreate = {create}\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.oauth]\nissuer = \"https://db.example\"\nstore = {store:?}\n\
                 [http.oauth.users.alice]\npassword = \"pw\""
            ))
        };

        let err = format!("{:#}", cfg("/a.db", "/a.db", false).unwrap_err());
        assert!(err.contains("must be a different file"), "{err}");

        let err = format!(
            "{:#}",
            cfg("relative.db", "./relative.db", false).unwrap_err()
        );
        assert!(err.contains("must be a different file"), "{err}");

        assert!(cfg("/a.db", "/oauth.db", false).is_ok());

        let err = format!(
            "{:#}",
            cfg("/a.db", "file:oauth.db?mode=rwc", false).unwrap_err()
        );
        assert!(err.contains("SQLite URI"), "{err}");

        for db in ["file:/oauth.db", "file:/oauth%2edb?mode=rwc"] {
            let err = format!("{:#}", cfg(db, "/oauth.db", true).unwrap_err());
            assert!(
                err.contains("database.path") && err.contains("SQLite URI"),
                "{err}"
            );
            let err = format!("{:#}", cfg(db, "/oauth.db-shm", true).unwrap_err());
            assert!(
                err.contains("database.path") && err.contains("SQLite URI"),
                "{err}"
            );
        }

        let err = format!("{:#}", cfg("/a.db", ":memory:", false).unwrap_err());
        assert!(
            err.contains("oauth.store") && err.contains("must be a file path"),
            "{err}"
        );

        let err = format!(
            "{:#}",
            cfg("/sidecars/oauth.db-journal", "/sidecars/oauth.db", false).unwrap_err()
        );
        assert!(err.contains("must be a different file"), "{err}");

        let err = format!(
            "{:#}",
            cfg("/sidecars/oauth.db-wal", "/sidecars/oauth.db", false).unwrap_err()
        );
        assert!(err.contains("must be a different file"), "{err}");

        let err = format!(
            "{:#}",
            cfg("/sidecars/oauth.db-shm", "/sidecars/oauth.db", false).unwrap_err()
        );
        assert!(err.contains("must be a different file"), "{err}");

        let err = format!(
            "{:#}",
            cfg("/sidecars/app.db", "/sidecars/app.db-wal", false).unwrap_err()
        );
        assert!(err.contains("must be a different file"), "{err}");

        let err = format!(
            "{:#}",
            cfg("/sidecars/app.db", "/sidecars/app.db-journal", false).unwrap_err()
        );
        assert!(err.contains("must be a different file"), "{err}");

        #[cfg(any(unix, windows))]
        {
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("db.sqlite");
            let alias = dir.path().join("store-alias.sqlite");
            std::fs::write(&db, b"not actually sqlite yet").unwrap();
            std::fs::hard_link(&db, &alias).unwrap();
            let err = format!(
                "{:#}",
                cfg(&db.to_string_lossy(), &alias.to_string_lossy(), false).unwrap_err()
            );
            assert!(err.contains("must be a different file"), "{err}");

            #[cfg(unix)]
            {
                let real = dir.path().join("real");
                let link = dir.path().join("link");
                std::fs::create_dir(&real).unwrap();
                std::os::unix::fs::symlink(&real, &link).unwrap();
                let db = link.join("created-later.sqlite");
                let store = real.join("created-later.sqlite");
                let err = format!(
                    "{:#}",
                    cfg(&db.to_string_lossy(), &store.to_string_lossy(), true).unwrap_err()
                );
                assert!(err.contains("must be a different file"), "{err}");

                let db = real.join("oauth-sidecar.db-wal");
                let store = link.join("oauth-sidecar.db");
                let err = format!(
                    "{:#}",
                    cfg(&db.to_string_lossy(), &store.to_string_lossy(), true).unwrap_err()
                );
                assert!(err.contains("must be a different file"), "{err}");

                let subdir = real.join("subdir");
                std::fs::create_dir(&subdir).unwrap();
                let subdir_link = dir.path().join("subdir-link");
                std::os::unix::fs::symlink(&subdir, &subdir_link).unwrap();
                let db = subdir_link.join("..").join("store.db");
                let store = real.join("store.db");
                let err = format!(
                    "{:#}",
                    cfg(&db.to_string_lossy(), &store.to_string_lossy(), true).unwrap_err()
                );
                assert!(err.contains("must be a different file"), "{err}");

                let original = real.join("existing.sqlite");
                std::fs::write(&original, b"database").unwrap();
                let file_link = dir.path().join("existing-link.sqlite");
                std::os::unix::fs::symlink(&original, &file_link).unwrap();
                for suffix in ["-journal", "-wal", "-shm"] {
                    let sidecar = sqlite_sidecar_path(&original, suffix);
                    for (db, store) in [(&file_link, &sidecar), (&sidecar, &file_link)] {
                        let err = format!(
                            "{:#}",
                            cfg(&db.to_string_lossy(), &store.to_string_lossy(), true).unwrap_err()
                        );
                        assert!(err.contains("must be a different file"), "{err}");
                    }
                }

                let db_link = dir.path().join("db-link");
                let target = dir.path().join("broken-target.sqlite");
                std::os::unix::fs::symlink(&target, dir.path().join("target-link")).unwrap();
                std::os::unix::fs::symlink("target-link", &db_link).unwrap();
                let err = format!(
                    "{:#}",
                    cfg(&db_link.to_string_lossy(), &target.to_string_lossy(), true).unwrap_err()
                );
                assert!(err.contains("must be a different file"), "{err}");
            }
        }

        let network = parse(
            "[database]\ndriver = \"postgres\"\nhost = \"h\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.oauth]\nissuer = \"https://db.example\"\nstore = \"/a.db\"\n\
             users = [\"alice\"]",
        )
        .unwrap();
        assert!(http_config(network).oauth.is_some());
    }

    #[test]
    fn oauth_issuer_requires_https_or_the_loopback_override() {
        let oauth = |issuer_and_more: &str, listen: &str| {
            parse(&format!(
                "[database]\ndriver = \"postgres\"\nhost = \"h\"\n\
                 [http]\nlisten = \"{listen}\"\n\
                 [http.oauth]\nstore = \"/tmp/oauth.db\"\nusers = [\"alice\"]\n{issuer_and_more}"
            ))
        };

        // https is accepted and normalized (trailing slash stripped).
        let config = oauth("issuer = \"https://db.example/\"", "127.0.0.1:0").unwrap();
        assert_eq!(
            http_config(config).oauth.unwrap().issuer,
            "https://db.example"
        );

        for issuer in ["https://db.example/#section", "https://db.example#"] {
            let error = oauth(&format!("issuer = {issuer:?}"), "127.0.0.1:0").unwrap_err();
            assert!(format!("{error:#}").contains("query or fragment"));
        }

        // plain http is refused without the override.
        let err = format!(
            "{:#}",
            oauth("issuer = \"http://127.0.0.1:8650\"", "127.0.0.1:0").unwrap_err()
        );
        assert!(err.contains("requires https"), "{err}");

        // the override accepts loopback http.
        let config = oauth(
            "issuer = \"http://127.0.0.1:8650\"\ninsecure_http_loopback = true",
            "127.0.0.1:0",
        )
        .unwrap();
        assert!(http_config(config).oauth.is_some());

        let config = oauth(
            "issuer = \"http://localhost:8650\"\ninsecure_http_loopback = true",
            "127.0.0.1:0",
        )
        .unwrap();
        assert!(http_config(config).oauth.is_some());

        // ...but only loopback: a public issuer host or listen address is refused.
        let err = format!(
            "{:#}",
            oauth(
                "issuer = \"http://db.example\"\ninsecure_http_loopback = true",
                "127.0.0.1:0",
            )
            .unwrap_err()
        );
        assert!(err.contains("not loopback"), "{err}");

        let err = format!(
            "{:#}",
            oauth(
                "issuer = \"http://127.0.0.1:8650\"\ninsecure_http_loopback = true",
                "0.0.0.0:0",
            )
            .unwrap_err()
        );
        assert!(err.contains("http.listen"), "{err}");

        // the override is contradictory next to an https issuer.
        let err = format!(
            "{:#}",
            oauth(
                "issuer = \"https://db.example\"\ninsecure_http_loopback = true",
                "127.0.0.1:0",
            )
            .unwrap_err()
        );
        assert!(err.contains("already https"), "{err}");

        // not a URL at all.
        let err = format!(
            "{:#}",
            oauth("issuer = \"db.example\"", "127.0.0.1:0").unwrap_err()
        );
        assert!(err.contains("absolute https:// URL"), "{err}");

        for bad in [
            "issuer = \"https://db.example:0\"",
            "issuer = \"https://db.example:abc\"",
            "issuer = \"https://db.example:99999\"",
            "issuer = \"https://[::1]:abc\"",
        ] {
            let err = format!("{:#}", oauth(bad, "127.0.0.1:0").unwrap_err());
            assert!(err.contains("invalid authority port"), "{bad}: {err}");
        }

        // A loopback-looking authority carrying userinfo is host `evil.example`
        // to a browser and must not pass the loopback-only guard.
        let err = format!(
            "{:#}",
            oauth(
                "issuer = \"http://127.0.0.1:8650@evil.example\"\ninsecure_http_loopback = true",
                "127.0.0.1:0",
            )
            .unwrap_err()
        );
        assert!(err.contains("no host"), "{err}");
        let err = format!(
            "{:#}",
            oauth("issuer = \"https://user@db.example\"", "127.0.0.1:0").unwrap_err()
        );
        assert!(err.contains("no host"), "{err}");

        for bad in [
            "issuer = \"https://db.example\\r\\nX-Bad: y\"",
            "issuer = \"https://db.example\\\"\"",
        ] {
            let err = format!("{:#}", oauth(bad, "127.0.0.1:0").unwrap_err());
            assert!(err.contains("unsafe"), "{err}");
        }
    }

    #[test]
    fn oauth_token_ttls_are_bounded_and_ordered() {
        let oauth = |ttl: &str| {
            parse(&format!(
                "[database]\ndriver = \"postgres\"\nhost = \"h\"\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.oauth]\nissuer = \"https://db.example\"\nstore = \"/tmp/oauth.db\"\n\
                 users = [\"alice\"]\n{ttl}"
            ))
        };

        let err = format!(
            "{:#}",
            oauth("access_token_ttl = 60\nrefresh_token_ttl = 59").unwrap_err()
        );
        assert!(err.contains("refresh_token_ttl"), "{err}");
        assert!(err.contains("access_token_ttl"), "{err}");

        let err =
            format!(
            "{:#}",
            oauth("access_token_ttl = 9223372036854775807\nrefresh_token_ttl = 9223372036854775807")
                .unwrap_err()
        );
        assert!(err.contains("too large"), "{err}");
    }

    #[test]
    fn sqlite_rejects_private_temporary_databases() {
        for transport in [
            "[stdio]".to_string(),
            format!("[http]\nlisten = '127.0.0.1:0'\n[http.api_key.a]\nkey = '{KEY}'"),
        ] {
            for create in [false, true] {
                let err = parse_err(&format!(
                    "[database]\ndriver = 'sqlite'\npath = ''\ncreate = {create}\n{transport}"
                ));
                assert!(
                    err.contains("database.path") && err.contains(":memory:"),
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn memory_and_create_interact_with_principals() {
        // Floor rules unchanged.
        let err = parse_err(
            "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\nread_only = true\n[stdio]",
        );
        assert!(err.contains("contradicts read-only mode"), "{err}");
        let err = parse_err(
            "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\ncreate = true\n\
             read_only = true\n[stdio]",
        );
        assert!(err.contains("cannot create a database"), "{err}");
        let err = parse_err(
            "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\ncreate = true\n[stdio]",
        );
        assert!(err.contains("meaningless"), "{err}");

        // A read-only principal on :memory: is refused.
        let err = parse_err(
            "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\n\
             [stdio]\nread_only = true",
        );
        assert!(err.contains("[stdio] sets read_only = true"), "{err}");
        assert!(err.contains("file-backed database"), "{err}");

        let err = parse_err(&format!(
            "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.api_key.a]\nkey = \"{KEY}\"\nread_only = true"
        ));
        assert!(err.contains("[http.api_key.a] sets read_only"), "{err}");

        // create = true needs someone who can actually create the file.
        let err = parse_err(&format!(
            "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\ncreate = true\n\
             [http]\nlisten = \"127.0.0.1:0\"\n\
             [http.api_key.a]\nkey = \"{KEY}\"\nread_only = true"
        ));
        assert!(err.contains("nothing could ever create"), "{err}");

        // ...and a writable principal satisfies it.
        assert!(
            parse(&format!(
                "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\ncreate = true\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.api_key.a]\nkey = \"{KEY}\"\nread_only = true\n\
                 [http.api_key.b]\nkey = \"{KEY}2extra\""
            ))
            .is_ok()
        );
    }

    #[test]
    fn connection_limits_apply_to_both_transports() {
        for transport in [
            "[stdio]".to_string(),
            format!("[http]\nlisten = '127.0.0.1:0'\n[http.api_key.a]\nkey = '{KEY}'"),
        ] {
            let cfg = |extra: &str| {
                parse(&format!(
                    "[database]\ndriver = 'sqlite'\npath = ':memory:'\n{extra}\n{transport}"
                ))
            };
            let err = cfg("max_sessions = 0").unwrap_err();
            assert!(err.to_string().contains("at least 1"), "{err}");
            let cfg_off = "session_idle_timeout = 0\neviction_grace = 0";
            let err = cfg(cfg_off).unwrap_err();
            assert!(err.to_string().contains("cannot both be 0"), "{err}");
            assert!(
                !cfg(&format!("{cfg_off}\nallow_persistent_connections = false"))
                    .unwrap()
                    .database
                    .allow_persistent_connections
            );
            assert_eq!(
                cfg("session_idle_timeout = 0")
                    .unwrap()
                    .database
                    .session_idle_timeout,
                0
            );
            assert_eq!(
                cfg("eviction_grace = 0").unwrap().database.eviction_grace,
                0
            );
        }
    }

    #[test]
    fn http_plumbing_validation_is_preserved() {
        let cfg = |extra: &str| {
            parse(&format!(
                "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n\
                 [http]\nlisten = \"127.0.0.1:8650\"\n{extra}\n\
                 [http.api_key.a]\nkey = \"{KEY}\""
            ))
        };

        for setting in [
            "max_sessions",
            "session_idle_timeout",
            "eviction_grace",
            "allow_persistent_connections",
        ] {
            let err = format!("{:#}", cfg(&format!("{setting} = 1")).unwrap_err());
            assert!(err.contains("[database]"), "{err}");
        }
        let http = http_config(cfg("trusted_proxy_headers = true").unwrap());
        assert!(http.trusted_proxy_headers);

        let err = format!("{:#}", cfg("request_body_timeout = 0").unwrap_err());
        assert!(
            err.contains("http.request_body_timeout must be at least 1 second"),
            "{err}"
        );

        // listen must be a numeric IP:port, not a hostname.
        let err = parse_err(&format!(
            "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n\
             [http]\nlisten = \"localhost:8650\"\n\
             [http.api_key.a]\nkey = \"{KEY}\""
        ));
        assert!(err.contains("IP:port"), "{err}");

        let err = parse_err(&format!(
            "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\n\
             [http]\nlisten = \"0.0.0.0:8650\"\ntrusted_proxy_headers = true\n\
             [http.api_key.a]\nkey = \"{KEY}\""
        ));
        assert!(err.contains("requires http.listen to be loopback"), "{err}");
    }

    #[test]
    fn backend_keys_do_not_leak_across_drivers() {
        let err = parse_err(
            "[database]\ndriver = \"sqlite\"\npath = \"/a.db\"\nhost = \"127.0.0.1\"\n[stdio]",
        );
        assert!(err.contains("\"host\""), "{err}");

        let err = parse_err(
            "[database]\ndriver = \"mysql\"\nhost = \"h\"\npath = \"/a.db\"\n\
             [stdio]\nuser = \"u\"",
        );
        assert!(err.contains("\"path\""), "{err}");

        let err = parse_err("[database]\ndriver = \"sqlite\"\npth = \"/a.db\"\n[stdio]");
        assert!(err.contains("did you mean \"path\""), "{err}");
    }

    #[test]
    fn unknown_keys_are_rejected_with_suggestion() {
        let err = parse_err(
            "[database]\ndriver = \"mysql\"\nhost = \"h\"\nread_onyl = true\n\
             [stdio]\nuser = \"u\"",
        );
        assert!(err.contains("read_onyl"), "{err}");
        assert!(err.contains("did you mean \"read_only\""), "{err}");

        let err = parse_err("driver = \"sqlite\"\npath = \":memory:\"");
        assert!(err.contains("`driver` belongs under [database]"), "{err}");
    }

    #[test]
    fn misplaced_keys_report_destination() {
        let err = parse_err("host = \"h\"");
        assert!(err.contains("`host` belongs under [database]"), "{err}");

        let err = parse_err(
            "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\n\
             listen = \"127.0.0.1:1\"\n[stdio]",
        );
        assert!(err.contains("`listen` belongs under [http]"), "{err}");

        let err = parse_err(&format!(
            "[database]\ndriver = \"postgres\"\nhost = \"h\"\n\
             [http]\nlisten = \"127.0.0.1:1\"\ndatabase = \"app\"\n\
             [http.api_key.a]\nkey = \"{KEY}\"\nuser = \"u\""
        ));
        assert!(err.contains("`database` belongs under [database]"), "{err}");

        let err = parse_err("database = \"app\"");
        assert!(
            err.contains("top-level `database` must be a [database] table"),
            "{err}"
        );

        let err = parse_err(&format!(
            "[database]\ndriver = \"postgres\"\nhost = \"h\"\n\
             [http]\nlisten = \"127.0.0.1:1\"\n\
             [http.api_key.a]\nkey = \"{KEY}\"\nuser = \"u\"\n\
             [http.oauth]\nissuer = \"https://x\"\nstore = \"/s.db\"\nusers = [\"a\"]\n\
             access_token_ttl = 60\nlisten = \"127.0.0.1:2\""
        ));
        assert!(err.contains("`listen` belongs under [http]"), "{err}");
    }

    #[test]
    fn unknown_driver_is_rejected() {
        let err = parse_err("[database]\ndriver = \"oracle\"\nhost = \"h\"\n[stdio]");
        assert!(err.contains("unknown driver"), "{err}");
    }

    #[test]
    fn contradictory_tls_is_rejected() {
        let net = |s: &str| {
            parse(&format!(
                "[database]\ndriver = \"postgres\"\nhost = \"h\"\n{s}\n[stdio]\nuser = \"u\""
            ))
        };
        assert!(net("tls_insecure = true").is_err());
        assert!(net("tls_ca = \"/ca.pem\"").is_err());
        assert!(net("tls = true\ntls_ca = \"/ca.pem\"\ntls_insecure = true").is_err());
        assert!(net("tls = true\ntls_ca = \"/ca.pem\"").is_ok());
        assert!(net("tls = true\ntls_insecure = true").is_ok());
        assert!(net("").is_ok());
    }

    #[test]
    fn shipped_examples_parse() {
        // The annotated examples must stay in sync with the real schema; a
        // key rename that misses them fails here, not on a user's machine.
        for (name, text) in [
            ("mariadb", include_str!("../examples/mariadb.toml")),
            ("postgres", include_str!("../examples/postgres.toml")),
            ("sqlite", include_str!("../examples/sqlite.toml")),
        ] {
            parse_and_resolve(text, false)
                .unwrap_or_else(|error| panic!("examples/{name}.toml does not parse: {error:#}"));
        }
    }

    #[test]
    fn force_read_only_raises_the_floor_for_every_principal() {
        let config = parse_and_resolve(
            &format!(
                "[database]\ndriver = \"postgres\"\nhost = \"h\"\n\
                 [http]\nlisten = \"127.0.0.1:0\"\n\
                 [http.api_key.a]\nkey = \"{KEY}\"\nuser = \"u\""
            ),
            true,
        )
        .unwrap();
        assert!(config.database.read_only);
        assert!(http_config(config).api_keys[0].read_only);
    }
}
