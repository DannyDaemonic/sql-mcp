pub mod mysql;
pub mod postgres;
pub mod sqlite;

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Serialize;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::config::{BackendConfig, Credentials, SqliteConfig};
use crate::driver::mysql::MySqlDriver;
use crate::driver::postgres::PostgresDriver;
use crate::driver::sqlite::SqliteDriver;
use crate::http::{PrincipalKey, RequestLogin};
use crate::oauth::endpoints::SessionGrant;

/// Idle time before a TCP keepalive on a database connection. Sessions can sit
/// idle for hours, and firewalls commonly forget a quiet connection in minutes,
/// leaving the next query to hang.
const TCP_KEEPALIVE_IDLE: Duration = Duration::from_secs(60);

const BINARY_EXEC_NOTES: &str = " Binary values use 0x hex.";

/// Validate the configured trust anchors without contacting the database.
/// mysql_async also accepts a single DER certificate in place of a PEM bundle.
fn tls_ca_roots(path: &std::path::Path, allow_der: bool) -> Result<rustls::RootCertStore> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};

    let bytes =
        std::fs::read(path).with_context(|| format!("reading tls_ca {}", path.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    let add_error = || format!("adding certificate from tls_ca {}", path.display());
    for cert in CertificateDer::pem_slice_iter(&bytes) {
        let cert = cert.with_context(|| format!("parsing tls_ca {}", path.display()))?;
        roots.add(cert).with_context(add_error)?;
    }
    if roots.is_empty() && allow_der && !bytes.is_empty() {
        roots
            .add(CertificateDer::from(bytes))
            .with_context(add_error)?;
    }
    anyhow::ensure!(
        !roots.is_empty(),
        "tls_ca {} contains no certificates",
        path.display()
    );
    Ok(roots)
}

pub(crate) struct BackendMetadata {
    introspection_hint: &'static str,
    exec_notes: &'static str,
    read_only_state: &'static str,
    writable_state: &'static str,
}

pub(crate) struct BackendProfile {
    name: &'static str,
    metadata: &'static BackendMetadata,
}

/// The driver discarded its connection and already reported the lost state.
/// A pooled caller should relinquish the slot before the next call.
#[derive(Debug)]
pub(crate) struct ConnectionLost(String);

impl std::fmt::Display for ConnectionLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConnectionLost {}

impl BackendProfile {
    pub(crate) fn name(&self) -> &'static str {
        self.name
    }

    pub(crate) fn introspection_hint(&self) -> &'static str {
        self.metadata.introspection_hint
    }

    pub(crate) fn exec_notes(&self) -> &'static str {
        self.metadata.exec_notes
    }

    pub(crate) fn lost_state(&self, read_only: bool) -> String {
        let state = if read_only {
            self.metadata.read_only_state
        } else {
            self.metadata.writable_state
        };
        format!("connection-local state was lost ({state})")
    }

    pub(crate) fn connection_lost(&self, read_only: bool) -> ConnectionLost {
        ConnectionLost(format!(
            "database connection lost; it will be re-established on the next \
             call with fresh session state; {}",
            self.lost_state(read_only)
        ))
    }
}

static MYSQL_METADATA: BackendMetadata = BackendMetadata {
    introspection_hint: "SHOW TABLES, DESCRIBE <table>, SHOW CREATE TABLE <table>, and information_schema",
    exec_notes: BINARY_EXEC_NOTES,
    read_only_state: "USE, SET/session variables, prepared statements, transactions, and session locks",
    writable_state: "USE, SET/session variables, prepared statements, temporary tables, transactions, and session locks",
};

static POSTGRES_METADATA: BackendMetadata = BackendMetadata {
    introspection_hint: "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public', and pg_catalog views such as pg_tables and pg_indexes",
    exec_notes: " Every value is returned as text (PostgreSQL renders it; bytea arrives as \\x-prefixed hex); cast or parse as needed; last_insert_id is never set, use INSERT ... RETURNING. All statements of one call run in a single transaction: if any statement fails, the whole call's effects are rolled back (explicit BEGIN/COMMIT overrides this). COPY FROM STDIN and COPY TO STDOUT are not supported; use INSERT and SELECT.",
    read_only_state: "SET/session parameters, prepared statements, transactions, LISTEN state, and session locks",
    writable_state: "SET/session parameters, prepared statements, temporary tables, transactions, LISTEN state, and session locks",
};

static SQLITE_METADATA: BackendMetadata = BackendMetadata {
    introspection_hint: "SELECT name, sql FROM sqlite_master, PRAGMA table_info(<table>), and PRAGMA database_list",
    exec_notes: BINARY_EXEC_NOTES,
    read_only_state: "temporary objects, connection-local PRAGMAs, and transactions",
    writable_state: "temporary objects, connection-local PRAGMAs, and transactions",
};

pub(crate) static MYSQL_PROFILE: BackendProfile = BackendProfile {
    name: "mysql",
    metadata: &MYSQL_METADATA,
};

pub(crate) static MARIADB_PROFILE: BackendProfile = BackendProfile {
    name: "mariadb",
    metadata: &MYSQL_METADATA,
};

pub(crate) static POSTGRES_PROFILE: BackendProfile = BackendProfile {
    name: "postgres",
    metadata: &POSTGRES_METADATA,
};

pub(crate) static SQLITE_PROFILE: BackendProfile = BackendProfile {
    name: "sqlite",
    metadata: &SQLITE_METADATA,
};

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_rows: u64,
    pub max_cell_bytes: u64,
    pub max_response_bytes: u64,
}

#[derive(Debug, Serialize)]
pub struct QueryOutput {
    pub result_sets: Vec<ResultSet>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ResultSet {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows_affected: Option<u64>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_insert_id: Option<i64>,

    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// Local worker cancellation is immediate. The store is authoritative
/// for grant expiry and revocation, including changes in other processes.
#[derive(Clone, Default)]
pub(crate) struct SessionAccess {
    pub cancel: CancellationToken,
    pub request_cancel: CancellationToken,
    pub grant: Option<Arc<SessionGrant>>,
    pub login: Option<RequestLogin>,
}

impl SessionAccess {
    pub(crate) fn for_request(&self, request_cancel: CancellationToken) -> Self {
        Self {
            cancel: self.cancel.clone(),
            request_cancel,
            grant: self.grant.clone(),
            login: None,
        }
    }

    fn check_cancelled(&self) -> Result<()> {
        anyhow::ensure!(
            !self.cancel.is_cancelled(),
            "MCP session closed; this statement was not executed"
        );
        anyhow::ensure!(
            !self.request_cancel.is_cancelled(),
            "MCP request cancelled; this statement was not executed"
        );
        Ok(())
    }

    pub(crate) async fn cancelled(&self) -> anyhow::Error {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => {
                anyhow::anyhow!("MCP session closed; this statement was not executed")
            }
            _ = self.request_cancel.cancelled() => {
                anyhow::anyhow!("MCP request cancelled; this statement was not executed")
            }
        }
    }

    fn check_blocking(&self) -> Result<()> {
        self.check_cancelled()?;
        if let Some(grant) = &self.grant {
            grant.check()?;
            self.check_cancelled()?;
        }
        Ok(())
    }

    async fn check(&self) -> Result<()> {
        self.check_cancelled()?;
        if let Some(grant) = &self.grant {
            let grant = Arc::clone(grant);
            tokio::task::spawn_blocking(move || grant.check())
                .await
                .context("checking the SQL session grant")??;
            self.check_cancelled()?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
pub trait Driver: Send + Sync {
    fn name(&self) -> &'static str;

    fn introspection_hint(&self) -> &'static str;

    fn exec_notes(&self) -> &'static str;

    /// Report an already known connection loss without waiting or doing I/O.
    fn connection_closed(&self) -> bool {
        false
    }

    fn enforces_read_only_at_connection(&self) -> bool {
        false
    }

    async fn assert_read_only(&self) -> Result<()>;

    async fn exec(&self, sql: &str, limits: Limits, access: &SessionAccess) -> Result<QueryOutput>;
}

// A process-unique name for a shared-cache in-memory database. Unique per factory so that
// parallel test factories (and any future multi-database process) never collide on one name;
// in production there is exactly one such factory.
fn next_memory_uri() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("file:sqlmcp-mem-{n}?mode=memory&cache=shared")
}

pub(crate) enum OAuthLoginError {
    Authentication(anyhow::Error),
    ReadOnly(anyhow::Error),
}

impl From<anyhow::Error> for OAuthLoginError {
    fn from(error: anyhow::Error) -> Self {
        Self::Authentication(error)
    }
}

#[derive(Clone)]
pub struct DriverFactory {
    backend: BackendConfig,
    profile: &'static BackendProfile,

    // For sqlite `:memory:`, the internal shared-cache URI every connection (the keeper
    // and each session) opens so they share one in-memory database. `None` for backends
    // whose data lives outside any single connection (file sqlite, network).
    memory_uri: Option<String>,
}

impl DriverFactory {
    pub fn new(backend: BackendConfig) -> Self {
        let profile = match &backend {
            BackendConfig::Mysql(_) => &MYSQL_PROFILE,
            BackendConfig::Mariadb(_) => &MARIADB_PROFILE,
            BackendConfig::Postgres(_) => &POSTGRES_PROFILE,
            BackendConfig::Sqlite(_) => &SQLITE_PROFILE,
        };
        let memory_uri = match &backend {
            BackendConfig::Sqlite(cfg) if cfg.is_memory() => Some(next_memory_uri()),
            _ => None,
        };
        Self {
            backend,
            profile,
            memory_uri,
        }
    }

    pub fn name(&self) -> &'static str {
        self.profile.name()
    }

    /// Whether this backend's database exists only as long as a connection holds it open,
    /// so the server must keep a dedicated keeper connection alive for the process lifetime.
    /// True only for sqlite `:memory:`: its shared-cache in-memory database is destroyed when
    /// its last connection closes. This is about database lifetime, not session sharing;
    /// sessions still get their own ordinary connections.
    pub fn requires_lifetime_keeper(&self) -> bool {
        self.memory_uri.is_some()
    }

    pub fn sqlite_config(&self) -> Option<&SqliteConfig> {
        match &self.backend {
            BackendConfig::Sqlite(config) => Some(config),
            _ => None,
        }
    }

    /// The persistent grant binding uses the canonical SQLite path so a
    /// restored backup at that path can reuse the same OAuth store.
    pub fn oauth_target(&self) -> Result<serde_json::Value> {
        Ok(match &self.backend {
            BackendConfig::Sqlite(config) if config.is_memory() => {
                serde_json::json!(["sqlite-memory"])
            }
            BackendConfig::Sqlite(config) => {
                let path = config.path.canonicalize().with_context(|| {
                    format!("resolving OAuth SQLite database {}", config.path.display())
                })?;
                serde_json::json!(["sqlite-file", path.to_string_lossy()])
            }
            BackendConfig::Mysql(net)
            | BackendConfig::Mariadb(net)
            | BackendConfig::Postgres(net) => {
                // OAuth-only deployments have no startup credentials. Check local
                // TLS settings before opening or changing the grant store.
                if let Some(ca) = &net.tls_ca {
                    tls_ca_roots(ca, !matches!(self.backend, BackendConfig::Postgres(_)))?;
                }
                let port = net.port.unwrap_or(match &self.backend {
                    BackendConfig::Postgres(_) => 5432,
                    _ => 3306,
                });
                serde_json::json!([
                    self.name(),
                    net.host,
                    port,
                    net.database,
                    net.tls,
                    net.tls_insecure,
                    net.tls_ca.as_ref().map(|path| path.to_string_lossy())
                ])
            }
        })
    }

    pub fn should_create_sqlite_file(&self) -> bool {
        self.sqlite_config()
            .is_some_and(|config| !config.is_memory() && config.create && !config.path.exists())
    }

    /// Open a connection as one principal. `credentials` is `None` only for
    /// sqlite, which has no accounts; the network backends require it (the
    /// config layer guarantees every network principal carries credentials).
    pub async fn connect_as(
        &self,
        credentials: Option<&Credentials>,
        read_only: bool,
    ) -> Result<Arc<dyn Driver>> {
        self.connect_with_purpose(credentials, read_only, false)
            .await
    }

    /// Bound network setup, including read-only checks. This deadline never
    /// applies to user SQL, SQLite, or the shorter OAuth sign-in deadline.
    pub(crate) async fn with_setup_deadline<T>(
        &self,
        setup: impl Future<Output = Result<T>>,
    ) -> Result<T> {
        if matches!(self.backend, BackendConfig::Sqlite(_)) {
            return setup.await;
        }
        tokio::time::timeout(Duration::from_secs(30), setup)
            .await
            .context("database connection setup timed out after 30 seconds")?
    }

    // Startup and stdio lend a credential. HTTP passes an owned credential
    // so the driver can wipe it as soon as it builds the client options.
    async fn connect_with_purpose(
        &self,
        credentials: Option<impl std::borrow::Borrow<Credentials>>,
        read_only: bool,
        oauth: bool,
    ) -> Result<Arc<dyn Driver>> {
        let need_credentials = || {
            anyhow::anyhow!(
                "internal error: no database credentials bound to this {} connection",
                self.profile.name()
            )
        };
        Ok(match &self.backend {
            BackendConfig::Mysql(net) | BackendConfig::Mariadb(net) => {
                let credentials = credentials.ok_or_else(need_credentials)?;
                Arc::new(
                    MySqlDriver::connect(net, credentials, self.profile, read_only, oauth).await?,
                )
            }
            BackendConfig::Postgres(net) => {
                let credentials = credentials.ok_or_else(need_credentials)?;
                Arc::new(
                    PostgresDriver::connect(net, credentials, self.profile, read_only, oauth)
                        .await?,
                )
            }
            BackendConfig::Sqlite(config) => Arc::new(SqliteDriver::connect(
                config,
                self.profile,
                read_only,
                self.memory_uri.as_deref(),
            )?),
        })
    }

    pub(crate) async fn verify_oauth_login(
        &self,
        credentials: &Credentials,
        read_only: bool,
    ) -> Result<(), OAuthLoginError> {
        match &self.backend {
            BackendConfig::Postgres(net) => {
                postgres::auth::verify_oauth(net, credentials, read_only).await
            }
            BackendConfig::Mysql(net) | BackendConfig::Mariadb(net) => {
                mysql::oauth::verify(net, credentials, read_only).await
            }
            BackendConfig::Sqlite(_) => {
                Err(anyhow::anyhow!("SQLite has no network credentials").into())
            }
        }
    }

    pub fn new_http_session(
        self: &Arc<Self>,
        pool: Arc<ConnectionPool>,
        principal: PrincipalKey,
        read_only: bool,
    ) -> Arc<dyn Driver> {
        let source = if matches!(self.backend, BackendConfig::Sqlite(_)) {
            None
        } else {
            Some(LoginSource::Http(principal))
        };
        SessionDriver::new(Arc::clone(self), pool, source, read_only)
    }

    /// Stdio has no incoming bearer secret. Keep exactly the startup credential
    /// and reuse the already validated connection until it fails.
    pub fn stdio_session(
        self: &Arc<Self>,
        driver: Arc<dyn Driver>,
        credentials: Option<Credentials>,
        read_only: bool,
    ) -> Result<Arc<dyn Driver>> {
        let Some(credentials) = credentials else {
            return Ok(driver);
        };
        let pool = ConnectionPool::new(1, None);
        let session = SessionDriver::new(
            self.clone(),
            pool.clone(),
            Some(LoginSource::Stdio(credentials)),
            read_only,
        );
        pool.reserve(&session)?;
        *session.state.try_lock().expect("new stdio session") = SessionState::Connected(driver);
        pool.set_idle_since(session.id, Some(Instant::now()));
        Ok(session)
    }

    fn introspection_hint(&self) -> &'static str {
        self.profile.introspection_hint()
    }

    fn exec_notes(&self) -> &'static str {
        self.profile.exec_notes()
    }

    fn lost_state(&self, read_only: bool) -> String {
        self.profile.lost_state(read_only)
    }
}

pub struct ConnectionPool {
    max: usize,
    eviction_grace: Option<Duration>,
    next_id: std::sync::atomic::AtomicU64,
    state: StdMutex<PoolState>,
}

#[derive(Default)]
struct PoolState {
    entries: HashMap<u64, PoolEntry>,
    verifying: usize,
}

// Track only reserved and connected slots. Sharing the connection state
// lets the pool retire an idle connection without owning the SessionDriver,
// whose destructor needs the pool lock.
struct PoolEntry {
    state: Arc<Mutex<SessionState>>,
    idle_since: Option<Instant>,
}

enum SessionLoss {
    Disconnected,
    Evicted(Duration),
}

impl PoolEntry {
    fn try_retire(&self, reason: SessionLoss) -> bool {
        if self.idle_since.is_none() {
            return false;
        }
        // SQL locks its state before taking the pool lock. Never wait for
        // that state while holding the pool lock.
        let Ok(mut state) = self.state.try_lock() else {
            return false;
        };
        let SessionState::Connected(driver) = &*state else {
            return false;
        };
        if matches!(reason, SessionLoss::Disconnected) && !driver.connection_closed() {
            return false;
        }
        *state = SessionState::Lost(reason);
        true
    }
}

impl PoolState {
    fn has_capacity(&mut self, max: usize) -> bool {
        if self.verifying + self.entries.len() >= max {
            self.entries
                .retain(|_, entry| !entry.try_retire(SessionLoss::Disconnected));
        }
        self.verifying + self.entries.len() < max
    }

    fn evict_oldest(&mut self, now: Instant, grace: Duration) -> bool {
        let mut candidates: Vec<_> = self
            .entries
            .iter()
            .filter_map(|(&id, entry)| Some((entry.idle_since?, id)))
            .filter(|(since, _)| now.duration_since(*since) >= grace)
            .collect();
        candidates.sort_unstable();
        for (since, id) in candidates {
            if self.entries[&id].try_retire(SessionLoss::Evicted(now.duration_since(since))) {
                self.entries.remove(&id);
                return true;
            }
        }
        false
    }
}

/// A short-lived database slot borrowed by a sign-in. Dropping the verification
/// future on completion, timeout, or disconnect returns the slot to the pool.
pub(crate) struct VerificationSlot<'a>(&'a ConnectionPool);

impl Drop for VerificationSlot<'_> {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().verifying -= 1;
    }
}

impl ConnectionPool {
    pub fn new(max: usize, eviction_grace: Option<Duration>) -> Arc<Self> {
        Arc::new(Self {
            max,
            eviction_grace,
            next_id: std::sync::atomic::AtomicU64::new(1),
            state: StdMutex::default(),
        })
    }

    pub(crate) fn try_reserve_verification(&self) -> Option<VerificationSlot<'_>> {
        const MAX_CONCURRENT_VERIFICATIONS: usize = 8;
        let mut state = self.state.lock().unwrap();
        if state.verifying >= MAX_CONCURRENT_VERIFICATIONS || !state.has_capacity(self.max) {
            return None;
        }
        state.verifying += 1;
        Some(VerificationSlot(self))
    }

    fn allocate_id(&self) -> u64 {
        use std::sync::atomic::Ordering;

        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn reserve(&self, session: &SessionDriver) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        if state.has_capacity(self.max)
            || self
                .eviction_grace
                .is_some_and(|grace| state.evict_oldest(now, grace))
        {
            state.entries.insert(
                session.id,
                PoolEntry {
                    state: Arc::clone(&session.state),
                    idle_since: None,
                },
            );
            return Ok(());
        }

        let retry_after = self.eviction_grace.and_then(|grace| {
            state
                .entries
                .values()
                .filter_map(|entry| entry.idle_since)
                .map(|since| grace.saturating_sub(now.duration_since(since)))
                .min()
        });
        match (self.eviction_grace, retry_after) {
            (None, _) => anyhow::bail!(
                "database session unavailable: all {} sql-mcp connection slots are in use \
                 and pressure eviction is disabled; this statement was not executed, retry later",
                self.max
            ),
            (_, Some(wait)) => anyhow::bail!(
                "database session unavailable: all {} sql-mcp connection slots are in use; \
                 the oldest idle session becomes eligible for eviction in about {} seconds; \
                 this statement was not executed, retry later",
                self.max,
                wait.as_secs().max(1)
            ),
            (_, None) => anyhow::bail!(
                "database session unavailable: all {} sql-mcp connection slots are executing; \
                 this statement was not executed, retry later",
                self.max
            ),
        }
    }

    fn set_idle_since(&self, id: u64, since: Option<Instant>) {
        self.state
            .lock()
            .unwrap()
            .entries
            .get_mut(&id)
            .expect("reserved connection slot")
            .idle_since = since;
    }

    fn release(&self, id: u64) {
        self.state.lock().unwrap().entries.remove(&id);
    }
}

struct PoolUse<'a> {
    pool: &'a ConnectionPool,
    id: u64,
    connected: bool,
}

impl Drop for PoolUse<'_> {
    fn drop(&mut self) {
        if self.connected {
            self.pool.set_idle_since(self.id, Some(Instant::now()));
        } else {
            self.pool.release(self.id);
        }
    }
}

enum SessionState {
    Empty,
    Connected(Arc<dyn Driver>),
    Lost(SessionLoss),
}

enum LoginSource {
    Http(PrincipalKey),
    Stdio(Credentials),
}

struct SessionDriver {
    factory: Arc<DriverFactory>,
    pool: Arc<ConnectionPool>,
    id: u64,
    source: Option<LoginSource>,
    read_only: bool,
    state: Arc<Mutex<SessionState>>,
}

impl SessionDriver {
    fn new(
        factory: Arc<DriverFactory>,
        pool: Arc<ConnectionPool>,
        source: Option<LoginSource>,
        read_only: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            factory,
            id: pool.allocate_id(),
            pool,
            source,
            read_only,
            state: Arc::new(Mutex::new(SessionState::Empty)),
        })
    }
}

impl Drop for SessionDriver {
    fn drop(&mut self) {
        self.pool.release(self.id);
    }
}

#[async_trait::async_trait]
impl Driver for SessionDriver {
    fn name(&self) -> &'static str {
        self.factory.name()
    }

    fn introspection_hint(&self) -> &'static str {
        self.factory.introspection_hint()
    }

    fn exec_notes(&self) -> &'static str {
        self.factory.exec_notes()
    }

    async fn assert_read_only(&self) -> Result<()> {
        Ok(())
    }

    async fn exec(&self, sql: &str, limits: Limits, access: &SessionAccess) -> Result<QueryOutput> {
        // Take ownership before waiting. Even if the future is cancelled in
        // the queue, no rmcp context clone can retain the key.
        let login = match &self.source {
            Some(LoginSource::Http(owner)) => Some(
                access
                    .login
                    .as_ref()
                    .context("missing request login")?
                    .take_for(owner)?,
            ),
            _ => None,
        };
        // rmcp dispatches concurrent calls into separate tasks. Retiring a
        // session or cancelling a request must stop calls waiting for a
        // connection or a previous call.
        let mut state = tokio::select! {
            biased;
            error = access.cancelled() => return Err(error),
            state = self.state.lock() => state,
        };
        if let SessionState::Lost(reason) = &*state {
            let detail = match reason {
                SessionLoss::Disconnected => "database connection lost while idle".to_owned(),
                SessionLoss::Evicted(idle_for) => format!(
                    "database session was evicted after {} seconds idle to free connection capacity",
                    idle_for.as_secs()
                ),
            };
            *state = SessionState::Empty;
            return Err(anyhow::anyhow!(
                "{detail}; this statement was not executed; {}; \
                 a fresh database session will be established on the next call",
                self.factory.lost_state(self.read_only)
            ));
        }
        let mut pool_use = PoolUse {
            pool: &self.pool,
            id: self.id,
            connected: false,
        };
        if matches!(*state, SessionState::Empty) {
            // A queued call may be the one that opens a connection. Recheck
            // before it can evict a victim or present credentials to the DB.
            access.check().await?;
            self.pool.reserve(self)?;
            let connect = async {
                let driver = if let Some(login) = login {
                    self.factory
                        .connect_with_purpose(
                            Some(login.open()?),
                            self.read_only,
                            access.grant.is_some(),
                        )
                        .await?
                } else {
                    let credentials = match &self.source {
                        Some(LoginSource::Stdio(creds)) => Some(creds),
                        _ => None,
                    };
                    self.factory.connect_as(credentials, self.read_only).await?
                };
                // Read-only is an assertion about the account, re-verified on every
                // fresh connection: grants can change between sign-in (or startup
                // validation) and the moment this session actually connects.
                if self.read_only && !driver.enforces_read_only_at_connection() {
                    driver
                        .assert_read_only()
                        .await
                        .context("verifying the read-only database account for this session")?;
                }
                Ok::<_, anyhow::Error>(driver)
            };
            let driver = tokio::select! {
                biased;
                error = access.cancelled() => return Err(error),
                driver = self.factory.with_setup_deadline(connect) => driver?,
            };
            *state = SessionState::Connected(driver);
        } else {
            drop(login);
            self.pool.set_idle_since(self.id, None);
        }
        pool_use.connected = true;
        let SessionState::Connected(driver) = &*state else {
            unreachable!("session connected above")
        };
        let result = driver.exec(sql, limits, access).await;
        if let Err(error) = &result
            && error.is::<ConnectionLost>()
        {
            *state = SessionState::Empty;
            pool_use.connected = false;
        }
        result
    }
}

pub(crate) fn cap_cell(value: serde_json::Value, max_cell_bytes: u64) -> serde_json::Value {
    let serde_json::Value::String(s) = &value else {
        return value;
    };
    if max_cell_bytes == 0 || s.len() as u64 <= max_cell_bytes {
        return value;
    }
    let total = s.len();
    let mut end = max_cell_bytes as usize;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    serde_json::Value::String(format!(
        "{}\u{2026}[truncated; {total} bytes total]",
        &s[..end]
    ))
}

pub(crate) fn estimate_bytes(value: &serde_json::Value) -> u64 {
    use serde_json::Value as J;
    let len = match value {
        J::Null => 4,
        J::Bool(_) => 5,
        J::Number(n) => n.to_string().len(),
        J::String(s) => s.len() + 2,

        J::Array(_) | J::Object(_) => 16,
    };
    len as u64 + 1
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

pub(crate) fn float_to_json(f: f64) -> serde_json::Value {
    serde_json::Number::from_f64(f)
        .map(serde_json::Value::Number)
        .unwrap_or_else(|| serde_json::Value::String(f.to_string()))
}

#[cfg(test)]
mod tests {
    use super::{BackendConfig, DriverFactory, cap_cell};
    use crate::config::SqliteConfig;

    fn sqlite_factory(toml: &str) -> DriverFactory {
        let config: SqliteConfig = toml::from_str(toml).unwrap();
        DriverFactory::new(BackendConfig::Sqlite(config))
    }

    #[tokio::test]
    async fn stalled_handshake_releases_slot_and_allows_a_fresh_attempt() -> anyhow::Result<()> {
        use super::{ConnectionPool, Limits, PrincipalKey, RequestLogin, SessionAccess};
        use crate::config::Credentials;
        use crate::oauth::crypto::ApiLogin;
        use std::sync::Arc;
        use std::time::Duration;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let net = toml::from_str(&format!("host = '127.0.0.1'\nport = {port}"))?;
        let factory = Arc::new(DriverFactory::new(BackendConfig::Postgres(net)));
        let owner = PrincipalKey::ApiKey("test".into());
        let login = ApiLogin::seal(
            "test",
            &Credentials {
                user: "test".into(),
                password: "test".into(),
            },
        )?;
        let pool = ConnectionPool::new(1, None);
        let session = factory.new_http_session(pool.clone(), owner.clone(), false);
        let limits = Limits {
            max_rows: 1,
            max_cell_bytes: 100,
            max_response_bytes: 100,
        };
        for _ in 0..2 {
            let access = SessionAccess {
                login: Some(RequestLogin::new(owner.clone(), login.for_request("test"))),
                ..Default::default()
            };
            let mut call = session.exec("SELECT 1", limits, &access);
            let (_socket, _) = tokio::select! {
                accepted = listener.accept() => accepted?,
                result = &mut call => panic!("unexpected completion: {result:?}"),
            };
            assert!(pool.try_reserve_verification().is_none());
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(31)).await;
            let err = call.await.unwrap_err();
            tokio::time::resume();
            assert!(err.to_string().contains("setup timed out"), "{err:#}");
            assert!(pool.try_reserve_verification().is_some());
        }
        Ok(())
    }

    #[test]
    fn network_verification_and_mcp_sessions_share_the_connection_limit() {
        use super::{ConnectionPool, SessionDriver};
        use std::sync::Arc;

        let pool = ConnectionPool::new(1, None);
        let factory = Arc::new(sqlite_factory("path = \":memory:\""));
        let session = SessionDriver::new(factory, Arc::clone(&pool), None, false);
        let verification = pool.try_reserve_verification().unwrap();
        assert!(pool.reserve(&session).is_err());
        drop(verification);
        pool.reserve(&session).unwrap();
        assert!(pool.try_reserve_verification().is_none());
        drop(session);
        assert!(pool.try_reserve_verification().is_some());
    }

    #[tokio::test]
    async fn abandoned_calls_release_login_even_with_a_cloned_context() {
        use super::{
            ConnectionPool, Driver, Limits, LoginSource, PrincipalKey, RequestLogin, SessionAccess,
            SessionDriver,
        };
        use crate::oauth::crypto::{SealedLogin, new_dek};
        use std::sync::Arc;
        use std::time::Duration;

        let owner = PrincipalKey::ApiKey("test".into());
        let session = SessionDriver::new(
            Arc::new(sqlite_factory(r#"path = ":memory:""#)),
            ConnectionPool::new(1, None),
            Some(LoginSource::Http(owner.clone())),
            false,
        );
        let limits = Limits {
            max_rows: 0,
            max_cell_bytes: 0,
            max_response_bytes: 0,
        };
        let access_for_call = || SessionAccess {
            login: Some(RequestLogin::new(
                owner.clone(),
                SealedLogin::oauth(new_dek(), vec![], "user".into()),
            )),
            ..Default::default()
        };

        let busy = session.state.lock().await;
        let access = access_for_call();
        let copy = access.clone();
        let mut queued = Box::pin(session.exec("SELECT 1", limits, &access));
        assert!(futures_util::poll!(&mut queued).is_pending());
        access.request_cancel.cancel();
        assert!(queued.await.is_err());
        assert!(copy.login.unwrap().take_for(&owner).is_err());

        let access = access_for_call();
        let queued = session.exec("SELECT 1", limits, &access);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), queued)
                .await
                .is_err()
        );
        assert!(access.login.unwrap().take_for(&owner).is_err());
        drop(busy);

        // Opening malformed ciphertext must consume the key and return the slot.
        let access = access_for_call();
        assert!(session.exec("SELECT 1", limits, &access).await.is_err());
        assert!(access.login.unwrap().take_for(&owner).is_err());
        assert!(session.pool.try_reserve_verification().is_some());
    }

    #[tokio::test]
    async fn retiring_a_session_stops_queued_sql() {
        use super::{ConnectionPool, Driver, Limits, SessionAccess, SessionDriver};
        use std::sync::Arc;

        let access = SessionAccess::default();
        let session = SessionDriver::new(
            Arc::new(sqlite_factory(r#"path = ":memory:""#)),
            ConnectionPool::new(1, None),
            None,
            false,
        );
        let _busy = session.state.lock().await;
        let limits = Limits {
            max_rows: 0,
            max_cell_bytes: 0,
            max_response_bytes: 0,
        };
        let mut queued = std::pin::pin!(session.exec("COMMIT", limits, &access));
        assert!(futures_util::poll!(&mut queued).is_pending());
        access.cancel.cancel();
        assert!(matches!(
            futures_util::poll!(queued),
            std::task::Poll::Ready(Err(_))
        ));
    }

    #[tokio::test]
    async fn cancelling_a_request_stops_queued_sql_without_retiring_the_session() {
        use super::{
            ConnectionPool, Driver, Limits, SessionAccess, SessionDriver, SessionLoss, SessionState,
        };
        use std::sync::Arc;
        use tokio_util::sync::CancellationToken;

        let access = SessionAccess::default();
        let session = SessionDriver::new(
            Arc::new(sqlite_factory(r#"path = ":memory:""#)),
            ConnectionPool::new(1, None),
            None,
            false,
        );
        let limits = Limits {
            max_rows: 0,
            max_cell_bytes: 0,
            max_response_bytes: 0,
        };
        let busy = session.state.lock().await;
        let request_cancel = CancellationToken::new();
        let request_access = access.for_request(request_cancel.clone());
        let mut queued = std::pin::pin!(session.exec(
            "CREATE TABLE should_not_exist(n)",
            limits,
            &request_access
        ));
        assert!(futures_util::poll!(&mut queued).is_pending());
        request_cancel.cancel();
        let error = match futures_util::poll!(queued) {
            std::task::Poll::Ready(Err(error)) => error.to_string(),
            other => panic!("expected cancelled queued call to fail, got {other:?}"),
        };
        assert!(error.contains("cancelled"), "{error}");
        drop(busy);

        // The session itself remains usable for later calls.
        let out = session.exec("SELECT 1", limits, &access).await.unwrap();
        assert_eq!(out.result_sets[0].rows[0][0], serde_json::json!(1));

        // A pre-cancelled request must not swallow a pending SessionState::Lost notice.
        *session.state.lock().await = SessionState::Lost(SessionLoss::Disconnected);
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let err = session
            .exec("SELECT 1", limits, &access.for_request(cancelled))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("cancelled"), "{err}");
        let lost = session
            .exec("SELECT 1", limits, &access)
            .await
            .unwrap_err()
            .to_string();
        assert!(lost.contains("lost while idle"), "{lost}");
    }

    #[test]
    fn recorded_oauth_target_survives_replacing_the_sqlite_file() -> anyhow::Result<()> {
        let dir = tempfile::tempdir()?;
        let app = dir.path().canonicalize()?.join("app.db");
        std::fs::write(&app, "")?;
        let config = format!("path = {app:?}");
        let recorded = sqlite_factory(&config).oauth_target()?;
        assert_eq!(
            recorded,
            serde_json::json!(["sqlite-file", app.to_string_lossy()])
        );

        // Keep the original so its inode cannot be reused.
        std::fs::rename(&app, dir.path().join("original.db"))?;
        std::fs::write(&app, "")?;
        assert_eq!(sqlite_factory(&config).oauth_target()?, recorded);
        Ok(())
    }

    #[tokio::test]
    async fn queued_writes_recheck_the_grant_before_the_monitor_runs() -> anyhow::Result<()> {
        use super::{ConnectionPool, Driver, Limits, SessionAccess, SessionDriver, SessionGrant};
        use crate::oauth::store::{NewSession, Store, StoreLimits, now_secs};
        use std::sync::Arc;

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("store.db");
        let app = dir.path().join("app.db");
        let database = rusqlite::Connection::open(&app)?;
        database.execute("CREATE TABLE writes (n)", [])?;
        let factory = Arc::new(sqlite_factory(&format!("path = {app:?}")));
        let store = Arc::new(Store::open(
            &path,
            StoreLimits::default(),
            "test",
            factory.sqlite_config(),
            None,
        )?);
        store.register_client("client", None, &[])?;
        let other = rusqlite::Connection::open(&path)?;
        for (i, (retire, reason)) in [
            (
                "UPDATE sessions SET access_expires_at = 0, refresh_expires_at = 0",
                "grant retired",
            ),
            ("DELETE FROM sessions", "grant retired"),
            // Not knowing is as final as a no, but must not claim to be one.
            (
                "ALTER TABLE sessions RENAME TO unavailable",
                "could not check OAuth access",
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let hash = [i as u8; 32];
            store.create_session(NewSession {
                signed_in_at: now_secs(),
                deadline: None,
                client_id: "client",
                username: "alice",
                read_only: false,
                access_hash: &hash,
                refresh_hash: &hash,
                refresh_family_hash: &hash,
                wrap_salt: &[],
                dek_wrap_access: &[],
                dek_wrap_refresh: &[],
                cred_ciphertext: &[],
                access_ttl: 60,
                refresh_ttl: 600,
            })?;
            let access = SessionAccess {
                grant: Some(Arc::new(SessionGrant {
                    principal_id: store.lookup_access(&hash)?.unwrap().principal_id,
                    read_only: false,
                    store: Arc::clone(&store),
                })),
                ..Default::default()
            };
            let session = SessionDriver::new(
                Arc::clone(&factory),
                ConnectionPool::new(1, None),
                None,
                false,
            );
            let limits = Limits {
                max_rows: 0,
                max_cell_bytes: 0,
                max_response_bytes: 0,
            };
            session.exec("SELECT 1", limits, &access).await?;
            let busy = session.state.lock().await;
            let mut queued =
                std::pin::pin!(session.exec("INSERT INTO writes VALUES (1)", limits, &access));
            assert!(futures_util::poll!(&mut queued).is_pending());
            other.execute(retire, [])?;
            drop(busy);
            assert!(queued.await.unwrap_err().to_string().contains(reason));
            assert_eq!(
                database.query_row("SELECT count(*) FROM writes", [], |row| row
                    .get::<_, i64>(0))?,
                0
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn memory_database_survives_session_churn_and_is_isolated_per_factory() {
        let factory = sqlite_factory(r#"path = ":memory:""#);
        let other = sqlite_factory(r#"path = ":memory:""#);
        let access = super::SessionAccess::default();
        let _keeper = if factory.requires_lifetime_keeper() {
            Some(factory.connect_as(None, false).await.unwrap())
        } else {
            None
        };
        let limits = super::Limits {
            max_rows: 0,
            max_cell_bytes: 0,
            max_response_bytes: 0,
        };
        let first = factory.connect_as(None, false).await.unwrap();
        first
            .exec("CREATE TABLE t AS SELECT 42 AS n", limits, &access)
            .await
            .unwrap();
        drop(first);

        let next = factory.connect_as(None, false).await.unwrap();
        let out = next.exec("SELECT n FROM t", limits, &access).await.unwrap();
        assert_eq!(out.result_sets[0].rows[0][0], 42);
        let separate = other.connect_as(None, false).await.unwrap();
        separate
            .exec("CREATE TABLE t(n)", limits, &access)
            .await
            .unwrap();
    }

    #[test]
    fn cap_cell_truncates_at_char_boundary_and_marks() {
        // `\u{00E9}` is 2 bytes, spanning indices 9 and 10, so a cap of 10 lands mid-character.
        let long = format!("{}\u{00E9} tail", "x".repeat(9));
        let capped = cap_cell(serde_json::Value::String(long.clone()), 10);
        let serde_json::Value::String(s) = capped else {
            panic!("expected string");
        };

        // The cut backs up to byte 9 (the boundary before `\u{00E9}`); the marker still
        // reports the full original length, 16 = 9 + 2 + len(" tail").
        assert!(
            s.starts_with("xxxxxxxxx\u{2026}[truncated; 16 bytes total]"),
            "{s}"
        );

        // Below the cap, and with the cap disabled (0): returned unchanged.
        let v = serde_json::Value::String("short".into());
        assert_eq!(cap_cell(v.clone(), 10), v);
        let big = serde_json::Value::String("y".repeat(100));
        assert_eq!(cap_cell(big.clone(), 0), big);
    }
}
