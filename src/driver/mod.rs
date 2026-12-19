pub mod mysql;
pub mod postgres;
mod sessions;
pub mod sqlite;

pub(crate) use sessions::{ConnectionPool, Identity, PrincipalKey, SessionDriver};

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::config::{BackendConfig, Credentials, SqliteConfig};
use crate::driver::mysql::MySqlDriver;
use crate::driver::postgres::PostgresDriver;
use crate::driver::sqlite::SqliteDriver;
use crate::http::RequestLogin;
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

    pub(crate) fn lost_before_dispatch(&self, read_only: bool) -> ConnectionLost {
        ConnectionLost(format!(
            "database connection lost; this statement was not executed; {}",
            self.lost_state(read_only)
        ))
    }

    pub(crate) fn connection_lost(&self, read_only: bool) -> ConnectionLost {
        ConnectionLost(format!(
            "database connection lost; the outcome of the last statement may be unknown; {}",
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
    pub(crate) dispatched: Arc<AtomicBool>,
}

impl SessionAccess {
    pub(crate) fn for_request(&self, request_cancel: CancellationToken) -> Self {
        Self {
            request_cancel,
            grant: self.grant.clone(),
            login: self.login.clone(),
            ..Default::default()
        }
    }

    // SQLite can apply PRAGMAs during preparation. Record dispatch before
    // handing the first statement to the backend, even if the batch fails.
    fn mark_dispatched(&self) {
        self.dispatched.store(true, Ordering::Release);
    }

    fn check_cancelled(&self) -> Result<()> {
        anyhow::ensure!(
            !self.cancel.is_cancelled(),
            "SQL connection retired; this statement was not executed"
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
                anyhow::anyhow!("SQL connection retired; this statement was not executed")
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
pub trait Driver: Send + Sync + 'static {
    /// SQLite may roll back a transaction or checkpoint a WAL on close.
    /// Network drivers override this to await socket shutdown directly.
    async fn shutdown(self: Arc<Self>) {
        if let Err(error) = tokio::task::spawn_blocking(move || drop(self)).await {
            eprintln!("[sql-mcp] database cleanup failed: {error}");
        }
    }

    fn name(&self) -> &'static str;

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
            BackendConfig::Sqlite(_) => {
                let factory = self.clone();
                tokio::task::spawn_blocking(move || factory.open_sqlite(read_only))
                    .await
                    .context("opening SQLite database")??
            }
        })
    }

    /// File lookup, open and the probe query can all block. Call this on
    /// the blocking pool, keeping any SQL slot with the worker.
    fn open_sqlite(&self, read_only: bool) -> Result<Arc<dyn Driver>> {
        Ok(Arc::new(SqliteDriver::connect(
            self.sqlite_config().expect("SQLite backend"),
            self.profile,
            read_only,
            self.memory_uri.as_deref(),
        )?))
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

    pub(crate) fn introspection_hint(&self) -> &'static str {
        self.profile.introspection_hint()
    }

    pub(crate) fn exec_notes(&self) -> &'static str {
        self.profile.exec_notes()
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
