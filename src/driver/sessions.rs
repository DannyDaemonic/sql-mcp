use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tokio::sync::{Mutex, OwnedMutexGuard};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::{ConnectionLost, Driver, DriverFactory, Limits, QueryOutput, SessionAccess};
use crate::config::Credentials;
use crate::oauth::endpoints::OAuthRuntime;

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) enum PrincipalKey {
    Stdio,
    ApiKey(String),
    // A sign-in's random principal_id survives refresh and cannot be confused
    // with another user's grant when SQLite reuses a rowid.
    OAuthSession(String),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Identity {
    pub read_only: bool,
    pub principal: PrincipalKey,
}

#[derive(Debug)]
enum LookupError {
    Unknown,
    Disconnected,
}

impl std::fmt::Display for LookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unknown => "connection_id is unknown or no longer open",
            Self::Disconnected => "database connection lost while idle",
        })
    }
}

impl std::error::Error for LookupError {}

const OPEN: &str = r#"use sql_session(action="open") to start a fresh session"#;

fn connection_id() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| anyhow::anyhow!("could not generate connection_id"))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

pub(crate) struct ConnectionPool {
    max: usize,
    eviction_grace: Option<Duration>,
    idle_timeout: Option<Duration>,
    state: StdMutex<PoolState>,
}

#[derive(Default)]
struct PoolState {
    next_slot: u64,
    entries: HashMap<u64, PoolEntry>,
    verifying: usize,
}

// A slot has one owner throughout setup, execution and idle periods. Only
// published connections have an external ID. Queued calls use the internal
// slot number so they can never pick up a replacement connection.
struct PoolEntry {
    owner: Identity,
    handle: Option<String>,
    idle: Option<IdleConnection>,
    sql_started: bool,
    queue: Arc<Mutex<()>>,
    // Closing stops the queue. Grant retirement also stops the running batch.
    closed: CancellationToken,
    released: CancellationToken,
    cancel: CancellationToken,
}

struct IdleConnection {
    driver: Arc<dyn Driver>,
    since: Instant,
}

impl PoolEntry {
    fn expired(&self, now: Instant, timeout: Option<Duration>) -> bool {
        self.idle.as_ref().is_some_and(|idle| {
            timeout.is_some_and(|timeout| now.duration_since(idle.since) >= timeout)
        })
    }

    fn disconnected(&self) -> bool {
        self.idle
            .as_ref()
            .is_some_and(|idle| idle.driver.connection_closed())
    }
}

impl Drop for PoolEntry {
    fn drop(&mut self) {
        self.closed.cancel();
        self.released.cancel();
    }
}

impl PoolState {
    // Transfer the victim's slot directly to the new reservation. Its
    // driver must finish shutting down before that reservation can connect.
    fn make_room(
        &mut self,
        pool: &ConnectionPool,
        allow_eviction: bool,
    ) -> Result<Option<Arc<dyn Driver>>> {
        if self.verifying + self.entries.len() < pool.max {
            return Ok(None);
        }
        let now = Instant::now();
        let victim = self
            .entries
            .iter()
            .find(|(_, entry)| entry.expired(now, pool.idle_timeout) || entry.disconnected())
            .map(|(&slot, _)| slot)
            .or_else(|| {
                let grace = pool.eviction_grace.filter(|_| allow_eviction)?;
                self.entries
                    .iter()
                    .filter_map(|(&slot, entry)| {
                        Some((entry.sql_started, entry.idle.as_ref()?.since, slot))
                    })
                    .filter(|(_, since, _)| now.duration_since(*since) >= grace)
                    .min()
                    .map(|(_, _, slot)| slot)
            });
        let Some(slot) = victim else {
            bail!(
                "database session unavailable: all {} sql-mcp connection slots are in use; \
                 this statement was not executed, retry later",
                pool.max
            );
        };
        let mut entry = self.entries.remove(&slot).expect("idle victim");
        Ok(Some(entry.idle.take().expect("idle victim").driver))
    }

    fn lookup(
        &mut self,
        owner: &Identity,
        handle: &str,
        pool: &Arc<ConnectionPool>,
    ) -> Result<u64, LookupError> {
        let (&slot, entry) = self
            .entries
            .iter()
            .find(|(_, entry)| entry.handle.as_deref() == Some(handle) && &entry.owner == owner)
            .ok_or(LookupError::Unknown)?;
        if entry.expired(Instant::now(), pool.idle_timeout) {
            pool.retire(self, slot);
            return Err(LookupError::Unknown);
        }
        if entry.disconnected() {
            pool.retire(self, slot);
            return Err(LookupError::Disconnected);
        }
        Ok(slot)
    }
}

/// A network sign-in may reclaim a dead connection, but never evict a live one.
pub(crate) struct VerificationSlot(Arc<ConnectionPool>);

impl Drop for VerificationSlot {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().verifying -= 1;
    }
}

impl ConnectionPool {
    pub(crate) fn new(
        max: usize,
        eviction_grace: Option<Duration>,
        idle_timeout: Option<Duration>,
    ) -> Arc<Self> {
        Arc::new(Self {
            max,
            eviction_grace,
            idle_timeout,
            state: StdMutex::default(),
        })
    }

    pub(crate) async fn try_reserve_verification(self: &Arc<Self>) -> Option<VerificationSlot> {
        const MAX_CONCURRENT_VERIFICATIONS: usize = 8;
        let victim = {
            let mut state = self.state.lock().unwrap();
            if state.verifying >= MAX_CONCURRENT_VERIFICATIONS {
                return None;
            }
            let victim = state.make_room(self, false).ok()?;
            state.verifying += 1;
            victim
        };
        after_cleanup(victim, VerificationSlot(self.clone()))
            .await
            .ok()
    }

    async fn reserve(
        self: &Arc<Self>,
        owner: &Identity,
        cancel: CancellationToken,
    ) -> Result<PoolUse> {
        let (slot, victim) = {
            let mut state = self.state.lock().unwrap();
            let victim = state.make_room(self, true)?;
            let slot = state.next_slot;
            state.next_slot += 1;
            state.entries.insert(
                slot,
                PoolEntry {
                    owner: owner.clone(),
                    handle: None,
                    idle: None,
                    sql_started: false,
                    queue: Arc::default(),
                    closed: CancellationToken::new(),
                    released: CancellationToken::new(),
                    cancel,
                },
            );
            (slot, victim)
        };
        after_cleanup(
            victim,
            PoolUse {
                pool: self.clone(),
                slot: Some(slot),
                driver: None,
                turn: None,
            },
        )
        .await
    }

    /// Stop new and queued work immediately. Active calls own the driver
    /// until their PoolUse is dropped. Close waits on the same signal in
    /// either case, independently of the caller's lifetime.
    fn retire(self: &Arc<Self>, state: &mut PoolState, slot: u64) -> CancellationToken {
        let entry = state.entries.get_mut(&slot).expect("reserved slot");
        entry.handle = None;
        entry.closed.cancel();
        if let Some(idle) = entry.idle.take() {
            self.shutdown(slot, idle.driver);
        }
        entry.released.clone()
    }

    fn shutdown(self: &Arc<Self>, slot: u64, driver: Arc<dyn Driver>) {
        let pool = self.clone();
        tokio::spawn(async move {
            driver.shutdown().await;
            pool.state.lock().unwrap().entries.remove(&slot);
        });
    }

    /// Expire idle connections without relying on another request arriving.
    /// The synchronous lookup and capacity checks also enforce the deadline.
    pub(crate) async fn expire_idle(self: Arc<Self>) {
        let Some(timeout) = self.idle_timeout else {
            return;
        };
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let now = Instant::now();
            let mut state = self.state.lock().unwrap();
            let expired: Vec<_> = state
                .entries
                .iter()
                .filter_map(|(&slot, entry)| entry.expired(now, Some(timeout)).then_some(slot))
                .collect();
            for slot in expired {
                self.retire(&mut state, slot);
            }
        }
    }

    async fn retire_missing_grants(self: &Arc<Self>, runtime: &OAuthRuntime) -> Result<()> {
        let sessions: Vec<_> = self
            .state
            .lock()
            .unwrap()
            .entries
            .iter()
            .filter_map(|(&slot, entry)| match &entry.owner.principal {
                PrincipalKey::OAuthSession(grant) => {
                    Some((slot, grant.clone(), entry.owner.read_only))
                }
                _ => None,
            })
            .collect();
        if sessions.is_empty() {
            return Ok(());
        }
        let grants: HashSet<_> = sessions.iter().map(|(_, grant, _)| grant.clone()).collect();
        let live = runtime.live_grants(grants.into_iter().collect()).await?;
        // Check only the snapshot. New slots recheck the grant after setup.
        let mut state = self.state.lock().unwrap();
        for (slot, grant, read_only) in sessions {
            if !live
                .get(&grant)
                .is_some_and(|&stored_read_only| read_only || !stored_read_only)
                && let Some(entry) = state.entries.get_mut(&slot)
            {
                entry.cancel.cancel();
                self.retire(&mut state, slot);
            }
        }
        Ok(())
    }

    pub(crate) async fn monitor_grants(self: Arc<Self>, runtime: Arc<OAuthRuntime>) {
        loop {
            // Also catch expiration and changes made by another process.
            tokio::select! {
                _ = runtime.grants_changed().notified() => {},
                _ = tokio::time::sleep(Duration::from_secs(1)) => {},
            }
            if let Err(error) = self.retire_missing_grants(&runtime).await {
                eprintln!("[sql-mcp] checking SQL connections for retired grants: {error:#}");
            }
        }
    }
}

// The task owns the replacement reservation. If its caller goes away,
// the reservation is still held until the old driver has actually closed.
async fn after_cleanup<T: Send + 'static>(
    victim: Option<Arc<dyn Driver>>,
    reservation: T,
) -> Result<T> {
    let Some(driver) = victim else {
        return Ok(reservation);
    };
    tokio::spawn(async move {
        driver.shutdown().await;
        reservation
    })
    .await
    .context("closing a reclaimed database connection")
}

/// An active call holds the queue lock and the physical connection. Moving
/// the driver back to the pool disarms cleanup by taking the slot number.
struct PoolUse {
    pool: Arc<ConnectionPool>,
    slot: Option<u64>,
    driver: Option<Arc<dyn Driver>>,
    turn: Option<SqlTurn>,
}

struct SqlTurn {
    _guard: OwnedMutexGuard<()>,
    idle_since: Instant,
    dispatched: Arc<AtomicBool>,
}

impl Drop for PoolUse {
    fn drop(&mut self) {
        let Some(slot) = self.slot else { return };
        let mut state = self.pool.state.lock().unwrap();
        if let Some(driver) = self.driver.take() {
            self.pool.retire(&mut state, slot);
            self.pool.shutdown(slot, driver);
        } else {
            state.entries.remove(&slot);
        }
    }
}

impl PoolUse {
    fn park(&mut self, entry: &mut PoolEntry) {
        // A request cancelled during scheduling or access checks never
        // reached the database. Preserve its previous eviction priority.
        let since = match &self.turn {
            None => Instant::now(), // Just opened.
            Some(turn) if !turn.dispatched.load(Ordering::Acquire) => turn.idle_since,
            Some(_) => {
                entry.sql_started = true;
                Instant::now()
            }
        };
        entry.idle = Some(IdleConnection {
            driver: self.driver.take().expect("connected"),
            since,
        });
        self.slot = None;
    }

    async fn finish(mut self, reuse: bool) {
        let pool = self.pool.clone();
        let released = {
            let mut state = pool.state.lock().unwrap();
            let entry = state
                .entries
                .get_mut(&self.slot.unwrap())
                .expect("active slot");
            if reuse && entry.handle.is_some() {
                self.park(entry);
                return;
            }
            entry.released.clone()
        };
        drop(self);
        released.cancelled().await;
    }

    fn publish(mut self, mut generate: impl FnMut() -> Result<String>) -> Result<String> {
        let pool = self.pool.clone();
        let mut state = pool.state.lock().unwrap();
        ensure!(
            !self.driver.as_ref().expect("connected").connection_closed(),
            "database connection lost during setup"
        );
        let handle = loop {
            let candidate = generate()?;
            if !state
                .entries
                .values()
                .any(|e| e.handle.as_ref() == Some(&candidate))
            {
                break candidate;
            }
        };
        let entry = state
            .entries
            .get_mut(&self.slot.unwrap())
            .expect("reserved slot");
        ensure!(!entry.cancel.is_cancelled(), "SQL connection retired");
        entry.handle = Some(handle.clone());
        self.park(entry);
        Ok(handle)
    }
}

/// The transport supplies the authenticated owner for each request. Only
/// stdio keeps a reusable credential. Pool entries never hold request logins.
pub(crate) struct SessionDriver {
    pub(crate) factory: Arc<DriverFactory>,
    pub(crate) pool: Arc<ConnectionPool>,
    pub(crate) owner: Identity,
    pub(crate) credentials: Option<Arc<Credentials>>,
}

impl SessionDriver {
    async fn connect(&self, access: &SessionAccess) -> Result<PoolUse> {
        let login = access
            .login
            .as_ref()
            .map(|login| login.take_for(&self.owner.principal))
            .transpose()?;
        access.check().await?;
        let mut slot = self
            .pool
            .reserve(&self.owner, access.cancel.clone())
            .await?;
        // Reclaiming an old connection can take time. A grant can retire
        // while we wait for that driver's cleanup.
        access.check().await?;
        let read_only = self.owner.read_only;
        if self.factory.sqlite_config().is_some() {
            ensure!(login.is_none(), "unexpected login for SQLite");
            let factory = self.factory.clone();
            let request = access.clone();
            // The worker owns the slot, even if the handler is dropped
            // while the filesystem or SQLite is blocking.
            let worker = tokio::task::spawn_blocking(move || {
                request.check_cancelled()?;
                slot.driver = Some(factory.open_sqlite(read_only)?);
                Ok::<_, anyhow::Error>(slot)
            });
            slot = tokio::select! {
                biased;
                error = access.cancelled() => return Err(error),
                result = worker => result.context("opening SQLite database")??,
            };
        } else {
            let connect = async {
                // A failed, timed out or cancelled permissions check must close
                // the connected driver before returning the reservation.
                let driver = slot.driver.insert(if let Some(login) = login {
                    self.factory
                        .connect_with_purpose(
                            Some(login.open()?),
                            read_only,
                            access.grant.is_some(),
                        )
                        .await?
                } else {
                    self.factory
                        .connect_as(self.credentials.as_deref(), read_only)
                        .await?
                });
                // Database permissions can change after startup or sign-in.
                if read_only && !driver.enforces_read_only_at_connection() {
                    driver
                        .assert_read_only()
                        .await
                        .context("verifying the read-only database account for this session")?;
                }
                Ok(())
            };
            let setup = tokio::select! {
                biased;
                error = access.cancelled() => Err(error),
                result = self.factory.with_setup_deadline(connect) => result,
            };
            if let Err(error) = setup {
                slot.finish(false).await;
                return Err(error);
            }
        }
        if let Err(error) = access.check().await {
            slot.finish(false).await;
            return Err(error);
        }
        Ok(slot)
    }

    pub(crate) async fn open(&self, access: &SessionAccess) -> Result<String> {
        self.connect(access).await?.publish(connection_id)
    }

    fn lookup(&self, state: &mut PoolState, handle: &str) -> Result<u64, LookupError> {
        state.lookup(&self.owner, handle, &self.pool)
    }

    pub(crate) async fn status(
        &self,
        handle: &str,
        access: &SessionAccess,
    ) -> Result<&'static str> {
        access.check().await?;
        let mut state = self.pool.state.lock().unwrap();
        let slot = self.lookup(&mut state, handle)?;
        Ok(if state.entries[&slot].idle.is_some() {
            "idle"
        } else {
            "busy"
        })
    }

    pub(crate) async fn close(&self, handle: &str, access: &SessionAccess) -> Result<()> {
        access.check().await?;
        let released = {
            let mut state = self.pool.state.lock().unwrap();
            let slot = self.lookup(&mut state, handle)?;
            self.pool.retire(&mut state, slot)
        };
        released.cancelled().await;
        Ok(())
    }

    async fn checkout(&self, handle: &str, access: &mut SessionAccess) -> Result<PoolUse> {
        let (slot, queue, closed) = {
            let mut state = self.pool.state.lock().unwrap();
            let slot = self.lookup(&mut state, handle)?;
            let entry = &state.entries[&slot];
            access.cancel = entry.cancel.clone();
            (slot, entry.queue.clone(), entry.closed.clone())
        };
        let turn = tokio::select! {
            biased;
            _ = closed.cancelled() => bail!(LookupError::Unknown),
            error = access.cancelled() => return Err(error),
            turn = queue.lock_owned() => turn,
        };
        access.check().await?;
        let mut state = self.pool.state.lock().unwrap();
        // Close, expiry, grant retirement and eviction can race the queue.
        ensure!(
            !closed.is_cancelled() && self.lookup(&mut state, handle)? == slot,
            LookupError::Unknown
        );
        let entry = state.entries.get_mut(&slot).expect("looked up");
        let idle = entry.idle.take().expect("only one caller holds the turn");
        Ok(PoolUse {
            pool: self.pool.clone(),
            slot: Some(slot),
            driver: Some(idle.driver),
            turn: Some(SqlTurn {
                _guard: turn,
                idle_since: idle.since,
                dispatched: access.dispatched.clone(),
            }),
        })
    }

    pub(crate) async fn exec(
        &self,
        sql: String,
        handle: Option<&str>,
        limits: Limits,
        mut access: SessionAccess,
    ) -> Result<QueryOutput> {
        let persistent = handle.is_some();
        let slot = if let Some(handle) = handle {
            // No queued call or clone of its rmcp context needs the login.
            if let Some(login) = access.login.take() {
                drop(login.take_for(&self.owner.principal)?);
            }
            self.checkout(handle, &mut access).await.map_err(|error| {
                match error.downcast_ref::<LookupError>() {
                    Some(LookupError::Disconnected) => {
                        let lost = self.factory.profile.lost_state(self.owner.read_only);
                        anyhow::anyhow!("{error}; this statement was not executed; {lost}; {OPEN}")
                    }
                    Some(LookupError::Unknown) => {
                        anyhow::anyhow!("{error}; this statement was not executed; {OPEN}")
                    }
                    None => error,
                }
            })?
        } else {
            self.connect(&access).await?
        };

        // Cancelling the handler must not release a slot while a blocking
        // SQLite worker still holds its connection. The task drains that
        // worker and owns the queue guard through cleanup.
        let guard = access.request_cancel.clone().drop_guard();
        let sqlite = self.factory.sqlite_config().is_some();
        let result = tokio::spawn(async move {
            let driver = slot.driver.as_ref().expect("connected");
            let result = tokio::select! {
                biased;
                error = access.cancelled(), if !sqlite => Err(error),
                result = driver.exec(&sql, limits, &access) => result,
            };
            let lost = result
                .as_ref()
                .is_err_and(|error| error.is::<ConnectionLost>());
            let interrupted =
                access.dispatched.load(Ordering::Acquire) && access.check_cancelled().is_err();
            slot.finish(persistent && !lost && !interrupted).await;
            if interrupted {
                bail!(
                    "SQL interrupted; the outcome of the last statement may be unknown; \
                     the connection was discarded"
                );
            }
            if persistent && lost {
                return result.map_err(|error| anyhow::anyhow!("{error}; {OPEN}"));
            }
            result
        })
        .await
        .context("SQL executor task failed")?;
        guard.disarm();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BackendConfig, SqliteConfig};
    use crate::driver::SessionGrant;
    use crate::http::RequestLogin;
    use tokio::time::advance;

    const LIMITS: Limits = Limits {
        max_rows: 10,
        max_cell_bytes: 1000,
        max_response_bytes: 10000,
    };

    fn sqlite_factory(toml: &str) -> DriverFactory {
        let config: SqliteConfig = toml::from_str(toml).unwrap();
        DriverFactory::new(BackendConfig::Sqlite(config))
    }

    fn sqlite_session(
        max: usize,
        grace: Option<Duration>,
        timeout: Option<Duration>,
    ) -> SessionDriver {
        SessionDriver {
            factory: Arc::new(sqlite_factory("path = ':memory:'")),
            pool: ConnectionPool::new(max, grace, timeout),
            owner: Identity {
                principal: PrincipalKey::Stdio,
                read_only: false,
            },
            credentials: None,
        }
    }

    async fn hold_queue(session: &SessionDriver, id: &str) -> OwnedMutexGuard<()> {
        let queue = {
            let mut state = session.pool.state.lock().unwrap();
            let slot = session.lookup(&mut state, id).unwrap();
            state.entries[&slot].queue.clone()
        };
        queue.lock_owned().await
    }

    #[tokio::test]
    async fn stalled_handshake_releases_slot_and_allows_a_fresh_attempt() -> anyhow::Result<()> {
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
        let pool = ConnectionPool::new(1, None, None);
        let session = SessionDriver {
            factory,
            pool: pool.clone(),
            owner: Identity {
                principal: owner.clone(),
                read_only: false,
            },
            credentials: None,
        };
        for _ in 0..2 {
            let access = SessionAccess {
                login: Some(RequestLogin::new(owner.clone(), login.for_request("test"))),
                ..Default::default()
            };
            let mut call = std::pin::pin!(session.open(&access));
            let (_socket, _) = tokio::select! {
                accepted = listener.accept() => accepted?,
                result = &mut call => panic!("unexpected completion: {result:?}"),
            };
            assert!(pool.try_reserve_verification().await.is_none());
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(31)).await;
            let err = call.await.unwrap_err();
            tokio::time::resume();
            assert!(err.to_string().contains("setup timed out"), "{err:#}");
            assert!(pool.try_reserve_verification().await.is_some());
        }
        Ok(())
    }

    #[tokio::test]
    async fn queued_writes_recheck_the_grant_before_the_monitor_runs() -> anyhow::Result<()> {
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
            let mut session = sqlite_session(1, None, None);
            session.factory = factory.clone();
            session.owner.principal =
                PrincipalKey::OAuthSession(access.grant.as_ref().unwrap().principal_id.clone());
            let id = session.open(&access).await?;
            let busy = hold_queue(&session, &id).await;
            let mut queued = std::pin::pin!(session.exec(
                "INSERT INTO writes VALUES (1)".into(),
                Some(&id),
                LIMITS,
                access
            ));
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
    async fn network_verification_and_sql_share_capacity() -> Result<()> {
        let session = sqlite_session(1, Some(Duration::ZERO), None);
        let verification = session.pool.try_reserve_verification().await.unwrap();
        assert!(session.open(&SessionAccess::default()).await.is_err());
        drop(verification);
        let id = session.open(&SessionAccess::default()).await?;
        // A sign-in must never evict a live connection, even past grace.
        assert!(session.pool.try_reserve_verification().await.is_none());
        session.close(&id, &SessionAccess::default()).await?;
        assert!(session.pool.try_reserve_verification().await.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn ids_are_opaque_and_collisions_are_retried() -> Result<()> {
        let session = sqlite_session(2, None, None);
        let uuid = "0188ae79-b3af-7d5c-849c-f8a532c29c89";
        let phrase = " Blue river  Amber ";
        let access = SessionAccess::default();
        let mut ids = [uuid, uuid, phrase].into_iter();
        for expected in [uuid, phrase] {
            let id = session
                .connect(&access)
                .await?
                .publish(|| Ok(ids.next().unwrap().into()))?;
            assert_eq!(id, expected);
        }
        for id in [
            phrase.trim(),
            &phrase.to_ascii_lowercase(),
            "",
            "new",
            "new:abc",
        ] {
            assert!(session.status(id, &access).await.is_err());
        }
        for id in [uuid, phrase] {
            let output = session
                .exec(
                    "SELECT 1".into(),
                    Some(id),
                    LIMITS,
                    SessionAccess::default(),
                )
                .await?;
            assert_eq!(output.result_sets[0].rows[0][0], 1);
            assert_eq!(session.status(id, &access).await?, "idle");
            session.close(id, &access).await?;
            assert!(session.status(id, &access).await.is_err());
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn eviction_honors_grace_and_prefers_unused_then_lru() -> Result<()> {
        let second = Duration::from_secs(1);
        let session = sqlite_session(3, Some(5 * second), None);
        let access = SessionAccess::default();
        let used = session.open(&access).await?;
        let partial = session
            .exec(
                "CREATE TEMP TABLE t(n); SELECT * FROM missing".into(),
                Some(&used),
                LIMITS,
                SessionAccess::default(),
            )
            .await?;
        assert!(partial.error.is_some());
        advance(second).await;
        let unused = session.open(&access).await?;
        advance(second).await;
        let newer = session.open(&access).await?;
        assert!(session.open(&access).await.is_err());
        advance(5 * second).await;
        assert_eq!(session.status(&unused, &access).await?, "idle");
        let replacement = session.open(&access).await?;
        for _ in 0..3 {
            let err = session
                .exec(
                    "SELECT 1".into(),
                    Some(&unused),
                    LIMITS,
                    SessionAccess::default(),
                )
                .await
                .unwrap_err();
            assert!(err.to_string().contains("not executed"), "{err}");
        }
        session
            .exec(
                "SELECT 1".into(),
                Some(&newer),
                LIMITS,
                SessionAccess::default(),
            )
            .await?;
        // The replacement is unused but inside grace, and the newer
        // session just ran SQL. The partially failed batch is now LRU.
        session
            .exec("SELECT 1".into(), None, LIMITS, SessionAccess::default())
            .await?;
        assert!(session.status(&used, &access).await.is_err());
        for id in [newer, replacement] {
            assert_eq!(session.status(&id, &access).await?, "idle");
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_before_dispatch_keeps_unused_eviction_priority() -> Result<()> {
        let grace = Duration::from_secs(5);
        let session = sqlite_session(2, Some(grace), None);
        let access = SessionAccess::default();
        let used = session.open(&access).await?;
        session
            .exec(
                "BEGIN".into(),
                Some(&used),
                LIMITS,
                SessionAccess::default(),
            )
            .await?;
        advance(Duration::from_secs(1)).await;
        let unused = session.open(&access).await?;
        advance(grace).await;

        // On this single-threaded runtime the first poll checks out the
        // connection but the spawned SQL task hasn't run yet.
        let request = SessionAccess::default();
        let mut call =
            std::pin::pin!(session.exec("SELECT 1".into(), Some(&unused), LIMITS, request.clone()));
        assert!(futures_util::poll!(&mut call).is_pending());
        assert_eq!(session.status(&unused, &access).await?, "busy");
        request.request_cancel.cancel();
        assert!(call.await.unwrap_err().to_string().contains("cancelled"));
        assert!(!request.dispatched.load(Ordering::Acquire));
        assert_eq!(session.status(&unused, &access).await?, "idle");

        // The unused connection should still be first in line for eviction.
        session.open(&access).await?;
        assert!(session.status(&unused, &access).await.is_err());
        assert_eq!(session.status(&used, &access).await?, "idle");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn idle_deadlines_ignore_probes_and_pause_during_work() -> Result<()> {
        let second = Duration::from_secs(1);
        let session = sqlite_session(1, None, Some(5 * second));
        let access = SessionAccess::default();
        let released = || {
            session
                .pool
                .state
                .lock()
                .unwrap()
                .entries
                .values()
                .next()
                .unwrap()
                .released
                .clone()
        };
        let id = session.open(&access).await?;
        let first = released();
        advance(4 * second).await;
        assert_eq!(session.status(&id, &access).await?, "idle");
        advance(second).await;
        assert!(session.status(&id, &access).await.is_err());
        first.cancelled().await;

        let id = session.open(&access).await?;
        let next = released();
        let mut request = SessionAccess::default();
        let active = session.checkout(&id, &mut request).await?;
        request.mark_dispatched();
        let sweeper = tokio::spawn(session.pool.clone().expire_idle());
        tokio::task::yield_now().await;
        advance(10 * second).await;
        tokio::task::yield_now().await;
        assert_eq!(session.status(&id, &access).await?, "busy");
        active.finish(true).await;
        advance(4 * second).await;
        assert_eq!(session.status(&id, &access).await?, "idle");
        advance(2 * second).await;
        tokio::task::yield_now().await;
        assert!(
            session
                .pool
                .state
                .lock()
                .unwrap()
                .entries
                .values()
                .all(|e| e.handle.is_none())
        );
        next.cancelled().await;
        assert!(session.pool.state.lock().unwrap().entries.is_empty());
        sweeper.abort();
        Ok(())
    }

    #[tokio::test]
    async fn close_blocks_queued_calls_and_drains_an_active_call() -> Result<()> {
        let session = sqlite_session(1, Some(Duration::ZERO), None);
        let access = SessionAccess::default();
        let id = session.open(&access).await?;
        let active = session.checkout(&id, &mut SessionAccess::default()).await?;
        let mut queued = std::pin::pin!(session.exec(
            "COMMIT".into(),
            Some(&id),
            LIMITS,
            SessionAccess::default()
        ));
        assert!(futures_util::poll!(&mut queued).is_pending());
        let mut close = std::pin::pin!(session.close(&id, &access));
        assert!(futures_util::poll!(&mut close).is_pending());
        assert!(session.status(&id, &access).await.is_err());
        assert!(session.open(&access).await.is_err());
        assert!(queued.await.is_err());
        assert!(!access.cancel.is_cancelled());
        active.finish(true).await;
        close.await?;
        assert!(session.pool.try_reserve_verification().await.is_some());
        Ok(())
    }

    #[tokio::test]
    async fn abandoned_calls_discard_logins_and_preserve_queued_connections() -> Result<()> {
        use crate::oauth::crypto::{SealedLogin, new_dek};
        let mut session = sqlite_session(1, None, None);
        let owner = PrincipalKey::ApiKey("test".into());
        session.owner.principal = owner.clone();
        let access_for_call = || SessionAccess {
            login: Some(RequestLogin::new(
                owner.clone(),
                SealedLogin::oauth(new_dek(), vec![], "user".into()),
            )),
            ..Default::default()
        };
        // Invalid ciphertext consumes its key and releases the slot.
        let access = access_for_call();
        assert!(session.open(&access).await.is_err());
        assert!(access.login.unwrap().take_for(&owner).is_err());
        let id = session.open(&SessionAccess::default()).await?;
        let busy = hold_queue(&session, &id).await;
        for cancel in [true, false] {
            let access = access_for_call();
            let mut queued =
                Box::pin(session.exec("COMMIT".into(), Some(&id), LIMITS, access.clone()));
            assert!(futures_util::poll!(&mut queued).is_pending());
            if cancel {
                access.request_cancel.cancel();
                assert!(queued.await.unwrap_err().to_string().contains("cancelled"));
            } else {
                drop(queued);
            }
            assert!(access.login.unwrap().take_for(&owner).is_err());
        }
        drop(busy);
        session
            .exec(
                "SELECT 1".into(),
                Some(&id),
                LIMITS,
                SessionAccess::default(),
            )
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn eviction_invalidates_queued_calls_even_if_the_external_id_is_reused() -> Result<()> {
        let session = sqlite_session(1, Some(Duration::ZERO), None);
        let access = SessionAccess::default();
        let id = session.open(&access).await?;
        let busy = hold_queue(&session, &id).await;
        let mut queued = std::pin::pin!(session.exec(
            "CREATE TABLE surprise(n)".into(),
            Some(&id),
            LIMITS,
            SessionAccess::default()
        ));
        assert!(futures_util::poll!(&mut queued).is_pending());
        session.connect(&access).await?.publish(|| Ok(id.clone()))?;
        drop(busy);
        let error = queued.await.unwrap_err();
        assert!(error.to_string().contains("not executed"), "{error}");
        assert_eq!(session.status(&id, &access).await?, "idle");
        Ok(())
    }

    struct SlowDrop {
        started: Arc<tokio::sync::Notify>,
        resume: StdMutex<std::sync::mpsc::Receiver<()>>,
    }

    impl Drop for SlowDrop {
        fn drop(&mut self) {
            self.started.notify_one();
            let _ = self
                .resume
                .get_mut()
                .unwrap()
                .recv_timeout(Duration::from_secs(3));
        }
    }

    #[async_trait::async_trait]
    impl Driver for SlowDrop {
        fn name(&self) -> &'static str {
            "slow"
        }
        async fn assert_read_only(&self) -> Result<()> {
            Ok(())
        }
        async fn exec(&self, _: &str, _: Limits, _: &SessionAccess) -> Result<QueryOutput> {
            unreachable!()
        }
    }

    #[tokio::test]
    async fn slow_cleanup_reserves_its_slot_without_blocking_other_connections() -> Result<()> {
        let session = sqlite_session(2, None, None);
        let access = SessionAccess::default();
        let other = session.open(&access).await?;
        for cancel in [false, true] {
            let (resume, receiver) = std::sync::mpsc::channel();
            let started = Arc::new(tokio::sync::Notify::new());
            let mut slot = session
                .pool
                .reserve(&session.owner, CancellationToken::new())
                .await?;
            slot.driver = Some(Arc::new(SlowDrop {
                started: started.clone(),
                resume: StdMutex::new(receiver),
            }));
            let id = slot.publish(connection_id)?;
            let released = {
                let mut state = session.pool.state.lock().unwrap();
                let slot = session.lookup(&mut state, &id)?;
                state.entries[&slot].released.clone()
            };
            let mut close = Box::pin(session.close(&id, &access));
            assert!(futures_util::poll!(&mut close).is_pending());
            started.notified().await;
            assert!(futures_util::poll!(&mut close).is_pending());
            if cancel {
                drop(close);
            }
            assert_eq!(session.status(&other, &access).await?, "idle");
            assert!(session.status(&id, &access).await.is_err());
            assert!(session.pool.try_reserve_verification().await.is_none());
            resume.send(())?;
            released.cancelled().await;
            assert!(session.pool.try_reserve_verification().await.is_some());
        }
        Ok(())
    }

    #[test]
    fn cancelled_sqlite_setup_keeps_capacity_until_the_worker_exits() -> Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let session = sqlite_session(1, None, None);
            let (resume, wait) = std::sync::mpsc::channel();
            let (start, started) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                start.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(3))
            });
            started.await?;
            let access = SessionAccess::default();
            let mut open = std::pin::pin!(session.open(&access));
            assert!(futures_util::poll!(&mut open).is_pending());
            let released = session.pool.state.lock().unwrap().entries[&0]
                .released
                .clone();
            access.request_cancel.cancel();
            assert!(open.await.unwrap_err().to_string().contains("cancelled"));
            assert!(session.pool.try_reserve_verification().await.is_none());
            resume.send(())?;
            blocker.await??;
            released.cancelled().await;
            assert!(session.pool.try_reserve_verification().await.is_some());
            Ok(())
        })
    }
}
