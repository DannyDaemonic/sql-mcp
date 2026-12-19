//! The OAuth state store: a sqlite database (via rusqlite, already a
//! dependency for the sqlite backend) holding registered clients, pending
//! authorization codes, and live sessions.
//!
//! Nothing in this file is decryptable on its own: tokens appear only as
//! SHA-256 hashes - including the family half of a refresh token, which is
//! otherwise plaintext token material a reader could reassemble into a request -
//! credentials only as DEK-encrypted blobs, and DEKs only wrapped under
//! token-derived KEKs (see `crypto`). The sqlite backend has no credentials to
//! replay, so its `cred_ciphertext` holds a fingerprint of the configured
//! password instead.
//!
//! The store knows nothing of the configured users. Each request checks its
//! grant against the live config, so a removed user's rows are inert; they
//! work again if the user comes back, or else expire.
//!
//! All methods are synchronous rusqlite calls; the endpoint layer wraps them
//! in `spawn_blocking` the same way the sqlite driver does.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rusqlite::{
    Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior, params,
};
use subtle::ConstantTimeEq;
use tokio::sync::Notify;
use zeroize::Zeroizing;

use crate::config::{SqliteConfig, assert_store_is_not_the_database, validate_oauth_store_path};
use crate::oauth::crypto;

/// Caps the store enforces, from `[http.oauth]` and `[http.oauth.limits]`.
///
/// Registered clients are capped because dynamic registration is open; past the
/// cap, clients without forms, codes or grants are pruned oldest-first. Registration
/// is refused only if every one of them is in use. Sign-ins are capped per user
/// and in total: each holds a set of encrypted credentials, so the count is
/// blast radius as well as storage.
#[derive(Debug, Clone, Copy)]
pub struct StoreLimits {
    pub clients: i64,
    pub sign_ins: i64,
    pub sign_ins_per_user: i64,
}

#[cfg(test)]
impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            clients: 100,
            sign_ins: 1000,
            sign_ins_per_user: 10,
        }
    }
}

/// Authorization codes are single-use couriers between the sign-in form and
/// the token exchange; two minutes is generous for that hop.
pub const CODE_TTL_SECS: i64 = 120;

#[derive(Debug)]
pub struct ClientRegistryFull;

impl std::fmt::Display for ClientRegistryFull {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("client registry has insufficient capacity while retaining active clients")
    }
}

impl std::error::Error for ClientRegistryFull {}

#[derive(Debug)]
pub struct GrantInactive;

impl std::fmt::Display for GrantInactive {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the OAuth grant is no longer permitted")
    }
}

impl std::error::Error for GrantInactive {}

pub struct Store {
    conn: Mutex<Connection>,
    limits: StoreLimits,
    instance: Zeroizing<String>,
    changed: Notify,
}

#[derive(Debug, Clone)]
pub struct ClientRecord {
    pub client_id: String,
    pub client_name: Option<String>,
    pub redirect_uris: Vec<String>,
}

/// A pending authorization code, between sign-in and token exchange.
pub struct CodeRecord {
    pub signed_in_at: i64,
    pub deadline: Option<i64>,
    pub client_id: String,
    pub redirect_uri: String,
    pub pkce_challenge: String,
    pub username: String,
    pub read_only: bool,
    pub cred_ciphertext: Vec<u8>,
    pub dek_wrap_code: Vec<u8>,
    pub wrap_salt: Vec<u8>,
    pub expires_at: i64,
}

pub struct SessionRecord {
    pub id: i64,
    /// Opaque, never-reused identity for pinning SQL connections; see the schema.
    pub principal_id: String,
    pub client_id: String,
    /// SHA-256 of the chain's *current* refresh token; anything else bearing
    /// this session's family has been rotated away from.
    pub refresh_hash: Vec<u8>,
    /// The account that signed in. Carried so token resolution can re-check
    /// the account against the live config, which may have tightened or
    /// dropped the user since this session was issued.
    pub username: String,
    pub read_only: bool,
    pub wrap_salt: Vec<u8>,
    pub dek_wrap_access: Vec<u8>,
    pub dek_wrap_refresh: Vec<u8>,
    pub cred_ciphertext: Vec<u8>,
    pub access_expires_at: i64,
    pub refresh_expires_at: i64,
    /// Absolute sign-in deadline, preserved across rotations.
    pub deadline: Option<i64>,
}

pub struct NewSession<'a> {
    pub signed_in_at: i64,
    pub deadline: Option<i64>,
    pub client_id: &'a str,
    pub username: &'a str,
    pub read_only: bool,
    pub access_hash: &'a [u8; 32],
    pub refresh_family_hash: &'a [u8; 32],
    pub refresh_hash: &'a [u8; 32],
    pub wrap_salt: &'a [u8],
    pub dek_wrap_access: &'a [u8],
    pub dek_wrap_refresh: &'a [u8],
    pub cred_ciphertext: &'a [u8],
    pub access_ttl: i64,
    pub refresh_ttl: i64,
}

/// Why a rotation did or did not happen.
#[derive(Debug, PartialEq, Eq)]
pub enum RotateOutcome<T> {
    Rotated { access_expires_at: i64, tokens: T },
    Replay,
    Invalid,
}

/// The rewrapped state a refresh-token rotation writes: fresh token hashes,
/// a fresh salt, the same DEK wrapped under the new tokens' KEKs.
pub struct Rotation {
    pub access_hash: [u8; 32],
    pub refresh_hash: [u8; 32],
    pub wrap_salt: Vec<u8>,
    pub dek_wrap_access: Vec<u8>,
    pub dek_wrap_refresh: Vec<u8>,
    pub access_ttl: i64,
    pub refresh_ttl: i64,
}

pub fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock before 1970")
        .as_secs() as i64
}

/// A policy change between sign-in and exchange may shorten the grant.
/// Neither a restart nor another process can relax a recorded deadline.
fn grant_deadline(
    tx: &Transaction<'_>,
    signed_in_at: i64,
    recorded: Option<i64>,
) -> Result<Option<i64>> {
    let lifetime: Option<i64> = tx.query_row(
        "SELECT max_lifetime FROM grant_context WHERE id = 1",
        [],
        |row| row.get(0),
    )?;
    Ok(lifetime
        .map(|seconds| signed_in_at.saturating_add(seconds))
        .into_iter()
        .chain(recorded)
        .min())
}

/// Both issuance and refresh start the token clocks after acquiring the
/// write transaction. The absolute grant deadline still starts at sign-in.
fn token_expiries(
    now: i64,
    deadline: Option<i64>,
    access_ttl: i64,
    refresh_ttl: i64,
) -> Option<(i64, i64)> {
    let deadline = deadline.unwrap_or(i64::MAX);
    let access = now.saturating_add(access_ttl).min(deadline);
    let refresh = now.saturating_add(refresh_ttl).min(deadline);
    (access > now && refresh > now).then_some((access, refresh))
}

/// The write transaction serializes issuances across servers. Keep the
/// ordering timestamp strictly increasing even within a clock tick or
/// when the system clock steps back. It is never used for expiration.
fn next_rotation_stamp(tx: &Transaction<'_>, now: i64) -> Result<i64> {
    let latest: Option<i64> =
        tx.query_row("SELECT max(rotated_at) FROM sessions", [], |row| row.get(0))?;
    Ok(now
        .saturating_mul(1_000_000)
        .max(latest.unwrap_or(0).saturating_add(1)))
}

impl Store {
    /// Open a current-format store bound to this issuer and database.
    pub fn open(
        path: &Path,
        limits: StoreLimits,
        binding: &str,
        sqlite: Option<&SqliteConfig>,
        max_lifetime: Option<i64>,
    ) -> Result<Self> {
        let (mut conn, resolved) = open_store_database(path, sqlite)?;
        conn.pragma_update(None, "foreign_keys", true)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let fresh = is_new_store(&tx, &resolved)?;
        if fresh {
            tx.execute_batch(SCHEMA)
                .context("creating OAuth store schema")?;
            tx.pragma_update(None, "application_id", APPLICATION_ID)?;
            tx.execute(
                "INSERT INTO grant_context (id, binding, instance) VALUES (1, ?1, ?2)",
                params![binding, Zeroizing::new(crypto::new_token()).as_str()],
            )?;
        }
        let (mut instance, previous_lifetime): (Zeroizing<String>, Option<i64>) = tx
            .query_row(
                "SELECT instance, max_lifetime FROM grant_context WHERE id = 1 AND binding = ?1",
                [binding],
                |row| Ok((Zeroizing::new(row.get(0)?), row.get(1)?)),
            )
            .optional()?
            .context("oauth.store is missing its binding or is bound to a different OAuth issuer, resource, or database; configure a new oauth.store")?;
        if sqlite.is_some_and(SqliteConfig::is_memory) && !fresh {
            // A new in-memory application database starts with fresh grants.
            tx.execute_batch(
                "DELETE FROM sessions; DELETE FROM auth_codes; DELETE FROM client_holds;",
            )?;
            instance = Zeroizing::new(crypto::new_token());
        }
        tx.execute(
            "UPDATE grant_context SET instance = ?1, max_lifetime = ?2 WHERE id = 1",
            params![instance.as_str(), max_lifetime],
        )?;
        // A shorter limit applies to existing grants too, and lengthening it
        // later does not undo that.
        if let Some(lifetime) = previous_lifetime.into_iter().chain(max_lifetime).min() {
            tx.execute(
                "UPDATE auth_codes
                 SET deadline = min(coalesce(deadline, created_at + ?1), created_at + ?1),
                     expires_at = min(expires_at, created_at + ?1)",
                [lifetime],
            )?;
            tx.execute(
                "UPDATE sessions
                 SET deadline = min(coalesce(deadline, created_at + ?1), created_at + ?1),
                     access_expires_at = min(access_expires_at, created_at + ?1),
                     refresh_expires_at = min(refresh_expires_at, created_at + ?1)",
                [lifetime],
            )?;
        }
        Self::cleanup_at(&tx, now_secs())?;
        // A lower quota also applies to sessions that only ever refresh.
        tx.execute(
            "DELETE FROM sessions WHERE id IN (
                SELECT id FROM (
                    SELECT id, row_number() OVER (
                        PARTITION BY username ORDER BY rotated_at DESC, id DESC
                    ) AS position FROM sessions
                ) WHERE position > ?1
            )",
            [limits.sign_ins_per_user],
        )?;
        tx.execute(
            "DELETE FROM sessions WHERE id IN (
                SELECT id FROM sessions ORDER BY rotated_at DESC, id DESC LIMIT -1 OFFSET ?1
            )",
            [limits.sign_ins],
        )?;
        tx.commit()?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .context("enabling WAL on the oauth store")?;
        Ok(Self {
            conn: Mutex::new(conn),
            limits,
            instance,
            changed: Notify::new(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A random value as old as the store. Nothing reveals it, so keys that must
    /// survive a restart can be derived from it.
    pub fn instance(&self) -> &str {
        &self.instance
    }

    fn current_instance(&self, tx: &Transaction<'_>) -> Result<bool> {
        Ok(tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM grant_context WHERE id = 1 AND instance = ?1)",
            [self.instance.as_str()],
            |row| row.get(0),
        )?)
    }

    /// Whether this store instance and client may still be issued grants.
    fn may_issue(&self, tx: &Transaction<'_>, client_id: &str) -> Result<bool> {
        Ok(self.current_instance(tx)?
            && tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM clients WHERE client_id = ?1)",
                [client_id],
                |row| row.get(0),
            )?)
    }

    fn cleanup_at(conn: &Connection, now: i64) -> Result<usize> {
        conn.execute("DELETE FROM auth_codes WHERE expires_at <= ?1", [now])?;
        Ok(conn.execute(
            "DELETE FROM sessions WHERE access_expires_at <= ?1 AND refresh_expires_at <= ?1",
            [now],
        )?)
    }

    pub fn grants_changed(&self) -> &Notify {
        &self.changed
    }

    /// Check the grant at SQL dispatch, independently of the background
    /// cleanup sweep. A rotation changes tokens but preserves this identity.
    pub(crate) fn grant_is_live(&self, principal_id: &str, read_only: bool) -> Result<bool> {
        Ok(self
            .lock()
            .prepare_cached(
                "SELECT EXISTS(
                SELECT 1 FROM sessions s, grant_context g
                WHERE g.id = 1 AND g.instance = ?1 AND s.principal_id = ?2
                  AND (?3 OR s.read_only = 0)
                  AND max(s.access_expires_at, s.refresh_expires_at) > unixepoch()
                  AND (s.deadline IS NULL OR s.deadline > unixepoch())
            )",
            )?
            .query_row(
                params![self.instance.as_str(), principal_id, read_only],
                |row| row.get(0),
            )?)
    }

    pub fn live_grants(&self, ids: &[String]) -> Result<HashMap<String, bool>> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !self.current_instance(&tx)? {
            return Ok(HashMap::new());
        }
        Self::cleanup_at(&tx, now_secs())?;
        let active = {
            let mut select = tx.prepare(
                "SELECT principal_id, read_only FROM sessions
                 WHERE principal_id IN (SELECT value FROM json_each(?1))",
            )?;
            select
                .query_map([serde_json::to_string(ids)?], |row| {
                    Ok((row.get(0)?, row.get(1)?))
                })?
                .collect::<rusqlite::Result<_>>()?
        };
        tx.commit()?;
        Ok(active)
    }

    #[cfg(test)]
    fn cleanup_expired(&self) -> Result<()> {
        Self::cleanup_at(&self.lock(), now_secs())?;
        Ok(())
    }

    pub fn register_client(
        &self,
        client_id: &str,
        client_name: Option<&str>,
        redirect_uris: &[String],
    ) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !self.current_instance(&tx)? {
            return Err(GrantInactive.into());
        }
        let now = now_secs();
        let retired = Self::cleanup_at(&tx, now)?;
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM clients", [], |row| row.get(0))?;
        let need = (count - self.limits.clients + 1).max(0);
        if need > 0 {
            // Protect clients all the way from the sign-in form to grant expiry.
            // Roll back all removals if we cannot free enough slots.
            let evicted = tx.execute(
                "DELETE FROM clients WHERE client_id IN (
                     SELECT c.client_id FROM clients c
                     WHERE NOT EXISTS (SELECT 1 FROM sessions s WHERE s.client_id = c.client_id)
                       AND NOT EXISTS (SELECT 1 FROM auth_codes a WHERE a.client_id = c.client_id)
                       AND NOT EXISTS (SELECT 1 FROM client_holds h
                                       WHERE h.client_id = c.client_id AND h.expires_at > ?2)
                     ORDER BY c.created_at ASC, c.rowid ASC LIMIT ?1
                 )",
                params![need, now],
            )?;
            if evicted as i64 != need {
                return Err(ClientRegistryFull.into());
            }
        }
        tx.execute(
            "INSERT INTO clients (client_id, client_name, redirect_uris, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                client_id,
                client_name,
                serde_json::to_string(redirect_uris)?,
                now
            ],
        )?;
        tx.commit()?;
        if retired > 0 {
            self.changed.notify_one();
        }
        Ok(())
    }

    pub fn hold_client(&self, client_id: &str, seconds: u64) -> Result<bool> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !self.current_instance(&tx)? {
            return Ok(false);
        }
        let until = now_secs().saturating_add(i64::try_from(seconds).unwrap_or(i64::MAX));
        let held = Self::hold_until(&tx, client_id, until)?;
        tx.commit()?;
        Ok(held)
    }

    fn hold_until(conn: &Connection, client_id: &str, until: i64) -> Result<bool> {
        Ok(conn.execute(
            "INSERT INTO client_holds (client_id, expires_at)
             SELECT client_id, ?2 FROM clients WHERE client_id = ?1
             ON CONFLICT(client_id) DO UPDATE SET expires_at = max(expires_at, excluded.expires_at)",
            params![client_id, until],
        )? != 0)
    }

    pub fn client_label(&self, client_id: &str) -> Result<Option<String>> {
        Ok(self
            .lock()
            .query_row(
                "SELECT coalesce(client_name, client_id) FROM clients WHERE client_id = ?1",
                [client_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    pub fn client(&self, client_id: &str) -> Result<Option<ClientRecord>> {
        let conn = self.lock();
        conn.query_row(
            "SELECT client_id, client_name, redirect_uris FROM clients WHERE client_id = ?1",
            [client_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?
        .map(|(client_id, client_name, uris)| {
            Ok(ClientRecord {
                client_id,
                client_name,
                redirect_uris: serde_json::from_str(&uris)
                    .context("corrupt redirect_uris in oauth store")?,
            })
        })
        .transpose()
    }

    pub fn insert_code(&self, code_hash: &[u8; 32], record: &CodeRecord) -> Result<()> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !self.may_issue(&tx, &record.client_id)? {
            return Err(GrantInactive.into());
        }
        let deadline = grant_deadline(&tx, record.signed_in_at, record.deadline)?;
        let expires_at = record.expires_at.min(deadline.unwrap_or(i64::MAX));
        let now = now_secs();
        if expires_at <= now {
            return Err(GrantInactive.into());
        }
        let retired = Self::cleanup_at(&tx, now)?;
        tx.execute(
            "INSERT INTO auth_codes (code_hash, client_id, redirect_uri, pkce_challenge,
                                     username, read_only, cred_ciphertext, dek_wrap_code,
                                     wrap_salt, expires_at, created_at, deadline)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                code_hash.as_slice(),
                record.client_id,
                record.redirect_uri,
                record.pkce_challenge,
                record.username,
                record.read_only,
                record.cred_ciphertext,
                record.dek_wrap_code,
                record.wrap_salt,
                expires_at,
                record.signed_in_at,
                deadline,
            ],
        )?;
        tx.commit()?;
        if retired > 0 {
            self.changed.notify_one();
        }
        Ok(())
    }

    /// Fetch-and-delete in one transaction: an authorization code is spent the
    /// moment it is looked at, so replaying it (even racing it) yields nothing.
    pub fn take_code(&self, code_hash: &[u8; 32]) -> Result<Option<CodeRecord>> {
        let mut conn = self.lock();
        // IMMEDIATE, not the default DEFERRED: this reads then writes, and a
        // DEFERRED transaction takes its read snapshot first, so a commit from
        // another connection in between fails it with SQLITE_BUSY_SNAPSHOT - a
        // failure the busy handler deliberately does not retry. A single process
        // never hits it; two sharing a store file would.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !self.current_instance(&tx)? {
            return Ok(None);
        }
        let record = tx
            .query_row(
                "SELECT client_id, redirect_uri, pkce_challenge, username, read_only,
                        cred_ciphertext, dek_wrap_code, wrap_salt, expires_at, created_at, deadline
                 FROM auth_codes WHERE code_hash = ?1",
                [code_hash.as_slice()],
                |row| {
                    Ok(CodeRecord {
                        client_id: row.get(0)?,
                        redirect_uri: row.get(1)?,
                        pkce_challenge: row.get(2)?,
                        username: row.get(3)?,
                        read_only: row.get(4)?,
                        cred_ciphertext: row.get(5)?,
                        dek_wrap_code: row.get(6)?,
                        wrap_salt: row.get(7)?,
                        expires_at: row.get(8)?,
                        signed_in_at: row.get(9)?,
                        deadline: row.get(10)?,
                    })
                },
            )
            .optional()?;
        if let Some(record) = &record {
            // Keep the registration through the gap between consuming the
            // code and inserting the session, even for short form lifetimes.
            Self::hold_until(
                &tx,
                &record.client_id,
                record.expires_at.max(now_secs() + 1),
            )?;
        }
        tx.execute(
            "DELETE FROM auth_codes WHERE code_hash = ?1",
            [code_hash.as_slice()],
        )?;
        tx.commit()?;
        Ok(record.filter(|record| record.expires_at > now_secs()))
    }

    pub fn create_session(&self, session: NewSession<'_>) -> Result<(i64, i64)> {
        let principal_id = crypto::new_token();
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if !self.may_issue(&tx, session.client_id)? {
            return Err(GrantInactive.into());
        }
        let now = now_secs();
        let deadline = grant_deadline(&tx, session.signed_in_at, session.deadline)?;
        let (access_expires_at, refresh_expires_at) =
            token_expiries(now, deadline, session.access_ttl, session.refresh_ttl)
                .ok_or(GrantInactive)?;
        let rotated_at = next_rotation_stamp(&tx, now)?;
        let retired =
            Self::cleanup_at(&tx, now)? + self.enforce_session_caps(&tx, session.username)?;
        tx.execute(
            "INSERT INTO sessions (principal_id, client_id, username, read_only, access_hash,
                                   refresh_family_hash, refresh_hash, wrap_salt, dek_wrap_access,
                                   dek_wrap_refresh, cred_ciphertext, access_expires_at,
                                   refresh_expires_at, created_at, rotated_at, deadline)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                principal_id,
                session.client_id,
                session.username,
                session.read_only,
                session.access_hash.as_slice(),
                session.refresh_family_hash.as_slice(),
                session.refresh_hash.as_slice(),
                session.wrap_salt,
                session.dek_wrap_access,
                session.dek_wrap_refresh,
                session.cred_ciphertext,
                access_expires_at,
                refresh_expires_at,
                session.signed_in_at,
                rotated_at,
                deadline,
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        if retired > 0 {
            self.changed.notify_one();
        }
        Ok((id, access_expires_at))
    }

    /// Retire sessions once a user (then the store as a whole) is over quota.
    /// Signing in again always succeeds; what gives way is the stalest session,
    /// ordered by `rotated_at` so one still being refreshed outlives one
    /// abandoned weeks ago. For the per-user cap the victim belongs to the very
    /// user doing the signing in.
    fn enforce_session_caps(&self, conn: &Connection, username: &str) -> Result<usize> {
        let mut retired = 0;
        let mine: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sessions WHERE username = ?1",
            [username],
            |row| row.get(0),
        )?;
        if mine >= self.limits.sign_ins_per_user {
            retired += conn.execute(
                "DELETE FROM sessions WHERE id IN (
                     SELECT id FROM sessions WHERE username = ?1
                     ORDER BY rotated_at ASC, id ASC LIMIT ?2
                 )",
                params![username, mine - self.limits.sign_ins_per_user + 1],
            )?;
        }
        let total: i64 = conn.query_row("SELECT COUNT(*) FROM sessions", [], |row| row.get(0))?;
        if total >= self.limits.sign_ins {
            retired += conn.execute(
                "DELETE FROM sessions WHERE id IN (
                     SELECT id FROM sessions ORDER BY rotated_at ASC, id ASC LIMIT ?1
                 )",
                [total - self.limits.sign_ins + 1],
            )?;
        }
        Ok(retired)
    }

    pub fn lookup_access(&self, access_hash: &[u8; 32]) -> Result<Option<SessionRecord>> {
        let record = self.lookup_by("access_hash", access_hash)?;
        Ok(record.filter(|record| record.access_expires_at > now_secs()))
    }

    /// Test-only since refresh tokens are resolved by family in production; the
    /// tests still use it to assert a rotated-away hash stops matching.
    #[cfg(test)]
    pub fn lookup_refresh(&self, refresh_hash: &[u8; 32]) -> Result<Option<SessionRecord>> {
        let record = self.lookup_by("refresh_hash", refresh_hash)?;
        Ok(record.filter(|record| record.refresh_expires_at > now_secs()))
    }

    fn lookup_by(&self, column: &str, hash: &[u8; 32]) -> Result<Option<SessionRecord>> {
        let mut conn = self.lock();
        let tx = conn.transaction()?;
        self.find_session(&tx, column, hash)
    }

    fn find_session(
        &self,
        tx: &Transaction<'_>,
        column: &str,
        hash: &[u8; 32],
    ) -> Result<Option<SessionRecord>> {
        if !self.current_instance(tx)? {
            return Ok(None);
        }
        Ok(tx
            .query_row(
                &format!(
                    "SELECT id, principal_id, client_id, refresh_hash, username, read_only,
                            wrap_salt, dek_wrap_access, dek_wrap_refresh, cred_ciphertext,
                            access_expires_at, refresh_expires_at, deadline
                     FROM sessions WHERE {column} = ?1"
                ),
                [hash.as_slice()],
                |row| {
                    Ok(SessionRecord {
                        id: row.get(0)?,
                        principal_id: row.get(1)?,
                        client_id: row.get(2)?,
                        refresh_hash: row.get(3)?,
                        username: row.get(4)?,
                        read_only: row.get(5)?,
                        wrap_salt: row.get(6)?,
                        dek_wrap_access: row.get(7)?,
                        dek_wrap_refresh: row.get(8)?,
                        cred_ciphertext: row.get(9)?,
                        access_expires_at: row.get(10)?,
                        refresh_expires_at: row.get(11)?,
                        deadline: row.get(12)?,
                    })
                },
            )
            .optional()?)
    }

    /// Serialize reuse detection, revocation and rotation in a single write
    /// transaction. A disconnected client cannot interrupt revocation between
    /// detecting an old token and deleting the grant. Only local validation and
    /// key wrapping run in `prepare` while the lock is held.
    pub fn rotate<T>(
        &self,
        family_hash: &[u8; 32],
        refresh_hash: &[u8; 32],
        prepare: impl FnOnce(&SessionRecord) -> Option<(Rotation, T)>,
    ) -> Result<RotateOutcome<T>> {
        let mut conn = self.lock();
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let Some(record) = self.find_session(&tx, "refresh_family_hash", family_hash)? else {
            return Ok(RotateOutcome::Invalid);
        };
        if !bool::from(record.refresh_hash.ct_eq(refresh_hash)) {
            tx.execute("DELETE FROM sessions WHERE id = ?1", [record.id])?;
            tx.commit()?;
            self.changed.notify_one();
            return Ok(RotateOutcome::Replay);
        }
        if record.refresh_expires_at <= now_secs() {
            return Ok(RotateOutcome::Invalid);
        }
        let Some((rotation, tokens)) = prepare(&record) else {
            return Ok(RotateOutcome::Invalid);
        };
        let now = now_secs();
        let Some((access_expires_at, refresh_expires_at)) = token_expiries(
            now,
            record.deadline,
            rotation.access_ttl,
            rotation.refresh_ttl,
        ) else {
            return Ok(RotateOutcome::Invalid);
        };
        if record.refresh_expires_at <= now {
            return Ok(RotateOutcome::Invalid);
        }
        let rotated_at = next_rotation_stamp(&tx, now)?;
        tx.execute(
            "UPDATE sessions SET access_hash = ?2, refresh_hash = ?3, wrap_salt = ?4,
                     dek_wrap_access = ?5, dek_wrap_refresh = ?6,
                     access_expires_at = ?7, refresh_expires_at = ?8, rotated_at = ?9
             WHERE id = ?1",
            params![
                record.id,
                rotation.access_hash.as_slice(),
                rotation.refresh_hash.as_slice(),
                rotation.wrap_salt,
                rotation.dek_wrap_access,
                rotation.dek_wrap_refresh,
                access_expires_at,
                refresh_expires_at,
                rotated_at,
            ],
        )?;
        tx.commit()?;
        Ok(RotateOutcome::Rotated {
            access_expires_at,
            tokens,
        })
    }
}

// The SQLite application_id identifies the single supported store format.
const APPLICATION_ID: i32 = i32::from_be_bytes(*b"SMC1");

fn open_store_database(
    path: &Path,
    sqlite: Option<&SqliteConfig>,
) -> Result<(Connection, PathBuf)> {
    validate_oauth_store_path(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        bail!(
            "oauth.store directory {} does not exist; create it first: mkdir -p {}",
            parent.display(),
            parent.display()
        );
    }
    precreate_private(path)?;
    if let Some(database) = sqlite.filter(|db| !db.is_memory()) {
        // Both main files now exist. This also catches a previously absent
        // sidecar whose name resolves to one of them on this filesystem.
        assert_store_is_not_the_database(path, &database.path)?;
    }
    let resolved = path
        .canonicalize()
        .with_context(|| format!("resolving oauth.store {}", path.display()))?;
    let metadata = fs::metadata(&resolved)?;
    let flags = OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW;

    // Our format marker is committed to the main file before WAL is enabled.
    // An immutable probe can check it without creating sidecars for another database.
    if metadata.len() != 0 {
        let encoded = percent_encoding::percent_encode(
            resolved.as_os_str().as_encoded_bytes(),
            percent_encoding::NON_ALPHANUMERIC,
        );
        let probe = Connection::open_with_flags(
            format!("file:{encoded}?immutable=1"),
            flags | OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )?;
        is_new_store(&probe, &resolved)?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "oauth.store {} is accessible by group/other (mode {mode:o}). Fix it with chmod 600 {}",
                path.display(),
                path.display()
            );
        }
    }

    // Only precreate_private creates files. A missing target here is an error.
    let conn = Connection::open_with_flags(&resolved, flags | OpenFlags::SQLITE_OPEN_READ_WRITE)
        .with_context(|| format!("opening oauth.store {}", path.display()))?;
    Ok((conn, resolved))
}

fn is_new_store(conn: &Connection, path: &Path) -> Result<bool> {
    let id: i32 = conn.pragma_query_value(None, "application_id", |row| row.get(0))?;
    if id == APPLICATION_ID {
        return Ok(false);
    }
    if id == 0
        && fs::metadata(path)?.len() == 0
        && !conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_schema)", [], |row| {
            row.get::<_, bool>(0)
        })?
    {
        return Ok(true);
    }
    bail!(
        "oauth.store {} is not a current sql-mcp OAuth store",
        path.display()
    )
}

/// Create a missing store before SQLite opens it. On Unix the permissions are
/// private at creation, even if the process has a permissive umask.
fn precreate_private(path: &Path) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    match options.open(path) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            // create_new also reports AlreadyExists for dangling symlinks.
            // Require the existing path to resolve to a regular file.
            let metadata = std::fs::metadata(path)
                .with_context(|| format!("resolving existing oauth store {}", path.display()))?;
            if !metadata.is_file() {
                bail!("oauth.store {} must be a regular file", path.display());
            }
            Ok(())
        }
        Err(error) => {
            Err(error).with_context(|| format!("creating oauth store {}", path.display()))
        }
    }
}

const SCHEMA: &str = "
CREATE TABLE grant_context (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    binding TEXT NOT NULL,
    instance TEXT NOT NULL,
    max_lifetime INTEGER
);

CREATE TABLE clients (
    client_id     TEXT PRIMARY KEY,
    client_name   TEXT,
    redirect_uris TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);

-- At most one reservation per client, while a sign-in form is open for it.
CREATE TABLE client_holds (
    client_id  TEXT PRIMARY KEY REFERENCES clients(client_id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
);

CREATE TABLE auth_codes (
    code_hash       BLOB PRIMARY KEY,
    client_id       TEXT NOT NULL,
    redirect_uri    TEXT NOT NULL,
    pkce_challenge  TEXT NOT NULL,
    username        TEXT NOT NULL,
    read_only       INTEGER NOT NULL,
    cred_ciphertext BLOB NOT NULL,
    dek_wrap_code   BLOB NOT NULL,
    wrap_salt       BLOB NOT NULL,
    expires_at      INTEGER NOT NULL,
    created_at      INTEGER NOT NULL,
    deadline        INTEGER
);

CREATE TABLE sessions (
    id                 INTEGER PRIMARY KEY,
    -- SQL connections use this random identity because SQLite may recycle rowids.
    principal_id       TEXT NOT NULL UNIQUE,
    client_id          TEXT NOT NULL,
    username           TEXT NOT NULL,
    -- Only what the user chose at sign-in; the config's rules are applied live.
    read_only          INTEGER NOT NULL,
    access_hash        BLOB NOT NULL UNIQUE,
    -- Hash the family so a reader of this file cannot fabricate a refresh-token
    -- replay. A family member other than the current refresh_hash signals reuse.
    refresh_family_hash BLOB NOT NULL UNIQUE,
    refresh_hash       BLOB NOT NULL UNIQUE,
    wrap_salt          BLOB NOT NULL,
    dek_wrap_access    BLOB NOT NULL,
    dek_wrap_refresh   BLOB NOT NULL,
    cred_ciphertext    BLOB NOT NULL,
    access_expires_at  INTEGER NOT NULL,
    refresh_expires_at INTEGER NOT NULL,
    created_at         INTEGER NOT NULL,
    rotated_at         INTEGER NOT NULL,
    deadline           INTEGER
);

";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::crypto;

    fn open_test_file(path: &Path) -> Result<Store> {
        Store::open(path, StoreLimits::default(), "test", None, None)
    }

    fn test_store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = open_test_file(&dir.path().join("oauth.db")).unwrap();
        store.register_client("client", None, &[]).unwrap();
        (dir, store)
    }

    fn code_record(client_id: &str, expires_at: i64) -> CodeRecord {
        CodeRecord {
            signed_in_at: now_secs(),
            deadline: None,
            client_id: client_id.into(),
            redirect_uri: "http://127.0.0.1:7777/cb".into(),
            pkce_challenge: "challenge".into(),
            username: "alice".into(),
            read_only: true,
            cred_ciphertext: vec![1, 2, 3],
            dek_wrap_code: vec![4, 5, 6],
            wrap_salt: crypto::new_salt(),
            expires_at,
        }
    }

    #[test]
    fn open_refuses_a_database_that_is_not_an_oauth_store() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("someones-app.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE sessions (id INTEGER PRIMARY KEY, cart TEXT NOT NULL);
                 INSERT INTO sessions (cart) VALUES ('precious');
                 CREATE TABLE orders (id INTEGER PRIMARY KEY);",
            )
            .unwrap();
        }

        let error = match open_test_file(&path) {
            Ok(_) => panic!("opening a stranger's database must fail"),
            Err(error) => format!("{error:#}"),
        };
        assert!(
            error.contains("not a current sql-mcp OAuth store"),
            "{error}"
        );

        // ...and the data is untouched.
        let conn = Connection::open(&path).unwrap();
        let carts: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE cart = 'precious'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(carts, 1, "the unrelated database was modified");
    }

    #[test]
    fn open_leaves_a_closed_foreign_wal_database_and_its_directory_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("foreign #+%25.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
            conn.execute("CREATE TABLE clients (name TEXT)", [])
                .unwrap();
            conn.execute("INSERT INTO clients VALUES ('keep')", [])
                .unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
        let error = open_test_file(&path).err().unwrap();
        assert!(
            error
                .to_string()
                .contains("not a current sql-mcp OAuth store"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(dir.path().read_dir().unwrap().count(), 1);
    }

    #[test]
    fn rejects_other_store_formats_without_rewriting_them() {
        let dir = tempfile::tempdir().unwrap();
        for marker in [
            0,
            i32::from_be_bytes(*b"SQMC"),
            i32::from_be_bytes(*b"SMC2"),
        ] {
            let path = dir.path().join(format!("store-{marker}.db"));
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(SCHEMA).unwrap();
            conn.execute("INSERT INTO clients VALUES ('keep', NULL, '[]', 0)", [])
                .unwrap();
            conn.pragma_update(None, "application_id", marker).unwrap();
            drop(conn);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            let before = std::fs::read(&path).unwrap();
            assert!(open_test_file(&path).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), before);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o644
                );
            }
        }
    }

    #[test]
    fn open_refuses_an_initialized_database_with_an_empty_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty-app.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute("VACUUM", []).unwrap();
        }
        let before = std::fs::read(&path).unwrap();
        assert!(!before.is_empty());

        let error = open_test_file(&path).err().unwrap();
        assert!(
            error
                .to_string()
                .contains("not a current sql-mcp OAuth store"),
            "{error:#}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn a_store_missing_its_binding_cannot_adopt_a_new_resource() {
        let (dir, store) = test_store();
        session_for(&store, "alice", "existing");
        let path = dir.path().join("oauth.db");
        drop(store);
        let conn = Connection::open(&path).unwrap();
        conn.execute("DELETE FROM grant_context", []).unwrap();
        drop(conn);

        assert!(open_test_file(&path).is_err());
        let conn = Connection::open(&path).unwrap();
        let count: i64 = conn
            .query_row("SELECT count(*) FROM sessions", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn open_creates_a_private_file_and_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oauth.db");
        let store = open_test_file(&path).unwrap();
        store.register_client("client", None, &[]).unwrap();
        session_for(&store, "alice", "survives-restart");
        drop(store);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "store must be private, got {mode:o}");
        }

        let store = open_test_file(&path).unwrap();
        assert!(
            store
                .lookup_access(&crypto::token_hash("access-survives-restart"))
                .unwrap()
                .is_some(),
            "reopening the store revoked a live session"
        );
        drop(store);

        let missing_parent = dir.path().join("nope").join("oauth.db");
        let err = match open_test_file(&missing_parent) {
            Ok(_) => panic!("open must refuse a missing parent directory"),
            Err(err) => format!("{err:#}"),
        };
        assert!(err.contains("mkdir"), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn refuses_public_stores_without_changing_permissions_or_contents() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.db");
        fs::write(&path, []).unwrap();
        for mode in [0o640, 0o606] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let before = fs::read(&path).unwrap();
            let error = open_test_file(&path).err().unwrap().to_string();
            assert!(
                error.contains("oauth.store") && error.contains("chmod 600"),
                "{error}"
            );
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                mode
            );
            assert_eq!(fs::read(&path).unwrap(), before);
            assert_eq!(dir.path().read_dir().unwrap().count(), 1);

            // First iteration tests a pre-existing empty file, then a valid store.
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            drop(open_test_file(&path).unwrap());
        }
    }

    #[test]
    #[cfg(any(unix, windows))]
    fn rechecks_aliases_before_initializing_a_store() {
        let dir = tempfile::tempdir().unwrap();
        let db = SqliteConfig {
            path: dir.path().join("app.db"),
            create: true,
        };
        let path = dir.path().join("store.db");
        assert_store_is_not_the_database(&path, &db.path).unwrap();
        fs::write(&db.path, []).unwrap();
        fs::hard_link(&db.path, &path).unwrap();
        let error = open_store_database(&path, Some(&db)).err().unwrap();
        assert!(
            error.to_string().contains("must be a different file"),
            "{error}"
        );
        assert_eq!(fs::metadata(&db.path).unwrap().len(), 0);
    }

    #[test]
    fn open_rejects_in_memory_store_paths() {
        let error = open_test_file(Path::new(":memory:")).err().unwrap();
        assert!(
            error.to_string().contains("must be a file path"),
            "{error:#}"
        );
    }

    #[test]
    #[cfg(unix)]
    fn open_rejects_dangling_symlink_without_creating_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("missing-target.db");
        let store = dir.path().join("oauth.db");
        std::os::unix::fs::symlink(&target, &store).unwrap();

        assert!(open_test_file(&store).is_err());
        assert!(!target.exists());
        assert!(std::fs::symlink_metadata(&store).unwrap().is_symlink());
    }

    #[test]
    #[cfg(unix)]
    fn open_rejects_uri_looking_paths() {
        let uri_parent = tempfile::Builder::new()
            .prefix(".oauth-uri-target-")
            .tempdir_in(".")
            .unwrap();
        let uri_parent_name = uri_parent.path().file_name().unwrap().to_str().unwrap();
        let uri_target = uri_parent.path().join("uri-target.db");
        // Sqlite resolves a URI against the process working directory, so this
        // sibling has to live there too rather than inside the tempdir. A guard
        // sweeps it up even if an assertion below panics.
        struct RemoveOnDrop(std::path::PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let literal_parent =
            RemoveOnDrop(std::path::PathBuf::from(format!("file:{uri_parent_name}")));
        std::fs::create_dir(&literal_parent.0).unwrap();
        let literal_path = literal_parent.0.join("uri-target.db?mode=rwc");

        let result = open_test_file(&literal_path).map(|_| ());
        let uri_was_created = uri_target.exists();
        let literal_was_created = literal_path.exists();

        let err = result.unwrap_err().to_string();
        assert!(err.contains("SQLite URI"), "{err}");
        assert!(!literal_was_created, "literal oauth.store path was created");
        assert!(
            !uri_was_created,
            "oauth.store path was interpreted as a SQLite URI"
        );
    }

    #[test]
    fn codes_are_single_use_and_expire() {
        let (_dir, store) = test_store();
        let hash = crypto::token_hash("the-code");

        store
            .insert_code(&hash, &code_record("client", now_secs() + CODE_TTL_SECS))
            .unwrap();
        let taken = store.take_code(&hash).unwrap().expect("first take");
        assert_eq!(taken.username, "alice");
        assert!(taken.read_only);
        assert_eq!(taken.cred_ciphertext, [1u8, 2, 3]);
        // Spent: the same code yields nothing.
        assert!(store.take_code(&hash).unwrap().is_none());

        // A blocked issuance cannot admit an already expired code.
        let stale = crypto::token_hash("stale-code");
        let error = store
            .insert_code(&stale, &code_record("client", now_secs() - 1))
            .unwrap_err();
        assert!(error.is::<GrantInactive>());
        assert!(store.take_code(&stale).unwrap().is_none());
    }

    #[test]
    fn pending_codes_keep_the_shortest_sign_in_limit_across_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let open = |limit| Store::open(&path, StoreLimits::default(), "test", None, limit).unwrap();
        let hash = crypto::token_hash("pending");
        let code = code_record("client", now_secs() + CODE_TTL_SECS);
        let store = open(Some(600));
        store.register_client("client", None, &[]).unwrap();
        store.insert_code(&hash, &code).unwrap();
        drop(store);
        // Both grant limits exceed the exchange timeout. The code's own
        // expiration cannot stand in for the eventual session deadline.
        drop(open(Some(300)));
        let pending = open(None).take_code(&hash).unwrap().unwrap();
        assert_eq!(pending.deadline, Some(code.signed_in_at + 300));
        assert_eq!(pending.expires_at, code.expires_at);
    }

    fn session_for(store: &Store, username: &str, tag: &str) -> i64 {
        try_session_for(store, username, tag).unwrap().0
    }

    fn try_session_for(store: &Store, username: &str, tag: &str) -> Result<(i64, i64)> {
        store.create_session(NewSession {
            signed_in_at: now_secs(),
            deadline: None,
            client_id: "client",
            username,
            read_only: false,
            refresh_family_hash: &crypto::token_hash(&format!("family-{tag}")),
            access_hash: &crypto::token_hash(&format!("access-{tag}")),
            refresh_hash: &crypto::token_hash(&format!("refresh-{tag}")),
            wrap_salt: &crypto::new_salt(),
            dek_wrap_access: &[],
            dek_wrap_refresh: &[],
            cred_ciphertext: &[],
            access_ttl: 3600,
            refresh_ttl: 7200,
        })
    }

    #[test]
    fn sessions_are_capped_per_user() {
        let (_dir, store) = test_store();
        for i in 0..(StoreLimits::default().sign_ins_per_user + 20) {
            session_for(&store, "alice", &format!("busy-{i}"));
        }
        let held: i64 = store
            .lock()
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE username = 'alice'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(
            held <= StoreLimits::default().sign_ins_per_user,
            "one user holds {held} sessions"
        );
        // The newest sign-in is the one that survived.
        assert!(
            store
                .lookup_access(&crypto::token_hash(&format!(
                    "access-busy-{}",
                    StoreLimits::default().sign_ins_per_user + 19
                )))
                .unwrap()
                .is_some()
        );
        // Another user is unaffected by their neighbour's churn.
        session_for(&store, "bob", "quiet-1");
        assert!(
            store
                .lookup_access(&crypto::token_hash("access-quiet-1"))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn refreshing_an_older_grant_makes_it_newest_even_in_the_same_second() {
        let (_dir, mut store) = test_store();
        store.limits.sign_ins_per_user = 2;
        session_for(&store, "alice", "a");
        session_for(&store, "alice", "b");
        // Force the next rotation to sort after both regardless of wall clock.
        store
            .lock()
            .execute(
                "UPDATE sessions SET rotated_at = ?1",
                [(now_secs() + 60) * 1_000_000],
            )
            .unwrap();
        let rotation = Rotation {
            access_hash: crypto::token_hash("rotated-a"),
            refresh_hash: crypto::token_hash("new-refresh-a"),
            wrap_salt: crypto::new_salt(),
            dek_wrap_access: Vec::new(),
            dek_wrap_refresh: Vec::new(),
            access_ttl: 3600,
            refresh_ttl: 7200,
        };
        let outcome = store
            .rotate(
                &crypto::token_hash("family-a"),
                &crypto::token_hash("refresh-a"),
                |_| Some((rotation, ())),
            )
            .unwrap();
        assert!(matches!(outcome, RotateOutcome::Rotated { .. }));
        session_for(&store, "alice", "c");
        assert!(
            store
                .lookup_access(&crypto::token_hash("rotated-a"))
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .lookup_access(&crypto::token_hash("access-b"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn reducing_limits_on_restart_retires_old_grants() {
        let (dir, store) = test_store();
        for (user, tag) in [
            ("alice", "a1"),
            ("bob", "b1"),
            ("alice", "a2"),
            ("alice", "a3"),
        ] {
            session_for(&store, user, tag);
        }
        drop(store);
        let reopen = |total| {
            Store::open(
                &dir.path().join("oauth.db"),
                StoreLimits {
                    sign_ins_per_user: 1,
                    sign_ins: total,
                    ..Default::default()
                },
                "test",
                None,
                None,
            )
            .unwrap()
        };
        let active = |store: &Store, tag| {
            store
                .lookup_refresh(&crypto::token_hash(&format!("refresh-{tag}")))
                .unwrap()
                .is_some()
        };
        let store = reopen(2);
        assert!(!active(&store, "a1") && !active(&store, "a2"));
        assert!(active(&store, "b1") && active(&store, "a3"));
        drop(store);
        let store = reopen(1);
        assert!(!active(&store, "b1") && active(&store, "a3"));
    }

    #[test]
    fn sessions_round_trip_rotate_and_expire() {
        let (_dir, store) = test_store();
        let access = crypto::new_token();
        let refresh = crypto::new_token();
        let family_hash = crypto::token_hash(&crypto::new_refresh_family());
        let now = now_secs();

        let (id, _) = store
            .create_session(NewSession {
                signed_in_at: now_secs(),
                deadline: None,
                client_id: "client",
                username: "alice",
                read_only: false,
                refresh_family_hash: &family_hash,
                access_hash: &crypto::token_hash(&access),
                refresh_hash: &crypto::token_hash(&refresh),
                wrap_salt: &crypto::new_salt(),
                dek_wrap_access: &[7u8; 44],
                dek_wrap_refresh: &[8u8; 44],
                cred_ciphertext: &[9u8; 60],
                access_ttl: 3600,
                refresh_ttl: 86_400,
            })
            .unwrap();

        let session = store
            .lookup_access(&crypto::token_hash(&access))
            .unwrap()
            .expect("live access token");
        assert_eq!(session.id, id);
        assert!(!session.read_only);
        assert!(
            store
                .lookup_access(&crypto::token_hash("wrong"))
                .unwrap()
                .is_none()
        );

        // Rotation: the new pair works, the old pair is dead, the id and the
        // credential blob are untouched.
        let new_access = crypto::new_token();
        let new_refresh = crypto::new_token();
        let rotation = |access: &str, refresh: &str| Rotation {
            access_hash: crypto::token_hash(access),
            refresh_hash: crypto::token_hash(refresh),
            wrap_salt: crypto::new_salt(),
            dek_wrap_access: vec![10u8; 44],
            dek_wrap_refresh: vec![11u8; 44],
            access_ttl: 3600,
            refresh_ttl: 86_400,
        };
        let won = store
            .rotate(&family_hash, &crypto::token_hash(&refresh), |_| {
                Some((rotation(&new_access, &new_refresh), ()))
            })
            .unwrap();
        let RotateOutcome::Rotated {
            access_expires_at, ..
        } = won
        else {
            panic!("the first rotation with the live refresh hash must win");
        };
        assert!(access_expires_at >= now + 3600);
        assert!(
            store
                .lookup_access(&crypto::token_hash(&access))
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .lookup_refresh(&crypto::token_hash(&refresh))
                .unwrap()
                .is_none()
        );
        let rotated = store
            .lookup_refresh(&crypto::token_hash(&new_refresh))
            .unwrap()
            .expect("rotated refresh token");
        assert_eq!(rotated.id, id);
        assert_eq!(rotated.cred_ciphertext, [9u8; 60]);

        // A second holder of the old hash revokes the entire grant before
        // any work is done with the replacement token's wrapped key.
        let replay = store
            .rotate::<()>(&family_hash, &crypto::token_hash(&refresh), |_| {
                panic!("replay reached token issuance")
            })
            .unwrap();
        assert_eq!(replay, RotateOutcome::Replay);
        assert!(
            store
                .lookup_refresh(&crypto::token_hash(&new_refresh))
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .lookup_access(&crypto::token_hash(&new_access))
                .unwrap()
                .is_none()
        );

        // An expired access token is refused even before cleanup deletes rows.
        let id = session_for(&store, "bob", "expired");
        store
            .lock()
            .execute(
                "UPDATE sessions SET access_expires_at = 0 WHERE id = ?1",
                [id],
            )
            .unwrap();
        store.cleanup_expired().unwrap();
        assert!(
            store
                .lookup_access(&crypto::token_hash("access-expired"))
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .lookup_refresh(&crypto::token_hash("refresh-expired"))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn clients_register_and_cap() {
        let (_dir, store) = test_store();
        store
            .register_client("c1", Some("Agent"), &["https://a.example/cb".into()])
            .unwrap();
        let client = store.client("c1").unwrap().expect("registered client");
        assert_eq!(client.client_name.as_deref(), Some("Agent"));
        assert_eq!(client.redirect_uris, ["https://a.example/cb"]);
        assert!(store.client("nope").unwrap().is_none());

        // Duplicate ids are refused by the primary key.
        assert!(store.register_client("c1", None, &[]).is_err());
    }

    #[test]
    fn registration_reclaims_a_slot_only_after_grant_expiry() {
        let (_dir, mut store) = test_store();
        store.limits.clients = 1;
        session_for(&store, "alice", "live");
        let error = store.register_client("blocked", None, &[]).unwrap_err();
        assert!(error.is::<ClientRegistryFull>());
        store
            .lock()
            .execute(
                "UPDATE sessions SET access_expires_at = 0, refresh_expires_at = 0",
                [],
            )
            .unwrap();
        store.register_client("fresh", None, &[]).unwrap();
        assert!(store.client("fresh").unwrap().is_some());
        assert!(store.client("client").unwrap().is_none());
    }

    #[test]
    fn new_memory_instance_invalidates_the_old_store_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.db");
        let sqlite = SqliteConfig {
            path: ":memory:".into(),
            create: false,
        };
        let open =
            || Store::open(&path, StoreLimits::default(), "memory", Some(&sqlite), None).unwrap();
        let old = open();
        old.register_client("client", None, &[]).unwrap();
        session_for(&old, "alice", "old");
        assert!(old.hold_client("client", 600).unwrap());
        let mut new = open();
        assert!(!old.hold_client("client", 600).unwrap());
        new.limits.clients = 1;
        new.register_client("new", None, &[]).unwrap();
        new.register_client("client", None, &[]).unwrap();
        session_for(&new, "alice", "new");
        assert!(
            old.lookup_access(&crypto::token_hash("access-old"))
                .unwrap()
                .is_none()
        );
        assert!(
            old.lookup_access(&crypto::token_hash("access-new"))
                .unwrap()
                .is_none()
        );
        assert!(
            new.lookup_access(&crypto::token_hash("access-old"))
                .unwrap()
                .is_none()
        );
        assert!(
            new.lookup_access(&crypto::token_hash("access-new"))
                .unwrap()
                .is_some()
        );
        assert!(
            old.insert_code(
                &crypto::token_hash("old"),
                &code_record("client", now_secs() + 60)
            )
            .is_err()
        );
    }

    #[test]
    fn failed_insert_does_not_evict_an_existing_grant() {
        let (_dir, mut store) = test_store();
        store.limits.sign_ins_per_user = 1;
        session_for(&store, "alice", "existing");
        session_for(&store, "bob", "duplicate");
        assert!(try_session_for(&store, "alice", "duplicate").is_err());
        assert!(
            store
                .lookup_access(&crypto::token_hash("access-existing"))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn lower_client_cap_prunes_enough_or_rolls_back() {
        let (_dir, mut store) = test_store();
        for id in ["unused1", "unused2"] {
            store.register_client(id, None, &[]).unwrap();
        }
        session_for(&store, "alice", "existing");
        store.limits.clients = 1;
        let error = store.register_client("new", None, &[]).unwrap_err();
        assert!(error.downcast_ref::<ClientRegistryFull>().is_some());
        for id in ["client", "unused1", "unused2"] {
            assert!(store.client(id).unwrap().is_some());
        }
        store.limits.clients = 2;
        store.register_client("new", None, &[]).unwrap();
        assert!(store.client("client").unwrap().is_some());
        assert!(store.client("new").unwrap().is_some());
        for id in ["unused1", "unused2"] {
            assert!(store.client(id).unwrap().is_none());
        }
    }
}
