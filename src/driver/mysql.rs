use super::SessionAccess;
use anyhow::{Context, Result, bail};
use futures_util::FutureExt;
use mysql_async::consts::{ColumnFlags, ColumnType};
use mysql_async::prelude::*;
use mysql_async::{Column, Conn, OptsBuilder, SslOpts, Value};
use secrecy::ExposeSecret;
use std::sync::Arc;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::config::{Credentials, NetParams};
use crate::driver::{
    BackendProfile, Driver, Limits, QueryOutput, ResultSet, TCP_KEEPALIVE_IDLE, cap_cell,
    estimate_bytes, float_to_json, to_hex,
};

pub(super) mod oauth;

const READ_ONLY_PRIVILEGES: &[&str] = &["SELECT", "SHOW VIEW", "USAGE"];

// MySQL collation id 63 is the binary charset; it marks BLOB/VARBINARY/BIT and
// similar columns, which share wire types with TEXT but carry a text collation.
const BINARY_CHARSET: u16 = 63;

const DEFAULT_PORT: u16 = 3306;

struct PendingConnection(Option<Conn>);

impl Drop for PendingConnection {
    fn drop(&mut self) {
        // mysql_async's normal Drop may schedule a background task to drain a
        // result. disconnect sets the disconnected flag before its first I/O,
        // so polling it once closes the socket even if the result is stalled.
        if let Some(conn) = self.0.take() {
            let _ = conn.disconnect().now_or_never();
        }
    }
}

pub struct MySqlDriver {
    conn: Mutex<Option<Conn>>,
    profile: &'static BackendProfile,
    read_only: bool,
}

impl MySqlDriver {
    pub async fn connect(
        config: &NetParams,
        credentials: impl std::borrow::Borrow<Credentials>,
        profile: &'static BackendProfile,
        read_only: bool,
        oauth: bool,
    ) -> Result<Self> {
        let opts = connection_options(config, credentials.borrow(), oauth)?;
        let username = oauth.then(|| credentials.borrow().user.clone());
        drop(credentials);
        let conn = Conn::new(opts)
            .await
            .context("failed to connect to the database")?;
        let mut pending = PendingConnection(Some(conn));
        if let Some(username) = username {
            oauth::verify_password_account(pending.0.as_mut().unwrap(), &username).await?;
        }
        Ok(Self {
            conn: Mutex::new(pending.0.take()),
            profile,
            read_only,
        })
    }
}

fn connection_options(
    config: &NetParams,
    credentials: &Credentials,
    oauth: bool,
) -> Result<OptsBuilder> {
    // mysql_async 0.37 may negotiate caching_sha2_password before we can
    // inspect the account. Without TLS its RSA helper panics on oversized
    // input. Allow room for SHA-1 OAEP padding (RFC 8017 §7.1.1) and the
    // terminating NUL even on a 1024-bit key. This can go once it is fallible.
    const MAX_RSA_PASSWORD_BYTES: usize = 128 - (2 * 20 + 2) - 1;
    if oauth && !config.tls && credentials.password.expose_secret().len() > MAX_RSA_PASSWORD_BYTES {
        bail!("OAuth passwords over {MAX_RSA_PASSWORD_BYTES} bytes require database TLS");
    }
    let mut opts = OptsBuilder::default()
        .ip_or_hostname(config.host.clone())
        .tcp_port(config.port.unwrap_or(DEFAULT_PORT))
        .user(Some(credentials.user.clone()))
        .pass(Some(credentials.password.expose_secret().to_owned()))
        .db_name(config.database.clone())
        .tcp_keepalive(Some(TCP_KEEPALIVE_IDLE));

    if config.tls {
        let mut ssl = SslOpts::default();
        if let Some(ca) = &config.tls_ca {
            // mysql_async otherwise adds the bundle to its public roots.
            ssl = ssl
                .with_disable_built_in_roots(true)
                .with_root_certs(vec![ca.clone().into()]);
        }
        if config.tls_insecure {
            ssl = ssl
                .with_danger_accept_invalid_certs(true)
                .with_danger_skip_domain_validation(true);
        }
        opts = opts.ssl_opts(ssl);
    }

    if oauth {
        opts = opts.prefer_socket(false);
    }
    Ok(opts)
}

async fn assert_read_only_conn(conn: &mut Conn) -> Result<()> {
    // MariaDB can append a password verifier. Consume each row immediately
    // and return only trusted, static descriptions to the caller.
    let violations = conn
        .query_fold(
            "SHOW GRANTS",
            Vec::new(),
            |mut violations, mut row: mysql_async::Row| {
                let reason = match row.take::<Value, _>(0) {
                    Some(Value::Bytes(bytes)) => {
                        let bytes = Zeroizing::new(bytes);
                        match std::str::from_utf8(&bytes) {
                            Ok(line) => grant_violation(line),
                            Err(_) => Some("unreadable grant".to_owned()),
                        }
                    }
                    _ => Some("missing grant".to_owned()),
                };
                if let Some(reason) = reason {
                    violations.push(format!("  disqualifying: {reason}"));
                }
                violations
            },
        )
        .await?;
    if !violations.is_empty() {
        bail!(
            "account is not read-only; the following grants permit mutation \
             (or could not be verified):\n{}\n\n\
             Grant this account only SELECT (and optionally SHOW VIEW), or run \
             without --read-only.",
            violations.join("\n")
        );
    }
    Ok(())
}

#[async_trait::async_trait]
impl Driver for MySqlDriver {
    async fn shutdown(self: Arc<Self>) {
        drop(PendingConnection(self.conn.lock().await.take()));
    }

    fn name(&self) -> &'static str {
        self.profile.name()
    }

    fn connection_closed(&self) -> bool {
        self.conn
            .try_lock()
            .is_ok_and(|conn| conn.as_ref().is_none_or(Conn::is_disconnected))
    }

    async fn assert_read_only(&self) -> Result<()> {
        let mut guard = self.conn.lock().await;
        let conn = match guard.as_mut() {
            Some(conn) => conn,
            None => unreachable!("assert_read_only runs right after connect"),
        };
        assert_read_only_conn(conn).await
    }

    async fn exec(&self, sql: &str, limits: Limits, access: &SessionAccess) -> Result<QueryOutput> {
        let mut guard = tokio::select! {
            biased;
            error = access.cancelled() => return Err(error),
            guard = self.conn.lock() => guard,
        };
        let Some(conn) = guard.as_mut().filter(|conn| !conn.is_disconnected()) else {
            *guard = None;
            bail!(self.profile.lost_before_dispatch(self.read_only));
        };
        access.check().await?;
        access.mark_dispatched();
        match run_query(conn, sql, limits).await {
            Ok(output) => Ok(output),
            // Never retry. A write could run twice.
            Err(e) if e.is_fatal() => {
                *guard = None;
                Err(anyhow::Error::new(e).context(self.profile.connection_lost(self.read_only)))
            }
            Err(e) => Err(e.into()),
        }
    }
}

/// Run one sql_exec payload, consuming every result set before returning. A set
/// left pending would hand its bytes (and any buffered error packet) to the next
/// tool call. Rows past a cap are still read off the wire and dropped, which costs
/// nothing extra since the server has already sent them.
async fn run_query(conn: &mut Conn, sql: &str, limits: Limits) -> mysql_async::Result<QueryOutput> {
    let mut result = conn.query_iter(sql).await?;

    let mut result_sets = Vec::new();
    let mut error = None;
    let mut spent_bytes: u64 = 0;

    loop {
        let columns: Vec<Column> = match result.columns() {
            Some(cols) => cols.to_vec(),
            None => Vec::new(),
        };
        let mut rows: Vec<Vec<serde_json::Value>> = Vec::new();
        let mut truncated = false;

        loop {
            match result.next().await {
                Ok(Some(row)) => {
                    if truncated {
                        // Already capped; keep draining the set off the wire, store nothing.
                        continue;
                    }
                    if limits.max_rows != 0 && rows.len() as u64 >= limits.max_rows {
                        truncated = true;
                        continue;
                    }
                    let json_row: Vec<serde_json::Value> = columns
                        .iter()
                        .enumerate()
                        .map(|(i, col)| {
                            cap_cell(
                                value_to_json(row.as_ref(i).unwrap_or(&Value::NULL), col),
                                limits.max_cell_bytes,
                            )
                        })
                        .collect();
                    let row_bytes: u64 = json_row.iter().map(estimate_bytes).sum::<u64>() + 2;
                    if limits.max_response_bytes != 0
                        && spent_bytes + row_bytes > limits.max_response_bytes
                    {
                        truncated = true;
                        continue;
                    }
                    spent_bytes += row_bytes;
                    rows.push(json_row);
                }
                Ok(None) => break,
                Err(e) if e.is_fatal() => return Err(e),

                Err(e) => {
                    error = Some(e.to_string());
                    break;
                }
            }
        }

        let is_result_set = !columns.is_empty();
        result_sets.push(ResultSet {
            columns: columns.iter().map(|c| c.name_str().into_owned()).collect(),
            rows,
            rows_affected: if is_result_set {
                None
            } else {
                Some(result.affected_rows())
            },
            last_insert_id: result
                .last_insert_id()
                .filter(|&id| id != 0)
                .and_then(|id| i64::try_from(id).ok()),
            truncated,
        });

        if error.is_some() {
            break;
        }
        // `is_empty()` lies when a later statement failed: mysql_async parks that ERR
        // packet in the connection and reading it cleared the status flags, so neither
        // has_rows nor more_results can see it. One more next() surfaces the parked error
        // and clears it so it cannot poison the next call; on a truly empty result this
        // probe touches no I/O and returns Ok(None).
        if result.is_empty() {
            match result.next().await {
                Ok(_) => {}
                Err(e) if e.is_fatal() => return Err(e),
                Err(e) => error = Some(e.to_string()),
            }
            break;
        }
    }

    Ok(QueryOutput { result_sets, error })
}

/// Map a MySQL value to JSON: NULL, number, or string, with binary data kept as
/// hex. query_iter uses the text protocol, so non-NULL values arrive as Bytes
/// regardless of declared type; numeric columns are coerced back to JSON numbers
/// from the column metadata. DECIMAL/NEWDECIMAL stay strings so precision is never
/// lost to a float. Binary-charset columns (BLOB/VARBINARY/BIT/GEOMETRY) are hex,
/// since lossy UTF-8 would corrupt them.
fn value_to_json(value: &Value, column: &Column) -> serde_json::Value {
    use serde_json::Value as J;
    let bytes = match value {
        Value::NULL => return J::Null,
        Value::Int(i) => return J::from(*i),
        Value::UInt(u) => return J::from(*u),

        Value::Float(f) => {
            // Round-trip through the f32's shortest decimal form rather than `as f64`,
            // which would surface noise digits (0.1f32 becomes 0.10000000149... as f64).
            return f
                .to_string()
                .parse::<f64>()
                .map(float_to_json)
                .unwrap_or_else(|_| J::String(f.to_string()));
        }
        Value::Double(d) => return float_to_json(*d),
        Value::Date(..) | Value::Time(..) => return J::String(format_temporal(value)),
        Value::Bytes(b) => b,
    };

    let unsigned = column.flags().contains(ColumnFlags::UNSIGNED_FLAG);
    match column.column_type() {
        ColumnType::MYSQL_TYPE_TINY
        | ColumnType::MYSQL_TYPE_SHORT
        | ColumnType::MYSQL_TYPE_INT24
        | ColumnType::MYSQL_TYPE_LONG
        | ColumnType::MYSQL_TYPE_LONGLONG
        | ColumnType::MYSQL_TYPE_YEAR => {
            let text = String::from_utf8_lossy(bytes);
            if unsigned {
                text.parse::<u64>().map(J::from)
            } else {
                text.parse::<i64>().map(J::from)
            }
            .unwrap_or_else(|_| J::String(text.into_owned()))
        }
        ColumnType::MYSQL_TYPE_FLOAT | ColumnType::MYSQL_TYPE_DOUBLE => {
            let text = String::from_utf8_lossy(bytes);
            text.parse::<f64>()
                .map(float_to_json)
                .unwrap_or_else(|_| J::String(text.into_owned()))
        }

        ColumnType::MYSQL_TYPE_TINY_BLOB
        | ColumnType::MYSQL_TYPE_MEDIUM_BLOB
        | ColumnType::MYSQL_TYPE_LONG_BLOB
        | ColumnType::MYSQL_TYPE_BLOB
        | ColumnType::MYSQL_TYPE_STRING
        | ColumnType::MYSQL_TYPE_VAR_STRING
        | ColumnType::MYSQL_TYPE_VARCHAR
        | ColumnType::MYSQL_TYPE_BIT
        | ColumnType::MYSQL_TYPE_GEOMETRY
            if column.character_set() == BINARY_CHARSET =>
        {
            J::String(to_hex(bytes))
        }

        _ => J::String(String::from_utf8_lossy(bytes).into_owned()),
    }
}

fn format_temporal(value: &Value) -> String {
    match value {
        Value::Date(y, mo, d, h, mi, s, us) => {
            let mut out = format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}");
            if *us > 0 {
                out.push_str(&format!(".{us:06}"));
            }
            out
        }
        Value::Time(neg, days, h, mi, s, us) => {
            let hours = (*days) * 24 + *h as u32;
            let sign = if *neg { "-" } else { "" };
            let mut out = format!("{sign}{hours:02}:{mi:02}:{s:02}");
            if *us > 0 {
                out.push_str(&format!(".{us:06}"));
            }
            out
        }
        _ => String::new(),
    }
}

/// Given the text after a column list's opening '(' in SHOW GRANTS, consume
/// one identifier at a time. A doubled identifier quote is a literal quote.
fn after_grant_columns(mut rest: &str) -> Option<&str> {
    loop {
        rest = rest.trim_start();
        match rest.chars().next()? {
            quote @ ('`' | '"') => {
                rest = rest.strip_prefix(quote)?;
                loop {
                    let (_, tail) = rest.split_once(quote)?;
                    match tail.strip_prefix(quote) {
                        Some(more) => rest = more,
                        None => {
                            rest = tail;
                            break;
                        }
                    }
                }
            }
            _ => {
                let tail = rest
                    .trim_start_matches(|c: char| c.is_alphanumeric() || matches!(c, '_' | '$'));
                if tail.len() == rest.len() {
                    return None;
                }
                rest = tail;
            }
        }
        rest = rest.trim_start();
        if let Some(tail) = rest.strip_prefix(')') {
            return Some(tail);
        }
        rest = rest.strip_prefix(',')?;
    }
}

/// Inspect one SHOW GRANTS line. Returns Some(reason) if it permits mutation (or
/// cannot be verified, such as a role grant), or None if it is read-only.
fn grant_violation(line: &str) -> Option<String> {
    let line = line.trim();
    let Some(rest) = line
        .get(6..)
        .filter(|_| line[..6].eq_ignore_ascii_case("GRANT "))
    else {
        return Some("unrecognized grant statement".to_owned());
    };
    // Only copy privilege names. Punctuation and keywords in quoted column
    // names have no bearing on where the privilege list ends.
    let mut privileges = Zeroizing::new(String::with_capacity(rest.len()));
    let mut chars = rest.chars();
    let invalid = || Some("role or unverifiable grant".to_owned());
    loop {
        let Some(ch) = chars.next() else {
            return invalid();
        };
        match ch {
            '(' => {
                let Some(tail) = after_grant_columns(chars.as_str()) else {
                    return invalid();
                };
                if !tail.trim_start().starts_with(',')
                    && !tail
                        .get(..4)
                        .is_some_and(|s| s.eq_ignore_ascii_case(" ON "))
                {
                    return invalid();
                }
                chars = tail.chars();
            }
            ')' | '`' | '"' | '\'' => return invalid(),
            _ => {
                privileges.push(ch.to_ascii_uppercase());
                if privileges.ends_with(" ON ") {
                    let end = privileges.len() - 4;
                    privileges.truncate(end);
                    break;
                }
            }
        }
    }
    let option = b"WITH GRANT OPTION";
    if chars
        .as_str()
        .as_bytes()
        .windows(option.len())
        .any(|w| w.eq_ignore_ascii_case(option))
    {
        return Some("WITH GRANT OPTION".to_owned());
    }
    let mut reasons = Vec::new();
    for name in privileges.split(',').map(str::trim) {
        if name.is_empty() {
            return invalid();
        }
        if READ_ONLY_PRIVILEGES.contains(&name) {
            continue;
        }
        // Never echo an unfamiliar token, even if it resembles a privilege.
        let reason = [
            "INSERT",
            "UPDATE",
            "DELETE",
            "EXECUTE",
            "ALL PRIVILEGES",
            "CREATE",
            "DROP",
            "ALTER",
            "PROCESS",
            "FILE",
        ]
        .into_iter()
        .find(|known| *known == name)
        .unwrap_or("unsupported privilege");
        if !reasons.contains(&reason) {
            reasons.push(reason);
        }
    }
    (!reasons.is_empty()).then(|| reasons.join(", "))
}

#[cfg(test)]
mod tests {
    use super::{Credentials, NetParams, connection_options, grant_violation};

    #[test]
    fn explicit_tls_ca_replaces_the_public_roots() {
        let credentials = Credentials {
            user: "test".into(),
            password: "pw".into(),
        };
        let mut config: NetParams = toml::from_str("host = 'db.example'\ntls = true").unwrap();
        let uses_public_roots = |config: &NetParams| {
            let options =
                mysql_async::Opts::from(connection_options(config, &credentials, true).unwrap());
            !options.ssl_opts().unwrap().disable_built_in_roots()
        };
        assert!(uses_public_roots(&config));
        config.tls_ca = Some("local-ca.pem".into());
        assert!(!uses_public_roots(&config));
    }

    #[test]
    fn oauth_limits_password_bytes_only_on_the_rsa_path() {
        let mut config: NetParams = toml::from_str("host = 'localhost'").unwrap();
        let mut credentials = Credentials {
            user: "test".into(),
            password: "a".repeat(85).into(),
        };
        assert!(connection_options(&config, &credentials, true).is_ok());
        credentials.password = "é".repeat(43).into();
        assert!(connection_options(&config, &credentials, true).is_err());
        config.tls = true;
        assert!(connection_options(&config, &credentials, true).is_ok());
    }

    #[test]
    fn diagnostics_never_reflect_account_or_verifier_text() {
        assert_eq!(
            grant_violation(
                "GRANT SELECT, INSERT, EXECUTE ON app.* TO user IDENTIFIED BY PASSWORD '*sentinel'"
            )
            .as_deref(),
            Some("INSERT, EXECUTE")
        );
        for line in [
            "GRANT ALL PRIVILEGES ON *.* TO user IDENTIFIED BY PASSWORD '*sentinel'",
            "GRANT role TO user IDENTIFIED VIA ed25519 USING 'sentinel'",
            "GRANT sentinel ON *.* TO user",
            "GRANT SELECT ON db.* TO user IDENTIFIED BY PASSWORD '*sentinel' WITH GRANT OPTION",
        ] {
            assert!(
                !grant_violation(line)
                    .unwrap()
                    .to_lowercase()
                    .contains("sentinel")
            );
        }
    }

    #[test]
    fn allows_read_only_grants() {
        assert!(grant_violation("GRANT USAGE ON *.* TO `ro`@`%`").is_none());
        assert!(grant_violation("GRANT SELECT ON `app`.* TO `ro`@`%`").is_none());
        assert!(grant_violation("GRANT SELECT, SHOW VIEW ON `app`.* TO `ro`@`%`").is_none());
        assert!(grant_violation("GRANT SELECT (id, name) ON `app`.`t` TO `ro`@`%`").is_none());
    }

    #[test]
    fn rejects_writable_grants() {
        assert!(grant_violation("GRANT ALL PRIVILEGES ON *.* TO `x`@`%`").is_some());
        assert!(grant_violation("GRANT SELECT, INSERT ON `app`.* TO `x`@`%`").is_some());
        assert!(grant_violation("GRANT SELECT, UPDATE (col) ON `app`.`t` TO `x`@`%`").is_some());
        assert!(grant_violation("GRANT DROP ON `app`.* TO `x`@`%`").is_some());
        assert!(grant_violation("GRANT PROCESS ON *.* TO `x`@`%`").is_some());
        assert!(grant_violation("GRANT FILE ON *.* TO `x`@`%`").is_some());
    }

    #[test]
    fn rejects_grant_option_and_roles() {
        assert!(grant_violation("GRANT SELECT ON *.* TO `x`@`%` WITH GRANT OPTION").is_some());
        assert!(grant_violation("GRANT `read_role` TO `x`@`%`").is_some());
    }

    #[test]
    fn quoted_columns_do_not_change_the_privilege_list() {
        for column in [
            "`a on b`",
            "`closing) on date`",
            "`opening(, date`",
            "`one``two) ON three`",
            r#""one""two) ON three""#,
            "`WITH GRANT OPTION`",
        ] {
            let select = format!("GRANT SELECT ({column}, c)");
            let target = "ON `app`.`t` TO `x`@`%`";
            assert_eq!(grant_violation(&format!("{select} {target}")), None);
            assert_eq!(
                grant_violation(&format!("{select}, UPDATE (c) {target}")).as_deref(),
                Some("UPDATE")
            );
        }
    }

    #[test]
    fn malformed_column_lists_are_refused() {
        for columns in [
            "()",
            "(`unclosed)",
            "(a,)",
            "(a(b))",
            "(a))",
            "(a) (b)",
            "(a",
        ] {
            let line = format!("GRANT SELECT {columns} ON app.t TO ro");
            assert!(grant_violation(&line).is_some(), "{columns}");
        }
    }
}
