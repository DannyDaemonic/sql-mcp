use anyhow::{Context, Result, bail};
use mysql_async::consts::{ColumnFlags, ColumnType};
use mysql_async::prelude::*;
use mysql_async::{Column, Conn, Opts, OptsBuilder, SslOpts, Value};
use tokio::sync::Mutex;

use crate::config::NetConfig;
use crate::driver::{
    BackendProfile, Driver, Limits, QueryOutput, ResultSet, cap_cell, estimate_bytes,
    float_to_json, to_hex,
};

const READ_ONLY_PRIVILEGES: &[&str] = &["SELECT", "SHOW VIEW", "USAGE"];

// MySQL collation id 63 is the binary charset; it marks BLOB/VARBINARY/BIT and
// similar columns, which share wire types with TEXT but carry a text collation.
const BINARY_CHARSET: u16 = 63;

const DEFAULT_PORT: u16 = 3306;

pub struct MySqlDriver {
    opts: Opts,
    // One persistent connection, not a pool: tool calls are serial, and a single
    // session keeps USE/SET/temp-table state stable across calls. `None` means the
    // previous call hit a fatal (connection-level) error; the next call reconnects.
    conn: Mutex<Option<Conn>>,
    profile: &'static BackendProfile,
    read_only: bool,
}

impl MySqlDriver {
    pub async fn connect(
        config: &NetConfig,
        profile: &'static BackendProfile,
        read_only: bool,
    ) -> Result<Self> {
        let mut opts = OptsBuilder::default()
            .ip_or_hostname(config.host.clone())
            .tcp_port(config.port.unwrap_or(DEFAULT_PORT))
            .user(Some(config.user.clone()))
            .pass(Some(config.password.clone()))
            .db_name(config.database.clone());

        if config.tls {
            let mut ssl = SslOpts::default();
            if let Some(ca) = &config.tls_ca {
                ssl = ssl.with_root_certs(vec![ca.clone().into()]);
            }
            if config.tls_insecure {
                ssl = ssl
                    .with_danger_accept_invalid_certs(true)
                    .with_danger_skip_domain_validation(true);
            }
            opts = opts.ssl_opts(ssl);
        }

        let opts = Opts::from(opts);

        let conn = Conn::new(opts.clone())
            .await
            .context("failed to connect to the database")?;
        Ok(Self {
            opts,
            conn: Mutex::new(Some(conn)),
            profile,
            read_only,
        })
    }
}

#[async_trait::async_trait]
impl Driver for MySqlDriver {
    fn name(&self) -> &'static str {
        self.profile.name()
    }

    fn introspection_hint(&self) -> &'static str {
        self.profile.introspection_hint()
    }

    fn exec_notes(&self) -> &'static str {
        self.profile.exec_notes()
    }

    async fn assert_read_only(&self) -> Result<()> {
        let mut guard = self.conn.lock().await;
        let conn = match guard.as_mut() {
            Some(conn) => conn,
            None => unreachable!("assert_read_only runs right after connect"),
        };
        let grants: Vec<String> = conn.query("SHOW GRANTS").await?;

        let mut violations = Vec::new();
        for line in &grants {
            if let Some(reason) = grant_violation(line) {
                violations.push(format!("  {line}\n      -> disqualifying: {reason}"));
            }
        }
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

    async fn exec(&self, sql: &str, limits: Limits) -> Result<QueryOutput> {
        let mut guard = self.conn.lock().await;
        if guard.is_none() {
            *guard = Some(
                Conn::new(self.opts.clone())
                    .await
                    .context("reconnecting to the database")?,
            );
        }
        let conn = guard.as_mut().expect("connection established above");

        match run_query(conn, sql, limits).await {
            Ok(output) => Ok(output),
            // The connection is broken: drop it so the next call reconnects, and never
            // silently retry the statement; if it was a write, a retry could run it twice.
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

/// Inspect one SHOW GRANTS line. Returns Some(reason) if it permits mutation (or
/// cannot be verified, such as a role grant), or None if it is read-only.
fn grant_violation(line: &str) -> Option<String> {
    let upper = line.trim().to_uppercase();

    // WITH GRANT OPTION lets the account grant itself anything later.
    if upper.contains("WITH GRANT OPTION") {
        return Some("WITH GRANT OPTION".to_string());
    }

    let rest = match upper.strip_prefix("GRANT ") {
        Some(r) => r,
        None => return Some("unrecognized grant statement".to_string()),
    };

    // Strip column-level lists like `SELECT (col1, col2)` before locating the ` ON `
    // clause: a column name containing " ON " could otherwise truncate the privilege
    // list early and hide later privileges. Doing it first also keeps inner commas
    // from breaking the split below.
    let rest = strip_parens(rest);

    let privileges = match rest.find(" ON ") {
        Some(idx) => &rest[..idx],
        // No ON clause means a role grant (GRANT rolename TO user). MariaDB does not
        // expand roles in SHOW GRANTS, so they cannot be verified; refuse.
        None => return Some(format!("role or unverifiable grant: {}", line.trim())),
    };

    for priv_name in privileges.split(',') {
        let priv_name = priv_name.trim();
        if priv_name.is_empty() {
            continue;
        }
        if !READ_ONLY_PRIVILEGES.contains(&priv_name) {
            return Some(priv_name.to_string());
        }
    }
    None
}

/// Remove parenthesized segments (column lists) from a privilege list.
fn strip_parens(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0usize;
    for c in s.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::grant_violation;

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
    fn column_name_containing_on_cannot_hide_privileges() {
        // The " on " inside the backquoted column name must not be mistaken for the ON
        // clause; the UPDATE after it still has to be caught.
        assert!(
            grant_violation("GRANT SELECT (`a on b`), UPDATE (c) ON `app`.`t` TO `x`@`%`")
                .is_some()
        );

        // Same shape but genuinely read-only stays accepted.
        assert!(grant_violation("GRANT SELECT (`a on b`, c) ON `app`.`t` TO `x`@`%`").is_none());
    }
}
