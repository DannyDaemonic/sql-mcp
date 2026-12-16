use anyhow::{Context, Result, ensure};
use futures_util::FutureExt;
use mysql_async::prelude::Queryable;
use mysql_async::{Conn, Row};
use zeroize::Zeroizing;

use crate::config::{Credentials, NetParams};
use crate::driver::OAuthLoginError;

pub(in crate::driver) async fn verify(
    config: &NetParams,
    credentials: &Credentials,
    read_only: bool,
) -> Result<(), OAuthLoginError> {
    let opts = super::connection_options(config, credentials, true)?
        // A verification connection needs no settings lookup or socket retry.
        .max_allowed_packet(Some(4 * 1024 * 1024))
        .wait_timeout(Some(28800));
    let conn = Conn::new(opts)
        .await
        .context("failed to connect to the database")?;
    let mut connection = VerificationConnection(Some(conn));
    let conn = connection.0.as_mut().unwrap();
    verify_password_account(conn, &credentials.user).await?;
    if read_only {
        super::assert_read_only_conn(conn)
            .await
            .map_err(OAuthLoginError::ReadOnly)?;
    }
    Ok(())
}

struct VerificationConnection(Option<Conn>);

impl Drop for VerificationConnection {
    fn drop(&mut self) {
        // mysql_async's normal Drop may schedule a background task to drain a
        // result. disconnect sets the disconnected flag before its first I/O,
        // so polling it once closes the socket even if the result is stalled.
        if let Some(conn) = self.0.take() {
            let _ = conn.disconnect().now_or_never();
        }
    }
}

pub(super) async fn verify_password_account(conn: &mut Conn, username: &str) -> Result<()> {
    let status: Row = conn
        .query_first("SELECT @@proxy_user, @@sql_mode")
        .await
        .context("checking the connection's authentication identity")?
        .context("the server did not report the connection's authentication identity")?;
    ensure!(
        matches!(status.as_ref(0), Some(mysql_async::Value::NULL)),
        "database proxy authentication is not supported for OAuth sign-in"
    );
    let sql_mode: String = status
        .get_opt(1)
        .context("the server did not report its SQL mode")??;
    let backslash_escapes = !sql_mode
        .split(',')
        .any(|mode| mode == "NO_BACKSLASH_ESCAPES");

    // Both servers let a least-privilege user inspect its own definition.
    // The negotiated client plugin is insufficient evidence: a server-side
    // plugin can advertise a different client plugin (including the default).
    // Avoid including results or conversion errors in logs: MariaDB can put
    // the actual password hash in this output.
    let definition: Option<Row> = conn
        .query_first("SHOW CREATE USER CURRENT_USER()")
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "could not inspect the current database account's authentication methods"
            )
        })?;
    let Some(mysql_async::Value::Bytes(definition)) = definition.and_then(|mut row| row.take(0))
    else {
        anyhow::bail!(
            "the server did not report the current database account's authentication methods"
        );
    };
    let definition = Zeroizing::new(definition);
    ensure!(
        password_account(&definition, username, backslash_escapes).is_some(),
        "database account does not require a supported password for OAuth sign-in"
    );
    Ok(())
}

fn password_account(definition: &[u8], username: &str, backslash_escapes: bool) -> Option<()> {
    let mut sql = AccountDefinition {
        remaining: definition,
        backslash_escapes,
    };
    sql.keyword(b"CREATE").then_some(())?;
    sql.keyword(b"USER").then_some(())?;
    (sql.name()?.as_slice() == username.as_bytes()).then_some(())?;
    sql.consume(b'@').then_some(())?;
    sql.name()?;
    sql.keyword(b"IDENTIFIED").then_some(())?;

    if sql.keyword(b"BY") {
        sql.keyword(b"PASSWORD").then_some(())?;
        // MariaDB uses the same syntax for the native and deprecated old
        // password plugins. A native verifier is '*' and 40 hex digits.
        let hash = sql.quoted()?;
        (hash.len() == 41 && hash[0] == b'*' && hash[1..].iter().all(u8::is_ascii_hexdigit))
            .then_some(())?;
    } else if sql.keyword(b"VIA") {
        // All alternatives must verify the supplied password. An auth method
        // without a verifier, even if paired with native auth, is ambiguous.
        loop {
            let plugin = sql.name()?;
            matches!(
                plugin.as_slice(),
                b"mysql_native_password" | b"ed25519" | b"parsec"
            )
            .then_some(())?;
            sql.keyword(b"USING").then_some(())?;
            (!sql.quoted()?.is_empty()).then_some(())?;
            if !sql.keyword(b"OR") {
                break;
            }
        }
    } else if sql.keyword(b"WITH") {
        let plugin = sql.name()?;
        matches!(
            plugin.as_slice(),
            b"caching_sha2_password" | b"mysql_native_password"
        )
        .then_some(())?;
        sql.keyword(b"AS").then_some(())?;
        // MySQL redacts the verifier for an account with no mysql.user access.
        // Server settings may also render a non-text verifier in hex.
        if sql.quoted().is_some_and(|value| !value.is_empty()) {
            // Quoted verifier or '<secret>' placeholder.
        } else if sql.keyword(b"<secret>") {
            // Redacted verifier.
        } else {
            let hex = sql.word()?.strip_prefix(b"0x")?;
            (!hex.is_empty() && hex.iter().all(u8::is_ascii_hexdigit)).then_some(())?;
        }
    } else {
        return None;
    }
    // Everything after this point is an account option. A syntax the parser
    // cannot account for (including additional MySQL auth factors) fails closed.
    (sql.rest().is_empty()
        || sql.keyword(b"REQUIRE")
        || sql.keyword(b"WITH")
        || sql.keyword(b"PASSWORD")
        || sql.keyword(b"ACCOUNT")
        || sql.keyword(b"DEFAULT")
        || sql.keyword(b"COMMENT")
        || sql.keyword(b"ATTRIBUTE"))
    .then_some(())
}

struct AccountDefinition<'a> {
    remaining: &'a [u8],
    backslash_escapes: bool,
}

impl<'a> AccountDefinition<'a> {
    fn rest(&self) -> &'a [u8] {
        self.remaining.trim_ascii_start()
    }

    fn consume(&mut self, byte: u8) -> bool {
        if let Some(rest) = self.rest().strip_prefix(&[byte]) {
            self.remaining = rest;
            true
        } else {
            false
        }
    }

    fn keyword(&mut self, keyword: &[u8]) -> bool {
        let input = self.rest();
        if let Some(rest) = input.strip_prefix(keyword)
            && rest.first().is_none_or(u8::is_ascii_whitespace)
        {
            self.remaining = rest;
            return true;
        }
        false
    }

    fn word(&mut self) -> Option<&'a [u8]> {
        let input = self.rest();
        let end = input
            .iter()
            .position(|b| !b.is_ascii_alphanumeric() && *b != b'_')
            .unwrap_or(input.len());
        (end != 0).then(|| {
            self.remaining = &input[end..];
            &input[..end]
        })
    }

    fn name(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.quoted()
            .or_else(|| self.word().map(|word| Zeroizing::new(word.to_vec())))
    }

    fn quoted(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        let (&quote, input) = self.rest().split_first()?;
        matches!(quote, b'\'' | b'`' | b'"').then_some(())?;
        let mut bytes = input.iter().copied().enumerate().peekable();
        let mut value = Zeroizing::new(Vec::with_capacity(input.len()));
        while let Some((index, byte)) = bytes.next() {
            if byte == quote {
                if bytes.next_if(|(_, byte)| *byte == quote).is_some() {
                    value.push(quote);
                } else {
                    self.remaining = &input[index + 1..];
                    return Some(value);
                }
            } else if byte == b'\\' && quote == b'\'' && self.backslash_escapes {
                value.push(match bytes.next()?.1 {
                    b'0' => b'\0',
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'b' => 8,
                    b'Z' => 26,
                    byte => byte,
                });
            } else {
                value.push(byte);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::password_account;

    #[test]
    fn mysql_account_definitions_must_require_a_supported_password() {
        let accepted = [
            "CREATE USER 'alice'@'%' IDENTIFIED WITH 'caching_sha2_password' AS <secret> REQUIRE NONE PASSWORD EXPIRE DEFAULT ACCOUNT UNLOCK",
            "CREATE USER 'alice'@'%' IDENTIFIED WITH 'mysql_native_password' AS '*1234567890ABCDEF1234567890ABCDEF12345678' REQUIRE NONE",
            "CREATE USER 'alice'@'%' IDENTIFIED WITH 'caching_sha2_password' AS 0xABC123 REQUIRE NONE",
            "CREATE USER `alice`@`%` IDENTIFIED BY PASSWORD '*1234567890ABCDEF1234567890ABCDEF12345678'",
            "CREATE USER `alice`@`%` IDENTIFIED VIA ed25519 USING 'hash' OR parsec USING 'hash' REQUIRE SSL",
        ];
        for statement in accepted {
            assert!(
                password_account(statement.as_bytes(), "alice", true).is_some(),
                "{statement}"
            );
        }

        let refused = [
            "CREATE USER ''@'%' IDENTIFIED WITH 'caching_sha2_password' AS <secret>",
            "CREATE USER 'alice@elsewhere'@'%' IDENTIFIED WITH 'caching_sha2_password' AS <secret>",
            "CREATE USER 'alice'@'%' IDENTIFIED WITH 'auth_socket' AS <secret>",
            "CREATE USER 'alice'@'%' IDENTIFIED WITH 'caching_sha2_password'",
            "CREATE USER 'alice'@'%' IDENTIFIED WITH 'caching_sha2_password' AS ''",
            "CREATE USER 'alice'@'%' IDENTIFIED WITH 'caching_sha2_password' AS <secret> AND IDENTIFIED WITH 'auth_socket'",
            "CREATE USER `alice`@`%`",
            "CREATE USER `alice`@`%` IDENTIFIED BY PASSWORD '1234567890ABCDEF'",
            "CREATE USER `alice`@`%` IDENTIFIED VIA mysql_native_password USING 'hash' OR unix_socket",
            "CREATE USER `alice`@`%` IDENTIFIED VIA unix_socket OR mysql_native_password USING 'hash'",
            "CREATE USER `alice`@`%` IDENTIFIED VIA mysql_native_password OR ed25519 USING 'hash'",
        ];
        for statement in refused {
            assert!(
                password_account(statement.as_bytes(), "alice", true).is_none(),
                "{statement}"
            );
        }
    }

    #[test]
    fn mysql_account_parser_respects_delimiters_inside_names_and_verifiers() {
        let mysql = br"CREATE USER 'alice\'@other'@'%' IDENTIFIED WITH 'caching_sha2_password' AS 'hash\' OR unix_socket'";
        assert!(password_account(mysql, "alice'@other", true).is_some());
        assert!(password_account(mysql, "alice", true).is_none());
        let maria = b"CREATE USER `a``b`@`localhost` IDENTIFIED VIA ed25519 USING 'string''value' OR unix_socket";
        assert!(password_account(maria, "a`b", false).is_none());
    }
}
