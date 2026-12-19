# sql-mcp

[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](https://github.com/rust-secure-code/safety-dance/)

A secure [MCP](https://modelcontextprotocol.io) server for **MySQL, MariaDB,
PostgreSQL and SQLite**. Agents use **one tool** to explore schemas and run
queries.

```
sql_exec(sql) -> { result_sets: [ {columns, rows} | {rows_affected, last_insert_id} ] }
```

## Why another MCP server?

**A stolen OAuth database alone reveals no passwords or usable tokens.**
At each [OAuth sign-in](#oauth-sign-in), sql-mcp encrypts the database
credentials with a fresh key. Unlocking it requires the client's access
or refresh token. The [OAuth store](docs/http.md#what-the-oauth-store-contains)
holds usernames and token hashes. There's no master key in or beside it.

**sql-mcp limits where credentials appear.** It never reads passwords or API
keys from command-line arguments or environment variables. It wipes its own
secret buffers when it releases them. A compromise of the running server can
still expose [credentials in memory](docs/http.md#credentials-in-memory).

**[Read-only mode](#read-only-mode) checks permissions.** sql-mcp rejects
accounts with disallowed grants on each new connection. For SQLite, it
opens the file read-only.

**Safe Rust by construction.** The compiler [forbids unsafe Rust](Cargo.toml#L8-L9)
in sql-mcp's own code on every platform. Dependencies can still use `unsafe`.

**The model already speaks SQL.** *[Why waste context on 40+ tool, when one tool
do trick](https://www.youtube.com/watch?v=_K-L9uhsBLM&t=60s)?*
With `sql_exec`, the model can list tables, inspect
schemas and query data using the SQL it already knows.

All four backends, TLS, stdio and HTTP fit in a **6.9 MB Docker image** (linux/amd64).

## Try it in 30 seconds (SQLite)

With `sql-mcp` on your path ([build instructions](#build)), run this in an
empty directory. SQLite is built in.

```sh
printf '[database]\ndriver = "sqlite"\npath = "./app.db"\ncreate = true\n[stdio]\n' > sql-mcp.toml
chmod 600 sql-mcp.toml
sql-mcp
```

For a throwaway database, set `path = ":memory:"` and remove `create = true`.
For file paths, omitting `create` requires an existing file.

## Configure

Copy an annotated example for [MySQL or MariaDB](examples/mariadb.toml),
[PostgreSQL](examples/postgres.toml) or [SQLite](examples/sqlite.toml).

```sh
cp examples/mariadb.toml sql-mcp.toml
chmod 600 sql-mcp.toml
$EDITOR sql-mcp.toml
```

Choose exactly one transport, `[stdio]` for a local client or
`[http]` for [remote access](#remote-use-http). Keep the database target
in `[database]` and put the login under the transport that uses it.
SQLite has no database accounts, so its `[stdio]` table can be empty.

```toml
[database]
driver = "mariadb"
host = "127.0.0.1"
database = "app"

[stdio]
user = "sql_mcp"
password = "..."
```

**Protect the config file.** It stores API keys and any database passwords
for stdio or API key connections in plain text. On Unix, sql-mcp rejects
configs accessible to the group or other users.

After sign-in or startup validation, HTTP sessions decrypt database passwords
only to open a connection. Stdio retains one password for reconnects, and
database drivers can keep their own copies.

Unknown keys, flags and contradictory settings also stop startup.
When upgrading, move `user` and `password` out of `[database]` and replace
`[http]`'s old `token` or `tokens` with named API keys.

## Run

```sh
sql-mcp --config /path/to/sql-mcp.toml
```

Config lookup order is `--config` (`-c`), `$SQL_MCP_CONFIG`, then
`./sql-mcp.toml`. Run `sql-mcp --help` for all flags. For stdio, configure
your MCP client to launch the server. Logs go to stderr.

```json
{
  "mcpServers": {
    "sql": { "command": "/path/to/sql-mcp", "args": ["--config", "/path/to/sql-mcp.toml"] }
  }
}
```

## Remote use (HTTP)

Replace `[stdio]` with `[http]`. Streamable HTTP always requires authentication,
even on loopback. Use named API keys, [OAuth](#oauth-sign-in) or both.
Protect remote traffic with HTTPS or a private tunnel.

```toml
[http]
listen = "127.0.0.1:8650"

[http.api_key.ci]
key = "<replace with the output of openssl rand -hex 32>"
user = "sql_mcp"
password = "..."
read_only = true
```

Give each agent its own key. Omit `user` and `password` for SQLite.

```json
{
  "mcpServers": {
    "sql": {
      "type": "http",
      "url": "http://127.0.0.1:8650/",
      "headers": { "Authorization": "Bearer <key>" }
    }
  }
}
```

See the [HTTP guide](docs/http.md) for proxy headers, connection limits,
idle timeouts and eviction.

## OAuth sign-in

Keep `[http]` and add the following section. Use your public HTTPS root URL
as the issuer and terminate TLS at a reverse proxy. Point an OAuth-capable
MCP client at that URL without an API key.

```toml
[http.oauth]
issuer = "https://db-mcp.example.com"
store = "/var/lib/sql-mcp/oauth-state.db"
users = ["alice", "bob"]
```

Users sign in through a browser. PostgreSQL, MySQL and MariaDB verify each
user's password directly and run queries with that user's privileges.
For SQLite, replace the `users` array with
[user tables](docs/http.md#database-authentication) and generate password
hashes with `sql-mcp hash-password`.

Keep the [OAuth store](docs/http.md#store-identity-and-restarts) in a directory
you control. On Unix, use mode `0600` for the file. Stop sql-mcp before
replacing a SQLite database file.

By default, clients can keep refreshing indefinitely. Set `session_lifetime`
in seconds to cap the time since sign-in. See
[expiry and revocation](docs/http.md#expiry-and-revocation) before removing users.

## Read-only mode

Set `read_only = true` under `[database]`, pass `--read-only` (`--ro`) or set
`SQL_MCP_MODE=ro` to require it for everyone. You can also require it under
`[stdio]`, a named API key or a SQLite OAuth user. Users can request it at
sign-in. None of these settings can relax a server-wide requirement.

Network accounts with disallowed grants fail validation at startup, OAuth
sign-in or when opening a connection. SQLite opens the file read-only.
This requires an existing file. Only writable accounts can create one.
Read-only users can still take locks, run expensive queries or call functions
with side effects. Review the [backend-specific limits](docs/read-only.md).

### Provisioning a dedicated read-only account

Give the agent only the access it needs. For MySQL or MariaDB, grant
privileges directly to the account.

```sql
CREATE USER 'sql_mcp'@'%' IDENTIFIED BY '<long random password>';
GRANT SELECT, SHOW VIEW ON app.* TO 'sql_mcp'@'%';
```

For PostgreSQL, connect to `app` first. Review the impact on other users
before revoking privileges from `PUBLIC`.

```sql
CREATE ROLE sql_mcp LOGIN PASSWORD '<long random password>';
REVOKE TEMPORARY, CREATE ON DATABASE app FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;   -- PostgreSQL 14 and older
GRANT SELECT ON ALL TABLES IN SCHEMA public TO sql_mcp;
-- Run as the role that creates future tables:
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO sql_mcp;
```

## TLS

Database TLS is independent of HTTPS and **off by default**. Under
`[database]`, set `tls = true` to verify the server against built-in roots.
Set `tls_ca` to a PEM bundle to replace those roots. The certificate's subject
alternative names must cover the host or IP you connect to. Default MySQL
and MariaDB certificates often lack them.

`tls_insecure = true` disables certificate and hostname verification.
It requires `tls = true` and cannot be combined with `tls_ca`. OAuth-only
deployments check local TLS settings at startup and verify the database
certificate when connecting.

For PostgreSQL, set `require_scram = true` under `[database]` to accept
SCRAM-SHA-256 with or without channel binding. To require channel binding,
use `require_channel_binding = true` with verified TLS. Both settings default
to `false`. See the [upstream driver limitations](docs/http.md#upstream-database-driver-limitations)
for details on password buffers in PostgreSQL, MySQL and MariaDB.

Network database setup has a 30-second deadline per connection, including
startup validation and read-only checks. OAuth sign-in keeps its shorter
three-second deadline. These limits do not apply to user SQL.

## Request limits

`[database] max_request_bytes` defaults to 64 MiB (67,108,864 bytes) for
both transports. It counts the entire JSON message, including escaping
and the line ending on stdio. HTTP applies the cap to the request body
after initialization. Set it to `0` to disable the cap. Larger requests
use more memory, and your database or proxy may impose a lower limit.

For HTTP, `[http] request_body_timeout` defaults to 120 seconds per upload
after initialization. See the [HTTP guide](docs/http.md#request-limits)
for timing and initialization limits.

## Query results

- Send multiple statements separated by semicolons. Results arrive in order.
  A later failure returns an `error` alongside earlier results.
- Each MCP session keeps its own connection across calls. If it drops or is
  evicted, the next call reports lost state and a later one reconnects.
  sql-mcp never silently retries SQL. Stdio has no inactivity timeout.
- Under `[database]`, `max_rows` defaults to 1,000 per result set,
  `max_cell_bytes` to 16 KiB per value and `max_response_bytes` to 256 KiB
  overall. Set a cap to `0` to disable it. Look for `"truncated": true` or
  `…[truncated; N bytes total]`. Use SQL `LIMIT` to reduce the query itself.
- MySQL, MariaDB and SQLite return typed values where possible, exact
  decimals as strings and binary data as `0x...` hex.
- PostgreSQL returns values as text. Use `INSERT ... RETURNING` for IDs.
  Each call runs in one transaction unless you supply transaction commands.
  On error the implicit transaction rolls back. An aborted explicit
  transaction needs `ROLLBACK` or recovery to a savepoint. `COPY FROM STDIN`
  and `COPY TO STDOUT` are unsupported and drop the connection.

## Build

```sh
cargo build --release   # target/release/sql-mcp
cargo test
```

### Docker

The image contains the static binary on `scratch` (linux/amd64 and linux/arm64).
For stdio with a network database, mount the config read-only.

```sh
docker run --rm -i -v "$PWD/sql-mcp.toml:/sql-mcp.toml:ro" ghcr.io/dannydaemonic/sql-mcp:latest
```

Build locally with `docker build -t sql-mcp .`.

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
