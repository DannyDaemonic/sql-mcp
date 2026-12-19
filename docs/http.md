# HTTP and OAuth

Start with the [HTTP configuration examples](../README.md#remote-use-http).
Each instance has one `[database]` target. On PostgreSQL, set `database` if
all users should reach the same database. Otherwise it defaults to the login
name. On MySQL and MariaDB, `database` selects the initial schema and account
grants control access to other schemas.

## API keys and proxies

HTTP requires authentication even on loopback. For a local client without
a key or OAuth, use [stdio](../README.md#configure).

- Keys must contain at least 32 visible ASCII characters without whitespace.
  Generate each with `openssl rand -hex 32`. sql-mcp compares key hashes in
  constant time and validates each database login at startup, including any
  [read-only checks](read-only.md).
- Clients send `Authorization: Bearer <key>` by default. To use a different
  header, set `header = "X-Api-Key"` under `[http.api_key]` and send the key
  directly in that header. Authenticate every request. Each key has its
  own SQL connections, even if two keys use the same database account.
- Plain HTTP exposes keys in transit. Use a TLS-terminating reverse proxy or
  a private tunnel for remote access. OAuth requires an HTTPS issuer except
  for local development.
- When present, the MCP request's `Origin` must match the OAuth issuer,
  including the port. The sign-in form uses the same check. With API keys
  alone, sql-mcp accepts the listener origin and, on loopback, `localhost`.
  Native clients may omit `Origin`.

Enable `trusted_proxy_headers = true` under `[http]` only when every connection
comes from a trusted proxy. This requires a loopback listener. OAuth rate limits
then use the last `X-Forwarded-For` address or `X-Real-IP` in place of the
proxy's TCP address. Configure the proxy to append the observed peer to
`X-Forwarded-For` and overwrite or strip `X-Real-IP` on every request.

## Request limits

`[database] max_request_bytes` limits every MCP POST body to 64 MiB by
default, including the JSON envelope and escaping. A small limit can block
initialization or discovery. Set it to `0` to disable this cap. The server
returns HTTP 413 if the declared size exceeds the cap or a chunked upload
crosses it.

`[http] request_body_timeout` allows 120 seconds by default to receive
the entire body of each such request. Set it to a positive number of
seconds. A stalled or slow upload that exceeds this deadline gets HTTP
408. The deadline ends before SQL execution. An OAuth access token must
still be valid when the complete MCP request arrives.

OAuth request bodies have separate limits of 64 KiB and 30 seconds.
Clients have 30 seconds to send HTTP headers. Check your reverse proxy's
body size and timeout settings when allowing large uploads.

## Sessions and capacity

Both stdio and HTTP use a fresh database connection for each `sql_exec`
call unless you supply a `connection_id`. Omitting the ID and passing JSON
`null` have the same effect. Statements in one call share a connection.
Committed changes persist, including in SQLite `:memory:` for the lifetime
of the process. Discarding a connection does not make a batch atomic.

For work spanning calls, such as a transaction or a restore in batches,
open a connection first. Copy the returned ID exactly.

| Tool | Arguments | Result |
| --- | --- | --- |
| `sql_session` | `{"action":"open"}` | `{"connection_id":"<id>"}` after connecting and checking access |
| `sql_exec` | `{"connection_id":"<id>","sql":"BEGIN"}` | [Normal SQL results](../README.md#query-results) |
| `sql_session` | `{"action":"status","connection_id":"<id>"}` | `{"status":"idle"}` or `{"status":"busy"}` |
| `sql_session` | `{"action":"close","connection_id":"<id>"}` | `{"closed":true}` |

Use the same ID through `COMMIT` or `ROLLBACK`. Check the result before
closing. Close rejects queued and new calls, waits for running SQL to finish
and discards the connection without committing. Ordinary SQL errors leave
the connection available for recovery. Status reports the server's current
view without probing the database. An idle connection can hold locks.

HTTP uses stateless Streamable HTTP for all supported MCP versions. There
is no `Mcp-Session-Id`. Each ID belongs to the API key or OAuth sign-in
that opened it. Token refresh preserves access. Multiple IDs can coexist.
Chats or forks using the same credentials and ID share one transaction
and run sequentially. Open separate connections for independent work.
Route calls for an ID to the process that opened it.

| Setting under `[database]` | Default | Effect |
| --- | --- | --- |
| `allow_persistent_connections` | `true` | Set to `false` to expose only `sql_exec(sql)` and reject any `connection_id` |
| `max_sessions` | 16 | Shared slots for fresh calls, persistent connections and network sign-ins, minimum 1 |
| `session_idle_timeout` | 28800 | Idle seconds before expiry, or 0 to disable expiry |
| `eviction_grace` | 300 | Idle seconds before pressure eviction, or 0 to disable eviction |

With persistence enabled, at least one timer must be nonzero. Idle time
starts after open and restarts when a dispatched SQL batch finishes.
Running SQL pauses the timer. Status, MCP traffic and calls cancelled
before dispatch do not reset it. With expiry disabled an abandoned
transaction can hold locks indefinitely.

When full, the pool first reclaims expired connections and known disconnects.
SQL calls that need a slot can then evict idle connections past the grace
period, starting with the oldest unused connection and then the least
recently used one. Even a failed SQL batch counts as use. If none qualify,
the call gets a capacity error. Network sign-ins never evict live connections.

Closed, lost, expired and evicted IDs stay invalid. A new ID starts fresh.
sql-mcp never retries SQL. If a connection breaks or a request is cancelled
after dispatch, a statement may have taken effect. Check before retrying.
Closing a pending HTTP response cancels the request. Standalone HTTP
cancellation notifications cannot target another request. A statement
already running in the database may finish in either case.

## OAuth sign-in

See the [OAuth configuration](../README.md#oauth-sign-in). Clients discover
the server (RFC 8414 and RFC 9728), register dynamically (RFC 7591) and open
a sign-in page hosted by sql-mcp. Registration is open. Access requires a
successful sign-in and authorization code exchange with PKCE S256.

Use the public root URL as the issuer and resource. Terminate HTTPS at the
proxy. For local development, `insecure_http_loopback = true` allows HTTP
only when both the issuer host and the listener are loopback. If a client
sends an RFC 8707 `resource`, it must name this server. Set
`require_resource = true` under `[http.oauth]` to reject clients that omit it.

### Database authentication

Only listed accounts can attempt database authentication. Use dedicated
accounts with the minimum privileges the agent needs. Passwords must be
nonempty. sql-mcp verifies password authentication at sign-in and on every
new database connection.

- **PostgreSQL** supports SCRAM, MD5 and, on PostgreSQL 16+, the built-in
  cleartext `password` method. The initial `session_authorization` must match
  the configured username exactly. A different default role is allowed.
  You can [require SCRAM with or without channel binding](#upstream-database-driver-limitations).
- **MySQL** supports `caching_sha2_password` and `mysql_native_password`.
- **MariaDB** supports `mysql_native_password`, `ed25519` and `parsec`.
  Every alternative authentication method on the account must require a password.

MySQL and MariaDB use TCP and reject proxy authentication for OAuth. Without
[database TLS](../README.md#tls), OAuth passwords are limited to 85 UTF-8
bytes to fit the driver's RSA password exchange with keys of 1,024 bits or
larger. Enable database TLS for longer passwords.

For **SQLite**, replace the `users` array with one table per account. Set
exactly one of `password_hash` or `password`. Prefer Argon2id hashes so the
config contains no reusable SQLite password. If any entry uses `password`,
sql-mcp prints one warning at startup.

```toml
[http.oauth.users.alice]
password_hash = "$argon2id$..."
read_only = true                 # file-backed databases only
```

`sql-mcp hash-password` prompts with echo disabled or reads piped stdin. The
Docker equivalent is `docker run --rm -it ghcr.io/dannydaemonic/sql-mcp:latest hash-password`.
Omit `-t` when piping input.

The **read-only session** checkbox requests [read-only access](read-only.md).
On network databases, a disqualifying grant prevents sign-in. A SQLite file
can be opened read-only even for a user who normally has write access. A
server-wide requirement locks the checkbox on. It is hidden for `:memory:`.

## Credentials in memory

The connection pool tracks the principal and access policy. Opening a
network connection uses a one-time login from the authenticated request.
Calls using an existing connection discard the login before queueing.

- **API keys.** After startup validation, sql-mcp keeps a SHA-256 verifier
  for each key. It encrypts the database login in memory with
  ChaCha20-Poly1305 using a key derived from the API key and a random salt
  with HKDF-SHA256. The client supplies the API key again on each request.
  The original config file still contains the plaintext values.
- **Network OAuth.** Sign-in checks the password and encrypts it. Code
  exchange and token refresh rewrap the encryption key. Only opening a
  database connection decrypts the password, so a damaged credential blob
  can go undetected until the next connection attempt.
- **SQLite OAuth.** For a plaintext config entry, sql-mcp keeps a keyed
  fingerprint verifier in memory and discards the password. The verifier
  key lives in the same process. Someone with a memory dump could test
  guesses quickly. Prefer `password_hash` with Argon2id.

sql-mcp wipes its secret buffers and Argon2 workspace on drop. It discards
the original HTTP headers and URI before queuing MCP calls, since they
can share memory with the authentication header.

### Upstream database driver limitations

sql-mcp cannot wipe the private buffers of the drivers used by stdio and HTTP.

**PostgreSQL.** `tokio-postgres` [copies the password](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/config.rs#L289-L301)
during setup. [Cleartext authentication](https://www.postgresql.org/docs/current/auth-password.html)
can also leave it in the [write buffer](https://github.com/rust-postgres/rust-postgres/blob/f1cb6ec0d5766b136cbd68f3010d64142a5daa66/tokio-postgres/src/connect_raw.rs#L227-L242), even over TLS.
To prevent this, set `require_scram = true` under `[database]`. To also
require [channel binding](https://www.postgresql.org/docs/current/sasl-authentication.html), use
`require_channel_binding = true` with verified TLS.

**MySQL and MariaDB.** `mysql_async` keeps the password in its [connection options](https://github.com/blackbeam/mysql_async/blob/b7029b411616be6a92eb75b1916bba2b75ca9753/src/opts/mod.rs#L785-L792)
until disconnect. Some MySQL logins can also leave password bytes in
[pooled buffers](https://github.com/blackbeam/mysql_async/blob/b7029b411616be6a92eb75b1916bba2b75ca9753/src/buffer_pool.rs#L58-L68) after disconnect.
Related upstream work covers [wiping codec buffers](https://github.com/blackbeam/rust_mysql_common/pull/201)
and [disabling pooling](https://github.com/blackbeam/mysql_async/pull/405).

## What the OAuth store contains

Each sign-in gets a random key. sql-mcp uses ChaCha20-Poly1305 to encrypt
the database credentials with that key. For SQLite it encrypts a fingerprint
of the configured password entry instead.

1. While authorization is pending, sql-mcp encrypts the session key with a
   key derived from the authorization code.
2. On code exchange, it encrypts the same session key twice, once for the
   access token and once for the refresh token. Each wrapping key is derived
   with HKDF-SHA256 from the original code or token, a salt and its purpose.
3. Refreshing replaces both encrypted copies of the key. The encrypted
   credentials stay unchanged.

The store keeps SHA-256 hashes of codes and tokens for lookup. Those hashes
cannot unlock the session key. **A copy of the store alone reveals no
database passwords or usable OAuth tokens.** Protect live tokens just as
carefully as passwords. A bearer token can authorize requests, and someone
with both the store and a matching token can decrypt the credentials.

The store contains usernames, client registrations and session metadata in
plain text. It also contains the value used to derive the remembered-browser
cookie signing key. Someone with a copy could forge those cookies to get
extra password attempts. A cookie alone grants no access.

### Store identity and restarts

Keep the OAuth store and any SQLite application database in directories
where only trusted operators and the service account can create or replace
files. On Unix, sql-mcp creates the store with mode `0600`. If an existing
store grants group or other access, startup fails and leaves the permissions
unchanged. Verify the path before running `chmod 600` on the store.

The store is bound to the public issuer and database target. Host case and
explicit default ports are normalized. Changing either identity requires
a separate store. Startup rejects other file formats.

For SQLite, use literal paths. At startup sql-mcp checks that the application
database, the OAuth store and their journal, WAL and shared-memory files
are separate. Grants follow the application's canonical path.

**Stop sql-mcp and close other SQLite connections before replacing a database
file.** [Replacing an open file](https://www.sqlite.org/howtocorrupt.html#_unlinking_or_renaming_a_database_file_while_in_use)
can leave sessions using different databases and can corrupt data. Restoring
the application database at the same path preserves unexpired grants in the
OAuth store. For an unrelated database at that path, use a new store.
With `:memory:`, each restart starts with fresh grants.

## Expiry and revocation

- Access tokens default to one hour and refresh tokens to 30 days. By
  default, a client can refresh indefinitely, including one holding a stolen
  refresh token. Set `session_lifetime` in seconds under `[http.oauth]` to
  limit time since sign-in. A shorter limit on restart applies to pending
  codes and issued tokens. Refreshing or relaxing the limit preserves any
  earlier deadline.
- Codes and refresh tokens are single-use. A refresh token contains a family
  identifier and a fresh secret. The store keeps hashes of the family and
  current token. Any other token from that family revokes the entire grant,
  even after many rotations. Serialize refreshes. If the response is lost,
  start authorization again. Concurrent use of the same token also revokes
  the grant.
- At the global or per-user sign-in limit, sql-mcp retires the grant whose
  last issuance or refresh was earliest. SQL calls do not affect this order.
  Lowering a limit also retires excess grants at startup. Retirement closes
  associated SQL connections and blocks queued SQL. Already dispatched
  statements can finish.
- Removing a user and restarting suspends their grants. Restoring the user
  unchanged can reactivate unexpired tokens. Disabling OAuth leaves grants
  on disk.
- To invalidate stored credentials, change the password and restart. For
  SQLite, even a new hash of the same password invalidates the old entry.
  Network databases reject the old password on new connections. Existing
  connections can continue until closed by a restart or session termination.

Keep the same user policy on all processes sharing a store. Stop old processes
before changing policy. SQL connections and sign-in forms are local to one process.

## Sign-in limits and troubleshooting

The [example configs](../examples/) list defaults for `[http.oauth.limits]`,
including client registrations, form lifetime, request rates and concurrent
Argon2 checks. Set `max_sign_ins` and `max_sign_ins_per_user` directly under
`[http.oauth]`. Limits must be positive and the per-user capacity cannot exceed
the total. Per-peer and global rate limits apply independently.

- **Sign-in fails despite a correct password.** All failures share a message
  and a three-second deadline to avoid revealing valid usernames. Network
  sign-ins need a free database connection. At most eight slots can verify
  credentials and read-only privileges at once. Sign-ins reclaim connections
  known to be closed, but cannot evict live ones since this could roll back
  another user's transaction. MySQL and MariaDB may detect disconnects only
  on the next query. Leave spare slots in `max_sessions` and use a finite
  idle timeout.
- **Registration returns 503.** Each signed, browser-held form reserves its
  client registration through expiry plus a short verification allowance.
  Retries retain the original expiry. Registration fails if every slot is
  reserved or in use by a code or grant.
- **Sign-ins are throttled.** Limits apply per account, per peer and globally.
  A successful sign-in sets a remembered-browser cookie for that account,
  renewed for 90 days at each sign-in. It gives the browser separate
  failed-password and per-peer allowances. A new browser can still be
  throttled during an attack.
