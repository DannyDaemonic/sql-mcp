# Read-only checks and limits

See the [setup and account recipes](../README.md#read-only-mode) first.
sql-mcp checks database privileges because a client that can run arbitrary
SQL can also change session settings. A read-only transaction setting alone
would let the next statement turn writes back on.

Network accounts are checked at startup for stdio and API keys, at sign-in
for OAuth, and on every new connection. Changes to privileges on an open
connection can take effect without another check. Close persistent
connections after changing grants.

Even a read-only account can run expensive queries or hold locks. Set
database-side limits such as `statement_timeout` or `max_execution_time`.
[Output limits](../README.md#query-results) only constrain the response.

## MySQL and MariaDB

sql-mcp inspects `SHOW GRANTS` and accepts only `SELECT`, `SHOW VIEW` and
`USAGE`. Unknown privileges, `GRANT OPTION` and role grants fail the check.
`SHOW GRANTS` does not expand role grants, so grant `SELECT` directly.
Errors report the disqualifying privilege or a general reason. MariaDB
can include password hashes in grant rows, so sql-mcp omits the raw rows.

An account can still call `GET_LOCK()` and `SLEEP()`, or change its own
password. Changing the password invalidates stored credentials and can
allow a direct login with the same privileges, bypassing sql-mcp's output
limits if the database is reachable.

## PostgreSQL

Checks start with the login even if it has a restricted default role.
sql-mcp inspects the catalog for the following privileges. A hot standby
undergoes the same checks because it can be promoted mid-session.

| Check | What disqualifies an account |
| --- | --- |
| Role attributes | `SUPERUSER`, `CREATEDB`, `CREATEROLE`, `REPLICATION` or `BYPASSRLS` on the login or a role reachable via `SET ROLE` |
| Ownership | Ownership of database objects, including functions, types, schemas, extensions and large objects, even without explicit grants |
| Relations, columns, large objects and sequences | Privileges other than `SELECT`. Sequence `USAGE` allows `nextval()` to advance persistent state |
| Schemas and database | Schema `CREATE`, or `CREATE` or `TEMP` on the current database. By default `PUBLIC` has `TEMP` |
| Types, languages and foreign data | `USAGE` on foreign-data wrappers or servers allows catalog changes. Type and language `USAGE` are allowed |
| Tablespaces | `CREATE` |
| Parameters (PostgreSQL 15+) | `ALTER SYSTEM` can persist settings. Session-local `SET` is allowed |
| Default privileges | Rules granting disallowed privileges on future objects |
| Predefined roles | Write, maintenance, file access or unrecognized `pg_*` roles. Read roles such as `pg_read_all_data` and `pg_monitor` are allowed |
| Delegation | `WITH GRANT OPTION` on privileges or `WITH ADMIN OPTION` on memberships |

Role attributes do not pass through inheritance alone. Ordinary privileges
include those inherited by any role the login can assume. A membership with
both `SET FALSE` and `INHERIT FALSE` on PostgreSQL 16+ confers neither.

### What the checks cannot prevent

- **Function side effects.** PostgreSQL grants `EXECUTE` to `PUBLIC` by
  default. Audit `SECURITY DEFINER` functions, which can write with their
  owner's privileges. Check extensions such as `dblink` and `postgres_fdw`
  for access to other databases. For example, `dblink_exec()` can open a
  new connection using server-side credentials or permissive authentication.
  Functions such as `lo_create()` and `lo_from_bytea()` can persist large
  objects. Revoke `EXECUTE` on functions the account should never call.
- **Account changes.** A role can change its own password and session
  defaults or set default privileges for objects it would create. The
  latter rules are inert while the role cannot create objects. On PostgreSQL
  15 and earlier a role can also grant membership in itself to another role.
  Changing a password can allow direct login outside sql-mcp with the same
  privileges. Use a dedicated account and restrict database network access.
- **Locks.** Any role can take advisory locks with `pg_advisory_lock()`.
  When `max_prepared_transactions` is positive, a prepared transaction can
  hold locks after disconnect until the role or a superuser runs
  `COMMIT PREPARED` or `ROLLBACK PREPARED`. Leave it at zero unless you
  need two-phase commit.

## SQLite

sql-mcp opens the file with `SQLITE_OPEN_READONLY`. A connection can still
create temporary tables in its private temp database. The application file
stays read-only. In-memory databases do not support read-only sessions.

SQLite's authorizer blocks caller-supplied `ATTACH` and `VACUUM INTO` file
destinations on every connection. Writable sessions can still run ordinary
`VACUUM` on the main database.
