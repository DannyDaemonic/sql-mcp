//! SQLite integration suite; no Docker required.
//!
//! Drive the binary over MCP, then reopen the file with rusqlite to verify
//! the persisted values and SQLite storage classes independently of MCP.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde_json::json;
use tempfile::TempDir;

mod common;
use common::*;

#[tokio::test]
async fn stdio_request_limit() -> Result<()> {
    let tmp = TempDir::new()?;
    let config = write_cfg(
        tmp.path(),
        "stdio-limit.toml",
        "[database]\ndriver = \"sqlite\"\npath = \":memory:\"\nmax_request_bytes = 512\n[stdio]\n",
        0o600,
    )?;
    let mut mcp = McpSession::start(&config).await?;
    let tools = mcp.tools_list().await?;
    let description = tools["result"]["tools"][0]["description"].as_str().unwrap();
    ensure!(description.contains("512 bytes per serialized request"));
    ensure!(!description.contains("upload"));

    // rmcp counts the newline. A rejected line must not end the session.
    let rejected = mcp.request(sized_sql_call(3, 512)).await?;
    ensure!(
        rejected["id"] == 3 && rejected["error"]["code"] == -32600,
        "{rejected}"
    );
    let accepted = mcp.request(sized_sql_call(4, 511)).await?;
    ensure!(tool_text(&accepted).contains("[[42]]"), "{accepted}");
    ensure!(mcp.close().await?.contains("512 bytes/request"));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sqlite_suite() -> Result<()> {
    let tmp = TempDir::new().context("create sqlite-test tempdir")?;
    let dir = tmp.path();
    let db = dir.join("app.db");
    let missing = dir.join("missing.db");

    let cfg = Configs::write(dir, &db, &missing)?;

    test_missing_file_refusals(&cfg)
        .await
        .context("missing-file refusals")?;
    test_description_and_banner(&cfg)
        .await
        .context("tool description and stderr banner")?;
    test_create_flow_and_typing(&cfg)
        .await
        .context("create flow and type mapping")?;
    test_multi_statement_and_poison(&cfg)
        .await
        .context("multi-statement and poison analog")?;
    test_caps(&cfg).await.context("output caps")?;
    test_temp_table_session(&cfg)
        .await
        .context("temp-table session persistence")?;
    test_read_only(&cfg, dir, &db)
        .await
        .context("read-only enforcement")?;
    test_memory_smoke(&cfg).await.context(":memory: smoke")?;
    test_unknown_cli_flag_refused()
        .await
        .context("unknown CLI flag refusal")?;
    verify_file_with_canonical_sqlite(&db).context("independent rusqlite verification")?;
    Ok(())
}

struct Configs {
    create: PathBuf,
    plain: PathBuf,
    max_rows: PathBuf,
    read_only: PathBuf,
    missing_no_create: PathBuf,
    missing_read_only: PathBuf,
    memory: PathBuf,
    memory_read_only: PathBuf,
}

impl Configs {
    fn write(dir: &Path, db: &Path, missing: &Path) -> Result<Self> {
        // sqlite has no accounts, so the stdio principal is just the (empty)
        // [stdio] table turning the transport on.
        let base = format!("[database]\ndriver = \"sqlite\"\npath = {db:?}\n");
        let missing_base = format!("[database]\ndriver = \"sqlite\"\npath = {missing:?}\n");
        let stdio = "[stdio]\n";
        Ok(Self {
            create: write_cfg(
                dir,
                "create.toml",
                &(base.clone() + "create = true\n" + stdio),
                0o600,
            )?,
            plain: write_cfg(dir, "plain.toml", &(base.clone() + stdio), 0o600)?,
            max_rows: write_cfg(
                dir,
                "max-rows.toml",
                &(base.clone() + "max_rows = 5\n" + stdio),
                0o600,
            )?,
            read_only: write_cfg(
                dir,
                "read-only.toml",
                &(base.clone() + "read_only = true\n" + stdio),
                0o600,
            )?,
            missing_no_create: write_cfg(
                dir,
                "missing.toml",
                &(missing_base.clone() + stdio),
                0o600,
            )?,
            missing_read_only: write_cfg(
                dir,
                "missing-ro.toml",
                &(missing_base + "read_only = true\n" + stdio),
                0o600,
            )?,
            memory: write_cfg(
                dir,
                "memory.toml",
                &("[database]\ndriver = \"sqlite\"\npath = \":memory:\"\n".to_string() + stdio),
                0o600,
            )?,
            memory_read_only: write_cfg(
                dir,
                "memory-ro.toml",
                &("[database]\ndriver = \"sqlite\"\npath = \":memory:\"\nread_only = true\n"
                    .to_string()
                    + stdio),
                0o600,
            )?,
        })
    }
}

async fn test_missing_file_refusals(cfg: &Configs) -> Result<()> {
    // Without create: refused, and the message teaches the fix.
    let output = startup_with_config(&cfg.missing_no_create, &[], &[]).await?;
    ensure_refused(output, &["does not exist", "create = true"])?;

    // Read-only on a missing file: refused, but must NOT suggest create = true
    // (it contradicts read-only).
    let (code, stdout, stderr) = startup_with_config(&cfg.missing_read_only, &[], &[]).await?;
    let combined = stdout + &stderr;
    ensure!(code != 0, "expected refusal:\n{combined}");
    ensure!(combined.contains("does not exist"), "{combined}");
    ensure!(
        !combined.contains("create = true"),
        "read-only missing-file error must not suggest create = true:\n{combined}"
    );
    Ok(())
}

async fn test_description_and_banner(cfg: &Configs) -> Result<()> {
    assert_description_and_banner(
        &cfg.create,
        "sqlite",
        &[
            "configured sqlite database",
            "67108864 bytes per serialized request",
            "1000 rows per result set",
            "Multiple statements",
            "0x",
        ],
        &["sqlite_master"],
    )
    .await
}

async fn test_create_flow_and_typing(cfg: &Configs) -> Result<()> {
    let mut mcp = McpSession::start(&cfg.create).await?;
    let ddl = tool_payload(
        &mcp.call(
            "CREATE TABLE t (id INTEGER PRIMARY KEY, i INTEGER, r REAL, s TEXT, b BLOB, z TEXT)",
        )
        .await?,
    )?;
    let insert = tool_payload(
        &mcp.call(
            "INSERT INTO t (i, r, s, b, z) VALUES (-42, 0.5, 'h\u{00E9}llo', X'DEADBEEF', NULL)",
        )
        .await?,
    )?;
    let select = tool_payload(&mcp.call("SELECT i, r, s, b, z FROM t").await?)?;
    mcp.close().await?;

    // DDL reports 0 (the total_changes delta fix; a stale DML count would be wrong).
    ensure_eq_json(
        &ddl["result_sets"][0],
        &json!({"columns": [], "rows": [], "rows_affected": 0}),
        "CREATE TABLE result shape",
    )?;
    ensure_eq_json(
        &insert["result_sets"][0],
        &json!({"columns": [], "rows": [], "rows_affected": 1, "last_insert_id": 1}),
        "INSERT result shape",
    )?;
    ensure_eq_json(
        &select["result_sets"][0]["rows"],
        &json!([[-42, 0.5, "h\u{00E9}llo", "0xdeadbeef", null]]),
        "typed round-trip",
    )?;
    Ok(())
}

async fn test_multi_statement_and_poison(cfg: &Configs) -> Result<()> {
    let mut mcp = McpSession::start(&cfg.plain).await?;
    let id = mcp.open().await?;

    let two = tool_payload(&mcp.exec(&id, "SELECT 1; SELECT 2,3").await?)?;
    ensure!(two["result_sets"][0]["rows"] == json!([[1]]));
    ensure!(two["result_sets"][1]["rows"] == json!([[2, 3]]));

    // Later-statement failure: in-band error, earlier set stays intact.
    let first = tool_payload(
        &mcp.exec(&id, "SELECT 1 AS ok; SELECT * FROM nonexistent")
            .await?,
    )?;
    ensure!(first["result_sets"][0]["rows"] == json!([[1]]));
    ensure!(
        first["error"]
            .as_str()
            .is_some_and(|error| error.contains("nonexistent")),
        "missing in-band error: {first}"
    );
    // The next call must still be clean.
    let second = tool_payload(&mcp.exec(&id, "SELECT 42 AS fine").await?)?;
    ensure!(second["result_sets"][0]["rows"] == json!([[42]]));
    ensure!(second.get("error").is_none());

    // First-statement failure: tool error, next call clean.
    let bad = mcp.exec(&id, "SELECT * FROM nonexistent").await?;
    ensure!(tool_is_error(&bad) && tool_text(&bad).contains("SQL error"));
    let after = tool_payload(&mcp.exec(&id, "SELECT 7").await?)?;
    ensure!(after["result_sets"][0]["rows"] == json!([[7]]));

    mcp.close().await?;
    Ok(())
}

async fn test_caps(cfg: &Configs) -> Result<()> {
    // Seed ten rows through the binary.
    let mut mcp = McpSession::start(&cfg.plain).await?;
    tool_payload(
        &mcp.call(
            "CREATE TABLE ten (i INTEGER); \
             INSERT INTO ten VALUES (1),(2),(3),(4),(5),(6),(7),(8),(9),(10)",
        )
        .await?,
    )?;
    // Cell cap (default 16 KiB): SQLite has no REPEAT, so hex(zeroblob(50000))
    // produces a 100000-char string.
    let big = tool_payload(&mcp.call("SELECT hex(zeroblob(50000)) AS big").await?)?;
    let value = big["result_sets"][0]["rows"][0][0]
        .as_str()
        .context("big cell")?;
    ensure!(
        value.ends_with("\u{2026}[truncated; 100000 bytes total]"),
        "{value}"
    );
    ensure!((16_000..=17_000).contains(&value.len()));
    mcp.close().await?;

    // max_rows = 5: truncation, AND a write after the truncated SELECT in the
    // same call must still execute (no statement skipping after truncation).
    let mut mcp = McpSession::start(&cfg.max_rows).await?;
    let payload = tool_payload(
        &mcp.call("SELECT i FROM ten; INSERT INTO ten VALUES (11)")
            .await?,
    )?;
    ensure!(payload["result_sets"][0]["rows"].as_array().unwrap().len() == 5);
    ensure!(payload["result_sets"][0]["truncated"] == json!(true));
    ensure!(payload["result_sets"][1]["rows_affected"] == json!(1));
    let count = tool_payload(&mcp.call("SELECT COUNT(*) FROM ten").await?)?;
    ensure!(count["result_sets"][0]["rows"] == json!([[11]]));
    mcp.close().await?;
    Ok(())
}

async fn test_temp_table_session(cfg: &Configs) -> Result<()> {
    let mut mcp = McpSession::start(&cfg.plain).await?;
    let id = mcp.open().await?;
    tool_payload(&mcp.exec(&id, "CREATE TEMP TABLE tt (a INTEGER)").await?)?;
    tool_payload(&mcp.exec(&id, "INSERT INTO tt VALUES (7)").await?)?;
    let payload = tool_payload(&mcp.exec(&id, "SELECT * FROM tt").await?)?;
    mcp.close().await?;
    ensure!(payload["result_sets"][0]["rows"] == json!([[7]]));
    Ok(())
}

async fn test_read_only(cfg: &Configs, dir: &Path, db: &Path) -> Result<()> {
    let bytes_before = fs::read(db)?;
    let entries_before = dir_entries(dir)?;

    let mut mcp = McpSession::start(&cfg.read_only).await?;

    // Reads work.
    let select = tool_payload(&mcp.call("SELECT i FROM t").await?)?;
    ensure!(select["result_sets"][0]["rows"] == json!([[-42]]));

    // Writes fail as tool errors (enforced below the SQL layer).
    for sql in [
        "INSERT INTO t (i) VALUES (1)",
        "CREATE TABLE w (a INTEGER)",
        "DROP TABLE t",
    ] {
        let response = mcp.call(sql).await?;
        ensure!(
            tool_is_error(&response) && tool_text(&response).to_lowercase().contains("readonly"),
            "write should fail readonly: {sql} -> {}",
            tool_text(&response)
        );
    }

    // The authorizer must reject ATTACH for both literal filenames and URIs.
    let evil = dir.join("evil.db");
    let attach_plain = mcp
        .call(&format!("ATTACH DATABASE '{}' AS w", evil.display()))
        .await?;
    ensure!(tool_is_error(&attach_plain), "{}", tool_text(&attach_plain));
    let evil2 = dir.join("evil2.db");
    let attach_uri = mcp
        .call(&format!(
            "ATTACH DATABASE 'file:{}?mode=rwc' AS w",
            evil2.display()
        ))
        .await?;
    ensure!(tool_is_error(&attach_uri), "{}", tool_text(&attach_uri));

    // The session must still be healthy afterwards.
    let after = tool_payload(&mcp.call("SELECT 1").await?)?;
    ensure!(after["result_sets"][0]["rows"] == json!([[1]]));
    let stderr = mcp.close().await?;
    ensure!(
        stderr.contains("enforces read-only at the connection"),
        "{stderr}"
    );

    // Nothing changed on disk: no new files (no evil.db, no literal
    // "file:...?mode=rwc" file), database bytes identical.
    ensure!(!evil.exists(), "evil.db was created");
    let entries_after = dir_entries(dir)?;
    ensure!(
        entries_after == entries_before,
        "read-only session changed the directory: before={entries_before:?} after={entries_after:?}"
    );
    ensure!(
        fs::read(db)? == bytes_before,
        "db file changed in read-only mode"
    );

    // create = true + --read-only: contradiction caught even when read-only
    // arrives via the CLI flag (post-merge validation).
    let output = startup_with_config(&cfg.create, &["--read-only"], &[]).await?;
    ensure_refused(output, &["create = true", "read-only"])?;
    Ok(())
}

async fn test_memory_smoke(cfg: &Configs) -> Result<()> {
    let mut mcp = McpSession::start(&cfg.memory).await?;
    tool_payload(&mcp.call("CREATE TABLE m (v TEXT)").await?)?;
    tool_payload(&mcp.call("INSERT INTO m VALUES ('hi')").await?)?;
    let payload = tool_payload(&mcp.call("SELECT v FROM m").await?)?;
    mcp.close().await?;
    ensure!(payload["result_sets"][0]["rows"] == json!([["hi"]]));

    let output = startup_with_config(&cfg.memory_read_only, &[], &[]).await?;
    ensure_refused(output, &[":memory:", "read-only"])?;
    Ok(())
}

// Config-key validation (unknown keys, "did you mean", contradictions) is
// covered by unit tests in src/config.rs. What only the binary can prove is
// that an unrecognized CLI flag is refused rather than silently ignored: a
// mistyped --read-only must never leave the server unexpectedly writable.
async fn test_unknown_cli_flag_refused() -> Result<()> {
    let output = run_startup(&["--definitely-unknown"], &[]).await?;
    ensure_refused(output, &["unknown"])
}

fn verify_file_with_canonical_sqlite(db: &Path) -> Result<()> {
    let conn = rusqlite::Connection::open_with_flags(
        db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let row = conn.query_row(
        "SELECT i, typeof(i), r, typeof(r), s, typeof(s), hex(b), typeof(b), typeof(z) \
         FROM t",
        [],
        |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, f64>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
            ))
        },
    )?;
    ensure!(
        row == (
            -42,
            "integer".into(),
            0.5,
            "real".into(),
            "h\u{00E9}llo".into(),
            "text".into(),
            "DEADBEEF".into(),
            "blob".into(),
            "null".into()
        ),
        "canonical SQLite sees different contents/types: {row:?}"
    );
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM ten", [], |r| r.get(0))?;
    ensure!(count == 11, "expected 11 rows in ten, got {count}");
    Ok(())
}

fn dir_entries(dir: &Path) -> Result<Vec<String>> {
    let mut entries: Vec<String> = fs::read_dir(dir)?
        .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_>>()?;
    entries.sort();
    Ok(entries)
}

#[tokio::test]
async fn stdio_connection_contract() -> Result<()> {
    let dir = TempDir::new()?;
    for enabled in [true, false] {
        let config = write_cfg(
            dir.path(),
            "sessions.toml",
            &format!(
                "[database]\ndriver = 'sqlite'\npath = ':memory:'\nallow_persistent_connections = {enabled}\n[stdio]\n"
            ),
            0o600,
        )?;
        let mut mcp = McpSession::start(&config).await?;
        assert_tool_schemas(&mcp.tools_list().await?, enabled)?;
        tool_payload(
            &mcp.call("CREATE TABLE saved(n); BEGIN; INSERT INTO saved VALUES (1)")
                .await?,
        )?;
        let saved = tool_payload(&mcp.call("SELECT count(*) FROM saved").await?)?;
        ensure!(first_rows(&saved)[0][0] == 0, "{saved}");
        tool_payload(
            &mcp.call("CREATE TEMP TABLE one_shot(x); INSERT INTO one_shot VALUES (1)")
                .await?,
        )?;
        ensure!(tool_is_error(&mcp.call("SELECT * FROM one_shot").await?));
        let null = mcp
            .tool("sql_exec", json!({"sql":"SELECT 1","connection_id":null}))
            .await?;
        if !enabled {
            ensure!(tool_is_error(&null), "{null}");
            ensure!(tool_is_error(&mcp.exec("new", "SELECT 1").await?));
            let direct = mcp.tool("sql_session", json!({"action":"open"})).await?;
            ensure!(
                direct.get("error").is_some() || tool_is_error(&direct),
                "{direct}"
            );
            mcp.close().await?;
            continue;
        }
        tool_payload(&null)?;
        let a = mcp.open().await?;
        let b = mcp.open().await?;
        ensure!(a != b);
        for args in invalid_session_args(&a) {
            let result = mcp.tool("sql_session", args).await?;
            ensure!(tool_is_error(&result), "{result}");
        }
        for args in [
            json!({"connection_id":a}),
            json!({"sql":"SELECT 1","action":"open"}),
            json!({"sql":"SELECT 1","connection_id":3}),
        ] {
            let result = mcp.tool("sql_exec", args).await?;
            ensure!(tool_is_error(&result), "{result}");
        }
        tool_payload(
            &mcp.exec(
                &a,
                "CREATE TEMP TABLE t AS SELECT 42; BEGIN; INSERT INTO saved VALUES (2)",
            )
            .await?,
        )?;
        ensure!(tool_is_error(&mcp.exec(&b, "SELECT * FROM t").await?));
        ensure!(tool_is_error(
            &mcp.tool(
                "sql_exec",
                json!({"connection_id":null, "sql":"SELECT * FROM t"})
            )
            .await?
        ));
        // An SQL error leaves the handle usable and EXIT is ordinary SQL.
        ensure!(tool_is_error(&mcp.exec(&a, "EXIT").await?));
        tool_payload(
            &mcp.exec(&a, "ROLLBACK; BEGIN; INSERT INTO saved VALUES (3)")
                .await?,
        )?;
        tool_payload(
            &mcp.exec(&a, "COMMIT; BEGIN; INSERT INTO saved VALUES (4)")
                .await?,
        )?;
        mcp.close_connection(&a).await?;
        for id in [&a, &a, "", "new", "new:abc", "close:abc"] {
            let result = mcp.exec(id, "INSERT INTO saved VALUES (5)").await?;
            ensure!(
                tool_is_error(&result) && tool_text(&result).contains("not executed"),
                "{result}"
            );
        }
        for action in ["close", "status"] {
            ensure!(tool_is_error(
                &mcp.tool("sql_session", json!({"action":action,"connection_id":a}))
                    .await?
            ));
        }
        let saved = tool_payload(&mcp.exec(&b, "SELECT * FROM saved").await?)?;
        ensure!(saved["result_sets"][0]["rows"] == json!([[3]]), "{saved}");
        mcp.close_connection(&b).await?;
        mcp.close().await?;
    }
    Ok(())
}

#[tokio::test]
async fn stdio_cancellation_stops_queued_sql_without_losing_the_connection() -> Result<()> {
    use std::time::Duration;
    let dir = TempDir::new()?;
    let path = dir.path().join("queue.db");
    let db = rusqlite::Connection::open(&path)?;
    db.execute_batch("CREATE TABLE t(n); BEGIN IMMEDIATE")?;
    let config = write_cfg(
        dir.path(),
        "queue.toml",
        &format!("[database]\ndriver = 'sqlite'\npath = {path:?}\n[stdio]\n"),
        0o600,
    )?;
    let mut mcp = McpSession::start(&config).await?;
    let id = mcp.open().await?;
    let insert = |n: u64| {
        tool_request(
            1000 + n,
            "sql_exec",
            json!({"sql":format!("INSERT INTO t VALUES ({n})"),"connection_id":id}),
        )
    };
    mcp.send(insert(1)).await?;
    let status = json!({"action":"status","connection_id":id});
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let response = mcp.tool("sql_session", status.clone()).await?;
            if tool_payload(&response)?["status"] == "busy" {
                break;
            }
        }
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    mcp.send(insert(2)).await?;
    mcp.send(json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1002,"reason":"cancelled queued write"}})).await?;
    let probe = mcp.tool("sql_session", status).await?;
    ensure!(tool_payload(&probe)?["status"] == "busy", "{probe}");
    db.execute_batch("COMMIT")?;
    let response = mcp.read_response(Duration::from_secs(5)).await?;
    ensure!(response["id"] == 1001, "{response}");
    tool_payload(&response)?;
    let rows = tool_payload(&mcp.exec(&id, "SELECT n FROM t").await?)?;
    ensure!(rows["result_sets"][0]["rows"] == json!([[1]]), "{rows}");
    mcp.close().await?;
    Ok(())
}

#[tokio::test]
async fn stdio_discovery_and_calls_without_a_handshake() -> Result<()> {
    let dir = TempDir::new()?;
    let config = write_cfg(
        dir.path(),
        "modern.toml",
        "[database]\ndriver = 'sqlite'\npath = ':memory:'\n[stdio]\n",
        0o600,
    )?;
    let mut mcp = McpSession::spawn(&config, &[], &[])?;
    let request = |id, method, mut params: serde_json::Value| {
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion":"2026-07-28",
            "io.modelcontextprotocol/clientInfo":{"name":"test","version":"1"},
            "io.modelcontextprotocol/clientCapabilities":{}
        });
        json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})
    };
    let info = mcp
        .request(request(1, "server/discover", json!({})))
        .await?;
    ensure!(info["result"]["supportedVersions"].is_array(), "{info}");
    assert_tool_schemas(
        &mcp.request(request(2, "tools/list", json!({}))).await?,
        true,
    )?;
    let open = mcp
        .request(request(
            3,
            "tools/call",
            json!({"name":"sql_session","arguments":{"action":"open"}}),
        ))
        .await?;
    let id = tool_payload(&open)?["connection_id"].clone();
    ensure!(id.is_string(), "{open}");
    let exec = |n, sql| {
        request(
            n,
            "tools/call",
            json!({"name":"sql_exec","arguments":{"sql":sql,"connection_id":id}}),
        )
    };
    tool_payload(
        &mcp.request(exec(4, "CREATE TEMP TABLE t AS SELECT 42"))
            .await?,
    )?;
    let result = tool_payload(&mcp.request(exec(5, "SELECT * FROM t")).await?)?;
    ensure!(first_rows(&result)[0][0] == 42, "{result}");
    mcp.close().await?;
    Ok(())
}
