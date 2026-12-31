//! Verify the native maintenance operations without an internal JSON protocol.

use super::*;
use rusqlite::{Connection, params};
use tempfile::tempdir;

#[test]
fn verify_reports_integrity_foreign_keys_and_identity_from_read_only_files() {
    let root = tempdir().unwrap();
    let source = root.path().join("source #% 备份.sqlite");
    let connection = Connection::open(&source).unwrap();
    connection
        .execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=OFF;
             CREATE TABLE local_identity (node_id TEXT PRIMARY KEY);
             INSERT INTO local_identity VALUES ('node');
             CREATE TABLE related (node_id TEXT REFERENCES local_identity(node_id));
             INSERT INTO related VALUES ('missing');
             CREATE INDEX related_node ON related(node_id);",
        )
        .unwrap();
    drop(connection);
    let before = fs::read(&source).unwrap();
    let original_permissions = fs::metadata(&source).unwrap().permissions();
    let mut permissions = original_permissions.clone();
    permissions.set_readonly(true);
    fs::set_permissions(&source, permissions).unwrap();
    let verified = verify_db(&source);
    fs::set_permissions(&source, original_permissions).unwrap();
    assert_eq!(
        verified.unwrap(),
        json!({
            "integrity": ["ok"],
            "foreign_key_violations": 1,
            "tables": ["local_identity", "related"],
            "indexes": ["related_node", "sqlite_autoindex_local_identity_1"],
            "local_identity": ["node"],
        })
    );
    assert_eq!(fs::read(&source).unwrap(), before);
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);

    let missing = root.path().join("fixture-data");
    assert!(verify_db(&missing).is_err());
    assert!(!missing.exists());
    fs::write(&missing, b"fixture-data").unwrap();
    let error = db_digest(&missing).unwrap_err();
    assert_eq!(error.message, "database digest failed");
    assert_eq!(fs::read(&missing).unwrap(), b"fixture-data");
}

#[test]
fn maintenance_backup_requires_a_fresh_destination_and_preserves_the_frozen_digest() {
    let root = tempdir().unwrap();
    let private = root.path().join("private");
    create_private(&private).unwrap();
    let source = private.join("source.sqlite");
    let connection = Connection::open(&source).unwrap();
    connection
        .execute_batch(
            "PRAGMA encoding='UTF-16le';
             CREATE TABLE plain (a, b, c);
             INSERT INTO plain VALUES (1e999, 'plain', NULL);
             CREATE TABLE \"quote\"\"é😀\" (a, b, c);
             CREATE TABLE \"\u{e000}\" (a);
             CREATE TABLE \"😀\" (a);
             INSERT INTO \"😀\" VALUES (2), (2), (1);
             CREATE TABLE sqliteXinternal (a);
             INSERT INTO sqliteXinternal VALUES (999);",
        )
        .unwrap();
    let sql = "INSERT INTO \"quote\"\"é😀\" VALUES (?, ?, ?)";
    connection
        .execute(
            sql,
            params![
                i64::MIN,
                "日本語 \u{7f} \0 \r\n\t\u{c}\u{8} \\\\ \" 😀",
                &[0u8, 1, 255][..]
            ],
        )
        .unwrap();
    connection
        .execute(sql, params![1e-5, "😀", b"" as &[u8]])
        .unwrap();
    connection
        .execute(sql, params![-1.125e-5, "é", &[0u8][..]])
        .unwrap();
    for (number, text) in [
        (1e16, "\""),
        (1e-9, "😀"),
        (1e15, "\u{e000}"),
        (-0.0, "0"),
        (2.3283064365386963e-10, "0"),
    ] {
        connection
            .execute(sql, params![number, text, rusqlite::types::Null])
            .unwrap();
    }
    connection.execute_batch("PRAGMA journal_mode=WAL").unwrap();
    drop(connection);
    let before = fs::read(&source).unwrap();
    let source_digest = db_digest(&source).unwrap();
    assert_eq!(
        source_digest,
        json!({
            "sha256": "ad1e51e4f9db3e5ef7bc5fb616fd4336ee3bbfbb23c179614451969abf5f95a7",
            "tables": {
                "plain": {"rows": 1, "sha256": "d06656a8e8df0f926ca2a5653d34a975bc32c85123d56624b4434d5b587649bd"},
                "quote\"é😀": {"rows": 8, "sha256": "537a6e07061b1753dfa1041c629f5a9e5579c8eb96845f3fd86bcaedc9504408"},
                "\u{e000}": {"rows": 0, "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
                "😀": {"rows": 3, "sha256": "3eba0cc191f7699ccf2579499a902edd72d8f0f543e21323a1a7f13875557110"},
            },
        })
    );
    let destination = private.join("backup.sqlite");
    assert!(database::backup(&source, &destination).is_err());
    assert!(!destination.exists());
    db_backup(&source, &destination).unwrap();
    assert_eq!(fs::read(&source).unwrap(), before);
    assert_eq!(db_digest(&destination).unwrap(), source_digest);

    let backup_before = fs::read(&destination).unwrap();
    assert!(database::backup(&source, &destination).is_err());
    assert!(db_backup(&source, &destination).is_err());
    assert_eq!(fs::read(&destination).unwrap(), backup_before);
    assert_eq!(fs::read_dir(&private).unwrap().count(), 2);
}

#[test]
fn offline_verification_reads_clean_wal_and_preserves_unowned_companions() {
    let root = tempdir().unwrap();
    let source = root.path().join("wal.sqlite");
    let connection = Connection::open(&source).unwrap();
    assert_eq!(
        connection
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get::<_, String>(0))
            .unwrap(),
        "wal"
    );
    connection.execute_batch("CREATE TABLE t (a);").unwrap();
    drop(connection);
    let before = fs::read(&source).unwrap();
    assert_eq!(&before[18..20], &[2, 2]);
    assert_eq!(verify_db(&source).unwrap()["integrity"], json!(["ok"]));
    assert_eq!(db_digest(&source).unwrap()["tables"]["t"]["rows"], 0);
    assert_eq!(fs::read(&source).unwrap(), before);
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);

    let wal = root.path().join("wal.sqlite-wal");
    fs::write(&wal, b"unowned").unwrap();
    assert!(verify_db(&source).is_err());
    assert!(db_digest(&source).is_err());
    assert_eq!(fs::read(&source).unwrap(), before);
    assert_eq!(fs::read(&wal).unwrap(), b"unowned");
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 2);
}

#[test]
fn offline_verification_rejects_development_rollback_journals() {
    let root = tempdir().unwrap();
    let source = root.path().join("rollback.sqlite");
    nexcab_daemon::storage::create_database(&source, &"a".repeat(64)).unwrap();
    Connection::open(&source)
        .unwrap()
        .execute_batch("PRAGMA journal_mode=DELETE")
        .unwrap();
    let before = fs::read(&source).unwrap();
    assert_eq!(&before[18..20], &[1, 1]);
    assert!(verify_db(&source).is_err());
    assert!(db_digest(&source).is_err());
    assert_eq!(fs::read(&source).unwrap(), before);
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}

#[test]
fn config_parse_reads_only_the_requested_config_and_redacts_errors() {
    let root = tempdir().unwrap();
    let config = root.path().join("config.toml");
    let valid = r#"
        test_date = 2026-12-29
        daemon = { name = "日本語", listen = ["127.0.0.1", "::1"], port = 65535, custom = { nested = [1, true] } }
        [gateway_auth]
        tokens = ["fixture-data"]
    "#;
    fs::write(&config, valid).unwrap();
    let parsed = parse_config(&config).unwrap();
    assert_eq!(parsed.node_port, u16::MAX);
    assert_eq!(
        parsed.gateway,
        nexcab_daemon::config::DEFAULT_GATEWAY_ADDRESS
    );
    assert_eq!(
        parsed.snapshot,
        json!({
            "parsed": true,
            "root_keys": ["daemon", "gateway_auth", "test_date"],
            "daemon": {"name": "日本語", "listen": ["127.0.0.1", "::1"], "port": 65535, "custom": {"nested": [1, true]}},
        })
    );
    assert_eq!(fs::read_to_string(&config).unwrap(), valid);

    for invalid in [
        "# Old placeholder\n",
        "[node]\nmode = 'passive'\n",
        "[daemon]\n[node.peers]\n",
        "[daemon]\n[gateway]\n",
        "daemon = false\n",
        "daemon = ''\n",
        "daemon = 0\n",
        "daemon = []\n",
        "daemon = 'fixture-data'\n",
        "[daemon]\nname = 'fixture-data'\nname = 'duplicate'\n",
        "[daemon]\nname = ['fixture-data', 2026-12-29]\n",
    ] {
        fs::write(&config, invalid).unwrap();
        let error = parse_config(&config).unwrap_err();
        assert_eq!(error.message, "configuration parsing failed");
        assert_eq!(fs::read_to_string(&config).unwrap(), invalid);
    }
}

#[test]
fn maintenance_config_rejects_explicit_invalid_listener_values_without_echoing_them() {
    let root = tempdir().unwrap();
    let config = root.path().join("config.toml");
    for (key, value) in [
        ("port", "0"),
        ("port", "-1"),
        ("port", "65536"),
        ("port", "1.0"),
        ("port", "false"),
        ("port", "2026-12-29"),
        ("port", "'private-node-value'"),
        ("gateway", "'127.0.0.1:0'"),
        ("gateway", "'[::1]:0'"),
        ("gateway", "'private-gateway-value:5080'"),
        ("gateway", "'[::ffff:127.0.0.1]:5080'"),
        ("gateway", "123"),
        ("gateway", "2026-12-29"),
        ("tcp_pool", "[0, 50000]"),
        ("tcp_pool", "[1, 0]"),
        ("tcp_pool", "[50000, 49999]"),
        ("tcp_pool", "[1, 'private-port-fixture']"),
        ("tcp_pool", "[1979-05-27, 50000]"),
        ("tcp_pool", "[inf, 50000]"),
    ] {
        let contents = format!(
            "[daemon]\n{key} = {value}\n[gateway_auth]\ntokens = ['private-token-fixture']\n"
        );
        fs::write(&config, &contents).unwrap();
        let error = parse_config(&config).unwrap_err();
        assert_eq!(error.code, 2);
        assert!(error.message.contains(&format!("daemon.{key}")));
        assert!(error.message.contains("non-zero"));
        assert!(error.message.contains("between 1 and 65535"));
        assert!(!error.message.contains("private-"));
        assert!(!error.message.contains("127.0.0.1:0"));
        assert!(!error.message.contains("[::1]:0"));
        assert_eq!(fs::read_to_string(&config).unwrap(), contents);
    }
    fs::write(&config, "daemon = { gateway = '[::1]:1' }\n").unwrap();
    let parsed = parse_config(&config).unwrap();
    assert_eq!(parsed.node_port, nexcab_daemon::config::DEFAULT_DAEMON_PORT);
    assert_eq!(parsed.gateway, "[::1]:1".parse::<SocketAddr>().unwrap());
}

#[cfg(any(target_os = "linux", windows))]
#[test]
fn restore_rename_refuses_an_existing_directory_atomically() {
    let root = tempdir().unwrap();
    let source = root.path().join("source");
    let destination = root.path().join("destination");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("marker"), b"preserve").unwrap();
    fs::create_dir(&destination).unwrap();

    assert!(publish(&source, &destination, false).is_err());
    assert_eq!(fs::read(source.join("marker")).unwrap(), b"preserve");
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);

    fs::remove_dir(&destination).unwrap();
    publish(&source, &destination, false).unwrap();
    assert!(!source.exists());
    assert_eq!(fs::read(destination.join("marker")).unwrap(), b"preserve");
    assert!(publish(&source, &destination, false).is_err());
}

#[test]
fn port_free_checks_numeric_loopback() {
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    assert!(!port_free(address).unwrap());
    drop(listener);
    assert!(port_free(address).unwrap());
    if let Ok(listener) = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)) {
        assert!(!port_free(listener.local_addr().unwrap()).unwrap());
    }
}
