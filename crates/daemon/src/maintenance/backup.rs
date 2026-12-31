use std::collections::HashSet;

use super::*;

const OWNER_FILE: &str = ".backup-owner.json";
const MANIFEST: &str = "metadata.json";
pub(super) const BACKUP_DB: &str = "home/data/nexcab.sqlite";
pub(super) const BACKUP_CONFIG: &str = "home/config.toml";

pub(super) fn sidecar_path(db: &Path, suffix: &str) -> PathBuf {
    let mut path = db.as_os_str().to_os_string();
    path.push(suffix);
    PathBuf::from(path)
}

pub(super) fn sidecar_paths(db: &Path) -> impl Iterator<Item = (&'static str, PathBuf)> + '_ {
    SIDECARS
        .iter()
        .map(move |&suffix| (suffix, sidecar_path(db, suffix)))
}

pub(super) fn check_companions(db: &Path, label: &str) -> Result<()> {
    let companions: Vec<_> = sidecar_paths(db)
        .filter_map(|(suffix, path)| exists(&path).then_some(suffix))
        .collect();
    if companions.is_empty() {
        return Ok(());
    }
    Err(manual(format!(
        "{label} companion file(s) {} are present",
        companions.join(", ")
    )))
}

pub(super) fn check_source(db: &Path, ledger: &Value, label: &str) -> Result<()> {
    check_companions(db, label)?;
    if !plain_file(db) || private_mode(db).ok().as_deref() != Some("0600") {
        return Err(manual(format!("{label} is missing or unsafe")));
    }
    let baseline = ledger["pre_cutover_db_sha256"]
        .as_str()
        .filter(|digest| !digest.is_empty())
        .ok_or_else(|| {
            manual("the operation ledger has no recorded pre-cutover database baseline")
        })?;
    if file_sha(db)? != baseline {
        return Err(manual(format!(
            "{label} digest changed after the backup baseline was recorded (new writes committed before the cutover)"
        )));
    }
    if db_digest(db)?["sha256"] != ledger["pre_cutover_db_digest"]
        || db_info(db)?["user_version"] != ledger["source"]["db_user_version"]
    {
        return Err(manual(format!(
            "{label} content digest or schema changed after the backup baseline was recorded"
        )));
    }
    Ok(())
}

pub(super) fn take(ctx: &Context, ledger: &mut Value, p: &Preflight) -> Result<String> {
    let dir = &p.backup_dir;
    if exists(dir) {
        return Err(backup_exists(dir));
    }
    if !plain_file(&ctx.db_path) {
        return Err(manual(
            "the live database is missing or unsafe; the source baseline cannot be recorded and no backup was created",
        ));
    }
    check_companions(&ctx.db_path, "database")?;
    let baseline_error = |problem: Error| {
        manual(format!(
            "the live database cannot be sampled for the source baseline: {problem}; no backup was created"
        ))
    };
    let source_sha = file_sha(&ctx.db_path).map_err(baseline_error)?;
    let source_digest = db_digest(&ctx.db_path).map_err(baseline_error)?;
    let parent = dir
        .parent()
        .ok_or_else(|| rejected("the backup directory has no parent"))?;
    ensure_parents(parent)?;
    #[cfg(all(test, target_os = "linux"))]
    fixture::point("before-backup-create");
    if let Err(problem) = create_private(dir) {
        if exists(dir) {
            return Err(backup_exists(dir));
        }
        return Err(blocked(format!(
            "cannot create the backup directory: {problem}"
        )));
    }
    ledger["pre_cutover_db_sha256"] = json!(source_sha);
    ledger["pre_cutover_db_digest"] = source_digest["sha256"].clone();
    save(ctx, ledger)?;

    atomic_json(
        &dir.join(OWNER_FILE),
        &json!({"opid": string(ledger, "opid")?, "tool": TOOL, "created_at": now()}),
        true,
    )?;
    #[cfg(all(test, target_os = "linux"))]
    fixture::point("backup-created");
    for child in ["home/identity", "home/services", "home/data", "program"] {
        ensure_parents(&dir.join(child))?;
    }
    let mut files = Vec::new();
    copy_tree(&ctx.home.join("identity"), dir, "home/identity", &mut files)?;
    let services = ctx.home.join("services");
    if exists(&services) {
        copy_tree(&services, dir, "home/services", &mut files)?;
    }
    let config = dir.join(BACKUP_CONFIG);
    copy_file(&ctx.config_path, &config)?;
    parse_config(&config)?.check_services(&dir.join("home"))?;
    let config_mode = private_mode(&config)?;
    files.push(file_record(dir, BACKUP_CONFIG)?);

    let db_path = dir.join(BACKUP_DB);
    db_backup(&ctx.db_path, &db_path)?;
    set_mode(&db_path, 0o600)?;
    files.push(file_record(dir, BACKUP_DB)?);
    copy_tree(&ctx.program_dir, dir, "program", &mut files)?;

    let mut metadata = json!({
        "opid": ledger["opid"],
        "created_at": now(),
        "source_version": p.source_version,
        "target_version": p.target_version,
        "db_user_version": p.db_info["user_version"],
        "db_application_id": p.db_info["application_id"],
        "node_id": p.node_id,
        "db_backup_method": "sqlite-online-backup",
        "prefix": ctx.prefix,
        "home": ctx.home,
        "program_dir": ctx.program_dir,
        "db_mode": private_mode(&ctx.db_path)?,
        "config_mode": config_mode,
        "files": files,
    });
    metadata["permission_digest"] = json!(permission_digest(&metadata)?);
    // A single exclusive publish is the completion point for the backup.
    let manifest = dir.join(MANIFEST);
    atomic_json(&manifest, &metadata, true)?;
    ledger["backup_manifest_sha256"] = json!(file_sha(&manifest)?);
    verify(ctx, ledger)?;
    Ok(dir.display().to_string())
}

fn backup_exists(dir: &Path) -> Error {
    rejected(format!(
        "the backup directory already exists; refusing to overwrite, delete or rebuild it: {}",
        dir.display()
    ))
}

fn file_record(root: &Path, relative: &str) -> Result<Value> {
    let file = root.join(relative);
    Ok(json!({
        "path": relative,
        "size": fs::metadata(&file)?.len(),
        "sha256": file_sha(&file)?,
        "mode": private_mode(&file)?,
    }))
}

fn copy_tree(source: &Path, root: &Path, prefix: &str, files: &mut Vec<Value>) -> Result<()> {
    for file in walk_files(source)? {
        let relative = format!("{prefix}/{file}");
        let target = root.join(&relative);
        let parent = target
            .parent()
            .ok_or_else(|| blocked("backup file has no parent directory"))?;
        ensure_parents(parent)?;
        copy_file(&source.join(file), &target)?;
        files.push(file_record(root, &relative)?);
    }
    Ok(())
}

fn files(metadata: &Value) -> Result<&[Value]> {
    metadata["files"]
        .as_array()
        .map(Vec::as_slice)
        .ok_or_else(|| rejected("the backup metadata has no file list"))
}

fn valid_mode(mode: &str) -> bool {
    mode.len() == 4 && mode.bytes().all(|byte| matches!(byte, b'0'..=b'7'))
}

fn version(value: &str) -> bool {
    let mut parts = value.split('.');
    (0..3).all(|_| {
        parts
            .next()
            .is_some_and(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    }) && parts.next().is_none()
}

fn permission_digest(metadata: &Value) -> Result<String> {
    let db = string(metadata, "db_mode")?;
    let config = string(metadata, "config_mode")?;
    let mut modes = files(metadata)?
        .iter()
        .map(|entry| Ok((string(entry, "path")?, string(entry, "mode")?)))
        .collect::<Result<Vec<_>>>()?;
    // The persisted digest uses the JavaScript manifest's key order and UTF-16
    // path ordering, including paths outside the basic multilingual plane.
    modes.sort_unstable_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
    let files = modes
        .iter()
        .map(|(path, mode)| format!(r#"{{"path":{},"mode":{}}}"#, json!(path), json!(mode)))
        .collect::<Vec<_>>()
        .join(",");
    Ok(sha256(
        format!(
            r#"{{"db_mode":{},"config_mode":{},"files":[{files}]}}"#,
            json!(db),
            json!(config)
        )
        .as_bytes(),
    ))
}

pub(super) fn validate(dir: &Path) -> Result<Value> {
    validate_backup(dir).map_err(|problem| rejected(problem.message))
}

fn validate_backup(dir: &Path) -> Result<Value> {
    if !plain_dir(dir) || private_mode(dir)? != "0700" {
        return Err(rejected(format!(
            "the backup directory is missing, unsafe or not owner-only (0700): {}",
            dir.display()
        )));
    }
    let manifest = dir.join(MANIFEST);
    if !plain_file(&manifest) || private_mode(&manifest)? != "0600" {
        return Err(rejected("the backup metadata is missing or unsafe"));
    }
    let metadata = read_json(&manifest)
        .map_err(|error| rejected(format!("the backup metadata cannot be read: {error}")))?;
    let opid = string(&metadata, "opid")?;
    if !version(string(&metadata, "source_version")?) {
        return Err(rejected("the backup metadata has no source version"));
    }
    let db_mode = string(&metadata, "db_mode")?;
    let config_mode = string(&metadata, "config_mode")?;
    if db_mode != "0600" || !valid_mode(config_mode) {
        return Err(rejected("the backup metadata has invalid file modes"));
    }
    if metadata["permission_digest"] != permission_digest(&metadata)? {
        return Err(rejected(
            "the backup permission metadata digest does not match the recorded modes",
        ));
    }
    let owner = dir.join(OWNER_FILE);
    if !plain_file(&owner) {
        return Err(rejected("the backup ownership marker is missing or unsafe"));
    }
    let owner =
        read_json(&owner).map_err(|_| rejected("the backup ownership marker cannot be read"))?;
    if owner["opid"] != opid {
        return Err(rejected(
            "the backup ownership marker does not match the backup metadata operation id",
        ));
    }

    let root = canonical(dir)?;
    let mut seen = HashSet::new();
    for entry in files(&metadata)? {
        let relative = string(entry, "path")?;
        if !seen.insert(relative) {
            return Err(rejected(format!(
                "backup metadata lists a duplicate path: {relative}"
            )));
        }
        if !safe_relative(relative)
            || !(relative.starts_with("program/")
                || relative.starts_with("home/identity/")
                || relative.starts_with("home/services/")
                || matches!(relative, BACKUP_CONFIG | BACKUP_DB))
        {
            return Err(rejected(format!(
                "unsafe or unexpected path in backup metadata: {relative}"
            )));
        }
        let file = dir.join(relative);
        if !plain_file(&file) || canonical(&file)? != root.join(relative) {
            return Err(rejected(format!(
                "backup file missing or unsafe: {relative}"
            )));
        }
        if entry["size"].as_u64() != Some(fs::metadata(&file)?.len())
            || entry["sha256"] != file_sha(&file)?
        {
            return Err(rejected(format!(
                "backup file failed verification: {relative}"
            )));
        }
        let mode = string(entry, "mode")?;
        if !valid_mode(mode)
            || private_mode(&file)? != mode
            || relative == BACKUP_CONFIG && mode != config_mode
            || relative == BACKUP_DB && mode != db_mode
        {
            return Err(rejected(format!(
                "backup file mode mismatch for {relative}"
            )));
        }
    }
    for required in [
        BACKUP_DB,
        BACKUP_CONFIG,
        "home/identity/node_key",
        if cfg!(windows) {
            "program/bin/nexcab.exe"
        } else {
            "program/bin/nexcab"
        },
        if cfg!(windows) {
            "program/bin/nexcabd.exe"
        } else {
            "program/bin/nexcabd"
        },
    ] {
        if !seen.contains(required) {
            return Err(rejected(format!(
                "backup missing required file: {required}"
            )));
        }
    }
    let db_path = dir.join(BACKUP_DB);
    check_companions(&db_path, "backup database")?;
    if metadata["db_user_version"] != 1 || metadata["db_application_id"] != APPLICATION_ID {
        return Err(rejected(
            "backup database schema or application id is unsafe",
        ));
    }
    verify_database(
        &db_path,
        1,
        string(&metadata, "node_id")?,
        "backup database",
    )?;
    Ok(metadata)
}

pub(super) fn verify(ctx: &Context, ledger: &Value) -> Result<Value> {
    let dir = Path::new(string(ledger, "backup_dir")?);
    let metadata = validate(dir)?;
    if metadata["opid"] != ledger["opid"]
        || metadata["prefix"] != json!(ctx.prefix)
        || metadata["home"] != json!(ctx.home)
        || metadata["source_version"] != ledger["source"]["version"]
        || metadata["target_version"] != ledger["target"]["version"]
        || metadata["node_id"] != ledger["source"]["node_id"]
        || metadata["db_user_version"] != ledger["source"]["db_user_version"]
        || ledger["backup_manifest_sha256"] != file_sha(&dir.join(MANIFEST))?
        || ledger["pre_cutover_db_digest"] != db_digest(&dir.join(BACKUP_DB))?["sha256"]
    {
        return Err(manual(
            "backup failed verification against the recorded operation and source baseline",
        ));
    }
    Ok(metadata)
}

pub(super) fn verify_database(db: &Path, version: i64, node_id: &str, label: &str) -> Result<()> {
    let info = db_info(db)?;
    check_header(&info, version, label)?;
    check_verified(&verify_db(db)?, version, node_id, label)
}

fn check_header(info: &Value, version: i64, label: &str) -> Result<()> {
    if info["user_version"] != version {
        return Err(blocked(format!(
            "{label} schema check failed: user_version is {}, expected {version}",
            info["user_version"]
        )));
    }
    if info["magic_ok"] != true
        || info["application_id"] != APPLICATION_ID
        || info["read_version"] != 2
        || info["write_version"] != 2
    {
        return Err(blocked(format!(
            "{label} application id or journal mode is unsafe"
        )));
    }
    Ok(())
}

fn check_verified(checked: &Value, version: i64, node_id: &str, label: &str) -> Result<()> {
    if checked["integrity"] != json!(["ok"]) {
        return Err(blocked(format!("{label} failed integrity_check")));
    }
    if checked["foreign_key_violations"] != 0 {
        return Err(blocked(format!("{label} failed foreign_key_check")));
    }
    if !contains(&checked["indexes"], "tcp_mappings_port_unique") {
        return Err(blocked(format!(
            "{label}: the TCP mapping port index is missing"
        )));
    }
    if !contains(&checked["indexes"], LOCAL_ALIASES_INDEX) {
        return Err(blocked(format!(
            "{label}: the local alias index is missing"
        )));
    }
    for &table in V1_TABLES {
        if !contains(&checked["tables"], table) {
            return Err(blocked(format!("{label}: table {table} is missing")));
        }
    }
    if checked["mapping_grants_valid"] != true {
        return Err(blocked(format!(
            "{label}: TCP mapping grant contract is invalid"
        )));
    }
    if checked["local_aliases_valid"] != true {
        return Err(blocked(format!("{label}: local alias contract is invalid")));
    }
    if checked["local_identity"] != json!([node_id]) {
        return Err(blocked(format!(
            "{label}: local_identity changed or does not match the recorded node id"
        )));
    }
    if version == 1 && checked["full_v1_valid"] != true {
        return Err(blocked(format!(
            "{label}: complete schema v1 contract is invalid"
        )));
    }
    Ok(())
}

/// Check the file hash on both sides of an attributed, committed WAL
/// snapshot. A main-file hash alone cannot identify pending committed frames.
pub(super) fn verified_baseline(
    ctx: &Context,
    schema: i64,
    node_id: &str,
    label: &str,
    managed: bool,
) -> Result<(String, Option<String>)> {
    let db = &ctx.db_path;
    let live = service::probe_lock(&ctx.lock_path)?;
    if !live {
        check_companions(db, label)?;
        verify_database(db, schema, node_id, label)?;
        let digest = file_sha(db)?;
        check_companions(db, label)?;
        if service::probe_lock(&ctx.lock_path)? {
            return Err(blocked("instance started during offline verification"));
        }
        return Ok((digest, None));
    }
    if !managed {
        return Err(blocked(
            "database owner cannot be attributed to a verified managed service",
        ));
    }
    let info = db_info(db)?;
    check_header(&info, schema, label)?;
    if !plain_file(db) {
        return Err(blocked("unsafe managed database path"));
    }
    let mut file = fs::File::open(db)?;
    let before = managed_hash(db, &mut file)?;
    let state = service::managed_database(ctx, &info, true, |state| {
        check_verified(&state.checked, schema, node_id, label)?;
        if managed_hash(db, &mut file)? != before || state.snapshot.is_none() {
            return Err(blocked("database changed during managed verification"));
        }
        Ok(())
    })?;
    Ok((before, state.snapshot))
}

fn contains(values: &Value, expected: &str) -> bool {
    values
        .as_array()
        .is_some_and(|values| values.iter().any(|value| value == expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_backup_preserves_local_aliases_and_requires_their_index() {
        let temp = tempdir(&tempfile::Builder::new()).unwrap();
        let source = temp.path().join("live.sqlite");
        let backup = temp.path().join("backup.sqlite");
        let node_id = "a".repeat(64);
        let peer = "b".repeat(64);
        nexcab_daemon::storage::create_database(&source, &node_id).unwrap();
        rusqlite::Connection::open(&source)
            .unwrap()
            .execute(
                "INSERT INTO local_aliases (node_id, alias) VALUES (?1, ?2)",
                [&peer, "Backup.NAS"],
            )
            .unwrap();

        db_backup(&source, &backup).unwrap();
        verify_database(&backup, 1, &node_id, "backup").unwrap();
        let alias_entries = &db_digest(&source).unwrap()["tables"]["local_aliases"];
        assert_eq!(alias_entries["rows"], 1);
        assert_eq!(
            &db_digest(&backup).unwrap()["tables"]["local_aliases"],
            alias_entries
        );

        rusqlite::Connection::open(&backup)
            .unwrap()
            .execute_batch("DROP INDEX local_aliases_alias_unique")
            .unwrap();
        let error = verify_database(&backup, 1, &node_id, "backup").unwrap_err();
        assert!(error.message.contains("local alias index is missing"));
    }

    #[test]
    fn backup_refuses_unbound_tcp_mappings_with_a_v1_marker() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("old-mappings.sqlite");
        let node_id = "a".repeat(64);
        nexcab_daemon::storage::create_database(&path, &node_id).unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("ALTER TABLE tcp_mappings DROP COLUMN grant_id")
            .unwrap();
        let before = fs::read(&path).unwrap();
        let error = verify_database(&path, 1, &node_id, "fixture").unwrap_err();
        assert_eq!(error.code, 3);
        assert!(
            error
                .message
                .contains("TCP mapping grant contract is invalid")
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    #[test]
    fn maintenance_rejects_invalid_alias_objects_and_rows_without_writing() {
        let temp = tempfile::tempdir().unwrap();
        let node_id = "a".repeat(64);
        let cases = [
            (
                "wrong-index.sqlite",
                "DROP INDEX local_aliases_alias_unique;
                 CREATE INDEX local_aliases_alias_unique ON local_aliases(alias);",
            ),
            (
                "extra-index.sqlite",
                "CREATE INDEX local_aliases_extra ON local_aliases(node_id, alias);",
            ),
            (
                "alias-row.sqlite",
                "INSERT INTO local_aliases (node_id, alias)
                 SELECT node_id, '127.0.0.1' FROM local_identity;",
            ),
        ];
        for (name, sql) in cases {
            let path = temp.path().join(name);
            nexcab_daemon::storage::create_database(&path, &node_id).unwrap();
            rusqlite::Connection::open(&path)
                .unwrap()
                .execute_batch(sql)
                .unwrap();
            let before = fs::read(&path).unwrap();
            let verified = verify_db(&path).unwrap();
            assert_eq!(verified["integrity"], json!(["ok"]), "{name}");
            assert_eq!(verified["local_aliases_valid"], false, "{name}");
            let error = verify_database(&path, 1, &node_id, "fixture").unwrap_err();
            assert_eq!(error.code, 3, "{name}");
            assert_eq!(
                error.message, "fixture: local alias contract is invalid",
                "{name}"
            );
            assert_eq!(fs::read(&path).unwrap(), before, "{name}");
            assert!(sidecar_paths(&path).all(|(_, companion)| !companion.exists()));
        }
    }

    #[test]
    fn permission_digest_matches_legacy_json_order_and_utf16_sort() {
        let metadata = json!({
            "db_mode": "0600",
            "config_mode": "0600",
            "files": [
                {"path": "program/\u{10000}", "mode": "0755"},
                {"path": "program/\u{e000}", "mode": "0644"},
                {"path": "home/config.toml", "mode": "0600"}
            ]
        });
        assert_eq!(
            permission_digest(&metadata).unwrap(),
            "a3fffd72cbe89528e061ee71805cf3d9c39120c0cfa6860269d2b5444e8e88e4"
        );
    }

    #[cfg(unix)]
    #[test]
    fn published_backup_binds_baseline_and_refuses_replacement() {
        let scene = tempfile::tempdir().unwrap();
        let prefix = scene.path().join("prefix");
        let program = prefix.join("lib/nexcab");
        let state = prefix.join("lib/nexcab-upgrade-state");
        let home = scene.path().join("home");
        let ctx = Context {
            prefix: prefix.clone(),
            program_dir: program.clone(),
            home: home.clone(),
            state_dir: state.clone(),
            state_file: state.join(".upgrade-state.json"),
            data_dir: home.join("data"),
            db_path: home.join("data/nexcab.sqlite"),
            config_path: home.join("config.toml"),
            ..Context::default()
        };
        for dir in [
            program.join("bin"),
            home.join("identity"),
            ctx.data_dir.clone(),
            ctx.state_dir.clone(),
        ] {
            fs::create_dir_all(dir).unwrap();
        }
        for file in [
            program.join("bin/nexcab"),
            program.join("bin/nexcabd"),
            home.join("identity/node_key"),
        ] {
            fs::write(file, b"fixture").unwrap();
        }
        fs::write(&ctx.config_path, b"[daemon]\n").unwrap();
        let node_id = "a".repeat(64);
        nexcab_daemon::storage::create_database(&ctx.db_path, &node_id).unwrap();
        set_mode(&ctx.db_path, 0o600).unwrap();

        let p = Preflight {
            source_version: "0.1.0".into(),
            target_version: "0.1.1".into(),
            node_id: node_id.clone(),
            db_info: db_info(&ctx.db_path).unwrap(),
            backup_dir: prefix.join("backups/nexcab-fixture"),
            ..Preflight::default()
        };
        let source_file = file_sha(&ctx.db_path).unwrap();
        let mut ledger = json!({
            "opid": "fixture",
            "backup_dir": p.backup_dir,
            "source": {"version": p.source_version, "node_id": node_id, "db_user_version": 1},
            "target": {"version": p.target_version}
        });
        take(&ctx, &mut ledger, &p).unwrap();
        let manifest = p.backup_dir.join(MANIFEST);
        let published = fs::read(&manifest).unwrap();
        assert_eq!(
            ledger["backup_manifest_sha256"],
            file_sha(&manifest).unwrap()
        );
        assert_eq!(ledger["pre_cutover_db_sha256"], source_file);
        assert_eq!(verify(&ctx, &ledger).unwrap()["node_id"], node_id);
        assert_eq!(take(&ctx, &mut ledger, &p).unwrap_err().code, 2);
        assert_eq!(fs::read(&manifest).unwrap(), published);
        assert_eq!(file_sha(&ctx.db_path).unwrap(), source_file);

        fs::write(p.backup_dir.join(BACKUP_CONFIG), "short").unwrap();
        assert_eq!(validate(&p.backup_dir).unwrap_err().code, 2);
    }
}
