mod migration;

#[cfg(windows)]
mod wrapper;

use toml_edit::{Array, DocumentMut, Item, Value as TomlValue};

use super::backup::{self, BACKUP_DB};
use super::*;

#[cfg(windows)]
pub(super) const PROGRAM_FILES: &[(&str, &str)] = &[
    ("bin/nexcab.exe", "bin/nexcab.exe"),
    ("bin/nexcabd.exe", "bin/nexcabd.exe"),
    ("service/nexcab-service.ps1", "nexcab-service.ps1"),
    ("service/diagnose.ps1", "diagnose.ps1"),
    ("service/common.ps1", "common.ps1"),
    ("NexCabService.cs", "NexCabService.cs"),
    ("manifest.json", "manifest.json"),
];

#[cfg(not(windows))]
pub(super) const PROGRAM_FILES: &[(&str, &str)] = &[
    ("bin/nexcab", "bin/nexcab"),
    ("bin/nexcabd", "bin/nexcabd"),
    ("service/nexcab-service.sh", "nexcab-service.sh"),
    ("service/diagnose.sh", "diagnose.sh"),
    ("manifest.json", "manifest.json"),
];

pub(super) const RECORD: &str = ".nexcab-install.env";
pub(super) const WRAPPER: &str = "NexCabService.exe";

pub(super) struct Paths {
    pub(super) program: PathBuf,
    pub(super) db: PathBuf,
    pub(super) config: PathBuf,
}

pub(super) fn paths(ctx: &Context, opid: &str) -> Paths {
    let program = if cfg!(windows) {
        let mut prefix = ctx.prefix.as_os_str().to_os_string();
        prefix.push(format!(".stage-{opid}"));
        PathBuf::from(prefix)
    } else {
        ctx.prefix
            .join("lib")
            .join(format!(".nexcab-upgrade-program-{opid}"))
    };
    Paths {
        program,
        db: ctx.data_dir.join(format!(".nexcab-upgrade-{opid}.sqlite")),
        config: ctx.home.join(format!(".nexcab-upgrade-{opid}.toml")),
    }
}

pub(super) fn wants_transform(p: &Preflight) -> bool {
    !p.declaration["config"]["transform"].is_null()
}

pub(super) fn wants_migration(p: &Preflight) -> bool {
    !p.declaration["migration"].is_null()
}

pub(super) fn wants_wrapper(p: &Preflight) -> bool {
    cfg!(windows) && p.service["ownership"] == "owned"
}

pub(super) fn package_file<'a>(pkg: &'a Package, name: &str) -> Option<&'a Value> {
    pkg.manifest["files"]
        .as_array()?
        .iter()
        .find(|entry| entry["path"] == name)
}

pub(super) fn is_executable(name: &str) -> bool {
    name.starts_with("bin/") || name.starts_with("service/")
}

pub(super) fn prepare(
    ctx: &Context,
    ledger: &mut Value,
    pkg: &Package,
    p: &Preflight,
) -> Result<()> {
    let paths = paths(ctx, string(ledger, "opid")?);
    for target in [&paths.program, &paths.db, &paths.config]
        .into_iter()
        .cloned()
        .chain(backup::sidecar_paths(&paths.db).map(|(_, path)| path))
    {
        if exists(&target) {
            return Err(manual(format!(
                "pre-existing staging path: {}",
                target.display()
            )));
        }
    }
    ledger["artifacts"]["program_stage"] = json!(paths.program);
    ledger["artifacts"]["db_stage"] = json!(paths.db);
    save(ctx, ledger)?;

    create_private(&paths.program)?;
    for name in ["bin", "service"] {
        let dir = paths.program.join(name);
        fs::create_dir(&dir)?;
        set_mode(&dir, 0o755)?;
    }
    for &(installed, packaged) in PROGRAM_FILES {
        let source = pkg.dir.join(packaged);
        let destination = paths.program.join(installed);
        if !plain_file(&source) {
            return Err(blocked(format!("the target package is missing {packaged}")));
        }
        copy_file(&source, &destination)?;
        if is_executable(installed) {
            set_mode(&destination, 0o755)?;
        }
    }
    let service = ctx
        .record
        .as_ref()
        .map_or("none", |record| record.service.as_str());
    #[cfg(all(test, target_os = "linux"))]
    fixture::point("program-stage-copied");
    let record = paths.program.join(RECORD);
    let mut file = new_file(&record, 0o644)?;
    file.write_all(record_text(&ctx.prefix, &ctx.home, &p.target_version, service).as_bytes())?;
    file.sync_all()?;
    drop(file);

    #[cfg(windows)]
    if wants_wrapper(p) {
        wrapper::compile(&paths.program)?;
    }

    let program_files = file_map(&paths.program)?;
    for &(installed, packaged) in PROGRAM_FILES
        .iter()
        .filter(|(installed, _)| installed.starts_with("bin/"))
    {
        if package_file(pkg, packaged)
            .and_then(|entry| entry["sha256"].as_str())
            .is_none_or(|expected| program_files[installed] != expected)
        {
            return Err(blocked(format!(
                "staged binary {installed} failed re-verification"
            )));
        }
    }
    ledger["target"]["program_files"] = program_files;

    db_backup(&ctx.db_path, &paths.db)?;
    set_mode(&paths.db, 0o600)?;
    #[cfg(all(test, target_os = "linux"))]
    fixture::point("prepare-partial");

    if wants_transform(p) {
        prepare_config(ctx, ledger, p, &paths.config)?;
    } else {
        validate_config(&ctx.config_path)?.check_services(&ctx.home)?;
    }
    save(ctx, ledger)
}

pub(super) fn validate_config(path: &Path) -> Result<Config> {
    // Parser diagnostics can echo configuration values or complete TOML lines.
    let invalid = "the resulting configuration does not pass daemon validation";
    let text = fs::read_to_string(path).map_err(|_| blocked(invalid))?;
    let config = config::parse_text(&text).map_err(|e| blocked(format!("{invalid}: {e}")))?;
    nexcab_daemon::config::parse_config(&text).map_err(|_| blocked(invalid))?;
    Ok(config)
}

fn prepare_config(ctx: &Context, ledger: &mut Value, p: &Preflight, path: &Path) -> Result<()> {
    let original = file_sha(&ctx.config_path)?;
    copy_file(&ctx.config_path, path)?;
    let mode = private_mode(path)?;
    let config = &p.declaration["config"];
    #[cfg(all(test, target_os = "linux"))]
    fixture::point("config-executed");
    let changes = &config["transform"]["set"];
    let contents = fs::read_to_string(path)?;
    let edited = edit_config(&contents, changes).map_err(|error| {
        blocked(format!(
            "the declared config transform failed: {error}; the original config is untouched and the staged copy is preserved for inspection"
        ))
    })?;
    fs::write(path, edited)?;
    let parsed = validate_config(path).and_then(|parsed| {
        parsed.check_services(&ctx.home)?;
        Ok(parsed)
    }).map_err(|error| {
        blocked(format!(
            "{error}; the original config is untouched and the staged copy is preserved for inspection"
        ))
    })?;
    if let Some(keys) = config["expect"]["root_keys"].as_array() {
        for key in keys {
            if !parsed.snapshot["root_keys"]
                .as_array()
                .is_some_and(|actual| actual.contains(key))
            {
                return Err(blocked(format!(
                    "the transformed config is missing the declared root key {key}; the staged copy is preserved for inspection"
                )));
            }
        }
    }
    ledger["artifacts"]["config_stage"] = json!(path);
    ledger["artifacts"]["config_mode"] = json!(mode);
    ledger["artifacts"]["config_origin_sha256"] = json!(original);
    ledger["artifacts"]["config_stage_sha256"] = json!(file_sha(path)?);
    Ok(())
}

pub(super) fn edit_config(contents: &str, changes: &Value) -> Result<String> {
    let mut document = contents
        .parse::<DocumentMut>()
        .map_err(|_| blocked("the copied configuration cannot be parsed as TOML"))?;
    let changes = changes
        .as_object()
        .ok_or_else(|| blocked("the config transform has no declarative set object"))?;
    if changes.is_empty() {
        return Ok(contents.to_owned());
    }
    let daemon = document
        .get_mut("daemon")
        .and_then(Item::as_table_like_mut)
        .ok_or_else(|| blocked("the daemon configuration is not a table"))?;
    for (path, value) in changes {
        let key = path
            .strip_prefix("daemon.")
            .filter(|key| {
                matches!(
                    *key,
                    "name" | "port" | "listen" | "mode" | "gateway" | "tcp_pool"
                )
            })
            .ok_or_else(|| blocked("unsupported configuration transform key"))?;
        let mut value = toml_value(value)?;
        if let Some(previous) = daemon.get(key).and_then(Item::as_value) {
            *value.decor_mut() = previous.decor().clone();
        }
        daemon.insert(key, Item::Value(value));
    }
    Ok(document.to_string())
}

pub(super) fn toml_value(value: &Value) -> Result<TomlValue> {
    match value {
        Value::String(value) => Ok(value.as_str().into()),
        Value::Number(value) => value
            .as_i64()
            .map(TomlValue::from)
            .ok_or_else(|| blocked("configuration transform needs a TOML integer")),
        Value::Array(values) => {
            let array = values.iter().map(toml_value).collect::<Result<Array>>()?;
            Ok(array.into())
        }
        _ => Err(blocked("unsupported configuration transform value")),
    }
}

pub(super) fn validate_migrated(ledger: &Value, p: &Preflight, db: &Path) -> Result<String> {
    backup::check_companions(db, "staged database")?;
    let expected = p.declaration["schema"]["to"]
        .as_i64()
        .ok_or_else(|| blocked("migration target schema is missing"))?;
    backup::verify_database(db, expected, &p.node_id, "post-migration database")?;
    let staged = db_digest(db)?;
    let backup = db_digest(&Path::new(string(ledger, "backup_dir")?).join(BACKUP_DB))?;
    for &table in V1_TABLES {
        if table == "local_identity" {
            continue;
        }
        let before = &backup["tables"][table];
        let after = &staged["tables"][table];
        if before.is_null() || before != after {
            return Err(blocked(format!(
                "post-migration semantic check failed: table {table} changed during the migration; the original database is untouched"
            )));
        }
    }
    Ok(string(&staged, "sha256")?.to_owned())
}

pub(super) fn migrate(
    ctx: &Context,
    ledger: &mut Value,
    _pkg: &Package,
    p: &Preflight,
) -> Result<()> {
    if !wants_migration(p) {
        return step_result(
            ctx,
            ledger,
            "migrated",
            "skipped",
            "same-format replacement declares no migration",
        );
    }
    let paths = paths(ctx, string(ledger, "opid")?);
    let db = paths.db.as_path();
    if ledger["artifacts"]["db_stage"] != json!(db)
        || !plain_file(db)
        || private_mode(db)? != "0600"
    {
        return Err(blocked("the staged database is missing or unsafe"));
    }
    backup::check_companions(db, "staged database")?;
    if db_digest(db)?["sha256"] != string(ledger, "pre_cutover_db_digest")? {
        return Err(blocked(
            "the staged database content digest does not match the recorded source baseline",
        ));
    }
    let schema = &p.declaration["schema"];
    let from = schema["from"]
        .as_i64()
        .ok_or_else(|| blocked("migration source schema is missing"))?;
    let to = schema["to"]
        .as_i64()
        .ok_or_else(|| blocked("migration target schema is missing"))?;
    migration::apply(db, from, to, &p.declaration["migration"]).map_err(|error| {
        blocked(format!(
            "the migration failed; the original database is untouched and the staged copy is preserved for inspection: {error}"
        ))
    })?;

    #[cfg(all(test, target_os = "linux"))]
    fixture::point("migration-executed");
    let digest = validate_migrated(ledger, p, db)?;
    let file_digest = file_sha(db)?;
    // The effect digests and success are saved together.
    ledger["post_migration_db_digest"] = json!(digest);
    ledger["post_migration_db_sha256"] = json!(file_digest);
    step_result(
        ctx,
        ledger,
        "migrated",
        "ok",
        &format!("schema {from} -> {to}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_transform_edits_supported_keys_and_preserves_unrelated_text() {
        let original = "# Keep this comment.
[daemon]
gateway = '127.0.0.1:5080' # Keep this one, too.
[other]
keep = 'untouched'
";
        let edited = edit_config(
            original,
            &json!({
                "daemon.gateway": "[::1]:5080",
                "daemon.listen": ["127.0.0.1", "::1"],
                "daemon.tcp_pool": [50000, 50999]
            }),
        )
        .unwrap();
        let document: DocumentMut = edited.parse().unwrap();
        assert_eq!(document["daemon"]["gateway"].as_str(), Some("[::1]:5080"));
        assert_eq!(document["daemon"]["listen"].as_array().unwrap().len(), 2);
        assert_eq!(document["daemon"]["tcp_pool"][0].as_integer(), Some(50000));
        assert!(edited.contains("# Keep this comment."));
        assert!(edited.contains("# Keep this one, too."));
        assert!(edited.contains("keep = 'untouched'"));
    }

    #[test]
    fn config_transform_handles_inline_daemon_and_rejects_undeclared_fields() {
        let original = "daemon = { gateway = '127.0.0.1:5080' }\n";
        assert_eq!(edit_config(original, &json!({})).unwrap(), original);
        let edited = edit_config(original, &json!({"daemon.port": 5022})).unwrap();
        let document: DocumentMut = edited.parse().unwrap();
        assert_eq!(document["daemon"]["port"].as_integer(), Some(5022));
        assert!(edit_config(original, &json!({"gateway_auth.enabled": true})).is_err());
        assert!(edit_config("daemon = 5", &json!({"daemon.port": 5022})).is_err());
    }
}
