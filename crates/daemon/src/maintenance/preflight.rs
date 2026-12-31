//! Checks shared by a fresh upgrade, dry-run, and pre-switch resumption.
use super::*;

fn checked(
    checks: &mut Vec<Value>,
    name: &str,
    valid: bool,
    detail: impl AsRef<str>,
) -> Result<()> {
    if !valid {
        return Err(rejected(format!(
            "preflight rejected: {name}: {}",
            detail.as_ref()
        )));
    }
    checks.push(json!({"name":name,"status":"ok","detail":""}));
    Ok(())
}

pub(super) fn installation(ctx: &Context) -> Result<&Record> {
    let record=ctx.record.as_ref().ok_or_else(||rejected("cannot confirm the installation source. Use the original package manager or inspect the installation manually"))?;
    let path = ctx.program_dir.join("manifest.json");
    let source=read_json(&path).map_err(|_|rejected("cannot identify the standalone installation. Inspect its installation record and use the original package manager if applicable"))?;
    if source["product"] != "nexcab"
        || source["version"] != record.version
        || source["platform"] != std::env::consts::OS
        || source["arch"] != std::env::consts::ARCH
        || !source["files"].is_array()
        || ctx.prefix != record.prefix
        || record.home != ctx.home
    {
        return Err(rejected(
            "cannot confirm the standalone installation source. Verify its original distribution channel before upgrading",
        ));
    }
    let entries = source["files"].as_array().unwrap();
    if !archive::matches_manifest_inventory(entries) {
        return Err(rejected(
            "unrecognized installation channel. Use the original package manager or verify the standalone installation manually",
        ));
    }
    for &(local, remote) in stage::PROGRAM_FILES {
        if remote == "manifest.json" {
            continue;
        }
        let file = ctx.program_dir.join(local);
        if !plain_file(&file)
            || canonical(&file)? != file
            || !entries.iter().any(|f| {
                f["path"] == remote && file_sha(&file).is_ok_and(|hash| f["sha256"] == hash)
            })
        {
            return Err(rejected(format!(
                "cannot verify standalone installation file {local}. Check its source before upgrading"
            )));
        }
    }
    #[cfg(windows)]
    if !fs::read_to_string(ctx.program_dir.join("service/common.ps1"))?
        .contains("function Open-NexcabPrefixLease")
    {
        return Err(rejected(
            "the source must be a Windows package with the shared installed lock protocol",
        ));
    }
    Ok(record)
}

// Project only the listener fields. In particular, recovery must never replay
// the transform against the frozen staging file to discover the target.
fn validate_transform(
    declaration: &Value,
    source: &config::Listeners,
) -> Result<config::Listeners> {
    let mut target = source.clone();
    if declaration.is_null() {
        return Ok(target);
    }
    let invalid =
        || rejected("unsupported config transform. The target must declare native daemon settings");
    let transform = &declaration["transform"];
    if !declaration.as_object().is_some_and(|m| {
        m.keys()
            .all(|k| matches!(k.as_str(), "transform" | "expect"))
    }) || !transform.as_object().is_some_and(|m| m.len() == 1)
    {
        return Err(invalid());
    }
    let set = transform["set"].as_object().ok_or_else(invalid)?;
    for (key, value) in set {
        let valid = match key.as_str() {
            "daemon.name" => value.is_string(),
            "daemon.mode" => value
                .as_str()
                .and_then(nexcab_daemon::config::NodeMode::parse)
                .is_some(),
            "daemon.gateway" => {
                target.gateway = config::gateway_address(value.as_str())?;
                true
            }
            "daemon.port" => {
                target.node.port = config::listener_port(value.as_i64())?;
                true
            }
            "daemon.listen" => {
                target.node.listen =
                    config::listener_addresses(stage::toml_value(value).ok().as_ref())?;
                true
            }
            "daemon.tcp_pool" => {
                config::validate_tcp_pool(value)?;
                true
            }
            _ => false,
        };
        if !valid {
            return Err(invalid());
        }
    }
    if let Some(expect) = declaration.get("expect")
        && (!expect.as_object().is_some_and(|m| m.len() == 1)
            || !expect["root_keys"]
                .as_array()
                .is_some_and(|v| v.iter().all(Value::is_string)))
    {
        return Err(invalid());
    }
    Ok(target)
}

fn path_kind(
    ctx: &Context,
    pkg: &Package,
    record: &Record,
    db: &Value,
    checks: &mut Vec<Value>,
) -> Result<String> {
    use std::cmp::Ordering;
    let target = string(&pkg.manifest, "version")?;
    let declaration = &pkg.manifest["upgrade"];
    if !declaration.is_null()
        && declaration.as_object().is_none_or(|d| {
            d.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "from_versions" | "schema" | "migration" | "config"
                )
            })
        })
    {
        return Err(rejected("invalid upgrade declaration"));
    }
    let schema = &declaration["schema"];
    let migration = &declaration["migration"];
    let source = &record.version;
    match version(source)?.cmp(&version(target)?) {
        Ordering::Equal => {
            for &(installed, packaged) in stage::PROGRAM_FILES {
                if packaged == "manifest.json" {
                    continue;
                }
                let hash = file_sha(&ctx.program_dir.join(installed))?;
                checked(
                    checks,
                    &format!("same-version-content-{installed}"),
                    stage::package_file(pkg, packaged).is_some_and(|f| f["sha256"] == hash),
                    format!("same version but different content for {installed}"),
                )?;
            }
            checked(
                checks,
                "same-version-schema",
                schema.is_null()
                    || (schema["from"] == db["user_version"] && schema["to"] == db["user_version"]),
                "same-version replacement cannot change schema",
            )?;
            checked(
                checks,
                "same-version-no-migration",
                migration.is_null(),
                "replacement cannot run a migration",
            )?;
            Ok("replacement".into())
        }
        Ordering::Less => {
            checked(
                checks,
                "successor-declared",
                declaration.is_object(),
                format!("no upgrade declaration for the successor version {target}"),
            )?;
            checked(
                checks,
                "successor-from-version",
                declaration["from_versions"]
                    .as_array()
                    .is_some_and(|values| values.iter().any(|v| v == source)),
                format!("{source} is not a declared source version of {target}"),
            )?;
            checked(
                checks,
                "successor-schema-from",
                schema["from"] == db["user_version"],
                "installed database schema does not match schema.from",
            )?;
            let mut current = schema["from"]
                .as_u64()
                .ok_or_else(|| rejected("invalid schema.from"))?;
            let to = schema["to"]
                .as_u64()
                .filter(|to| *to >= current && *to <= i32::MAX as u64)
                .ok_or_else(|| rejected("invalid schema.to"))?;
            // A program-only successor leaves the database and config in place.
            if current == to
                && declaration.get("migration").is_none()
                && declaration.get("config").is_none()
            {
                return Ok("successor".into());
            }
            checked(
                checks,
                "successor-driver",
                migration["driver"] == "builtin"
                    && migration.as_object().is_some_and(|m| m.len() == 2),
                "a native builtin migration driver is required",
            )?;
            for step in migration["plan"]
                .as_array()
                .ok_or_else(|| rejected("the declaration lacks a migration plan"))?
            {
                current += 1;
                checked(
                    checks,
                    &format!("migration-plan-{current}"),
                    step["version"] == current
                        && string(step, "name").is_ok()
                        && step["sql"].is_string()
                        && step.as_object().is_some_and(|s| s.len() == 3),
                    format!("migration plan breaks the contiguous sequence (expected {current})"),
                )?;
            }
            checked(
                checks,
                "migration-plan-range",
                current == to,
                "the migration plan does not reach schema.to",
            )?;
            Ok("successor".into())
        }
        Ordering::Greater => Err(rejected(format!(
            "downgrade from {source} to {target} is rejected"
        ))),
    }
}

fn source_database(
    ctx: &Context,
    checks: &mut Vec<Value>,
    live: bool,
) -> Result<(Value, String, u64)> {
    for path in [&ctx.db_path, &ctx.config_path, &ctx.identity_key_path] {
        checked(
            checks,
            "source-file",
            plain_file(path) && canonical(path)? == *path,
            format!("unsafe or missing file: {}", path.display()),
        )?;
        #[cfg(windows)]
        if private_mode(path)? != "0600" {
            return Err(rejected("unsafe Windows source file ACL"));
        }
    }
    let info = db_info(&ctx.db_path)?;
    checked(
        checks,
        "database-schema",
        info["user_version"] == 1,
        "unsupported source schema",
    )?;
    checked(
        checks,
        "database-permissions",
        private_mode(&ctx.db_path)? == "0600",
        "database must be 0600",
    )?;
    checked(
        checks,
        "database-marker",
        info["magic_ok"] == true && info["application_id"] == APPLICATION_ID,
        "invalid SQLite header or application_id",
    )?;
    checked(
        checks,
        "database-journal",
        info["write_version"] == 2 && info["read_version"] == 2,
        "expected an offline WAL database; rollback-journal development databases are unsupported",
    )?;
    let (verify, database_bytes) = if live {
        let evidence = service::managed_database(ctx, &info, false, |_| Ok(()))?;
        checks.push(json!({"name":"database-managed-wal","status":"ok","detail":""}));
        (evidence.checked, evidence.database_bytes)
    } else {
        for (suffix, path) in backup::sidecar_paths(&ctx.db_path) {
            checked(
                checks,
                &format!("database-sidecar{suffix}"),
                !exists(&path),
                format!("a database companion file {suffix} is present"),
            )?;
        }
        (
            verify_db(&ctx.db_path)?,
            fs::symlink_metadata(&ctx.db_path)?.len(),
        )
    };
    let has = |name: &str, item: &str| {
        verify[name]
            .as_array()
            .is_some_and(|list| list.iter().any(|v| v == item))
    };
    checked(
        checks,
        "database-index",
        has("indexes", "tcp_mappings_port_unique"),
        "missing TCP port index",
    )?;
    checked(
        checks,
        "database-alias-index",
        has("indexes", LOCAL_ALIASES_INDEX),
        "missing local alias index",
    )?;
    checked(
        checks,
        "database-integrity",
        verify["integrity"] == json!(["ok"]),
        "integrity_check failed",
    )?;
    checked(
        checks,
        "database-foreign-keys",
        verify["foreign_key_violations"] == 0,
        "foreign_key_check reported violations",
    )?;
    for table in V1_TABLES {
        checked(
            checks,
            &format!("table-{table}"),
            has("tables", table),
            format!("table {table} is missing"),
        )?;
    }
    checked(
        checks,
        "database-mapping-grants",
        verify["mapping_grants_valid"] == true,
        "TCP mapping grant contract is invalid",
    )?;
    checked(
        checks,
        "database-alias-contract",
        verify["local_aliases_valid"] == true,
        "local alias contract is invalid",
    )?;
    let id = verify["local_identity"][0].as_str().unwrap_or_default();
    checked(
        checks,
        "local-identity",
        is_digest(id) && id == id.to_ascii_lowercase() && verify["local_identity"] == json!([id]),
        "local_identity must hold exactly one 64-hex node id",
    )?;
    checked(
        checks,
        "database-v1-contract",
        verify["full_v1_valid"] == true,
        "complete schema v1 contract is invalid",
    )?;
    Ok((info, id.to_string(), database_bytes))
}

fn backup_location(ctx: &Context, id: &str, prior: Option<&Value>) -> Result<PathBuf> {
    let path = match prior {
        Some(record) => PathBuf::from(string(record, "backup_dir")?),
        None => ctx
            .options
            .backup_dir
            .clone()
            .unwrap_or_else(|| backup_root(&ctx.prefix).join(format!("nexcab-{id}"))),
    };
    let dir = absolute(&path)?;
    check_ancestors(&dir)?;
    let program = if cfg!(windows) {
        ctx.program_dir.clone()
    } else {
        ctx.prefix.join("lib")
    };
    for (name, protected) in [
        ("home", &ctx.home),
        ("program", &program),
        ("state", &ctx.state_dir),
    ] {
        if overlap(&dir, protected) {
            return Err(rejected(format!(
                "backup-path: the backup directory must not overlap the {name}: {}",
                dir.display()
            )));
        }
    }
    if !prior.is_some_and(|l| step_done(l, "backed-up")) && exists(&dir) {
        return Err(rejected(format!(
            "backup-not-present: the backup directory already exists; refusing to overwrite: {}",
            dir.display()
        )));
    }
    Ok(dir)
}

fn outstanding(prior: Option<&Value>) -> space::Outstanding {
    space::Outstanding {
        backup: !prior.is_some_and(|ledger| step_done(ledger, "backed-up")),
        // After a prepare intent, recovery either reuses the evidenced stage
        // or preserves it for manual recovery. It never allocates a new one.
        prepare: !prior.is_some_and(|ledger| ledger["steps"].get("prepared").is_some()),
    }
}

pub(super) fn check(
    ctx: &Context,
    pkg: &Package,
    id: &str,
    prior: Option<&Value>,
) -> Result<Preflight> {
    let mut checks = Vec::new();
    checked(
        &mut checks,
        "platform",
        pkg.manifest["platform"] == std::env::consts::OS,
        "incorrect package platform",
    )?;
    checked(
        &mut checks,
        "arch",
        pkg.manifest["arch"] == std::env::consts::ARCH,
        "incorrect package architecture",
    )?;
    let record = installation(ctx)?;
    checked(
        &mut checks,
        "guard",
        !exists(&ctx.data_dir.join(GUARD)),
        "unfinished upgrade guard",
    )?;
    let config = parse_config(&ctx.config_path)?;
    config.check_services(&ctx.home)?;
    let target_listeners =
        validate_transform(&pkg.manifest["upgrade"]["config"], &config.listeners)?;
    let service = service::inspect(ctx)?;
    if cfg!(windows) {
        checked(
            &mut checks,
            "service-state",
            (service["ownership"] == "absent" && record.service == "none")
                || (service["ownership"] == "owned"
                    && record.service == "NexCabDaemon"
                    && matches!(service["active"].as_str(), Some("active" | "inactive"))),
            "Windows service is foreign or its state cannot be established",
        )?;
    } else if service::managed(&service) {
        checked(
            &mut checks,
            "service-state",
            matches!(
                service["active"].as_str(),
                Some("active" | "inactive" | "failed")
            ),
            "service state is uncertain",
        )?;
    } else if matches!(service["ownership"].as_str(), Some("symlink" | "foreign")) {
        checks.push(json!({"name":"service-unit","status":"warning","detail":"the unowned service unit will be left untouched"}));
    }
    let held = service::probe_lock(&ctx.lock_path).map_err(|_| {
        rejected("instance-lock-available: the home instance lock cannot be verified")
    })?;
    checked(
        &mut checks,
        "instance-lock",
        !held || service::holder_matches(ctx, &service),
        "a running instance holds the home instance lock; stop it before upgrading",
    )?;
    let (db_info, node_id, database_bytes) = source_database(ctx, &mut checks, held)?;
    let path_kind = path_kind(ctx, pkg, record, &db_info, &mut checks)?;
    check_ports(&config.listeners, &target_listeners, &mut checks, held)?;
    let backup_dir = backup_location(ctx, id, prior)?;
    space::check(
        ctx,
        pkg,
        &stage::paths(ctx, id),
        &backup_dir,
        database_bytes,
        outstanding(prior),
        &mut checks,
    )?;
    let old_program = suffixed(&ctx.program_dir, &format!(".old-{id}"));
    checked(
        &mut checks,
        "old-program-absent",
        !exists(&old_program),
        "old program already exists; resolve it manually",
    )?;
    Ok(Preflight {
        checks,
        path_kind,
        node_id,
        db_info,
        config,
        target_listeners,
        service,
        source_version: record.version.clone(),
        target_version: string(&pkg.manifest, "version")?.to_owned(),
        declaration: pkg.manifest["upgrade"].clone(),
        backup_dir,
        old_program,
    })
}

fn check_ports(
    source: &config::Listeners,
    target: &config::Listeners,
    checks: &mut Vec<Value>,
    held: bool,
) -> Result<()> {
    ports::check(source, target, held)?;
    let (status, detail) = if held {
        (
            "deferred",
            "deferred until the active managed service is stopped and the instance lock is released",
        )
    } else {
        ("ok", "")
    };
    for name in ["node-port-free", "gateway-port-free"] {
        checks.push(json!({"name": name, "status": status, "detail": detail}));
    }
    Ok(())
}

pub(super) fn recheck(ctx: &Context, p: &Preflight, pkg: &Package, ledger: &Value) -> Result<()> {
    let current = Context::resolve(&ctx.options, true)?;
    if current.record != ctx.record
        || current.home != ctx.home
        || current.program_dir != ctx.program_dir
    {
        return Err(rejected(
            "the installation record changed while taking the instance lease",
        ));
    }
    let (db, id, database_bytes) = source_database(ctx, &mut Vec::new(), false)?;
    let current_config = parse_config(&ctx.config_path)?;
    current_config.check_services(&ctx.home)?;
    if db["user_version"] != p.db_info["user_version"]
        || id != p.node_id
        || current_config != p.config
    {
        return Err(rejected(
            "source identity, schema or configuration changed while taking the instance lease",
        ));
    }
    space::check(
        ctx,
        pkg,
        &stage::paths(ctx, string(ledger, "opid")?),
        &p.backup_dir,
        database_bytes,
        outstanding(Some(ledger)),
        &mut Vec::new(),
    )
}

pub(super) fn recheck_cutover(
    ctx: &Context,
    p: &Preflight,
    pkg: &Package,
    ledger: &Value,
) -> Result<()> {
    let staged = stage::paths(ctx, string(ledger, "opid")?);
    backup::check_companions(&ctx.db_path, "the live database")?;
    backup::check_companions(&staged.db, "staged database")?;
    let target = if stage::wants_migration(p) {
        &staged.db
    } else {
        &ctx.db_path
    };
    if !plain_file(target) {
        return Err(rejected("the cutover database is missing or unsafe"));
    }
    space::check(
        ctx,
        pkg,
        &staged,
        &p.backup_dir,
        fs::symlink_metadata(target)?.len(),
        space::Outstanding {
            backup: false,
            prepare: false,
        },
        &mut Vec::new(),
    )
}

mod space;

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;

    #[test]
    fn declared_listener_transform_uses_daemon_port_rules_and_redacts_errors() {
        for (key, value) in [
            ("daemon.port", json!(0)),
            ("daemon.port", json!(-1)),
            ("daemon.port", json!(65536)),
            ("daemon.port", json!("private-port-fixture")),
            ("daemon.gateway", json!("127.0.0.1:0")),
            ("daemon.gateway", json!("[::1]:0")),
            ("daemon.gateway", json!("[::ffff:127.0.0.1]:5080")),
            ("daemon.gateway", json!("private-gateway-fixture:5080")),
            ("daemon.gateway", json!(123)),
            ("daemon.tcp_pool", json!([0, 65535])),
            ("daemon.tcp_pool", json!([2, 1])),
            ("daemon.tcp_pool", json!([1, 65536])),
            ("daemon.tcp_pool", json!([1, "private-port-fixture"])),
        ] {
            let declaration = json!({"transform": {"set": {(key): value}}});
            let error =
                validate_transform(&declaration, &config::Listeners::default()).unwrap_err();
            assert_eq!(error.code, 2);
            assert!(error.message.contains(key));
            assert!(error.message.contains("non-zero"));
            assert!(error.message.contains("between 1 and 65535"));
            assert!(!error.message.contains("private-"));
            assert!(!error.message.contains("127.0.0.1:0"));
            assert!(!error.message.contains("[::1]:0"));
        }
        assert!(
            validate_transform(
                &json!({"transform": {"set": {
                    "daemon.port": 65535,
                    "daemon.gateway": "[::1]:1",
                    "daemon.tcp_pool": [1, 65535],
                }}}),
                &config::Listeners::default()
            )
            .is_ok()
        );
    }

    #[test]
    fn managed_service_defers_only_the_probe_for_validated_ports() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gateway = listener.local_addr().unwrap();
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.toml");
        fs::write(
            &path,
            format!(
                "[daemon]\nport = {}\nlisten = ['127.0.0.1']\ngateway = '127.0.0.2:{}'\n",
                gateway.port(),
                gateway.port()
            ),
        )
        .unwrap();
        let config = parse_config(&path).unwrap();
        let plan = &config.listeners;
        let mut checks = Vec::new();
        check_ports(plan, plan, &mut checks, true).unwrap();
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0]["name"], "node-port-free");
        assert_eq!(checks[1]["name"], "gateway-port-free");
        assert!(checks.iter().all(|check| check["status"] == "deferred"));
        let error = ports::check(plan, plan, false).unwrap_err();
        assert_eq!(error.code, 2);
        assert!(error.message.contains("node-port-free"));
        assert!(error.message.contains("daemon.port"));
    }

    #[test]
    fn listener_projection_preserves_omitted_settings_and_matches_the_staged_edit() {
        for text in [
            "[daemon]\nport = 5023\nlisten = ['127.0.0.1']\n",
            "daemon = { gateway = '[::1]:5090', listen = ['::1'] }\n",
        ] {
            let source = config::parse_text(text).unwrap().listeners;
            for set in [
                json!({"daemon.listen": []}),
                json!({"daemon.name": "Local node"}),
                json!({"daemon.mode": "startup"}),
                json!({"daemon.gateway": "127.0.0.2:5024", "daemon.port": 5024}),
                json!({"daemon.listen": ["::1", "127.0.0.1"], "daemon.port": 65535}),
            ] {
                let declaration = json!({"transform": {"set": set}});
                let projected = validate_transform(&declaration, &source).unwrap();
                let staged = stage::edit_config(text, &set).unwrap();
                assert_eq!(projected, config::parse_text(&staged).unwrap().listeners);
            }
        }
    }

    #[test]
    fn invalid_listener_lists_are_rejected_without_disclosing_the_input() {
        let source = config::Listeners::default();
        for value in [
            json!("private-address"),
            json!(["private-address"]),
            json!([{}]),
            json!(["::1", "0:0:0:0:0:0:0:1"]),
        ] {
            let declaration = json!({"transform": {"set": {"daemon.listen": value}}});
            let error = validate_transform(&declaration, &source).unwrap_err();
            assert_eq!(error.code, 2);
            assert!(error.message.contains("daemon.listen"));
            assert!(!error.message.contains("private-address"));
            assert!(!error.message.contains("::1"));
        }
    }
}
