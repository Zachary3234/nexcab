use super::backup::{self, BACKUP_CONFIG, BACKUP_DB};
use super::stage::{self, PROGRAM_FILES, RECORD, WRAPPER};
use super::*;

pub(super) fn verify_inputs(
    ctx: &Context,
    ledger: &mut Value,
    p: &Preflight,
    pkg: &Package,
    prepared: bool,
) -> Result<()> {
    check_inputs(ctx, ledger, p, pkg, prepared).map_err(|problem| {
        refuse(
            ctx,
            ledger,
            if prepared { "prepared" } else { "switched" },
            problem,
        )
    })
}

fn check_inputs(
    ctx: &Context,
    ledger: &Value,
    p: &Preflight,
    pkg: &Package,
    prepared: bool,
) -> Result<()> {
    if pkg.manifest["version"] != string(&ledger["target"], "version")? {
        return Err(manual(
            "the target package version does not match the operation ledger",
        ));
    }
    let paths = stage::paths(ctx, string(ledger, "opid")?);
    let artifacts = &ledger["artifacts"];
    let config_path_matches = if stage::wants_transform(p) {
        artifacts["config_stage"] == json!(paths.config)
    } else {
        artifacts.get("config_stage").is_none()
    };
    if artifacts["program_stage"] != json!(paths.program)
        || artifacts["db_stage"] != json!(paths.db)
        || !config_path_matches
    {
        return Err(manual("staging paths do not belong to this operation"));
    }
    if !prepared {
        backup::check_source(&ctx.db_path, ledger, "the live database")?;
    }
    check_program(ctx, ledger, p, pkg, &paths.program)?;
    let target = if stage::wants_transform(p) {
        check_config(ctx, artifacts, &paths.config)?
    } else {
        stage::validate_config(&ctx.config_path)?
    };
    target.check_services(&ctx.home)?;
    if target.listeners != p.target_listeners {
        return Err(manual(
            "the verified listener plan differs from the upgrade declaration",
        ));
    }
    check_database(ledger, p, &paths.db, prepared)?;
    if !prepared {
        ports::check(&p.config.listeners, &target.listeners, false)?;
    }
    Ok(())
}

fn check_program(
    ctx: &Context,
    ledger: &Value,
    p: &Preflight,
    pkg: &Package,
    program: &Path,
) -> Result<()> {
    if !plain_dir(program) {
        return Err(manual("the staged program directory is missing or unsafe"));
    }
    let hashes = file_map(program)?;
    let wrapper = stage::wants_wrapper(p);
    let expected_count = PROGRAM_FILES.len() + 1 + usize::from(wrapper);
    if hashes != ledger["target"]["program_files"]
        || hashes.as_object().map(|files| files.len()) != Some(expected_count)
    {
        return Err(manual(
            "the staged program files do not match the recorded staged program digest map",
        ));
    }
    if wrapper {
        checked_mode(
            &program.join(WRAPPER),
            "0600",
            "the verified Windows service wrapper",
        )?;
    }
    for &(installed, packaged) in PROGRAM_FILES {
        let (sha, mode) = if packaged == "manifest.json" {
            let manifest = pkg.dir.join(packaged);
            if !plain_file(&manifest) {
                return Err(manual(
                    "the target package manifest.json is missing or unsafe",
                ));
            }
            (file_sha(&manifest)?, private_mode(&manifest)?)
        } else {
            let entry = stage::package_file(pkg, packaged).ok_or_else(|| {
                manual(format!("the target package manifest is missing {packaged}"))
            })?;
            let mode = if stage::is_executable(installed) {
                "0755"
            } else {
                string(entry, "mode")?
            };
            (string(entry, "sha256")?.to_owned(), mode.to_owned())
        };
        let expected = if cfg!(windows) { "0600" } else { &mode };
        checked_mode(
            &program.join(installed),
            expected,
            &format!("staged program file {installed}"),
        )?;
        if hashes[installed] != sha {
            return Err(manual(format!(
                "staged program file {installed} digest does not match the target package"
            )));
        }
    }

    let record = program.join(RECORD);
    checked_mode(
        &record,
        if cfg!(windows) { "0600" } else { "0644" },
        "the staged program install record",
    )?;
    let record = parse_record(&record)?;
    if record.version != p.target_version
        || ledger["target"]["version"] != record.version
        || record.prefix != ctx.prefix
        || record.home != ctx.home
    {
        return Err(manual(
            "the staged program install record version or roots do not match the operation",
        ));
    }
    Ok(())
}

fn checked_mode(path: &Path, expected: &str, label: &str) -> Result<()> {
    if !plain_file(path) {
        return Err(manual(format!("{label} is missing or unsafe")));
    }
    let mode = private_mode(path)?;
    if mode != expected {
        return Err(manual(format!(
            "{label} mode {mode} does not match expected {expected}"
        )));
    }
    Ok(())
}

fn check_config(ctx: &Context, artifacts: &Value, staged: &Path) -> Result<Config> {
    if !plain_file(&ctx.config_path) {
        return Err(manual(
            "the live config is missing or unsafe before the switch",
        ));
    }
    if file_sha(&ctx.config_path)? != string(artifacts, "config_origin_sha256")? {
        return Err(manual(
            "the live config changed after the staged config was prepared",
        ));
    }
    let mode = string(artifacts, "config_mode")?;
    if private_mode(&ctx.config_path)? != mode {
        return Err(manual(
            "the live config mode changed after the staged config was prepared",
        ));
    }
    checked_mode(staged, mode, "the staged config file")?;
    if file_sha(staged)? != string(artifacts, "config_stage_sha256")? {
        return Err(manual(
            "the staged config digest does not match the recorded staged config digest",
        ));
    }
    stage::validate_config(staged)
}

fn check_database(ledger: &Value, p: &Preflight, db: &Path, prepared: bool) -> Result<()> {
    if !plain_file(db) {
        return Err(manual("the staged database copy is missing or unsafe"));
    }
    backup::check_companions(db, "staged database")?;
    if private_mode(db)? != "0600" {
        return Err(manual("staged database permissions changed"));
    }
    if prepared || !stage::wants_migration(p) {
        if db_digest(db)?["sha256"] != string(ledger, "pre_cutover_db_digest")? {
            return Err(manual(
                "the staged database content digest does not match the recorded source baseline",
            ));
        }
        let source = &ledger["source"];
        let schema = source["db_user_version"]
            .as_i64()
            .ok_or_else(|| manual("the ledger has no recorded source database schema"))?;
        backup::verify_database(
            db,
            schema,
            string(source, "node_id")?,
            "the staged database",
        )?;
    } else {
        if file_sha(db)? != string(ledger, "post_migration_db_sha256")? {
            return Err(manual(
                "the staged database file digest does not match the recorded migrated target digest",
            ));
        }
        let digest = stage::validate_migrated(ledger, p, db).map_err(|problem| {
            manual(format!(
                "the staged migrated database failed validation: {problem}"
            ))
        })?;
        if digest != string(ledger, "post_migration_db_digest")? {
            return Err(manual(
                "the staged database content digest does not match the recorded migrated target digest",
            ));
        }
    }
    Ok(())
}

pub(super) fn cutover(
    ctx: &Context,
    ledger: &mut Value,
    p: &Preflight,
    pkg: &Package,
) -> Result<()> {
    let opid = string(ledger, "opid")?;
    let staged = stage::paths(ctx, opid);
    let pre_db = ctx
        .data_dir
        .join(format!(".nexcab-upgrade-{opid}.pre.sqlite"));
    let pre_config = ctx.home.join(format!(".nexcab-upgrade-{opid}.pre.toml"));
    let migration = stage::wants_migration(p);
    let transform = stage::wants_transform(p);
    let backup = check_previous(ctx, ledger, &p.old_program, &pre_db, &pre_config)
        .map_err(|error| refuse(ctx, ledger, "switched", error))?;
    verify_inputs(ctx, ledger, p, pkg, false)?;
    let config_sha = if transform {
        string(&ledger["artifacts"], "config_stage_sha256")?
    } else {
        backup["files"]
            .as_array()
            .and_then(|files| files.iter().find(|entry| entry["path"] == BACKUP_CONFIG))
            .and_then(|entry| entry["sha256"].as_str())
            .ok_or_else(|| manual("the backup has no recorded source config digest"))?
    }
    .to_owned();

    ledger["artifacts"]["old_program"] = json!(p.old_program);
    ledger["artifacts"]["pre_db"] = json!(migration.then_some(&pre_db));
    ledger["artifacts"]["pre_config"] = json!(transform.then_some(&pre_config));
    #[cfg(windows)]
    for path in [&ctx.program_dir, &ctx.home, &ctx.data_dir, &staged.program] {
        service::check_ancestors(path).map_err(|error| refuse(ctx, ledger, "switched", error))?;
    }
    guard(ctx, true).map_err(|error| {
        refuse(
            ctx,
            ledger,
            "switched",
            manual(format!(
                "cannot record the persistent upgrade guard: {error}"
            )),
        )
    })?;
    ledger["switch_progress"] = json!(0);
    save(ctx, ledger)?;

    move_file(
        ctx,
        ledger,
        &ctx.program_dir,
        &p.old_program,
        1,
        "move the installed program aside",
    )?;
    move_file(
        ctx,
        ledger,
        &staged.program,
        &ctx.program_dir,
        2,
        "move the staged program into place",
    )?;
    if migration {
        move_file(
            ctx,
            ledger,
            &ctx.db_path,
            &pre_db,
            3,
            "move the live database aside",
        )?;
        move_file(
            ctx,
            ledger,
            &staged.db,
            &ctx.db_path,
            4,
            "move the staged migrated database into place",
        )?;
    }
    if transform {
        move_file(
            ctx,
            ledger,
            &ctx.config_path,
            &pre_config,
            5,
            "move the live config aside",
        )?;
        move_file(
            ctx,
            ledger,
            &staged.config,
            &ctx.config_path,
            6,
            "move the staged config into place",
        )?;
    }

    verify_published(ctx, ledger, migration, &config_sha)
        .map_err(|error| refuse(ctx, ledger, "switched", error))?;
    let commit = now();
    ledger["commit_point_at"] = json!(commit);
    ledger["committed"] = json!({
        "config_sha256": config_sha,
        "identity_files": file_map(&ctx.home.join("identity"))?,
    });
    step_result(
        ctx,
        ledger,
        "switched",
        "ok",
        &format!("commit point {commit}"),
    )?;
    guard(ctx, false)?;
    #[cfg(all(test, target_os = "linux"))]
    fixture::point("guard-removed");
    Ok(())
}

fn check_previous(
    ctx: &Context,
    ledger: &Value,
    old_program: &Path,
    pre_db: &Path,
    pre_config: &Path,
) -> Result<Value> {
    if !ledger["commit_point_at"].is_null()
        || ledger["switch_progress"]
            .as_u64()
            .is_some_and(|progress| progress > 0)
    {
        return Err(manual(
            "a switch was already started or committed; partial or repeated switches are not resumed",
        ));
    }
    for (label, path) in [
        ("old program", old_program),
        ("pre-cutover database", pre_db),
        ("pre-cutover config", pre_config),
    ] {
        if exists(path) {
            return Err(manual(format!(
                "a pre-existing {label} path exists ({}); the cutover scene is not resumed",
                path.display()
            )));
        }
    }
    if !plain_dir(&ctx.program_dir) {
        return Err(manual(
            "the installed program directory is missing or unsafe before the switch",
        ));
    }
    let backup = backup::verify(ctx, ledger)?;
    let files = backup["files"]
        .as_array()
        .ok_or_else(|| manual("the backup has no recorded file list"))?;
    for entry in files {
        let name = string(entry, "path")?;
        if name == BACKUP_DB {
            continue;
        }
        let (root, relative) = if let Some(relative) = name.strip_prefix("program/") {
            (&ctx.program_dir, relative)
        } else {
            let relative = name
                .strip_prefix("home/")
                .ok_or_else(|| manual("the backup lists an unexpected source file"))?;
            (&ctx.home, relative)
        };
        let live = root.join(relative);
        if !plain_file(&live)
            || canonical(&live)? != root.join(relative)
            || private_mode(&live)? != string(entry, "mode")?
            || file_sha(&live)? != string(entry, "sha256")?
        {
            return Err(manual(format!("source file changed since backup: {name}")));
        }
    }
    Ok(backup)
}

fn move_file(
    ctx: &Context,
    ledger: &mut Value,
    source: &Path,
    destination: &Path,
    progress: u8,
    description: &str,
) -> Result<()> {
    publish(source, destination, false).map_err(|error| {
        refuse(
            ctx,
            ledger,
            "switched",
            manual(format!("cannot {description}: {error}")),
        )
    })?;
    // Checkpoints provide evidence for manual handling after interruption.
    #[cfg(all(test, target_os = "linux"))]
    if progress == 1 {
        fixture::point("program-moved");
    }
    ledger["switch_progress"] = json!(progress);
    save(ctx, ledger)?;
    #[cfg(all(test, target_os = "linux"))]
    fixture::point(&format!("progress-{progress}"));
    Ok(())
}

fn verify_published(
    ctx: &Context,
    ledger: &Value,
    migration: bool,
    config_sha: &str,
) -> Result<()> {
    let db_digest_key = if migration {
        "post_migration_db_sha256"
    } else {
        "pre_cutover_db_sha256"
    };
    backup::check_companions(&ctx.db_path, "database")?;
    if file_map(&ctx.program_dir)? != ledger["target"]["program_files"]
        || file_sha(&ctx.config_path)? != config_sha
        || file_sha(&ctx.db_path)? != string(ledger, db_digest_key)?
    {
        return Err(manual("published target differs from the verified inputs"));
    }
    Ok(())
}

fn refuse(ctx: &Context, ledger: &mut Value, step: &str, cause: Error) -> Error {
    let label = if step == "prepared" {
        "prepared staging evidence is invalid"
    } else {
        "refusing the switch"
    };
    let detail = format!(
        "{label}: {cause}; the original installation and staged evidence are preserved for manual recovery"
    );
    match mark_manual(ctx, ledger, step, &detail) {
        Ok(()) => manual(detail),
        Err(error) => manual(format!(
            "{detail}; cannot save manual-recovery evidence: {error}"
        )),
    }
}
