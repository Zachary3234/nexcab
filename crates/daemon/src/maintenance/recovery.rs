//! Only a recorded, independently verifiable result permits the next mutation.
use super::*;

fn terminal(ctx: &Context, ledger: Option<&Value>, report: &mut Value) -> Result<Option<u8>> {
    let Some(ledger) = ledger else {
        report["message"] = json!("no upgrade operation is recorded; nothing to recover");
        return Ok(Some(0));
    };
    let id = string(ledger, "opid")?;
    report["opid"] = json!(id);
    let (code, message) = match string(ledger, "phase")? {
        "in-progress" => return Ok(None),
        "completed" => (
            0,
            format!("operation {id} is completed; re-entry is a read-only no-op"),
        ),
        "needs-manual" => (
            4,
            format!(
                "operation {id} needs manual recovery; {} and the scene is preserved:\n{}",
                service::stop_note(ctx),
                failure_note(ledger)
            ),
        ),
        phase => (
            4,
            format!(
                "operation {id} is not resumable ({phase}); treating the scene as manual; {}",
                service::stop_note(ctx)
            ),
        ),
    };
    report["message"] = json!(message);
    Ok(Some(code))
}

pub(super) fn recover(opts: &Options, report: &mut Value) -> Result<u8> {
    let initial = Context::resolve(opts, false)?;
    if let Some(code) = terminal(&initial, load(&initial)?.as_ref(), report)? {
        return Ok(code);
    }
    let _lease = service::acquire_prefix(&initial)?;
    let ctx = Context::resolve(opts, false)?;
    let saved = load(&ctx)?;
    if let Some(code) = terminal(&ctx, saved.as_ref(), report)? {
        return Ok(code);
    }
    let mut ledger = saved.ok_or_else(|| manual("missing upgrade ledger"))?;
    let id = string(&ledger, "opid")?.to_owned();
    match resume(&ctx, &mut ledger) {
        Ok(detail) => {
            report["message"] = json!(format!("operation {id} {detail}"));
            Ok(0)
        }
        Err(e) => {
            if let Ok(Some(mut disk)) = load(&ctx)
                && disk["opid"] == id
                && disk["phase"] == "in-progress"
            {
                mark_manual(&ctx, &mut disk, "recover", &e.message).map_err(|save| {
                    manual(format!("{e}; failed to record manual recovery: {save}"))
                })?;
            }
            Err(manual(e.message))
        }
    }
}

fn resume(ctx: &Context, ledger: &mut Value) -> Result<&'static str> {
    let switched = ledger.get("commit_point_at").is_some()
        || STEPS[5..]
            .iter()
            .any(|name| ledger["steps"].get(*name).is_some())
        || ledger.get("switch_progress").is_some_and(|v| v != 0)
        || ["old_program", "pre_db", "pre_config"].iter().any(|name| {
            ledger["artifacts"][*name]
                .as_str()
                .is_some_and(|s| exists(Path::new(s)))
        });
    if switched {
        if step_done(ledger, "verified") {
            confirm(ctx,ledger).map_err(|e|manual(format!("the verified ledger cannot be completed from read-only on-disk evidence: {e}; no file or service is touched; treat the scene as manual")))?;
            complete(ctx, ledger)?;
            return Ok(
                "was confirmed read-only; completed was recorded without touching files or service",
            );
        }
        let note = service::stop_for_manual(ctx, ledger);
        let reason = format!(
            "the operation was interrupted during or after the switch and before a verified result was recorded; no automatic completion, verification, rollback or cleanup is performed; {note}; the new database and backup are preserved for manual recovery"
        );
        mark_manual(ctx, ledger, "switched", &reason)?;
        return Err(manual(reason));
    }
    pre_switch(ctx, ledger)?;
    Ok("resumed through the pre-switch steps and completed")
}

fn confirm(ctx: &Context, ledger: &Value) -> Result<()> {
    if ctx.record.as_ref().is_none_or(|r| {
        r.version != ledger["target"]["version"] || r.home != ctx.home || r.prefix != ctx.prefix
    }) {
        return Err(manual(
            "the installed program record does not match the operation target",
        ));
    }
    if exists(&ctx.data_dir.join(GUARD))
        || !STEPS[..7].iter().all(|s| step_done(ledger, s))
        || !matches_commit(ctx, ledger)
    {
        return Err(manual("the committed target does not match the operation"));
    }
    if !plain_file(&ctx.identity_key_path)
        || !plain_file(&ctx.config_path)
        || !plain_file(&ctx.db_path)
    {
        return Err(manual(
            "the installed identity, config or database is missing or unsafe",
        ));
    }
    parse_config(&ctx.config_path)?;
    backup::check_companions(&ctx.db_path, "installed database")?;
    let schema = ledger["target"]["schema_to"]
        .as_i64()
        .ok_or_else(|| manual("missing target schema"))?;
    backup::verify_database(
        &ctx.db_path,
        schema,
        string(&ledger["source"], "node_id")?,
        "installed database",
    )?;
    if ledger["post_verified_db_sha256"] != file_sha(&ctx.db_path)? {
        return Err(manual(
            "the live database no longer matches the recorded post-verification baseline",
        ));
    }
    if service::probe_lock(&ctx.lock_path)?
        && !(ledger["service_policy"] == true
            && ledger["service"]["active"] == "active"
            && service::holder_matches(ctx, &service::inspect(ctx)?))
    {
        return Err(manual(
            "the home instance lock is held by a process that cannot be attributed to the verified managed service",
        ));
    }
    Ok(())
}

fn check_sequence(ledger: &Value, migration: bool) -> Result<()> {
    let steps = ledger["steps"]
        .as_object()
        .ok_or_else(|| manual("missing operation steps"))?;
    let inconsistent = || manual("inconsistent step evidence; manual recovery required");
    if !ledger["service"].is_object()
        || !ledger["service_policy"].is_boolean()
        || !ledger["backup_dir"].is_string()
        || !steps.contains_key("preflight")
        || (step_done(ledger, "migrated")
            && ledger["steps"]["migrated"]["outcome"] != if migration { "ok" } else { "skipped" })
    {
        return Err(inconsistent());
    }
    for (name, step) in steps {
        let index = STEPS[..5]
            .iter()
            .position(|s| *s == name)
            .ok_or_else(inconsistent)?;
        if string(step, "intent_at").is_err()
            || !STEPS[..index].iter().all(|prev| step_done(ledger, prev))
            || ((step.get("result_at").is_some() || step.get("outcome").is_some())
                && !step_done(ledger, name))
        {
            return Err(inconsistent());
        }
    }
    if !step_done(ledger, "backed-up")
        && (steps.contains_key("backed-up")
            || [
                "backup_manifest_sha256",
                "pre_cutover_db_sha256",
                "pre_cutover_db_digest",
            ]
            .iter()
            .any(|k| ledger.get(*k).is_some()))
    {
        return Err(manual(
            "the backup step was interrupted; no automatic rebuild or resampling; manual recovery required",
        ));
    }
    Ok(())
}

fn pre_switch(ctx: &Context, ledger: &mut Value) -> Result<()> {
    let archive = Path::new(string(&ledger["target"], "archive_path")?);
    if !archive.is_absolute() || !plain_file(archive) {
        return Err(manual(
            "the recorded target archive is unavailable; the operation cannot be resumed safely",
        ));
    }
    let target = operation::Target::read(archive, string(&ledger["target"], "archive_sha256")?)?;
    let pkg = &target.pkg;
    if pkg.manifest["version"] != ledger["target"]["version"] {
        return Err(manual(
            "the target package version does not match the recorded operation",
        ));
    }
    let migration = !pkg.manifest["upgrade"]["migration"].is_null();
    if migration && !step_done(ledger, "migrated") {
        return Err(manual(
            "the target package declares a migration but the migrated result is not recorded in the operation ledger; recovery refuses before touching staging and does not re-run the config transform or migration driver; all staging, original files, backup and ledger evidence are preserved for manual recovery",
        ));
    }
    check_sequence(ledger, migration)?;
    let mut p = preflight::check(ctx, pkg, string(ledger, "opid")?, Some(ledger))?;
    if ledger["source"]["version"] != p.source_version
        || ledger["source"]["node_id"] != p.node_id
        || ledger["source"]["db_user_version"] != p.db_info["user_version"]
        || ledger["backup_dir"] != json!(p.backup_dir)
        || &ledger["target"]["schema_to"]
            != p.declaration["schema"]
                .get("to")
                .unwrap_or(&p.db_info["user_version"])
        || p.service["active"] == "active"
    {
        return Err(manual(
            "source, target or stopped state cannot be confirmed; manual recovery required",
        ));
    }
    p.service = ledger["service"].clone();
    if !step_done(ledger, "preflight") {
        step_result(ctx, ledger, "preflight", "ok", "preflight rechecked")?;
    }
    let instance = service::acquire_instance(ctx)?;
    preflight::recheck(ctx, &p)?;
    if !step_done(ledger, "stopped") {
        step_result(ctx, ledger, "stopped", "ok", "instance verified stopped")?;
    }
    if step_done(ledger, "backed-up") {
        backup::verify(ctx, ledger).map_err(|e| {
            manual(format!(
                "backup failed verification: {e}; no automatic rebuild or resampling"
            ))
        })?;
    } else {
        operation::take_backup(ctx, ledger, &p)?;
    }
    if !step_done(ledger, "prepared") {
        if ledger["steps"].get("prepared").is_some() {
            if !ledger["target"]["program_files"].is_object() {
                return Err(manual(
                    "incomplete prepared staging evidence; manual recovery required",
                ));
            }
            switch::verify_inputs(ctx, ledger, &p, pkg, true)?;
            step_result(ctx, ledger, "prepared", "ok", "existing staging verified")?;
        } else if ledger["target"].get("program_files").is_some()
            || ["program_stage", "db_stage", "config_stage"]
                .iter()
                .any(|k| ledger["artifacts"].get(*k).is_some())
        {
            return Err(manual(
                "staging exists without prepared intent; manual recovery required",
            ));
        } else {
            operation::prepare(ctx, ledger, pkg, &p)?;
        }
    }
    if !step_done(ledger, "migrated") {
        step_result(
            ctx,
            ledger,
            "migrated",
            "skipped",
            "same-format replacement declares no migration",
        )?;
    }
    operation::finish(ctx, ledger, pkg, &p, instance)
}
