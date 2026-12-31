//! The prefix lease spans verification. The live instance lease ends only after cutover.
use super::*;

pub(super) struct Target {
    pub pkg: Package,
    _temp: tempfile::TempDir,
}

impl Target {
    pub fn read(source: &Path, expected: &str) -> Result<Self> {
        if !plain_file(source) || !is_digest(expected) {
            return Err(rejected(format!(
                "archive not found or unsafe: {}",
                source.display()
            )));
        }
        let temp = tempfile::Builder::new()
            .prefix("nexcab-upgrade-")
            .tempdir()?;
        let private = temp.path().join("input");
        create_private(&private)?;
        let copy = private.join(if cfg!(windows) {
            "archive.zip"
        } else {
            "archive.tar.gz"
        });
        let mut input = fs::File::open(source)?;
        let mut output = new_file(&copy, 0o600)?;
        io::copy(&mut input, &mut output)?;
        output.sync_all()?;
        drop(output);
        drop(input);
        #[cfg(all(test, target_os = "linux"))]
        fixture::point("archive-copied");
        let pkg = archive::extract(&copy, expected, &private.join("package"))
            .map_err(|e| rejected(e.message))?;
        Ok(Self { pkg, _temp: temp })
    }
}

fn prior_operation(ctx: &Context) -> Result<Option<Value>> {
    let Some(ledger)=load(ctx).map_err(|_|blocked("the existing upgrade ledger cannot be parsed; refusing a new operation and leaving its bytes untouched"))? else{return Ok(None)};
    match string(&ledger, "phase")? {
        "completed" => Ok(Some(ledger)),
        "in-progress" => Err(blocked(
            "an unfinished operation is recorded; run --status/--recover before starting a new operation; the existing ledger is left untouched",
        )),
        phase => Err(manual(format!(
            "an earlier operation is {phase}; resolve it manually with --status/--recover before starting a new operation; the existing ledger is left untouched"
        ))),
    }
}

pub(super) fn start_ledger(
    ctx: &Context,
    p: &Preflight,
    id: &str,
    archive: &Path,
    digest: &str,
) -> Value {
    let schema = p.declaration["schema"]
        .get("to")
        .unwrap_or(&p.db_info["user_version"]);
    json!({
        "opid":id, "tool":TOOL, "phase":"in-progress","created_at":now(),"updated_at":now(),
        "prefix":ctx.prefix,"home":ctx.home,
        "source":{"version":p.source_version,"db_user_version":p.db_info["user_version"],"node_id":p.node_id},
        "target":{"version":p.target_version,"archive_sha256":digest,"archive_path":archive,"schema_to":schema},
        "service":p.service,"service_policy":ctx.options.service!=Some(false),"backup_dir":p.backup_dir,
        "artifacts":{},"steps":{},"failure":null
    })
}

pub(super) fn upgrade(opts: &Options, report: &mut Value) -> Result<u8> {
    let source = absolute(
        opts.archive
            .as_deref()
            .ok_or_else(|| error(1, "--archive is required"))?,
    )?;
    let digest = opts
        .expected
        .as_deref()
        .ok_or_else(|| error(1, "--expected-sha256 is required"))?;
    let initial = Context::resolve(opts, true)?;
    let target = Target::read(&source, digest)?;
    let pkg = &target.pkg;
    report["package"] = json!({"version":pkg.manifest["version"],"platform":pkg.manifest["platform"],"arch":pkg.manifest["arch"],"archive_sha256":digest});
    // Refuse an unknown installation channel before creating even the state directory.
    preflight::installation(&initial)?;
    let _lease = (!opts.dry_run)
        .then(|| service::acquire_prefix(&initial))
        .transpose()?;
    let ctx = Context::resolve(opts, true)?;
    let previous = prior_operation(&ctx)?;
    let id = opid();
    let p = preflight::check(&ctx, pkg, &id, None).map_err(|e| rejected(e.message))?;
    report["path_kind"] = json!(p.path_kind);
    report["source_version"] = json!(p.source_version);
    report["target_version"] = json!(p.target_version);
    report["checks"] = json!(p.checks);
    report["steps"] = json!({});
    if opts.dry_run {
        report["backup_dir_default"] = json!(p.backup_dir);
        report["message"] = json!("dry run: all preflight checks passed; nothing was changed");
        return Ok(0);
    }

    let mut ledger = start_ledger(&ctx, &p, &id, &source, digest);
    #[cfg(windows)]
    p.prepare_verification(&ledger)?;
    if let Some(previous) = previous {
        rotate(&ctx, &previous)?;
    }
    step_intent(&ctx, &mut ledger, "preflight")?;
    let result = perform(&ctx, &mut ledger, pkg, &p, report);
    if let Err(mut problem) = result {
        // Only record failure for our own still-running operation. A failed
        // write must never promote an in-memory result to durable evidence.
        if ledger["steps"].get("switched").is_some() {
            problem.code = 4;
        }
        if let Ok(Some(mut saved)) = load(&ctx)
            && saved["opid"] == id
            && saved["phase"] == "in-progress"
        {
            if problem.code == 4 {
                let step = STEPS
                    .iter()
                    .rev()
                    .find(|name| saved["steps"].get(**name).is_some())
                    .copied()
                    .unwrap_or("preflight");
                let _ = mark_manual(&ctx, &mut saved, step, &problem.message);
            } else {
                saved["phase"] = json!("failed");
                saved["failure"] = json!({"at":now(),"reason":problem.message,"manual_path":null});
                let _ = save(&ctx, &mut saved);
            }
        }
        return Err(problem);
    }
    report["message"] = json!(format!(
        "upgraded {} -> {} ({}). Backup kept at {}",
        p.source_version,
        p.target_version,
        p.path_kind,
        p.backup_dir.display()
    ));
    report["steps"] = ledger["steps"].take();
    Ok(0)
}

fn perform(
    ctx: &Context,
    ledger: &mut Value,
    pkg: &Package,
    p: &Preflight,
    report: &mut Value,
) -> Result<()> {
    step_result(
        ctx,
        ledger,
        "preflight",
        "ok",
        &format!("path {}; node {}...", p.path_kind, &p.node_id[..12]),
    )?;
    step_intent(ctx, ledger, "stopped")?;
    let active = service::managed(&p.service) && p.service["active"] == "active";
    if active {
        service::stop(ctx).map_err(|e| {
            blocked(format!(
                "the active service could not be confirmed stopped ({e}); stop it manually"
            ))
        })?;
        if service::probe_lock(&ctx.lock_path)? {
            return Err(blocked(
                "the service did not release the instance lock after stop",
            ));
        }
        ports::check(&p.config.listeners, &p.target_listeners, false).map_err(|e| {
            rejected(format!(
                "preflight rejected after stop: {e}; no installation file was changed"
            ))
        })?;
    }
    let instance = service::acquire_instance(ctx)?;
    preflight::recheck(ctx, p, pkg, ledger)?;
    step_result(
        ctx,
        ledger,
        "stopped",
        "ok",
        if active {
            "service stopped; it was active before"
        } else {
            "no running instance; nothing to stop"
        },
    )?;
    report["service"] = p.service.clone();
    take_backup(ctx, ledger, p)?;
    report["backup_dir"] = json!(p.backup_dir);
    prepare(ctx, ledger, pkg, p)?;
    step_intent(ctx, ledger, "migrated")?;
    stage::migrate(ctx, ledger, pkg, p)?;
    finish(ctx, ledger, pkg, p, instance)
}

pub(super) fn take_backup(ctx: &Context, ledger: &mut Value, p: &Preflight) -> Result<()> {
    step_intent(ctx, ledger, "backed-up")?;
    let detail = backup::take(ctx, ledger, p)?;
    step_result(ctx, ledger, "backed-up", "ok", &detail)
}

pub(super) fn prepare(
    ctx: &Context,
    ledger: &mut Value,
    pkg: &Package,
    p: &Preflight,
) -> Result<()> {
    step_intent(ctx, ledger, "prepared")?;
    stage::prepare(ctx, ledger, pkg, p)?;
    #[cfg(all(test, target_os = "linux"))]
    fixture::point("prepared-evidence");
    step_result(
        ctx,
        ledger,
        "prepared",
        "ok",
        "program, database and config staged",
    )
}

pub(super) fn finish(
    ctx: &Context,
    ledger: &mut Value,
    pkg: &Package,
    p: &Preflight,
    instance: fs::File,
) -> Result<()> {
    // A resumed operation may run under a different console than its creator.
    #[cfg(windows)]
    p.prepare_verification(ledger)?;
    preflight::recheck_cutover(ctx, p, pkg, ledger)
        .map_err(|error| manual(format!("pre-cutover storage recheck failed: {error}")))?;
    step_intent(ctx, ledger, "switched")?;
    switch::cutover(ctx, ledger, p, pkg)?;
    drop(instance);
    if !service::wait_released(&ctx.lock_path) {
        return Err(manual(
            "the home instance lock did not release after the cutover; refusing to start the verification daemon",
        ));
    }
    step_intent(ctx, ledger, "verified")?;
    service::verify(ctx, ledger, p)?;
    complete(ctx, ledger)
}
