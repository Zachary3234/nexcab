//! Persist intent before each mutation and record its result only after verification.
use super::*;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub(super) const STEPS: [&str; 8] = [
    "preflight",
    "stopped",
    "backed-up",
    "prepared",
    "migrated",
    "switched",
    "verified",
    "completed",
];

pub(super) fn now() -> String {
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .expect("UTC timestamp is representable")
}

pub(super) fn opid() -> String {
    use std::hash::{BuildHasher, RandomState};
    let ns = OffsetDateTime::now_utc().unix_timestamp_nanos();
    let salt = RandomState::new().hash_one(ns);
    format!("{ns:x}-{:x}-{salt:x}", std::process::id())
}

pub(super) fn step_done(ledger: &Value, name: &str) -> bool {
    let step = &ledger["steps"][name];
    string(step, "intent_at").is_ok()
        && string(step, "result_at").is_ok()
        && (step["outcome"] == "ok" || (name == "migrated" && step["outcome"] == "skipped"))
}

fn parse(path: &Path, prefix: &Path) -> Result<Value> {
    let ledger = read_json(path)?;
    if ledger["tool"] != TOOL
        || !string(&ledger, "opid")?
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || !["steps", "artifacts", "source", "target"]
            .iter()
            .all(|key| ledger[key].is_object())
        || !ledger["phase"].is_string()
        || !Path::new(string(&ledger, "home")?).is_absolute()
        || Path::new(string(&ledger, "prefix")?) != prefix
        || (ledger["phase"] == "completed" && !STEPS.iter().all(|step| step_done(&ledger, step)))
    {
        return Err(rejected("invalid upgrade ledger"));
    }
    Ok(ledger)
}

pub(super) fn completed(path: &Path, prefix: &Path) -> bool {
    path == state_root(prefix).join(".upgrade-state.json")
        && check_ancestors(path).is_ok()
        && parse(path, prefix).is_ok_and(|s| s["phase"] == "completed")
}

pub(super) fn load(ctx: &Context) -> Result<Option<Value>> {
    if !exists(&ctx.state_file) {
        return Ok(None);
    }
    let invalid = || {
        rejected(
            "the upgrade ledger exists but cannot be parsed; treat the scene as unknown and follow the manual recovery path",
        )
    };
    let ledger = parse(&ctx.state_file, &ctx.prefix).map_err(|_| invalid())?;
    if !ctx.home.as_os_str().is_empty() && Path::new(string(&ledger, "home")?) != ctx.home {
        return Err(invalid());
    }
    Ok(Some(ledger))
}

pub(super) fn save(ctx: &Context, ledger: &mut Value) -> Result<()> {
    ledger["updated_at"] = json!(now());
    #[cfg(all(test, target_os = "linux"))]
    let verifying = ledger["phase"] == "in-progress" && step_done(ledger, "verified");
    #[cfg(all(test, target_os = "linux"))]
    if verifying {
        fixture::fail("verified-before-publish")?;
    }
    atomic_json(&ctx.state_file, ledger, false)?;
    #[cfg(all(test, target_os = "linux"))]
    if verifying {
        fixture::fail("verified-after-publish")?;
    }
    Ok(())
}

pub(super) fn step_intent(ctx: &Context, ledger: &mut Value, name: &str) -> Result<()> {
    ledger["steps"][name] = json!({"intent_at":now()});
    save(ctx, ledger)?;
    #[cfg(all(test, target_os = "linux"))]
    match name {
        "switched" => fixture::point("switch-intent"),
        "migrated" => fixture::point("migration-intent"),
        _ => {}
    }
    Ok(())
}

pub(super) fn step_result(
    ctx: &Context,
    ledger: &mut Value,
    name: &str,
    outcome: &str,
    detail: &str,
) -> Result<()> {
    let step = &mut ledger["steps"][name];
    if step.is_null() {
        *step = json!({"intent_at":now()});
    }
    if !step.is_object() || string(step, "intent_at").is_err() {
        return Err(manual("missing or invalid step intent"));
    }
    step["result_at"] = json!(now());
    step["outcome"] = json!(outcome);
    if !detail.is_empty() {
        step["detail"] = json!(detail.chars().take(500).collect::<String>());
    }
    save(ctx, ledger)?;
    #[cfg(all(test, target_os = "linux"))]
    fixture::point(name);
    Ok(())
}

pub(super) fn complete(ctx: &Context, ledger: &mut Value) -> Result<()> {
    if !STEPS[..7].iter().all(|name| step_done(ledger, name)) {
        return Err(manual("an earlier step has no verified result"));
    }
    step_intent(ctx, ledger, "completed")?;
    ledger["phase"] = json!("completed");
    ledger["completed_at"] = json!(now());
    let detail = format!("opid {}", string(ledger, "opid")?);
    step_result(ctx, ledger, "completed", "ok", &detail)
}

pub(super) fn rotate(ctx: &Context, ledger: &Value) -> Result<()> {
    let history = ctx.state_dir.join("history");
    ensure_private(&history)?;
    let stamp = ledger["updated_at"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>();
    let stem = format!("{}-{stamp}", string(ledger, "opid")?);
    let mut dest = history.join(format!("{stem}.json"));
    let mut n = 0u32;
    while exists(&dest) {
        n += 1;
        dest = history.join(format!("{stem}-{n}.json"));
    }
    copy_file(&ctx.state_file, &dest)?;
    sync_dir(&history)
}

pub(super) fn guard(ctx: &Context, create: bool) -> Result<()> {
    if ctx.data_dir.as_os_str().is_empty() {
        return Err(manual("upgrade guard location is unknown"));
    }
    let path = ctx.data_dir.join(GUARD);
    if create {
        let mut guard = new_file(&path, 0o600)?;
        guard.write_all(b"NexCab upgrade/switch incomplete; do not start the daemon; follow the manual recovery path\n")?;
        guard.sync_all()?;
    } else {
        if !plain_file(&path) {
            return Err(manual("missing or unsafe upgrade guard"));
        }
        fs::remove_file(&path)?;
    }
    sync_dir(&ctx.data_dir)
}

pub(super) fn mark_manual(
    ctx: &Context,
    ledger: &mut Value,
    step: &str,
    reason: &str,
) -> Result<()> {
    ledger["phase"] = json!("needs-manual");
    ledger["failure"] =
        json!({"at":now(),"step":step,"reason":reason,"manual_path":manual_path(ctx,ledger)});
    save(ctx, ledger)
}

fn quote(path: &Path) -> String {
    let value = path.to_string_lossy();
    let replacement = if cfg!(windows) { "''" } else { "'\\''" };
    format!("'{}'", value.replace('\'', replacement))
}

fn manual_path(ctx: &Context, ledger: &Value) -> String {
    let backup = Path::new(ledger["backup_dir"].as_str().unwrap_or("(unknown)"));
    let id = ledger["opid"].as_str().unwrap_or("manual");
    let mut message = format!(
        "1. Do not start any daemon against {} until the scene is understood.\n2. Check {} for a complete backup. Never use an incomplete or unverified backup.\n3. The interrupted operation ledger is at {}.\n",
        ctx.home.display(),
        backup.display(),
        ctx.state_file.display()
    );
    let entry = if cfg!(windows) {
        r"& .\bin\nexcab.exe update"
    } else {
        "./bin/nexcab update"
    };
    let candidate = user_home()
        .into_iter()
        .chain(std::iter::once(std::env::temp_dir()))
        .find_map(|base| {
            (1..=50)
                .map(|n| base.join(format!("nexcab-restore-{id}-{n}")))
                .find(|root| {
                    !exists(root)
                        && canonical(root).is_ok_and(|p| {
                            &p == root
                                && ![&ctx.prefix, &ctx.home, backup]
                                    .iter()
                                    .any(|other| overlap(&p, other))
                        })
                })
        });
    if let Some(root) = candidate {
        message.push_str(&format!("4. From the extracted target package directory, restore to a fresh isolated root without modifying or clearing the current ledger:\n{entry} --restore-backup {} --prefix {} --home {} --restore-prefix {} --restore-home {}\n",
            quote(backup),quote(&ctx.prefix),quote(&ctx.home),quote(&root.join("prefix")),quote(&root.join("home"))));
    } else {
        message.push_str("4. Choose two fresh, separate destinations outside the installation and backup. See nexcab update --help for --restore-backup.\n");
    }
    message.push_str(
        "5. Preserve all artifacts until the installation and backup have been inspected.",
    );
    message
}

pub(super) fn matches_commit(ctx: &Context, ledger: &Value) -> bool {
    if !ledger["commit_point_at"].is_string()
        || !ledger["committed"].is_object()
        || !ledger["target"]["program_files"].is_object()
        || ctx.home.as_os_str().is_empty()
        || !plain_dir(&ctx.program_dir)
    {
        return false;
    }
    let committed = &ledger["committed"];
    db_info(&ctx.db_path).is_ok_and(|info| {
        info["user_version"] == ledger["target"]["schema_to"]
            && info["application_id"] == APPLICATION_ID
    }) && file_sha(&ctx.config_path).is_ok_and(|hash| committed["config_sha256"] == hash)
        && file_map(&ctx.home.join("identity"))
            .is_ok_and(|files| committed["identity_files"] == files)
        && file_map(&ctx.program_dir).is_ok_and(|files| ledger["target"]["program_files"] == files)
}

fn read_facts(ctx: &Context, facts: &mut Value) -> Result<()> {
    if !ctx.home.as_os_str().is_empty() && exists(&ctx.db_path) {
        facts["live_db_user_version"] = db_info(&ctx.db_path)?["user_version"].take();
    }
    let root = backup_root(&ctx.prefix);
    if exists(&root) {
        if contains(&ctx.home, &root) {
            return Err(rejected(
                "cannot list a backup root inside the installation home",
            ));
        }
        check_ancestors(&root)?;
        let mut names = Vec::new();
        for item in fs::read_dir(&root)? {
            let name = item?.file_name();
            if let Some(name) = name.to_str().filter(|s| s.starts_with("nexcab-")) {
                names.push(name.to_owned());
            }
        }
        names.sort();
        facts["backup_dirs"] = json!(names);
    }
    if !ctx.lock_path.as_os_str().is_empty() {
        facts["instance_lock"] = json!(match service::probe_lock(&ctx.lock_path) {
            Ok(true) => "held",
            Ok(false) => "free",
            Err(_) => "unavailable",
        });
    }
    let state = service::inspect(ctx)?;
    facts["service"] = json!({"ownership":state["ownership"]});
    if service::managed(&state) {
        facts["service"]["active"] = state["active"].clone();
        facts["service"]["enabled"] = state["enabled"].clone();
    }
    Ok(())
}

pub(super) fn status(opts: &Options, report: &mut Value) -> Result<u8> {
    let ctx = Context::resolve(opts, false)?;
    let home = (!ctx.home.as_os_str().is_empty()).then_some(&ctx.home);
    let mut facts = json!({"prefix":ctx.prefix,"home":home,"program_dir":ctx.program_dir,
        "installed_version":ctx.record.as_ref().map(|r|&r.version),"live_db_user_version":null,
        "backup_dirs":[],"instance_lock":null,"service":null});
    if let Err(e) = read_facts(&ctx, &mut facts) {
        facts["read_error"] = json!(e.message);
    }
    report["facts"] = facts;
    let ledger = match load(&ctx) {
        Err(e) => {
            report["ledger"] = json!("corrupt");
            return Err(e);
        }
        Ok(None) => {
            report["ledger"] = json!("none");
            report["message"] = json!("no upgrade operation is recorded for this prefix");
            return Ok(0);
        }
        Ok(Some(ledger)) => ledger,
    };
    let mut steps = json!({});
    for name in STEPS {
        let step = &ledger["steps"][name];
        steps[name] = json!(if step.is_null() {
            "not-started"
        } else if step["result_at"].is_string() && step["outcome"] == "failed" {
            "failed"
        } else if step_done(&ledger, name) && (name != "switched" || matches_commit(&ctx, &ledger))
        {
            "completed"
        } else {
            "result-unverified"
        });
    }
    let mut summary = json!({"steps":steps});
    for key in [
        "opid",
        "phase",
        "created_at",
        "source",
        "target",
        "backup_dir",
        "service",
        "failure",
    ] {
        summary[key] = ledger[key].clone();
    }
    report["ledger"] = summary;
    let id = string(&ledger, "opid")?;
    let (code, message) = match string(&ledger, "phase")? {
        "completed" => (
            0,
            format!(
                "operation {id} completed at {}",
                ledger["completed_at"]
                    .as_str()
                    .or(ledger["updated_at"].as_str())
                    .unwrap_or_default()
            ),
        ),
        "in-progress" => (
            0,
            format!("operation {id} is in-progress. Check the steps above and use --recover."),
        ),
        "needs-manual" => (
            4,
            format!(
                "operation {id} needs manual recovery:\n{}",
                failure_note(&ledger)
            ),
        ),
        phase => (
            4,
            format!(
                "operation {id} is in a non-resumable state ({phase}). Inspect the preserved evidence manually."
            ),
        ),
    };
    report["message"] = json!(message);
    Ok(code)
}

pub(super) fn failure_note(ledger: &Value) -> &str {
    let failure = &ledger["failure"];
    failure["manual_path"]
        .as_str()
        .or_else(|| failure["reason"].as_str())
        .unwrap_or("unknown")
}
