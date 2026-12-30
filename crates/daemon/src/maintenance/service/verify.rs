use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;

const RESTORE_MANUAL: &str = ".restore-manual.json";

pub(super) struct StopEvidence {
    pub(super) confirmed: bool,
    pub(super) exit_ok: bool,
    pub(super) detail: Option<String>,
}

fn stop_transient(process: Option<&mut platform::Process>, lock: &Path) -> StopEvidence {
    if let Some(process) = process {
        return process.stop(lock);
    }
    let state = lock_state(lock);
    let confirmed = state == "free";
    StopEvidence {
        confirmed,
        exit_ok: confirmed,
        detail: (!confirmed)
            .then(|| format!("no daemon was spawned but the instance lock state is {state}")),
    }
}

struct Expected<'a> {
    version: &'a str,
    node_id: &'a str,
    schema: u64,
}

fn cli(program: &Path, runtime: &Path, args: &[&str], timeout: Duration) -> io::Result<Output> {
    let mut command = Command::new(executable(program, "nexcab"));
    command.args(args);
    platform::cli_environment(&mut command, runtime);
    run(command, timeout)
}

fn endpoint_matches(_runtime: &Path, _process: Option<&mut platform::Process>) -> bool {
    #[cfg(windows)]
    return _process.is_some_and(|process| {
        !process.exited() && platform::pipe_pid(_runtime) == Some(process.pid())
    });
    #[cfg(not(windows))]
    true
}

fn wait_ready(
    program: &Path,
    runtime: &Path,
    mut process: Option<&mut platform::Process>,
) -> Option<Output> {
    let end = Instant::now() + READY_TIMEOUT;
    loop {
        let remaining = end.saturating_duration_since(Instant::now());
        if remaining.is_zero()
            || process
                .as_deref_mut()
                .is_some_and(platform::Process::exited)
        {
            return None;
        }
        if endpoint_matches(runtime, process.as_deref_mut())
            && let Ok(output) = cli(
                program,
                runtime,
                &["status"],
                COMMAND_TIMEOUT.min(remaining),
            )
            && output.status.success()
            && endpoint_matches(runtime, process.as_deref_mut())
        {
            return Some(output);
        }
        thread::sleep(POLL);
    }
}

fn core_version(version: &str) -> Option<[u64; 3]> {
    let core = if let Some((core, build)) = version.split_once('+') {
        if build.is_empty()
            || !build
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        {
            return None;
        }
        core
    } else {
        version
    };
    let mut components = core.split('.');
    let mut numbers = [0; 3];
    for number in &mut numbers {
        let component = components.next()?;
        if component.is_empty() || !component.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        *number = component.parse().ok()?;
    }
    components.next().is_none().then_some(numbers)
}

fn check_status(output: &[u8], expected: &Expected<'_>) -> Result<()> {
    let contents = String::from_utf8_lossy(output);
    let field = |name| {
        contents
            .lines()
            .filter_map(|line| line.trim().split_once(':'))
            .filter_map(|(key, value)| (key == name).then_some(value.trim()))
            .next_back()
            .filter(|value| !value.is_empty())
    };
    let version = field("software_version");
    if version
        .and_then(core_version)
        .is_none_or(|version| Some(version) != core_version(expected.version))
    {
        return Err(blocked(format!(
            "the running software version {} does not match the target {}",
            version.unwrap_or("(missing)"),
            expected.version
        )));
    }
    let node_id = field("node_id").ok_or_else(|| {
        blocked("the running instance did not report a node id; identity cannot be verified")
    })?;
    if node_id != expected.node_id {
        return Err(blocked(format!(
            "the running node id {node_id} does not match the pre-upgrade identity {}",
            expected.node_id
        )));
    }
    let schema = field("schema_version").ok_or_else(|| {
        blocked("the running instance did not report a schema version; schema cannot be verified")
    })?;
    if schema.parse::<u64>() != Ok(expected.schema) {
        return Err(blocked(format!(
            "the running schema version {schema} does not match the expected {}",
            expected.schema
        )));
    }
    Ok(())
}

pub(super) fn probe_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    }
}

fn check_instance(
    ctx: &Context,
    runtime: &Path,
    expected: &Expected<'_>,
    managed: bool,
    mut process: Option<&mut platform::Process>,
) -> Result<()> {
    let status =
        wait_ready(&ctx.program_dir, runtime, process.as_deref_mut()).ok_or_else(|| {
            let subject = if managed { "service" } else { "daemon" };
            let prefix = if !managed
                && process
                    .as_deref_mut()
                    .is_some_and(platform::Process::exited)
            {
                "the daemon exited before becoming ready; "
            } else {
                ""
            };
            blocked(format!(
                "{prefix}the {subject} did not become ready after the switch"
            ))
        })?;
    check_status(&status.stdout, expected)?;
    let pipe_issue =
        || blocked("the administration pipe is not owned by the live verified Windows daemon");
    if !endpoint_matches(runtime, process.as_deref_mut()) {
        return Err(pipe_issue());
    }
    let output = cli(
        &ctx.program_dir,
        runtime,
        &["service", "list"],
        COMMAND_TIMEOUT,
    )
    .map_err(|error| {
        blocked(format!(
            "the service list is not reachable after the switch: {error}"
        ))
    })?;
    if !output.status.success() {
        return Err(blocked(format!(
            "the service list is not reachable after the switch: {}",
            short_output(&output.stderr)
        )));
    }
    if !plain_file(&ctx.config_path) {
        return Err(blocked(format!(
            "the post-switch config is missing ({}); the gateway address cannot be verified",
            ctx.config_path.display()
        )));
    }
    let config = parse_config(&ctx.config_path)
        .map_err(|error| blocked(format!("the post-switch config cannot be parsed: {error}")))?;
    let gateway = gateway_address(&config).map_err(|error| {
        blocked(format!(
            "the configured gateway address is invalid: {error}"
        ))
    })?;
    if gateway.port() == 0 {
        return Err(blocked(
            "gateway configuration error: the configured gateway port is 0 (ephemeral) and cannot be verified; configure a fixed daemon.gateway port",
        ));
    }
    let probe = SocketAddr::new(probe_ip(gateway.ip()), gateway.port());
    if TcpStream::connect_timeout(&probe, Duration::from_secs(3)).is_err() {
        return Err(blocked(format!(
            "the gateway port {} on {} is not listening after the switch",
            gateway.port(),
            probe.ip()
        )));
    }
    let pid = match process.as_ref() {
        Some(process) => Some(process.pid()),
        None => platform::managed_pid(ctx),
    }
    .ok_or_else(|| blocked(format!(
        "the gateway port {} listener cannot be attributed to the started daemon (no daemon pid available)",
        gateway.port()
    )))?;
    if !platform::listener_matches(gateway, pid) {
        return Err(blocked(format!(
            "the gateway port {} on {} is listened on by an unrelated process or only on a different local address (expected daemon pid {pid})",
            gateway.port(),
            gateway.ip()
        )));
    }
    if !endpoint_matches(runtime, process) {
        return Err(pipe_issue());
    }
    Ok(())
}

fn check_database(db: &Path, expected: &Expected<'_>, label: &str) -> Result<()> {
    let schema = i64::try_from(expected.schema)
        .map_err(|_| blocked("the expected database schema is out of range"))?;
    backup::check_companions(db, label)?;
    backup::verify_database(db, schema, expected.node_id, label)?;
    backup::check_companions(db, label)
}

fn managed_stop_after_failure(ctx: &Context, start_attempted: bool) -> StopEvidence {
    if !start_attempted {
        let confirmed = inspect(ctx).is_ok_and(|state| {
            managed(&state) && matches!(state["active"].as_str(), Some("inactive" | "failed"))
        }) && matches!(probe_lock(&ctx.lock_path), Ok(false));
        return StopEvidence {
            confirmed,
            exit_ok: confirmed,
            detail: (!confirmed)
                .then(|| "verification did not attempt to start the managed service".to_owned()),
        };
    }
    match super::stop(ctx) {
        Ok(()) => StopEvidence {
            confirmed: true,
            exit_ok: true,
            detail: None,
        },
        Err(error) => StopEvidence {
            confirmed: false,
            exit_ok: false,
            detail: Some(error.to_string()),
        },
    }
}

impl Preflight {
    fn verifies_managed_service(&self, ledger: &Value) -> bool {
        ledger["service_policy"] == true
            && managed(&self.service)
            && self.service["active"] == "active"
    }

    #[cfg(windows)]
    pub(in crate::maintenance) fn prepare_verification(&self, ledger: &Value) -> Result<()> {
        if !self.verifies_managed_service(ledger) {
            platform::ensure_console()?;
        }
        Ok(())
    }
}

pub(in crate::maintenance) fn verify(
    ctx: &Context,
    ledger: &mut Value,
    p: &Preflight,
) -> Result<()> {
    let schema = if p.declaration["migration"].is_null() {
        1
    } else {
        p.declaration["schema"]["to"]
            .as_u64()
            .ok_or_else(|| blocked("the expected schema cannot be verified"))?
    };
    let expected = Expected {
        version: &p.target_version,
        node_id: &p.node_id,
        schema,
    };
    let managed = p.verifies_managed_service(ledger);
    let mut child = None;
    #[cfg(windows)]
    let mut managed_process = None;
    let mut stopped = None;
    let mut start_attempted = false;
    let mut save_failed = false;
    let result: Result<()> = (|| {
        check_database(&ctx.db_path, &expected, "pre-start database")?;
        let runtime = if managed {
            start_attempted = true;
            let runtime = platform::start_managed(ctx)?;
            #[cfg(windows)]
            {
                managed_process = Some(platform::pin_managed(ctx)?);
            }
            runtime
        } else {
            let runtime = platform::make_runtime(string(ledger, "opid")?, false)?;
            ledger["artifacts"]["verify_runtime"] = json!(runtime);
            child = Some(platform::launch(&ctx.program_dir, &ctx.home, &runtime)?);
            ledger["artifacts"]["verify_pid"] = json!(child.as_ref().map(platform::Process::pid));
            save(ctx, ledger).inspect_err(|_| save_failed = true)?;
            runtime
        };
        #[cfg(windows)]
        let process = managed_process.as_mut().or(child.as_mut());
        #[cfg(not(windows))]
        let process = child.as_mut();
        check_instance(ctx, &runtime, &expected, managed, process)?;
        if !managed {
            let stop = stop_transient(child.as_mut(), &ctx.lock_path);
            let verified = stop.confirmed && stop.exit_ok;
            stopped = Some(stop);
            if !verified {
                let detail = stopped
                    .as_ref()
                    .and_then(|evidence| evidence.detail.as_deref())
                    .unwrap_or("verification daemon did not exit successfully");
                return Err(blocked(detail));
            }
        }
        let (digest, snapshot) = backup::verified_baseline(
            ctx,
            i64::try_from(expected.schema).map_err(|_| blocked("invalid verification schema"))?,
            expected.node_id,
            "post-verification database",
            managed,
        )?;
        if managed && snapshot.is_none() {
            return Err(blocked(
                "the verified managed service released its instance lock",
            ));
        }
        if !managed && let Some(artifacts) = ledger["artifacts"].as_object_mut() {
            artifacts.remove("verify_pid");
        }
        ledger["post_verified_db_sha256"] = json!(digest);
        if let Some(snapshot) = snapshot {
            ledger["post_verified_snapshot_sha256"] = json!(snapshot);
        }
        step_result(
            ctx,
            ledger,
            "verified",
            "ok",
            if managed {
                "managed service verified"
            } else {
                "transient daemon verified and stopped"
            },
        )
        .inspect_err(|_| save_failed = true)
    })();
    if let Err(error) = result {
        let stop = stopped.unwrap_or_else(|| {
            if managed {
                managed_stop_after_failure(ctx, start_attempted)
            } else {
                stop_transient(child.as_mut(), &ctx.lock_path)
            }
        });
        return fail_verification(ctx, ledger, &error.to_string(), &stop, save_failed);
    }
    Ok(())
}

fn fail_verification(
    ctx: &Context,
    ledger: &mut Value,
    reason: &str,
    stop: &StopEvidence,
    save_failed: bool,
) -> Result<()> {
    let mut detail = vec![reason.to_owned()];
    if let Err(error) = backup::check_companions(&ctx.db_path, "database") {
        detail.push(format!("{error} and preserved"));
    }
    detail.push(if stop.confirmed {
        "the service is confirmed stopped; the new database and the backup are preserved for manual recovery".to_owned()
    } else {
        let problem = stop.detail.as_deref().unwrap_or("stop could not be confirmed");
        format!("stop unconfirmed ({problem}): the service may still be running and its stop is not confirmed; the new database and the backup are preserved for manual recovery")
    });
    detail.push("automatic rollback and old-service start are not performed; the pre-upgrade backup is restored only by an explicit isolated new-root restore: --restore <backup> --restore-prefix <prefix> --restore-home <home>; see the ledger failure.manual_path or --status for the manual recovery path".to_owned());
    let detail = detail.join("; ");
    if save_failed {
        // A write can fail before publication or after the atomic rename.
        // Only the ledger read from disk can distinguish those outcomes.
        match load(ctx) {
            Ok(Some(saved))
                if saved["opid"] == ledger["opid"] && saved["phase"] == "in-progress" =>
            {
                *ledger = saved;
            }
            _ => {
                return Err(manual(format!(
                    "{detail}; the last published ledger for this operation could not be confirmed"
                )));
            }
        }
    }
    mark_manual(ctx, ledger, "verified", &detail).map_err(|error| {
        manual(format!(
            "{detail}; failed to record manual recovery: {error}"
        ))
    })?;
    Err(manual(detail))
}

pub(in crate::maintenance) fn verify_restored(
    metadata: &Value,
    program: &Path,
    home: &Path,
    backup: &Path,
    target_home: &Path,
    target_prefix: &Path,
) -> Result<PathBuf> {
    let expected = Expected {
        version: string(metadata, "source_version")?,
        node_id: string(metadata, "node_id")?,
        schema: metadata["db_user_version"]
            .as_u64()
            .ok_or_else(|| rejected("the restored database schema is missing"))?,
    };
    let ctx = Context {
        program_dir: program.to_owned(),
        home: home.to_owned(),
        config_path: home.join("config.toml"),
        db_path: home.join("data").join("nexcab.sqlite"),
        lock_path: home.join("data").join("nexcab.lock"),
        ..Context::default()
    };
    let runtime = platform::make_runtime(&opid(), true)?;
    let launch = check_database(&ctx.db_path, &expected, "pre-start restored database")
        .and_then(|()| platform::launch(program, home, &runtime));
    let (mut child, mut problem) = match launch {
        Ok(child) => (Some(child), None),
        Err(error) => (None, Some(error)),
    };
    if child.is_some() {
        problem = check_instance(&ctx, &runtime, &expected, false, child.as_mut()).err();
    }
    let stop = stop_transient(child.as_mut(), &ctx.lock_path);
    if problem.is_none() && stop.confirmed {
        problem = if stop.exit_ok {
            check_database(
                &ctx.db_path,
                &expected,
                "post-verification restored database",
            )
            .err()
        } else {
            Some(blocked("verification daemon exited unsuccessfully"))
        };
        if problem.is_none() {
            return Ok(runtime);
        }
    }
    let verified = problem.is_none();
    let outcome = problem.map_or_else(
        || "the restored isolated root verified".to_owned(),
        |error| format!("the restored isolated root did not verify ({error})"),
    );
    let stop_note = if stop.confirmed {
        "the verification daemon is confirmed stopped".to_owned()
    } else {
        let detail = stop
            .detail
            .as_deref()
            .unwrap_or("stop could not be confirmed");
        format!(
            "the verification daemon stop is not confirmed ({detail}); the service may still be running"
        )
    };
    let marker = home.join(RESTORE_MANUAL);
    let reason = format!(
        "{outcome}; {stop_note}; the isolated build is preserved at {} (program at {}) and the verification runtime at {}; the current installation is untouched; manual recovery: stop any leftover daemon against {} manually (instance lock {}, runtime {}); the preserved scene is recorded at {}",
        home.display(),
        program.display(),
        runtime.display(),
        home.display(),
        ctx.lock_path.display(),
        runtime.display(),
        marker.display()
    );
    let manual_path = [
        format!("1. Do not start any daemon against {} until the scene is understood.", home.display()),
        format!("2. Stop the leftover verification daemon against {} manually; its instance lock is {} and its runtime directory is {}.", home.display(), ctx.lock_path.display(), runtime.display()),
        format!("3. The preserved isolated new root is at {} (program at {}); the current installation is untouched.", home.display(), program.display()),
        format!("4. The consistent pre-upgrade backup is at {}; its metadata.json records the source version and per-file digests.", backup.display()),
        "5. After resolving the cause, remove the preserved scene (marker included) explicitly or re-run the restore.".to_owned(),
    ].join("\n");
    let scene = json!({
        "at": now(),
        "tool": TOOL,
        "backup_dir": backup,
        "new_program_dir": program,
        "new_home": home,
        "target_prefix": target_prefix,
        "target_home": target_home,
        "lock_path": ctx.lock_path,
        "runtime_dir": runtime,
        "verified": verified,
        "stop_confirmed": stop.confirmed,
        "stop_detail": stop.detail,
        "reason": reason,
        "manual_path": manual_path,
    });
    if let Err(error) = atomic_json(&marker, &scene, true) {
        return Err(manual(format!(
            "{reason}; cannot record the restore failure marker: {error}"
        )));
    }
    Err(manual(reason))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_status_requires_version_identity_and_schema() {
        let expected = Expected {
            version: "0.1.2",
            node_id: "node",
            schema: 7,
        };
        assert!(
            check_status(
                b"schema_version: 7\nnode_id: node\nsoftware_version: 0.1.2+test",
                &expected
            )
            .is_ok()
        );
        assert!(
            check_status(
                b"schema_version: 7\nnode_id: node\nsoftware_version: 0.1.2+?",
                &expected
            )
            .is_err()
        );
        assert!(check_status(b"node_id: node\nsoftware_version: 0.1.2", &expected).is_err());
        assert!(
            check_status(
                b"schema_version: 7\nnode_id: foreign\nsoftware_version: 0.1.2",
                &expected
            )
            .is_err()
        );
    }
}
