//! Restore only to new, disjoint roots and never clear the source ledger.
use super::*;

const PENDING: &str = ".nexcab-restore-pending";

#[derive(Debug)]
struct Roots {
    prefix: PathBuf,
    home: PathBuf,
}

impl Roots {
    fn targets(opts: &Options) -> Result<Self> {
        let (Some(prefix), Some(home)) = (&opts.restore_prefix, &opts.restore_home) else {
            return Err(rejected(
                "restore only supports an isolated new root: both --restore-prefix and --restore-home with fresh paths are required; the existing installation is not modified",
            ).with_usage());
        };
        if [prefix, home]
            .iter()
            .any(|p| p.to_str().is_none_or(|s| s.trim().is_empty()))
        {
            return Err(
                rejected("--restore-prefix and --restore-home must not be blank").with_usage(),
            );
        }
        Ok(Self {
            prefix: absolute(prefix)?,
            home: absolute(home)?,
        })
    }

    fn temporary(&self) -> Self {
        let suffix = format!(".nexcab-restore-{}", opid());
        Self {
            prefix: suffixed(&self.prefix, &suffix),
            home: suffixed(&self.home, &suffix),
        }
    }

    fn validate(&self, ctx: &Context, backup: &Path) -> Result<()> {
        if overlap(&self.prefix, &self.home) {
            return Err(rejected(
                "--restore-prefix and --restore-home must not overlap",
            ));
        }
        for (name, path) in [
            ("--restore-prefix", &self.prefix),
            ("--restore-home", &self.home),
        ] {
            check_ancestors(path)?;
            #[cfg(unix)]
            if path.to_string_lossy().contains('\'') {
                return Err(rejected(format!(
                    "unsafe restore target: {}",
                    path.display()
                )));
            }
            for (label, protected) in [
                ("prefix", ctx.prefix.as_path()),
                ("home", &ctx.home),
                ("state", &ctx.state_dir),
                ("source backup", backup),
            ] {
                if overlap(path, protected) {
                    return Err(rejected(format!(
                        "the {name} target must not overlap the {label} ({}): {}",
                        protected.display(),
                        path.display()
                    )));
                }
            }
            if exists(path) {
                return Err(rejected(format!(
                    "the restore target already exists: {}",
                    path.display()
                )));
            }
        }
        #[cfg(windows)]
        {
            check_layout(&self.prefix, &self.home)?;
            let state = state_root(&self.prefix);
            check_ancestors(&state)?;
            if [ctx.prefix.as_path(), &ctx.home, &ctx.state_dir, backup]
                .into_iter()
                .any(|p| overlap(&state, p))
            {
                return Err(rejected("restore lock overlaps a protected path"));
            }
        }
        Ok(())
    }

    fn build(&self, metadata: &Value, backup: &Path, target: &Roots) -> Result<PathBuf> {
        for root in [&self.prefix, &self.home] {
            ensure_parents(parent(root)?)?;
            check_ancestors(root)?;
            create_private(root)?;
        }
        let program = program_root(&self.prefix);
        ensure_parents(&program)?;
        for relative in ["bin", "service"] {
            let dir = program.join(relative);
            create_private(&dir)?;
            set_mode(&dir, 0o755)?;
        }
        for relative in ["identity", "services", "data"] {
            create_private(&self.home.join(relative))?;
        }
        let mut expected = std::collections::BTreeMap::new();
        for item in metadata["files"]
            .as_array()
            .ok_or_else(|| rejected("missing backup file list"))?
        {
            let name = string(item, "path")?;
            let destination = if let Some(rel) = name.strip_prefix("program/") {
                program.join(rel)
            } else {
                self.home.join(
                    name.strip_prefix("home/")
                        .ok_or_else(|| rejected("invalid backup filename"))?,
                )
            };
            ensure_parents(parent(&destination)?)?;
            copy_file(&backup.join(name), &destination)?;
            expected.insert(name, item);
        }
        for (key, root) in [("program", &program), ("home", &self.home)] {
            for name in walk_files(root)? {
                let file = root.join(&name);
                let relative = format!("{key}/{name}");
                let item = expected
                    .remove(relative.as_str())
                    .ok_or_else(|| rejected("unlisted file in isolated restore"))?;
                if file_sha(&file)? != item["sha256"] || private_mode(&file)? != item["mode"] {
                    return Err(rejected(format!(
                        "isolated restore file set mismatch for {relative}"
                    )));
                }
            }
        }
        if !expected.is_empty() {
            return Err(rejected("isolated restore is missing files"));
        }
        parse_config(&self.home.join("config.toml"))?.check_services(&self.home)?;
        let record = program.join(stage::RECORD);
        let text = record_text(
            &target.prefix,
            &target.home,
            string(metadata, "source_version")?,
            "none",
        );
        if exists(&record) {
            fs::remove_file(&record)?;
        }
        let mut file = new_file(&record, 0o644)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        sync_dir(&program)?;
        Ok(program)
    }

    fn publish(
        &self,
        target: &Roots,
        backup: &Path,
        metadata: &Value,
        runtime: &Path,
    ) -> Result<()> {
        #[cfg(windows)]
        guard(
            &Context {
                data_dir: self.home.join("data"),
                ..Context::default()
            },
            true,
        )?;
        let pending = json!({"at":now(),"tool":TOOL,"opid":metadata["opid"],"backup_dir":backup,
            "temp_prefix":self.prefix,"temp_home":self.home,"target_prefix":target.prefix,"target_home":target.home});
        for root in [&self.prefix, &self.home] {
            atomic_json(&root.join(PENDING), &pending, true)?;
        }
        let prefix_evidence = evidence(&self.prefix)?;
        let home_evidence = evidence(&self.home)?;
        let note = |reason: &str| {
            let mut marker = pending.clone();
            marker["new_program_dir"] = json!(program_root(&self.prefix));
            marker["new_home"] = json!(self.home);
            marker["lock_path"] = json!(self.home.join("data/nexcab.lock"));
            marker["runtime_dir"] = json!(runtime);
            marker["verified"] = json!(true);
            marker["stop_confirmed"] = json!(true);
            marker["pending_marker"] = json!(PENDING);
            marker["reason"] = json!(reason);
            marker["manual_path"] = json!(
                "Do not start either tree. Inspect both pending markers, preserve the backup and resolve the publication conflict manually."
            );
            if matches_evidence(&self.home, &home_evidence) {
                let _ = atomic_json(&self.home.join(".restore-manual.json"), &marker, true);
            }
            manual(format!(
                "{reason}; no target was overwritten; the isolated build is preserved (pending marker {PENDING}) at {} / {}; the current installation is untouched",
                self.prefix.display(),
                self.home.display()
            ))
        };
        for root in [&target.prefix, &target.home] {
            check_ancestors(root)?;
            if exists(root) {
                return Err(note(&format!(
                    "the restore target appeared before publication ({}); atomic no-overwrite publication was not attempted",
                    root.display()
                )));
            }
        }
        // Each temporary tree is a sibling of its target. A failed parent
        // sync after rename must report the visible path, never the old one.
        let sync_parent = |path: &Path, _point: &str| -> Result<()> {
            #[cfg(all(test, target_os = "linux"))]
            fixture::fail(_point)?;
            sync_dir(parent(path)?)
        };
        rename_entry(&self.home, &target.home, false).map_err(|e| {
            note(&format!(
                "the isolated restore home could not be published atomically ({e})"
            ))
        })?;
        sync_parent(&target.home, "restore-home-sync").map_err(|e| {
            manual(format!(
                "the restore home was published but its parent could not be synced ({e}); preserved paths: targetHome={}, tempPrefix={} (pending marker {PENDING}); the current installation is untouched",
                target.home.display(), self.prefix.display()
            ))
        })?;
        #[cfg(all(test, target_os = "linux"))]
        fixture::point("restore-home-published");
        // The first tree is now visible. Never roll it back through an untrusted target path.
        rename_entry(&self.prefix, &target.prefix, false).map_err(|e| {
            manual(format!(
                "the isolated restore prefix could not be published atomically ({e}); targetPrefix={} was not overwritten; preserved paths: targetHome={}, tempPrefix={} (pending marker {PENDING}); the current installation is untouched",
                target.prefix.display(), target.home.display(), self.prefix.display()
            ))
        })?;
        sync_parent(&target.prefix, "restore-prefix-sync").map_err(|e| {
            manual(format!(
                "both restore roots were published but the prefix parent could not be synced ({e}); preserved paths: targetHome={}, targetPrefix={} (pending marker {PENDING}); the current installation is untouched",
                target.home.display(), target.prefix.display()
            ))
        })?;
        if !matches_evidence(&target.prefix, &prefix_evidence)
            || !matches_evidence(&target.home, &home_evidence)
        {
            return Err(manual(
                "the published restore root changed before completion; the pending markers and current installation are preserved",
            ));
        }
        for root in [&target.prefix, &target.home] {
            let marker = root.join(PENDING);
            fs::remove_file(&marker).map_err(|e|manual(format!("the isolated restore root was published but the pending marker could not be removed ({}): {e}",marker.display())))?;
            sync_dir(root)?;
        }
        #[cfg(windows)]
        guard(
            &Context {
                data_dir: target.home.join("data"),
                ..Context::default()
            },
            false,
        )?;
        #[cfg(unix)]
        fs::remove_dir_all(runtime)?;
        Ok(())
    }
}

#[cfg(unix)]
type Id = (u64, u64);
#[cfg(windows)]
type Id = (u32, u32, u32);

fn evidence(path: &Path) -> Result<(Id, Value)> {
    check_ancestors(path)?;
    if !plain_dir(path) || private_mode(path)? != "0700" {
        return Err(manual("unsafe restore root"));
    }
    #[cfg(unix)]
    let id = {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::symlink_metadata(path)?;
        (meta.dev(), meta.ino())
    };
    #[cfg(windows)]
    let id = service::root_id(path)?;
    let files = file_map(path)?;
    #[cfg(windows)]
    for name in files
        .as_object()
        .ok_or_else(|| manual("invalid restore file list"))?
        .keys()
    {
        if private_mode(&path.join(name))? != "0600" {
            return Err(manual("the published Windows restore ACL changed"));
        }
    }
    Ok((id, files))
}

fn matches_evidence(path: &Path, previous: &(Id, Value)) -> bool {
    evidence(path).is_ok_and(|current| &current == previous)
}

fn validate_location(ctx: &Context, backup: &Path) -> Result<()> {
    check_ancestors(backup)?;
    if overlap(backup, &ctx.state_dir) {
        return Err(rejected(
            "the source backup directory must not overlap the upgrade state directory or upgrade lock file",
        ));
    }
    if overlap(backup, &ctx.home)
        || overlap(backup, &ctx.program_dir)
        || contains(backup, &ctx.prefix)
    {
        return Err(rejected(
            "the source backup directory must not overlap the current home or program, or contain the current prefix",
        ));
    }
    Ok(())
}

fn leases(ctx: &Context, _target: &Roots) -> Result<Vec<fs::File>> {
    #[cfg(windows)]
    {
        let other = Context {
            state_dir: state_root(&_target.prefix),
            ..Context::default()
        };
        let mut ordered = [ctx, &other];
        ordered.sort_by_key(|c| c.state_dir.to_string_lossy().to_uppercase());
        ordered.into_iter().map(service::acquire_prefix).collect()
    }
    #[cfg(unix)]
    {
        Ok(vec![service::acquire_prefix(ctx)?])
    }
}

pub(super) fn restore(opts: &Options, report: &mut Value) -> Result<u8> {
    let target = Roots::targets(opts)?;
    let backup = absolute(
        opts.restore_backup
            .as_deref()
            .ok_or_else(|| rejected("missing backup directory"))?,
    )?;
    let hint = Context::resolve(opts, false)?;
    validate_location(&hint, &backup)?;
    target.validate(&hint, &backup)?;
    if !exists(&backup) {
        return Err(rejected(format!(
            "backup directory not found: {}",
            backup.display()
        )));
    }
    let check = || -> Result<Value> {
        let metadata = backup::validate(&backup)
            .map_err(|e| rejected(format!("backup failed verification: {e}")))?;
        // A valid older backup can still contain listeners that cannot be restored.
        parse_config(&backup.join(backup::BACKUP_CONFIG))?;
        Ok(metadata)
    };
    let initial = check()?;
    let _leases = leases(&hint, &target)?;
    let ctx = Context::resolve(opts, false)?;
    validate_location(&ctx, &backup)?;
    target.validate(&ctx, &backup)?;
    let metadata = if cfg!(windows) { check()? } else { initial };
    let scratch = target.temporary();
    scratch.validate(&ctx, &backup)?;
    let preserved = |cause: Error| {
        manual(format!(
            "{cause}; the current installation is untouched; preserved paths (if any): {}, {}",
            scratch.prefix.display(),
            scratch.home.display()
        ))
    };
    let program = scratch
        .build(&metadata, &backup, &target)
        .map_err(preserved)?;
    let runtime = service::verify_restored(
        &metadata,
        &program,
        &scratch.home,
        &backup,
        &target.home,
        &target.prefix,
    )
    .map_err(preserved)?;
    scratch
        .publish(&target, &backup, &metadata, &runtime)
        .map_err(|e| manual(e.message))?;
    report["message"] = json!(format!(
        "restored an isolated new root from {}: program at {}, home at {}; the current installation is untouched; identity {} verified",
        backup.display(),
        program_root(&target.prefix).display(),
        target.home.display(),
        string(&metadata, "node_id")?
    ));
    Ok(0)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use nexcab_daemon::services::{ServiceLayout, ServiceRegistry};

    #[test]
    fn backup_and_isolated_restore_preserve_nested_service_groups() {
        let scene = tempfile::tempdir().unwrap();
        let prefix = scene.path().join("prefix");
        let home = scene.path().join("home");
        let program = program_root(&prefix);
        let state = prefix.join("lib/nexcab-upgrade-state");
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
            home.join("services"),
            ctx.data_dir.clone(),
            state,
        ] {
            ensure_parents(&dir).unwrap();
        }
        for file in [
            program.join("bin/nexcab"),
            program.join("bin/nexcabd"),
            home.join("identity/node_key"),
        ] {
            fs::write(file, b"fixture").unwrap();
        }
        fs::write(&ctx.config_path, "[daemon]\nservice_layout = \"tree\"\n").unwrap();
        let node_id = "c".repeat(64);
        nexcab_daemon::storage::create_database(&ctx.db_path, &node_id).unwrap();
        set_mode(&ctx.db_path, 0o600).unwrap();
        let registry =
            ServiceRegistry::open_with_layout(home.join("services"), 8, ServiceLayout::Tree)
                .unwrap()
                .0;
        let content = "[[entries]]\nid = \"web\"\nendpoint_type = \"tcp_port\"\nupstream = \"127.0.0.1:8000\"\n";
        registry.add_group("llm/lab/web", content).unwrap();
        drop(registry);

        let p = Preflight {
            source_version: "0.1.0".into(),
            target_version: "0.1.1".into(),
            node_id: node_id.clone(),
            db_info: db_info(&ctx.db_path).unwrap(),
            backup_dir: prefix.join("backups/ned"),
            ..Preflight::default()
        };
        let mut ledger = json!({
            "opid": "fixture-tree",
            "backup_dir": p.backup_dir,
            "source": {"version": p.source_version, "node_id": node_id, "db_user_version": 1},
            "target": {"version": p.target_version}
        });
        backup::take(&ctx, &mut ledger, &p).unwrap();
        let metadata = backup::validate(&p.backup_dir).unwrap();
        assert!(
            metadata["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|record| { record["path"] == "home/services/llm/lab/web.toml" })
        );
        assert_eq!(
            fs::read_to_string(p.backup_dir.join("home/services/llm/lab/web.toml")).unwrap(),
            content
        );

        let target = Roots {
            prefix: scene.path().join("restored-program"),
            home: scene.path().join("restored-home"),
        };
        let scratch = target.temporary();
        scratch.build(&metadata, &p.backup_dir, &target).unwrap();
        let registry = ServiceRegistry::open_with_layout(
            scratch.home.join("services"),
            8,
            ServiceLayout::Tree,
        )
        .unwrap()
        .0;
        assert!(registry.current_snapshot().group("llm/lab/web").is_some());
        assert_eq!(
            fs::read_to_string(scratch.home.join("services/llm/lab/web.toml")).unwrap(),
            content
        );
        assert!(!target.home.exists());
    }
}
