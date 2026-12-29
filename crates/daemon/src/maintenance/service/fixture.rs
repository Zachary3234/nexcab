//! Test fixture RPC for the production service and listener checks.

use super::*;

fn fixture_context(value: &Value) -> Context {
    let path = |name: &str| {
        value[name]
            .as_str()
            .map_or_else(PathBuf::new, PathBuf::from)
    };
    Context {
        prefix: path("prefix"),
        home: path("home"),
        program_dir: path("programDir"),
        unit_path: path("unitPath"),
        config_path: path("configPath"),
        data_dir: path("dataDir"),
        db_path: path("dbPath"),
        lock_path: path("lockPath"),
        state_dir: path("stateDir"),
        state_file: path("stateFile"),
        options: Options {
            service: value["options"]["service"].as_bool(),
            ..Options::default()
        },
        ..Context::default()
    }
}

pub(in crate::maintenance) fn call(request: &Value) -> Result<Value> {
    match string(request, "op")? {
        "service-stop" => {
            let ctx = fixture_context(&request["ctx"]);
            let timeout = request["timeout_ms"]
                .as_u64()
                .filter(|value| (1..=30_000).contains(value))
                .ok_or_else(|| rejected("invalid fixture stop timeout"))?;
            Ok(match platform::stop(&ctx, Duration::from_millis(timeout)) {
                Ok(()) => json!({"confirmed": true, "detail": null}),
                Err(error) => json!({"confirmed": false, "detail": error.to_string()}),
            })
        }
        "service-verify" => {
            let ctx = fixture_context(&request["ctx"]);
            let fields = &request["preflight"];
            let preflight = Preflight {
                target_version: string(fields, "targetVersion")?.to_owned(),
                node_id: string(fields, "nodeId")?.to_owned(),
                declaration: fields["upgradeDeclaration"].clone(),
                service: fields["service"].clone(),
                ..Preflight::default()
            };
            let mut ledger = request["ledger"].clone();
            super::verify(&ctx, &mut ledger, &preflight)?;
            Ok(json!(null))
        }
        "service-listener" => {
            let address = string(request, "address")?
                .parse()
                .map_err(|_| rejected("listener fixture requires a numeric socket address"))?;
            let pid = request["pid"]
                .as_u64()
                .and_then(|value| u32::try_from(value).ok())
                .filter(|pid| *pid > 0)
                .ok_or_else(|| rejected("invalid fixture listener PID"))?;
            Ok(json!(platform::listener_matches(address, pid)))
        }
        _ => Err(rejected("unknown service fixture request")),
    }
}

#[test]
fn six_processes_compete_for_one_prefix_lock_and_a_dead_holder_keeps_the_inode() {
    use std::os::unix::fs::MetadataExt;
    use std::process::Child;

    const FIXTURE: &str = "NEXCAB_TEST_PREFIX_CONTEND_DIR";

    fn wait_for(mut ready: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready() {
            assert!(
                Instant::now() < deadline,
                "prefix lock fixture did not reach its checkpoint"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn lock_context(directory: &Path) -> Context {
        Context {
            state_dir: directory.join("state"),
            ..Context::default()
        }
    }

    if let Some(directory) = std::env::var_os(FIXTURE).map(PathBuf::from) {
        let id = std::process::id();
        fs::write(directory.join(format!("ready-{id}")), "").unwrap();
        wait_for(|| directory.join("go").is_file());
        match acquire_prefix(&lock_context(&directory)) {
            Ok(lock) => {
                fs::write(directory.join(format!("winner-{id}")), "").unwrap();
                wait_for(|| directory.join("release").is_file());
                drop(lock);
                return;
            }
            Err(error) if error.code == 2 && error.message.contains("another upgrade") => {
                std::process::exit(2);
            }
            Err(error) => panic!("prefix lock fixture failed: {error}"),
        }
    }

    struct Children(Vec<Child>);
    impl Drop for Children {
        fn drop(&mut self) {
            for child in &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let ctx = lock_context(path);
    let lock_path = ctx.state_dir.join(LOCK_FILE);
    let start = || {
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "maintenance::service::fixture::six_processes_compete_for_one_prefix_lock_and_a_dead_holder_keeps_the_inode",
            ])
            .env(FIXTURE, path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut contenders = Children(Vec::with_capacity(6));
    for _ in 0..6 {
        contenders.0.push(start());
    }
    wait_for(|| {
        contenders
            .0
            .iter()
            .all(|child| path.join(format!("ready-{}", child.id())).is_file())
    });
    fs::write(path.join("go"), "").unwrap();
    wait_for(|| {
        contenders
            .0
            .iter()
            .any(|child| path.join(format!("winner-{}", child.id())).is_file())
    });
    let winners = contenders
        .0
        .iter()
        .filter(|child| path.join(format!("winner-{}", child.id())).is_file())
        .map(Child::id)
        .collect::<Vec<_>>();
    assert_eq!(winners.len(), 1);
    let winner = winners[0];
    for child in contenders.0.iter_mut().filter(|child| child.id() != winner) {
        wait_for(|| child.try_wait().unwrap().is_some());
        assert_eq!(child.wait().unwrap().code(), Some(2));
    }
    let inode = fs::metadata(&lock_path).unwrap().ino();
    let child = contenders
        .0
        .iter_mut()
        .find(|child| child.id() == winner)
        .unwrap();
    fs::write(path.join("release"), "").unwrap();
    wait_for(|| child.try_wait().unwrap().is_some());
    assert!(child.wait().unwrap().success());
    let fresh = acquire_prefix(&ctx).unwrap();
    assert_eq!(fs::metadata(&lock_path).unwrap().ino(), inode);
    drop(fresh);

    fs::remove_file(path.join("release")).unwrap();
    let mut dead_holder = Children(vec![start()]);
    let child = &mut dead_holder.0[0];
    wait_for(|| path.join(format!("winner-{}", child.id())).is_file());
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    let _reused = acquire_prefix(&ctx).unwrap();
    assert_eq!(fs::metadata(&lock_path).unwrap().ino(), inode);
}
