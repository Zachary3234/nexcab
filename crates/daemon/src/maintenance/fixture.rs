//! Linux integration driver. Only the test executable contains these checkpoints.
use super::*;
use std::{
    env, process, thread,
    time::{Duration, Instant},
};

fn wait_for(ready: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(45);
    while !ready() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for the fixture barrier"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

pub(super) fn fail(name: &str) -> Result<()> {
    if env::var("NEXCAB_FIXTURE_POINT").as_deref() == Ok(name) {
        Err(blocked(format!("fixture I/O failure at {name}")))
    } else {
        Ok(())
    }
}

pub(super) fn point(name: &str) {
    let Ok(point) = env::var("NEXCAB_FIXTURE_POINT") else {
        return;
    };
    let log = match name {
        "config-executed" => env::var_os("TEST_CONFIG_LOG"),
        "migration-executed" => env::var_os("NEXCAB_TEST_MIGRATE_LOG"),
        _ => None,
    };
    if let Some(path) = log {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        writeln!(file, "{name}").unwrap();
    }
    if name != point {
        return;
    }
    match name {
        "before-backup-create" => {
            let dir = PathBuf::from(env::var_os("RACE_READY_DIR").unwrap());
            fs::write(dir.join(env::var_os("RACE_ID").unwrap()), "ready").unwrap();
            wait_for(|| fs::read_dir(&dir).unwrap().count() >= 2);
        }
        "archive-copied" => {
            fs::copy(
                env::var_os("TEST_REPLACEMENT").unwrap(),
                env::var_os("TEST_REPLACE_ARCHIVE").unwrap(),
            )
            .unwrap();
            if let Some(path) = env::var_os("TEST_MUTATION_MARKER") {
                fs::write(path, "copied").unwrap();
            }
        }
        "guard-removed" => {
            let journal = PathBuf::from(env::var_os("TEST_JOURNAL").unwrap());
            wait_for(|| journal.exists());
        }
        _ => {
            if let (Some(ready), Some(go)) = (
                env::var_os("TEST_FIXTURE_READY"),
                env::var_os("TEST_FIXTURE_CONTINUE"),
            ) {
                fs::write(ready, name).unwrap();
                wait_for(|| Path::new(&go).exists());
            } else {
                // SAFETY: only the process running this ignored test is signalled.
                unsafe {
                    libc::raise(libc::SIGKILL);
                }
                unreachable!()
            }
        }
    }
}

#[test]
#[ignore = "invoked by tests/upgrade/fixtures/native.cjs with an isolated scene"]
fn drive() {
    let request: Value = serde_json::from_str(&env::var("NEXCAB_TEST_REQUEST").unwrap()).unwrap();
    let code = if let Some(args) = request["args"].as_array() {
        execute(
            &args
                .iter()
                .map(|s| OsString::from(s.as_str().unwrap()))
                .collect::<Vec<_>>(),
        )
    } else {
        let result = if request["op"] == "database-create" {
            (|| {
                let path = Path::new(string(&request, "path")?);
                let node_id = string(&request, "node_id")?;
                nexcab_daemon::storage::create_database(path, node_id)
                    .map_err(|error| blocked(error.to_string()))?;
                Ok(Value::Null)
            })()
        } else {
            service::fixture::call(&request)
        };
        let (report, code) = match result {
            Ok(result) => (json!({"result":result}), 0),
            Err(e) => (json!({"message":e.message,"exit_class":e.code}), e.code),
        };
        println!("{report}");
        code
    };
    io::stdout().flush().unwrap();
    process::exit(code.into());
}
