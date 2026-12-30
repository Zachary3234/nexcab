//! Opt-in, finite local workload. Keep this file usable in the serial baseline
//! with the same test fixture. Never schedule it in CI or start a peer session.

use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::enrollment::InviteMode;
use crate::runtime::DaemonRuntime;
use crate::storage::open_database;

const WARMUP: usize = 32;
const SAMPLES: usize = 1000;
const PEERS: usize = 16;
const LABELS: [&str; 6] = [
    "node_list",
    "grant_lookup",
    "local_directory",
    "tcp_list",
    "invite_record",
    "publish",
];

fn fixture() -> (tempfile::TempDir, DaemonRuntime) {
    let (root, mut runtime) = super::start_runtime();
    let home = runtime.home().root().to_owned();
    let path = runtime.home().database_path();
    runtime.shutdown().unwrap();
    drop(runtime);
    let (mut db, _) = open_database(&path).unwrap();
    let flags = db
        .prepare("PRAGMA compile_options")
        .unwrap()
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let info = |sql: &str| {
        db.query_row(sql, [], |row| row.get::<_, String>(0))
            .unwrap()
    };
    let mode = info("PRAGMA journal_mode");
    let source = info("SELECT sqlite_source_id()");
    let sync: i64 = db
        .pragma_query_value(None, "synchronous", |r| r.get(0))
        .unwrap();
    assert_eq!(sync, 2);
    println!(
        "sqlite_source {}",
        json!({"mode":mode,"source":source,"options":flags,"sync":sync})
    );
    let tx = db.transaction().unwrap();
    // No credentials, endpoints or network inputs. Only the local relationship
    // and alias tables are needed by the diagnostic/admission queries.
    for i in 1..=PEERS {
        let peer = format!("{i:08x}{i:056x}");
        tx.execute(
            "INSERT INTO relations (peer,direction,state,epoch,grant_id,operation_id)
             VALUES (?1,'outbound','active',1,?2,?3)",
            rusqlite::params![&peer, format!("{i:064x}"), format!("op-{i}")],
        )
        .unwrap();
        tx.execute(
            "INSERT INTO local_aliases (node_id,alias) VALUES (?1,?2)",
            rusqlite::params![peer, format!("bench-{i}")],
        )
        .unwrap();
    }
    tx.commit().unwrap();
    db.close().unwrap();
    let mut runtime = DaemonRuntime::initialize(Some(&home)).unwrap();
    runtime.publish_directory_at_startup().unwrap();
    assert_eq!(runtime.nodes().node_list().unwrap().len(), PEERS);
    (root, runtime)
}

#[derive(Default)]
struct Series {
    latency: Vec<u128>,
    errors: usize,
}

impl Series {
    fn percentile_us(&self, p: usize) -> Option<u128> {
        let i = (self.latency.len() * p).div_ceil(100).checked_sub(1)?;
        Some(self.latency[i].div_ceil(1000))
    }
}

fn batch(readers: usize, writers: usize, round: usize) {
    let (_dir, mut runtime) = fixture();
    let start = Arc::new(Barrier::new(readers + writers));
    let results = thread::scope(|scope| {
        let mut tasks = Vec::new();
        for lane in 0..readers + writers {
            let nodes = runtime.nodes();
            let sync = runtime.directory_sync();
            let mappings = runtime.tcp_mappings();
            let snapshot = runtime.services().current_snapshot();
            let start = Arc::clone(&start);
            tasks.push(scope.spawn(move || {
                let read = lane < readers;
                let width = if read { 4 } else { 2 };
                let iterations = if read {
                    SAMPLES * width / readers
                } else {
                    SAMPLES * width / writers
                };
                let peer = format!("{:08x}{:056x}", lane + 1, lane + 1);
                let store = nodes.store();
                let mut points = Vec::with_capacity(iterations);
                let run = |step: usize| {
                    let operation = (lane + step) % width + if read { 0 } else { 4 };
                    let started = Instant::now();
                    let ok = match operation {
                        0 => nodes.node_list().is_ok_and(|rows| rows.len() == PEERS),
                        1 => sync.active_outbound_grant(&peer).is_ok_and(|g| g.is_some()),
                        2 => sync.local_publication().is_ok_and(|d| d.is_some()),
                        3 => mappings.list_blocking().is_ok_and(|rows| rows.is_empty()),
                        4 => store
                            .lock()
                            .unwrap()
                            .insert_invite(
                                &format!("{lane:08x}{step:056x}"),
                                InviteMode::Outbound,
                                3600,
                                1,
                            )
                            .is_ok(),
                        _ => sync
                            .publish_shared(&format!("local-{lane}-{step}"), &snapshot)
                            .is_ok(),
                    };
                    (operation, started.elapsed().as_nanos(), ok)
                };
                start.wait();
                let mut warmup_errors = 0;
                for step in 0..WARMUP {
                    warmup_errors += usize::from(!run(step).2);
                }
                start.wait();
                let begin = Instant::now();
                for step in WARMUP..WARMUP + iterations {
                    points.push(run(step));
                }
                (begin, Instant::now(), warmup_errors, points)
            }));
        }
        tasks
            .into_iter()
            .map(|task| task.join().unwrap())
            .collect::<Vec<_>>()
    });
    let elapsed = results
        .iter()
        .map(|batch| batch.1)
        .max()
        .unwrap()
        .duration_since(results.iter().map(|batch| batch.0).min().unwrap());
    let mut series: [Series; 6] = std::array::from_fn(|_| Series::default());
    let mut warmup_errors = 0;
    for (_, _, errors, samples) in results {
        warmup_errors += errors;
        for (index, latency, ok) in samples {
            if ok {
                series[index].latency.push(latency);
            } else {
                series[index].errors += 1;
            }
        }
    }
    let log = runtime.home().root().join("logs/nexcabd.log");
    let stop = Instant::now();
    let closed = runtime.shutdown();
    let stop_us = stop.elapsed().as_micros();
    // Only emit the numeric scheduler summary, never the startup log or paths.
    let text = std::fs::read_to_string(log).unwrap();
    if let Some((_, summary)) = text
        .lines()
        .rev()
        .find_map(|line| line.split_once("sqlite: phases="))
    {
        println!(
            "sqlite_metrics readers={readers} writers={writers} round={round} phases={summary}"
        );
    }
    let mut total = 0;
    let mut errors = 0;
    for (label, mut data) in LABELS.into_iter().zip(series) {
        let count = data.latency.len();
        if count + data.errors == 0 {
            continue;
        }
        data.latency.sort_unstable();
        total += count;
        errors += data.errors;
        println!(
            "sqlite_sample {}",
            json!({
                "readers": readers, "writers": writers, "round": round, "operation": label,
                "success": count, "errors": data.errors, "p95_us": data.percentile_us(95),
                "p99_us": data.percentile_us(99), "max_us": data.percentile_us(100),
            })
        );
    }
    println!(
        "sqlite_batch {}",
        json!({
            "readers": readers, "writers": writers, "round": round, "success": total, "errors": errors,
            "warmup_errors": warmup_errors, "elapsed_us": elapsed.as_micros(),
            "success_per_s": total as f64 / elapsed.max(Duration::from_nanos(1)).as_secs_f64(),
            "stop_us": stop_us, "closed": closed.is_ok(),
        })
    );
    closed.unwrap();
    if readers <= 4 {
        assert_eq!(
            warmup_errors + errors,
            0,
            "normal-load requests must all succeed"
        );
    }
    assert!(total > 0);
}

#[test]
#[ignore = "manual short SQLite comparison on an isolated local volume"]
fn short_local_batches() {
    for round in 1..=3 {
        for (readers, writers) in [(1, 0), (4, 0), (4, 1), (8, 4)] {
            batch(readers, writers, round);
        }
    }
}
