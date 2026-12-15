//! Cross-machine CAB-003 SSH transport validation probe.
//!
//! Roles:
//! - `keygen`: writes a fresh node identity private key and prints its public key.
//! - `listen` (passive node): binds, accepts one session, then drives the
//!   symmetric multi-stream scenario.
//! - `dial` (active node): dials the peer and drives the same scenario.
//! - `dial-negative`: expects a bounded failure when dialing an unreachable
//!   endpoint.
//!
//! Close observation distinguishes normal EOF from read errors, timeouts, and
//! write failures; only a matching normal EOF counts as an expected stream
//! closure. Every stream operation and scenario wait is bounded by a deadline.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use nexcab_transport::{
    ClientConfig, NodeKeypair, ServerConfig, TransportListener, TransportSession, TransportStream,
    dial,
};
use russh::keys::PublicKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::time::timeout;

const IO_BOUND: Duration = Duration::from_secs(20);
const SCENARIO_BOUND: Duration = Duration::from_secs(90);
const PAYLOAD_LEN: usize = 64 * 1024;

/// Why one echo task ended.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EchoEnd {
    /// Stream header received by the echo task (`NAME:<id>`), or a placeholder.
    id: String,
    /// One of `eof`, `header_eof`, `header_timeout`, `read_error`,
    /// `read_timeout`, `write_error`.
    reason: &'static str,
}

fn payload(tag: &str) -> Vec<u8> {
    let seed = format!("{tag}-payload-").into_bytes();
    seed.iter().cycle().take(PAYLOAD_LEN).copied().collect()
}

struct Report {
    lines: Vec<String>,
    failed: usize,
}

impl Report {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            failed: 0,
        }
    }
    fn case(&mut self, name: &str, ok: bool, detail: &str) {
        if !ok {
            self.failed += 1;
        }
        let line = format!(
            "CASE {} {} {}",
            name,
            if ok { "PASS" } else { "FAIL" },
            detail
        );
        println!("{line}");
        self.lines.push(line);
    }
    fn note(&mut self, text: &str) {
        println!("NOTE {text}");
        self.lines.push(format!("NOTE {text}"));
    }
}

/// Reads one `\n`-terminated line with a bound, classifying failures.
async fn read_line(stream: &mut TransportStream, bound: Duration) -> Result<String, &'static str> {
    let mut out = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match timeout(bound, stream.read(&mut byte)).await {
            Err(_) => return Err("read_timeout"),
            Ok(Err(_)) => return Err("read_error"),
            Ok(Ok(0)) => return Err("eof"),
            Ok(Ok(_)) => {
                out.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
                if out.len() > 512 {
                    return Err("read_error");
                }
            }
        }
    }
    String::from_utf8(out).map_err(|_| "read_error")
}

async fn write_all(stream: &mut TransportStream, bytes: &[u8]) -> Result<(), &'static str> {
    match timeout(IO_BOUND, stream.write_all(bytes)).await {
        Err(_) => Err("write_timeout"),
        Ok(Err(_)) => Err("write_error"),
        Ok(Ok(())) => match timeout(IO_BOUND, stream.flush()).await {
            Err(_) => Err("write_timeout"),
            Ok(Err(_)) => Err("write_error"),
            Ok(Ok(())) => Ok(()),
        },
    }
}

/// Echoes one peer-opened stream and reports how it ended.
async fn echo_stream(mut stream: TransportStream, done: mpsc::UnboundedSender<EchoEnd>) {
    let header = match read_line(&mut stream, IO_BOUND).await {
        Ok(line) => line.trim_end().to_owned(),
        Err("eof") => {
            let _ = done.send(EchoEnd {
                id: "<abrupt>".to_owned(),
                reason: "header_eof",
            });
            return;
        }
        Err("read_timeout") => {
            let _ = done.send(EchoEnd {
                id: "<abrupt>".to_owned(),
                reason: "header_timeout",
            });
            return;
        }
        Err(_) => {
            let _ = done.send(EchoEnd {
                id: "<abrupt>".to_owned(),
                reason: "read_error",
            });
            return;
        }
    };
    let reply = format!("ECHO:{header}\n");
    if write_all(&mut stream, reply.as_bytes()).await.is_err() {
        let _ = done.send(EchoEnd {
            id: header,
            reason: "write_error",
        });
        return;
    }
    let mut buffer = vec![0u8; 16 * 1024];
    let reason = loop {
        match timeout(Duration::from_secs(60), stream.read(&mut buffer)).await {
            Err(_) => break "read_timeout",
            Ok(Err(_)) => break "read_error",
            Ok(Ok(0)) => break "eof",
            Ok(Ok(n)) => {
                if write_all(&mut stream, &buffer[..n]).await.is_err() {
                    break "write_error";
                }
            }
        }
    };
    let _ = done.send(EchoEnd {
        id: header,
        reason,
    });
}

async fn roundtrip(stream: &mut TransportStream, id: &str) -> Result<usize, String> {
    let started = Instant::now();
    write_all(stream, format!("NAME:{id}\n").as_bytes())
        .await
        .map_err(|reason| format!("write header: {reason}"))?;
    let data = payload(id);
    write_all(stream, &data)
        .await
        .map_err(|reason| format!("write body: {reason}"))?;
    let line = read_line(stream, IO_BOUND)
        .await
        .map_err(|reason| format!("read echo header: {reason}"))?;
    let expected = format!("ECHO:NAME:{id}");
    if line.trim_end() != expected {
        return Err(format!("unexpected echo header {line:?}"));
    }
    let mut got = vec![0u8; data.len()];
    match timeout(IO_BOUND, stream.read_exact(&mut got)).await {
        Err(_) => return Err("read echo body: read_timeout".to_owned()),
        Ok(Err(error)) => return Err(format!("read echo body: {error}")),
        Ok(Ok(_)) => {}
    }
    if got != data {
        return Err("echo body mismatch".to_owned());
    }
    Ok(started.elapsed().as_millis() as usize)
}

async fn raw_echo_roundtrip(stream: &mut TransportStream, id: &str) -> Result<usize, String> {
    let data = payload(id);
    write_all(stream, &data)
        .await
        .map_err(|reason| format!("write raw body: {reason}"))?;
    let mut got = vec![0u8; data.len()];
    match timeout(IO_BOUND, stream.read_exact(&mut got)).await {
        Err(_) => return Err("raw echo read_timeout".to_owned()),
        Ok(Err(error)) => return Err(format!("raw echo error: {error}")),
        Ok(Ok(_)) => {}
    }
    if got != data {
        return Err("raw echo mismatch".to_owned());
    }
    Ok(data.len())
}

async fn wait_key(path: &PathBuf) -> PublicKey {
    let deadline = Instant::now() + Duration::from_secs(300);
    loop {
        if let Ok(text) = std::fs::read_to_string(path) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return PublicKey::from_openssh(trimmed).expect("parse peer public key");
            }
        }
        assert!(Instant::now() < deadline, "peer public key timeout");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_for_end(
    done_rx: &mut mpsc::UnboundedReceiver<EchoEnd>,
    finished: &mut Vec<EchoEnd>,
    expected: &[String],
    deadline: Instant,
) {
    while Instant::now() < deadline
        && !expected
            .iter()
            .all(|want| finished.iter().any(|end| &end.id == want && end.reason == "eof"))
    {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, done_rx.recv()).await {
            Ok(Some(end)) => finished.push(end),
            _ => break,
        }
    }
}

async fn run_scenario(mut session: TransportSession, side: &str, report: &mut Report) {
    let peer_side = if side == "dialer" { "listener" } else { "dialer" };
    let scenario_deadline = Instant::now() + SCENARIO_BOUND;
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<EchoEnd>();

    // Phase A: both sides open their own two streams without waiting for each
    // other (channels queue on the peer session).
    let opened = timeout(IO_BOUND, async {
        tokio::join!(session.open_stream(), session.open_stream())
    })
    .await
    .expect("open own streams timeout");
    let mut own_a1 = opened.0.expect("open own a1");
    let mut own_a2 = opened.1.expect("open own a2");
    report.note(&format!("{side} opened own streams a1,a2"));

    // Accept and echo the peer's two streams.
    let mut peer_streams = Vec::new();
    for index in 0..2 {
        let stream = timeout(IO_BOUND, session.accept_stream())
            .await
            .expect("peer stream accept timeout")
            .expect("peer stream closed before accept");
        peer_streams.push(stream);
        report.note(&format!("{side} accepted peer stream #{index}"));
    }
    for stream in peer_streams {
        let tx = done_tx.clone();
        tokio::spawn(echo_stream(stream, tx));
    }

    // Concurrent bidirectional business flows on the single session.
    let own_a1_id = format!("{side}-a1");
    let own_a2_id = format!("{side}-a2");
    let (r1, r2) = tokio::join!(
        roundtrip(&mut own_a1, &own_a1_id),
        roundtrip(&mut own_a2, &own_a2_id),
    );
    report.case(
        "own_stream_a1_roundtrip",
        r1.is_ok(),
        &format!("ms={:?} err={:?}", r1.as_ref().ok(), r1.as_ref().err()),
    );
    report.case(
        "own_stream_a2_roundtrip",
        r2.is_ok(),
        &format!("ms={:?} err={:?}", r2.as_ref().ok(), r2.as_ref().err()),
    );

    // Phase B: close one stream; the peer must observe a normal EOF (not an
    // error, timeout, or write failure) while the other stream stays usable.
    let closed_started = Instant::now();
    drop(own_a1);
    let mut finished: Vec<EchoEnd> = Vec::new();
    let expected_closed = format!("NAME:{peer_side}-a1");
    let close_deadline = (Instant::now() + Duration::from_secs(20)).min(scenario_deadline);
    while Instant::now() < close_deadline {
        match timeout(
            close_deadline.saturating_duration_since(Instant::now()),
            done_rx.recv(),
        )
        .await
        {
            Ok(Some(end)) => {
                report.note(&format!(
                    "{side} echo ended id={} reason={}",
                    end.id, end.reason
                ));
                let matched = end.id == expected_closed;
                finished.push(end);
                if matched {
                    break;
                }
            }
            _ => break,
        }
    }
    let close_end = finished
        .iter()
        .find(|end| end.id == expected_closed)
        .cloned();
    report.case(
        "closed_stream_observed_as_eof",
        matches!(&close_end, Some(end) if end.reason == "eof"),
        &format!(
            "ms={} end={:?}",
            closed_started.elapsed().as_millis(),
            close_end
        ),
    );

    let after_id = format!("{side}-a2-after-close");
    let r_after = raw_echo_roundtrip(&mut own_a2, &after_id).await;
    report.case(
        "remaining_stream_still_works",
        r_after.is_ok(),
        &format!(
            "bytes={:?} err={:?}",
            r_after.as_ref().ok(),
            r_after.as_ref().err()
        ),
    );

    // Phase C: each side opens an abrupt stream (closed before any header) and
    // then a fresh stream. Channels arrive in open order on both sides, so the
    // first accepted peer stream is the abrupt one and the second is fresh.
    let abrupt = timeout(IO_BOUND, session.open_stream())
        .await
        .expect("open abrupt stream timeout")
        .expect("open abrupt stream");
    drop(abrupt);
    let mut fresh = timeout(IO_BOUND, session.open_stream())
        .await
        .expect("open fresh stream timeout")
        .expect("open fresh stream");
    let peer_abrupt = timeout(IO_BOUND, session.accept_stream())
        .await
        .expect("abrupt peer stream accept timeout")
        .expect("abrupt peer stream closed before accept");
    let tx = done_tx.clone();
    tokio::spawn(echo_stream(peer_abrupt, tx));
    let peer_fresh = timeout(IO_BOUND, session.accept_stream())
        .await
        .expect("fresh peer stream accept timeout")
        .expect("peer fresh stream closed before accept");
    let tx = done_tx.clone();
    tokio::spawn(echo_stream(peer_fresh, tx));

    let abrupt_deadline = (Instant::now() + Duration::from_secs(15)).min(scenario_deadline);
    while Instant::now() < abrupt_deadline
        && !finished
            .iter()
            .any(|end| end.reason == "header_eof" && end.id == "<abrupt>")
    {
        match timeout(
            abrupt_deadline.saturating_duration_since(Instant::now()),
            done_rx.recv(),
        )
        .await
        {
            Ok(Some(end)) => {
                report.note(&format!(
                    "{side} echo ended id={} reason={}",
                    end.id, end.reason
                ));
                finished.push(end);
            }
            _ => break,
        }
    }
    report.case(
        "abrupt_stream_closed_before_header_is_eof",
        finished
            .iter()
            .any(|end| end.reason == "header_eof" && end.id == "<abrupt>"),
        &format!(
            "observed={:?}",
            finished
                .iter()
                .filter(|end| end.id == "<abrupt>")
                .map(|end| end.reason)
                .collect::<Vec<_>>()
        ),
    );
    report.case(
        "session_still_open_after_abrupt_stream",
        !session.is_closed(),
        &format!("closed={}", session.is_closed()),
    );

    let fresh_id = format!("{side}-b1");
    let r_fresh = roundtrip(&mut fresh, &fresh_id).await;
    report.case(
        "fresh_stream_after_close",
        r_fresh.is_ok(),
        &format!(
            "ms={:?} err={:?}",
            r_fresh.as_ref().ok(),
            r_fresh.as_ref().err()
        ),
    );
    report.case(
        "session_still_open",
        !session.is_closed(),
        &format!("closed={}", session.is_closed()),
    );

    // Phase E: drop the session and verify the peer's remaining streams observe
    // a normal EOF in bounded time. A short symmetric pause gives the slower
    // peer time to finish its own fresh-stream roundtrip before either closes.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    drop(own_a2);
    drop(fresh);
    drop(session);
    let expected_remaining = [
        format!("NAME:{peer_side}-a2"),
        format!("NAME:{peer_side}-b1"),
    ];
    let wait_deadline = (Instant::now() + Duration::from_secs(20)).min(scenario_deadline);
    wait_for_end(&mut done_rx, &mut finished, &expected_remaining, wait_deadline).await;
    let observed = expected_remaining
        .iter()
        .filter(|want| finished.iter().any(|end| &end.id == *want && end.reason == "eof"))
        .count();
    report.case(
        "peer_streams_closed_with_eof",
        observed == expected_remaining.len(),
        &format!(
            "observed={observed}/{} reasons={:?}",
            expected_remaining.len(),
            finished
                .iter()
                .map(|end| format!("{}:{}", end.id, end.reason))
                .collect::<Vec<_>>()
        ),
    );
    let unexpected = finished
        .iter()
        .filter(|end| end.reason != "eof" && end.reason != "header_eof")
        .count();
    report.case(
        "no_unclassified_echo_errors",
        unexpected == 0,
        &format!("unexpected={unexpected}"),
    );
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!(
            "usage: transport-probe <keygen|listen|dial|dial-negative> --key-out P --peer-key P [--port N] [--addr H:P] [--result P]"
        );
        std::process::exit(2);
    }
    let role = args[0].clone();
    let mut map = BTreeMap::new();
    let mut index = 1;
    while index < args.len() {
        if let Some(key) = args[index].strip_prefix("--") {
            if index + 1 < args.len() {
                map.insert(key.to_owned(), args[index + 1].clone());
                index += 2;
                continue;
            }
        }
        index += 1;
    }

    if role == "keygen" {
        let key_out = PathBuf::from(map.get("key-out").expect("--key-out"));
        let keypair = NodeKeypair::generate().expect("generate node keypair");
        let mut pem = Vec::new();
        keypair.write_openssh(&mut pem).expect("encode private key");
        std::fs::write(&key_out, pem).expect("write private key");
        let public_line = keypair
            .public_key()
            .to_openssh()
            .expect("encode public key");
        println!("{public_line}");
        println!("NODE_ID keygen {}", keypair.node_id());
        println!("FINGERPRINT keygen {}", keypair.fingerprint());
        return;
    }

    let peer_key_path = PathBuf::from(map.get("peer-key").expect("--peer-key"));
    let result_path = map.get("result").map(PathBuf::from);

    let keypair = match map.get("identity") {
        Some(path) => {
            let pem = std::fs::read(path).expect("read identity file");
            NodeKeypair::from_openssh(&pem).expect("parse identity")
        }
        None => {
            let key_out = PathBuf::from(map.get("key-out").expect("--key-out"));
            let keypair = NodeKeypair::generate().expect("generate node keypair");
            let public_line = keypair
                .public_key()
                .to_openssh()
                .expect("encode public key");
            std::fs::write(&key_out, public_line).expect("write public key");
            keypair
        }
    };
    println!("NODE_ID {role} {}", keypair.node_id());
    println!("FINGERPRINT {role} {}", keypair.fingerprint());

    let mut report = Report::new();
    match role.as_str() {
        "listen" => {
            let port: u16 = map
                .get("port")
                .map(|value| value.parse().expect("port"))
                .unwrap_or(0);
            let peer = wait_key(&peer_key_path).await;
            let listener = TransportListener::bind(
                SocketAddr::from(([0, 0, 0, 0], port)),
                ServerConfig::new(keypair.private_key().clone(), vec![peer]),
            )
            .await
            .expect("bind transport listener");
            let bound = listener.local_addr().expect("local addr");
            println!("LISTENING {bound}");
            let session = timeout(Duration::from_secs(300), listener.accept())
                .await
                .expect("accept timeout")
                .expect("accept session");
            println!("SESSION_ESTABLISHED listen");
            report.note("session_established");
            run_scenario(session, "listener", &mut report).await;
            report.case(
                "accepted_connections",
                listener.accepted_connections() == 1,
                &format!("accepted={}", listener.accepted_connections()),
            );
        }
        "dial" => {
            let addr: SocketAddr = map.get("addr").expect("--addr").parse().expect("addr");
            let peer = wait_key(&peer_key_path).await;
            // Retry until the passive side has bound its listener (it waits for
            // this side's public key file first).
            let dial_deadline = Instant::now() + Duration::from_secs(120);
            let session = loop {
                let config = ClientConfig::new(keypair.private_key().clone(), peer.clone());
                match timeout(Duration::from_secs(10), dial(addr, config)).await {
                    Ok(Ok(session)) => break session,
                    Ok(Err(error)) => {
                        if Instant::now() >= dial_deadline {
                            panic!("dial failed: {error:?}");
                        }
                        tokio::time::sleep(Duration::from_millis(300)).await;
                    }
                    Err(_) => {
                        if Instant::now() >= dial_deadline {
                            panic!("dial timeout");
                        }
                    }
                }
            };
            println!("SESSION_ESTABLISHED dial");
            report.note("session_established");
            run_scenario(session, "dialer", &mut report).await;
        }
        "dial-negative" => {
            let addr: SocketAddr = map.get("addr").expect("--addr").parse().expect("addr");
            let peer = wait_key(&peer_key_path).await;
            let config = ClientConfig::new(keypair.private_key().clone(), peer);
            let started = Instant::now();
            let outcome = timeout(Duration::from_secs(10), dial(addr, config)).await;
            let ok = matches!(outcome, Ok(Err(_)));
            report.case(
                "dial_unreachable_endpoint_fails_bounded",
                ok,
                &format!(
                    "outcome={:?} ms={}",
                    match &outcome {
                        Ok(Ok(_)) => "unexpected_success".to_owned(),
                        Ok(Err(error)) => format!("error:{error:?}"),
                        Err(_) => "timeout".to_owned(),
                    },
                    started.elapsed().as_millis()
                ),
            );
        }
        other => {
            eprintln!("unknown role {other}");
            std::process::exit(2);
        }
    }
    report.note(&format!("FAILED_CASES={}", report.failed));
    if let Some(path) = result_path {
        std::fs::write(path, report.lines.join("\n") + "\n").expect("write result file");
    }
    std::process::exit(if report.failed == 0 { 0 } else { 1 });
}
