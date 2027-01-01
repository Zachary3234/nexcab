use std::collections::BTreeSet;
use std::net::TcpListener;
use std::sync::Mutex;

pub fn free_port() -> u16 {
    free_port_on("127.0.0.1")
}

pub fn free_port_on(loopback: &str) -> u16 {
    static SELECTED: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());

    let probe = TcpListener::bind((loopback, 0)).expect("probe free loopback port");
    let address = probe.local_addr().expect("loopback probe address");
    let mut selected = SELECTED.lock().expect("selected ports");
    let port = address.port();
    if !reserved(port) && selected.insert(port) {
        return port;
    }

    // A sequential ephemeral allocator can return many reserved ports in a row.
    // Confirm individual candidates on the same loopback address instead.
    let fallback = fallback_port(port, &selected, |candidate| {
        TcpListener::bind((address.ip(), candidate)).is_ok()
    });
    if let Some(port) = fallback {
        // Remember the selection after the probe is dropped. The daemon
        // takes ownership of its sockets when it starts.
        selected.insert(port);
    }
    drop(selected);
    fallback.unwrap_or_else(|| panic!("no distinct test port available on {loopback}"))
}

fn reserved(port: u16) -> bool {
    matches!(port, 5022 | 5080 | 50000..=50999)
}

fn fallback_port(
    start: u16,
    selected: &BTreeSet<u16>,
    mut bindable: impl FnMut(u16) -> bool,
) -> Option<u16> {
    // Visit each unprivileged port at most once and bound actual bind attempts.
    let start = start.max(1023);
    (start..=u16::MAX)
        .skip(1)
        .chain(1024..start)
        .filter(|port| !reserved(*port) && !selected.contains(port))
        .take(100)
        .find(|port| bindable(*port))
}

#[test]
fn fallback_skips_reserved_selected_and_busy_ports() {
    let selected = BTreeSet::from([51000, 51002]);
    let mut attempted = Vec::new();
    let port = fallback_port(50000, &selected, |port| {
        attempted.push(port);
        port == 51003
    });
    assert_eq!(port, Some(51003));
    assert_eq!(attempted, [51001, 51003]);
}

#[test]
fn fallback_wraps_and_limits_bind_attempts() {
    let mut attempted = Vec::new();
    let port = fallback_port(u16::MAX, &BTreeSet::new(), |port| {
        attempted.push(port);
        false
    });
    assert_eq!(port, None);
    assert_eq!(attempted, (1024..1124).collect::<Vec<_>>());
}
