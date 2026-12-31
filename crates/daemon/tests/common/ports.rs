use std::collections::BTreeSet;
use std::net::TcpListener;
use std::sync::Mutex;

pub fn free_port() -> u16 {
    free_port_on("127.0.0.1")
}

pub fn free_port_on(loopback: &str) -> u16 {
    static SELECTED: Mutex<BTreeSet<u16>> = Mutex::new(BTreeSet::new());

    for _ in 0..100 {
        let probe = TcpListener::bind((loopback, 0)).expect("probe free loopback port");
        let port = probe.local_addr().expect("loopback probe address").port();

        // Keep the default listeners and TCP mapping pool available to other tests.
        if matches!(port, 5022 | 5080 | 50000..=50999) {
            continue;
        }

        // Remember selections for this test binary after the probe is dropped.
        // A daemon takes ownership of its sockets when it starts.
        if SELECTED.lock().expect("selected ports").insert(port) {
            return port;
        }
    }

    panic!("no distinct test port available on {loopback}");
}
