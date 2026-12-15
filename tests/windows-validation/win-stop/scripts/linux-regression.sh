#!/bin/sh
# Linux regression driver for CAB-008-WIN-STOP; records each command exit code and log.
set -eu
root="${1:?usage: linux-regression.sh <repo-root> <log-dir>}"
logs="${2:?usage: linux-regression.sh <repo-root> <log-dir>}"
mkdir -p "$logs"
export PATH="$HOME/.cargo/bin:$PATH"
cd "$root"
run_step() {
    name="$1"
    shift
    set +e
    "$@" >"$logs/linux-$name.log" 2>&1
    code=$?
    set -e
    echo "STEP $name EXIT=$code"
    if [ "$code" -ne 0 ]; then
        echo "linux step $name failed" >&2
        exit "$code"
    fi
}
run_step fmt cargo fmt --all -- --check
run_step check cargo check --workspace --locked
run_step clippy cargo clippy --workspace --all-targets --locked -- -D warnings
run_step build cargo build --workspace --locked
run_step test cargo test --workspace --locked --no-fail-fast
run_step daemon-e2e-tests cargo test -p nexcab-daemon --locked --test gateway_daemon_e2e --test admin_daemon_e2e -- --test-threads=1
