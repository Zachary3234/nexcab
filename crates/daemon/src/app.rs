//! Daemon application core shared by the `nexcabd` binary and test drivers.
//!
//! Runs runtime initialization, local admin binding, gateway thread startup
//! handshake, management serving, unified stop coordination and final release.
//!
//! Behavior is grouped into signals, startup, serving and shutdown modules;
//! test hooks and the large test suites live in separate files.

#[cfg(all(test, unix))]
mod r5_tests;
mod serve;
mod shutdown;
mod signals;
mod startup;
#[cfg(test)]
pub(crate) mod test_hooks;
#[cfg(all(test, unix))]
mod tests;
#[cfg(all(test, windows))]
mod windows_tests;

pub(crate) use signals::shutdown_requested;
pub use startup::run_daemon;

const EXIT_OK: u8 = 0;
const EXIT_FAILURE: u8 = 1;
