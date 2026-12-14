//! nexcab command-line entry point.
//!
//! Started on demand; invokes the daemon via the local administration
//! interface and handles command parsing and presentation. The `status`
//! command reports the daemon state snapshot and uses distinct exit codes for
//! success, usage errors, a daemon that is not running, an incompatible
//! management protocol version, and failed admin requests.

use std::ffi::OsString;
use std::process::ExitCode;

use nexcab_client::{AdminClient, AdminError};
use nexcab_platform::{AdminEndpoint, IpcError};
use nexcab_protocol::admin::DaemonStatus;

const EXIT_OK: u8 = 0;
const EXIT_USAGE: u8 = 2;
const EXIT_NOT_RUNNING: u8 = 3;
const EXIT_INCOMPATIBLE_VERSION: u8 = 4;
const EXIT_REQUEST_FAILED: u8 = 5;

const USAGE: &str = "\
Usage: nexcab status
       nexcab --version
       nexcab --help

Commands:
  status         Query the running daemon status over the local admin endpoint

Options:
  --version      Print the software version and exit
  --help         Print this help and exit

Exit codes:
  0  success
  2  usage error
  3  daemon is not running
  4  incompatible management protocol version
  5  admin request failed
";

enum Command {
    Status,
    Version,
    Help,
}

fn parse_args(args: &[OsString]) -> Result<Command, String> {
    match args {
        [] => Err("missing command".to_owned()),
        [argument] => match argument.to_string_lossy().as_ref() {
            "status" => Ok(Command::Status),
            "--version" => Ok(Command::Version),
            "--help" | "-h" => Ok(Command::Help),
            other => Err(format!("unknown command or option: {other}")),
        },
        _ => Err("unexpected extra arguments".to_owned()),
    }
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match parse_args(&args) {
        Ok(Command::Version) => {
            println!("nexcab {}", env!("CARGO_PKG_VERSION"));
            ExitCode::from(EXIT_OK)
        }
        Ok(Command::Help) => {
            print!("{USAGE}");
            ExitCode::from(EXIT_OK)
        }
        Ok(Command::Status) => run_status(),
        Err(message) => {
            eprintln!("nexcab: {message}");
            eprint!("{USAGE}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn run_status() -> ExitCode {
    let endpoint = match AdminEndpoint::default_for_user() {
        Ok(endpoint) => endpoint,
        Err(error) => {
            eprintln!("nexcab: admin request failed: {error}");
            return ExitCode::from(EXIT_REQUEST_FAILED);
        }
    };
    let mut client = match AdminClient::connect(&endpoint) {
        Ok(client) => client,
        Err(error) => return report_error(error),
    };
    match client.status() {
        Ok(status) => {
            print_status(&status);
            ExitCode::from(EXIT_OK)
        }
        Err(error) => report_error(error),
    }
}

fn report_error(error: AdminError) -> ExitCode {
    match error {
        AdminError::Ipc(IpcError::NotRunning) => {
            eprintln!("nexcab: daemon is not running");
            ExitCode::from(EXIT_NOT_RUNNING)
        }
        AdminError::IncompatibleVersion { client, daemon } => {
            eprintln!(
                "nexcab: incompatible management protocol version (client {client}, daemon {daemon})"
            );
            ExitCode::from(EXIT_INCOMPATIBLE_VERSION)
        }
        other => {
            eprintln!("nexcab: admin request failed: {other}");
            ExitCode::from(EXIT_REQUEST_FAILED)
        }
    }
}

fn print_status(status: &DaemonStatus) {
    println!("daemon: running");
    println!("software_version: {}", status.software_version);
    println!("node_id: {}", status.node_id);
    println!("schema_version: {}", status.schema_version);
}
