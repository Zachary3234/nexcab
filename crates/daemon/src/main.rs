//! nexcabd daemon entry point.
//!
//! Parses command-line arguments and delegates the resident daemon lifecycle to
//! `nexcab_daemon::app::run_daemon`.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

use nexcab_daemon::app::run_daemon;

mod maintenance;

const EXIT_OK: u8 = 0;
const EXIT_USAGE: u8 = 2;

const USAGE: &str = "\
Usage: nexcabd [--home <path>]
       nexcabd --version
       nexcabd --help

Options:
  --home <path>  Override the runtime home directory (NEXCAB_HOME also applies)
  --version      Print the software version and exit
  --help         Print this help and exit
";

enum Command {
    Run { home: Option<PathBuf> },
    Version,
    Help,
}

fn parse_args(args: &[OsString]) -> Result<Command, String> {
    let mut home: Option<PathBuf> = None;
    let mut index = 0usize;
    while index < args.len() {
        let argument = args[index].to_string_lossy();
        match argument.as_ref() {
            "--version" => return Ok(Command::Version),
            "--help" | "-h" => return Ok(Command::Help),
            "--home" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err("option --home requires a path value".to_owned());
                };
                if home.is_some() {
                    return Err("option --home was provided more than once".to_owned());
                }
                home = Some(PathBuf::from(value));
            }
            other if other.starts_with("--home=") => {
                if home.is_some() {
                    return Err("option --home was provided more than once".to_owned());
                }
                let value = &other["--home=".len()..];
                if value.is_empty() {
                    return Err("option --home requires a non-empty path".to_owned());
                }
                home = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        index += 1;
    }
    Ok(Command::Run { home })
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if let Some((command, args)) = args.split_first() {
        match command.to_str() {
            Some("--upgrade-worker") => return maintenance::run(args),
            Some("--check-upgrade-ledger") => return maintenance::check_ledger(args),
            Some("--extract-package") => return maintenance::extract(args),
            _ => {}
        }
    }
    match parse_args(&args) {
        Ok(Command::Version) => {
            println!("{}", nexcab_platform::version_line("nexcabd"));
            ExitCode::from(EXIT_OK)
        }
        Ok(Command::Help) => {
            print!("{USAGE}");
            ExitCode::from(EXIT_OK)
        }
        Ok(Command::Run { home }) => run_daemon(home),
        Err(message) => {
            eprintln!("nexcabd: {message}");
            eprint!("{USAGE}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}
