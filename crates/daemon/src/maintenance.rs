//! Offline package operations. None of these paths initialize the resident daemon.
mod archive;
mod arguments;
mod backup;
mod config;
mod database;
mod files;
#[cfg(all(test, target_os = "linux"))]
mod fixture;
mod ledger;
mod operation;
mod paths;
mod preflight;
mod recovery;
mod restore;
mod service;
mod stage;
mod switch;
#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::{Value, json};
use socket2::{Domain, Protocol, Socket, Type};

use arguments::Options;
use files::*;
use ledger::*;
use paths::*;

// This identifier is part of existing ledgers and backup ownership records.
const TOOL: &str = "nexcab update";
const APPLICATION_ID: u32 = 0x4e584342;
const V1_TABLES: &[&str] = &[
    "local_identity",
    "local_aliases",
    "directory_snapshots",
    "peers",
    "relations",
    "invites",
    "enrollment_operations",
    "grant_tombstones",
    "local_directory_publications",
    "remote_directory_watermarks",
    "remote_directory_projections",
    "peer_dial_addresses",
    "tcp_mappings",
];
const LOCAL_ALIASES_INDEX: &str = "local_aliases_alias_unique";
const SIDECARS: &[&str] = &["-wal", "-shm", "-journal"];
const GUARD: &str = ".nexcab-upgrade-incomplete";

#[derive(Debug)]
struct Package {
    dir: PathBuf,
    manifest: Value,
}

#[derive(Debug, Clone, Default)]
struct Preflight {
    checks: Vec<Value>,
    path_kind: String,
    node_id: String,
    db_info: Value,
    config: Value,
    service: Value,
    source_version: String,
    target_version: String,
    declaration: Value,
    backup_dir: PathBuf,
    old_program: PathBuf,
}

#[derive(Debug)]
struct Error {
    code: u8,
    message: String,
    show_usage: bool,
}

impl Error {
    fn with_usage(mut self) -> Self {
        self.show_usage = true;
        self
    }
}

type Result<T> = std::result::Result<T, Error>;

fn error(code: u8, message: impl Into<String>) -> Error {
    Error {
        code,
        message: message.into(),
        show_usage: false,
    }
}
fn rejected(message: impl Into<String>) -> Error {
    error(2, message)
}
fn blocked(message: impl Into<String>) -> Error {
    error(3, message)
}
fn manual(message: impl Into<String>) -> Error {
    error(4, message)
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        blocked(e.to_string())
    }
}
impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        blocked(e.to_string())
    }
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        blocked(e.to_string())
    }
}

fn string<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| rejected(format!("missing or invalid {key}")))
}

fn parse_config(path: &Path) -> Result<Value> {
    config::parse(path).ok_or_else(|| rejected("configuration parsing failed"))
}

fn verify_db(path: &Path) -> Result<Value> {
    database::verify(path).map_err(|_| rejected("database verification failed"))
}

fn db_digest(path: &Path) -> Result<Value> {
    database::digest(path).map_err(|_| blocked("database digest failed"))
}

fn db_backup(source: &Path, destination: &Path) -> Result<()> {
    new_file(destination, 0o600)?;
    database::backup(source, destination).map_err(|_| blocked("database backup failed"))?;
    fs::OpenOptions::new()
        .write(true)
        .open(destination)?
        .sync_all()?;
    Ok(())
}

fn port_free(host: &str, port: &str) -> io::Result<bool> {
    let invalid_address = || io::Error::from(io::ErrorKind::InvalidInput);
    let port: u16 = port.parse().map_err(|_| invalid_address())?;
    let address: SocketAddr = if host.contains(':') {
        format!("[{host}]:{port}").parse()
    } else {
        format!("{host}:{port}").parse()
    }
    .map_err(|_| invalid_address())?;
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    Ok(socket.bind(&address.into()).is_ok())
}

fn dispatch(args: &[OsString], report: &mut Value) -> Result<u8> {
    let options = Options::parse(args).map_err(Error::with_usage)?;
    report["mode"] = json!(options.mode());
    if options.status {
        ledger::status(&options, report)
    } else if options.recover {
        recovery::recover(&options, report)
    } else if options.restore_backup.is_some() {
        restore::restore(&options, report)
    } else {
        operation::upgrade(&options, report)
    }
}

pub(super) fn run(args: &[OsString]) -> ExitCode {
    ExitCode::from(execute(args))
}

fn execute(args: &[OsString]) -> u8 {
    let json_output = args.iter().any(|a| a == "--json");
    let mut report = json!({"tool": TOOL});
    let code = match dispatch(args, &mut report) {
        Ok(code) => code,
        Err(error) if error.show_usage && !json_output => {
            let message = error.message.replace(char::is_control, " ");
            let _ = writeln!(
                io::stderr().lock(),
                "nexcab update: {message}\nRun 'nexcab update --help' for usage."
            );
            return error.code;
        }
        Err(error) => {
            report["message"] = json!(error.message);
            error.code
        }
    };
    report["exit_class"] = json!(code);
    let result = if json_output {
        writeln!(io::stdout().lock(), "{report:#}")
    } else {
        let message = report["message"].as_str().unwrap_or("operation failed");
        if code == 0 {
            writeln!(io::stdout().lock(), "nexcab update: {message}").and_then(|()| {
                for check in report["checks"].as_array().into_iter().flatten() {
                    if check["status"] != "ok" {
                        writeln!(
                            io::stdout().lock(),
                            "  {}: {}: {}",
                            check["status"].as_str().unwrap_or_default(),
                            check["name"].as_str().unwrap_or_default(),
                            check["detail"].as_str().unwrap_or_default()
                        )?;
                    }
                }
                Ok(())
            })
        } else {
            writeln!(io::stderr().lock(), "nexcab update: {message}")
        }
    };
    if result.is_err() && code == 0 {
        1
    } else {
        code
    }
}

pub(super) fn check_ledger(args: &[OsString]) -> ExitCode {
    if let [file, prefix] = args
        && ledger::completed(Path::new(file), Path::new(prefix))
    {
        return ExitCode::SUCCESS;
    }
    ExitCode::from(2)
}

pub(super) fn extract(args: &[OsString]) -> ExitCode {
    if let [source, expected, target] = args
        && let Some(digest) = expected.to_str()
    {
        match archive::extract(Path::new(source), digest, Path::new(target)) {
            Ok(_) => return ExitCode::SUCCESS,
            Err(e) => eprintln!("package verification failed: {e}"),
        }
    }
    ExitCode::from(2)
}
