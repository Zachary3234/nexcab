//! nexcab command-line entry point.
//!
//! Started on demand; invokes the daemon via the local administration
//! interface and handles command parsing and presentation. `status` reports the
//! daemon state snapshot and uses distinct exit codes for success, usage
//! errors, a daemon that is not running, an incompatible management protocol
//! version, and failed admin requests. The interface supports service registration
//! commands (`service add|update|remove|enable|disable|show|list`) and
//! `reload`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nexcab_client::{AdminClient, AdminError};
use nexcab_platform::{AdminEndpoint, IpcError};
use nexcab_protocol::admin::{
    DaemonStatus, ServiceChange, ServiceGroupView, ServiceHealthCheck, ServiceListResult,
};

const EXIT_OK: u8 = 0;
const EXIT_USAGE: u8 = 2;
const EXIT_NOT_RUNNING: u8 = 3;
const EXIT_INCOMPATIBLE_VERSION: u8 = 4;
const EXIT_REQUEST_FAILED: u8 = 5;

const USAGE: &str = "\
Usage: nexcab status
       nexcab service add <FILE>
       nexcab service update <FILE>
       nexcab service remove <GROUP>
       nexcab service enable <GROUP>
       nexcab service disable <GROUP>
       nexcab service show <GROUP>
       nexcab service list
       nexcab reload
       nexcab --version
       nexcab --help

Commands:
  status                       Query the running daemon status
  service add <FILE>           Import a service group from services/<group>.toml
  service update <FILE>        Replace a service group from a TOML file
  service remove <GROUP>       Remove a service group
  service enable <GROUP>       Enable a service group
  service disable <GROUP>      Disable a service group
  service show <GROUP>         Show one service group from the current snapshot
  service list                 List service groups from the current snapshot
  reload                       Reload service files from disk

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
    ServiceAdd(PathBuf),
    ServiceUpdate(PathBuf),
    ServiceRemove(String),
    ServiceEnable(String),
    ServiceDisable(String),
    ServiceShow(String),
    ServiceList,
    Reload,
    Version,
    Help,
}

fn parse_args(args: &[OsString]) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Err("missing command".to_owned());
    };
    match first.to_string_lossy().as_ref() {
        "status" => {
            reject_extra(args)?;
            Ok(Command::Status)
        }
        "service" => parse_service_args(&args[1..]),
        "reload" => {
            reject_extra(args)?;
            Ok(Command::Reload)
        }
        "--version" => {
            reject_extra(args)?;
            Ok(Command::Version)
        }
        "--help" | "-h" => {
            reject_extra(args)?;
            Ok(Command::Help)
        }
        other => Err(format!("unknown command or option: {other}")),
    }
}

fn reject_extra(args: &[OsString]) -> Result<(), String> {
    if args.len() > 1 {
        Err("unexpected extra arguments".to_owned())
    } else {
        Ok(())
    }
}

fn parse_service_args(args: &[OsString]) -> Result<Command, String> {
    let Some(subcommand) = args.first() else {
        return Err("missing service subcommand".to_owned());
    };
    let rest = &args[1..];
    match subcommand.to_string_lossy().as_ref() {
        "add" => Ok(Command::ServiceAdd(parse_file_arg(rest, "service add")?)),
        "update" => Ok(Command::ServiceUpdate(parse_file_arg(
            rest,
            "service update",
        )?)),
        "remove" => Ok(Command::ServiceRemove(parse_group_arg(
            rest,
            "service remove",
        )?)),
        "enable" => Ok(Command::ServiceEnable(parse_group_arg(
            rest,
            "service enable",
        )?)),
        "disable" => Ok(Command::ServiceDisable(parse_group_arg(
            rest,
            "service disable",
        )?)),
        "show" => Ok(Command::ServiceShow(parse_group_arg(rest, "service show")?)),
        "list" => {
            if rest.is_empty() {
                Ok(Command::ServiceList)
            } else {
                Err("unexpected extra arguments".to_owned())
            }
        }
        other => Err(format!("unknown service subcommand: {other}")),
    }
}

fn parse_file_arg(args: &[OsString], command: &str) -> Result<PathBuf, String> {
    match args {
        [path] => Ok(PathBuf::from(path)),
        [] => Err(format!("{command} requires a TOML file path")),
        _ => Err("unexpected extra arguments".to_owned()),
    }
}

fn parse_group_arg(args: &[OsString], command: &str) -> Result<String, String> {
    match args {
        [group] => Ok(group.to_string_lossy().into_owned()),
        [] => Err(format!("{command} requires a service group id")),
        _ => Err("unexpected extra arguments".to_owned()),
    }
}

fn group_id_from_path(path: &Path) -> Result<String, String> {
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return Err("service file path must have a UTF-8 file name".to_owned());
    };
    let Some(stem) = file_name.strip_suffix(".toml") else {
        return Err("service file must have a .toml extension".to_owned());
    };
    if stem.is_empty() {
        return Err("service file name must not be empty".to_owned());
    }
    Ok(stem.to_owned())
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
        Ok(command) => run_command(command),
        Err(message) => {
            eprintln!("nexcab: {message}");
            eprint!("{USAGE}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn connect() -> Result<AdminClient, ExitCode> {
    let endpoint = match AdminEndpoint::default_for_user() {
        Ok(endpoint) => endpoint,
        Err(error) => {
            eprintln!("nexcab: admin request failed: {error}");
            return Err(ExitCode::from(EXIT_REQUEST_FAILED));
        }
    };
    AdminClient::connect(&endpoint).map_err(report_error)
}

fn run_command(command: Command) -> ExitCode {
    if let Command::ServiceAdd(path) | Command::ServiceUpdate(path) = &command {
        if let Err(message) = group_id_from_path(path) {
            eprintln!("nexcab: {message}");
            eprint!("{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    }
    let mut client = match connect() {
        Ok(client) => client,
        Err(code) => return code,
    };
    match command {
        Command::Status => match client.status() {
            Ok(status) => {
                print_status(&status);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_error(error),
        },
        Command::ServiceAdd(path) => run_service_file(&mut client, path, false),
        Command::ServiceUpdate(path) => run_service_file(&mut client, path, true),
        Command::ServiceRemove(group_id) => print_change_result(client.service_remove(&group_id)),
        Command::ServiceEnable(group_id) => print_change_result(client.service_enable(&group_id)),
        Command::ServiceDisable(group_id) => print_change_result(client.service_disable(&group_id)),
        Command::ServiceShow(group_id) => match client.service_show(&group_id) {
            Ok(result) => {
                println!("snapshot_version: {}", result.snapshot_version);
                print_group(&result.group);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_error(error),
        },
        Command::ServiceList => match client.service_list() {
            Ok(result) => {
                print_list(&result);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_error(error),
        },
        Command::Reload => print_change_result(client.reload()),
        Command::Version | Command::Help => unreachable!("handled before connecting"),
    }
}

fn run_service_file(client: &mut AdminClient, path: PathBuf, update: bool) -> ExitCode {
    let group_id = match group_id_from_path(&path) {
        Ok(group_id) => group_id,
        Err(message) => {
            eprintln!("nexcab: {message}");
            eprint!("{USAGE}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let content = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(error) => {
            eprintln!(
                "nexcab: admin request failed: failed to read service file {}: {error}",
                path.display()
            );
            return ExitCode::from(EXIT_REQUEST_FAILED);
        }
    };
    let result = if update {
        client.service_update(&group_id, &content)
    } else {
        client.service_add(&group_id, &content)
    };
    print_change_result(result)
}

fn print_change_result(result: Result<ServiceChange, AdminError>) -> ExitCode {
    match result {
        Ok(change) => {
            println!("snapshot_version: {}", change.snapshot_version);
            println!("notification: {}", change.notification);
            ExitCode::from(EXIT_OK)
        }
        Err(error) => report_error(error),
    }
}

fn print_list(result: &ServiceListResult) {
    println!("snapshot_version: {}", result.snapshot_version);
    for group in &result.groups {
        print_group(group);
    }
}

fn print_group(group: &ServiceGroupView) {
    print!(
        "group: {} ({}) visibility={} enabled={}",
        group.group_id, group.name, group.visibility, group.enabled
    );
    if let Some(health_check) = &group.health_check {
        print!(" health_check={}", format_health_check(health_check));
    }
    println!();
    for entry in &group.entries {
        let endpoint = entry.endpoint.as_deref().unwrap_or("-");
        print!(
            "  entry: {} ({}) endpoint_type={} endpoint={} upstream={} visibility={} auth={}",
            entry.entry_id,
            entry.name,
            entry.endpoint_type,
            endpoint,
            entry.upstream,
            entry.visibility,
            entry.auth
        );
        if let Some(health_check) = &entry.health_check {
            print!(" health_check={}", format_health_check(health_check));
        }
        println!();
    }
}

fn format_health_check(health_check: &ServiceHealthCheck) -> String {
    match health_check {
        ServiceHealthCheck::Http { path } => format!("http:{path}"),
        ServiceHealthCheck::Tcp { port, payload } => match payload {
            Some(payload) => format!("tcp:{port} payload={payload:?}"),
            None => format!("tcp:{port}"),
        },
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
