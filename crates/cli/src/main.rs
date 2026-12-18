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
    AdminErrorCode, DaemonStatus, NodeDetailView, NodeInviteResult, NodeOperationView,
    NodeRelationView, NodeSummaryView, ServiceChange, ServiceGroupView, ServiceHealthCheck,
    ServiceListResult,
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
       nexcab invite --mode <outbound|mutual> [--ttl <SECONDS>]
       nexcab link <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>
       nexcab unlink <PEER> [--direction <outbound|inbound>]
       nexcab node list
       nexcab node show <PEER>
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
  invite --mode <MODE>         Create a node invitation token (default ttl 600s)
  link <ADDRESS> --token <T> --pin <P>
                               Join a peer using an invitation token
  unlink <PEER> [--direction D] Revoke one or both directed relation edges
  node list                    List nodes with an active enrollment relation
  node show <PEER>             Show diagnostics for one enrolled node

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
    Invite {
        mode: String,
        ttl_secs: u64,
    },
    Link {
        address: String,
        token: String,
        pin: String,
    },
    Unlink {
        peer: String,
        direction: Option<String>,
    },
    NodeList,
    NodeShow {
        peer: String,
    },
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
        "invite" => parse_invite_args(&args[1..]),
        "link" => parse_link_args(&args[1..]),
        "unlink" => parse_unlink_args(&args[1..]),
        "node" => parse_node_args(&args[1..]),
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

fn parse_invite_args(args: &[OsString]) -> Result<Command, String> {
    let mut mode: Option<String> = None;
    let mut ttl_secs = 600u64;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].to_string_lossy();
        match flag.as_ref() {
            "--mode" => {
                let Some(value) = args.get(index + 1) else {
                    return Err("invite --mode requires a value".to_owned());
                };
                mode = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            "--ttl" => {
                let Some(value) = args.get(index + 1) else {
                    return Err("invite --ttl requires a value".to_owned());
                };
                ttl_secs = value
                    .to_string_lossy()
                    .parse::<u64>()
                    .map_err(|_| "invite --ttl must be a positive integer".to_owned())?;
                index += 2;
            }
            other => return Err(format!("unknown invite argument: {other}")),
        }
    }
    let Some(mode) = mode else {
        return Err("invite requires --mode outbound|mutual".to_owned());
    };
    if mode != "outbound" && mode != "mutual" {
        return Err("invite --mode must be outbound or mutual".to_owned());
    }
    Ok(Command::Invite { mode, ttl_secs })
}

fn parse_link_args(args: &[OsString]) -> Result<Command, String> {
    let mut address: Option<String> = None;
    let mut token: Option<String> = None;
    let mut pin: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].to_string_lossy().into_owned();
        match arg.as_str() {
            "--token" => {
                let Some(value) = args.get(index + 1) else {
                    return Err("link --token requires a value".to_owned());
                };
                token = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            "--pin" => {
                let Some(value) = args.get(index + 1) else {
                    return Err("link --pin requires a value".to_owned());
                };
                pin = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            _ if arg.starts_with("--") => return Err(format!("unknown link argument: {arg}")),
            _ => {
                if address.is_some() {
                    return Err("link accepts exactly one address".to_owned());
                }
                address = Some(arg);
                index += 1;
            }
        }
    }
    let (Some(address), Some(token), Some(pin)) = (address, token, pin) else {
        return Err(
            "link requires <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>".to_owned(),
        );
    };
    Ok(Command::Link {
        address,
        token,
        pin,
    })
}

fn parse_unlink_args(args: &[OsString]) -> Result<Command, String> {
    let mut peer: Option<String> = None;
    let mut direction: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].to_string_lossy().into_owned();
        match arg.as_str() {
            "--direction" => {
                let Some(value) = args.get(index + 1) else {
                    return Err("unlink --direction requires a value".to_owned());
                };
                let value = value.to_string_lossy().into_owned();
                if value != "outbound" && value != "inbound" {
                    return Err("unlink --direction must be outbound or inbound".to_owned());
                }
                direction = Some(value);
                index += 2;
            }
            _ if arg.starts_with("--") => return Err(format!("unknown unlink argument: {arg}")),
            _ => {
                if peer.is_some() {
                    return Err("unlink accepts exactly one peer".to_owned());
                }
                peer = Some(arg);
                index += 1;
            }
        }
    }
    let Some(peer) = peer else {
        return Err("unlink requires <PEER>".to_owned());
    };
    Ok(Command::Unlink { peer, direction })
}

fn parse_node_args(args: &[OsString]) -> Result<Command, String> {
    let Some(subcommand) = args.first() else {
        return Err("missing node subcommand".to_owned());
    };
    let rest = &args[1..];
    match subcommand.to_string_lossy().as_ref() {
        "list" => {
            if rest.is_empty() {
                Ok(Command::NodeList)
            } else {
                Err("unexpected extra arguments".to_owned())
            }
        }
        "show" => match rest {
            [peer] => Ok(Command::NodeShow {
                peer: peer.to_string_lossy().into_owned(),
            }),
            [] => Err("node show requires a peer node id".to_owned()),
            _ => Err("unexpected extra arguments".to_owned()),
        },
        other => Err(format!("unknown node subcommand: {other}")),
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
        Command::Invite { mode, ttl_secs } => match client.invite(&mode, ttl_secs) {
            Ok(invite) => {
                print_invite(&invite);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_error(error),
        },
        Command::Link {
            address,
            token,
            pin,
        } => match client.link(&address, &token, &pin) {
            Ok(operation) => {
                print_operation(&operation);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_error(error),
        },
        Command::Unlink { peer, direction } => match client.unlink(&peer, direction.as_deref()) {
            Ok(revoked) => {
                for relation in &revoked {
                    print_relation(relation);
                }
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_error(error),
        },
        Command::NodeList => match client.node_list() {
            Ok(nodes) => {
                for node in &nodes {
                    print_node_summary(node);
                }
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_node_error(error),
        },
        Command::NodeShow { peer } => match client.node_show(&peer) {
            Ok(node) => {
                print_node_detail(&node);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_node_error(error),
        },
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

/// Reports a node diagnostics failure using fixed text keyed by error code.
///
/// Server-provided error messages are never echoed for node diagnostics, so a
/// raw storage or internal diagnostic cannot reach the terminal. Exit codes
/// are unchanged (3 not running, 4 incompatible version, 5 request failed).
fn report_node_error(error: AdminError) -> ExitCode {
    match error {
        AdminError::ServerError { code, .. } => {
            let label = match code {
                AdminErrorCode::NodeNotFound => "node not found",
                AdminErrorCode::InvalidNodeRequest => "invalid node request",
                AdminErrorCode::UnsupportedRequest => {
                    "node diagnostics are not supported by the daemon"
                }
                AdminErrorCode::ResponseTooLarge => {
                    "node list response exceeds management frame limit"
                }
                _ => "node diagnostics are unavailable",
            };
            eprintln!("nexcab: {label} ({code})");
            ExitCode::from(EXIT_REQUEST_FAILED)
        }
        other => report_error(other),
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

fn print_invite(invite: &NodeInviteResult) {
    println!("token: {}", invite.token);
    println!("mode: {}", invite.mode);
    println!("expires_at: {}", invite.expires_at);
    println!("issuer: {}", invite.issuer);
}

fn print_operation(operation: &NodeOperationView) {
    println!("operation_id: {}", operation.operation_id);
    println!("mode: {}", operation.mode);
    println!("state: {}", operation.state);
    for grant in &operation.grants {
        println!(
            "grant: caller={} owner={} grant_id={} state={}",
            grant.caller, grant.owner, grant.grant_id, grant.state
        );
    }
}

fn print_relation(relation: &NodeRelationView) {
    println!(
        "relation: peer={} direction={} state={} epoch={} grant_id={} operation_id={}",
        relation.peer,
        relation.direction,
        relation.state,
        relation.epoch,
        relation.grant_id,
        relation.operation_id
    );
}

fn print_node_summary(node: &NodeSummaryView) {
    println!(
        "node: {} name={} state={} offline_reason={}",
        node.node_id,
        node.name.as_deref().unwrap_or("-"),
        node.state.as_str(),
        node.offline_reason
            .map(|reason| reason.as_str())
            .unwrap_or("-")
    );
}

fn print_node_detail(node: &NodeDetailView) {
    println!("node_id: {}", node.node_id);
    println!("name: {}", node.name.as_deref().unwrap_or("-"));
    println!("state: {}", node.state.as_str());
    println!(
        "offline_reason: {}",
        node.offline_reason
            .map(|reason| reason.as_str())
            .unwrap_or("-")
    );
}

fn print_status(status: &DaemonStatus) {
    println!("daemon: running");
    println!("software_version: {}", status.software_version);
    println!("node_id: {}", status.node_id);
    println!("schema_version: {}", status.schema_version);
}
