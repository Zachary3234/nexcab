//! nexcab command-line entry point.
//!
//! Started on demand; invokes the daemon via the local administration
//! interface and handles command parsing and presentation. `status` reports the
//! daemon state snapshot and uses distinct exit codes for success, usage
//! errors, a daemon that is not running, an incompatible management protocol
//! version, and failed admin requests. The interface supports service registration
//! commands (`service add|update|remove|enable|disable|show|list`) and
//! `reload`, node diagnostics, per-peer dial address maintenance, local peer
//! aliases, and node enrollment commands (`invite`, `join`, `remove`; `link`
//! and `unlink` remain accepted as compatibility aliases of `join` and
//! `remove`). Enrollment failures are reported with fixed text keyed by error
//! code so invitation tokens and daemon diagnostics never reach the terminal.
//!
//! Commands that address a peer resolve the reference locally before contacting
//! the daemon: a full 64-character lowercase hex node id is used unchanged,
//! otherwise a short id prefix, an existing display name or a locally persisted
//! alias must identify exactly one node. The management protocol still carries
//! only full node ids.

mod alias;
mod peer_ref;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nexcab_client::{AdminClient, AdminError};
use nexcab_platform::{AdminEndpoint, IpcError};
use nexcab_protocol::admin::{
    AdminErrorCode, DaemonStatus, NodeAddressView, NodeDetailView, NodeInviteResult,
    NodeOperationView, NodeRelationView, NodeSummaryView, ServiceChange, ServiceGroupView,
    ServiceHealthCheck, ServiceListResult,
};

use alias::{AliasError, AliasLock, AliasStore, validate_alias};
use peer_ref::{ResolutionError, is_full_node_id, validate_peer_reference};

const EXIT_OK: u8 = 0;
const EXIT_USAGE: u8 = 2;
const EXIT_NOT_RUNNING: u8 = 3;
const EXIT_INCOMPATIBLE_VERSION: u8 = 4;
const EXIT_REQUEST_FAILED: u8 = 5;
const EXIT_BUSY: u8 = 6;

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
       nexcab invite [--mode <mutual|outbound>] [--ttl <SECONDS>]
       nexcab join <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>
       nexcab remove <PEER> [--direction <outbound|inbound>]
       nexcab node list
       nexcab node show <PEER>
       nexcab node alias list
       nexcab node alias set <PEER> <ALIAS>
       nexcab node alias remove <ALIAS>
       nexcab node address list <PEER>
       nexcab node address set <PEER> <ADDRESS>...
       nexcab node address clear <PEER>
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
  invite [--mode <MODE>] [--ttl <SECONDS>]
                               Create a node invitation token
                               (default mode mutual, ttl 600s, 1..=3600)
  join <ADDRESS> --token <T> --pin <P>
                               Join a peer using an invitation token
  remove <PEER> [--direction D] Revoke one or both directed relation edges
  link, unlink                 Compatibility aliases of `join` and `remove`
  node list                    List nodes with an active enrollment relation
  node show <PEER>             Show diagnostics for one enrolled node
  node alias list              List locally persisted peer aliases
  node alias set <PEER> <ALIAS>
                               Bind a local alias to one node
  node alias remove <ALIAS>    Remove a local alias
  node address list <PEER>     List the effective dial addresses of one node
  node address set <PEER> <ADDRESS>...
                               Replace the dial address list of one node
  node address clear <PEER>    Restore the recorded enrollment addresses

Peer references:
  <PEER> accepts a full 64-character lowercase hex node id, a short id
  prefix (4+ lowercase hex characters), a display name from `node list` or
  a local alias. Ambiguous references are refused.

Options:
  --version      Print the software version and exit
  --help         Print this help and exit

Exit codes:
  0  success
  2  usage error
  3  daemon is not running
  4  incompatible management protocol version
  5  admin request failed
  6  alias lock busy (another process holds it); retry the command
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
    NodeAliasList,
    NodeAliasSet {
        peer: String,
        alias: String,
    },
    NodeAliasRemove {
        alias: String,
    },
    NodeAddressList {
        peer: String,
    },
    NodeAddressSet {
        peer: String,
        addresses: Vec<String>,
    },
    NodeAddressClear {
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
        "join" => parse_join_args("join", &args[1..]),
        "link" => parse_join_args("link", &args[1..]),
        "remove" => parse_remove_args("remove", &args[1..]),
        "unlink" => parse_remove_args("unlink", &args[1..]),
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

/// Maximum accepted invitation token length in bytes (matches the transport
/// limit), checked before connecting so oversized input is a usage error.
const MAX_INVITE_TOKEN_BYTES: usize = 8 * 1024;
/// Maximum accepted host key fingerprint length in bytes.
const MAX_PIN_BYTES: usize = 256;

fn parse_invite_args(args: &[OsString]) -> Result<Command, String> {
    let mut mode: Option<String> = None;
    let mut ttl_secs: Option<u64> = None;
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].to_string_lossy();
        match flag.as_ref() {
            "--mode" => {
                if mode.is_some() {
                    return Err("invite --mode may be given only once".to_owned());
                }
                let Some(value) = args.get(index + 1) else {
                    return Err("invite --mode requires a value".to_owned());
                };
                mode = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            "--ttl" => {
                if ttl_secs.is_some() {
                    return Err("invite --ttl may be given only once".to_owned());
                }
                let Some(value) = args.get(index + 1) else {
                    return Err("invite --ttl requires a value".to_owned());
                };
                let parsed = value
                    .to_string_lossy()
                    .parse::<u64>()
                    .map_err(|_| "invite --ttl must be a positive integer".to_owned())?;
                if !(1..=3600).contains(&parsed) {
                    return Err("invite --ttl must be between 1 and 3600 seconds".to_owned());
                }
                ttl_secs = Some(parsed);
                index += 2;
            }
            // Argument values are never echoed: a mistyped flag must not
            // print a token or other secret to the terminal.
            _ => return Err("unknown invite argument".to_owned()),
        }
    }
    // Mutual is the common case: both sides can call each other afterwards.
    let mode = mode.unwrap_or_else(|| "mutual".to_owned());
    if mode != "outbound" && mode != "mutual" {
        return Err("invite --mode must be outbound or mutual".to_owned());
    }
    Ok(Command::Invite {
        mode,
        ttl_secs: ttl_secs.unwrap_or(600),
    })
}

fn validate_join_address(address: &str) -> Result<(), String> {
    if address.is_empty()
        || address.contains(char::is_whitespace)
        || address.chars().any(char::is_control)
    {
        return Err(
            "address must not be empty or contain whitespace or control characters".to_owned(),
        );
    }
    Ok(())
}

fn validate_join_token(token: &str) -> Result<(), String> {
    if token.is_empty()
        || token.len() > MAX_INVITE_TOKEN_BYTES
        || token.contains(char::is_whitespace)
        || token.chars().any(char::is_control)
    {
        return Err(format!(
            "--token must be 1..={MAX_INVITE_TOKEN_BYTES} bytes without whitespace or control characters"
        ));
    }
    Ok(())
}

fn validate_join_pin(pin: &str) -> Result<(), String> {
    if pin.len() > MAX_PIN_BYTES
        || pin.chars().any(char::is_control)
        || !pin.starts_with("SHA256:")
        || pin.len() <= "SHA256:".len()
    {
        return Err("pin must be an SSH SHA-256 fingerprint (SHA256:...)".to_owned());
    }
    Ok(())
}

fn parse_join_args(verb: &str, args: &[OsString]) -> Result<Command, String> {
    let mut address: Option<String> = None;
    let mut token: Option<String> = None;
    let mut pin: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].to_string_lossy().into_owned();
        match arg.as_str() {
            "--token" => {
                if token.is_some() {
                    return Err(format!("{verb} --token may be given only once"));
                }
                let Some(value) = args.get(index + 1) else {
                    return Err(format!("{verb} --token requires a value"));
                };
                token = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            "--pin" => {
                if pin.is_some() {
                    return Err(format!("{verb} --pin may be given only once"));
                }
                let Some(value) = args.get(index + 1) else {
                    return Err(format!("{verb} --pin requires a value"));
                };
                pin = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            _ if arg.starts_with("--") => {
                return Err(format!("unknown {verb} argument"));
            }
            _ => {
                if address.is_some() {
                    return Err(format!("{verb} accepts exactly one address"));
                }
                address = Some(arg);
                index += 1;
            }
        }
    }
    let (Some(address), Some(token), Some(pin)) = (address, token, pin) else {
        return Err(format!(
            "{verb} requires <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>"
        ));
    };
    validate_join_address(&address)?;
    validate_join_token(&token)?;
    validate_join_pin(&pin)?;
    Ok(Command::Link {
        address,
        token,
        pin,
    })
}

fn parse_remove_args(verb: &str, args: &[OsString]) -> Result<Command, String> {
    let mut peer: Option<String> = None;
    let mut direction: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].to_string_lossy().into_owned();
        match arg.as_str() {
            "--direction" => {
                if direction.is_some() {
                    return Err(format!("{verb} --direction may be given only once"));
                }
                let Some(value) = args.get(index + 1) else {
                    return Err(format!("{verb} --direction requires a value"));
                };
                let value = value.to_string_lossy().into_owned();
                if value != "outbound" && value != "inbound" {
                    return Err(format!("{verb} --direction must be outbound or inbound"));
                }
                direction = Some(value);
                index += 2;
            }
            _ if arg.starts_with("--") => {
                return Err(format!("unknown {verb} argument"));
            }
            _ => {
                if peer.is_some() {
                    return Err(format!("{verb} accepts exactly one peer"));
                }
                peer = Some(arg);
                index += 1;
            }
        }
    }
    let Some(peer) = peer else {
        return Err(format!("{verb} requires <PEER>"));
    };
    validate_peer_reference(&peer)?;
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
            [peer] => {
                let peer = peer.to_string_lossy().into_owned();
                validate_peer_reference(&peer)?;
                Ok(Command::NodeShow { peer })
            }
            [] => Err("node show requires a peer reference".to_owned()),
            _ => Err("unexpected extra arguments".to_owned()),
        },
        "alias" => parse_node_alias_args(rest),
        "address" => parse_node_address_args(rest),
        other => Err(format!("unknown node subcommand: {other}")),
    }
}

fn parse_node_address_args(args: &[OsString]) -> Result<Command, String> {
    let Some(subcommand) = args.first() else {
        return Err("node address requires list, set or clear".to_owned());
    };
    let rest = &args[1..];
    match subcommand.to_string_lossy().as_ref() {
        "list" => match rest {
            [peer] => {
                let peer = peer.to_string_lossy().into_owned();
                validate_peer_reference(&peer)?;
                Ok(Command::NodeAddressList { peer })
            }
            [] => Err("node address list requires a peer reference".to_owned()),
            _ => Err("unexpected extra arguments".to_owned()),
        },
        "set" => {
            let Some(peer) = rest.first() else {
                return Err("node address set requires <PEER> <ADDRESS>...".to_owned());
            };
            let peer = peer.to_string_lossy().into_owned();
            validate_peer_reference(&peer)?;
            let values = &rest[1..];
            if values.is_empty() {
                return Err("node address set requires at least one address".to_owned());
            }
            let mut addresses = Vec::with_capacity(values.len());
            for value in values {
                let address = value.to_string_lossy().into_owned();
                if address.is_empty() || address.chars().any(char::is_control) {
                    return Err(
                        "address must not be empty or contain control characters".to_owned()
                    );
                }
                if address.starts_with("--") {
                    return Err(format!("unknown node address argument: {address}"));
                }
                addresses.push(address);
            }
            Ok(Command::NodeAddressSet { peer, addresses })
        }
        "clear" => match rest {
            [peer] => {
                let peer = peer.to_string_lossy().into_owned();
                validate_peer_reference(&peer)?;
                Ok(Command::NodeAddressClear { peer })
            }
            [] => Err("node address clear requires a peer reference".to_owned()),
            _ => Err("unexpected extra arguments".to_owned()),
        },
        other => Err(format!("unknown node address subcommand: {other}")),
    }
}

fn parse_node_alias_args(args: &[OsString]) -> Result<Command, String> {
    match args
        .first()
        .map(|arg| arg.to_string_lossy().into_owned())
        .as_deref()
    {
        Some("list") => match &args[1..] {
            [] => Ok(Command::NodeAliasList),
            _ => Err("unexpected extra arguments".to_owned()),
        },
        Some("set") => match &args[1..] {
            [peer, alias] => {
                let peer = peer.to_string_lossy().into_owned();
                let alias = alias.to_string_lossy().into_owned();
                validate_peer_reference(&peer)?;
                validate_alias(&alias)?;
                Ok(Command::NodeAliasSet { peer, alias })
            }
            [] | [_] => Err("node alias set requires <PEER> <ALIAS>".to_owned()),
            _ => Err("unexpected extra arguments".to_owned()),
        },
        Some("remove") => match &args[1..] {
            [alias] => {
                let alias = alias.to_string_lossy().into_owned();
                validate_alias(&alias)?;
                Ok(Command::NodeAliasRemove { alias })
            }
            [] => Err("node alias remove requires <ALIAS>".to_owned()),
            _ => Err("unexpected extra arguments".to_owned()),
        },
        Some(other) => Err(format!("unknown node alias subcommand: {other}")),
        None => Err("node alias requires list, set or remove".to_owned()),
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
    match &command {
        Command::NodeAliasList => return run_alias_list(),
        Command::NodeAliasRemove { alias } => return run_alias_remove(alias),
        Command::NodeAliasSet { peer, alias } => return run_alias_set(peer, alias),
        Command::NodeShow { peer } => return run_node_show(peer),
        Command::Unlink { peer, direction } => return run_unlink(peer, direction.as_deref()),
        Command::NodeAddressList { peer } => return run_node_address_list(peer),
        Command::NodeAddressSet { peer, addresses } => {
            return run_node_address_set(peer, addresses);
        }
        Command::NodeAddressClear { peer } => return run_node_address_clear(peer),
        _ => {}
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
            Err(error) => report_enrollment_error(error),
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
            Err(error) => report_enrollment_error(error),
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
        Command::NodeAliasList
        | Command::NodeAliasRemove { .. }
        | Command::NodeAliasSet { .. }
        | Command::NodeShow { .. }
        | Command::Unlink { .. }
        | Command::NodeAddressList { .. }
        | Command::NodeAddressSet { .. }
        | Command::NodeAddressClear { .. } => unreachable!("handled before connecting"),
        Command::Version | Command::Help => unreachable!("handled before connecting"),
    }
}

/// Resolves one non-full peer reference against an alias store that is kept
/// stable while the node list is queried.
///
/// The caller must hold the exclusive alias lock across loading `aliases`,
/// calling this helper and acting on the result. Holding the lock while the
/// read-only `node list` request is in flight prevents an alias write from
/// committing between the node list snapshot and the alias mapping, so the
/// candidate union is never built from two different snapshots.
fn resolve_reference_locked(
    client: &mut AdminClient,
    reference: &str,
    aliases: &AliasStore,
) -> Result<String, ExitCode> {
    let nodes = match client.node_list() {
        Ok(nodes) => nodes,
        Err(error) => return Err(report_node_error(error)),
    };
    peer_ref::resolve_peer(reference, &nodes, aliases).map_err(report_resolution_error)
}

/// Runs one peer-addressed command after resolving the reference to a full
/// node id.
///
/// A full node id connects directly without touching the alias store. Any
/// other reference holds the alias lock across loading `aliases.toml`, the
/// read-only `node list` query and the requested command, so alias writes
/// cannot commit between the node snapshot and the mapping, and the lock is
/// released when the closure returns.
fn run_with_resolved_peer(
    peer: &str,
    action: impl FnOnce(&mut AdminClient, &str) -> ExitCode,
) -> ExitCode {
    if is_full_node_id(peer) {
        let mut client = match connect() {
            Ok(client) => client,
            Err(code) => return code,
        };
        return action(&mut client, peer);
    }
    // Hold the alias lock before connecting and querying the node list so the
    // node snapshot and the alias mapping belong to one consistent state and
    // no daemon connection waits idle on the lock.
    let _lock = match AliasLock::acquire_default() {
        Ok(lock) => lock,
        Err(error) => return report_alias_error(error),
    };
    let aliases = match AliasStore::load_default() {
        Ok(store) => store,
        Err(error) => return report_alias_error(error),
    };
    let mut client = match connect() {
        Ok(client) => client,
        Err(code) => return code,
    };
    let node_id = match resolve_reference_locked(&mut client, peer, &aliases) {
        Ok(node_id) => node_id,
        Err(code) => return code,
    };
    action(&mut client, &node_id)
}

fn run_node_show(peer: &str) -> ExitCode {
    run_with_resolved_peer(peer, show_node)
}

fn show_node(client: &mut AdminClient, node_id: &str) -> ExitCode {
    match client.node_show(node_id) {
        Ok(node) => {
            print_node_detail(&node);
            ExitCode::from(EXIT_OK)
        }
        Err(error) => report_node_error(error),
    }
}

fn run_unlink(peer: &str, direction: Option<&str>) -> ExitCode {
    run_with_resolved_peer(peer, |client, node_id| {
        unlink_peer(client, node_id, direction)
    })
}

fn run_node_address_list(peer: &str) -> ExitCode {
    run_with_resolved_peer(peer, |client, node_id| {
        match client.node_address_list(node_id) {
            Ok(view) => {
                print_node_address(&view);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_node_address_error(error),
        }
    })
}

fn run_node_address_set(peer: &str, addresses: &[String]) -> ExitCode {
    run_with_resolved_peer(peer, |client, node_id| {
        match client.node_address_set(node_id, addresses) {
            Ok(view) => {
                print_node_address(&view);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_node_address_error(error),
        }
    })
}

fn run_node_address_clear(peer: &str) -> ExitCode {
    run_with_resolved_peer(peer, |client, node_id| {
        match client.node_address_clear(node_id) {
            Ok(view) => {
                print_node_address(&view);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_node_address_error(error),
        }
    })
}

fn unlink_peer(client: &mut AdminClient, peer: &str, direction: Option<&str>) -> ExitCode {
    match client.unlink(peer, direction) {
        Ok(revoked) => {
            for relation in &revoked {
                print_relation(relation);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => report_enrollment_error(error),
    }
}

fn report_resolution_error(error: ResolutionError) -> ExitCode {
    eprintln!("nexcab: {error}");
    ExitCode::from(EXIT_REQUEST_FAILED)
}

fn report_alias_error(error: AliasError) -> ExitCode {
    eprintln!("nexcab: {error}");
    match error {
        AliasError::Busy { .. } => ExitCode::from(EXIT_BUSY),
        _ => ExitCode::from(EXIT_REQUEST_FAILED),
    }
}

fn print_alias(alias: &str, node_id: &str) {
    println!("alias: {alias} node_id: {node_id}");
}

fn run_alias_list() -> ExitCode {
    let store = match AliasStore::load_default() {
        Ok(store) => store,
        Err(error) => return report_alias_error(error),
    };
    for (alias, node_id) in store.iter() {
        print_alias(alias, node_id);
    }
    ExitCode::from(EXIT_OK)
}

fn run_alias_remove(alias: &str) -> ExitCode {
    // Hold the cross-process lock across load, decision and save so a
    // concurrent writer cannot be overwritten by an older snapshot.
    let _lock = match AliasLock::acquire_default() {
        Ok(lock) => lock,
        Err(error) => return report_alias_error(error),
    };
    let mut store = match AliasStore::load_default() {
        Ok(store) => store,
        Err(error) => return report_alias_error(error),
    };
    if !store.remove(alias) {
        eprintln!("nexcab: alias not found: {alias}");
        return ExitCode::from(EXIT_REQUEST_FAILED);
    }
    if let Err(error) = store.save_default() {
        return report_alias_error(error);
    }
    println!("alias removed: {alias}");
    ExitCode::from(EXIT_OK)
}

fn run_alias_set(peer: &str, alias: &str) -> ExitCode {
    // The exclusive alias lock covers loading the latest store, querying the
    // read-only node list for a non-full reference, resolving against both
    // consistent snapshots, checking conflicts and saving. A failure while
    // querying releases the lock when the guard is dropped.
    let _lock = match AliasLock::acquire_default() {
        Ok(lock) => lock,
        Err(error) => return report_alias_error(error),
    };
    let mut store = match AliasStore::load_default() {
        Ok(store) => store,
        Err(error) => return report_alias_error(error),
    };
    let node_id = if is_full_node_id(peer) {
        peer.to_owned()
    } else {
        let mut client = match connect() {
            Ok(client) => client,
            Err(code) => return code,
        };
        match resolve_reference_locked(&mut client, peer, &store) {
            Ok(node_id) => node_id,
            Err(code) => return code,
        }
    };
    match store.assign(&node_id, alias) {
        Ok(false) => {
            print_alias(alias, &node_id);
            return ExitCode::from(EXIT_OK);
        }
        Ok(true) => {}
        Err(error) => return report_alias_error(error),
    }
    if let Err(error) = store.save_default() {
        return report_alias_error(error);
    }
    print_alias(alias, &node_id);
    ExitCode::from(EXIT_OK)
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

/// Reports a node address maintenance failure using fixed text keyed by error
/// code. Server-provided messages (which may carry storage diagnostics) are
/// never echoed; exit codes stay 3 not running, 4 incompatible, 5 failed.
fn report_node_address_error(error: AdminError) -> ExitCode {
    match error {
        AdminError::ServerError { code, .. } => {
            let label = match code {
                AdminErrorCode::NodeNotFound => "node not found",
                AdminErrorCode::InvalidNodeRequest => "invalid node request",
                AdminErrorCode::UnsupportedRequest => {
                    "node address maintenance is not supported by the daemon"
                }
                AdminErrorCode::ResponseTooLarge => {
                    "node address response exceeds management frame limit"
                }
                _ => "node address maintenance is unavailable",
            };
            eprintln!("nexcab: {label} ({code})");
            ExitCode::from(EXIT_REQUEST_FAILED)
        }
        other => report_error(other),
    }
}

/// Reports an enrollment failure (`invite`, `join`/`link`, `remove`/`unlink`)
/// using fixed text keyed by error code.
///
/// Server-provided messages are never echoed: they may carry raw transport or
/// storage diagnostics, and an invitation token must never be repeated on
/// stderr. Exit codes stay 3 not running, 4 incompatible version, 5 failed.
fn report_enrollment_error(error: AdminError) -> ExitCode {
    match error {
        AdminError::ServerError { code, .. } => {
            let label = match code {
                AdminErrorCode::NodeConflict => "node enrollment conflict",
                AdminErrorCode::NodeExpired => "invitation or operation expired",
                AdminErrorCode::NodeTokenInvalid => "invitation token is invalid",
                AdminErrorCode::NodeIdentityMismatch => "node identity mismatch",
                AdminErrorCode::NodeNotFound => "node not found",
                AdminErrorCode::NodeNetwork => "node network is unavailable",
                AdminErrorCode::InvalidNodeRequest => "invalid node request",
                AdminErrorCode::UnsupportedRequest => {
                    "node enrollment is not supported by the daemon"
                }
                AdminErrorCode::ResponseTooLarge => {
                    "node enrollment response exceeds management frame limit"
                }
                _ => "node enrollment is unavailable",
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

fn print_node_address(view: &NodeAddressView) {
    println!("node: {}", view.node_id);
    println!("source: {}", view.source.as_str());
    for address in &view.addresses {
        println!("address: {address}");
    }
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
