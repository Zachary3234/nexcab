//! nexcab command-line entry point.
//!
//! Started on demand; invokes the daemon via the local administration
//! interface and handles command parsing and presentation. `status` reports the
//! daemon state snapshot and uses distinct exit codes for success, usage
//! errors, a daemon that is not running, an incompatible management protocol
//! version, and failed admin requests. The CLI manages service definitions,
//! remote TCP mappings, node membership, dial addresses and local aliases.
//! Enrollment failures use fixed text keyed by error code so invitation
//! tokens and daemon diagnostics never reach the terminal.
//!
//! Commands that address a peer resolve the reference locally before contacting
//! the daemon: a full 64-character lowercase hex node id is used unchanged,
//! otherwise a short id prefix, an existing display name or a locally persisted
//! alias must identify exactly one node. The management protocol still carries
//! only full node ids.

mod alias;
mod peer;
mod update;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nexcab_client::{AdminClient, AdminError};
use nexcab_platform::{AdminEndpoint, IpcError};
use nexcab_protocol::admin::{
    AdminErrorCode, DaemonStatus, NodeAddressView, NodeDetailView, NodeInviteResult,
    NodeOperationView, NodeRelationView, NodeSummaryView, ServiceChange, ServiceGroupView,
    ServiceHealthCheck, ServiceListResult, TcpMappingView,
};

use alias::{AliasError, AliasLock, AliasStore, validate_alias};
use peer::{ResolutionError, is_full_node_id, validate_peer_reference};

const EXIT_OK: u8 = 0;
const EXIT_USAGE: u8 = 2;
const EXIT_NOT_RUNNING: u8 = 3;
const EXIT_INCOMPATIBLE_VERSION: u8 = 4;
const EXIT_REQUEST_FAILED: u8 = 5;
const EXIT_BUSY: u8 = 6;

const USAGE: &str = "\
Usage: nexcab status
       nexcab nodes [PEER]
       nexcab services [GROUP|NODE:ENTRY]
       nexcab node list [PEER]
       nexcab node invite [--mode <mutual|outbound>] [--ttl <SECONDS>]
       nexcab node join <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>
       nexcab node revoke <PEER> [--direction <outbound|inbound>]
       nexcab node alias <PEER> [<ALIAS>|--clear]
       nexcab node address <PEER> [<ADDRESS>...|--clear]
       nexcab service list [GROUP|NODE:ENTRY]
       nexcab service add <FILE>
       nexcab service remove <GROUP>
       nexcab service enable <GROUP>
       nexcab service disable <GROUP>
       nexcab service reload
       nexcab service tcp <NODE:ENTRY> <PORT|auto>
       nexcab update --help
       nexcab --version
       nexcab --help

Commands:
  status                 Query the running daemon
  nodes, node list       List enrolled nodes with aliases and state, or
                         give one peer to see its connection details
  services, service list List local groups and remote TCP mappings, or
                         give one group or NODE:ENTRY to see its details
  update                 Run an offline upgrade or restore from the verified,
                         extracted target package. See nexcab update --help.

Nodes:
  node invite            Create a one-time invitation (default mutual, 600s,
                         range 1..=3600s). Outbound lets the invitee call you.
  node join              Join using the issuer's IP:port, token and SSH pin
  node revoke            Revoke both directions or only the specified one
  node alias             Show the local alias, set a new one or clear it
  node address           Show dial addresses, replace them in order or clear
                         the override to use the recorded addresses
  For alias and address, omit the value to view it. Use --clear or an
  explicit empty string (\"\") to clear.
  Aliases use ASCII hostname syntax (e.g. nas-1.home). Labels are 1..63
  letters or digits with internal hyphens. Up to 253 characters including
  dots. Matching ignores case. IP address literals are not aliases.

Services:
  service add            Create or fully replace a group from a TOML file
                         (the file stem is its ID)
  service remove         Remove a local service group
  service enable         Enable a local service group
  service disable        Disable a local service group
  service reload         Reload all local service files from disk
  service tcp            Set a remote mapping's local port (1..=65535) or
                         use auto to allocate one from the configured pool

Peer references:
  <PEER> accepts a full 64-character lowercase hex node id, a short id
  prefix (4+ lowercase hex characters), a display name from `node list` or
  a local alias. Ambiguous references are refused.
  For node alias, address and revoke, use a node id or local alias
  if the display name starts with --.

Service references:
  For `services` and `service list`, a target without ':' is a local group
  id. Use NODE:ENTRY to select a remote TCP mapping here or in `service tcp`.
  NODE follows the peer rules above. Everything after the first ':' is
  the original remote entry id.

Options:
  --version      Print the software version and exit
  -h, --help     Print this help and exit

Management exit codes (see `nexcab update --help` for upgrade exit codes):
  0  success
  2  usage error
  3  daemon is not running
  4  incompatible management protocol version
  5  admin request failed
  6  alias lock busy (another process holds it). Retry the command
";

/// Port argument of `service tcp`: a fixed loopback port or automatic
/// allocation.
enum TcpPort {
    /// Bind the mapping to this port (1..=65535).
    Port(u32),
    /// Restore pool-driven automatic port allocation.
    Auto,
}

enum Setting<T> {
    Show,
    Set(T),
    Clear,
}

enum Command {
    Status,
    ServiceAdd {
        path: PathBuf,
        group_id: String,
    },
    ServiceRemove(String),
    ServiceEnable(String),
    ServiceDisable(String),
    ServiceList,
    ServiceGroup(String),
    ServiceMapping {
        node_ref: String,
        entry_id: String,
    },
    ServiceTcp {
        node_ref: String,
        entry_id: String,
        port: TcpPort,
    },
    ServiceReload,
    NodeInvite {
        mode: String,
        ttl_secs: u64,
    },
    NodeJoin {
        address: String,
        token: String,
        pin: String,
    },
    NodeRevoke {
        peer: String,
        direction: Option<String>,
    },
    NodeList,
    NodeDetail(String),
    NodeAlias {
        peer: String,
        alias: Setting<String>,
    },
    NodeAddress {
        peer: String,
        addresses: Setting<Vec<String>>,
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
        "node" => parse_node_args(&args[1..]),
        "nodes" => parse_node_list(&args[1..]),
        "services" => parse_service_list(&args[1..]),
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
                    return Err("node invite --mode may be given only once".to_owned());
                }
                let Some(value) = args.get(index + 1) else {
                    return Err("node invite --mode requires a value".to_owned());
                };
                mode = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            "--ttl" => {
                if ttl_secs.is_some() {
                    return Err("node invite --ttl may be given only once".to_owned());
                }
                let Some(value) = args.get(index + 1) else {
                    return Err("node invite --ttl requires a value".to_owned());
                };
                let parsed = value
                    .to_string_lossy()
                    .parse::<u64>()
                    .map_err(|_| "node invite --ttl must be a positive integer".to_owned())?;
                if !(1..=3600).contains(&parsed) {
                    return Err("node invite --ttl must be between 1 and 3600 seconds".to_owned());
                }
                ttl_secs = Some(parsed);
                index += 2;
            }
            // Argument values are never echoed: a mistyped flag must not
            // print a token or other secret to the terminal.
            _ => return Err("unknown node invite argument".to_owned()),
        }
    }
    // Mutual is the common case: both sides can call each other afterwards.
    let mode = mode.unwrap_or_else(|| "mutual".to_owned());
    if mode != "outbound" && mode != "mutual" {
        return Err("node invite --mode must be outbound or mutual".to_owned());
    }
    Ok(Command::NodeInvite {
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

fn parse_join_args(args: &[OsString]) -> Result<Command, String> {
    let mut address: Option<String> = None;
    let mut token: Option<String> = None;
    let mut pin: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].to_string_lossy().into_owned();
        match arg.as_str() {
            "--token" => {
                if token.is_some() {
                    return Err("node join --token may be given only once".to_owned());
                }
                let Some(value) = args.get(index + 1) else {
                    return Err("node join --token requires a value".to_owned());
                };
                token = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            "--pin" => {
                if pin.is_some() {
                    return Err("node join --pin may be given only once".to_owned());
                }
                let Some(value) = args.get(index + 1) else {
                    return Err("node join --pin requires a value".to_owned());
                };
                pin = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            _ if arg.starts_with("--") => {
                return Err("unknown node join argument".to_owned());
            }
            _ => {
                if address.is_some() {
                    return Err("node join accepts exactly one address".to_owned());
                }
                address = Some(arg);
                index += 1;
            }
        }
    }
    let (Some(address), Some(token), Some(pin)) = (address, token, pin) else {
        return Err(
            "node join requires <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>".to_owned(),
        );
    };
    validate_join_address(&address)?;
    validate_join_token(&token)?;
    validate_join_pin(&pin)?;
    Ok(Command::NodeJoin {
        address,
        token,
        pin,
    })
}

fn parse_revoke_args(args: &[OsString]) -> Result<Command, String> {
    let mut peer: Option<String> = None;
    let mut direction: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].to_string_lossy().into_owned();
        match arg.as_str() {
            "--direction" => {
                if direction.is_some() {
                    return Err("node revoke --direction may be given only once".to_owned());
                }
                let Some(value) = args.get(index + 1) else {
                    return Err("node revoke --direction requires a value".to_owned());
                };
                let value = value.to_string_lossy().into_owned();
                if value != "outbound" && value != "inbound" {
                    return Err("node revoke --direction must be outbound or inbound".to_owned());
                }
                direction = Some(value);
                index += 2;
            }
            _ if arg.starts_with("--") => {
                return Err("unknown node revoke argument".to_owned());
            }
            _ => {
                if peer.is_some() {
                    return Err("node revoke accepts exactly one peer".to_owned());
                }
                peer = Some(arg);
                index += 1;
            }
        }
    }
    let Some(peer) = peer else {
        return Err("node revoke requires <PEER>".to_owned());
    };
    validate_peer_reference(&peer)?;
    Ok(Command::NodeRevoke { peer, direction })
}

fn list_target(args: &[OsString]) -> Result<Option<String>, String> {
    match args {
        [] => Ok(None),
        [target] => Ok(Some(target.to_string_lossy().into_owned())),
        _ => Err("unexpected extra arguments".to_owned()),
    }
}

fn parse_node_list(args: &[OsString]) -> Result<Command, String> {
    let Some(peer) = list_target(args)? else {
        return Ok(Command::NodeList);
    };
    validate_peer_reference(&peer)?;
    Ok(Command::NodeDetail(peer))
}

fn parse_node_args(args: &[OsString]) -> Result<Command, String> {
    let Some(subcommand) = args.first() else {
        return Err("missing node subcommand".to_owned());
    };
    let rest = &args[1..];
    match subcommand.to_string_lossy().as_ref() {
        "list" => parse_node_list(rest),
        "invite" => parse_invite_args(rest),
        "join" => parse_join_args(rest),
        "revoke" => parse_revoke_args(rest),
        "alias" => {
            let (peer, alias) = parse_setting(rest, "alias", |values| {
                let [alias] = values else {
                    return Err("node alias accepts only one alias".to_owned());
                };
                let alias = alias.to_string_lossy().into_owned();
                validate_alias(&alias)?;
                Ok(alias)
            })?;
            Ok(Command::NodeAlias { peer, alias })
        }
        "address" => {
            let (peer, addresses) = parse_setting(rest, "address", |values| {
                values
                    .iter()
                    .map(|value| {
                        let address = value.to_string_lossy();
                        if address.chars().any(char::is_control) {
                            return Err("address must not contain control characters".to_owned());
                        }
                        Ok(address.into_owned())
                    })
                    .collect()
            })?;
            Ok(Command::NodeAddress { peer, addresses })
        }
        other => Err(format!("unknown node subcommand: {other}")),
    }
}

/// Missing values only read. Clearing always requires one explicit argument.
fn parse_setting<T>(
    args: &[OsString],
    field: &str,
    parse_values: impl FnOnce(&[OsString]) -> Result<T, String>,
) -> Result<(String, Setting<T>), String> {
    let Some((peer, values)) = args.split_first() else {
        return Err(format!("node {field} requires a peer reference"));
    };
    let peer = peer.to_string_lossy().into_owned();
    if peer.starts_with("--") {
        return Err(format!(
            "node {field} requires a peer reference before options"
        ));
    }
    validate_peer_reference(&peer)?;
    let setting = match values {
        [] => Setting::Show,
        [value] if value.is_empty() || value == "--clear" => Setting::Clear,
        _ if values
            .iter()
            .any(|value| value.is_empty() || value.to_string_lossy().starts_with("--")) =>
        {
            return Err(format!(
                "invalid node {field} arguments. Use --clear by itself after the peer"
            ));
        }
        _ => Setting::Set(parse_values(values)?),
    };
    Ok((peer, setting))
}

fn parse_service_args(args: &[OsString]) -> Result<Command, String> {
    let Some(subcommand) = args.first() else {
        return Err("missing service subcommand".to_owned());
    };
    let rest = &args[1..];
    match subcommand.to_string_lossy().as_ref() {
        "add" => parse_service_add_args(rest),
        "reload" => {
            reject_extra(args)?;
            Ok(Command::ServiceReload)
        }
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
        "list" => parse_service_list(rest),
        "tcp" => parse_service_tcp_args(rest),
        other => Err(format!("unknown service subcommand: {other}")),
    }
}

fn parse_service_list(args: &[OsString]) -> Result<Command, String> {
    let Some(target) = list_target(args)? else {
        return Ok(Command::ServiceList);
    };
    if target.is_empty() {
        return Err("service group id must not be empty".to_owned());
    }
    match mapping_reference(&target)? {
        Some((node_ref, entry_id)) => Ok(Command::ServiceMapping {
            node_ref: node_ref.to_owned(),
            entry_id: entry_id.to_owned(),
        }),
        None => Ok(Command::ServiceGroup(target)),
    }
}

/// A local group id cannot contain ':'. A remote entry id may contain it.
fn mapping_reference(target: &str) -> Result<Option<(&str, &str)>, String> {
    let Some((node_ref, entry_id)) = target.split_once(':') else {
        return Ok(None);
    };
    validate_peer_reference(node_ref)?;
    validate_service_entry_id(entry_id)?;
    Ok(Some((node_ref, entry_id)))
}

fn parse_service_tcp_args(args: &[OsString]) -> Result<Command, String> {
    let Some(reference) = args.first() else {
        return Err("service tcp requires <NODE:ENTRY> <PORT|auto>".to_owned());
    };
    if args.len() > 2 {
        return Err("unexpected extra arguments".to_owned());
    }
    let Some(port_arg) = args.get(1) else {
        return Err("service tcp requires a port or auto".to_owned());
    };
    let reference = reference.to_string_lossy();
    let (node_ref, entry_id) = mapping_reference(&reference)?
        .ok_or_else(|| "service tcp requires a <NODE_REF>:<ENTRY_ID> reference".to_owned())?;
    let port = parse_tcp_port(port_arg.to_string_lossy().as_ref())?;
    Ok(Command::ServiceTcp {
        node_ref: node_ref.to_owned(),
        entry_id: entry_id.to_owned(),
        port,
    })
}

/// Validates the raw entry id of a `<NODE_REF>:<ENTRY_ID>` service reference:
/// non-empty, at most 256 bytes and free of control characters. Checked before
/// connecting so a malformed reference is a usage error.
fn validate_service_entry_id(entry_id: &str) -> Result<(), String> {
    if entry_id.is_empty() {
        return Err("service entry id must not be empty".to_owned());
    }
    if entry_id.len() > 256 {
        return Err("service entry id must be at most 256 bytes".to_owned());
    }
    if entry_id.chars().any(char::is_control) {
        return Err("service entry id must not contain control characters".to_owned());
    }
    Ok(())
}

/// Parses the port argument of `service tcp`: the lowercase literal `auto` or
/// an ASCII decimal port in `1..=65535`. Anything else (0, > 65535, non-numeric,
/// wrong-case `auto`) is a usage error; the value is never echoed.
fn parse_tcp_port(arg: &str) -> Result<TcpPort, String> {
    if arg == "auto" {
        return Ok(TcpPort::Auto);
    }
    let invalid = "service tcp requires a port between 1 and 65535 or auto";
    if arg.is_empty() || !arg.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid.to_owned());
    }
    let port: u32 = arg.parse().map_err(|_| invalid.to_owned())?;
    if port == 0 || port > 65_535 {
        return Err(invalid.to_owned());
    }
    Ok(TcpPort::Port(port))
}

fn parse_service_add_args(args: &[OsString]) -> Result<Command, String> {
    let [file] = args else {
        return Err("service add requires a TOML file path".to_owned());
    };
    if file.to_string_lossy().starts_with("--") {
        return Err("unknown service add option".to_owned());
    }
    let path = PathBuf::from(file);
    let group_id = group_id_from_path(&path)?;
    Ok(Command::ServiceAdd { path, group_id })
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
    if let [command, rest @ ..] = args.as_slice()
        && command == "update"
    {
        return update::run(rest);
    }
    #[cfg(windows)]
    if let [flag, rest @ ..] = args.as_slice()
        && flag == "--service-ready"
    {
        return service_ready(rest);
    }
    match parse_args(&args) {
        Ok(Command::Version) => {
            println!("{}", nexcab_platform::version_line("nexcab"));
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
    match &command {
        Command::NodeAlias { peer, alias } => return run_node_alias(peer, alias),
        Command::NodeDetail(peer) => return run_with_resolved_peer(peer, show_node),
        Command::NodeRevoke { peer, direction } => {
            return run_node_revoke(peer, direction.as_deref());
        }
        Command::NodeAddress { peer, addresses } => return run_node_address(peer, addresses),
        Command::ServiceMapping { node_ref, entry_id } => {
            return run_with_resolved_peer(node_ref, |client, node_id| {
                print_mapping_result(client.tcp_mapping_show(node_id, entry_id))
            });
        }
        Command::ServiceTcp {
            node_ref,
            entry_id,
            port,
        } => return run_service_tcp(node_ref, entry_id, port),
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
        Command::ServiceAdd { path, group_id } => run_service_file(&mut client, &path, &group_id),
        Command::ServiceRemove(group_id) => print_change_result(client.service_remove(&group_id)),
        Command::ServiceEnable(group_id) => print_change_result(client.service_enable(&group_id)),
        Command::ServiceDisable(group_id) => print_change_result(client.service_disable(&group_id)),
        Command::ServiceGroup(group_id) => match client.service_show(&group_id) {
            Ok(result) => {
                println!("snapshot_version: {}", result.snapshot_version);
                print_group(&result.group);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_error(error),
        },
        Command::ServiceList => {
            let result = match client.service_list() {
                Ok(result) => result,
                Err(error) => return report_error(error),
            };
            let mappings = match client.tcp_mapping_list() {
                Ok(mappings) => mappings,
                Err(error) => return report_tcp_mapping_error(error),
            };
            print_list(&result);
            print_tcp_mapping_lines(&mappings);
            ExitCode::from(EXIT_OK)
        }
        Command::ServiceReload => print_change_result(client.reload()),
        Command::NodeInvite { mode, ttl_secs } => match client.invite(&mode, ttl_secs) {
            Ok(invite) => {
                print_invite(&invite);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_enrollment_error(error),
        },
        Command::NodeJoin {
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
                let aliases = match AliasStore::load_default() {
                    Ok(aliases) => aliases,
                    Err(error) => return report_alias_error(error),
                };
                let by_id: std::collections::BTreeMap<_, _> =
                    aliases.iter().map(|(alias, id)| (id, alias)).collect();
                for node in &nodes {
                    print_node_summary(node, by_id.get(node.node_id.as_str()).copied());
                }
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_node_error(error),
        },
        Command::NodeAlias { .. }
        | Command::NodeDetail(_)
        | Command::NodeRevoke { .. }
        | Command::NodeAddress { .. }
        | Command::ServiceMapping { .. }
        | Command::ServiceTcp { .. } => unreachable!("handled before connecting"),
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
    peer::resolve_peer(reference, &nodes, aliases).map_err(report_resolution_error)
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

fn show_node(client: &mut AdminClient, node_id: &str) -> ExitCode {
    match client.node_show(node_id) {
        Ok(node) => {
            print_node_detail(&node);
            ExitCode::from(EXIT_OK)
        }
        Err(error) => report_node_error(error),
    }
}

fn run_node_revoke(peer: &str, direction: Option<&str>) -> ExitCode {
    run_with_resolved_peer(peer, |client, node_id| {
        unlink_peer(client, node_id, direction)
    })
}

/// Runs `service tcp <NODE_REF>:<ENTRY_ID> <PORT|auto>`: resolves the node
/// reference and binds the mapping to a fixed port or restores automatic
/// allocation, then prints the six mapping fields.
fn run_service_tcp(node_ref: &str, entry_id: &str, port: &TcpPort) -> ExitCode {
    run_with_resolved_peer(node_ref, |client, node_id| {
        let result = match port {
            TcpPort::Port(port) => client.tcp_mapping_set_port(node_id, entry_id, *port),
            TcpPort::Auto => client.tcp_mapping_set_auto(node_id, entry_id),
        };
        print_mapping_result(result)
    })
}

fn run_node_address(peer: &str, addresses: &Setting<Vec<String>>) -> ExitCode {
    run_with_resolved_peer(peer, |client, node_id| {
        let result = match addresses {
            Setting::Show => client.node_address_list(node_id),
            Setting::Set(values) => client.node_address_set(node_id, values),
            Setting::Clear => client.node_address_clear(node_id),
        };
        match result {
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

fn run_node_alias(peer: &str, action: &Setting<String>) -> ExitCode {
    // Only reading a full id can skip the lock. Every writer and every
    // lookup by name uses the same alias snapshot through resolution and save.
    let _lock = if is_full_node_id(peer) && matches!(action, Setting::Show) {
        None
    } else {
        match AliasLock::acquire_default() {
            Ok(lock) => Some(lock),
            Err(error) => return report_alias_error(error),
        }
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
    match action {
        Setting::Show => print_alias(store.alias_for_node(&node_id).unwrap_or("-"), &node_id),
        Setting::Set(alias) => {
            match store.assign(&node_id, alias) {
                Ok(true) => {
                    if let Err(error) = store.save_default() {
                        return report_alias_error(error);
                    }
                }
                Ok(false) => {}
                Err(error) => return report_alias_error(error),
            }
            print_alias(alias, &node_id);
        }
        Setting::Clear => {
            let Some(alias) = store.remove_for_node(&node_id) else {
                eprintln!("nexcab: alias not found: {peer}");
                return ExitCode::from(EXIT_REQUEST_FAILED);
            };
            if let Err(error) = store.save_default() {
                return report_alias_error(error);
            }
            println!("alias removed: {alias}");
        }
    }
    ExitCode::from(EXIT_OK)
}

fn run_service_file(client: &mut AdminClient, path: &Path, group_id: &str) -> ExitCode {
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) => {
            eprintln!(
                "nexcab: admin request failed: failed to read service file {}: {error}",
                path.display()
            );
            return ExitCode::from(EXIT_REQUEST_FAILED);
        }
    };
    print_change_result(client.service_add(group_id, &content))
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

fn print_mapping_result(result: Result<TcpMappingView, AdminError>) -> ExitCode {
    match result {
        Ok(mapping) => {
            print_tcp_mapping(&mapping);
            ExitCode::from(EXIT_OK)
        }
        Err(error) => report_tcp_mapping_error(error),
    }
}

/// Single-mapping queries and port changes print the same six fields.
/// An absent port and an absent error code render as `-`.
fn print_tcp_mapping(mapping: &TcpMappingView) {
    println!("source_node_id: {}", mapping.source_node_id);
    println!("entry_id: {}", mapping.entry_id);
    println!(
        "assigned_port: {}",
        mapping
            .assigned_port
            .map(|port| port.to_string())
            .unwrap_or_else(|| "-".to_owned())
    );
    println!("mode: {}", mapping.mode);
    println!("state: {}", mapping.state);
    println!(
        "last_error: {}",
        mapping.last_error.as_deref().unwrap_or("-")
    );
}

/// Prints one `service list` remote mapping line in the frozen form.
fn print_tcp_mapping_line(mapping: &TcpMappingView) {
    println!(
        "mapping: source_node_id={} entry_id={} assigned_port={} mode={} state={} last_error={}",
        mapping.source_node_id,
        mapping.entry_id,
        mapping
            .assigned_port
            .map(|port| port.to_string())
            .unwrap_or_else(|| "-".to_owned()),
        mapping.mode,
        mapping.state,
        mapping.last_error.as_deref().unwrap_or("-"),
    );
}

/// Prints the `service list` remote mapping lines sorted by
/// `(source_node_id, entry_id)`. An empty list prints nothing, keeping the
/// local group output byte-identical.
fn print_tcp_mapping_lines(mappings: &[TcpMappingView]) {
    let mut sorted: Vec<&TcpMappingView> = mappings.iter().collect();
    sorted.sort_by(|left, right| {
        (&left.source_node_id, &left.entry_id).cmp(&(&right.source_node_id, &right.entry_id))
    });
    for mapping in sorted {
        print_tcp_mapping_line(mapping);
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

/// Reports a TCP mapping management failure using fixed text keyed by error
/// code. Server-provided messages (which may carry raw storage diagnostics)
/// are never echoed; exit codes stay 3 not running, 4 incompatible version,
/// 5 failed.
fn report_tcp_mapping_error(error: AdminError) -> ExitCode {
    match error {
        AdminError::ServerError { code, .. } => {
            let label = match code {
                AdminErrorCode::InvalidTcpRequest => "invalid tcp request",
                AdminErrorCode::TcpTargetNotFound => "tcp mapping not found",
                AdminErrorCode::TcpTargetNotTcpPort => "target is not a remote tcp_port mapping",
                AdminErrorCode::TcpPortConflict => "tcp port is already assigned",
                AdminErrorCode::TcpPortUnavailable => "tcp port is unavailable",
                AdminErrorCode::TcpPoolExhausted => "tcp port pool is exhausted",
                AdminErrorCode::UnsupportedRequest => {
                    "tcp port management is not supported by the daemon"
                }
                AdminErrorCode::ResponseTooLarge => {
                    "tcp mapping response exceeds management frame limit"
                }
                _ => "tcp port management is unavailable",
            };
            eprintln!("nexcab: {label} ({code})");
            ExitCode::from(EXIT_REQUEST_FAILED)
        }
        other => report_error(other),
    }
}

/// Reports a node invitation, join or revocation failure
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
        AdminError::IncompatibleEnvelope => {
            eprintln!("nexcab: incompatible management protocol version");
            ExitCode::from(EXIT_INCOMPATIBLE_VERSION)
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

fn print_node_summary(node: &NodeSummaryView, alias: Option<&str>) {
    println!(
        "node: {} name={} alias={} state={} offline_reason={}",
        node.node_id,
        node.name.as_deref().unwrap_or("-"),
        alias.unwrap_or("-"),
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

#[cfg(windows)]
fn service_ready(args: &[OsString]) -> ExitCode {
    let [pid] = args else {
        return ExitCode::from(EXIT_USAGE);
    };
    let Some(pid) = pid
        .to_str()
        .filter(|pid| pid.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|pid| pid.parse::<std::num::NonZeroU32>().ok())
    else {
        return ExitCode::from(EXIT_USAGE);
    };

    let result = AdminEndpoint::default_for_user()
        .map_err(AdminError::from)
        .and_then(|endpoint| AdminClient::connect_for_process(&endpoint, pid))
        .and_then(|mut client| client.status());
    ExitCode::from(if result.is_ok() {
        EXIT_OK
    } else {
        EXIT_REQUEST_FAILED
    })
}
