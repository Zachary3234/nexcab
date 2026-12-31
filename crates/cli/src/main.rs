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
//! Peer references are sent to the local daemon. Only that daemon knows
//! the active relationships, published display names and private aliases.

mod catalog;
mod style;
mod update;
use style::{OUT, label};

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nexcab_client::{AdminClient, AdminError};
use nexcab_platform::{AdminEndpoint, IpcError};
use nexcab_protocol::admin::{
    AdminErrorCode, CatalogQuery, DaemonStatus, NodeAddressView, NodeDetailView, NodeInviteResult,
    NodeOperationView, NodeRelationView, NodeSummaryView, ServiceChange, ServiceGroupView,
    ServiceHealthCheck, TcpMappingView,
};
use nexcab_protocol::cidr::InviteSourceCidrs;

use nexcab_core::{validate_alias, validate_group_id, validate_node_reference};

const EXIT_OK: u8 = 0;
const EXIT_USAGE: u8 = 2;
const EXIT_NOT_RUNNING: u8 = 3;
const EXIT_INCOMPATIBLE_VERSION: u8 = 4;
const EXIT_REQUEST_FAILED: u8 = 5;

const HELP: &str = "\
Usage: nexcab status                      Show daemon status
       nexcab nodes [PEER]                List nodes or inspect one
       nexcab services [TARGET]           List services or inspect one
       nexcab node <COMMAND>              Manage nodes and local aliases
       nexcab service <COMMAND>           Manage groups and TCP mappings
       nexcab update <OPERATION>          Check releases, download or run an offline upgrade

Shortcuts:
  nexcab nodes [PEER]                 = nexcab node list [PEER]
  nexcab services [TARGET]            = nexcab service list [TARGET]

Command help:
  nexcab node --help      Invite, join, revoke, list, alias and address
  nexcab service --help   List, add, remove, enable, disable, reload and set
  nexcab update --help    Check and download releases. Upgrade, recover or restore
                          using the verified, extracted target package

Options:
  -h, --help    Show help for NexCab or a command group
  --version     Print the software version and exit

Terminal style:
  NEXCAB_COLOR=auto|always|never (default auto). A nonempty NO_COLOR
  or TERM=dumb always disables styling. JSON and tokens stay plain.

Management exit codes:
  0  success
  2  usage error
  3  daemon is not running
  4  incompatible management protocol version
  5  admin request failed
";

const NODE_HELP: &str = "\
Usage: nexcab node list [PEER]
       nexcab nodes [PEER]
       nexcab node invite [--mode <mutual|outbound>] [--ttl <SECONDS>] [--allow-cidr <CIDR>]...
       nexcab node join <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>
       nexcab node revoke <PEER> [--direction <outbound|inbound>]
       nexcab node alias <PEER> [<ALIAS>|--clear]
       nexcab node address <PEER> [<ADDRESS>...|--clear]

Commands:
  list       List enrolled nodes with aliases and state, or inspect one peer
  invite     Create a one-time invitation (default mutual, TTL 600s).
             TTL must be 1..=3600s. Outbound lets the invitee call you.
             Repeat --allow-cidr to limit initial enrollment by TCP peer IP.
             Use IPv4 or IPv6 networks with zero host bits. Up to 32 CIDRs
             and 512 bytes including separators. NAT and proxies may change
             the peer IP. A /0 permits every address in its IP family.
  join       Join using the issuer's IP:port, token and SSH pin
  revoke     Revoke both directions or only the specified one
  alias      Show the local alias, set a new one or clear it
  address    Show dial addresses, replace them in order or clear the override
             to use the recorded addresses

Local settings:
  For alias and address, omit the value to view it. Use --clear or an
  explicit empty string (\"\") to clear.
  Aliases use ASCII hostname syntax (e.g. nas-1.home). Labels are 1..63
  letters or digits with internal hyphens. Up to 253 characters including
  dots. Matching ignores case. IP address literals are not aliases.

Peer references:
  The daemon accepts a full 64-character lowercase hex node id directly.
  Otherwise it matches lowercase hex prefixes (4..63 characters), exact
  display names (default node- plus the first 8 id characters) and local
  aliases. Multiple matches must identify the same node. Unknown and
  ambiguous references are refused. Aliases belong to this daemon's
  database and are never shared with other nodes.
  For node alias, address and revoke, use a node id or local alias
  if the display name starts with --.
";

const SERVICE_HELP: &str = "\
Usage: nexcab service list [TARGET]
       nexcab services [TARGET]
       nexcab service list --local
       nexcab service list --node <NODE>
       nexcab service list --group <NODE:GROUP>
       nexcab service list --entry <NODE:ENTRY>
       nexcab service add <FILE> [--group <GROUP>]
       nexcab service remove <GROUP>
       nexcab service enable <GROUP>
       nexcab service disable <GROUP>
       nexcab service reload
       nexcab service set <NODE:ENTRY> --port <PORT|auto>

Commands:
  list       List local and remote HTTP and TCP services by node.
             Use --local for this node's services only.
             The 'services' shortcut accepts the same options.
  add        Create or fully replace a group from a TOML file.
             Without --group, use the file stem as a root group ID.
             With --group, use the exact ID, e.g. llm/ollama.
  remove     Remove a local service group
  enable     Enable a local service group
  disable    Disable a local service group
  reload     Reload all local service files from disk
  set        Set a remote TCP mapping's local port (1..=65535) or use auto
             to allocate one from the configured pool

Service references:
  TARGET is GROUP, NODE, NODE:ENTRY or NODE:GROUP.
  Local groups take precedence over nodes. Use --node to select a node.
  After the first ':', entries take precedence over groups. Use --group
  to select a remote group or --entry to select only an entry.
  Select one target or one list option. 'service set' requires NODE:ENTRY and --port.
  Use 'services' or 'service list' before a positional target.
  Import a file named --name.toml with 'nexcab service add ./--name.toml --group name'.
  NODE can be a full node ID, a lowercase hex prefix (4..63 characters),
  a display name or a local alias. See 'nexcab node --help'.
  If a display name contains ':', use a node ID or local alias.
";

/// Port argument of `service set`: a fixed loopback port or automatic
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
    ServiceCatalog(CatalogQuery),
    ServiceGroup(String),
    ServiceSetPort {
        node_ref: String,
        entry_id: String,
        port: TcpPort,
    },
    ServiceReload,
    NodeInvite {
        mode: String,
        ttl_secs: u64,
        source_cidrs: Option<InviteSourceCidrs>,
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
    Help(&'static str),
}

fn parse_args(args: &[OsString]) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Ok(Command::Help(HELP));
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
        "--help" | "-h" => parse_help(args, HELP),
        other => Err(format!("unknown command or option: {other}")),
    }
}

fn parse_help(args: &[OsString], text: &'static str) -> Result<Command, String> {
    reject_extra(args)?;
    Ok(Command::Help(text))
}

fn is_help(argument: &OsStr) -> bool {
    argument == "--help" || argument == "-h"
}

fn is_option(argument: &OsStr) -> bool {
    argument.as_encoded_bytes().starts_with(b"--") || argument == "-h"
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
    let mut source_values = Vec::new();
    let mut index = 0;
    while index < args.len() {
        let flag = args[index].to_string_lossy();
        match flag.as_ref() {
            "--mode" => {
                if mode.is_some() {
                    return Err("node invite --mode may be given only once".to_owned());
                }
                let Some(value) = args.get(index + 1).filter(|value| !is_option(value)) else {
                    return Err("node invite --mode requires a value".to_owned());
                };
                mode = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            "--ttl" => {
                if ttl_secs.is_some() {
                    return Err("node invite --ttl may be given only once".to_owned());
                }
                let Some(value) = args.get(index + 1).filter(|value| !is_option(value)) else {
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
            "--allow-cidr" => {
                let value = args
                    .get(index + 1)
                    .filter(|value| !is_option(value))
                    .and_then(|value| value.to_str())
                    .ok_or_else(|| {
                        "node invite --allow-cidr requires an IPv4 or IPv6 CIDR".to_owned()
                    })?;
                source_values.push(value);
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
    let source_cidrs = if source_values.is_empty() {
        None
    } else {
        Some(
            InviteSourceCidrs::parse(source_values)
                .map_err(|error| format!("node invite --allow-cidr: {error}"))?,
        )
    };
    Ok(Command::NodeInvite {
        mode,
        ttl_secs: ttl_secs.unwrap_or(600),
        source_cidrs,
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
                let Some(value) = args.get(index + 1).filter(|value| !is_option(value)) else {
                    return Err("node join --token requires a value".to_owned());
                };
                token = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            "--pin" => {
                if pin.is_some() {
                    return Err("node join --pin may be given only once".to_owned());
                }
                let Some(value) = args.get(index + 1).filter(|value| !is_option(value)) else {
                    return Err("node join --pin requires a value".to_owned());
                };
                pin = Some(value.to_string_lossy().into_owned());
                index += 2;
            }
            _ if is_option(&args[index]) => {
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
                let Some(value) = args.get(index + 1).filter(|value| !is_option(value)) else {
                    return Err("node revoke --direction requires a value".to_owned());
                };
                let value = value.to_string_lossy().into_owned();
                if value != "outbound" && value != "inbound" {
                    return Err("node revoke --direction must be outbound or inbound".to_owned());
                }
                direction = Some(value);
                index += 2;
            }
            _ if is_option(&args[index]) => {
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
    validate_node_reference(&peer)?;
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
    if args.first().is_some_and(|arg| is_help(arg)) {
        return parse_help(args, NODE_HELP);
    }
    let Some(peer) = list_target(args)? else {
        return Ok(Command::NodeList);
    };
    validate_node_reference(&peer)?;
    Ok(Command::NodeDetail(peer))
}

fn parse_node_args(args: &[OsString]) -> Result<Command, String> {
    let Some(subcommand) = args.first() else {
        return Err("missing node subcommand".to_owned());
    };
    let rest = &args[1..];
    match subcommand.to_string_lossy().as_ref() {
        "--help" | "-h" => parse_help(args, NODE_HELP),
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
    if is_option(peer) {
        return Err(format!(
            "node {field} requires a peer reference before options"
        ));
    }
    let peer = peer.to_string_lossy().into_owned();
    validate_node_reference(&peer)?;
    let setting = match values {
        [] => Setting::Show,
        [value] if value.is_empty() || value == "--clear" => Setting::Clear,
        _ if values
            .iter()
            .any(|value| value.is_empty() || is_option(value)) =>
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
        "--help" | "-h" => parse_help(args, SERVICE_HELP),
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
        "set" => parse_service_set_args(rest),
        other => Err(format!("unknown service subcommand: {other}")),
    }
}

fn parse_service_list(args: &[OsString]) -> Result<Command, String> {
    if let [option, rest @ ..] = args {
        if is_help(option) {
            return parse_help(args, SERVICE_HELP);
        }
        if option == "--local" {
            reject_extra(args)?;
            return Ok(Command::ServiceCatalog(CatalogQuery::Local));
        }
        if option == "--node" {
            let peer = list_target(rest)?
                .filter(|peer| {
                    !matches!(
                        peer.as_str(),
                        "--local"
                            | "--node"
                            | "--group"
                            | "--entry"
                            | "--version"
                            | "--help"
                            | "-h"
                    )
                })
                .ok_or("--node requires a node reference")?;
            validate_node_reference(&peer)?;
            return Ok(Command::ServiceCatalog(CatalogQuery::Node { peer }));
        }
        if option == "--group" || option == "--entry" {
            let group_only = option == "--group";
            let missing = if group_only {
                "--group requires NODE:GROUP"
            } else {
                "--entry requires NODE:ENTRY"
            };
            let value = list_target(rest)?.ok_or(missing)?;
            let (peer, target) = mapping_reference(&value)?.ok_or(missing)?;
            let query = if group_only {
                CatalogQuery::Target {
                    peer: peer.to_owned(),
                    target: target.to_owned(),
                    group_only: true,
                }
            } else {
                CatalogQuery::Entry {
                    peer: peer.to_owned(),
                    entry_id: target.to_owned(),
                }
            };
            return Ok(Command::ServiceCatalog(query));
        }
    }
    let Some(target) = list_target(args)? else {
        return Ok(Command::ServiceCatalog(CatalogQuery::All));
    };
    if target.is_empty() {
        return Err("service group id must not be empty".to_owned());
    }
    match mapping_reference(&target)? {
        Some((peer, target)) => Ok(Command::ServiceCatalog(CatalogQuery::Target {
            peer: peer.to_owned(),
            target: target.to_owned(),
            group_only: false,
        })),
        None => Ok(Command::ServiceGroup(target)),
    }
}

/// A local group id cannot contain ':'. A remote entry id may contain it.
fn mapping_reference(target: &str) -> Result<Option<(&str, &str)>, String> {
    let Some((node_ref, entry_id)) = target.split_once(':') else {
        return Ok(None);
    };
    validate_node_reference(node_ref)?;
    validate_service_entry_id(entry_id)?;
    Ok(Some((node_ref, entry_id)))
}

fn parse_service_set_args(args: &[OsString]) -> Result<Command, String> {
    let (reference, port_arg) = match args {
        [reference, option, port] if option == "--port" => (reference, port),
        [option, port, reference] if option == "--port" => (reference, port),
        _ if args.len() > 3 => return Err("unexpected extra arguments".to_owned()),
        _ => return Err("service set requires <NODE:ENTRY> --port <PORT|auto>".to_owned()),
    };
    let reference = reference.to_string_lossy();
    let (node_ref, entry_id) = mapping_reference(&reference)?
        .ok_or_else(|| "service set requires a <NODE_REF>:<ENTRY_ID> reference".to_owned())?;
    let port = parse_tcp_port(port_arg.to_string_lossy().as_ref())?;
    Ok(Command::ServiceSetPort {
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

/// Parses the port argument of `service set`: the lowercase literal `auto` or
/// an ASCII decimal port in `1..=65535`. Anything else (0, > 65535, non-numeric,
/// wrong-case `auto`) is a usage error; the value is never echoed.
fn parse_tcp_port(arg: &str) -> Result<TcpPort, String> {
    if arg == "auto" {
        return Ok(TcpPort::Auto);
    }
    let invalid = "service set --port requires a port between 1 and 65535 or auto";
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
    let (file, target) = match args {
        [option] | [_, option] if option == "--group" => {
            return Err("--group requires a service group id".to_owned());
        }
        [file] => (file, None),
        [file, option, group] if option == "--group" => (file, Some(group)),
        [option, group, file] if option == "--group" => (file, Some(group)),
        _ => return Err("service add requires a TOML file path".to_owned()),
    };
    if is_option(file) {
        return Err("unknown service add option".to_owned());
    }
    let path = PathBuf::from(file);
    let file_group = group_id_from_path(&path)?;
    let group_id = match target {
        None => file_group,
        Some(group) => {
            if is_option(group) {
                return Err("--group requires a service group id".to_owned());
            }
            let group = group.to_str().ok_or("service group id must be UTF-8")?;
            validate_group_id(group).map_err(|error| error.to_string())?;
            group.to_owned()
        }
    };
    Ok(Command::ServiceAdd { path, group_id })
}

fn parse_group_arg(args: &[OsString], command: &str) -> Result<String, String> {
    match args {
        [group] if !is_option(group) => Ok(group.to_string_lossy().into_owned()),
        [] | [_] => Err(format!("{command} requires a service group id")),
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
        Ok(Command::Help(text)) => {
            print!("{}", OUT.help(text));
            ExitCode::from(EXIT_OK)
        }
        Ok(command) => run_command(command),
        Err(message) => {
            let command = match args.first().and_then(|arg| arg.to_str()) {
                Some("node" | "nodes") => "nexcab node",
                Some("service" | "services") => "nexcab service",
                _ => "nexcab",
            };
            style::error(label(&message));
            eprintln!("Run '{command} --help' for usage.");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn connect() -> Result<AdminClient, ExitCode> {
    let endpoint = match AdminEndpoint::default_for_user() {
        Ok(endpoint) => endpoint,
        Err(error) => {
            style::error(format_args!("admin request failed: {error}"));
            return Err(ExitCode::from(EXIT_REQUEST_FAILED));
        }
    };
    AdminClient::connect(&endpoint).map_err(report_error)
}

fn run_command(command: Command) -> ExitCode {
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
            Err(AdminError::ServerError {
                code: AdminErrorCode::ServiceNotFound,
                ..
            }) if validate_node_reference(&group_id).is_ok() => {
                catalog::run(&mut client, CatalogQuery::Node { peer: group_id })
            }
            Err(error) => report_error(error),
        },
        Command::ServiceCatalog(query) => catalog::run(&mut client, query),
        Command::ServiceReload => print_change_result(client.reload()),
        Command::NodeInvite {
            mode,
            ttl_secs,
            source_cidrs,
        } => {
            let result = match source_cidrs {
                Some(cidrs) => client.invite_restricted(&mode, ttl_secs, &cidrs),
                None => client
                    .invite(&mode, ttl_secs)
                    .map(|invite| (invite, Vec::new())),
            };
            match result {
                Ok((invite, allowed_source_cidrs)) => {
                    print_invite(&invite);
                    if !allowed_source_cidrs.is_empty() {
                        println!("allowed_source_cidrs: {}", allowed_source_cidrs.join(", "));
                    }
                    ExitCode::from(EXIT_OK)
                }
                Err(error) => report_enrollment_error(error),
            }
        }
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
                for node in &nodes {
                    print_node_summary(node);
                }
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_node_error(error),
        },
        Command::NodeAlias { peer, alias } => run_node_alias(&mut client, &peer, &alias),
        Command::NodeDetail(peer) => match client.node_show(&peer) {
            Ok(node) => {
                print_node_detail(&node);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => report_node_error(error),
        },
        Command::NodeRevoke { peer, direction } => {
            unlink_peer(&mut client, &peer, direction.as_deref())
        }
        Command::NodeAddress { peer, addresses } => {
            run_node_address(&mut client, &peer, &addresses)
        }
        Command::ServiceSetPort {
            node_ref,
            entry_id,
            port,
        } => print_mapping_result(match port {
            TcpPort::Port(port) => client.tcp_mapping_set_port(&node_ref, &entry_id, port),
            TcpPort::Auto => client.tcp_mapping_set_auto(&node_ref, &entry_id),
        }),
        Command::Version | Command::Help(_) => unreachable!("handled before connecting"),
    }
}

fn run_node_address(
    client: &mut AdminClient,
    peer: &str,
    addresses: &Setting<Vec<String>>,
) -> ExitCode {
    let result = match addresses {
        Setting::Show => client.node_address_list(peer),
        Setting::Set(values) => client.node_address_set(peer, values),
        Setting::Clear => client.node_address_clear(peer),
    };
    match result {
        Ok(view) => {
            print_node_address(&view);
            ExitCode::from(EXIT_OK)
        }
        Err(error) => report_node_address_error(error),
    }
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

fn run_node_alias(client: &mut AdminClient, peer: &str, action: &Setting<String>) -> ExitCode {
    let result = match action {
        Setting::Show => client.node_alias_show(peer),
        Setting::Set(alias) => client
            .node_alias_set(peer, alias)
            .map(|(id, value)| (id, Some(value))),
        Setting::Clear => {
            return match client.node_alias_clear(peer) {
                Ok((_, alias)) => {
                    println!("alias removed: {alias}");
                    ExitCode::from(EXIT_OK)
                }
                Err(error) => report_alias_error(error),
            };
        }
    };
    match result {
        Ok((id, alias)) => {
            println!("alias: {} node_id: {id}", alias.as_deref().unwrap_or("-"));
            ExitCode::from(EXIT_OK)
        }
        Err(error) => report_alias_error(error),
    }
}

fn run_service_file(client: &mut AdminClient, path: &Path, group_id: &str) -> ExitCode {
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) => {
            style::error(format_args!(
                "admin request failed: failed to read service file {}: {error}",
                path.display()
            ));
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

fn print_group(group: &ServiceGroupView) {
    print!(
        "{} visibility={} enabled={}",
        OUT.underline(format_args!(
            "group: {} ({})",
            label(&group.group_id),
            label(&group.name)
        )),
        group.visibility,
        group.enabled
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

/// A port change reports the full assigned mapping.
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
    println!("state: {}", OUT.status(mapping.state.as_str()));
    println!(
        "last_error: {}",
        mapping.last_error.as_deref().unwrap_or("-")
    );
}

/// Only display local labels. A remote diagnostic could contain private details.
fn report_peer_error(error: AdminError, describe: fn(AdminErrorCode) -> &'static str) -> ExitCode {
    let AdminError::ServerError { code, .. } = error else {
        return report_error(error);
    };
    let label = match code {
        AdminErrorCode::InvalidNodeRequest => "invalid node request",
        AdminErrorCode::NodeNotFound => "node not found",
        AdminErrorCode::AmbiguousNodeReference => "ambiguous node reference. Use the full node id",
        _ => describe(code),
    };
    style::error(format_args!("{label} ({code})"));
    ExitCode::from(EXIT_REQUEST_FAILED)
}

fn report_alias_error(error: AdminError) -> ExitCode {
    report_peer_error(error, |code| match code {
        AdminErrorCode::AliasConflict => "alias already assigned to another node",
        AdminErrorCode::AliasNotFound => "alias not found",
        AdminErrorCode::UnsupportedRequest => "node aliases are not supported by the daemon",
        _ => "node aliases are unavailable",
    })
}

fn report_node_error(error: AdminError) -> ExitCode {
    report_peer_error(error, |code| match code {
        AdminErrorCode::UnsupportedRequest => "node diagnostics are not supported by the daemon",
        AdminErrorCode::ResponseTooLarge => "node list response exceeds management frame limit",
        _ => "node diagnostics are unavailable",
    })
}

fn report_node_address_error(error: AdminError) -> ExitCode {
    report_peer_error(error, |code| match code {
        AdminErrorCode::UnsupportedRequest => {
            "node address maintenance is not supported by the daemon"
        }
        AdminErrorCode::ResponseTooLarge => "node address response exceeds management frame limit",
        _ => "node address maintenance is unavailable",
    })
}

fn report_tcp_mapping_error(error: AdminError) -> ExitCode {
    report_peer_error(error, |code| match code {
        AdminErrorCode::InvalidTcpRequest => "invalid tcp request",
        AdminErrorCode::TcpTargetNotFound => "tcp mapping not found",
        AdminErrorCode::TcpTargetNotTcpPort => "target is not a remote tcp_port mapping",
        AdminErrorCode::TcpPortConflict => "tcp port is already assigned",
        AdminErrorCode::TcpPortUnavailable => "tcp port is unavailable",
        AdminErrorCode::TcpPoolExhausted => "tcp port pool is exhausted",
        AdminErrorCode::UnsupportedRequest => "tcp port management is not supported by the daemon",
        AdminErrorCode::ResponseTooLarge => "tcp mapping response exceeds management frame limit",
        _ => "tcp port management is unavailable",
    })
}

fn report_enrollment_error(error: AdminError) -> ExitCode {
    report_peer_error(error, |code| match code {
        AdminErrorCode::NodeConflict => "node enrollment conflict",
        AdminErrorCode::NodeExpired => "invitation or operation expired",
        AdminErrorCode::NodeTokenInvalid => "invitation token is invalid",
        AdminErrorCode::NodeIdentityMismatch => "node identity mismatch",
        AdminErrorCode::NodeNetwork => "node network is unavailable",
        AdminErrorCode::UnsupportedRequest => "node enrollment is not supported by the daemon",
        AdminErrorCode::ResponseTooLarge => {
            "node enrollment response exceeds management frame limit"
        }
        _ => "node enrollment is unavailable",
    })
}

fn report_error(error: AdminError) -> ExitCode {
    match error {
        AdminError::Ipc(IpcError::NotRunning) => {
            style::error("daemon is not running");
            ExitCode::from(EXIT_NOT_RUNNING)
        }
        AdminError::IncompatibleEnvelope => {
            style::error("incompatible management protocol version");
            ExitCode::from(EXIT_INCOMPATIBLE_VERSION)
        }
        AdminError::IncompatibleVersion { client, daemon } => {
            style::error(format_args!(
                "incompatible management protocol version (client {client}, daemon {daemon})"
            ));
            ExitCode::from(EXIT_INCOMPATIBLE_VERSION)
        }
        other => {
            style::error(format_args!("admin request failed: {other}"));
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
        "node: {} name={} alias={} state={} offline_reason={}",
        node.node_id,
        label(&node.name),
        node.alias.as_deref().unwrap_or("-"),
        OUT.status(node.state.as_str()),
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
    println!("name: {}", label(&node.name));
    println!("alias: {}", node.alias.as_deref().unwrap_or("-"));
    println!("state: {}", OUT.status(node.state.as_str()));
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
