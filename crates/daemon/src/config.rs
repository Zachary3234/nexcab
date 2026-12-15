//! Static daemon configuration (`config.toml`).
//!
//! Only the `[gateway]` table is interpreted by the daemon. Unknown root keys and
//! other tables are preserved and ignored for compatibility with existing
//! custom config files; unknown fields inside `[gateway]` are rejected.

use std::fmt;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::Path;

use toml_edit::{DocumentMut, Item, Value};

/// Default loopback gateway listener address.
pub const DEFAULT_GATEWAY_LISTEN: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 8787));

/// Failures while reading or validating `config.toml`.
#[derive(Debug)]
pub enum ConfigError {
    /// The config file could not be read.
    Io(io::Error),
    /// TOML syntax error.
    Parse(String),
    /// The `gateway` entry has the wrong shape.
    InvalidGateway(String),
    /// The `gateway.listen` value is invalid or not a numeric loopback address.
    InvalidListen(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "config I/O error: {error}"),
            Self::Parse(message) => write!(formatter, "config TOML parse error: {message}"),
            Self::InvalidGateway(message) => {
                write!(formatter, "invalid [gateway] config: {message}")
            }
            Self::InvalidListen(message) => {
                write!(formatter, "invalid gateway.listen config: {message}")
            }
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for ConfigError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Validated static daemon configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonConfig {
    /// Loopback HTTP gateway listener address; port 0 requests an ephemeral port.
    pub gateway_listen: SocketAddr,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            gateway_listen: DEFAULT_GATEWAY_LISTEN,
        }
    }
}

/// Loads and validates `config.toml` from `path`.
pub fn load_config(path: &Path) -> Result<DaemonConfig, ConfigError> {
    let content = fs::read_to_string(path).map_err(ConfigError::Io)?;
    parse_config(&content)
}

/// Parses and validates `config.toml` content.
pub fn parse_config(content: &str) -> Result<DaemonConfig, ConfigError> {
    let document = content
        .parse::<DocumentMut>()
        .map_err(|error| ConfigError::Parse(error.to_string()))?;
    let Some(item) = document.as_table().get("gateway") else {
        return Ok(DaemonConfig::default());
    };
    let listen = match item {
        Item::Table(table) => parse_gateway_table(table)?,
        Item::Value(Value::InlineTable(table)) => parse_gateway_inline(table)?,
        _ => {
            return Err(ConfigError::InvalidGateway(
                "gateway must be a table with a string 'listen' field".to_owned(),
            ));
        }
    };
    let Some(listen) = listen else {
        return Ok(DaemonConfig::default());
    };
    let address = parse_loopback_listen(&listen)?;
    Ok(DaemonConfig {
        gateway_listen: address,
    })
}

fn parse_gateway_table(table: &toml_edit::Table) -> Result<Option<String>, ConfigError> {
    reject_unknown_gateway_keys(table.iter().map(|(key, _)| key))?;
    let Some(item) = table.get("listen") else {
        return Ok(None);
    };
    let value = item
        .as_value()
        .ok_or_else(|| ConfigError::InvalidListen("gateway.listen must be a string".to_owned()))?;
    let text = value
        .as_str()
        .ok_or_else(|| ConfigError::InvalidListen("gateway.listen must be a string".to_owned()))?;
    Ok(Some(text.to_owned()))
}

fn parse_gateway_inline(table: &toml_edit::InlineTable) -> Result<Option<String>, ConfigError> {
    reject_unknown_gateway_keys(table.iter().map(|(key, _)| key))?;
    let Some(value) = table.get("listen") else {
        return Ok(None);
    };
    let text = value
        .as_str()
        .ok_or_else(|| ConfigError::InvalidListen("gateway.listen must be a string".to_owned()))?;
    Ok(Some(text.to_owned()))
}

fn reject_unknown_gateway_keys<'a>(keys: impl Iterator<Item = &'a str>) -> Result<(), ConfigError> {
    for key in keys {
        if key != "listen" {
            return Err(ConfigError::InvalidGateway(format!(
                "unknown field {key:?} in [gateway]"
            )));
        }
    }
    Ok(())
}

fn parse_loopback_listen(value: &str) -> Result<SocketAddr, ConfigError> {
    let address = value.parse::<SocketAddr>().map_err(|_| {
        ConfigError::InvalidListen(format!(
            "{value:?} must be a numeric loopback IP:port address (for example 127.0.0.1:8787 or [::1]:0)"
        ))
    })?;
    if !address.ip().is_loopback() {
        return Err(ConfigError::InvalidListen(format!(
            "{value:?} must use a loopback address (127.0.0.0/8 or [::1])"
        )));
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::{ConfigError, DEFAULT_GATEWAY_LISTEN, parse_config};

    #[test]
    fn defaults_apply_for_empty_placeholder_and_legacy_custom_configs() {
        for content in [
            "",
            "# NexCab static runtime configuration.\n# Created on first start.\n",
            "# custom configuration\nsetting = 1\n[other]\nname = \"keep\"\n",
            "[gateway]\n",
        ] {
            let config = parse_config(content).expect("config parses");
            assert_eq!(config.gateway_listen, DEFAULT_GATEWAY_LISTEN);
        }
    }

    #[test]
    fn parses_loopback_ipv4_ipv6_port_zero_and_inline_tables() {
        let config = parse_config("[gateway]\nlisten = \"127.0.0.1:0\"\n").expect("port 0");
        assert_eq!(config.gateway_listen.to_string(), "127.0.0.1:0");
        let config = parse_config("[gateway]\nlisten = \"127.12.0.1:9000\"\n").expect("127/8");
        assert_eq!(config.gateway_listen.to_string(), "127.12.0.1:9000");
        let config = parse_config("[gateway]\nlisten = \"[::1]:0\"\n").expect("ipv6 loopback");
        assert_eq!(config.gateway_listen.to_string(), "[::1]:0");
        let config =
            parse_config("gateway = { listen = \"127.0.0.1:8788\" }\n").expect("inline table");
        assert_eq!(config.gateway_listen.to_string(), "127.0.0.1:8788");
    }

    #[test]
    fn rejects_unknown_gateway_fields_and_invalid_values() {
        for content in [
            "[gateway]\nenabled = false\n",
            "[gateway]\nlisten = \"127.0.0.1:8787\"\nextra = 1\n",
            "[gateway]\nlisten = 8787\n",
            "[gateway]\nlisten = \"0.0.0.0:8787\"\n",
            "[gateway]\nlisten = \"[::]:8787\"\n",
            "[gateway]\nlisten = \"192.168.1.10:8787\"\n",
            "[gateway]\nlisten = \"localhost:8787\"\n",
            "[gateway]\nlisten = \"127.0.0.1:70000\"\n",
            "[gateway]\nlisten = \"[::1]\"\n",
            "gateway = 1\n",
            "[gateway\nlisten = \"127.0.0.1:8787\"\n",
        ] {
            let error = parse_config(content).expect_err("config must be rejected");
            assert!(
                matches!(
                    error,
                    ConfigError::InvalidGateway(_)
                        | ConfigError::InvalidListen(_)
                        | ConfigError::Parse(_)
                ),
                "unexpected error for {content:?}: {error:?}"
            );
        }
    }
}
