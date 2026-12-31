//! Syntax shared by user-facing node selectors and local storage.
//! Membership, name lookup and ambiguity are daemon decisions.

use std::fmt::Write;
use std::net::IpAddr;

use crate::validate_hostname;

/// Encodes the selector only. Append the service's original, unmodified endpoint.
pub fn remote_http_prefix(reference: &str) -> String {
    let mut prefix = String::from("/node:");
    for byte in reference.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            prefix.push(char::from(byte));
        } else {
            write!(prefix, "%{byte:02X}").unwrap();
        }
    }
    prefix.push_str("/api");
    prefix
}

fn lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Returns whether the value is a complete canonical node ID.
pub fn is_node_id(value: &str) -> bool {
    value.len() == 64 && lower_hex(value)
}

/// Returns whether a selector is eligible for node ID prefix matching.
pub fn is_short_node_id(value: &str) -> bool {
    (4..64).contains(&value.len()) && lower_hex(value)
}

/// Checks the syntax shared by every user-facing node reference.
pub fn validate_node_reference(reference: &str) -> Result<(), String> {
    if reference.is_empty() {
        return Err("peer reference must not be empty".to_owned());
    }
    if reference.chars().count() > 255 {
        return Err("peer reference must be at most 255 characters".to_owned());
    }
    if reference.chars().any(char::is_control) {
        return Err("peer reference must not contain control characters".to_owned());
    }
    Ok(())
}

/// Checks local alias syntax. A complete node ID exceeds the DNS label limit.
pub fn validate_alias(alias: &str) -> Result<(), String> {
    if alias.parse::<IpAddr>().is_ok() {
        return Err("alias must be a hostname, not an IP address".to_owned());
    }
    validate_hostname(alias).map_err(|reason| format!("invalid alias: {reason}"))
}

/// Derives the display name used in the absence of a published name.
pub fn default_node_name(node_id: &str) -> String {
    format!("node-{node_id:.8}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_keep_complete_ids_distinct_from_names_and_prefixes() {
        let id = "1234abcd".repeat(8);
        assert_eq!(default_node_name(&id), "node-1234abcd");
        for len in 0..=64 {
            assert_eq!(is_node_id(&id[..len]), len == 64);
            assert_eq!(is_short_node_id(&id[..len]), (4..64).contains(&len));
        }
        for name in ["fe9", "AABB", "xxxx", "节点", &id.to_ascii_uppercase()] {
            assert!(!is_node_id(name) && !is_short_node_id(name));
            assert!(validate_node_reference(name).is_ok());
        }
        assert!(validate_node_reference(&"名".repeat(255)).is_ok());
        for bad in ["", "\0", "a\nb", "a\u{0080}", &"名".repeat(256)] {
            assert!(validate_node_reference(bad).is_err());
        }
    }

    #[test]
    fn aliases_keep_hostname_limits_and_exclude_ip_literals() {
        let max = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        for good in ["fe9", "edge-1.Example", "abcd", "1", &"a".repeat(63), &max] {
            assert!(validate_alias(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            ".",
            "-edge",
            "edge-",
            "a_b",
            "a..b",
            "a.",
            "a b",
            "节点",
            "127.0.0.1",
            "::1",
            &"b".repeat(64),
            &format!("{max}z"),
        ] {
            assert!(validate_alias(bad).is_err(), "{bad}");
        }
    }
}
