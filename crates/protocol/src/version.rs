//! Node protocol version and capability negotiation.
//!
//! The node protocol uses an independent `major.minor` version that does not
//! track the software release version. Different major versions are
//! incompatible; within one major version, minor differences are negotiated to
//! the lower minor supported by both sides.
//!
//! Optional capabilities are negotiated per session from explicit version
//! lists. Only versions listed by both sides are eligible, the highest common
//! version is selected, and capabilities without a common version are
//! disabled for the session. Capability results never grant service access.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

/// Protocol version exchanged in `hello` messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProtocolVersion {
    /// Major version. Receivers reject a different major version.
    pub major: u16,
    /// Minor version. Backward-compatible additions stay within one major.
    pub minor: u16,
}

/// Node protocol baseline version.
///
/// Protocol 1.0 contains the complete current session baseline: handshake,
/// heartbeat, directory, health, invocation, revocation, TCP forwarding, and
/// WebSocket upgrade intents. Optional features are gated by explicit
/// capabilities rather than protocol minor versions.
pub const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

/// Capability name negotiated for TCP service forwarding.
pub const CAPABILITY_TCP: &str = "tcp";

/// The only TCP capability version implemented by this node.
pub const TCP_CAPABILITY_VERSION: u32 = 1;

/// Capability name negotiated for the same-channel TCP completion marker.
pub const CAPABILITY_TCP_COMPLETE: &str = "tcp.complete";

/// The only TCP completion-marker capability version implemented here.
pub const TCP_COMPLETE_CAPABILITY_VERSION: u32 = 1;

/// Capability name negotiated for WebSocket upgrade invocations.
pub const CAPABILITY_WEBSOCKET: &str = "websocket";

/// The only WebSocket capability version implemented by this node.
pub const WEBSOCKET_CAPABILITY_VERSION: u32 = 1;

/// Returns whether a session may send or accept `tcp.*` messages.
///
/// TCP forwarding requires all gates: negotiated protocol major 1, negotiated
/// `tcp` capability version exactly 1, and negotiated `tcp.complete`
/// capability version exactly 1. Any other `tcp` version (for example a
/// legacy `tcp:3` or a future `tcp:2`/`tcp:4`) disables TCP forwarding, and a
/// peer that does not negotiate `tcp.complete:1` disables TCP before any
/// channel is opened (mixed versions must not open tunnels whose abort/close
/// release depends on an unnegotiated completion marker). Higher or unknown
/// versions never imply support for the implemented versions.
pub fn tcp_channel_enabled(
    protocol: ProtocolVersion,
    capabilities: &NegotiatedCapabilities,
) -> bool {
    protocol.major == 1
        && capabilities.get(CAPABILITY_TCP) == Some(&TCP_CAPABILITY_VERSION)
        && capabilities.get(CAPABILITY_TCP_COMPLETE) == Some(&TCP_COMPLETE_CAPABILITY_VERSION)
}

/// Returns whether the negotiated session supports the same-channel TCP
/// completion marker (`tcp.complete:1`).
pub fn tcp_completion_enabled(capabilities: &NegotiatedCapabilities) -> bool {
    capabilities.get(CAPABILITY_TCP_COMPLETE) == Some(&TCP_COMPLETE_CAPABILITY_VERSION)
}

/// Returns the capability map announcing local TCP forwarding support.
pub fn tcp_capability_map() -> CapabilityMap {
    let mut map = CapabilityMap::new();
    map.insert(CAPABILITY_TCP.to_owned(), vec![TCP_CAPABILITY_VERSION]);
    map.insert(
        CAPABILITY_TCP_COMPLETE.to_owned(),
        vec![TCP_COMPLETE_CAPABILITY_VERSION],
    );
    map
}

/// Returns whether a session may exchange WebSocket upgrade intents.
///
/// WebSocket upgrades require all gates: negotiated protocol major 1 and the
/// negotiated `websocket` capability version exactly 1. A negotiated version
/// other than 1 (for example a future-only selection) never enables the
/// version-1 implementation. Capability results never grant service access;
/// per-entry WebSocket policy, grants and owner admission still apply
/// invocation by invocation.
pub fn websocket_enabled(protocol: ProtocolVersion, capabilities: &NegotiatedCapabilities) -> bool {
    protocol.major == 1
        && capabilities.get(CAPABILITY_WEBSOCKET) == Some(&WEBSOCKET_CAPABILITY_VERSION)
}

/// Returns the capability map announcing local WebSocket upgrade support.
///
/// Nodes supporting WebSocket declare `websocket:[1]` unconditionally in
/// `hello.capabilities`; per-entry service policy decides admission for each
/// invocation, so directory or configuration changes never require a
/// renegotiated handshake.
pub fn websocket_capability_map() -> CapabilityMap {
    let mut map = CapabilityMap::new();
    map.insert(
        CAPABILITY_WEBSOCKET.to_owned(),
        vec![WEBSOCKET_CAPABILITY_VERSION],
    );
    map
}

/// Capability name mapped to the positive versions supported for that capability.
pub type CapabilityMap = BTreeMap<String, Vec<u32>>;

/// Negotiated capability name mapped to the selected single version.
pub type NegotiatedCapabilities = BTreeMap<String, u32>;

/// Failures while validating or negotiating protocol versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionError {
    /// Protocol major version zero is reserved and not valid on the wire.
    InvalidMajor { version: ProtocolVersion },
    /// The two sides do not share a protocol major version.
    IncompatibleMajor {
        local: ProtocolVersion,
        peer: ProtocolVersion,
    },
}

impl fmt::Display for VersionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMajor { version } => {
                write!(
                    formatter,
                    "protocol version {version} has invalid major version zero"
                )
            }
            Self::IncompatibleMajor { local, peer } => write!(
                formatter,
                "incompatible protocol major versions: local {local}, peer {peer}"
            ),
        }
    }
}

impl std::error::Error for VersionError {}

impl ProtocolVersion {
    /// Creates a protocol version.
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Rejects version zero majors reserved for invalid or absent values.
    pub fn validate(self) -> Result<(), VersionError> {
        if self.major == 0 {
            Err(VersionError::InvalidMajor { version: self })
        } else {
            Ok(())
        }
    }

    /// Negotiates one session protocol version with a peer.
    ///
    /// A different major version is rejected. Within the same major version the
    /// negotiated minor is the lower of both sides so neither side is required
    /// to implement features it did not announce.
    pub fn negotiate(self, peer: Self) -> Result<Self, VersionError> {
        self.validate()?;
        peer.validate()?;
        if self.major != peer.major {
            return Err(VersionError::IncompatibleMajor { local: self, peer });
        }
        Ok(Self {
            major: self.major,
            minor: self.minor.min(peer.minor),
        })
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.major, self.minor)
    }
}

/// Failures while validating capability maps or negotiating capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityError {
    /// Capability names must be short lowercase ASCII identifiers.
    InvalidName { name: String },
    /// Capability versions are positive integers; zero is invalid.
    NonPositiveVersion { capability: String, version: u32 },
    /// A capability listed the same version more than once.
    DuplicateVersion { capability: String, version: u32 },
}

impl fmt::Display for CapabilityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName { name } => write!(formatter, "invalid capability name: {name:?}"),
            Self::NonPositiveVersion {
                capability,
                version,
            } => write!(
                formatter,
                "capability {capability:?} lists non-positive version {version}"
            ),
            Self::DuplicateVersion {
                capability,
                version,
            } => write!(
                formatter,
                "capability {capability:?} lists version {version} more than once"
            ),
        }
    }
}

impl std::error::Error for CapabilityError {}

/// Validates every capability name and version list.
pub fn validate_capabilities(capabilities: &CapabilityMap) -> Result<(), CapabilityError> {
    for (name, versions) in capabilities {
        let valid_name = !name.is_empty()
            && name.len() <= 64
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'-' | b'_')
            });
        if !valid_name {
            return Err(CapabilityError::InvalidName { name: name.clone() });
        }
        let mut seen = BTreeSet::new();
        for &version in versions {
            if version == 0 {
                return Err(CapabilityError::NonPositiveVersion {
                    capability: name.clone(),
                    version,
                });
            }
            if !seen.insert(version) {
                return Err(CapabilityError::DuplicateVersion {
                    capability: name.clone(),
                    version,
                });
            }
        }
    }
    Ok(())
}

/// Validates a negotiated capability map (`name -> selected version`).
///
/// Every capability name must follow the same rules as [`CapabilityMap`] and
/// every selected version must be positive.
pub fn validate_negotiated_capabilities(
    capabilities: &NegotiatedCapabilities,
) -> Result<(), CapabilityError> {
    for (name, version) in capabilities {
        let valid_name = !name.is_empty()
            && name.len() <= 64
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'-' | b'_')
            });
        if !valid_name {
            return Err(CapabilityError::InvalidName { name: name.clone() });
        }
        if *version == 0 {
            return Err(CapabilityError::NonPositiveVersion {
                capability: name.clone(),
                version: *version,
            });
        }
    }
    Ok(())
}

/// Negotiates optional capabilities for one session.
///
/// Unknown capabilities are ignored unless both sides explicitly list them.
/// The highest common explicit version is selected for every common capability;
/// capabilities without a common version are absent from the result. Empty
/// input maps are valid and produce an empty result.
pub fn negotiate_capabilities(
    local: &CapabilityMap,
    peer: &CapabilityMap,
) -> Result<NegotiatedCapabilities, CapabilityError> {
    validate_capabilities(local)?;
    validate_capabilities(peer)?;
    let mut negotiated = NegotiatedCapabilities::new();
    for (name, local_versions) in local {
        let Some(peer_versions) = peer.get(name) else {
            continue;
        };
        let best = local_versions
            .iter()
            .filter(|version| peer_versions.contains(version))
            .max()
            .copied();
        if let Some(version) = best {
            negotiated.insert(name.clone(), version);
        }
    }
    Ok(negotiated)
}

#[cfg(test)]
mod tests {
    use super::{CapabilityMap, ProtocolVersion, negotiate_capabilities};

    #[test]
    fn same_major_negotiates_lower_minor() {
        let local = ProtocolVersion::new(1, 2);
        let peer = ProtocolVersion::new(1, 1);
        assert_eq!(local.negotiate(peer), Ok(ProtocolVersion::new(1, 1)));
    }

    #[test]
    fn different_major_is_rejected() {
        let local = ProtocolVersion::new(1, 0);
        let peer = ProtocolVersion::new(2, 0);
        assert!(local.negotiate(peer).is_err());
    }

    #[test]
    fn tcp_channel_requires_major_one_tcp_version_1_and_tcp_complete_1() {
        use super::{
            CAPABILITY_TCP as TCP_CAPABILITY, CAPABILITY_TCP_COMPLETE as TCP_COMPLETE,
            tcp_channel_enabled,
        };
        let ready: std::collections::BTreeMap<String, u32> = [
            (TCP_CAPABILITY.to_string(), 1u32),
            (TCP_COMPLETE.to_string(), 1u32),
        ]
        .into_iter()
        .collect();
        let tcp_without_complete: std::collections::BTreeMap<String, u32> =
            [(TCP_CAPABILITY.to_string(), 1u32)].into_iter().collect();
        let tcp2 = [
            (TCP_CAPABILITY.to_string(), 2u32),
            (TCP_COMPLETE.to_string(), 1u32),
        ]
        .into_iter()
        .collect();
        let tcp3 = [
            (TCP_CAPABILITY.to_string(), 3u32),
            (TCP_COMPLETE.to_string(), 1u32),
        ]
        .into_iter()
        .collect();
        let tcp4 = [
            (TCP_CAPABILITY.to_string(), 4u32),
            (TCP_COMPLETE.to_string(), 1u32),
        ]
        .into_iter()
        .collect();
        let complete2 = [
            (TCP_CAPABILITY.to_string(), 1u32),
            (TCP_COMPLETE.to_string(), 2u32),
        ]
        .into_iter()
        .collect();
        let none = Default::default();
        assert!(tcp_channel_enabled(ProtocolVersion::new(1, 0), &ready));
        assert!(tcp_channel_enabled(ProtocolVersion::new(1, 3), &ready));
        assert!(!tcp_channel_enabled(ProtocolVersion::new(1, 0), &tcp2));
        assert!(!tcp_channel_enabled(ProtocolVersion::new(1, 0), &tcp3));
        assert!(!tcp_channel_enabled(ProtocolVersion::new(1, 0), &tcp4));
        assert!(!tcp_channel_enabled(ProtocolVersion::new(1, 0), &complete2));
        assert!(!tcp_channel_enabled(
            ProtocolVersion::new(1, 0),
            &tcp_without_complete
        ));
        assert!(!tcp_channel_enabled(ProtocolVersion::new(1, 0), &none));
        assert!(!tcp_channel_enabled(ProtocolVersion::new(2, 0), &ready));
        assert!(!tcp_channel_enabled(ProtocolVersion::new(0, 0), &ready));
    }

    #[test]
    fn websocket_requires_major_one_and_version_1_without_minor_gate() {
        use super::{CAPABILITY_WEBSOCKET as WS, websocket_enabled};
        let ready: std::collections::BTreeMap<String, u32> =
            [(WS.to_string(), 1u32)].into_iter().collect();
        let future: std::collections::BTreeMap<String, u32> =
            [(WS.to_string(), 2u32)].into_iter().collect();
        let none = Default::default();
        assert!(websocket_enabled(ProtocolVersion::new(1, 0), &ready));
        assert!(websocket_enabled(ProtocolVersion::new(1, 4), &ready));
        assert!(!websocket_enabled(ProtocolVersion::new(2, 0), &ready));
        assert!(!websocket_enabled(ProtocolVersion::new(1, 0), &future));
        assert!(!websocket_enabled(ProtocolVersion::new(1, 0), &none));
    }

    #[test]
    fn capability_selection_uses_highest_common_version() {
        let local: CapabilityMap = [
            ("tcp".to_string(), vec![1, 2]),
            ("file.transfer".to_string(), vec![1]),
        ]
        .into_iter()
        .collect();
        let peer: CapabilityMap = [
            ("tcp".to_string(), vec![2, 3]),
            ("file.transfer".to_string(), vec![2]),
        ]
        .into_iter()
        .collect();
        let negotiated = negotiate_capabilities(&local, &peer).expect("valid capabilities");
        assert_eq!(negotiated.get("tcp"), Some(&2));
        assert_eq!(negotiated.get("file.transfer"), None);
    }
}
