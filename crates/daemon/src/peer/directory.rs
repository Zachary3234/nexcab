//! Peer eligibility, dial addresses, and credential resolution.

use nexcab_protocol::node_message::RelationRevoke;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use crate::config::NodeMode;
use crate::enrollment::{EnrollmentStore, PeerDialHints};

/// Dial credential bound to an existing peer relation.
#[derive(Clone)]
pub enum DialCredential {
    /// Full peer host public key pinned out of band or during enrollment.
    PublicKey(nexcab_transport::PublicKey),
    /// OpenSSH SHA-256 fingerprint pin (`SHA256:...`).
    Fingerprint(String),
}

impl std::fmt::Debug for DialCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PublicKey(key) => formatter
                .debug_tuple("DialCredential::PublicKey")
                .field(&nexcab_transport::public_key_fingerprint(key))
                .finish(),
            Self::Fingerprint(pin) => formatter
                .debug_tuple("DialCredential::Fingerprint")
                .field(pin)
                .finish(),
        }
    }
}

/// Environment of one peer re-read from configuration and relations.
#[derive(Debug, Clone)]
pub struct PeerEnvironment {
    /// Local node connection mode.
    pub mode: NodeMode,
    /// Whether at least one active relation exists for this peer.
    pub has_active_grant: bool,
    /// Effective dial addresses in preference order: an explicit local
    /// override list replaces recorded addresses; otherwise legacy configured
    /// addresses come first followed by enrollment-derived addresses. Empty
    /// while the committed override state cannot be read, which pauses dialing.
    pub addresses: Vec<SocketAddr>,
    /// Bound dial credential; `None` means dialing is refused.
    pub credential: Option<DialCredential>,
}

/// Source of peer eligibility, addresses and credentials.
pub trait PeerDirectory: Send + Sync {
    /// Known peers (configured peers plus peers with relations).
    fn peers(&self) -> Vec<String>;
    /// Re-reads the current environment for `peer`.
    fn environment(&self, peer: &str) -> PeerEnvironment;
}

/// Applies a received protocol 1.1 `relation.revoke` notification to local
/// durable state.
///
/// Returns `Some(deadline)` when the revocation captured in-flight leases that
/// must keep their SSH session alive until the monotonic grace deadline, or
/// `None` when the connection may be re-evaluated immediately.
pub trait RemoteRevocationHandler: Send + Sync {
    /// Applies one authenticated notification from `sender`.
    fn apply_remote_revoke(
        &self,
        sender: &str,
        revoke: &RelationRevoke,
    ) -> Option<std::time::Instant>;
}

/// Directory backed by the daemon configuration and enrollment store.
pub struct StorePeerDirectory {
    store: Arc<Mutex<EnrollmentStore>>,
    local_node_id: String,
    mode: NodeMode,
    configured: BTreeMap<String, Vec<SocketAddr>>,
}

impl StorePeerDirectory {
    /// Creates a store-backed directory for the local node.
    pub fn new(
        store: Arc<Mutex<EnrollmentStore>>,
        local_node_id: String,
        mode: NodeMode,
        configured: BTreeMap<String, Vec<SocketAddr>>,
    ) -> Self {
        Self {
            store,
            local_node_id,
            mode,
            configured,
        }
    }
}

impl PeerDirectory for StorePeerDirectory {
    fn peers(&self) -> Vec<String> {
        let mut peers: BTreeSet<String> = self.configured.keys().cloned().collect();
        if let Ok(mut store) = self.store.lock() {
            if let Ok(active) = store.active_relation_peers() {
                peers.extend(active);
            }
        }
        peers.into_iter().collect()
    }

    fn environment(&self, peer: &str) -> PeerEnvironment {
        let (has_active_grant, hints, override_addresses) = {
            let mut store = match self.store.lock() {
                Ok(store) => store,
                Err(_) => {
                    return PeerEnvironment {
                        mode: self.mode,
                        has_active_grant: false,
                        addresses: Vec::new(),
                        credential: None,
                    };
                }
            };
            let grant = store
                .relations_for(peer)
                .map(|relations| relations.iter().any(|record| record.state == "active"))
                .unwrap_or(false);
            let hints = store
                .peer_dial_hints(&self.local_node_id, peer)
                .unwrap_or_default();
            let override_addresses = match store.peer_address_override(peer) {
                Ok(value) => value,
                Err(_) => {
                    // The committed override state cannot be read. Pause
                    // dialing instead of treating the error as "no override"
                    // and falling back to recorded or configured addresses.
                    return PeerEnvironment {
                        mode: self.mode,
                        has_active_grant: grant,
                        addresses: Vec::new(),
                        credential: resolve_credential(&hints),
                    };
                }
            };
            (grant, hints, override_addresses)
        };
        let configured = self.configured.get(peer).map(Vec::as_slice).unwrap_or(&[]);
        let addresses =
            effective_dial_addresses(configured, &hints.addresses, override_addresses.as_deref());
        let credential = resolve_credential(&hints);
        PeerEnvironment {
            mode: self.mode,
            has_active_grant,
            addresses,
            credential,
        }
    }
}

/// Resolves the effective dial address list for one peer.
///
/// A committed local override replaces both legacy configured addresses and
/// enrollment-derived addresses, so an edited address is the only target the
/// worker dials. Without an override the configured addresses come first and
/// enrollment-derived addresses are appended without duplicates; an unreadable
/// override table pauses dialing (empty list) instead of falling back to the
/// default addresses. Unparsable recorded entries are ignored; the credential
/// that authenticates the peer is resolved independently and is never affected
/// by address edits.
pub fn effective_dial_addresses(
    configured: &[SocketAddr],
    hint_addresses: &[String],
    override_addresses: Option<&[String]>,
) -> Vec<SocketAddr> {
    if let Some(override_addresses) = override_addresses {
        return override_addresses
            .iter()
            .filter_map(|text| text.parse::<SocketAddr>().ok())
            .collect();
    }
    let mut addresses = configured.to_vec();
    for text in hint_addresses {
        if let Ok(address) = text.parse::<SocketAddr>() {
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
    }
    addresses
}

fn resolve_credential(hints: &PeerDialHints) -> Option<DialCredential> {
    if let Some(key) = hints.public_key_openssh.as_deref() {
        let key = key.trim();
        if !key.is_empty() {
            if let Ok(parsed) = nexcab_transport::parse_public_key(key) {
                return Some(DialCredential::PublicKey(parsed));
            }
        }
    }
    if let Some(pin) = hints.fingerprint_pin.as_deref() {
        if pin.starts_with("SHA256:") {
            return Some(DialCredential::Fingerprint(pin.to_owned()));
        }
    }
    None
}
