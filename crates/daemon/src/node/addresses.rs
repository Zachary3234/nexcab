//! Per-peer dial address maintenance exposed through the management interface.
//!
//! Listing reports the effective dial address list of an enrolled peer: an
//! explicit local override when committed, otherwise the legacy configured
//! addresses followed by enrollment-recorded addresses. Setting replaces the
//! override atomically without touching relations, keys, pins, enrollment
//! metadata or grant history; clearing removes the override and restores the
//! recorded addresses. Validation failures and storage failures leave the
//! previously committed address list untouched both in storage and in the
//! running daemon.

use std::net::SocketAddr;

use nexcab_protocol::admin::{NodeAddressSource, NodeAddressView};

use crate::enrollment::{EnrollmentError, EnrollmentStore};
use crate::peer::effective_dial_addresses;

use super::manager::NodeManager;
use super::status::is_node_id;
use super::types::{NodeError, now_secs};

/// Maximum number of dial addresses accepted for one peer.
pub const MAX_PEER_DIAL_ADDRESSES: usize = 16;
/// Maximum accepted length of one address string in bytes.
pub const MAX_DIAL_ADDRESS_LEN: usize = 64;

/// Validates and canonicalizes a dial address list.
///
/// Accepts numeric `IP:port` socket addresses only, rejects port zero and
/// unspecified addresses, preserves input order and removes duplicates.
pub fn normalize_dial_addresses(addresses: &[String]) -> Result<Vec<String>, NodeError> {
    if addresses.is_empty() {
        return Err(NodeError::InvalidRequest(
            "at least one dial address is required".to_owned(),
        ));
    }
    if addresses.len() > MAX_PEER_DIAL_ADDRESSES {
        return Err(NodeError::InvalidRequest(format!(
            "at most {MAX_PEER_DIAL_ADDRESSES} dial addresses are accepted"
        )));
    }
    let mut normalized: Vec<String> = Vec::with_capacity(addresses.len());
    for text in addresses {
        if text.len() > MAX_DIAL_ADDRESS_LEN {
            return Err(NodeError::InvalidRequest(
                "address exceeds the maximum length".to_owned(),
            ));
        }
        let parsed: SocketAddr = text.parse().map_err(|_| {
            NodeError::InvalidRequest("address must be a numeric IP:port".to_owned())
        })?;
        if parsed.port() == 0 {
            return Err(NodeError::InvalidRequest(
                "address port must be non-zero".to_owned(),
            ));
        }
        if parsed.ip().is_unspecified() {
            return Err(NodeError::InvalidRequest(
                "address IP must not be unspecified".to_owned(),
            ));
        }
        let canonical = parsed.to_string();
        if !normalized.contains(&canonical) {
            normalized.push(canonical);
        }
    }
    Ok(normalized)
}

impl NodeManager {
    fn validate_address_peer(peer: &str) -> Result<(), NodeError> {
        if is_node_id(peer) {
            Ok(())
        } else {
            Err(NodeError::InvalidRequest(
                "peer must be 64 lowercase hex characters".to_owned(),
            ))
        }
    }

    fn address_view_locked(
        &self,
        store: &mut EnrollmentStore,
        peer: &str,
    ) -> Result<NodeAddressView, NodeError> {
        let override_addresses = store.peer_address_override(peer)?;
        let configured = self
            .configured_peers
            .get(peer)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let (source, effective) = match override_addresses.as_deref() {
            Some(list) => (
                NodeAddressSource::Override,
                effective_dial_addresses(&[], &[], Some(list)),
            ),
            None => {
                let hints = store.peer_dial_hints(&self.node_id, peer)?;
                (
                    NodeAddressSource::Default,
                    effective_dial_addresses(configured, &hints.addresses, None),
                )
            }
        };
        Ok(NodeAddressView {
            node_id: peer.to_owned(),
            source,
            addresses: effective.iter().map(ToString::to_string).collect(),
        })
    }

    /// Lists the effective dial addresses of one enrolled peer.
    pub fn node_address_list(&self, peer: &str) -> Result<NodeAddressView, NodeError> {
        Self::validate_address_peer(peer)?;
        let mut store = self.store.lock().expect("enrollment store");
        if !store.has_active_relation(peer)? {
            return Err(NodeError::NotFound(
                "no active relation for peer".to_owned(),
            ));
        }
        self.address_view_locked(&mut store, peer)
    }

    /// Replaces the local dial address override of one enrolled peer.
    pub fn node_address_set(
        &self,
        peer: &str,
        addresses: &[String],
    ) -> Result<NodeAddressView, NodeError> {
        self.node_address_set_checked(peer, addresses, |_| Ok(()))
    }

    /// Replaces the local dial address override after `precheck` accepts the
    /// candidate response view.
    ///
    /// The precheck runs under the enrollment store lock before any write, so
    /// an oversized management response rejects the request without changing
    /// storage or refreshing the peer worker.
    pub fn node_address_set_checked<F>(
        &self,
        peer: &str,
        addresses: &[String],
        precheck: F,
    ) -> Result<NodeAddressView, NodeError>
    where
        F: FnOnce(&NodeAddressView) -> Result<(), NodeError>,
    {
        Self::validate_address_peer(peer)?;
        let normalized = normalize_dial_addresses(addresses)?;
        let mut store = self.store.lock().expect("enrollment store");
        if !store.has_active_relation(peer)? {
            return Err(NodeError::NotFound(
                "no active relation for peer".to_owned(),
            ));
        }
        let candidate = NodeAddressView {
            node_id: peer.to_owned(),
            source: NodeAddressSource::Override,
            addresses: normalized.clone(),
        };
        precheck(&candidate)?;
        match store.set_peer_address_override(peer, &normalized, now_secs()) {
            Ok(()) => {}
            Err(EnrollmentError::NotFound) => {
                return Err(NodeError::NotFound(
                    "no active relation for peer".to_owned(),
                ));
            }
            Err(error) => {
                return Err(NodeError::Internal(format!(
                    "dial address update failed: {error}"
                )));
            }
        }
        drop(store);
        // Only a committed override refreshes the worker; a rejected or failed
        // write leaves the running connection state and address view unchanged.
        self.refresh_peer(peer);
        Ok(candidate)
    }

    /// Removes the local dial address override, restoring recorded addresses.
    pub fn node_address_clear(&self, peer: &str) -> Result<NodeAddressView, NodeError> {
        self.node_address_clear_checked(peer, |_| Ok(()))
    }

    /// Removes the local dial address override after `precheck` accepts the
    /// candidate response view.
    ///
    /// The post-clear default view is resolved and prechecked before the
    /// override row is deleted, so a rejection, read failure, or oversized
    /// response leaves the committed override intact and never refreshes the
    /// worker. Only a committed delete refreshes.
    pub fn node_address_clear_checked<F>(
        &self,
        peer: &str,
        precheck: F,
    ) -> Result<NodeAddressView, NodeError>
    where
        F: FnOnce(&NodeAddressView) -> Result<(), NodeError>,
    {
        Self::validate_address_peer(peer)?;
        let mut store = self.store.lock().expect("enrollment store");
        match store.has_active_relation(peer) {
            Ok(true) => {}
            Ok(false) => {
                return Err(NodeError::NotFound(
                    "no active relation for peer".to_owned(),
                ));
            }
            Err(error) => {
                return Err(NodeError::Internal(format!(
                    "dial address reset failed: {error}"
                )));
            }
        }
        let configured = self
            .configured_peers
            .get(peer)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let hints = match store.peer_dial_hints(&self.node_id, peer) {
            Ok(hints) => hints,
            Err(error) => {
                return Err(NodeError::Internal(format!(
                    "dial address reset failed: {error}"
                )));
            }
        };
        let view = NodeAddressView {
            node_id: peer.to_owned(),
            source: NodeAddressSource::Default,
            addresses: effective_dial_addresses(configured, &hints.addresses, None)
                .iter()
                .map(ToString::to_string)
                .collect(),
        };
        precheck(&view)?;
        match store.clear_peer_address_override(peer) {
            Ok(_) => {}
            Err(EnrollmentError::NotFound) => {
                return Err(NodeError::NotFound(
                    "no active relation for peer".to_owned(),
                ));
            }
            Err(error) => {
                return Err(NodeError::Internal(format!(
                    "dial address reset failed: {error}"
                )));
            }
        }
        drop(store);
        self.refresh_peer(peer);
        Ok(view)
    }
}
