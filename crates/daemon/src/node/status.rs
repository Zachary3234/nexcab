//! Node diagnostics, reference lookup and local alias management.
//!
//! Node diagnostics are derived from durable enrollment relations and the
//! in-memory connection status published by the peer manager. Listing and
//! showing only ever expose the node id, a safe display name, the local alias, the
//! connection state and a closed categorized offline reason; addresses, pins,
//! keys, tokens and raw transport errors are never included. The connection
//! lifecycle itself is not modified by diagnostics or alias edits.

use std::collections::BTreeMap;

use nexcab_protocol::admin::{
    NodeConnectionState, NodeDetailView, NodeOfflineReason, NodeSummaryView,
};

use crate::enrollment::EnrollmentStore;
use crate::enrollment::reference::{
    AliasAction, AliasResult, NodeResolution, ReferenceError, resolve_snapshot,
};
use crate::peer::{OfflineReason, PeerConnectionState, PeerStatus};
use crate::storage::scheduler::retry;

use super::manager::NodeManager;
use super::types::NodeError;

use nexcab_core::is_node_id;

fn offline_reason(reason: &OfflineReason) -> NodeOfflineReason {
    match reason {
        OfflineReason::Stopped => NodeOfflineReason::Stopped,
        OfflineReason::PassiveOnly => NodeOfflineReason::PassiveOnly,
        OfflineReason::NoActiveGrant => NodeOfflineReason::NoActiveGrant,
        OfflineReason::MissingAddress => NodeOfflineReason::MissingAddress,
        OfflineReason::MissingCredential => NodeOfflineReason::MissingCredential,
        OfflineReason::DialFailed => NodeOfflineReason::DialFailed,
        OfflineReason::HandshakeFailed => NodeOfflineReason::HandshakeFailed,
        OfflineReason::CredentialRejected => NodeOfflineReason::CredentialRejected,
        OfflineReason::ProtocolIncompatible => NodeOfflineReason::ProtocolIncompatible,
        OfflineReason::HeartbeatExpired => NodeOfflineReason::HeartbeatExpired,
        OfflineReason::SessionClosed => NodeOfflineReason::SessionClosed,
    }
}

/// Maps one published peer status to the safe diagnostic state and reason.
///
/// A missing status (no worker has published a state yet) is reported as
/// `unavailable` with no reason. An online or connecting node never reports an
/// offline reason, so a recovered session cannot leave a stale reason behind.
fn connection_state(
    status: Option<&PeerStatus>,
) -> (NodeConnectionState, Option<NodeOfflineReason>) {
    match status.map(|status| &status.state) {
        None => (NodeConnectionState::Unavailable, None),
        Some(PeerConnectionState::Ready { .. }) => (NodeConnectionState::Online, None),
        Some(PeerConnectionState::Connecting) => (NodeConnectionState::Connecting, None),
        Some(PeerConnectionState::Offline(reason)) => {
            (NodeConnectionState::Offline, Some(offline_reason(reason)))
        }
    }
}

impl NodeManager {
    pub(crate) fn resolve_node_reference(
        &self,
        reference: &str,
    ) -> Result<NodeResolution, ReferenceError> {
        Ok(self
            .reads
            .read(|connection| Ok(resolve_snapshot(connection, reference)?))?)
    }

    pub(crate) fn node_alias(&self, reference: &str, action: AliasAction<'_>) -> AliasResult {
        if nexcab_core::validate_node_reference(reference).is_err()
            || matches!(action, AliasAction::Set(alias) if nexcab_core::validate_alias(alias).is_err())
        {
            return Err(ReferenceError::Invalid);
        }
        if matches!(action, AliasAction::Show) {
            return self
                .reads
                .read(|connection| EnrollmentStore::alias_at(connection, reference))?;
        }
        self.write_retry().run(false, |repeated| {
            retry::lock(&self.store, repeated)?.alias(reference, &action)
        })?
    }

    /// Returns safe summaries of nodes with at least one active relation,
    /// sorted by node id.
    pub fn node_list(&self) -> Result<Vec<NodeSummaryView>, NodeError> {
        let nodes = self
            .reads
            .read(|connection| EnrollmentStore::active_nodes_at(connection, None))?;
        let statuses: BTreeMap<String, PeerStatus> = self
            .peer_manager()
            .map(|manager| {
                manager
                    .statuses()
                    .into_iter()
                    .map(|status| (status.peer_node_id.clone(), status))
                    .collect()
            })
            .unwrap_or_default();
        Ok(nodes
            .into_iter()
            .map(|node| {
                let (state, offline_reason) = connection_state(statuses.get(&node.id));
                NodeSummaryView {
                    node_id: node.id,
                    name: node.name,
                    alias: node.alias,
                    state,
                    offline_reason,
                }
            })
            .collect())
    }

    /// Returns safe detail of one node with at least one active relation.
    ///
    /// A peer without an active relation (never enrolled, revoked or unknown)
    /// is reported as [`NodeError::NotFound`]; malformed node ids are rejected
    /// as [`NodeError::InvalidRequest`]. The returned view is limited to the
    /// allowlisted diagnostic fields (node id, safe name, local alias, state and
    /// categorized offline reason).
    pub fn node_show(&self, peer: &str) -> Result<NodeDetailView, NodeError> {
        if !is_node_id(peer) {
            return Err(NodeError::InvalidRequest(
                "peer must be 64 lowercase hex characters".to_owned(),
            ));
        }
        let node = self
            .reads
            .read(|connection| EnrollmentStore::active_nodes_at(connection, Some(peer)))?
            .pop()
            .ok_or_else(|| NodeError::NotFound("no active relation for peer".to_owned()))?;
        let status = self.peer_manager().and_then(|manager| manager.status(peer));
        let (state, offline_reason) = connection_state(status.as_ref());
        Ok(NodeDetailView {
            node_id: node.id,
            name: node.name,
            alias: node.alias,
            state,
            offline_reason,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(state: PeerConnectionState) -> PeerStatus {
        PeerStatus {
            peer_node_id: "b".repeat(64),
            state,
            dial_attempts: 3,
            last_heartbeat_seq: 7,
            last_retry_delay: None,
            last_dial_address: None,
        }
    }

    #[test]
    fn missing_status_is_reported_as_unavailable_without_reason() {
        assert_eq!(
            connection_state(None),
            (NodeConnectionState::Unavailable, None)
        );
    }

    #[test]
    fn ready_and_connecting_never_report_an_offline_reason() {
        assert_eq!(
            connection_state(Some(&status(PeerConnectionState::Ready {
                generation: 4,
                initiated_by_local: true,
            }))),
            (NodeConnectionState::Online, None)
        );
        assert_eq!(
            connection_state(Some(&status(PeerConnectionState::Connecting))),
            (NodeConnectionState::Connecting, None)
        );
    }

    #[test]
    fn every_offline_reason_maps_to_its_canonical_category() {
        let cases = [
            (OfflineReason::Stopped, NodeOfflineReason::Stopped),
            (OfflineReason::PassiveOnly, NodeOfflineReason::PassiveOnly),
            (
                OfflineReason::NoActiveGrant,
                NodeOfflineReason::NoActiveGrant,
            ),
            (
                OfflineReason::MissingAddress,
                NodeOfflineReason::MissingAddress,
            ),
            (
                OfflineReason::MissingCredential,
                NodeOfflineReason::MissingCredential,
            ),
            (OfflineReason::DialFailed, NodeOfflineReason::DialFailed),
            (
                OfflineReason::HandshakeFailed,
                NodeOfflineReason::HandshakeFailed,
            ),
            (
                OfflineReason::CredentialRejected,
                NodeOfflineReason::CredentialRejected,
            ),
            (
                OfflineReason::ProtocolIncompatible,
                NodeOfflineReason::ProtocolIncompatible,
            ),
            (
                OfflineReason::HeartbeatExpired,
                NodeOfflineReason::HeartbeatExpired,
            ),
            (
                OfflineReason::SessionClosed,
                NodeOfflineReason::SessionClosed,
            ),
        ];
        for (reason, expected) in cases {
            assert_eq!(
                connection_state(Some(&status(PeerConnectionState::Offline(reason)))),
                (NodeConnectionState::Offline, Some(expected))
            );
        }
    }
}
