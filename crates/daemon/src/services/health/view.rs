//! Health view reads, cache revalidation and report expiry.

use nexcab_protocol::message::ServiceStatus;

use super::store::{current_outbound_grant, current_projection};
use super::types::{
    HealthCoordinator, HealthState, HealthView, ReadAuthorization, monotonic_now_ms,
};

impl HealthCoordinator {
    /// Returns the displayed status for one entry at monotonic time `now_ms`.
    ///
    /// A view whose report is older than the TTL on the monotonic clock
    /// displays `unknown` while the stored `last_status` and `observed_at_ms`
    /// (wall clock) remain available. Reads are limited to entries present in
    /// the current directory projection and require an active outbound grant;
    /// authorization or projection read errors hide the view without resetting
    /// cached views or the anti-replay watermark.
    pub fn view(&self, peer: &str, entry_id: &str, now_ms: i64) -> Option<HealthView> {
        self.view_internal(peer, entry_id, now_ms)
    }

    /// Returns the displayed status for one entry at monotonic time `now_ms`.
    pub fn view_at(&self, peer: &str, entry_id: &str, now_mono_ms: i64) -> Option<HealthView> {
        self.view_internal(peer, entry_id, now_mono_ms)
    }

    /// Returns the displayed status for one entry using the process monotonic
    /// clock.
    pub fn view_now(&self, peer: &str, entry_id: &str) -> Option<HealthView> {
        self.view_internal(peer, entry_id, monotonic_now_ms())
    }

    fn view_internal(&self, peer: &str, entry_id: &str, now_mono_ms: i64) -> Option<HealthView> {
        let mut state = self.state.lock().expect("health state");
        let ReadAuthorization::Authorized { current_version } =
            self.revalidate_cached_health(&mut state, peer)
        else {
            return None;
        };
        let peer_health = state.peers.get(peer)?;
        let view = peer_health.views.get(entry_id)?;
        if view.directory_version != current_version {
            return None;
        }
        Some(self.expire(view.clone(), now_mono_ms))
    }

    /// Validates cached health against the peer's current active outbound
    /// grant and current directory projection version.
    ///
    /// Query or decode errors hide views without touching cached views or the
    /// anti-replay watermark: an unavailable read must never be mistaken for a
    /// new grant or directory version. Only confirmed transitions reset the
    /// corresponding watermark: a confirmed revoked/replaced grant clears the
    /// views, sequence and version fence, and a confirmed different directory
    /// version clears the views and sequence while keeping the grant. A
    /// confirmed missing projection hides views without resetting the
    /// sequence watermark.
    fn revalidate_cached_health(&self, state: &mut HealthState, peer: &str) -> ReadAuthorization {
        let Ok(connection) = state.connection.read() else {
            return ReadAuthorization::Hidden;
        };
        let active_grant = match current_outbound_grant(&connection, peer) {
            Ok(grant) => grant,
            Err(_) => return ReadAuthorization::Hidden,
        };
        let current_version = match current_projection(&connection, peer) {
            Ok(projection) => projection.map(|update| update.version),
            Err(_) => return ReadAuthorization::Hidden,
        };
        drop(connection);
        let Some(active_grant) = active_grant else {
            // Confirmed revocation: no active outbound grant, so the cached
            // views and watermark for the old grant are invalid.
            let mut invalidated = false;
            if let Some(peer_health) = state.peers.get_mut(peer) {
                invalidated |= !peer_health.views.is_empty();
                peer_health.views.clear();
                peer_health.last_seq = None;
                peer_health.previous_directory_version = None;
                peer_health.grant_id = None;
            }
            if invalidated {
                self.log(&format!(
                    "health: cache invalidated peer={peer} reason=outbound_revoked"
                ));
            }
            return ReadAuthorization::Hidden;
        };
        let mut invalidated = false;
        let mut revoked_by_grant_change = false;
        if let Some(peer_health) = state.peers.get_mut(peer)
            && peer_health.grant_id.as_deref() != Some(active_grant.as_str())
        {
            invalidated |= !peer_health.views.is_empty();
            peer_health.views.clear();
            peer_health.last_seq = None;
            peer_health.previous_directory_version = None;
            peer_health.grant_id = Some(active_grant);
            revoked_by_grant_change = true;
        }
        let Some(version) = current_version else {
            // Confirmed missing projection hides reads but keeps the replay
            // watermark so a later same-version projection cannot accept a
            // repeated sequence number.
            if invalidated {
                self.log(&format!(
                    "health: cache invalidated peer={peer} reason=grant_changed"
                ));
            }
            return ReadAuthorization::Hidden;
        };
        if let Some(peer_health) = state.peers.get_mut(peer)
            && peer_health.previous_directory_version != Some(version)
        {
            invalidated |= !peer_health.views.is_empty();
            peer_health.views.clear();
            peer_health.last_seq = None;
            peer_health.previous_directory_version = Some(version);
        }
        if invalidated {
            let reason = if revoked_by_grant_change {
                "grant_changed"
            } else {
                "directory_version_changed"
            };
            self.log(&format!(
                "health: cache invalidated peer={peer} reason={reason} version={version}"
            ));
        }
        ReadAuthorization::Authorized {
            current_version: version,
        }
    }

    /// Returns all views for one peer at monotonic time `now_ms`, sorted by
    /// entry id. Views from an older directory version, removed entries and
    /// revoked/regranted edges are excluded.
    pub fn views(&self, peer: &str, now_ms: i64) -> Vec<HealthView> {
        self.views_internal(peer, now_ms)
    }

    /// Returns all views for one peer at monotonic time `now_ms`.
    pub fn views_at(&self, peer: &str, now_mono_ms: i64) -> Vec<HealthView> {
        self.views_internal(peer, now_mono_ms)
    }

    /// Returns all views for one peer using the process monotonic clock.
    pub fn views_now(&self, peer: &str) -> Vec<HealthView> {
        self.views_internal(peer, monotonic_now_ms())
    }

    fn views_internal(&self, peer: &str, now_mono_ms: i64) -> Vec<HealthView> {
        let mut state = self.state.lock().expect("health state");
        let ReadAuthorization::Authorized { current_version } =
            self.revalidate_cached_health(&mut state, peer)
        else {
            return Vec::new();
        };
        state
            .peers
            .get(peer)
            .map(|peer_health| {
                peer_health
                    .views
                    .values()
                    .filter(|view| view.directory_version == current_version)
                    .cloned()
                    .map(|view| self.expire(view, now_mono_ms))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn expire(&self, mut view: HealthView, now_mono_ms: i64) -> HealthView {
        if now_mono_ms.saturating_sub(view.received_mono_ms) > self.report_ttl_ms {
            view.status = ServiceStatus::Unknown;
        } else {
            view.status = view.last_status;
        }
        view
    }
}
