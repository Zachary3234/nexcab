//! Revocation publication, rejection fences and grace-period cancellation.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tokio::sync::watch;

use super::coordinator::InvocationCoordinator;

/// One revoked inbound edge captured when the revocation transaction
/// committed, with the leases admitted on the pre-revocation epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedGrantCapture {
    /// Revoked inbound grant identifier.
    pub grant_id: String,
    /// Epoch bound to leases admitted before the revocation commit.
    pub old_epoch: u64,
    /// Epoch persisted by the revocation transaction.
    pub new_epoch: u64,
    /// Leases admitted on the old epoch when the revocation committed.
    pub lease_ids: Vec<u64>,
}

/// Diagnostic snapshot of one published local revocation.
#[derive(Debug, Clone)]
pub struct RevocationSnapshot {
    /// Monotonic revocation sequence number.
    pub id: u64,
    /// Authenticated caller peer whose inbound grant was revoked.
    pub peer: String,
    /// Captured revoked edges and their lease sets.
    pub grants: Vec<RevokedGrantCapture>,
    /// Configured grace period.
    pub grace: Duration,
    /// Monotonic t0 recorded immediately after the revocation commit.
    pub t0: Instant,
    /// Deadline `t0 + grace`.
    pub deadline: Instant,
    /// Moment the grace timer forced cancellation, if it fired.
    pub fired_at: Option<Instant>,
    /// Lease ids still held and signalled at the deadline.
    pub cancelled_lease_ids: Vec<u64>,
    /// Scheduling error between the deadline and the timer wake-up.
    pub schedule_error: Option<Duration>,
}

/// Result of publishing one revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevocationOutcome {
    /// Monotonic t0 recorded immediately after the commit.
    pub t0: Instant,
    /// Configured grace period.
    pub grace: Duration,
    /// Number of leases captured across all revoked edges.
    pub captured_leases: usize,
}

impl InvocationCoordinator {
    /// Serializes one revocation commit against admissions for the same peer
    /// only, and publishes the resulting rejection state and grace timer
    /// before that peer's admission gate is released.
    ///
    /// `commit` runs while the gate is held and must return its own result
    /// plus the revoked inbound `(grant_id, pre_revoke_epoch)` pairs. When the
    /// closure returns no revoked inbound edge, nothing is published and the
    /// gate is released immediately; a failed commit simply returns without
    /// publishing any rejection state or timer.
    pub fn commit_revocation<T, F>(
        self: &Arc<Self>,
        peer: &str,
        commit: F,
    ) -> (T, Option<RevocationOutcome>)
    where
        F: FnOnce() -> (T, Vec<(String, u64)>),
    {
        let gate = self.peer_gate(peer);
        let _gate = gate.lock().expect("revocation gate");
        let (value, revoked_inbound) = commit();
        let outcome = if revoked_inbound.is_empty() {
            None
        } else {
            Some(self.publish_revocation(peer, &revoked_inbound))
        };
        (value, outcome)
    }

    fn publish_revocation(
        self: &Arc<Self>,
        peer: &str,
        revoked_inbound: &[(String, u64)],
    ) -> RevocationOutcome {
        // t0: monotonic instant immediately after the revocation commit.
        let t0 = Instant::now();
        let grace = self.limits.revocation_grace;
        let deadline = t0 + grace;

        let captures: Vec<RevokedGrantCapture> = {
            let leases = self.leases.lock().expect("invocation leases");
            revoked_inbound
                .iter()
                .map(|(grant_id, old_epoch)| {
                    let lease_ids: Vec<u64> = leases
                        .iter()
                        .filter(|(_, record)| {
                            record.peer == peer
                                && record.grant_id == *grant_id
                                && record.epoch == *old_epoch
                        })
                        .map(|(id, _)| *id)
                        .collect();
                    RevokedGrantCapture {
                        grant_id: grant_id.clone(),
                        old_epoch: *old_epoch,
                        new_epoch: old_epoch.saturating_add(1),
                        lease_ids,
                    }
                })
                .collect()
        };

        // Publish the rejection state while the admission gate is still held.
        {
            let mut revoked = self.revoked_inbound.lock().expect("revoked grants");
            let peer_entry = revoked.entry(peer.to_owned()).or_default();
            for capture in &captures {
                peer_entry.insert(capture.grant_id.clone(), capture.new_epoch);
            }
        }

        let id = self.next_revocation.fetch_add(1, Ordering::SeqCst);
        let captured_leases: usize = captures.iter().map(|c| c.lease_ids.len()).sum();
        let snapshot = RevocationSnapshot {
            id,
            peer: peer.to_owned(),
            grants: captures.clone(),
            grace,
            t0,
            deadline,
            fired_at: None,
            cancelled_lease_ids: Vec::new(),
            schedule_error: None,
        };
        self.revocations
            .lock()
            .expect("revocation snapshots")
            .push(snapshot);

        // Capture the cancel signal senders under the lease lock so a lease
        // finishing before the deadline is simply skipped.
        let cancel_targets: Vec<(u64, watch::Sender<bool>)> = {
            let leases = self.leases.lock().expect("invocation leases");
            captures
                .iter()
                .flat_map(|capture| capture.lease_ids.iter().map(move |id| (*id, capture)))
                .filter_map(|(id, capture)| {
                    leases.get(&id).and_then(|record| {
                        if record.peer == peer
                            && record.grant_id == capture.grant_id
                            && record.epoch == capture.old_epoch
                        {
                            Some((id, record.cancel.clone()))
                        } else {
                            None
                        }
                    })
                })
                .collect()
        };

        // Schedule the grace timer while the admission gate is still held so
        // no admission can observe published rejection ahead of the deadline.
        let coordinator = Arc::clone(self);
        let peer_owned = peer.to_owned();
        let fallback_targets = cancel_targets.clone();
        let spawn = std::thread::Builder::new()
            .name("nexcab-revoke-grace".to_owned())
            .spawn(move || {
                let now = Instant::now();
                if deadline > now {
                    std::thread::sleep(deadline - now);
                }
                coordinator.fire_grace_cancel(id, peer_owned, deadline, cancel_targets);
            });
        if spawn.is_err() {
            // If no timer thread can be started, cancel immediately rather
            // than leaving leases unbounded past the grace deadline.
            self.fire_grace_cancel(id, peer.to_owned(), deadline, fallback_targets);
        }
        RevocationOutcome {
            t0,
            grace,
            captured_leases,
        }
    }

    fn fire_grace_cancel(
        &self,
        id: u64,
        peer: String,
        deadline: Instant,
        targets: Vec<(u64, watch::Sender<bool>)>,
    ) {
        let fired_at = Instant::now();
        let schedule_error = fired_at.saturating_duration_since(deadline);
        let mut cancelled = Vec::new();
        // Re-check the lease table at the deadline: only leases still bound to
        // the captured ids are cancelled, so completed leases, re-linked
        // grants and later epochs are unaffected.
        let leases = self.leases.lock().expect("invocation leases");
        for (lease_id, sender) in targets {
            let still_matches = leases
                .get(&lease_id)
                .is_some_and(|record| record.peer == peer);
            if still_matches && sender.send(true).is_ok() {
                cancelled.push(lease_id);
            }
        }
        drop(leases);
        let mut snapshots = self.revocations.lock().expect("revocation snapshots");
        if let Some(entry) = snapshots.iter_mut().find(|entry| entry.id == id) {
            entry.fired_at = Some(fired_at);
            entry.cancelled_lease_ids = cancelled;
            entry.schedule_error = Some(schedule_error);
        }
    }
}
