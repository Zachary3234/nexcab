//! Owner-side admission, invocation leases and inbound stream handling.

use nexcab_core::{EndpointType, RouteSnapshot, Visibility};
use nexcab_gateway::{
    BoxBody, GatewayResolution, OwnerForwardPolicy, OwnerWsContext, RequestMeta,
    forward_owner_request_with_policy, plain_error_response, route_request,
    serve_authorized_stream, serve_owner_ws_stream,
};
use nexcab_protocol::message::{
    NodeMessage, ServiceAccept, ServiceInvoke, ServiceReject, ServiceRejectCode, UpgradeKind,
};
use nexcab_protocol::version::websocket_enabled;
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use crate::directory_sync::retry_sqlite_until_async;
use crate::session::{NegotiatedSession, write_node_message};

use super::budget::{AdmitError, InvocationPermit};
use super::coordinator::{InvocationCoordinator, LeaseRecord};
use super::route::is_valid_grant_id;

/// Admission lease for one in-flight invocation.
///
/// Dropping the lease releases both budget permits and removes the in-flight
/// record, which makes cancellation cleanup idempotent.
pub struct InvocationLease {
    coordinator: Arc<InvocationCoordinator>,
    id: u64,
    permit: Option<InvocationPermit>,
    peer: String,
    grant_id: String,
    epoch: u64,
    entry_id: String,
    generation: u64,
    /// Whether this lease admitted a WebSocket-form invocation.
    websocket: bool,
    snapshot: Arc<RouteSnapshot>,
    cancel: watch::Receiver<bool>,
}

impl fmt::Debug for InvocationLease {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("InvocationLease")
            .field("id", &self.id)
            .field("peer", &self.peer)
            .field("entry_id", &self.entry_id)
            .field("generation", &self.generation)
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

impl InvocationLease {
    /// Lease identifier within the coordinator.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Caller node id (authenticated peer).
    pub fn peer(&self) -> &str {
        &self.peer
    }

    /// Grant id bound to the lease.
    pub fn grant_id(&self) -> &str {
        &self.grant_id
    }

    /// Local persistent epoch of the inbound edge at admission time.
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Fixed registered entry id admitted for this invocation.
    pub fn entry_id(&self) -> &str {
        &self.entry_id
    }

    /// Session generation at admission time.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether this lease admitted a WebSocket-form invocation.
    pub fn websocket(&self) -> bool {
        self.websocket
    }

    /// Forced-cancellation receiver signalled when a revocation grace timer
    /// expires for this lease.
    pub fn cancel_receiver(&self) -> watch::Receiver<bool> {
        self.cancel.clone()
    }
}

impl Drop for InvocationLease {
    fn drop(&mut self) {
        if let Ok(mut leases) = self.coordinator.leases.lock() {
            leases.remove(&self.id);
        }
        let _ = self.permit.take();
    }
}

/// Keeps an owner-side WebSocket invocation lease alive for as long as the
/// upgraded connection IO exists in the detached relay task.
///
/// `serve_owner_ws_stream` hands the connection IO to the relay task on the
/// committed `101` and returns; without this wrapper the lease would be
/// dropped at handoff, removing it from the coordinator's in-flight table
/// before revocation could capture and cancel it. The IO owns the last
/// `Arc<InvocationLease>`, so the lease record, permits, and cancel watch
/// sender remain live until the relay task drops the upgraded IO.
struct LeaseGuardedStream<S> {
    inner: S,
    _lease: Arc<InvocationLease>,
}

impl<S: AsyncRead + Unpin> AsyncRead for LeaseGuardedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LeaseGuardedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl InvocationCoordinator {
    /// Verifies generation, active inbound grant, shared visibility and the
    /// registered HTTP entry against the current registry snapshot.
    fn verify_admission(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        service_path: &str,
        active: Option<(String, u64)>,
    ) -> Result<(String, u64, Arc<RouteSnapshot>), AdmitError> {
        if !self.generation_is_current(peer, generation) {
            return Err(AdmitError::Unavailable);
        }
        let Some((active_grant, epoch)) = active else {
            return Err(AdmitError::Unauthorized);
        };
        if active_grant != grant_id {
            return Err(AdmitError::Unauthorized);
        }
        if self
            .revoked_inbound
            .lock()
            .expect("revoked grants")
            .get(peer)
            .is_some_and(|grants| grants.contains_key(grant_id))
        {
            return Err(AdmitError::Unauthorized);
        }
        let snapshot = self.registry.current_snapshot();
        let Some(matched) = snapshot.match_http(service_path) else {
            return Err(AdmitError::NotFound);
        };
        if matched.entry.endpoint_type != EndpointType::HttpPath {
            return Err(AdmitError::NotFound);
        }
        if matched.entry.effective_visibility(matched.group) != Visibility::Shared {
            return Err(AdmitError::Unauthorized);
        }
        if matched.entry.endpoint.as_deref() != Some(service_path) {
            return Err(AdmitError::NotFound);
        }
        Ok((matched.entry.entry_id.clone(), epoch, snapshot))
    }

    async fn verify_under_gate<'a>(
        &self,
        gate: &'a Mutex<()>,
        deadline: Instant,
        peer: &str,
        invocation: (u64, &str, &str),
    ) -> Result<(MutexGuard<'a, ()>, (String, u64, Arc<RouteSnapshot>)), AdmitError> {
        let (generation, grant, path) = invocation;
        let result = retry_sqlite_until_async(deadline, || async move {
            let Ok(guard) = timeout_at(deadline, Self::acquire_gate(gate)).await else {
                return Ok(Err(AdmitError::Deadline));
            };
            if !self.generation_is_current(peer, generation) {
                return Ok(Err(AdmitError::Unavailable));
            }
            // Drop the gate before the retry sleeps. A successful read and
            // its verification remain under the same guard through admission.
            let active = self.directory_sync.active_inbound_relation(peer)?;
            Ok(self
                .verify_admission(peer, generation, grant, path, active)
                .map(|verified| (guard, verified)))
        })
        .await;
        if Instant::now() >= deadline {
            return Err(AdmitError::Deadline);
        }
        result.map_err(|_| AdmitError::Unavailable)?
    }

    /// Owner-side admission: re-verifies grant, generation, shared visibility
    /// and the registered HTTP entry against the current registry snapshot.
    ///
    /// The verification runs both before queueing (fail fast) and again after
    /// a queue wait obtains the budget permit, so changes made while queued
    /// cannot bypass admission. The post-wait snapshot is bound to the lease.
    ///
    /// `service_path` is the registered path: for a WebSocket-form
    /// invocation the caller passes the path with the reserved `ws:` prefix
    /// removed, so the same entry matches exactly. `websocket` records the
    /// WS upgrade intent on the lease (frozen contract §3.2.2).
    pub async fn admit(
        self: &Arc<Self>,
        peer: &str,
        generation: u64,
        service_path: &str,
        grant_id: Option<&str>,
        websocket: bool,
    ) -> Result<InvocationLease, AdmitError> {
        let Some(grant_id) = grant_id else {
            return Err(AdmitError::Unauthorized);
        };
        let deadline = Instant::now() + self.limits.accept_timeout;
        let gate = self.peer_gate(peer);
        let invocation = (generation, grant_id, service_path);
        let (preflight, (requested_entry_id, _, _)) = self
            .verify_under_gate(&gate, deadline, peer, invocation)
            .await?;
        drop(preflight);
        let Some(permit) = timeout_at(
            deadline,
            self.budget
                .acquire(&requested_entry_id, self.limits.queue_timeout),
        )
        .await
        .map_err(|_| AdmitError::Deadline)?
        else {
            return Err(AdmitError::Overloaded);
        };
        // Re-verify after the queue wait under the admission/revocation gate:
        // registry edits (private/removal) and grant or generation changes
        // while queued must reject and release the just-acquired permit, and
        // a revocation that commits concurrently either captures this lease
        // (admitted before the commit) or rejects it (after the commit).
        // Wait for any in-progress revocation commit for this peer without
        // blocking the async worker thread; once acquired, this peer's
        // revocation state and lease capture are serialized with this
        // admission section. Other peers are unaffected.
        let (_admission, (entry_id, epoch, snapshot)) = self
            .verify_under_gate(&gate, deadline, peer, invocation)
            .await?;
        if entry_id != requested_entry_id {
            drop(permit);
            return Err(AdmitError::NotFound);
        }
        let id = self.next_lease.fetch_add(1, Ordering::SeqCst);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let record = LeaseRecord {
            peer: peer.to_owned(),
            grant_id: grant_id.to_owned(),
            epoch,
            entry_id: entry_id.clone(),
            generation,
            websocket,
            cancel: cancel_tx,
        };
        self.leases
            .lock()
            .expect("invocation leases")
            .insert(id, record);
        Ok(InvocationLease {
            coordinator: Arc::clone(self),
            id,
            permit: Some(permit),
            peer: peer.to_owned(),
            grant_id: grant_id.to_owned(),
            epoch,
            entry_id,
            generation,
            websocket,
            snapshot,
            cancel: cancel_rx,
        })
    }

    /// Serves one inbound business stream on the owner node.
    ///
    /// Plain invocations send a one-time `service.accept` or `service.reject`
    /// reply after admission; after accept, only raw HTTP/1.1 bytes flow on
    /// the channel: the owner re-matches the actual request URI against the
    /// fixed snapshot and admitted entry (HTTP 400 on mismatch) and proxies
    /// to its upstream. WebSocket-form invocations take the dedicated branch
    /// with the independent P5 checks and the `service.accept
    /// {upgrade:"websocket"}` confirmation.
    pub async fn serve_inbound<S>(
        self: Arc<Self>,
        peer: String,
        generation: u64,
        negotiated: NegotiatedSession,
        invoke: ServiceInvoke,
        stream: S,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        // P5 WebSocket contract: a WebSocket-form `service.invoke` takes the
        // dedicated branch below and is never treated as a plain path. The
        // session classifier already gates the form on negotiated
        // `websocket:1`; the owner re-verifies independently.
        if invoke.is_websocket_form() {
            self.serve_inbound_websocket(peer, generation, negotiated, invoke, stream)
                .await;
            return;
        }
        self.serve_inbound_plain(peer, generation, invoke, stream)
            .await;
    }

    /// Serves one plain inbound business stream on the owner node.
    async fn serve_inbound_plain<S>(
        self: Arc<Self>,
        peer: String,
        generation: u64,
        invoke: ServiceInvoke,
        mut stream: S,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let grant_id = invoke.grant_id.as_deref();
        if grant_id.is_none() || !is_valid_grant_id(grant_id.unwrap_or_default()) {
            let _ = write_node_message(
                &mut stream,
                &NodeMessage::ServiceReject(ServiceReject {
                    code: ServiceRejectCode::Unauthorized,
                }),
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        let lease = match self
            .admit(&peer, generation, &invoke.service_path, grant_id, false)
            .await
        {
            Ok(lease) => Arc::new(lease),
            Err(error) => {
                let _ = write_node_message(
                    &mut stream,
                    &NodeMessage::ServiceReject(ServiceReject {
                        code: error.reject_code(),
                    }),
                )
                .await;
                let _ = stream.shutdown().await;
                return;
            }
        };
        let snapshot = lease.snapshot.clone();
        let lease_for_handler = Arc::clone(&lease);
        let trust = Arc::clone(&self.trust);
        let policy = OwnerForwardPolicy {
            connect_timeout: self.limits.connect_timeout,
            no_progress_timeout: self.limits.no_progress_timeout,
        };
        let served = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (_stop_tx, stop_rx) = watch::channel(false);
        let mut cancel_rx = lease.cancel_receiver();
        // Everything after lease registration must be cancel-aware: the
        // grace deadline may arrive while writing/flushing `service.accept`
        // or while awaiting the post-failure `shutdown`, and none of those
        // waits may keep the channel open or the lease/permits held.
        let post_admission = async move {
            if write_node_message(
                &mut stream,
                &NodeMessage::ServiceAccept(ServiceAccept { upgrade: None }),
            )
            .await
            .is_err()
            {
                let _ = stream.shutdown().await;
                return;
            }
            let _ = serve_authorized_stream(
                stream,
                move |request| {
                    let snapshot = Arc::clone(&snapshot);
                    let lease = Arc::clone(&lease_for_handler);
                    let policy = policy;
                    let served = Arc::clone(&served);
                    let trust = Arc::clone(&trust);
                    async move {
                        if served.swap(true, Ordering::SeqCst) {
                            return Ok(owner_error_response(400, b"bad request\n"));
                        }
                        let (method, target) = match request.extensions().get::<RequestMeta>() {
                            Some(meta) => (meta.method.clone(), meta.target.clone()),
                            None => (
                                request.method().as_str().to_owned(),
                                request.uri().to_string(),
                            ),
                        };
                        if !target.starts_with('/') {
                            return Ok(owner_error_response(400, b"bad request\n"));
                        }
                        let public_target = format!("/api{target}");
                        match route_request(&snapshot, &method, &public_target) {
                            GatewayResolution::Service(route)
                                if route.entry_id == lease.entry_id =>
                            {
                                Ok(forward_owner_request_with_policy(
                                    request, route, policy, &trust,
                                )
                                .await)
                            }
                            GatewayResolution::BadRequest(_)
                            | GatewayResolution::NotFound
                            | GatewayResolution::Service(_) => {
                                Ok(owner_error_response(400, b"bad request\n"))
                            }
                            _ => Ok(owner_error_response(400, b"bad request\n")),
                        }
                    }
                },
                stop_rx,
            )
            .await;
        };
        let mut post_admission = Box::pin(post_admission);
        tokio::select! {
            biased;
            _ = wait_for_cancel(&mut cancel_rx) => {
                // Grace deadline expired (or was already expired): drop the
                // entire post-admission future before polling it, so no
                // accept write starts after the deadline and any pending
                // accept write/flush/shutdown is cancelled immediately. The
                // future owns the stream; dropping it releases the channel,
                // then the lease drop releases permits and the in-flight
                // record.
                drop(post_admission);
            }
            _ = post_admission.as_mut() => {}
        }
        drop(lease);
    }

    /// Serves one WebSocket-form inbound business stream on the owner node.
    ///
    /// Independent verification order (frozen contract §3.2):
    ///
    /// 1. wire form and session negotiation: the current session generation
    ///    must have negotiated `websocket:1`; a WS form on any other session
    ///    shuts the business stream down without any reply frame (no
    ///    `service.accept`/`service.reject`);
    /// 2. permissions and resources: the existing `verify_admission` runs on
    ///    the registered path with the `ws:` prefix removed (same entry,
    ///    `http_path`, shared visibility, unrevoked grant), queueing and the
    ///    post-wait re-verification bind the lease with the WS intent;
    /// 3. service policy: the entry must explicitly enable WebSocket (a
    ///    `WebSocketPolicy` present); without it the owner replies
    ///    `service.reject {not_implemented}` (HTTP 501);
    /// 4. the WS session bound (zero borrow, zero return pool semantics),
    ///    then registration against the route entry in the session table
    ///    shared with the owner registry (frozen contract 裁决 D, cross-node:
    ///    a remove/disable/privatize/policy-withdrawal commit closes the
    ///    live session and cancels a handshake in flight);
    /// 5. only then the one-time `service.accept {upgrade:"websocket"}`;
    /// 6. post-accept re-verification, upstream `101` validation and the
    ///    bounded transparent relay run in the gateway WS data plane, under
    ///    the lease cancellation fence and the registry-close handle.
    async fn serve_inbound_websocket<S>(
        self: Arc<Self>,
        peer: String,
        generation: u64,
        negotiated: NegotiatedSession,
        invoke: ServiceInvoke,
        mut stream: S,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        // 1. Negotiation re-check: never accept a WS form on a session that
        // did not negotiate `websocket:1` (the classifier gates this too;
        // the owner verifies independently). No reply frame on violation.
        if !websocket_enabled(negotiated.protocol, &negotiated.capabilities) {
            let _ = stream.shutdown().await;
            return;
        }
        // The codec enforces the `ws:` prefix + intent pairing; re-check the
        // form defensively before touching any state.
        let Some(registered_path) = invoke.websocket_registered_path() else {
            let _ = stream.shutdown().await;
            return;
        };
        let registered_path = registered_path.to_owned();
        let grant_id = invoke.grant_id.as_deref();
        if grant_id.is_none() || !is_valid_grant_id(grant_id.unwrap_or_default()) {
            // A WS form without a valid grant binding is an admission
            // failure like any other: reject, never a plain-call fallback.
            let _ = write_node_message(
                &mut stream,
                &NodeMessage::ServiceReject(ServiceReject {
                    code: ServiceRejectCode::Unauthorized,
                }),
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        // 2. Permissions and resources: the same admission gate runs on the
        // registered path (prefix removed) and binds the WS intent.
        let lease = match self
            .admit(&peer, generation, &registered_path, grant_id, true)
            .await
        {
            Ok(lease) => Arc::new(lease),
            Err(error) => {
                let _ = write_node_message(
                    &mut stream,
                    &NodeMessage::ServiceReject(ServiceReject {
                        code: error.reject_code(),
                    }),
                )
                .await;
                let _ = stream.shutdown().await;
                return;
            }
        };
        // 3. Service policy (the pre-admission-decidable part): the entry
        // must explicitly enable WebSocket. Checked against the lease-bound
        // snapshot re-verified under the admission/revocation gate.
        let ws_policy_present = lease
            .snapshot
            .match_http(&registered_path)
            .is_some_and(|matched| matched.entry.ws.is_some());
        if !ws_policy_present {
            let _ = write_node_message(
                &mut stream,
                &NodeMessage::ServiceReject(ServiceReject {
                    code: ServiceRejectCode::NotImplemented,
                }),
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        }
        // 4. WS session bound: WS business flows never enter the pool (zero
        // borrow, zero return); the independent session admission is their
        // only concurrency bound. Over the bound: reject before the accept.
        let admission = Arc::clone(self.ws_admission());
        let Some(guard) = admission.try_acquire() else {
            let _ = write_node_message(
                &mut stream,
                &NodeMessage::ServiceReject(ServiceReject {
                    code: ServiceRejectCode::Overloaded,
                }),
            )
            .await;
            let _ = stream.shutdown().await;
            return;
        };
        // 裁决 D (cross-node): register the live session against its route
        // entry before the accept reply, through the table shared with the
        // owner registry. A commit that removes, disables, privatizes, or
        // withdraws the WebSocket policy then cancels a handshake in flight
        // (no accept-bound session survives) and closes a committed session.
        // Without an attached table the session keeps the previous
        // lease/connection-governed teardown.
        let entry_close = self.ws_sessions_table().and_then(|sessions| {
            let matched = lease.snapshot.match_http(&registered_path)?;
            let (registration, cancel) =
                sessions.register(&matched.group.group_id, &matched.entry.entry_id);
            Some((cancel, registration))
        });
        // 5. The one-time explicit upgrade confirmation. A plain empty
        // `service.accept` is never sent for a WS-form invocation.
        if write_node_message(
            &mut stream,
            &NodeMessage::ServiceAccept(ServiceAccept {
                upgrade: Some(UpgradeKind::WebSocket),
            }),
        )
        .await
        .is_err()
        {
            let _ = stream.shutdown().await;
            return;
        }
        // 6. Post-accept stage in the gateway WS data plane, cancel-aware:
        // the grace deadline may arrive while writing, serving or shutting
        // down, and none of those waits may keep the channel open or the
        // lease/permits held.
        let context = OwnerWsContext {
            snapshot: lease.snapshot.clone(),
            entry_id: lease.entry_id().to_owned(),
            cancel: lease.cancel_receiver(),
            admission,
            // The WS upstream reuses the https dial semantics (W0 §6): the
            // same bounded trust pool the owner plain path dials with.
            trust: Arc::clone(&self.trust),
            guard: std::sync::Mutex::new(Some(guard)),
            entry_close: std::sync::Mutex::new(entry_close),
        };
        let mut cancel_rx = lease.cancel_receiver();
        // The detached WS relay owns the upgraded IO after the committed 101;
        // keep the invocation lease (and its cancel watch sender) alive until
        // that IO drops so revocation can still capture this in-flight session.
        let guarded = LeaseGuardedStream {
            inner: stream,
            _lease: Arc::clone(&lease),
        };
        let mut serving = Box::pin(serve_owner_ws_stream(guarded, context));
        tokio::select! {
            biased;
            _ = wait_for_cancel(&mut cancel_rx) => {
                // Drop the serving future before any further polling: the
                // channel, the upgraded IOs and the session slot release
                // with it, then the lease drop releases permits and the
                // in-flight record.
                drop(serving);
            }
            _ = serving.as_mut() => {}
        }
        drop(lease);
    }
}

async fn wait_for_cancel(cancel: &mut watch::Receiver<bool>) {
    let _ = cancel.wait_for(|cancelled| *cancelled).await;
}

fn owner_error_response(status: u16, body: &'static [u8]) -> hyper::Response<BoxBody> {
    plain_error_response(status, body)
}

#[cfg(test)]
#[path = "admission_tests.rs"]
mod tests;
