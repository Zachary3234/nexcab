//! Ready-session event loop for heartbeats, directory sync, health, and streams.

use nexcab_protocol::node_message::RelationRevoke;
use std::sync::Arc;
use std::time::Duration;

use nexcab_protocol::node_message::NodeMessage;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::directory_sync::DirectorySyncCoordinator;
use crate::health::{HealthCoordinator, ReportOutcome, monotonic_now_ms, wall_clock_ms};
use crate::invoke::InvocationCoordinator;
use crate::session::{DispatchedSession, SessionEvent, write_node_message};
use crate::tcp::forward::TcpCoordinator;

use super::driver::DriverEvent;
use super::sync::{push_directory_snapshot, send_health_report, spawn_directory_pull};
use super::worker::{InvokeOpenRequest, InvokeStreamError, OpenStreamError, OpenStreamRequest};

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_ready_session(
    io_id: u64,
    initiated_by_local: bool,
    mut dispatched: DispatchedSession,
    directory_sync: Option<Arc<DirectorySyncCoordinator>>,
    health: Option<Arc<HealthCoordinator>>,
    invoke: Option<Arc<InvocationCoordinator>>,
    tcp: Option<Arc<TcpCoordinator>>,
    events_tx: mpsc::Sender<DriverEvent>,
    mut close_rx: mpsc::Receiver<()>,
    mut push_rx: mpsc::Receiver<()>,
    mut invoke_rx: mpsc::Receiver<InvokeOpenRequest>,
    mut stream_rx: mpsc::Receiver<OpenStreamRequest>,
    mut revoke_rx: mpsc::Receiver<RelationRevoke>,
    heartbeat_interval: Duration,
) {
    let mut inbound_invocations: JoinSet<()> = JoinSet::new();
    let mut inbound_tcp: JoinSet<()> = JoinSet::new();
    let generation = dispatched.ready().generation;
    let peer_id = dispatched.ready().peer.node_id().to_owned();
    let negotiated = dispatched.ready().negotiated.clone();
    if events_tx
        .send(DriverEvent::Ready {
            io_id,
            generation,
            initiated_by_local,
        })
        .await
        .is_err()
    {
        let _ = dispatched.close().await;
        return;
    }
    if close_rx.is_closed() {
        let _ = dispatched.close().await;
        return;
    }
    let mut send_seq: u64 = 0;
    let mut next_heartbeat = tokio::time::Instant::now() + heartbeat_interval;
    let health_interval = health
        .as_ref()
        .map(|coordinator| coordinator.report_interval())
        .unwrap_or(heartbeat_interval);
    let mut next_health_report = tokio::time::Instant::now();
    let mut health_sequence: (u64, u64) = (0, 0);
    let mut pull_handle: Option<tokio::task::JoinHandle<()>> = None;
    if let Some(coordinator) = &directory_sync {
        coordinator.on_session_ready(&peer_id, generation);
        // Every Ready session (including reconnects at a new generation) pulls
        // a full snapshot for an active outbound grant. The pull runs in its
        // own task so the event loop keeps serving the peer's `directory.sync`
        // requests concurrently; with mutual authorization both sides would
        // otherwise block waiting for each other until the pull deadline.
        pull_handle =
            spawn_directory_pull(&dispatched, coordinator, &peer_id, generation, &events_tx).await;
    }
    if let Some(coordinator) = &health {
        coordinator.on_session_ready(&peer_id, generation);
    }
    if let Some(coordinator) = &invoke {
        coordinator.on_session_ready(&peer_id, generation);
    }
    if let Some(coordinator) = &tcp {
        coordinator.on_session_ready(&peer_id, generation, &negotiated);
    }
    loop {
        tokio::select! {
            _ = close_rx.recv() => {
                if let Some(coordinator) = &directory_sync {
                    coordinator.on_session_closed(&peer_id, generation);
                }
                if let Some(coordinator) = &health {
                    coordinator.on_session_closed(&peer_id, generation);
                }
                if let Some(coordinator) = &invoke {
                    coordinator.on_session_closed(&peer_id, generation);
                }
                if let Some(coordinator) = &tcp {
                    coordinator.on_session_closed(&peer_id, generation);
                }
                inbound_invocations.abort_all();
                while inbound_invocations.join_next().await.is_some() {}
                inbound_tcp.abort_all();
                while inbound_tcp.join_next().await.is_some() {}
                if let Some(handle) = pull_handle.take() {
                    handle.abort();
                }
                let _ = dispatched.close().await;
                return;
            }
            _ = tokio::time::sleep_until(next_heartbeat) => {
                send_seq = send_seq.saturating_add(1);
                if dispatched.send_heartbeat(send_seq).await.is_err() {
                    if let Some(coordinator) = &directory_sync {
                        coordinator.on_session_closed(&peer_id, generation);
                    }
                    if let Some(coordinator) = &health {
                        coordinator.on_session_closed(&peer_id, generation);
                    }
                    if let Some(coordinator) = &invoke {
                        coordinator.on_session_closed(&peer_id, generation);
                    }
                    if let Some(coordinator) = &tcp {
                        coordinator.on_session_closed(&peer_id, generation);
                    }
                    inbound_invocations.abort_all();
                    while inbound_invocations.join_next().await.is_some() {}
                    inbound_tcp.abort_all();
                    while inbound_tcp.join_next().await.is_some() {}
                    if let Some(handle) = pull_handle.take() {
                        handle.abort();
                    }
                    let _ = dispatched.close().await;
                    let _ = events_tx
                        .send(DriverEvent::SessionClosed { io_id, generation })
                        .await;
                    return;
                }
                next_heartbeat = tokio::time::Instant::now() + heartbeat_interval;
            }
            _ = wait_push(&mut push_rx), if directory_sync.is_some() => {
                if let Some(coordinator) = &directory_sync {
                    push_directory_snapshot(&dispatched, coordinator, &peer_id).await;
                }
            }
            _ = tokio::time::sleep_until(next_health_report), if health.is_some() => {
                if let (Some(directory), Some(health_coordinator)) = (&directory_sync, &health) {
                    send_health_report(
                        &dispatched,
                        directory,
                        health_coordinator,
                        &peer_id,
                        &mut health_sequence,
                    )
                    .await;
                }
                next_health_report = tokio::time::Instant::now() + health_interval;
            }
            Some(request) = invoke_rx.recv() => {
                let result = dispatched
                    .open_business_stream(&request.invoke)
                    .await
                    .map_err(|error| InvokeStreamError::Session(error.to_string()));
                let _ = request.reply.send(result);
            }
            Some(request) = stream_rx.recv() => {
                let result = dispatched
                    .open_stream()
                    .await
                    .map_err(|error| OpenStreamError::Session(error.to_string()));
                let _ = request.reply.send(result);
            }
            Some(message) = revoke_rx.recv() => {
                let _ = dispatched.send_relation_revoke(&message).await;
            }
            _ = inbound_invocations.join_next(), if !inbound_invocations.is_empty() => {}
            _ = inbound_tcp.join_next(), if !inbound_tcp.is_empty() => {}
            event = dispatched.next_event() => {
                match event {
                    SessionEvent::Heartbeat { generation: event_generation, seq, .. } => {
                        let _ = events_tx
                            .send(DriverEvent::Heartbeat {
                                io_id,
                                generation: event_generation,
                                seq,
                            })
                            .await;
                    }
                    SessionEvent::BusinessStream {
                        generation: event_generation,
                        peer_node_id: _,
                        invoke: invoke_metadata,
                        stream,
                    } => {
                        if let Some(coordinator) = &invoke {
                            if event_generation == generation {
                                let coordinator = Arc::clone(coordinator);
                                let peer_id = peer_id.clone();
                                inbound_invocations.spawn(async move {
                                    coordinator
                                        .serve_inbound(
                                            peer_id,
                                            event_generation,
                                            invoke_metadata,
                                            *stream,
                                        )
                                        .await;
                                });
                            }
                        } else {
                            drop(stream);
                        }
                    }
                    SessionEvent::TcpStream {
                        generation: event_generation,
                        peer_node_id: event_peer,
                        open,
                        stream,
                    } => {
                        if let Some(coordinator) = &tcp {
                            if event_generation == generation {
                                let coordinator = Arc::clone(coordinator);
                                let negotiated = negotiated.clone();
                                inbound_tcp.spawn(async move {
                                    coordinator
                                        .serve_inbound(
                                            event_peer,
                                            event_generation,
                                            &negotiated,
                                            open,
                                            *stream,
                                        )
                                        .await;
                                });
                            } else {
                                drop(stream);
                            }
                        } else {
                            drop(stream);
                        }
                    }
                    SessionEvent::DirectorySyncStream {
                        generation: event_generation,
                        peer_node_id,
                        grant_id,
                        mut stream,
                    } => {
                        // Serve an authorized inbound full directory snapshot on
                        // the same stream; violating streams are closed only.
                        if let Some(coordinator) = &directory_sync {
                            if event_generation == generation {
                                if let Ok(update) = coordinator.serve_directory_sync(
                                    &peer_node_id,
                                    event_generation,
                                    &grant_id,
                                ) {
                                    let _ = write_node_message(
                                        &mut stream,
                                        &NodeMessage::DirectoryUpdate(update),
                                    )
                                    .await;
                                }
                            }
                        }
                        let _ = stream.shutdown().await;
                    }
                    SessionEvent::DirectoryUpdateStream {
                        generation: event_generation,
                        peer_node_id,
                        update,
                        mut stream,
                    } => {
                        if let Some(coordinator) = &directory_sync {
                            if event_generation == generation {
                                if let Some(grant_id) = update.grant_id.as_deref() {
                                    // Pushed snapshots use the push delivery
                                    // route so same-generation out-of-order
                                    // older pushes are ignored without raising
                                    // a rollback alarm.
                                    let _ = coordinator.apply_push(
                                        &peer_node_id,
                                        event_generation,
                                        grant_id,
                                        &update,
                                    );
                                }
                            }
                        }
                        let _ = stream.shutdown().await;
                    }
                    SessionEvent::HealthReportStream {
                        generation: event_generation,
                        peer_node_id,
                        report,
                        mut stream,
                    } => {
                        if event_generation == generation {
                            if let (Some(directory), Some(health_coordinator)) =
                                (&directory_sync, &health)
                            {
                                let outcome = health_coordinator.apply_report_at(
                                    &peer_node_id,
                                    event_generation,
                                    report.grant_id.as_deref(),
                                    &report,
                                    monotonic_now_ms(),
                                    wall_clock_ms(),
                                );
                                if matches!(outcome, Ok(ReportOutcome::FutureVersion { .. })) {
                                    // A future directory version triggers an
                                    // authorised full pull and never overwrites
                                    // health.
                                    if let Some(handle) = pull_handle.take() {
                                        handle.abort();
                                    }
                                    pull_handle = spawn_directory_pull(
                                        &dispatched,
                                        directory,
                                        &peer_node_id,
                                        event_generation,
                                        &events_tx,
                                    )
                                    .await;
                                }
                            }
                        }
                        let _ = stream.shutdown().await;
                    }
                    SessionEvent::RelationRevoke {
                        generation: event_generation,
                        peer_node_id,
                        revoke,
                    } => {
                        if event_generation == generation {
                            let _ = events_tx
                                .send(DriverEvent::RelationRevoke {
                                    generation: event_generation,
                                    sender: peer_node_id,
                                    revoke,
                                })
                                .await;
                        }
                    }
                    SessionEvent::Closed { .. } => {
                        if let Some(coordinator) = &directory_sync {
                            coordinator.on_session_closed(&peer_id, generation);
                        }
                        if let Some(coordinator) = &health {
                            coordinator.on_session_closed(&peer_id, generation);
                        }
                        if let Some(coordinator) = &invoke {
                            coordinator.on_session_closed(&peer_id, generation);
                        }
                        if let Some(coordinator) = &tcp {
                            coordinator.on_session_closed(&peer_id, generation);
                        }
                        inbound_invocations.abort_all();
                        while inbound_invocations.join_next().await.is_some() {}
                        inbound_tcp.abort_all();
                        while inbound_tcp.join_next().await.is_some() {}
                        if let Some(handle) = pull_handle.take() {
                            handle.abort();
                        }
                        let _ = events_tx
                            .send(DriverEvent::SessionClosed { io_id, generation })
                            .await;
                        return;
                    }
                }
            }
        }
    }
}

async fn wait_push(push_rx: &mut mpsc::Receiver<()>) {
    let _ = push_rx.recv().await;
}
