//! Ready session event pump, heartbeat filtering and business stream classification.

use std::fmt;
use std::time::Duration;

use nexcab_protocol::node_message::{
    DirectorySync, DirectoryUpdate, HealthReport, NodeMessage, RelationRevoke, ServiceInvoke,
    SessionHeartbeat, TcpOpen, decode_message,
};
use nexcab_protocol::version::{tcp_channel_enabled, websocket_enabled};
use nexcab_transport::{TransportSession, TransportStream};
use tokio::io::{AsyncWriteExt, WriteHalf};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

use super::io::{read_node_frame_async, write_node_message};
use super::types::{CloseReason, ReadySession, SessionError, SessionEvent};

enum ControlItem {
    Frame(Vec<u8>),
    Eof,
    Error(String),
}

enum ClassifiedStream {
    Invoke {
        invoke: ServiceInvoke,
        stream: TransportStream,
    },
    DirectorySync {
        grant_id: String,
        stream: TransportStream,
    },
    DirectoryUpdate {
        update: DirectoryUpdate,
        stream: TransportStream,
    },
    HealthReport {
        report: HealthReport,
        stream: TransportStream,
    },
    TcpOpen {
        open: TcpOpen,
        stream: TransportStream,
    },
}

/// One Ready session managed by the dispatcher.
pub struct DispatchedSession {
    ready: ReadySession,
    control_write: WriteHalf<TransportStream>,
    control_task: Option<JoinHandle<()>>,
    control_rx: mpsc::Receiver<ControlItem>,
    transport: TransportSession,
    classifiers: JoinSet<Result<ClassifiedStream, ()>>,
    classify_timeout: Duration,
    /// Whether negotiated protocol minor >= 1.2 and `tcp` capability == 3.
    tcp_enabled: bool,
    /// Whether the session negotiated `websocket:1` on protocol 1.x (minor
    /// >= 1): only such sessions may carry WebSocket-form `service.invoke`.
    ws_enabled: bool,
    last_heartbeat_seq: u64,
    closed: Option<CloseReason>,
}

impl fmt::Debug for DispatchedSession {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DispatchedSession")
            .field("ready", &self.ready)
            .field("tcp_enabled", &self.tcp_enabled)
            .field("ws_enabled", &self.ws_enabled)
            .field("last_heartbeat_seq", &self.last_heartbeat_seq)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl Drop for DispatchedSession {
    fn drop(&mut self) {
        if let Some(task) = self.control_task.take() {
            task.abort();
        }
        self.classifiers.abort_all();
    }
}

impl DispatchedSession {
    pub(super) fn new(
        transport: TransportSession,
        control: TransportStream,
        ready: ReadySession,
        classify_timeout: Duration,
    ) -> Self {
        let (mut reader, writer) = tokio::io::split(control);
        let (tx, rx) = mpsc::channel(8);
        let control_task = tokio::spawn(async move {
            loop {
                match read_node_frame_async(&mut reader).await {
                    Ok(Some(payload)) => {
                        if tx.send(ControlItem::Frame(payload)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => {
                        let _ = tx.send(ControlItem::Eof).await;
                        break;
                    }
                    Err(error) => {
                        let _ = tx.send(ControlItem::Error(error.to_string())).await;
                        break;
                    }
                }
            }
        });
        let tcp_enabled =
            tcp_channel_enabled(ready.negotiated.protocol, &ready.negotiated.capabilities);
        let ws_enabled =
            websocket_enabled(ready.negotiated.protocol, &ready.negotiated.capabilities);
        Self {
            ready,
            control_write: writer,
            control_task: Some(control_task),
            control_rx: rx,
            transport,
            classifiers: JoinSet::new(),
            classify_timeout,
            tcp_enabled,
            ws_enabled,
            last_heartbeat_seq: 0,
            closed: None,
        }
    }

    /// Returns the Ready session context (peer, generation, negotiated).
    pub fn ready(&self) -> &ReadySession {
        &self.ready
    }

    /// Sends one `session.heartbeat` frame on the control stream.
    ///
    /// The caller owns sequence progression and timing; periodic sending and
    /// TTL expiry belong to CAB-011.
    pub async fn send_heartbeat(&mut self, seq: u64) -> Result<(), SessionError> {
        let message = NodeMessage::SessionHeartbeat(SessionHeartbeat { seq });
        write_node_message(&mut self.control_write, &message).await
    }

    /// Sends one protocol 1.1 `relation.revoke` notification on the control
    /// stream.
    pub async fn send_relation_revoke(
        &mut self,
        revoke: &RelationRevoke,
    ) -> Result<(), SessionError> {
        let message = NodeMessage::RelationRevoke(revoke.clone());
        write_node_message(&mut self.control_write, &message).await
    }

    /// Opens an empty business stream on this session without writing a frame.
    ///
    /// Protocol 1.2 TCP forwarding writes its own `tcp.open` frame inside a
    /// bounded establishment deadline; callers must bound this call.
    pub async fn open_stream(&self) -> Result<TransportStream, SessionError> {
        if self.closed.is_some() {
            return Err(SessionError::StreamClosed);
        }
        self.transport
            .open_stream()
            .await
            .map_err(SessionError::Transport)
    }

    /// Opens a business stream and writes its initial `service.invoke` frame.
    pub async fn open_business_stream(
        &self,
        invoke: &ServiceInvoke,
    ) -> Result<TransportStream, SessionError> {
        if self.closed.is_some() {
            return Err(SessionError::StreamClosed);
        }
        let mut stream = self
            .transport
            .open_stream()
            .await
            .map_err(SessionError::Transport)?;
        write_node_message(&mut stream, &NodeMessage::ServiceInvoke(invoke.clone())).await?;
        Ok(stream)
    }

    /// Opens a business stream and writes one `directory.update` push frame.
    pub async fn open_directory_update_stream(
        &self,
        update: &DirectoryUpdate,
    ) -> Result<TransportStream, SessionError> {
        if self.closed.is_some() {
            return Err(SessionError::StreamClosed);
        }
        let mut stream = self
            .transport
            .open_stream()
            .await
            .map_err(SessionError::Transport)?;
        write_node_message(&mut stream, &NodeMessage::DirectoryUpdate(update.clone())).await?;
        Ok(stream)
    }

    /// Opens a business stream and writes its initial `directory.sync` frame.
    ///
    /// The frame carries the grant id binding the full directory request to
    /// one directed authorization edge.
    pub async fn open_directory_sync_stream(
        &self,
        grant_id: &str,
    ) -> Result<TransportStream, SessionError> {
        if self.closed.is_some() {
            return Err(SessionError::StreamClosed);
        }
        let mut stream = self
            .transport
            .open_stream()
            .await
            .map_err(SessionError::Transport)?;
        write_node_message(
            &mut stream,
            &NodeMessage::DirectorySync(DirectorySync {
                grant_id: Some(grant_id.to_owned()),
            }),
        )
        .await?;
        Ok(stream)
    }

    /// Opens a business stream and writes one `health.report` frame.
    pub async fn open_health_report_stream(
        &self,
        report: &HealthReport,
    ) -> Result<TransportStream, SessionError> {
        if self.closed.is_some() {
            return Err(SessionError::StreamClosed);
        }
        let mut stream = self
            .transport
            .open_stream()
            .await
            .map_err(SessionError::Transport)?;
        write_node_message(&mut stream, &NodeMessage::HealthReport(report.clone())).await?;
        Ok(stream)
    }

    /// Waits for the next control or business event of this session.
    ///
    /// Duplicate or out-of-order heartbeats (sequence not greater than the
    /// largest accepted sequence of this generation) are dropped without an
    /// event. After the session closes, [`SessionEvent::Closed`] is returned
    /// for every subsequent call with the bound reason.
    pub async fn next_event(&mut self) -> SessionEvent {
        if let Some(reason) = self.closed.clone() {
            return self.closed_event(reason);
        }
        loop {
            enum Step {
                Control(Option<ControlItem>),
                Incoming(Option<TransportStream>),
                Classified(Option<Result<Result<ClassifiedStream, ()>, tokio::task::JoinError>>),
            }
            let step = {
                let classifiers_armed = !self.classifiers.is_empty();
                tokio::select! {
                    item = self.control_rx.recv() => Step::Control(item),
                    joined = self.classifiers.join_next(), if classifiers_armed => Step::Classified(joined),
                    incoming = self.transport.accept_stream() => Step::Incoming(incoming),
                }
            };
            match step {
                Step::Control(Some(ControlItem::Frame(payload))) => {
                    match decode_message(&payload) {
                        Ok(NodeMessage::SessionHeartbeat(heartbeat)) => {
                            if heartbeat.seq > self.last_heartbeat_seq {
                                self.last_heartbeat_seq = heartbeat.seq;
                                return SessionEvent::Heartbeat {
                                    generation: self.ready.generation,
                                    peer_node_id: self.ready.peer.node_id().to_owned(),
                                    seq: heartbeat.seq,
                                };
                            }
                        }
                        Ok(NodeMessage::RelationRevoke(revoke)) => {
                            let authenticated = self.ready.peer.node_id().to_owned();
                            if revoke.node_id != authenticated {
                                let reason = CloseReason::ProtocolError(format!(
                                    "relation.revoke sender {} does not match authenticated peer {}",
                                    revoke.node_id, authenticated
                                ));
                                return self.finish_closed(reason).await;
                            }
                            return SessionEvent::RelationRevoke {
                                generation: self.ready.generation,
                                peer_node_id: authenticated,
                                revoke,
                            };
                        }
                        Ok(other) => {
                            let reason = CloseReason::ProtocolError(format!(
                                "unexpected control message {}",
                                other.kind()
                            ));
                            return self.finish_closed(reason).await;
                        }
                        Err(error) => {
                            let reason = CloseReason::ProtocolError(format!(
                                "invalid control message: {error}"
                            ));
                            return self.finish_closed(reason).await;
                        }
                    }
                }
                Step::Control(Some(ControlItem::Eof)) | Step::Control(None) => {
                    return self.finish_closed(CloseReason::PeerClosed).await;
                }
                Step::Control(Some(ControlItem::Error(summary))) => {
                    return self.finish_closed(CloseReason::ControlFrame(summary)).await;
                }
                Step::Incoming(Some(stream)) => {
                    let timeout = self.classify_timeout;
                    let tcp_enabled = self.tcp_enabled;
                    let ws_enabled = self.ws_enabled;
                    self.classifiers.spawn(async move {
                        classify_business_stream(stream, timeout, tcp_enabled, ws_enabled).await
                    });
                }
                Step::Incoming(None) => {
                    return self.finish_closed(CloseReason::PeerClosed).await;
                }
                Step::Classified(Some(Ok(Ok(channel)))) => match channel {
                    ClassifiedStream::Invoke { invoke, stream } => {
                        return SessionEvent::BusinessStream {
                            generation: self.ready.generation,
                            peer_node_id: self.ready.peer.node_id().to_owned(),
                            invoke,
                            stream: Box::new(stream),
                        };
                    }
                    ClassifiedStream::DirectorySync { grant_id, stream } => {
                        return SessionEvent::DirectorySyncStream {
                            generation: self.ready.generation,
                            peer_node_id: self.ready.peer.node_id().to_owned(),
                            grant_id,
                            stream: Box::new(stream),
                        };
                    }
                    ClassifiedStream::DirectoryUpdate { update, stream } => {
                        return SessionEvent::DirectoryUpdateStream {
                            generation: self.ready.generation,
                            peer_node_id: self.ready.peer.node_id().to_owned(),
                            update,
                            stream: Box::new(stream),
                        };
                    }
                    ClassifiedStream::HealthReport { report, stream } => {
                        return SessionEvent::HealthReportStream {
                            generation: self.ready.generation,
                            peer_node_id: self.ready.peer.node_id().to_owned(),
                            report,
                            stream: Box::new(stream),
                        };
                    }
                    ClassifiedStream::TcpOpen { open, stream } => {
                        return SessionEvent::TcpStream {
                            generation: self.ready.generation,
                            peer_node_id: self.ready.peer.node_id().to_owned(),
                            open,
                            stream: Box::new(stream),
                        };
                    }
                },
                Step::Classified(Some(Ok(Err(())))) => {
                    // A violating business stream was closed; the session and
                    // other streams continue.
                }
                Step::Classified(Some(Err(_))) | Step::Classified(None) => {}
            }
        }
    }

    /// Closes the session, cancels and joins every task before returning.
    pub async fn close(mut self) -> Result<(), SessionError> {
        self.abort_tasks().await;
        self.closed = Some(CloseReason::LocalClosed);
        self.transport
            .disconnect()
            .await
            .map_err(SessionError::Transport)
    }

    async fn finish_closed(&mut self, reason: CloseReason) -> SessionEvent {
        self.closed = Some(reason.clone());
        self.abort_tasks().await;
        let _ = self.transport.disconnect().await;
        self.closed_event(reason)
    }

    fn closed_event(&self, reason: CloseReason) -> SessionEvent {
        SessionEvent::Closed {
            generation: self.ready.generation,
            peer_node_id: self.ready.peer.node_id().to_owned(),
            reason,
        }
    }

    async fn abort_tasks(&mut self) {
        if let Some(task) = self.control_task.take() {
            task.abort();
            let _ = task.await;
        }
        self.classifiers.abort_all();
        while self.classifiers.join_next().await.is_some() {}
    }
}

async fn classify_business_stream(
    mut stream: TransportStream,
    timeout: Duration,
    tcp_enabled: bool,
    ws_enabled: bool,
) -> Result<ClassifiedStream, ()> {
    let payload = match tokio::time::timeout(timeout, read_node_frame_async(&mut stream)).await {
        Ok(Ok(Some(payload))) => payload,
        _ => {
            let _ = stream.shutdown().await;
            return Err(());
        }
    };
    match decode_message(&payload) {
        // P5 WebSocket contract: a WebSocket-form `service.invoke` (`ws:`
        // path prefix + explicit upgrade intent) is accepted only on a
        // session that negotiated `websocket:1`. On any other session the
        // business stream is shut down without a reply frame (no
        // `service.accept`/`service.reject`), matching the `tcp.open` gate;
        // the session and its other streams continue. The owner admission
        // re-verifies the form and the session generation independently.
        Ok(NodeMessage::ServiceInvoke(invoke)) if invoke.is_websocket_form() => {
            if ws_enabled {
                Ok(ClassifiedStream::Invoke { invoke, stream })
            } else {
                let _ = stream.shutdown().await;
                Err(())
            }
        }
        Ok(NodeMessage::ServiceInvoke(invoke)) => Ok(ClassifiedStream::Invoke { invoke, stream }),
        // P2 Ready sessions require the 1.1 grant binding on directory sync
        // requests; a missing grant closes the violating stream.
        Ok(NodeMessage::DirectorySync(DirectorySync {
            grant_id: Some(grant_id),
        })) if is_valid_grant_id(&grant_id) => {
            Ok(ClassifiedStream::DirectorySync { grant_id, stream })
        }
        // Pushed owner snapshots must carry the bound 1.1 grant id.
        Ok(NodeMessage::DirectoryUpdate(update))
            if update.grant_id.as_deref().is_some_and(is_valid_grant_id) =>
        {
            Ok(ClassifiedStream::DirectoryUpdate { update, stream })
        }
        // Protocol 1.1 health reports must carry both the strictly increasing
        // report sequence and the grant binding on Ready sessions.
        Ok(NodeMessage::HealthReport(report))
            if report.report_seq.is_some()
                && report.grant_id.as_deref().is_some_and(is_valid_grant_id) =>
        {
            Ok(ClassifiedStream::HealthReport { report, stream })
        }
        // Protocol 1.2 `tcp.open` is accepted only when the session negotiated
        // minor >= 1.2 and `tcp` capability exactly 3. Any `tcp.*` message on
        // an incompatible session closes the channel without any reply frame
        // (no `tcp.reject`); `tcp.accept`/`tcp.reject` from a peer on a
        // business stream are protocol errors and also close the channel.
        Ok(NodeMessage::TcpOpen(open)) if tcp_enabled => {
            Ok(ClassifiedStream::TcpOpen { open, stream })
        }
        _ => {
            let _ = stream.shutdown().await;
            Err(())
        }
    }
}

fn is_valid_grant_id(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
