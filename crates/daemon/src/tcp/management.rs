//! Bounded management command channel for the TCP mapping worker.
//!
//! The management plane (synchronous administration threads) and the gateway
//! (asynchronous `/tcp/` redirect resolution) never touch the mapping SQLite
//! database directly. They send [`TcpMappingCommand`] values through a
//! bounded queue (capacity [`MAPPING_COMMAND_QUEUE_CAPACITY`]) owned by the
//! single mapping worker thread, which serialises every command with the
//! directory refresh loop. Enqueueing is non-blocking: a full or closed
//! queue reports [`TcpMappingCommandFailure::Unavailable`] instead of
//! growing an unbounded backlog.
//!
//! Query commands (`List`, `Lookup`) are read-only: they never trigger a
//! directory refresh, never create or modify listeners and never trigger an
//! allocation retry. Mutation commands (`SetPort`, `SetAuto`) run the
//! bind-before-transaction mapping operations and the worker's post-command
//! bounded retry; the committed mapping row is returned to the caller.

use std::sync::mpsc as std_mpsc;

use tokio::sync::mpsc;

use super::mapping::{MappingCommandError, TcpMapping};

/// Capacity of the bounded management command queue.
pub(crate) const MAPPING_COMMAND_QUEUE_CAPACITY: usize = 16;

/// Failure of one management command round trip.
#[derive(Debug)]
pub(crate) enum TcpMappingCommandFailure {
    /// The bounded command queue is full, the worker is shutting down, or
    /// the reply channel closed before the worker answered. No mapping
    /// state was changed.
    Unavailable,
    /// The mapping operation itself failed; the old row and listener are
    /// untouched.
    Operation(MappingCommandError),
}

impl std::fmt::Display for TcpMappingCommandFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable => formatter.write_str("tcp mapping management is unavailable"),
            Self::Operation(error) => {
                write!(formatter, "tcp mapping command failed: {error}")
            }
        }
    }
}

impl std::error::Error for TcpMappingCommandFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Operation(error) => Some(error),
            Self::Unavailable => None,
        }
    }
}

/// One management command sent to the mapping worker.
///
/// Every variant carries a reply channel. The worker answers exactly once
/// per command; when the worker stops or drops before answering, the reply
/// sender is dropped and the caller observes
/// [`TcpMappingCommandFailure::Unavailable`].
pub(crate) enum TcpMappingCommand {
    /// Read-only listing of every mapping row ordered by
    /// `(source_node_id, entry_id)`.
    List {
        /// Reply channel carrying the listing or its failure.
        reply: std_mpsc::Sender<Result<Vec<TcpMapping>, TcpMappingCommandFailure>>,
    },
    /// Read-only lookup of one mapping row.
    Lookup {
        /// Source node id of the target mapping.
        source_node_id: String,
        /// Entry id of the target mapping.
        entry_id: String,
        /// Reply channel carrying the row or its failure.
        reply: std_mpsc::Sender<Result<Option<TcpMapping>, TcpMappingCommandFailure>>,
    },
    /// Manual port assignment for one mapping.
    SetPort {
        /// Source node id of the target mapping.
        source_node_id: String,
        /// Entry id of the target mapping.
        entry_id: String,
        /// Requested loopback port; already range-validated by the caller.
        port: u16,
        /// Reply channel carrying the committed row or its failure.
        reply: std_mpsc::Sender<Result<TcpMapping, TcpMappingCommandFailure>>,
    },
    /// Restore automatic port allocation for one mapping.
    SetAuto {
        /// Source node id of the target mapping.
        source_node_id: String,
        /// Entry id of the target mapping.
        entry_id: String,
        /// Reply channel carrying the committed row or its failure.
        reply: std_mpsc::Sender<Result<TcpMapping, TcpMappingCommandFailure>>,
    },
}

/// Sender side of the bounded management command channel.
///
/// The handle is cheap to clone and `Send + Sync`; it is held by the
/// management server and the gateway redirect resolver. All methods enqueue
/// exactly one command: the blocking variants additionally wait for the
/// worker's reply on the calling thread, the async variants await it inside
/// the current runtime.
#[derive(Clone)]
pub(crate) struct TcpMappingHandle {
    commands: mpsc::Sender<TcpMappingCommand>,
}

impl TcpMappingHandle {
    /// Blocking full listing (management thread).
    pub(crate) fn list_blocking(&self) -> Result<Vec<TcpMapping>, TcpMappingCommandFailure> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.try_send(TcpMappingCommand::List { reply: reply_tx })?;
        reply_rx
            .recv()
            .map_err(|_| TcpMappingCommandFailure::Unavailable)?
    }

    /// Blocking lookup of one mapping row (management thread).
    pub(crate) fn lookup_blocking(
        &self,
        source_node_id: &str,
        entry_id: &str,
    ) -> Result<Option<TcpMapping>, TcpMappingCommandFailure> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.try_send(TcpMappingCommand::Lookup {
            source_node_id: source_node_id.to_owned(),
            entry_id: entry_id.to_owned(),
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| TcpMappingCommandFailure::Unavailable)?
    }

    /// Blocking manual port assignment (management thread).
    pub(crate) fn set_port_blocking(
        &self,
        source_node_id: &str,
        entry_id: &str,
        port: u16,
    ) -> Result<TcpMapping, TcpMappingCommandFailure> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.try_send(TcpMappingCommand::SetPort {
            source_node_id: source_node_id.to_owned(),
            entry_id: entry_id.to_owned(),
            port,
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| TcpMappingCommandFailure::Unavailable)?
    }

    /// Blocking restore-auto assignment (management thread).
    pub(crate) fn set_auto_blocking(
        &self,
        source_node_id: &str,
        entry_id: &str,
    ) -> Result<TcpMapping, TcpMappingCommandFailure> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.try_send(TcpMappingCommand::SetAuto {
            source_node_id: source_node_id.to_owned(),
            entry_id: entry_id.to_owned(),
            reply: reply_tx,
        })?;
        reply_rx
            .recv()
            .map_err(|_| TcpMappingCommandFailure::Unavailable)?
    }

    /// Asynchronous full listing (gateway redirect resolution).
    ///
    /// The frozen handle API covers the async variants of every command; the
    /// current production wiring only needs the async `lookup` (gateway
    /// resolution is read-only) and the blocking variants (synchronous
    /// administration), so the remaining async variants are exercised by the
    /// worker tests and kept for API completeness.
    #[allow(dead_code)]
    pub(crate) async fn list(&self) -> Result<Vec<TcpMapping>, TcpMappingCommandFailure> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.try_send(TcpMappingCommand::List { reply: reply_tx })?;
        await_reply(reply_rx).await
    }

    /// Asynchronous lookup of one mapping row (gateway redirect resolution).
    pub(crate) async fn lookup(
        &self,
        source_node_id: &str,
        entry_id: &str,
    ) -> Result<Option<TcpMapping>, TcpMappingCommandFailure> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.try_send(TcpMappingCommand::Lookup {
            source_node_id: source_node_id.to_owned(),
            entry_id: entry_id.to_owned(),
            reply: reply_tx,
        })?;
        await_reply(reply_rx).await
    }

    /// Asynchronous manual port assignment (gateway redirect resolution).
    ///
    /// Kept for the frozen async API surface; see `list` for the current
    /// wiring note.
    #[allow(dead_code)]
    pub(crate) async fn set_port(
        &self,
        source_node_id: &str,
        entry_id: &str,
        port: u16,
    ) -> Result<TcpMapping, TcpMappingCommandFailure> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.try_send(TcpMappingCommand::SetPort {
            source_node_id: source_node_id.to_owned(),
            entry_id: entry_id.to_owned(),
            port,
            reply: reply_tx,
        })?;
        await_reply(reply_rx).await
    }

    /// Asynchronous restore-auto assignment (gateway redirect resolution).
    ///
    /// Kept for the frozen async API surface; see `list` for the current
    /// wiring note.
    #[allow(dead_code)]
    pub(crate) async fn set_auto(
        &self,
        source_node_id: &str,
        entry_id: &str,
    ) -> Result<TcpMapping, TcpMappingCommandFailure> {
        let (reply_tx, reply_rx) = std_mpsc::channel();
        self.try_send(TcpMappingCommand::SetAuto {
            source_node_id: source_node_id.to_owned(),
            entry_id: entry_id.to_owned(),
            reply: reply_tx,
        })?;
        await_reply(reply_rx).await
    }

    /// Enqueues one command without waiting: a full or closed queue reports
    /// [`TcpMappingCommandFailure::Unavailable`] instead of blocking or
    /// growing an unbounded backlog.
    fn try_send(&self, command: TcpMappingCommand) -> Result<(), TcpMappingCommandFailure> {
        self.commands
            .try_send(command)
            .map_err(|_| TcpMappingCommandFailure::Unavailable)
    }
}

/// Creates the bounded management command channel. The returned
/// [`TcpMappingHandle`] is the sender side held by the management and
/// gateway sides; the receiver is owned by the mapping worker thread.
pub(crate) fn command_channel() -> (TcpMappingHandle, mpsc::Receiver<TcpMappingCommand>) {
    let (sender, receiver) = mpsc::channel(MAPPING_COMMAND_QUEUE_CAPACITY);
    (TcpMappingHandle { commands: sender }, receiver)
}

/// Awaits one worker reply without blocking the runtime thread: the reply
/// travels on a standard channel, so the wait runs on the blocking pool. A
/// dropped worker (receiver closed before the reply) reports
/// [`TcpMappingCommandFailure::Unavailable`].
async fn await_reply<T>(
    reply_rx: std_mpsc::Receiver<Result<T, TcpMappingCommandFailure>>,
) -> Result<T, TcpMappingCommandFailure>
where
    T: Send + 'static,
{
    tokio::task::spawn_blocking(move || reply_rx.recv())
        .await
        .map_err(|_| TcpMappingCommandFailure::Unavailable)?
        .map_err(|_| TcpMappingCommandFailure::Unavailable)?
}
