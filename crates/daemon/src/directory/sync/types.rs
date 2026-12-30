//! Directory sync errors, outcomes, observable status and internal state.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use crate::storage::scheduler::{Refusal, refusal, retry};
use nexcab_protocol::message::{DirectoryUpdate, MessageError};

use crate::storage::StorageError;

/// Diagnostics sink for directory synchronization events.
///
/// Receives single-line, secret-free records. The bounded startup
/// publication retry reports its first SQLite lock contention exactly once
/// through this sink; without a sink the retry stays silent.
pub type DirectorySyncLogSink = Arc<dyn Fn(&str) + Send + Sync>;

/// Error returned when a directory operation violates the sync contract.
#[derive(Debug)]
pub enum DirectorySyncError {
    /// SQLite statement failed.
    Sqlite(rusqlite::Error),
    /// Opening or migrating the database failed.
    Storage(StorageError),
    /// Snapshot message encoding or decoding failed.
    Codec(MessageError),
    /// The peer has no Ready session generation.
    NotReady {
        /// Peer node id.
        peer: String,
    },
    /// The supplied generation is not the current Ready generation.
    GenerationMismatch {
        /// Peer node id.
        peer: String,
        /// Generation currently fenced for the peer.
        expected: u64,
        /// Generation supplied by the caller.
        actual: u64,
    },
    /// The snapshot claims a source node other than the authenticated peer.
    SourceMismatch {
        /// Authenticated peer node id.
        peer: String,
        /// Source node id claimed by the snapshot.
        claimed: String,
    },
    /// No active directed grant authorises the operation for this peer/grant.
    Unauthorized {
        /// Peer node id.
        peer: String,
        /// Grant id attempted by the caller, if any.
        grant_id: Option<String>,
    },
    /// The snapshot version is outside `1..=i64::MAX`.
    InvalidVersion {
        /// Rejected version value.
        version: u64,
    },
    /// The response grant id does not match the grant that requested it.
    GrantMismatch {
        /// Grant id bound to the request.
        expected: String,
        /// Grant id carried by the response, if any.
        actual: Option<String>,
    },
    /// An equal version arrived with different canonical content.
    VersionConflict {
        /// Source node id.
        source: String,
        /// Conflicting version.
        version: u64,
    },
    /// The persistent owner version cannot be incremented further.
    VersionExhausted {
        /// Owner node id.
        source: String,
    },
    /// The owner has not published a directory snapshot yet.
    NoPublication {
        /// Owner node id.
        source: String,
    },
    /// The latest publication attempt failed and remote directory service is
    /// unavailable until a later publish succeeds.
    PublicationUnavailable {
        /// Owner node id.
        source: String,
    },
    /// A stored projection row does not match its encoded snapshot.
    ProjectionCorrupt {
        /// Source node id.
        source: String,
    },
}

impl fmt::Display for DirectorySyncError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(error) => write!(formatter, "directory sync SQLite error: {error}"),
            Self::Storage(error) => write!(formatter, "directory sync storage error: {error}"),
            Self::Codec(error) => write!(formatter, "directory sync codec error: {error}"),
            Self::NotReady { peer } => {
                write!(formatter, "peer {peer} has no Ready session generation")
            }
            Self::GenerationMismatch {
                peer,
                expected,
                actual,
            } => write!(
                formatter,
                "peer {peer} generation {actual} is not the current Ready generation {expected}"
            ),
            Self::SourceMismatch { peer, claimed } => write!(
                formatter,
                "snapshot source {claimed} does not match authenticated peer {peer}"
            ),
            Self::Unauthorized { peer, grant_id } => write!(
                formatter,
                "no active directed grant for peer {peer} and grant {grant_id:?}"
            ),
            Self::InvalidVersion { version } => {
                write!(formatter, "directory version {version} is out of range")
            }
            Self::GrantMismatch { expected, actual } => write!(
                formatter,
                "response grant {actual:?} does not match request grant {expected}"
            ),
            Self::VersionConflict { source, version } => write!(
                formatter,
                "source {source} version {version} arrived with different content"
            ),
            Self::VersionExhausted { source } => write!(
                formatter,
                "source {source} directory version cannot be incremented further"
            ),
            Self::NoPublication { source } => {
                write!(
                    formatter,
                    "source {source} has no published directory snapshot"
                )
            }
            Self::PublicationUnavailable { source } => write!(
                formatter,
                "remote directory publication for source {source} is unavailable after a failed publish"
            ),
            Self::ProjectionCorrupt { source } => {
                write!(formatter, "source {source} stored projection is corrupt")
            }
        }
    }
}

impl std::error::Error for DirectorySyncError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            Self::Storage(error) => Some(error),
            Self::Codec(error) => Some(error),
            _ => None,
        }
    }
}

impl DirectorySyncError {
    /// Returns true when this error is a SQLite lock-contention failure
    /// (`SQLITE_BUSY` or `SQLITE_LOCKED`) that a bounded retry may resolve by
    /// waiting. Every other error — codec failures, version exhaustion,
    /// trigger aborts and unrelated SQLite failures — must fail the caller
    /// immediately. Extended result codes are classified by their base code.
    pub fn is_sqlite_contention(&self) -> bool {
        matches!(self, Self::Sqlite(error) | Self::Storage(StorageError::Sqlite(error)) if retry::busy(error))
    }
}

impl retry::Failure for DirectorySyncError {
    fn contended(&self) -> bool {
        self.is_sqlite_contention()
    }

    fn refusal(&self) -> Option<Refusal> {
        match self {
            Self::Storage(error) => refusal(error),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for DirectorySyncError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<StorageError> for DirectorySyncError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<MessageError> for DirectorySyncError {
    fn from(error: MessageError) -> Self {
        Self::Codec(error)
    }
}

/// Result of applying one received snapshot to the per-source cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplyOutcome {
    /// A higher version replaced the watermark and projection.
    Applied {
        /// Source node id.
        source: String,
        /// New watermark version.
        version: u64,
    },
    /// An equal-version equal-content snapshot rebuilt a missing projection.
    Rebuilt {
        /// Source node id.
        source: String,
        /// Rebuilt version.
        version: u64,
    },
    /// An equal-version equal-content snapshot confirmed the synced state.
    Synced {
        /// Source node id.
        source: String,
        /// Confirmed version.
        version: u64,
    },
    /// A lower version was ignored without touching the watermark.
    Stale {
        /// Source node id.
        source: String,
        /// Local watermark version.
        local_version: u64,
        /// Lower received version.
        received_version: u64,
    },
    /// A full resync response carried an owner version below the durable
    /// watermark (owner data restore / rollback): routing is blocked and an
    /// operator must recover the owner version.
    OwnerRollback {
        /// Source node id.
        source: String,
        /// Persisted watermark version.
        local_version: u64,
        /// Lower version reported by the owner full snapshot.
        received_version: u64,
    },
}

/// Sanitized owner version rollback diagnostic kept per source node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackDiagnostic {
    /// Persisted watermark version that the owner full snapshot fell below.
    pub local_watermark_version: u64,
    /// Lower version reported by the owner full snapshot.
    pub received_version: u64,
}

/// Health of one owner publication call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublishOutcome {
    /// Content changed and a new higher version was persisted.
    Published {
        /// New version.
        version: u64,
        /// New canonical digest.
        digest: String,
    },
    /// Content was unchanged; the existing version was kept.
    Unchanged {
        /// Existing version.
        version: u64,
        /// Existing canonical digest.
        digest: String,
    },
}

/// Durable per-source watermark (highest version and canonical digest).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watermark {
    /// Highest accepted version.
    pub version: u64,
    /// Canonical digest of the accepted content.
    pub digest: String,
}

/// Observable sync state of one source node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncState {
    /// No peer Ready fencing or session closed; cached data is offline only.
    Offline,
    /// A current-generation snapshot confirmed the projection as synced.
    Synced,
    /// The owner full snapshot version fell below the durable watermark;
    /// routing stays blocked until the owner version is recovered.
    RollbackBlocked,
}

/// Snapshot of one source node's cache state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncStatus {
    /// Source node id.
    pub source_node_id: String,
    /// Whether the projection is currently synced for routing.
    pub state: SyncState,
    /// Durable watermark, retained across disconnects and revocations.
    pub watermark: Option<Watermark>,
    /// Visible projection version, absent for empty, revoked or missing snapshots.
    pub projection_version: Option<u64>,
    /// Ready generation currently fenced for this peer, if any.
    pub generation: Option<u64>,
    /// Present while routing is blocked by an owner version rollback.
    pub rollback: Option<RollbackDiagnostic>,
}

/// One owner publication snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedDirectory {
    /// Owner node id.
    pub node_id: String,
    /// Published version.
    pub version: u64,
    /// Canonical digest.
    pub digest: String,
    /// Snapshot with an empty grant id.
    pub snapshot: DirectoryUpdate,
}

/// Only a committed snapshot can confirm the current Ready generation.
/// Empty snapshots have no projection, so remember which grant and version
/// they confirm until a new admission, revocation, rollback or disconnect.
pub(super) struct ConfirmedSnapshot {
    pub(super) grant_id: String,
    pub(super) version: u64,
    pub(super) empty: bool,
}

#[derive(Default)]
pub(super) struct SyncEntry {
    // Only session transitions and the final phase of a projection write
    // acquire this gate. Readers may observe the last committed state.
    pub(super) gate: Arc<Mutex<()>>,
    pub(super) generation: Option<u64>,
    pub(super) confirmation: Option<ConfirmedSnapshot>,
    pub(super) rollback: Option<RollbackDiagnostic>,
    /// Durable watermark version observed when the current Ready generation
    /// started. Used to distinguish a real owner version rollback (full
    /// response below the pre-session watermark) from an old pull response
    /// overtaken by a concurrent higher-version push in the same generation.
    pub(super) ready_watermark: Option<u64>,
}

pub(super) struct CoordinatorState {
    // The map lock is only for lookup, never for a peer's SQL or commit.
    pub(super) sync: BTreeMap<String, SyncEntry>,
    /// Only this version may be served in the current process.
    pub(super) publication_version: Option<u64>,
    /// Last sanitized publication failure cause, cleared on success.
    pub(super) publication_failure: Option<String>,
}

/// Callback invoked after a new owner publication version is persisted.
pub type PublicationListener = Arc<dyn Fn(&PublishedDirectory) + Send + Sync>;
