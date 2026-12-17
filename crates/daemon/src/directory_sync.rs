//! CAB-012 source-isolated remote service directory synchronisation.
//!
//! Two cooperating halves share one SQLite database and one per-peer
//! coordinator lock:
//!
//! - The owner half publishes only the local node's `shared` services. It
//!   assigns a persistent monotonic version (`1..=i64::MAX`), persists the
//!   encoded snapshot before it can be served, and never increments the
//!   version when the visible content is unchanged (health changes are not part
//!   of the publication input).
//! - The consumer half caches snapshots per source node. A durable watermark
//!   (highest version + canonical content digest) is kept independently from
//!   the visible projection so revocation hides the projection while keeping
//!   the watermark. Writes are only accepted through `apply_snapshot`, which
//!   checks the Ready session generation, the authenticated source node id and
//!   the active outbound grant inside the same SQLite transaction as the
//!   watermark comparison, so old-generation or revoked-grant responses can
//!   never touch disk.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use nexcab_core::{EndpointType as CoreEndpointType, RouteSnapshot, Visibility};
use nexcab_protocol::node_message::{
    DirectoryEntry, DirectoryUpdate, EndpointType, MessageError, NodeMessage, ServiceStatus,
    ServiceSummary, decode_message, encode_message,
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::storage::{StorageError, open_database};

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

/// Delivery route of one received directory snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    /// Full snapshot returned in response to our `directory.sync` request.
    Response,
    /// Owner-initiated full snapshot push on the current session.
    Push,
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
    /// Visible projection version, absent when revoked or never synced.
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

struct PeerFence {
    generation: u64,
}

#[derive(Default)]
struct SyncEntry {
    synced: bool,
    rollback: Option<RollbackDiagnostic>,
    /// Durable watermark version observed when the current Ready generation
    /// started. Used to distinguish a real owner version rollback (full
    /// response below the pre-session watermark) from an old pull response
    /// overtaken by a concurrent higher-version push in the same generation.
    ready_watermark: Option<u64>,
}

struct CoordinatorState {
    connection: Connection,
    peers: BTreeMap<String, PeerFence>,
    sync: BTreeMap<String, SyncEntry>,
    /// False after a failed publish until a later publish attempt succeeds.
    publication_available: bool,
    /// Last sanitized publication failure cause, cleared on success.
    publication_failure: Option<String>,
}

/// Callback invoked after a new owner publication version is persisted.
pub type PublicationListener = Arc<dyn Fn(&PublishedDirectory) + Send + Sync>;

/// Owner publishing and consumer cache coordinator for remote directories.
pub struct DirectorySyncCoordinator {
    local_node_id: String,
    state: Mutex<CoordinatorState>,
    listeners: Mutex<Vec<PublicationListener>>,
}

impl fmt::Debug for DirectorySyncCoordinator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DirectorySyncCoordinator")
            .field("local_node_id", &self.local_node_id)
            .finish_non_exhaustive()
    }
}

impl DirectorySyncCoordinator {
    /// Opens the database and prepares the coordinator for `local_node_id`.
    pub fn open(path: &Path, local_node_id: impl Into<String>) -> Result<Self, DirectorySyncError> {
        let (connection, _) = open_database(path)?;
        Ok(Self {
            local_node_id: local_node_id.into(),
            state: Mutex::new(CoordinatorState {
                connection,
                peers: BTreeMap::new(),
                sync: BTreeMap::new(),
                // Remote directory serving stays unavailable until the first
                // publication of this coordinator process succeeds.
                publication_available: false,
                publication_failure: None,
            }),
            listeners: Mutex::new(Vec::new()),
        })
    }

    /// Registers a listener called after every persisted publication change.
    ///
    /// Listeners run without the coordinator state lock held so they may call
    /// back into read-only coordinator methods.
    pub fn subscribe(&self, listener: PublicationListener) {
        self.listeners
            .lock()
            .expect("directory sync listeners")
            .push(listener);
    }

    /// Releases the SQLite file handle held by this coordinator.
    ///
    /// The connection is replaced by an empty in-memory database so later
    /// calls fail closed instead of touching the released file. This is needed
    /// on Windows where an open handle blocks database removal.
    pub fn close(&self) -> Result<(), DirectorySyncError> {
        let mut state = self.state.lock().expect("directory sync state");
        state.peers.clear();
        state.sync.clear();
        let placeholder = Connection::open_in_memory()?;
        let old = std::mem::replace(&mut state.connection, placeholder);
        old.close()
            .map_err(|(_, error)| DirectorySyncError::Sqlite(error))
    }

    /// Returns the local node id.
    pub fn local_node_id(&self) -> &str {
        &self.local_node_id
    }

    /// Deterministic local display name used for directory snapshots.
    pub fn node_display_name(&self) -> String {
        let prefix = &self.local_node_id[..self.local_node_id.len().min(8)];
        format!("node-{prefix}")
    }

    /// Republishes the local shared directory from a route snapshot using the
    /// local display name.
    ///
    /// Runtime republish semantics: unchanged content keeps the persisted
    /// version. After an earlier publication failure the next attempt always
    /// persists a fresh version instead of returning `Unchanged`, so recovery
    /// requires a successful write.
    pub fn republish(
        &self,
        snapshot: &RouteSnapshot,
    ) -> Result<(PublishOutcome, PublishedDirectory), DirectorySyncError> {
        let node_name = self.node_display_name();
        self.publish_shared(&node_name, snapshot)
    }

    /// Rebuilds the local shared directory at daemon startup.
    ///
    /// The contract requires a strictly higher persisted version than the
    /// previous run even when the TOML content is unchanged, closing the window
    /// where a committed file was never published. Fails explicitly on version
    /// exhaustion or storage errors without regressing the persisted version;
    /// remote directory service stays unavailable until a publish succeeds.
    pub fn publish_at_startup(
        &self,
        node_name: &str,
        snapshot: &RouteSnapshot,
    ) -> Result<(PublishOutcome, PublishedDirectory), DirectorySyncError> {
        self.publish_mode(node_name, snapshot, true)
    }

    /// Startup rebuild using the local display name.
    pub fn republish_at_startup(
        &self,
        snapshot: &RouteSnapshot,
    ) -> Result<(PublishOutcome, PublishedDirectory), DirectorySyncError> {
        let node_name = self.node_display_name();
        self.publish_at_startup(&node_name, snapshot)
    }

    /// Returns whether remote directory serving/pushing is currently possible.
    pub fn publication_available(&self) -> bool {
        self.state
            .lock()
            .expect("directory sync state")
            .publication_available
    }

    /// Returns the sanitized last publication failure cause, if unavailable.
    pub fn publication_failure(&self) -> Option<String> {
        self.state
            .lock()
            .expect("directory sync state")
            .publication_failure
            .clone()
    }

    /// Returns the active outbound grant id for `peer`, if any.
    pub fn active_outbound_grant(&self, peer: &str) -> Result<Option<String>, DirectorySyncError> {
        self.active_grant(peer, "outbound")
    }

    /// Returns the active inbound grant id for `peer`, if any.
    pub fn active_inbound_grant(&self, peer: &str) -> Result<Option<String>, DirectorySyncError> {
        self.active_grant(peer, "inbound")
    }

    /// Returns the active inbound `(grant_id, epoch)` for `peer`, if any.
    ///
    /// Owner admission uses this to re-verify that the presented grant still
    /// matches the current active inbound edge and its persistent epoch.
    pub fn active_inbound_relation(
        &self,
        peer: &str,
    ) -> Result<Option<(String, u64)>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let row: Option<(String, i64)> = state
            .connection
            .query_row(
                "SELECT grant_id, epoch FROM relations \
                 WHERE peer = ?1 AND direction = 'inbound' AND state = 'active'",
                params![peer],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(grant, epoch)| (grant, epoch.max(0) as u64)))
    }

    /// Resolves a node display name to a unique source node id among known
    /// remote directory projections.
    pub fn resolve_display_name(&self, name: &str) -> Result<Option<String>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let mut statement = state.connection.prepare(
            "SELECT source_node_id FROM remote_directory_projections WHERE node_name = ?1",
        )?;
        let rows = statement.query_map(params![name], |row| row.get::<_, String>(0))?;
        let mut matches = Vec::new();
        for row in rows {
            matches.push(row?);
        }
        if matches.len() == 1 {
            Ok(matches.pop())
        } else {
            Ok(None)
        }
    }

    fn active_grant(
        &self,
        peer: &str,
        direction: &str,
    ) -> Result<Option<String>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let grant: Option<String> = state
            .connection
            .query_row(
                "SELECT grant_id FROM relations \
                 WHERE peer = ?1 AND direction = ?2 AND state = 'active'",
                params![peer, direction],
                |row| row.get(0),
            )
            .optional()?;
        Ok(grant)
    }

    /// Records that a peer session became Ready at `generation`.
    ///
    /// A new generation replaces any previous fence; cached data for that
    /// source is offline until a current-generation full snapshot confirms it.
    pub fn on_session_ready(&self, peer: &str, generation: u64) {
        let mut state = self.state.lock().expect("directory sync state");
        state
            .peers
            .insert(peer.to_owned(), PeerFence { generation });
        let watermark: Option<i64> = state
            .connection
            .query_row(
                "SELECT version FROM remote_directory_watermarks WHERE source_node_id = ?1",
                params![peer],
                |row| row.get(0),
            )
            .optional()
            .ok()
            .flatten();
        let ready_watermark = watermark
            .and_then(|version| u64::try_from(version).ok())
            .unwrap_or(0);
        let entry = state.sync.entry(peer.to_owned()).or_default();
        entry.synced = false;
        entry.ready_watermark = Some(ready_watermark);
    }

    /// Records that the accepted generation closed; older generations are
    /// ignored. The watermark and projection are kept for offline display only.
    pub fn on_session_closed(&self, peer: &str, generation: u64) {
        let mut state = self.state.lock().expect("directory sync state");
        let matches = state
            .peers
            .get(peer)
            .is_some_and(|fence| fence.generation == generation);
        if matches {
            state.peers.remove(peer);
            let entry = state.sync.entry(peer.to_owned()).or_default();
            entry.synced = false;
            entry.ready_watermark = None;
        }
    }

    /// Handles revocation of the local `outbound` edge to `peer`.
    ///
    /// The visible projection is removed atomically while the watermark and
    /// digest are retained; a later re-authorization may rebuild the
    /// projection only with a new grant on the current generation.
    pub fn revoke_outbound(&self, peer: &str) -> Result<bool, DirectorySyncError> {
        let mut state = self.state.lock().expect("directory sync state");
        let tx = state
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let deleted = tx.execute(
            "DELETE FROM remote_directory_projections WHERE source_node_id = ?1",
            params![peer],
        )?;
        tx.commit()?;
        state.sync.entry(peer.to_owned()).or_default().synced = false;
        Ok(deleted > 0)
    }

    /// Publishes the local node's shared directory from a route snapshot.
    ///
    /// Only enabled `shared` groups and entries are included; local/private
    /// services and upstream addresses never enter the publication. For the
    /// running node the version increments only when the canonical content
    /// (node name and sorted service entries) changes; unchanged content keeps
    /// the persisted version. The startup rebuild uses
    /// [`DirectorySyncCoordinator::publish_at_startup`] which always allocates
    /// a higher version. A failed publication attempt marks remote directory
    /// service unavailable until a later attempt persists successfully.
    pub fn publish_shared(
        &self,
        node_name: &str,
        snapshot: &RouteSnapshot,
    ) -> Result<(PublishOutcome, PublishedDirectory), DirectorySyncError> {
        self.publish_mode(node_name, snapshot, false)
    }

    fn publish_mode(
        &self,
        node_name: &str,
        snapshot: &RouteSnapshot,
        startup: bool,
    ) -> Result<(PublishOutcome, PublishedDirectory), DirectorySyncError> {
        let mut state = self.state.lock().expect("directory sync state");
        let result = self.publish_locked(&mut state, node_name, snapshot, startup);
        match result {
            Ok((outcome, published, notify)) => {
                state.publication_available = true;
                state.publication_failure = None;
                drop(state);
                if notify {
                    let listeners = self
                        .listeners
                        .lock()
                        .expect("directory sync listeners")
                        .clone();
                    for listener in listeners {
                        listener(&published);
                    }
                }
                Ok((outcome, published))
            }
            Err(error) => {
                state.publication_available = false;
                state.publication_failure = Some(error.to_string());
                Err(error)
            }
        }
    }

    fn publish_locked(
        &self,
        state: &mut CoordinatorState,
        node_name: &str,
        snapshot: &RouteSnapshot,
        startup: bool,
    ) -> Result<(PublishOutcome, PublishedDirectory, bool), DirectorySyncError> {
        let entries = shared_entries(snapshot);
        let candidate = DirectoryUpdate {
            node_id: self.local_node_id.clone(),
            node_name: node_name.to_owned(),
            version: 1,
            entries,
            grant_id: None,
        };
        let normalized = normalize_update(&candidate);
        let digest = content_digest(&normalized);
        // Startup rebuild and recovery after a failed publish must persist a
        // fresh higher version instead of taking the unchanged shortcut.
        let force_new = startup || !state.publication_available;
        let tx = state
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing: Option<(i64, String)> = tx
            .query_row(
                "SELECT version, digest FROM local_directory_publications WHERE node_id = ?1",
                params![self.local_node_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((stored_version, stored_digest)) = &existing {
            if !force_new && stored_digest == &digest {
                let version = u64::try_from(*stored_version).map_err(|_| {
                    DirectorySyncError::InvalidVersion {
                        version: *stored_version as u64,
                    }
                })?;
                tx.commit()?;
                let mut snapshot = normalized.clone();
                snapshot.version = version;
                return Ok((
                    PublishOutcome::Unchanged {
                        version,
                        digest: digest.clone(),
                    },
                    PublishedDirectory {
                        node_id: self.local_node_id.clone(),
                        version,
                        digest,
                        snapshot,
                    },
                    false,
                ));
            }
        }
        let version = match existing {
            Some((stored_version, _)) => {
                if stored_version == i64::MAX {
                    return Err(DirectorySyncError::VersionExhausted {
                        source: self.local_node_id.clone(),
                    });
                }
                let next = stored_version + 1;
                u64::try_from(next).map_err(|_| DirectorySyncError::InvalidVersion {
                    version: next as u64,
                })?
            }
            None => 1,
        };
        let mut published = normalized.clone();
        published.version = version;
        let encoded = encode_message(&NodeMessage::DirectoryUpdate(published.clone()))?;
        tx.execute(
            "INSERT INTO local_directory_publications (node_id, version, digest, snapshot) \
             VALUES (?1, ?2, ?3, ?4) \
             ON CONFLICT(node_id) DO UPDATE SET \
                 version = excluded.version, \
                 digest = excluded.digest, \
                 snapshot = excluded.snapshot",
            params![self.local_node_id, version as i64, digest, encoded],
        )?;
        tx.commit()?;
        let published = PublishedDirectory {
            node_id: self.local_node_id.clone(),
            version,
            digest: digest.clone(),
            snapshot: published,
        };
        Ok((
            PublishOutcome::Published { version, digest },
            published,
            true,
        ))
    }

    /// Loads the current local publication snapshot, if any.
    pub fn local_publication(&self) -> Result<Option<PublishedDirectory>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let row: Option<(i64, String, Vec<u8>)> = state
            .connection
            .query_row(
                "SELECT version, digest, snapshot FROM local_directory_publications WHERE node_id = ?1",
                params![self.local_node_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        row.map(|(version, digest, snapshot)| {
            decode_publication(&self.local_node_id, version, digest, snapshot)
        })
        .transpose()
    }

    /// Serves one `directory.update` response for an authorized
    /// `directory.sync` request.
    ///
    /// The local side must have an active `inbound` grant for the authenticated
    /// peer matching `grant_id`, and `generation` must be the current Ready
    /// generation. Only the local node's own publication is ever returned.
    pub fn serve_directory_sync(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
    ) -> Result<DirectoryUpdate, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        ensure_generation(&state, peer, generation)?;
        let authorized: Option<i64> = state
            .connection
            .query_row(
                "SELECT 1 FROM relations \
                 WHERE peer = ?1 AND direction = 'inbound' AND state = 'active' AND grant_id = ?2",
                params![peer, grant_id],
                |row| row.get(0),
            )
            .optional()?;
        if authorized.is_none() {
            return Err(DirectorySyncError::Unauthorized {
                peer: peer.to_owned(),
                grant_id: Some(grant_id.to_owned()),
            });
        }
        if !state.publication_available {
            return Err(DirectorySyncError::PublicationUnavailable {
                source: self.local_node_id.clone(),
            });
        }
        let row: Option<(i64, String, Vec<u8>)> = state
            .connection
            .query_row(
                "SELECT version, digest, snapshot FROM local_directory_publications WHERE node_id = ?1",
                params![self.local_node_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((version, digest, snapshot)) = row else {
            return Err(DirectorySyncError::NoPublication {
                source: self.local_node_id.clone(),
            });
        };
        let mut publication = decode_publication(&self.local_node_id, version, digest, snapshot)?;
        publication.snapshot.grant_id = Some(grant_id.to_owned());
        Ok(publication.snapshot)
    }

    /// Applies one full snapshot received from `peer` for `grant_id`.
    ///
    /// Under the coordinator lock the Ready generation, authenticated source
    /// node id, active outbound grant, watermark and projection are checked and
    /// updated; the grant check and watermark comparison run in the same
    /// SQLite transaction as the projection write. Old-generation or
    /// revoked-grant snapshots return an error without touching disk.
    pub fn apply_snapshot(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        update: &DirectoryUpdate,
    ) -> Result<ApplyOutcome, DirectorySyncError> {
        self.apply_update(peer, generation, grant_id, update, Delivery::Response)
    }

    /// Applies one owner-pushed snapshot received from `peer`.
    ///
    /// A pushed snapshot older than the durable watermark is a benign
    /// same-generation out-of-order delivery: it is ignored without blocking
    /// routing or raising a rollback diagnostic. All other checks match
    /// [`DirectorySyncCoordinator::apply_snapshot`].
    pub fn apply_push(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        update: &DirectoryUpdate,
    ) -> Result<ApplyOutcome, DirectorySyncError> {
        self.apply_update(peer, generation, grant_id, update, Delivery::Push)
    }

    fn apply_update(
        &self,
        peer: &str,
        generation: u64,
        grant_id: &str,
        update: &DirectoryUpdate,
        delivery: Delivery,
    ) -> Result<ApplyOutcome, DirectorySyncError> {
        if update.grant_id.as_deref() != Some(grant_id) {
            return Err(DirectorySyncError::GrantMismatch {
                expected: grant_id.to_owned(),
                actual: update.grant_id.clone(),
            });
        }
        if update.node_id != peer {
            return Err(DirectorySyncError::SourceMismatch {
                peer: peer.to_owned(),
                claimed: update.node_id.clone(),
            });
        }
        if update.version == 0 || update.version > i64::MAX as u64 {
            return Err(DirectorySyncError::InvalidVersion {
                version: update.version,
            });
        }
        let mut state = self.state.lock().expect("directory sync state");
        ensure_generation(&state, peer, generation)?;
        let mut normalized = normalize_update(update);
        normalized.grant_id = None;
        let digest = content_digest(&normalized);
        let encoded = encode_message(&NodeMessage::DirectoryUpdate(normalized.clone()))?;

        let tx = state
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let authorized: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM relations \
                 WHERE peer = ?1 AND direction = 'outbound' AND state = 'active' AND grant_id = ?2",
                params![peer, grant_id],
                |row| row.get(0),
            )
            .optional()?;
        if authorized.is_none() {
            return Err(DirectorySyncError::Unauthorized {
                peer: peer.to_owned(),
                grant_id: Some(grant_id.to_owned()),
            });
        }
        let watermark: Option<(i64, String)> = tx
            .query_row(
                "SELECT version, digest FROM remote_directory_watermarks WHERE source_node_id = ?1",
                params![peer],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let existing_projection: Option<String> = tx
            .query_row(
                "SELECT grant_id FROM remote_directory_projections WHERE source_node_id = ?1",
                params![peer],
                |row| row.get(0),
            )
            .optional()?;
        let version = update.version;
        let outcome = match watermark {
            None => {
                store_watermark(&tx, peer, version, &digest)?;
                store_projection(&tx, peer, version, grant_id, &normalized, &encoded)?;
                tx.commit()?;
                ApplyOutcome::Applied {
                    source: peer.to_owned(),
                    version,
                }
            }
            Some((stored_version, stored_digest)) => {
                let stored_version = u64::try_from(stored_version).map_err(|_| {
                    DirectorySyncError::InvalidVersion {
                        version: stored_version as u64,
                    }
                })?;
                if version < stored_version {
                    drop(tx);
                    if delivery == Delivery::Push {
                        // Same-generation out-of-order push: ignore without
                        // touching the watermark, routing state or diagnostics.
                        return Ok(ApplyOutcome::Stale {
                            source: peer.to_owned(),
                            local_version: stored_version,
                            received_version: version,
                        });
                    }
                    // A full response below the watermark observed when this
                    // Ready generation started means the owner regressed (for
                    // example restored from an older backup): block routing,
                    // keep the watermark and diagnostic for manual recovery.
                    // A full response at or above that starting watermark was
                    // merely overtaken by a higher-version push arriving first
                    // in the same generation; ignore it as stale without a
                    // rollback alarm.
                    let entry = state.sync.entry(peer.to_owned()).or_default();
                    let ready_watermark = entry.ready_watermark.unwrap_or(stored_version);
                    if version < ready_watermark {
                        entry.synced = false;
                        entry.rollback = Some(RollbackDiagnostic {
                            local_watermark_version: stored_version,
                            received_version: version,
                        });
                        return Ok(ApplyOutcome::OwnerRollback {
                            source: peer.to_owned(),
                            local_version: stored_version,
                            received_version: version,
                        });
                    }
                    return Ok(ApplyOutcome::Stale {
                        source: peer.to_owned(),
                        local_version: stored_version,
                        received_version: version,
                    });
                }
                if version == stored_version {
                    if stored_digest != digest {
                        return Err(DirectorySyncError::VersionConflict {
                            source: peer.to_owned(),
                            version,
                        });
                    }
                    let rebuild = !normalized.entries.is_empty()
                        && match existing_projection.as_deref() {
                            None => true,
                            Some(existing_grant) => existing_grant != grant_id,
                        };
                    if rebuild {
                        store_watermark(&tx, peer, version, &digest)?;
                        store_projection(&tx, peer, version, grant_id, &normalized, &encoded)?;
                        tx.commit()?;
                        ApplyOutcome::Rebuilt {
                            source: peer.to_owned(),
                            version,
                        }
                    } else {
                        // Empty snapshots keep the watermark and leave no
                        // visible projection; a repeated empty response still
                        // confirms the source as synced.
                        store_projection(&tx, peer, version, grant_id, &normalized, &encoded)?;
                        tx.commit()?;
                        ApplyOutcome::Synced {
                            source: peer.to_owned(),
                            version,
                        }
                    }
                } else {
                    store_watermark(&tx, peer, version, &digest)?;
                    store_projection(&tx, peer, version, grant_id, &normalized, &encoded)?;
                    tx.commit()?;
                    ApplyOutcome::Applied {
                        source: peer.to_owned(),
                        version,
                    }
                }
            }
        };
        let state_sync = state.sync.entry(peer.to_owned()).or_default();
        state_sync.synced = true;
        state_sync.rollback = None;
        Ok(outcome)
    }

    /// Returns the durable watermark for one source node.
    pub fn watermark(&self, source: &str) -> Result<Option<Watermark>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let row: Option<(i64, String)> = state
            .connection
            .query_row(
                "SELECT version, digest FROM remote_directory_watermarks WHERE source_node_id = ?1",
                params![source],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        row.map(|(version, digest)| {
            let version =
                u64::try_from(version).map_err(|_| DirectorySyncError::InvalidVersion {
                    version: version as u64,
                })?;
            Ok(Watermark { version, digest })
        })
        .transpose()
    }

    /// Loads the visible projection for one source node.
    pub fn projection(&self, source: &str) -> Result<Option<DirectoryUpdate>, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let row: Option<(String, i64, String, Vec<u8>)> = state
            .connection
            .query_row(
                "SELECT node_name, version, grant_id, snapshot FROM remote_directory_projections \
                 WHERE source_node_id = ?1",
                params![source],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let Some((node_name, version, _grant_id, snapshot)) = row else {
            return Ok(None);
        };
        let message = decode_message(&snapshot)?;
        let NodeMessage::DirectoryUpdate(mut update) = message else {
            return Err(DirectorySyncError::ProjectionCorrupt {
                source: source.to_owned(),
            });
        };
        let version = u64::try_from(version)
            .map_err(|_| DirectorySyncError::InvalidVersion { version: 0 })?;
        if update.node_id != source || update.node_name != node_name || update.version != version {
            return Err(DirectorySyncError::ProjectionCorrupt {
                source: source.to_owned(),
            });
        }
        update.grant_id = None;
        Ok(Some(update))
    }

    /// Returns the observable sync status for one source node.
    pub fn sync_status(&self, source: &str) -> Result<SyncStatus, DirectorySyncError> {
        let state = self.state.lock().expect("directory sync state");
        let watermark = {
            let row: Option<(i64, String)> = state
                .connection
                .query_row(
                    "SELECT version, digest FROM remote_directory_watermarks WHERE source_node_id = ?1",
                    params![source],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            row.map(
                |(version, digest)| -> Result<Watermark, DirectorySyncError> {
                    let version =
                        u64::try_from(version).map_err(|_| DirectorySyncError::InvalidVersion {
                            version: version as u64,
                        })?;
                    Ok(Watermark { version, digest })
                },
            )
            .transpose()?
        };
        let projection_version: Option<i64> = state
            .connection
            .query_row(
                "SELECT version FROM remote_directory_projections WHERE source_node_id = ?1",
                params![source],
                |row| row.get(0),
            )
            .optional()?;
        let projection_version = projection_version
            .map(|version| {
                u64::try_from(version).map_err(|_| DirectorySyncError::InvalidVersion {
                    version: version as u64,
                })
            })
            .transpose()?;
        let generation = state.peers.get(source).map(|fence| fence.generation);
        let entry = state.sync.get(source);
        let synced = entry.is_some_and(|entry| entry.synced);
        let rollback = entry.and_then(|entry| entry.rollback.clone());
        let state_label = if rollback.is_some() {
            SyncState::RollbackBlocked
        } else if synced {
            SyncState::Synced
        } else {
            SyncState::Offline
        };
        Ok(SyncStatus {
            source_node_id: source.to_owned(),
            state: state_label,
            watermark,
            projection_version,
            generation,
            rollback,
        })
    }

    /// Returns whether the cached projection may be routed to.
    ///
    /// Offline and rollback-blocked caches are display-only; routing requires
    /// a current-generation snapshot to have confirmed the visible projection
    /// and the owner version to be at or above the durable watermark.
    pub fn is_routable(&self, source: &str) -> Result<bool, DirectorySyncError> {
        Ok(self.sync_status(source)?.state == SyncState::Synced)
    }
}

fn ensure_generation(
    state: &CoordinatorState,
    peer: &str,
    generation: u64,
) -> Result<(), DirectorySyncError> {
    let Some(fence) = state.peers.get(peer) else {
        return Err(DirectorySyncError::NotReady {
            peer: peer.to_owned(),
        });
    };
    if fence.generation != generation {
        return Err(DirectorySyncError::GenerationMismatch {
            peer: peer.to_owned(),
            expected: fence.generation,
            actual: generation,
        });
    }
    Ok(())
}

fn store_watermark(
    tx: &rusqlite::Transaction<'_>,
    source: &str,
    version: u64,
    digest: &str,
) -> Result<(), DirectorySyncError> {
    tx.execute(
        "INSERT INTO remote_directory_watermarks (source_node_id, version, digest) \
         VALUES (?1, ?2, ?3) \
         ON CONFLICT(source_node_id) DO UPDATE SET \
             version = excluded.version, digest = excluded.digest",
        params![source, version as i64, digest],
    )?;
    Ok(())
}

fn store_projection(
    tx: &rusqlite::Transaction<'_>,
    source: &str,
    version: u64,
    grant_id: &str,
    normalized: &DirectoryUpdate,
    encoded: &[u8],
) -> Result<(), DirectorySyncError> {
    if normalized.entries.is_empty() {
        // An empty snapshot clears the visible projection while the watermark
        // and digest are retained by `store_watermark`.
        tx.execute(
            "DELETE FROM remote_directory_projections WHERE source_node_id = ?1",
            params![source],
        )?;
        return Ok(());
    }
    tx.execute(
        "INSERT INTO remote_directory_projections \
             (source_node_id, node_name, version, grant_id, snapshot) \
         VALUES (?1, ?2, ?3, ?4, ?5) \
         ON CONFLICT(source_node_id) DO UPDATE SET \
             node_name = excluded.node_name, \
             version = excluded.version, \
             grant_id = excluded.grant_id, \
             snapshot = excluded.snapshot",
        params![
            source,
            normalized.node_name,
            version as i64,
            grant_id,
            encoded
        ],
    )?;
    Ok(())
}

fn decode_publication(
    node_id: &str,
    version: i64,
    digest: String,
    snapshot: Vec<u8>,
) -> Result<PublishedDirectory, DirectorySyncError> {
    let version = u64::try_from(version).map_err(|_| DirectorySyncError::InvalidVersion {
        version: version as u64,
    })?;
    let message = decode_message(&snapshot)?;
    let NodeMessage::DirectoryUpdate(update) = message else {
        return Err(DirectorySyncError::ProjectionCorrupt {
            source: node_id.to_owned(),
        });
    };
    if update.node_id != node_id || update.version != version {
        return Err(DirectorySyncError::ProjectionCorrupt {
            source: node_id.to_owned(),
        });
    }
    Ok(PublishedDirectory {
        node_id: node_id.to_owned(),
        version,
        digest,
        snapshot: update,
    })
}

/// Maps a route snapshot to the shared directory entries.
///
/// Only enabled groups whose effective visibility is `shared` are included.
/// Upstream addresses are never copied into the directory entry.
pub fn shared_entries(snapshot: &RouteSnapshot) -> Vec<DirectoryEntry> {
    let mut entries = Vec::new();
    for (group, entry) in snapshot.iter_entries() {
        if !group.enabled || entry.effective_visibility(group) != Visibility::Shared {
            continue;
        }
        let endpoint_type = match entry.endpoint_type {
            CoreEndpointType::HttpPath => EndpointType::HttpPath,
            CoreEndpointType::TcpPort => EndpointType::TcpPort,
        };
        let endpoint = match entry.endpoint_type {
            CoreEndpointType::HttpPath => entry.endpoint.clone(),
            CoreEndpointType::TcpPort => None,
        };
        entries.push(DirectoryEntry {
            service: ServiceSummary {
                entry_id: entry.entry_id.clone(),
                name: entry.name.clone(),
                endpoint_type,
                endpoint,
                group_id: group.group_id.clone(),
                group_name: group.name.clone(),
            },
            status: ServiceStatus::Unknown,
            last_updated: 0,
        });
    }
    entries.sort_by(|left, right| left.service.entry_id.cmp(&right.service.entry_id));
    entries
}

/// Returns a normalized copy of `update`: entries sorted by entry id and
/// description fields cleared so equal content always hashes identically.
pub fn normalize_update(update: &DirectoryUpdate) -> DirectoryUpdate {
    let mut normalized = update.clone();
    normalized
        .entries
        .sort_by(|left, right| left.service.entry_id.cmp(&right.service.entry_id));
    normalized
}

/// Canonical digest of one directory snapshot content.
///
/// The version and grant id are excluded: they identify delivery of a content
/// version rather than the content itself.
pub fn content_digest(update: &DirectoryUpdate) -> String {
    let normalized = normalize_update(update);
    let canonical = DirectoryUpdate {
        node_id: normalized.node_id,
        node_name: normalized.node_name,
        version: 0,
        entries: normalized.entries,
        grant_id: None,
    };
    let bytes = encode_message(&NodeMessage::DirectoryUpdate(canonical))
        .expect("canonical directory update is always encodable");
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let digest = hasher.finalize();
    let mut text = String::with_capacity(64);
    for byte in digest {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}
