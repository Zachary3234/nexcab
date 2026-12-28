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

mod cache;
mod content;
mod coordinator;
mod publish;
mod store;
mod types;

pub use content::{content_digest, normalize_update, shared_entries};
pub use coordinator::DirectorySyncCoordinator;
pub use types::{
    ApplyOutcome, DirectorySyncError, PublicationListener, PublishOutcome, PublishedDirectory,
    RollbackDiagnostic, SyncState, SyncStatus, Watermark,
};

/// Retries only SQLite contention, releasing every synchronous lock before yielding.
/// The final contention error is returned at the caller's original deadline.
pub(crate) async fn retry_sqlite_until<T>(
    deadline: tokio::time::Instant,
    mut operation: impl FnMut() -> Result<T, DirectorySyncError>,
) -> Result<T, DirectorySyncError> {
    retry_sqlite_until_async(deadline, || std::future::ready(operation())).await
}

/// Retries a directory operation that first acquires an asynchronous gate.
pub(crate) async fn retry_sqlite_until_async<T, Fut>(
    deadline: tokio::time::Instant,
    mut operation: impl FnMut() -> Fut,
) -> Result<T, DirectorySyncError>
where
    Fut: std::future::Future<Output = Result<T, DirectorySyncError>>,
{
    if tokio::time::Instant::now() >= deadline {
        return Err(DirectorySyncError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
            Some("directory synchronization deadline expired".to_owned()),
        )));
    }
    loop {
        let error = match operation().await {
            Ok(value) => return Ok(value),
            Err(DirectorySyncError::Sqlite(error))
                if matches!(
                    error.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ) =>
            {
                DirectorySyncError::Sqlite(error)
            }
            Err(error) => return Err(error),
        };
        let wake =
            (tokio::time::Instant::now() + std::time::Duration::from_millis(5)).min(deadline);
        tokio::time::sleep_until(wake).await;
        if tokio::time::Instant::now() >= deadline {
            return Err(error);
        }
    }
}
