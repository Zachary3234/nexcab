//! Local service configuration, TOML import, CRUD, and immutable route
//! snapshots.
//!
//! Per the project decision, each service group is a `services/<group_id>.toml`
//! file and TOML is the authoritative source for local service definitions.
//! Configuration changes are serialized, persisted atomically first, then
//! published as an immutable snapshot and announced through a bounded
//! notification queue. Route lookup reads only the published snapshot and
//! never touches SQLite.

pub mod gateway;
pub mod gateway_auth;
pub mod health;
pub mod invoke;

pub mod config;
mod files;
mod files_platform;
pub mod registry;
pub(crate) mod view;

use std::fmt;

pub use config::{parse_service_group, render_enabled_update};
pub use registry::{
    CommitOutcome, DEFAULT_NOTIFICATION_QUEUE_CAPACITY, NotificationOutcome,
    ROUTE_NOTIFICATION_QUEUE_CAPACITY, RouteChangeConsumer, RouteChangeKind,
    RouteChangeNotification, ServiceRegistry,
};

use nexcab_core::{ValidationError, validate_group_id};

/// Layout for discovering authoritative local service files.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ServiceLayout {
    /// Load root-level service files, preserving existing entry IDs.
    #[default]
    Flat,
    /// Discover nested service files and require URL-safe entry IDs.
    Tree,
}

impl ServiceLayout {
    fn validate_group(self, group_id: &str) -> Result<(), ServiceError> {
        if (self == Self::Flat && group_id.contains('/')) || validate_group_id(group_id).is_err() {
            return Err(ServiceError::InvalidGroupId {
                group_id: group_id.to_owned(),
            });
        }
        Ok(())
    }
}

/// Failures while loading, validating, or committing service configuration.
#[derive(Debug)]
pub enum ServiceError {
    /// Group ID is not a safe service file path for the configured layout.
    InvalidGroupId { group_id: String },
    /// TOML syntax or document parsing failed.
    Parse { group_id: String, message: String },
    /// TOML document structure or field values are invalid.
    InvalidConfig { group_id: String, reason: String },
    /// Core domain validation failed.
    Validation {
        group_id: String,
        error: ValidationError,
    },
    /// Adding a group that already exists.
    GroupExists { group_id: String },
    /// Updating or removing a group that does not exist.
    NotFound { group_id: String },
    /// Cross-group invariant conflict (duplicate entry id or endpoint overlap).
    Conflict { message: String },
    /// Durable file commit failed before any snapshot publication.
    CommitFailed { group_id: String, message: String },
    /// The authoritative file changed or disappeared since it was loaded.
    ReloadRequired { group_id: String },
    /// A required query response cannot fit in one bounded admin frame.
    ResponseTooLarge {
        response: &'static str,
        group_id: Option<String>,
        bytes: usize,
        limit: usize,
    },
    /// A management response could not be encoded.
    EncodeFailed { message: String },
}

impl fmt::Display for ServiceError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGroupId { group_id } => {
                write!(formatter, "invalid service group id {group_id:?}")
            }
            Self::Parse { group_id, message } => {
                write!(
                    formatter,
                    "service group {group_id:?} TOML is invalid: {message}"
                )
            }
            Self::InvalidConfig { group_id, reason } => {
                write!(formatter, "service group {group_id:?} is invalid: {reason}")
            }
            Self::Validation { group_id, error } => {
                write!(formatter, "service group {group_id:?} is invalid: {error}")
            }
            Self::GroupExists { group_id } => {
                write!(
                    formatter,
                    "service group {group_id:?} already exists on disk. Run nexcab service reload first"
                )
            }
            Self::NotFound { group_id } => {
                write!(formatter, "service group {group_id:?} does not exist")
            }
            Self::Conflict { message } => write!(formatter, "service conflict: {message}"),
            Self::CommitFailed { group_id, message } => write!(
                formatter,
                "service group {group_id:?} commit failed: {message}"
            ),
            Self::ReloadRequired { group_id } => write!(
                formatter,
                "service group {group_id:?} has unloaded on-disk changes. Run nexcab service reload first"
            ),
            Self::ResponseTooLarge {
                response,
                group_id,
                bytes,
                limit,
            } => match group_id {
                Some(group_id) => write!(
                    formatter,
                    "{response} response for group {group_id:?} requires {bytes} bytes, exceeding the {limit}-byte admin frame limit"
                ),
                None => write!(
                    formatter,
                    "{response} response requires {bytes} bytes, exceeding the {limit}-byte admin frame limit"
                ),
            },
            Self::EncodeFailed { message } => {
                write!(formatter, "service response encoding failed: {message}")
            }
        }
    }
}

impl std::error::Error for ServiceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Validation { error, .. } => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ServiceError {
    fn from(error: std::io::Error) -> Self {
        Self::CommitFailed {
            group_id: String::new(),
            message: error.to_string(),
        }
    }
}

/// Maps a core validation failure to a service error, separating cross-group
/// conflict variants from ordinary invalid-configuration errors.
pub(crate) fn map_validation_error(group_id: &str, error: ValidationError) -> ServiceError {
    match &error {
        ValidationError::DuplicateEntryId { .. } | ValidationError::EndpointConflict { .. } => {
            ServiceError::Conflict {
                message: error.to_string(),
            }
        }
        _ => ServiceError::Validation {
            group_id: group_id.to_owned(),
            error,
        },
    }
}
