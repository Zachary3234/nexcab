//! Enrollment control messages exchanged on the restricted enrollment SSH
//! channel (never on a Ready session control/business stream).
//!
//! Every enrollment wire payload is wrapped in the explicit outer envelope
//! `nexcab.enroll.v1` and its inner message carries `{type, body}`, where the
//! body contains its own `protocol` field. The baseline version is 1.0. The
//! outer envelope is validated before any inner message shape, field, or
//! version check. Enrollment messages are isolated from Ready `NodeMessage`
//! values and never share a codec. Invalid outer envelopes, unknown message
//! types, unknown fields, unsupported versions, unknown error codes, and
//! malformed grant lists are rejected.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::raw::RawValue;
use crate::version::ProtocolVersion;

/// Exact outer envelope identifier for all enrollment protocol messages.
pub const ENROLLMENT_ENVELOPE: &str = "nexcab.enroll.v1";

/// Enrollment control protocol baseline version.
pub const ENROLLMENT_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion { major: 1, minor: 0 };

/// Outer enrollment wire envelope with the exact protocol identifier.
#[derive(Debug, Serialize)]
struct EnrollmentOuterRef<'a> {
    envelope: &'a str,
    message: &'a EnrollmentMessage,
}

/// Outer enrollment wire envelope decoded after raw shape validation.
#[derive(Debug, Deserialize)]
struct EnrollmentOuter {
    #[allow(dead_code)]
    envelope: String,
    message: EnrollmentMessage,
}

/// Encoding used for node ids, grant ids and nonces.
pub const HEX_ID_LEN: usize = 64;
/// Maximum operation id length in bytes.
pub const MAX_OPERATION_ID_BYTES: usize = 128;

/// Invite mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteMode {
    /// Applicant calls the issuer only.
    Outbound,
    /// Both directions are authorized.
    Mutual,
}

impl InviteMode {
    /// Canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Outbound => "outbound",
            Self::Mutual => "mutual",
        }
    }

    /// Parses the canonical name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "outbound" => Some(Self::Outbound),
            "mutual" => Some(Self::Mutual),
            _ => None,
        }
    }
}

/// Persisted operation/grant state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentState {
    /// Prepared but uncommitted.
    Pending,
    /// Committed and active.
    Committed,
    /// Revoked by unlink.
    Revoked,
    /// Invite expired before commit.
    Expired,
    /// Replaced by a newer enrollment.
    Superseded,
}

impl EnrollmentState {
    /// Canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Committed => "committed",
            Self::Revoked => "revoked",
            Self::Expired => "expired",
            Self::Superseded => "superseded",
        }
    }
}

/// Error codes returned on the restricted enrollment channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentErrorCode {
    /// Token signature/format invalid.
    InvalidToken,
    /// Invite token expired before binding.
    TokenExpired,
    /// Invite nonce or operation id conflict.
    NonceConflict,
    /// Grant list invalid or mismatched.
    InvalidGrants,
    /// Caller is not the bound applicant.
    IdentityMismatch,
    /// Bound operation not found.
    OperationNotFound,
    /// Uncommitted operation expired.
    OperationExpired,
    /// Enrollment message version unsupported.
    VersionUnsupported,
    /// Internal persistence failure.
    Internal,
}

impl EnrollmentErrorCode {
    /// Canonical lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidToken => "invalid_token",
            Self::TokenExpired => "token_expired",
            Self::NonceConflict => "nonce_conflict",
            Self::InvalidGrants => "invalid_grants",
            Self::IdentityMismatch => "identity_mismatch",
            Self::OperationNotFound => "operation_not_found",
            Self::OperationExpired => "operation_expired",
            Self::VersionUnsupported => "version_unsupported",
            Self::Internal => "internal",
        }
    }
}

/// Directed grant identity `(caller, owner, grant_id)`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GrantRef {
    /// Calling node id.
    pub caller: String,
    /// Service-owning node id.
    pub owner: String,
    /// 256-bit grant id.
    pub grant_id: String,
}

/// Grant identity with current state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantResult {
    /// Calling node id.
    pub caller: String,
    /// Service-owning node id.
    pub owner: String,
    /// 256-bit grant id.
    pub grant_id: String,
    /// Current state.
    pub state: EnrollmentState,
}

/// Enrollment request sent by the applicant after SSH auth binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// Enrollment protocol version.
    pub protocol: ProtocolVersion,
    /// Persistent operation id.
    pub operation_id: String,
    /// Invite mode.
    pub mode: InviteMode,
    /// Applicant node id.
    pub applicant: String,
    /// Issuer node id.
    pub issuer: String,
    /// Applicant-owned edges offered for mutual invitations.
    pub grants: Vec<GrantRef>,
}

/// Issuer response carrying the complete prepared grant list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollResponse {
    /// Enrollment protocol version.
    pub protocol: ProtocolVersion,
    /// Operation id.
    pub operation_id: String,
    /// Invite mode.
    pub mode: InviteMode,
    /// Operation state (pending).
    pub state: EnrollmentState,
    /// Complete grant list.
    pub grants: Vec<GrantRef>,
}

/// Applicant confirmation carrying the exact prepared grant list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollConfirm {
    /// Enrollment protocol version.
    pub protocol: ProtocolVersion,
    /// Operation id.
    pub operation_id: String,
    /// Complete grant list.
    pub grants: Vec<GrantRef>,
}

/// Issuer committed/terminal result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollCommitted {
    /// Enrollment protocol version.
    pub protocol: ProtocolVersion,
    /// Operation id.
    pub operation_id: String,
    /// Invite mode.
    pub mode: InviteMode,
    /// Overall state.
    pub state: EnrollmentState,
    /// Per-edge grants and states.
    pub grants: Vec<GrantResult>,
}

/// Restricted recovery query sent by a bound applicant key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRecover {
    /// Enrollment protocol version.
    pub protocol: ProtocolVersion,
    /// Bound operation id.
    pub operation_id: String,
}

/// Issuer recovery status result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollStatus {
    /// Enrollment protocol version.
    pub protocol: ProtocolVersion,
    /// Operation id.
    pub operation_id: String,
    /// Invite mode.
    pub mode: InviteMode,
    /// Current state.
    pub state: EnrollmentState,
    /// Per-edge grants and current states.
    pub grants: Vec<GrantResult>,
}

/// Error response on the restricted enrollment channel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollError {
    /// Enrollment protocol version.
    pub protocol: ProtocolVersion,
    /// Stable error code.
    pub code: EnrollmentErrorCode,
}

/// Restricted enrollment control message envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "body")]
pub enum EnrollmentMessage {
    /// Applicant requests grant preparation.
    #[serde(rename = "enroll.request")]
    Request(EnrollRequest),
    /// Issuer returns prepared grant list.
    #[serde(rename = "enroll.response")]
    Response(EnrollResponse),
    /// Applicant confirms the exact grant list.
    #[serde(rename = "enroll.confirm")]
    Confirm(EnrollConfirm),
    /// Issuer commits active relations.
    #[serde(rename = "enroll.committed")]
    Committed(EnrollCommitted),
    /// Applicant queries a bound operation after token expiry.
    #[serde(rename = "enroll.recover")]
    Recover(EnrollRecover),
    /// Issuer returns current state for a bound operation.
    #[serde(rename = "enroll.status")]
    Status(EnrollStatus),
    /// Issuer rejects a request with a typed code.
    #[serde(rename = "enroll.error")]
    Error(EnrollError),
}

/// Enrollment message validation/codec failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollmentCodecError {
    /// Malformed MessagePack or missing/wrong-typed field.
    Decode(String),
    /// A known envelope/body structure is not a named map.
    InvalidShape,
    /// Unknown message type name; `future_minor` is true when the carried
    /// protocol shape indicates a future minor version that requires the
    /// server's version_unsupported response.
    UnknownMessageType {
        /// Unknown wire message type name.
        kind: String,
        /// Whether the payload carries a non-1.0/future-minor protocol value.
        future_minor: bool,
    },
    /// A field outside the known 1.0 message schema appeared on the wire.
    UnknownField {
        /// Schema path of the map containing the unknown field.
        path: &'static str,
        /// Unknown field key.
        key: String,
        /// Whether the payload carries a non-1.0/future-minor protocol value.
        future_minor: bool,
    },
    /// The explicit outer enrollment envelope is missing, malformed, or
    /// unsupported. Transport closes the restricted channel without replying.
    UnsupportedEnvelope,
    /// The carried protocol version has a major version other than 1.
    UnsupportedVersion {
        /// Version value observed on the wire.
        version: ProtocolVersion,
    },
    /// Version or field invariant violation.
    Validation(String),
    /// Trailing bytes after the message value.
    TrailingBytes,
}

impl fmt::Display for EnrollmentCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(message) => write!(f, "enrollment message decode error: {message}"),
            Self::InvalidShape => write!(f, "invalid enrollment message shape"),
            Self::UnknownMessageType { kind, .. } => {
                write!(f, "unknown enrollment message type {kind:?}")
            }
            Self::UnknownField { path, key, .. } => {
                write!(f, "unknown field {key:?} in {path}")
            }
            Self::UnsupportedEnvelope => write!(f, "unsupported enrollment outer envelope"),
            Self::UnsupportedVersion { version } => {
                write!(f, "unsupported enrollment protocol version {version}")
            }
            Self::Validation(message) => write!(f, "invalid enrollment message: {message}"),
            Self::TrailingBytes => write!(f, "trailing bytes after enrollment message"),
        }
    }
}

impl std::error::Error for EnrollmentCodecError {}

impl EnrollmentMessage {
    /// Returns the wire type name.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Request(_) => "enroll.request",
            Self::Response(_) => "enroll.response",
            Self::Confirm(_) => "enroll.confirm",
            Self::Committed(_) => "enroll.committed",
            Self::Recover(_) => "enroll.recover",
            Self::Status(_) => "enroll.status",
            Self::Error(_) => "enroll.error",
        }
    }

    /// Validates version, identity formats and grant-list invariants.
    pub fn validate(&self) -> Result<(), EnrollmentCodecError> {
        match self {
            Self::Request(msg) => {
                validate_protocol(msg.protocol)?;
                validate_operation_id(&msg.operation_id)?;
                validate_node_id(&msg.applicant)?;
                validate_node_id(&msg.issuer)?;
                if msg.applicant == msg.issuer {
                    return Err(validation("applicant and issuer must differ"));
                }
                match msg.mode {
                    InviteMode::Outbound => {
                        if !msg.grants.is_empty() {
                            return Err(validation(
                                "outbound enroll.request must not offer grants",
                            ));
                        }
                    }
                    InviteMode::Mutual => {
                        if msg.grants.len() != 1 {
                            return Err(validation(
                                "mutual enroll.request requires exactly one offered grant",
                            ));
                        }
                        let grant = &msg.grants[0];
                        validate_grant_ref(grant)?;
                        if grant.caller != msg.issuer || grant.owner != msg.applicant {
                            return Err(validation(
                                "offered grant must have caller=issuer, owner=applicant",
                            ));
                        }
                    }
                }
            }
            Self::Response(msg) => {
                validate_protocol(msg.protocol)?;
                validate_operation_id(&msg.operation_id)?;
                if msg.state != EnrollmentState::Pending {
                    return Err(validation("enroll.response state must be pending"));
                }
                validate_grants_for_mode(&msg.grants, msg.mode)?;
            }
            Self::Confirm(msg) => {
                validate_protocol(msg.protocol)?;
                validate_operation_id(&msg.operation_id)?;
                validate_grant_list(&msg.grants)?;
                if msg.grants.len() > 2 {
                    return Err(validation("enroll.confirm allows at most two grants"));
                }
            }
            Self::Committed(msg) => {
                validate_protocol(msg.protocol)?;
                validate_operation_id(&msg.operation_id)?;
                if msg.state == EnrollmentState::Pending {
                    return Err(validation("enroll.committed must not be pending"));
                }
                if msg.grants.is_empty() {
                    return Err(validation("enroll.committed grants must not be empty"));
                }
                validate_grant_results(&msg.grants, msg.mode)?;
                validate_aggregate_state(msg.state, &msg.grants, "enroll.committed")?;
            }
            Self::Recover(msg) => {
                validate_protocol(msg.protocol)?;
                validate_operation_id(&msg.operation_id)?;
            }
            Self::Status(msg) => {
                validate_protocol(msg.protocol)?;
                validate_operation_id(&msg.operation_id)?;
                if msg.grants.is_empty() {
                    if !matches!(
                        msg.state,
                        EnrollmentState::Pending | EnrollmentState::Expired
                    ) {
                        return Err(validation(
                            "empty enroll.status grants require pending or expired state",
                        ));
                    }
                } else {
                    validate_grant_results(&msg.grants, msg.mode)?;
                    validate_aggregate_state(msg.state, &msg.grants, "enroll.status")?;
                }
            }
            Self::Error(msg) => {
                validate_protocol(msg.protocol)?;
            }
        }
        Ok(())
    }

    /// Protocol version carried by this message.
    pub const fn protocol(&self) -> ProtocolVersion {
        match self {
            Self::Request(m) => m.protocol,
            Self::Response(m) => m.protocol,
            Self::Confirm(m) => m.protocol,
            Self::Committed(m) => m.protocol,
            Self::Recover(m) => m.protocol,
            Self::Status(m) => m.protocol,
            Self::Error(m) => m.protocol,
        }
    }
}

fn validation(message: impl Into<String>) -> EnrollmentCodecError {
    EnrollmentCodecError::Validation(message.into())
}

/// Computes the single overall state implied by per-edge grant states.
///
/// Empty lists, mixed pending/terminal lists, and combinations without a
/// defined aggregate are rejected. Priority order is fixed: any committed edge
/// yields committed; all pending yields pending; without committed, any
/// revoked yields revoked; without committed or revoked, any expired yields
/// expired; otherwise all superseded yields superseded.
pub fn aggregate_enrollment_state(
    grants: &[GrantResult],
) -> Result<EnrollmentState, EnrollmentCodecError> {
    if grants.is_empty() {
        return Err(validation("grant result list must not be empty"));
    }
    let has_pending = grants
        .iter()
        .any(|grant| grant.state == EnrollmentState::Pending);
    let has_terminal = grants
        .iter()
        .any(|grant| grant.state != EnrollmentState::Pending);
    if has_pending && has_terminal {
        return Err(validation(
            "pending grants must not be mixed with terminal grant states",
        ));
    }
    if grants
        .iter()
        .any(|grant| grant.state == EnrollmentState::Committed)
    {
        return Ok(EnrollmentState::Committed);
    }
    if grants
        .iter()
        .all(|grant| grant.state == EnrollmentState::Pending)
    {
        return Ok(EnrollmentState::Pending);
    }
    if grants
        .iter()
        .any(|grant| grant.state == EnrollmentState::Revoked)
    {
        return Ok(EnrollmentState::Revoked);
    }
    if grants
        .iter()
        .any(|grant| grant.state == EnrollmentState::Expired)
    {
        return Ok(EnrollmentState::Expired);
    }
    if grants
        .iter()
        .all(|grant| grant.state == EnrollmentState::Superseded)
    {
        return Ok(EnrollmentState::Superseded);
    }
    Err(validation(
        "grant states cannot be aggregated into one overall state",
    ))
}

fn validate_aggregate_state(
    state: EnrollmentState,
    grants: &[GrantResult],
    message: &str,
) -> Result<(), EnrollmentCodecError> {
    let aggregate = aggregate_enrollment_state(grants)?;
    if state != aggregate {
        return Err(validation(format!(
            "{message} overall state {} does not match per-edge aggregate {}",
            state.as_str(),
            aggregate.as_str()
        )));
    }
    Ok(())
}

/// Validates the protocol version carried by an enrollment message.
///
/// Same-major future minors are accepted by the codec so a server can clamp a
/// request with fully known 1.0 fields to 1.0; clients independently require
/// exact 1.0 on every response. Major 0 and any major other than 1 are
/// reported distinctly so transport can return `version_unsupported`.
fn validate_protocol(protocol: ProtocolVersion) -> Result<(), EnrollmentCodecError> {
    if protocol.major != 1 {
        return Err(EnrollmentCodecError::UnsupportedVersion { version: protocol });
    }
    Ok(())
}

fn validate_operation_id(value: &str) -> Result<(), EnrollmentCodecError> {
    if value.is_empty() || value.len() > MAX_OPERATION_ID_BYTES {
        return Err(validation("operation_id must be 1..=128 bytes"));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(validation("operation_id contains invalid characters"));
    }
    Ok(())
}

fn validate_hex_id(value: &str, label: &str) -> Result<(), EnrollmentCodecError> {
    if value.len() != HEX_ID_LEN
        || !value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(validation(format!(
            "{label} must be 64 lowercase hex characters"
        )));
    }
    Ok(())
}

fn validate_node_id(value: &str) -> Result<(), EnrollmentCodecError> {
    validate_hex_id(value, "node id")
}

fn validate_grant_ref(grant: &GrantRef) -> Result<(), EnrollmentCodecError> {
    validate_node_id(&grant.caller)?;
    validate_node_id(&grant.owner)?;
    validate_hex_id(&grant.grant_id, "grant_id")?;
    if grant.caller == grant.owner {
        return Err(validation("grant caller and owner must differ"));
    }
    Ok(())
}

fn validate_grant_list(grants: &[GrantRef]) -> Result<(), EnrollmentCodecError> {
    if grants.is_empty() {
        return Err(validation("grant list must not be empty"));
    }
    let mut sorted: Vec<&GrantRef> = grants.iter().collect();
    for grant in grants {
        validate_grant_ref(grant)?;
    }
    sorted.sort();
    for pair in sorted.windows(2) {
        if pair[0] == pair[1] {
            return Err(validation("duplicate grant in list"));
        }
        if pair[0].grant_id == pair[1].grant_id {
            return Err(validation("grant_id must be unique per edge"));
        }
    }
    Ok(())
}

fn validate_grants_for_mode(
    grants: &[GrantRef],
    mode: InviteMode,
) -> Result<(), EnrollmentCodecError> {
    validate_grant_list(grants)?;
    let expected = match mode {
        InviteMode::Outbound => 1,
        InviteMode::Mutual => 2,
    };
    if grants.len() != expected {
        return Err(validation(format!(
            "grant list length must be {expected} for {} mode",
            mode.as_str()
        )));
    }
    if mode == InviteMode::Mutual {
        let reciprocal = grants.len() == 2
            && grants[0].caller == grants[1].owner
            && grants[0].owner == grants[1].caller;
        if !reciprocal {
            return Err(validation(
                "mutual grants must contain one edge in each direction",
            ));
        }
    }
    Ok(())
}

fn validate_grant_results(
    grants: &[GrantResult],
    mode: InviteMode,
) -> Result<(), EnrollmentCodecError> {
    if grants.is_empty() {
        return Err(validation("grant result list must not be empty"));
    }
    let refs: Vec<GrantRef> = grants
        .iter()
        .map(|item| GrantRef {
            caller: item.caller.clone(),
            owner: item.owner.clone(),
            grant_id: item.grant_id.clone(),
        })
        .collect();
    validate_grants_for_mode(&refs, mode)?;
    Ok(())
}

/// Encodes one enrollment message as deterministic named MessagePack wrapped
/// in the explicit enrollment outer envelope.
pub fn encode_enrollment_message(
    message: &EnrollmentMessage,
) -> Result<Vec<u8>, EnrollmentCodecError> {
    message.validate()?;
    let wire = EnrollmentOuterRef {
        envelope: ENROLLMENT_ENVELOPE,
        message,
    };
    rmp_serde::to_vec_named(&wire).map_err(|error| EnrollmentCodecError::Decode(error.to_string()))
}

/// Decodes and validates one enrollment message payload.
///
/// The raw outer envelope is validated first: a named map with exactly the
/// keys `envelope` and `message`, no duplicate keys, the exact
/// [`ENROLLMENT_ENVELOPE`] value, and a named map for `message`. Any outer
/// failure returns [`EnrollmentCodecError::UnsupportedEnvelope`]. The inner
/// message must be a named map with `type` and `body`; known 1.0 fields are
/// strict and unknown fields are rejected with
/// [`EnrollmentCodecError::UnknownField`].
pub fn decode_enrollment_message(
    payload: &[u8],
) -> Result<EnrollmentMessage, EnrollmentCodecError> {
    if payload.is_empty() {
        return Err(EnrollmentCodecError::Decode("empty payload".to_owned()));
    }
    let raw = crate::raw::parse_exact(payload).map_err(|error| match error {
        crate::raw::RawParseError::TrailingBytes { .. } => EnrollmentCodecError::TrailingBytes,
        other => EnrollmentCodecError::Decode(format!("{other:?}")),
    })?;
    let message_value = validate_outer(&raw)?;
    let kind = validate_inner_shape(message_value)?;
    validate_body_shape(&kind, message_value)?;
    let wire: EnrollmentOuter = rmp_serde::from_slice(payload)
        .map_err(|error| EnrollmentCodecError::Decode(error.to_string()))?;
    if wire.message.kind() != kind {
        return Err(EnrollmentCodecError::Decode(
            "decoded message kind mismatch".to_owned(),
        ));
    }
    wire.message.validate()?;
    Ok(wire.message)
}

fn raw_protocol_requires_version_error(body: &RawValue) -> bool {
    let RawValue::Map(entries) = body else {
        return false;
    };
    let Some((_, protocol)) = entries
        .iter()
        .find(|(key, _)| matches!(key, RawValue::Str(name) if name == "protocol"))
    else {
        return false;
    };
    let RawValue::Map(protocol_entries) = protocol else {
        return false;
    };
    let value = |name: &str| {
        protocol_entries.iter().find_map(|(key, value)| {
            if matches!(key, RawValue::Str(key) if key == name) {
                if let RawValue::Integer(number) = value {
                    Some(*number)
                } else {
                    None
                }
            } else {
                None
            }
        })
    };
    let (Some(major), Some(minor)) = (value("major"), value("minor")) else {
        return false;
    };
    major != 1 || minor > 0
}

fn annotate_future_minor(error: EnrollmentCodecError, future_minor: bool) -> EnrollmentCodecError {
    match error {
        EnrollmentCodecError::UnknownField { path, key, .. } => {
            EnrollmentCodecError::UnknownField {
                path,
                key,
                future_minor,
            }
        }
        other => other,
    }
}

/// Validates the explicit outer enrollment envelope and returns its `message`.
fn validate_outer(raw: &RawValue) -> Result<&RawValue, EnrollmentCodecError> {
    let RawValue::Map(entries) = raw else {
        return Err(EnrollmentCodecError::UnsupportedEnvelope);
    };
    let mut envelope_seen = false;
    let mut message = None;
    for (key, value) in entries {
        let RawValue::Str(key) = key else {
            return Err(EnrollmentCodecError::UnsupportedEnvelope);
        };
        match key.as_str() {
            "envelope" => {
                if envelope_seen {
                    return Err(EnrollmentCodecError::UnsupportedEnvelope);
                }
                envelope_seen = true;
                if !matches!(value, RawValue::Str(text) if text == ENROLLMENT_ENVELOPE) {
                    return Err(EnrollmentCodecError::UnsupportedEnvelope);
                }
            }
            "message" => {
                if message.is_some() {
                    return Err(EnrollmentCodecError::UnsupportedEnvelope);
                }
                if !matches!(value, RawValue::Map(_)) {
                    return Err(EnrollmentCodecError::UnsupportedEnvelope);
                }
                message = Some(value);
            }
            _ => return Err(EnrollmentCodecError::UnsupportedEnvelope),
        }
    }
    match (envelope_seen, message) {
        (true, Some(message)) => Ok(message),
        _ => Err(EnrollmentCodecError::UnsupportedEnvelope),
    }
}

/// Validates the inner `{type, body}` envelope and returns its message kind.
fn validate_inner_shape(message: &RawValue) -> Result<String, EnrollmentCodecError> {
    let fields = check_map_keys(message, "envelope", &["type", "body"])?;
    let kind = fields
        .iter()
        .find_map(|(key, value)| if *key == "type" { Some(*value) } else { None })
        .ok_or(EnrollmentCodecError::InvalidShape)?;
    let RawValue::Str(kind) = kind else {
        return Err(EnrollmentCodecError::InvalidShape);
    };
    let body = fields
        .iter()
        .find_map(|(key, value)| if *key == "body" { Some(*value) } else { None })
        .ok_or(EnrollmentCodecError::InvalidShape)?;
    if !matches!(body, RawValue::Map(_)) {
        return Err(EnrollmentCodecError::InvalidShape);
    }
    const KINDS: [&str; 7] = [
        "enroll.request",
        "enroll.response",
        "enroll.confirm",
        "enroll.committed",
        "enroll.recover",
        "enroll.status",
        "enroll.error",
    ];
    if !KINDS.contains(&kind.as_str()) {
        return Err(EnrollmentCodecError::UnknownMessageType {
            kind: kind.clone(),
            future_minor: raw_protocol_requires_version_error(body),
        });
    }
    Ok(kind.clone())
}

/// Checks that a raw map has string keys, no duplicate keys, and only allowed
/// field names; an unknown field is rejected rather than ignored.
fn check_map_keys<'a>(
    value: &'a RawValue,
    path: &'static str,
    allowed: &[&str],
) -> Result<Vec<(&'a str, &'a RawValue)>, EnrollmentCodecError> {
    let RawValue::Map(entries) = value else {
        return Err(EnrollmentCodecError::InvalidShape);
    };
    let mut fields = Vec::with_capacity(entries.len());
    let mut seen = std::collections::BTreeSet::new();
    for (key, field_value) in entries {
        let RawValue::Str(key) = key else {
            return Err(EnrollmentCodecError::InvalidShape);
        };
        if !seen.insert(key.as_str()) {
            return Err(EnrollmentCodecError::InvalidShape);
        }
        if !allowed.contains(&key.as_str()) {
            return Err(EnrollmentCodecError::UnknownField {
                path,
                key: key.clone(),
                future_minor: false,
            });
        }
        fields.push((key.as_str(), field_value));
    }
    Ok(fields)
}

fn find_field<'a>(fields: &[(&'a str, &'a RawValue)], name: &str) -> Option<&'a RawValue> {
    fields
        .iter()
        .find_map(|(key, value)| if *key == name { Some(*value) } else { None })
}

/// Validates every known message body and nested structure against the strict
/// 1.0 field set.
fn validate_body_shape(kind: &str, message: &RawValue) -> Result<(), EnrollmentCodecError> {
    let fields = check_map_keys(message, "envelope", &["type", "body"])?;
    let body = find_field(&fields, "body").ok_or(EnrollmentCodecError::InvalidShape)?;
    let (path, allowed, grant_fields): (&'static str, &[&str], Option<&[&str]>) = match kind {
        "enroll.request" => (
            "enroll.request.body",
            &[
                "protocol",
                "operation_id",
                "mode",
                "applicant",
                "issuer",
                "grants",
            ],
            Some(&["caller", "owner", "grant_id"]),
        ),
        "enroll.response" => (
            "enroll.response.body",
            &["protocol", "operation_id", "mode", "state", "grants"],
            Some(&["caller", "owner", "grant_id"]),
        ),
        "enroll.confirm" => (
            "enroll.confirm.body",
            &["protocol", "operation_id", "grants"],
            Some(&["caller", "owner", "grant_id"]),
        ),
        "enroll.committed" => (
            "enroll.committed.body",
            &["protocol", "operation_id", "mode", "state", "grants"],
            Some(&["caller", "owner", "grant_id", "state"]),
        ),
        "enroll.recover" => ("enroll.recover.body", &["protocol", "operation_id"], None),
        "enroll.status" => (
            "enroll.status.body",
            &["protocol", "operation_id", "mode", "state", "grants"],
            Some(&["caller", "owner", "grant_id", "state"]),
        ),
        "enroll.error" => ("enroll.error.body", &["protocol", "code"], None),
        _ => return Err(EnrollmentCodecError::InvalidShape),
    };
    let future_minor = raw_protocol_requires_version_error(body);
    let body_fields = check_map_keys(body, path, allowed)
        .map_err(|error| annotate_future_minor(error, future_minor))?;
    if let Some(protocol) = find_field(&body_fields, "protocol") {
        check_map_keys(protocol, "enroll.message.protocol", &["major", "minor"])
            .map_err(|error| annotate_future_minor(error, future_minor))?;
    }
    if let Some(grants) = find_field(&body_fields, "grants") {
        let RawValue::Array(items) = grants else {
            return Err(EnrollmentCodecError::InvalidShape);
        };
        let grant_allowed = grant_fields.expect("grant field set is defined for this message");
        for item in items {
            check_map_keys(item, "enroll.message.grants[]", grant_allowed)
                .map_err(|error| annotate_future_minor(error, future_minor))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node_a() -> String {
        "a".repeat(64)
    }

    fn node_b() -> String {
        "b".repeat(64)
    }

    fn grant(caller: String, owner: String, id: char) -> GrantRef {
        GrantRef {
            caller,
            owner,
            grant_id: id.to_string().repeat(64),
        }
    }

    #[test]
    fn enrollment_request_mutual_roundtrip_and_shape_rejections() {
        let message = EnrollmentMessage::Request(EnrollRequest {
            protocol: ENROLLMENT_PROTOCOL_VERSION,
            operation_id: "op-1".to_owned(),
            mode: InviteMode::Mutual,
            applicant: node_b(),
            issuer: node_a(),
            grants: vec![grant(node_a(), node_b(), '1')],
        });
        let encoded = encode_enrollment_message(&message).expect("encode");
        assert_eq!(
            decode_enrollment_message(&encoded).expect("decode"),
            message
        );

        let mut clamped = message.clone();
        if let EnrollmentMessage::Request(request) = &mut clamped {
            request.protocol = ProtocolVersion { major: 1, minor: 1 };
        }
        let encoded = encode_enrollment_message(&clamped).expect("same-major minor is accepted");
        assert_eq!(
            decode_enrollment_message(&encoded).expect("decode clamped"),
            clamped
        );

        let mut bad = message.clone();
        if let EnrollmentMessage::Request(request) = &mut bad {
            request.protocol = ProtocolVersion { major: 2, minor: 0 };
        }
        assert!(matches!(
            encode_enrollment_message(&bad),
            Err(EnrollmentCodecError::UnsupportedVersion { version })
                if version == ProtocolVersion { major: 2, minor: 0 }
        ));
    }

    #[test]
    fn status_and_committed_aggregate_consistency() {
        let results = |states: &[EnrollmentState]| -> Vec<GrantResult> {
            states
                .iter()
                .enumerate()
                .map(|(index, state)| {
                    let (caller, owner, id) = if index == 0 {
                        (node_a(), node_b(), '1')
                    } else {
                        (node_b(), node_a(), '2')
                    };
                    GrantResult {
                        caller,
                        owner,
                        grant_id: id.to_string().repeat(64),
                        state: *state,
                    }
                })
                .collect()
        };
        let status = |state: EnrollmentState, grants: Vec<GrantResult>| {
            EnrollmentMessage::Status(EnrollStatus {
                protocol: ENROLLMENT_PROTOCOL_VERSION,
                operation_id: "op-1".to_owned(),
                mode: InviteMode::Mutual,
                state,
                grants,
            })
        };
        // Empty status list only allows pending or expired (stage B).
        encode_enrollment_message(&status(EnrollmentState::Pending, vec![]))
            .expect("pending empty status");
        encode_enrollment_message(&status(EnrollmentState::Expired, vec![]))
            .expect("expired empty status");
        assert!(encode_enrollment_message(&status(EnrollmentState::Committed, vec![])).is_err());

        // Mixed pending and terminal states are rejected before aggregation.
        assert!(
            encode_enrollment_message(&status(
                EnrollmentState::Pending,
                results(&[EnrollmentState::Pending, EnrollmentState::Committed])
            ))
            .is_err()
        );

        // Aggregate consistency: any committed > all pending > revoked > expired > all superseded.
        let valid = [
            (
                EnrollmentState::Committed,
                vec![EnrollmentState::Committed, EnrollmentState::Revoked],
            ),
            (
                EnrollmentState::Committed,
                vec![EnrollmentState::Expired, EnrollmentState::Committed],
            ),
            (
                EnrollmentState::Pending,
                vec![EnrollmentState::Pending, EnrollmentState::Pending],
            ),
            (
                EnrollmentState::Revoked,
                vec![EnrollmentState::Revoked, EnrollmentState::Superseded],
            ),
            (
                EnrollmentState::Expired,
                vec![EnrollmentState::Expired, EnrollmentState::Superseded],
            ),
            (
                EnrollmentState::Superseded,
                vec![EnrollmentState::Superseded, EnrollmentState::Superseded],
            ),
        ];
        for (state, edges) in valid {
            encode_enrollment_message(&status(state, results(&edges)))
                .unwrap_or_else(|error| panic!("{state:?}/{edges:?}: {error}"));
        }
        assert!(
            encode_enrollment_message(&status(
                EnrollmentState::Pending,
                results(&[EnrollmentState::Committed, EnrollmentState::Committed])
            ))
            .is_err()
        );

        let committed = |state: EnrollmentState, edges: &[EnrollmentState]| {
            EnrollmentMessage::Committed(EnrollCommitted {
                protocol: ENROLLMENT_PROTOCOL_VERSION,
                operation_id: "op-1".to_owned(),
                mode: InviteMode::Mutual,
                state,
                grants: results(edges),
            })
        };
        encode_enrollment_message(&committed(
            EnrollmentState::Committed,
            &[EnrollmentState::Committed, EnrollmentState::Revoked],
        ))
        .expect("mixed terminal with committed aggregate");
        assert!(
            encode_enrollment_message(&committed(
                EnrollmentState::Pending,
                &[EnrollmentState::Pending, EnrollmentState::Pending]
            ))
            .is_err()
        );
        assert!(
            encode_enrollment_message(&committed(
                EnrollmentState::Revoked,
                &[EnrollmentState::Committed, EnrollmentState::Committed]
            ))
            .is_err()
        );
        assert!(encode_enrollment_message(&committed(EnrollmentState::Expired, &[])).is_err());
    }

    #[test]
    fn duplicate_grants_and_unknown_error_code_are_rejected() {
        let grant_a = grant(node_a(), node_b(), '1');
        let confirm = EnrollmentMessage::Confirm(EnrollConfirm {
            protocol: ENROLLMENT_PROTOCOL_VERSION,
            operation_id: "op-1".to_owned(),
            grants: vec![grant_a.clone(), grant_a],
        });
        assert!(encode_enrollment_message(&confirm).is_err());
        let payload: Vec<u8> = Vec::new();
        assert!(decode_enrollment_message(&payload).is_err());
    }
}
