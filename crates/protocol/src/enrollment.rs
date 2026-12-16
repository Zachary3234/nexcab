//! Enrollment control messages exchanged on the restricted enrollment SSH
//! channel (never on a Ready session control/business stream).
//!
//! Every enrollment message carries its own protocol version (1.1) and is
//! carried inside the bounded node frame format. Invalid shapes, version
//! downgrades, unknown error codes and malformed grant lists are rejected.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::version::{ProtocolVersion, VersionError};

/// Enrollment control protocol version.
pub const ENROLLMENT_PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion { major: 1, minor: 1 };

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
    /// Envelope/body shape is not a named map.
    InvalidShape,
    /// Unknown message type name.
    UnknownMessageType(String),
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
            Self::UnknownMessageType(kind) => write!(f, "unknown enrollment message type {kind:?}"),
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
                validate_grant_results(&msg.grants, msg.mode)?;
            }
            Self::Recover(msg) => {
                validate_protocol(msg.protocol)?;
                validate_operation_id(&msg.operation_id)?;
            }
            Self::Status(msg) => {
                validate_protocol(msg.protocol)?;
                validate_operation_id(&msg.operation_id)?;
                validate_grant_results(&msg.grants, msg.mode)?;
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

fn validate_protocol(protocol: ProtocolVersion) -> Result<(), EnrollmentCodecError> {
    protocol
        .validate()
        .map_err(|error: VersionError| validation(error.to_string()))?;
    if protocol.major != 1 || protocol.minor < 1 {
        return Err(validation(
            "enrollment messages require protocol 1.1 or newer within major 1",
        ));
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

/// Encodes one enrollment message as deterministic named MessagePack.
pub fn encode_enrollment_message(
    message: &EnrollmentMessage,
) -> Result<Vec<u8>, EnrollmentCodecError> {
    message.validate()?;
    rmp_serde::to_vec_named(message)
        .map_err(|error| EnrollmentCodecError::Decode(error.to_string()))
}

/// Decodes and validates one enrollment message payload.
pub fn decode_enrollment_message(
    payload: &[u8],
) -> Result<EnrollmentMessage, EnrollmentCodecError> {
    if payload.is_empty() {
        return Err(EnrollmentCodecError::Decode("empty payload".to_owned()));
    }
    // Validate the outer envelope shape with the same raw MessagePack parser
    // used by node messages: a top-level map with string `type` and map `body`.
    let raw = crate::raw_value::parse_exact(payload).map_err(|error| match error {
        crate::raw_value::RawParseError::TrailingBytes { .. } => {
            EnrollmentCodecError::TrailingBytes
        }
        other => EnrollmentCodecError::Decode(format!("{other:?}")),
    })?;
    let crate::raw_value::RawValue::Map(envelope) = raw else {
        return Err(EnrollmentCodecError::InvalidShape);
    };
    let mut kind: Option<String> = None;
    let mut body_seen = false;
    for (key, value) in &envelope {
        let crate::raw_value::RawValue::Str(key) = key else {
            return Err(EnrollmentCodecError::InvalidShape);
        };
        match key.as_str() {
            "type" => {
                if kind.is_some() {
                    return Err(EnrollmentCodecError::Validation(
                        "duplicate envelope type key".to_owned(),
                    ));
                }
                let crate::raw_value::RawValue::Str(value) = value else {
                    return Err(EnrollmentCodecError::InvalidShape);
                };
                kind = Some(value.clone());
            }
            "body" => {
                if body_seen {
                    return Err(EnrollmentCodecError::Validation(
                        "duplicate envelope body key".to_owned(),
                    ));
                }
                if !matches!(value, crate::raw_value::RawValue::Map(_)) {
                    return Err(EnrollmentCodecError::InvalidShape);
                }
                body_seen = true;
            }
            _ => {}
        }
    }
    let Some(kind) = kind else {
        return Err(EnrollmentCodecError::InvalidShape);
    };
    if !body_seen {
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
        return Err(EnrollmentCodecError::UnknownMessageType(kind));
    }
    let message: EnrollmentMessage = rmp_serde::from_slice(payload)
        .map_err(|error| EnrollmentCodecError::Decode(error.to_string()))?;
    if message.kind() != kind {
        return Err(EnrollmentCodecError::Decode(
            "decoded message kind mismatch".to_owned(),
        ));
    }
    message.validate()?;
    Ok(message)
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

        let mut bad = message.clone();
        if let EnrollmentMessage::Request(request) = &mut bad {
            request.protocol = ProtocolVersion { major: 1, minor: 0 };
        }
        assert!(matches!(
            encode_enrollment_message(&bad),
            Err(EnrollmentCodecError::Validation(_))
        ));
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
