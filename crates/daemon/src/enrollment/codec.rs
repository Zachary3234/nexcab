//! Row loading, metadata parsing, and grant encoding/decoding helpers.

use rusqlite::{OptionalExtension, params};

use super::EnrollmentStore;
use super::types::{
    Direction, EnrollmentError, GrantRef, GrantResult, GrantState, InviteMode, OperationView,
};

pub(super) const INVITE_COLUMNS: &str =
    "nonce_hash, mode, expires_at, state, applicant, operation_id";

const OP_COLUMNS: &str = "id, applicant, applicant_key, state, mode, grants, result";

/// Allowed keys in persisted applicant-operation metadata.
const OPERATION_METADATA_KEYS: &[&str] = &[
    "issuer",
    "issuer_key",
    "address",
    "pin",
    "mode",
    "token_digest",
    "phase",
    "settlement",
    "offered_grant_id",
];

/// Parses persisted applicant-operation metadata with unique known keys and
/// validates the phase/unsettled marker.
///
/// Marked records must carry exactly one explicit valid `phase=unbound` or
/// `phase=prepared` and one `settlement=expired-unsettled` line. Duplicate,
/// unknown, or illegal entries are malformed and rejected instead of being
/// defaulted or overwritten by later lines.
pub(super) fn parse_operation_metadata(
    text: &str,
) -> Result<(std::collections::HashMap<String, String>, String, bool), EnrollmentError> {
    if is_legacy_result_token(text) {
        return Ok((
            std::collections::HashMap::new(),
            "prepared".to_owned(),
            false,
        ));
    }
    let mut metadata = std::collections::HashMap::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(EnrollmentError::Conflict(
                "malformed local operation metadata line".to_owned(),
            ));
        };
        if !OPERATION_METADATA_KEYS.contains(&name) {
            return Err(EnrollmentError::Conflict(format!(
                "unknown local operation metadata key {name:?}"
            )));
        }
        if metadata.insert(name.to_owned(), value.to_owned()).is_some() {
            return Err(EnrollmentError::Conflict(format!(
                "duplicate local operation metadata key {name:?}"
            )));
        }
    }
    let phases: Vec<&str> = metadata
        .get("phase")
        .map(String::as_str)
        .into_iter()
        .collect();
    let settlements: Vec<&str> = metadata
        .get("settlement")
        .map(String::as_str)
        .into_iter()
        .collect();
    if let Some(phase) = phases.first()
        && *phase != "unbound"
        && *phase != "prepared"
    {
        return Err(EnrollmentError::Conflict(format!(
            "invalid local operation phase {phase:?}"
        )));
    }
    if let Some(settlement) = settlements.first()
        && *settlement != "expired-unsettled"
    {
        return Err(EnrollmentError::Conflict(format!(
            "invalid local operation settlement {settlement:?}"
        )));
    }
    let marked = !settlements.is_empty();
    let phase = match phases.as_slice() {
        [phase] => (*phase).to_owned(),
        [] if marked => {
            return Err(EnrollmentError::Conflict(
                "unsettled local operation is missing explicit phase metadata".to_owned(),
            ));
        }
        [] => "prepared".to_owned(),
        _ => unreachable!(),
    };
    Ok((metadata, phase, marked))
}

fn is_legacy_result_token(text: &str) -> bool {
    !text.contains('=')
        && matches!(
            text,
            "" | "pending" | "committed" | "expired" | "revoked" | "superseded"
        )
}

/// Returns `text` with exactly one `key=value` line, preserving every other
/// metadata key once in its original order. Malformed existing metadata is
/// rejected before any rebuild so a write cannot silently repair corruption.
pub(super) fn with_metadata(text: &str, key: &str, value: &str) -> Result<String, EnrollmentError> {
    if !OPERATION_METADATA_KEYS.contains(&key) {
        return Err(EnrollmentError::Conflict(format!(
            "unknown local operation metadata key {key:?}"
        )));
    }
    if is_legacy_result_token(text) {
        return Err(EnrollmentError::Conflict(
            "cannot attach metadata to a non-metadata operation result".to_owned(),
        ));
    }
    parse_operation_metadata(text)?;
    let mut lines: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((name, old_value)) = line.split_once('=') else {
            return Err(EnrollmentError::Conflict(
                "malformed local operation metadata line".to_owned(),
            ));
        };
        if name == key {
            continue;
        }
        lines.push((name.to_owned(), old_value.to_owned()));
    }
    lines.push((key.to_owned(), value.to_owned()));
    Ok(lines
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Returns `text` without any `key` metadata entry. Malformed existing
/// metadata is rejected before any rebuild.
pub(super) fn without_metadata(text: &str, key: &str) -> Result<String, EnrollmentError> {
    if !OPERATION_METADATA_KEYS.contains(&key) {
        return Err(EnrollmentError::Conflict(format!(
            "unknown local operation metadata key {key:?}"
        )));
    }
    if is_legacy_result_token(text) {
        return Ok(text.to_owned());
    }
    parse_operation_metadata(text)?;
    let mut lines: Vec<(String, String)> = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(EnrollmentError::Conflict(
                "malformed local operation metadata line".to_owned(),
            ));
        };
        if name == key {
            continue;
        }
        lines.push((name.to_owned(), value.to_owned()));
    }
    Ok(lines
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Encodes a validated metadata map in a stable key order.
pub(super) fn encode_operation_metadata(
    metadata: &std::collections::HashMap<String, String>,
) -> Result<String, EnrollmentError> {
    for key in metadata.keys() {
        if !OPERATION_METADATA_KEYS.contains(&key.as_str()) {
            return Err(EnrollmentError::Conflict(format!(
                "unknown local operation metadata key {key:?}"
            )));
        }
    }
    let mut lines = Vec::new();
    for key in OPERATION_METADATA_KEYS {
        if let Some(value) = metadata.get(*key) {
            lines.push(format!("{key}={value}"));
        }
    }
    let encoded = lines.join("\n");
    // Reject unknown keys or invalid phase/settlement values before writing.
    parse_operation_metadata(&encoded)?;
    Ok(encoded)
}

/// Validates local/issuer pair directions against the invitation mode.
pub(super) fn validate_direction_for_mode(
    grants: &[GrantRef],
    local_node: &str,
    issuer_node: &str,
    mode: InviteMode,
) -> Result<(), EnrollmentError> {
    let mut local_to_issuer = 0usize;
    let mut issuer_to_local = 0usize;
    for grant in grants {
        if grant.caller == local_node && grant.owner == issuer_node {
            local_to_issuer += 1;
        } else if grant.caller == issuer_node && grant.owner == local_node {
            issuer_to_local += 1;
        } else {
            return Err(EnrollmentError::InvalidGrants(
                "grant edge does not match local/issuer pair".to_owned(),
            ));
        }
    }
    let valid = match mode {
        InviteMode::Outbound => local_to_issuer == 1 && issuer_to_local == 0,
        InviteMode::Mutual => local_to_issuer == 1 && issuer_to_local == 1,
    };
    if !valid {
        return Err(EnrollmentError::InvalidGrants(format!(
            "grant directions do not match {} mode",
            mode.as_str()
        )));
    }
    Ok(())
}

/// Clears the settlement marker while preserving operation metadata; legacy
/// non-metadata terminal tokens keep their old state-string behavior.
pub(super) fn settle_operation_result(
    old_result: &str,
    state: GrantState,
) -> Result<String, EnrollmentError> {
    if old_result.contains('=') {
        without_metadata(old_result, "settlement")
    } else if state == GrantState::Committed {
        Ok(old_result.to_owned())
    } else {
        Ok(state.as_str().to_owned())
    }
}

/// Computes the fixed-priority overall state of per-edge status results using
/// the protocol aggregation helper. Mixed pending/terminal or unclassifiable
/// lists are rejected.
pub(super) fn aggregate_grant_states(
    status: &[GrantResult],
) -> Result<GrantState, EnrollmentError> {
    let protocol_results: Vec<nexcab_protocol::enrollment::GrantResult> = status
        .iter()
        .map(|item| nexcab_protocol::enrollment::GrantResult {
            caller: item.grant.caller.clone(),
            owner: item.grant.owner.clone(),
            grant_id: item.grant.grant_id.clone(),
            state: match item.state {
                GrantState::Pending => nexcab_protocol::enrollment::EnrollmentState::Pending,
                GrantState::Committed => nexcab_protocol::enrollment::EnrollmentState::Committed,
                GrantState::Revoked => nexcab_protocol::enrollment::EnrollmentState::Revoked,
                GrantState::Expired => nexcab_protocol::enrollment::EnrollmentState::Expired,
                GrantState::Superseded => nexcab_protocol::enrollment::EnrollmentState::Superseded,
            },
        })
        .collect();
    let aggregate = nexcab_protocol::enrollment::aggregate_enrollment_state(&protocol_results)
        .map_err(|error| EnrollmentError::InvalidGrants(error.to_string()))?;
    Ok(match aggregate {
        nexcab_protocol::enrollment::EnrollmentState::Pending => GrantState::Pending,
        nexcab_protocol::enrollment::EnrollmentState::Committed => GrantState::Committed,
        nexcab_protocol::enrollment::EnrollmentState::Revoked => GrantState::Revoked,
        nexcab_protocol::enrollment::EnrollmentState::Expired => GrantState::Expired,
        nexcab_protocol::enrollment::EnrollmentState::Superseded => GrantState::Superseded,
    })
}

pub(super) struct StoredOp {
    pub(super) id: String,
    pub(super) applicant: String,
    pub(super) applicant_key: String,
    pub(super) state: GrantState,
    pub(super) mode: String,
    pub(super) grants: Vec<GrantResult>,
    pub(super) result: String,
}

fn parse_state(value: &str) -> rusqlite::Result<GrantState> {
    GrantState::parse(value).ok_or_else(|| {
        rusqlite::Error::InvalidColumnType(0, value.to_owned(), rusqlite::types::Type::Text)
    })
}

pub(super) fn view_for(op: &StoredOp) -> OperationView {
    OperationView {
        operation_id: op.id.clone(),
        mode: InviteMode::parse(&op.mode).unwrap_or(InviteMode::Outbound),
        state: op.state,
        grants: op.grants.clone(),
    }
}

pub(super) fn validate_grant_ref(grant: &GrantRef) -> Result<(), EnrollmentError> {
    for node in [&grant.caller, &grant.owner] {
        if node.len() != 64
            || !node
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(EnrollmentError::InvalidGrants(
                "caller/owner must be 64 lowercase hex".to_owned(),
            ));
        }
    }
    if grant.grant_id.len() != 64
        || !grant
            .grant_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(EnrollmentError::InvalidGrants(
            "grant_id must be 64 lowercase hex".to_owned(),
        ));
    }
    if grant.caller == grant.owner {
        return Err(EnrollmentError::InvalidGrants(
            "caller and owner must differ".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn edge_direction_local(
    local_node: &str,
    grant: &GrantRef,
) -> Result<Direction, EnrollmentError> {
    if grant.owner == local_node && grant.caller != local_node {
        Ok(Direction::Inbound)
    } else if grant.caller == local_node && grant.owner != local_node {
        Ok(Direction::Outbound)
    } else {
        Err(EnrollmentError::InvalidGrants(
            "grant must reference exactly one local endpoint".to_owned(),
        ))
    }
}

pub(super) fn encode_grants(grants: &[GrantResult]) -> String {
    let mut out = String::new();
    for item in grants {
        use std::fmt::Write as _;
        let _ = writeln!(
            &mut out,
            "{},{},{},{}",
            item.grant.caller,
            item.grant.owner,
            item.grant.grant_id,
            item.state.as_str()
        );
    }
    out
}

pub(super) fn decode_grants(text: &str) -> Result<Vec<GrantResult>, rusqlite::Error> {
    let mut out = Vec::new();
    for line in text.lines() {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.splitn(4, ',').collect();
        if parts.len() != 4 {
            return Err(rusqlite::Error::InvalidColumnType(
                0,
                line.to_owned(),
                rusqlite::types::Type::Text,
            ));
        }
        let Some(state) = GrantState::parse(parts[3]) else {
            return Err(rusqlite::Error::InvalidColumnType(
                0,
                line.to_owned(),
                rusqlite::types::Type::Text,
            ));
        };
        out.push(GrantResult {
            grant: GrantRef {
                caller: parts[0].to_owned(),
                owner: parts[1].to_owned(),
                grant_id: parts[2].to_owned(),
            },
            state,
        });
    }
    Ok(out)
}

impl EnrollmentStore {
    pub(super) fn load_op(
        tx: &rusqlite::Transaction<'_>,
        operation_id: &str,
    ) -> Result<Option<StoredOp>, EnrollmentError> {
        tx.query_row(
            &format!("SELECT {OP_COLUMNS} FROM enrollment_operations WHERE id = ?1"),
            params![operation_id],
            |row| {
                Ok(StoredOp {
                    id: row.get(0)?,
                    applicant: row.get(1)?,
                    applicant_key: row.get(2)?,
                    state: parse_state(&row.get::<_, String>(3)?)?,
                    mode: row.get::<_, String>(4)?,
                    grants: decode_grants(&row.get::<_, String>(5)?)?,
                    result: row.get(6)?,
                })
            },
        )
        .optional()
        .map_err(EnrollmentError::from)
    }

    pub(super) fn invite_for_op(
        tx: &rusqlite::Transaction<'_>,
        operation_id: &str,
    ) -> Result<Option<(String, i64, String, String)>, EnrollmentError> {
        Ok(tx
            .query_row(
                "SELECT nonce_hash, expires_at, state, mode FROM invites WHERE operation_id = ?1",
                params![operation_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?)
    }
}
