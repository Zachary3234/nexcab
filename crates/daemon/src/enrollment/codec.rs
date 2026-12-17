//! Row loading, metadata parsing, and grant encoding/decoding helpers.

use rusqlite::{OptionalExtension, params};

use super::EnrollmentStore;
use super::types::{
    Direction, EnrollmentError, GrantRef, GrantResult, GrantState, InviteMode, OperationView,
};

pub(super) const INVITE_COLUMNS: &str =
    "nonce_hash, mode, expires_at, state, applicant, operation_id";

const OP_COLUMNS: &str = "id, applicant, applicant_key, state, mode, grants, result";

pub(super) fn parse_metadata(text: &str) -> std::collections::HashMap<String, String> {
    let mut map = std::collections::HashMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('=') {
            map.insert(key.to_owned(), value.to_owned());
        }
    }
    map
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
