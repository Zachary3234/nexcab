//! Tokenizer and strict DDL template matcher for the complete v1 schema.
//!
//! Every expected table, index, check constraint and column order is compared
//! at token level. Whitespace, SQL comments and keyword case differences are
//! ignored; any extra or missing token (including named constraints, defaults,
//! collations, generated columns, `WITHOUT ROWID`, `STRICT`, or trailing
//! clauses) is rejected.

/// Tokenized form of a SQLite DDL statement.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// Unquoted keyword/identifier or quoted identifier, normalized to ASCII
    /// lower case.
    Word(String),
    /// String literal content (case sensitive).
    String(String),
    /// Numeric literal text.
    Number(String),
    /// Single punctuation/operator token.
    Punct(String),
}

impl Token {
    fn describe(&self) -> String {
        match self {
            Self::Word(text) => text.clone(),
            Self::String(text) => format!("'{text}'"),
            Self::Number(text) => text.clone(),
            Self::Punct(text) => text.clone(),
        }
    }
}

/// Canonical DDL for each approved table. These strings mirror the production
/// migration script and are compared token-for-token against stored catalog SQL.
const CANONICAL_TABLES: [(&str, &str); 13] = [
    (
        "local_identity",
        "CREATE TABLE local_identity (node_id TEXT PRIMARY KEY NOT NULL)",
    ),
    (
        "local_aliases",
        "CREATE TABLE local_aliases (node_id TEXT PRIMARY KEY NOT NULL, alias TEXT NOT NULL)",
    ),
    (
        "directory_snapshots",
        "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
    ),
    (
        "peers",
        "CREATE TABLE peers (node_id TEXT PRIMARY KEY NOT NULL, key TEXT NOT NULL, name TEXT NOT NULL, addresses TEXT NOT NULL)",
    ),
    (
        "relations",
        "CREATE TABLE relations (peer TEXT NOT NULL, direction TEXT NOT NULL CHECK (direction IN ('outbound', 'inbound')), state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'offline', 'revoked', 'expired', 'superseded')), epoch INTEGER NOT NULL CHECK (epoch >= 0), grant_id TEXT NOT NULL, operation_id TEXT NOT NULL, PRIMARY KEY (peer, direction))",
    ),
    (
        "invites",
        "CREATE TABLE invites (nonce_hash TEXT PRIMARY KEY NOT NULL, mode TEXT NOT NULL CHECK (mode IN ('outbound', 'mutual')), expires_at INTEGER NOT NULL, state TEXT NOT NULL CHECK (state IN ('pending', 'consumed', 'expired')), applicant TEXT, operation_id TEXT)",
    ),
    (
        "enrollment_operations",
        "CREATE TABLE enrollment_operations (id TEXT PRIMARY KEY NOT NULL, applicant TEXT NOT NULL, applicant_key TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('pending', 'committed', 'revoked', 'expired', 'superseded')), mode TEXT NOT NULL CHECK (mode IN ('outbound', 'mutual')), grants TEXT NOT NULL, result TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)",
    ),
    (
        "grant_tombstones",
        "CREATE TABLE grant_tombstones (grant_id TEXT PRIMARY KEY NOT NULL, caller TEXT NOT NULL, owner TEXT NOT NULL, operation_id TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('revoked', 'expired', 'superseded')))",
    ),
    (
        "local_directory_publications",
        "CREATE TABLE local_directory_publications (node_id TEXT PRIMARY KEY NOT NULL, version INTEGER NOT NULL CHECK (version >= 1), digest TEXT NOT NULL, snapshot BLOB NOT NULL)",
    ),
    (
        "remote_directory_watermarks",
        "CREATE TABLE remote_directory_watermarks (source_node_id TEXT PRIMARY KEY NOT NULL, version INTEGER NOT NULL CHECK (version >= 1), digest TEXT NOT NULL)",
    ),
    (
        "remote_directory_projections",
        "CREATE TABLE remote_directory_projections (source_node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL CHECK (version >= 1), grant_id TEXT NOT NULL, snapshot BLOB NOT NULL)",
    ),
    (
        "peer_dial_addresses",
        "CREATE TABLE peer_dial_addresses (peer TEXT PRIMARY KEY NOT NULL, addresses TEXT NOT NULL, updated_at INTEGER NOT NULL)",
    ),
    (
        "tcp_mappings",
        "CREATE TABLE tcp_mappings (source_node_id TEXT NOT NULL, entry_id TEXT NOT NULL, grant_id TEXT NOT NULL, assigned_port INTEGER, mode TEXT NOT NULL CHECK (mode IN ('auto', 'manual')), state TEXT NOT NULL CHECK (state IN ('active', 'unallocated', 'conflict')), last_error TEXT, updated_at INTEGER NOT NULL, PRIMARY KEY (source_node_id, entry_id), CHECK (assigned_port IS NULL OR (assigned_port >= 1 AND assigned_port <= 65535)), CHECK (mode = 'auto' OR assigned_port IS NOT NULL), CHECK ((state = 'unallocated') = (assigned_port IS NULL)))",
    ),
];

/// Canonical partial unique TCP mapping index definition.
pub(super) const TCP_MAPPINGS_PORT_INDEX_DDL: &str = "CREATE UNIQUE INDEX tcp_mappings_port_unique ON tcp_mappings (assigned_port) WHERE assigned_port IS NOT NULL";
pub(super) const LOCAL_ALIASES_INDEX_DDL: &str =
    "CREATE UNIQUE INDEX local_aliases_alias_unique ON local_aliases(alias COLLATE NOCASE)";

fn tokenize(sql: &str) -> Result<Vec<Token>, String> {
    let bytes = sql.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if byte == b'-' && index + 1 < bytes.len() && bytes[index + 1] == b'-' {
            index += 2;
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            continue;
        }
        if byte == b'/' && index + 1 < bytes.len() && bytes[index + 1] == b'*' {
            index += 2;
            let mut closed = false;
            while index + 1 < bytes.len() {
                if bytes[index] == b'*' && bytes[index + 1] == b'/' {
                    index += 2;
                    closed = true;
                    break;
                }
                index += 1;
            }
            if !closed {
                return Err("unterminated block comment".to_owned());
            }
            continue;
        }
        match byte {
            b'(' | b')' | b',' => {
                tokens.push(Token::Punct((byte as char).to_string()));
                index += 1;
            }
            b'=' | b'<' | b'>' | b'!' => {
                let start = index;
                index += 1;
                if index < bytes.len() && bytes[index] == b'=' {
                    index += 1;
                }
                tokens.push(Token::Punct(sql[start..index].to_owned()));
            }
            b'"' | b'`' => {
                let quote = byte;
                index += 1;
                let mut text = String::new();
                let mut closed = false;
                while index < bytes.len() {
                    if bytes[index] == quote {
                        if index + 1 < bytes.len() && bytes[index + 1] == quote {
                            text.push(quote as char);
                            index += 2;
                            continue;
                        }
                        index += 1;
                        closed = true;
                        break;
                    }
                    let character = sql[index..]
                        .chars()
                        .next()
                        .expect("index is at a character boundary");
                    text.push(character);
                    index += character.len_utf8();
                }
                if !closed {
                    return Err("unterminated quoted identifier".to_owned());
                }
                tokens.push(Token::Word(text.to_ascii_lowercase()));
            }
            b'[' => {
                index += 1;
                let mut text = String::new();
                let mut closed = false;
                while index < bytes.len() {
                    if bytes[index] == b']' {
                        index += 1;
                        closed = true;
                        break;
                    }
                    let character = sql[index..]
                        .chars()
                        .next()
                        .expect("index is at a character boundary");
                    text.push(character);
                    index += character.len_utf8();
                }
                if !closed {
                    return Err("unterminated bracket-quoted identifier".to_owned());
                }
                tokens.push(Token::Word(text.to_ascii_lowercase()));
            }
            b'\'' => {
                index += 1;
                let mut text = String::new();
                let mut closed = false;
                while index < bytes.len() {
                    if bytes[index] == b'\'' {
                        if index + 1 < bytes.len() && bytes[index + 1] == b'\'' {
                            text.push('\'');
                            index += 2;
                            continue;
                        }
                        index += 1;
                        closed = true;
                        break;
                    }
                    let character = sql[index..]
                        .chars()
                        .next()
                        .expect("index is at a character boundary");
                    text.push(character);
                    index += character.len_utf8();
                }
                if !closed {
                    return Err("unterminated string literal".to_owned());
                }
                tokens.push(Token::String(text));
            }
            byte if byte.is_ascii_digit() => {
                let start = index;
                index += 1;
                while index < bytes.len() && bytes[index].is_ascii_digit() {
                    index += 1;
                }
                tokens.push(Token::Number(sql[start..index].to_owned()));
            }
            byte if byte.is_ascii_alphabetic() || byte == b'_' => {
                let start = index;
                index += 1;
                while index < bytes.len()
                    && (bytes[index].is_ascii_alphanumeric()
                        || bytes[index] == b'_'
                        || bytes[index] == b'$')
                {
                    index += 1;
                }
                tokens.push(Token::Word(sql[start..index].to_ascii_lowercase()));
            }
            _ => {
                return Err(format!(
                    "unsupported token starting with {:?}",
                    byte as char
                ));
            }
        }
    }
    Ok(tokens)
}

fn compare_tokens(expected: &[Token], actual: &[Token]) -> Result<(), String> {
    let mut index = 0;
    while index < expected.len() && index < actual.len() {
        if expected[index] != actual[index] {
            return Err(format!(
                "expected {}, found {} at token {}",
                expected[index].describe(),
                actual[index].describe(),
                index
            ));
        }
        index += 1;
    }
    if index < expected.len() {
        return Err(format!(
            "definition ended early; expected {}",
            expected[index].describe()
        ));
    }
    if index < actual.len() {
        return Err(format!(
            "unexpected trailing token {}",
            actual[index].describe()
        ));
    }
    Ok(())
}

/// Matches one stored table definition against its complete v1 template.
pub(super) fn match_table_template(table: &str, sql: &str) -> Result<(), String> {
    let Some((_, canonical)) = CANONICAL_TABLES
        .iter()
        .find(|(candidate, _)| *candidate == table)
    else {
        return Err(format!("no v1 template for table {table}"));
    };
    let expected = tokenize(canonical)?;
    let actual = tokenize(sql)?;
    compare_tokens(&expected, &actual)
}

/// Matches the stored TCP mapping partial unique index definition.
pub(super) fn match_tcp_mapping_index_template(sql: &str) -> Result<(), String> {
    let expected = tokenize(TCP_MAPPINGS_PORT_INDEX_DDL)?;
    let actual = tokenize(sql)?;
    compare_tokens(&expected, &actual)
}

/// Matches the stored local alias unique index definition.
pub(super) fn match_local_aliases_index_template(sql: &str) -> Result<(), String> {
    let expected = tokenize(LOCAL_ALIASES_INDEX_DDL)?;
    let actual = tokenize(sql)?;
    compare_tokens(&expected, &actual)
}

/// Returns whether `table` is part of the complete v1 schema.
pub(super) fn is_known_table(table: &str) -> bool {
    CANONICAL_TABLES
        .iter()
        .any(|(candidate, _)| *candidate == table)
}

#[cfg(test)]
mod tests {
    use super::{is_known_table, match_table_template, match_tcp_mapping_index_template};

    #[test]
    fn templates_match_canonical_and_whitespace_comment_variants() {
        assert!(
            match_table_template(
                "local_identity",
                "create table \"local_identity\" (\"node_id\" text primary key not null)"
            )
            .is_ok()
        );
        assert!(match_table_template(
            "tcp_mappings",
            "CREATE TABLE tcp_mappings (-- comment\n source_node_id TEXT NOT NULL, entry_id TEXT NOT NULL, grant_id TEXT NOT NULL, assigned_port INTEGER, mode TEXT NOT NULL CHECK (mode IN ('auto', 'manual')), state TEXT NOT NULL CHECK (state IN ('active', 'unallocated', 'conflict')), last_error TEXT, updated_at INTEGER NOT NULL, PRIMARY KEY (source_node_id, entry_id), CHECK (assigned_port IS NULL OR (assigned_port >= 1 AND assigned_port <= 65535)), CHECK (mode = 'auto' OR assigned_port IS NOT NULL), CHECK ((state = 'unallocated') = (assigned_port IS NULL)))"
        )
        .is_ok());
        assert!(match_tcp_mapping_index_template(
            "CREATE UNIQUE INDEX tcp_mappings_port_unique ON tcp_mappings (assigned_port) WHERE assigned_port IS NOT NULL"
        )
        .is_ok());
        assert!(is_known_table("local_identity"));
        assert!(!is_known_table("relations_extra"));
    }

    #[test]
    fn templates_reject_extra_missing_or_named_constraint_variants() {
        let rejected = [
            "CREATE TABLE local_identity (node_id TEXT PRIMARY KEY NOT NULL, extra TEXT)",
            "CREATE TABLE local_identity (node_id TEXT UNIQUE NOT NULL)",
            "CREATE TABLE local_identity (node_id TEXT PRIMARY KEY NOT NULL) WITHOUT ROWID",
            "CREATE TABLE local_identity (node_id TEXT PRIMARY KEY NOT NULL) STRICT",
            "CREATE TABLE local_identity (node_id TEXT PRIMARY KEY NOT NULL, CHECK (length(node_id) = 64))",
            "CREATE TABLE local_identity (node_id TEXT PRIMARY KEY NOT NULL DEFAULT 'x')",
            "CREATE TABLE local_identity (node_id TEXT COLLATE NOCASE PRIMARY KEY NOT NULL)",
            "CREATE TABLE local_identity (node_id TEXT CONSTRAINT pk PRIMARY KEY NOT NULL)",
            "CREATE TABLE local_identity (node_id TEXT PRIMARY KEY ON CONFLICT REPLACE NOT NULL)",
            "CREATE TABLE local_identity (node_id TEXT PRIMARY KEY NOT NULL);",
        ];
        for sql in rejected {
            assert!(
                match_table_template("local_identity", sql).is_err(),
                "expected rejection: {sql}"
            );
        }
        let rejected_tcp = [
            "CREATE TABLE tcp_mappings (source_node_id TEXT NOT NULL, entry_id TEXT NOT NULL, grant_id TEXT NOT NULL, assigned_port INTEGER, mode TEXT NOT NULL CHECK (mode IN ('auto', 'manual')), state TEXT NOT NULL CHECK (state IN ('active', 'unallocated', 'conflict')), last_error TEXT, updated_at INTEGER NOT NULL, PRIMARY KEY (source_node_id, entry_id), CHECK (assigned_port IS NULL OR (assigned_port >= 1 AND assigned_port <= 65535)), CHECK (mode = 'auto' OR assigned_port IS NOT NULL))",
            "CREATE TABLE tcp_mappings (source_node_id TEXT NOT NULL, entry_id TEXT NOT NULL, grant_id TEXT NOT NULL, assigned_port INTEGER, mode TEXT NOT NULL CHECK (mode IN ('auto', 'manual')), state TEXT NOT NULL CHECK (state IN ('active', 'unallocated', 'conflict')), last_error TEXT, updated_at INTEGER NOT NULL, PRIMARY KEY (source_node_id, entry_id), CHECK (assigned_port IS NULL OR (assigned_port >= 1 AND assigned_port <= 65535)), CHECK (mode = 'auto' OR assigned_port IS NOT NULL), CHECK ((state = 'unallocated') = (assigned_port IS NULL)), CHECK (0))",
            "CREATE TABLE tcp_mappings (source_node_id TEXT NOT NULL, entry_id TEXT NOT NULL, grant_id TEXT NOT NULL, assigned_port INTEGER, mode TEXT NOT NULL CHECK (mode IN ('auto', 'manual')), state TEXT NOT NULL CHECK (state IN ('active', 'unallocated', 'conflict')), last_error TEXT, updated_at INTEGER NOT NULL, CONSTRAINT pk PRIMARY KEY (source_node_id, entry_id), CHECK (assigned_port IS NULL OR (assigned_port >= 1 AND assigned_port <= 65535)), CHECK (mode = 'auto' OR assigned_port IS NOT NULL), CHECK ((state = 'unallocated') = (assigned_port IS NULL)))",
        ];
        for sql in rejected_tcp {
            assert!(match_table_template("tcp_mappings", sql).is_err());
        }
        assert!(
            match_tcp_mapping_index_template(
                "CREATE UNIQUE INDEX tcp_mappings_port_unique ON tcp_mappings (assigned_port)"
            )
            .is_err()
        );
    }
}
