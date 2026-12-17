//! Tokenizer and matcher for the three approved directory snapshot DDL templates.

use super::DIRECTORY_SNAPSHOTS_TABLE;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SnapshotTemplate {
    InlinePrimaryKey,
    InlineUnique,
    TableUnique,
}

impl SnapshotTemplate {
    pub(super) fn expected_pk_flag(self) -> i64 {
        match self {
            Self::InlinePrimaryKey => 1,
            Self::InlineUnique | Self::TableUnique => 0,
        }
    }

    pub(super) fn expected_index_origin(self) -> &'static str {
        match self {
            Self::InlinePrimaryKey => "pk",
            Self::InlineUnique | Self::TableUnique => "u",
        }
    }
}

/// Supported SQLite keywords that cannot be used as bare constraint names.
const SQLITE_KEYWORDS: &[&str] = &[
    "ABORT",
    "ACTION",
    "ADD",
    "AFTER",
    "ALL",
    "ALTER",
    "ALWAYS",
    "ANALYZE",
    "AND",
    "AS",
    "ASC",
    "ATTACH",
    "AUTOINCREMENT",
    "BEFORE",
    "BEGIN",
    "BETWEEN",
    "BY",
    "CASCADE",
    "CASE",
    "CAST",
    "CHECK",
    "COLLATE",
    "COLUMN",
    "COMMIT",
    "CONFLICT",
    "CONSTRAINT",
    "CREATE",
    "CROSS",
    "CURRENT",
    "CURRENT_DATE",
    "CURRENT_TIME",
    "CURRENT_TIMESTAMP",
    "DATABASE",
    "DEFAULT",
    "DEFERRABLE",
    "DEFERRED",
    "DELETE",
    "DESC",
    "DETACH",
    "DISTINCT",
    "DO",
    "DROP",
    "EACH",
    "ELSE",
    "END",
    "ESCAPE",
    "EXCEPT",
    "EXCLUDE",
    "EXCLUSIVE",
    "EXISTS",
    "EXPLAIN",
    "FAIL",
    "FILTER",
    "FIRST",
    "FOLLOWING",
    "FOR",
    "FOREIGN",
    "FROM",
    "FULL",
    "GENERATED",
    "GLOB",
    "GROUP",
    "GROUPS",
    "HAVING",
    "IF",
    "IGNORE",
    "IMMEDIATE",
    "IN",
    "INDEX",
    "INDEXED",
    "INITIALLY",
    "INNER",
    "INSERT",
    "INSTEAD",
    "INTERSECT",
    "INTO",
    "IS",
    "ISNULL",
    "JOIN",
    "KEY",
    "LAST",
    "LEFT",
    "LIKE",
    "LIMIT",
    "MATCH",
    "MATERIALIZED",
    "NATURAL",
    "NO",
    "NOT",
    "NOTHING",
    "NOTNULL",
    "NULL",
    "NULLS",
    "OF",
    "OFFSET",
    "ON",
    "OR",
    "ORDER",
    "OTHERS",
    "OUTER",
    "OVER",
    "PARTITION",
    "PLAN",
    "PRAGMA",
    "PRECEDING",
    "PRIMARY",
    "QUERY",
    "RAISE",
    "RANGE",
    "RECURSIVE",
    "REFERENCES",
    "REGEXP",
    "REINDEX",
    "RELEASE",
    "RENAME",
    "REPLACE",
    "RESTRICT",
    "RETURNING",
    "RIGHT",
    "ROLLBACK",
    "ROW",
    "ROWS",
    "SAVEPOINT",
    "SELECT",
    "SET",
    "TABLE",
    "TEMP",
    "TEMPORARY",
    "THEN",
    "TIES",
    "TO",
    "TRANSACTION",
    "TRIGGER",
    "UNBOUNDED",
    "UNION",
    "UNIQUE",
    "UPDATE",
    "USING",
    "VACUUM",
    "VALUES",
    "VIEW",
    "VIRTUAL",
    "WHEN",
    "WHERE",
    "WINDOW",
    "WITH",
    "WITHOUT",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum TemplateToken {
    Word { text: String, quoted: bool },
    OpenParen,
    CloseParen,
    Comma,
}

impl TemplateToken {
    fn display(&self) -> String {
        match self {
            Self::Word { text, quoted } => {
                if *quoted {
                    format!("\"{text}\"")
                } else {
                    text.clone()
                }
            }
            Self::OpenParen => "(".to_owned(),
            Self::CloseParen => ")".to_owned(),
            Self::Comma => ",".to_owned(),
        }
    }
}

/// Tokenizes SQLite DDL, skipping whitespace, line comments, and block comments.
///
/// Double-quoted and backtick-quoted identifiers support doubled-quote escapes;
/// bracket-quoted identifiers end at the closing bracket. Single-quoted string
/// literals and unknown punctuation are rejected.
fn tokenize_template(sql: &str) -> Result<Vec<TemplateToken>, String> {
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
            b'(' => {
                tokens.push(TemplateToken::OpenParen);
                index += 1;
            }
            b')' => {
                tokens.push(TemplateToken::CloseParen);
                index += 1;
            }
            b',' => {
                tokens.push(TemplateToken::Comma);
                index += 1;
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
                tokens.push(TemplateToken::Word { text, quoted: true });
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
                tokens.push(TemplateToken::Word { text, quoted: true });
            }
            b'\'' => return Err("single-quoted tokens are not supported".to_owned()),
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
                tokens.push(TemplateToken::Word {
                    text: sql[start..index].to_owned(),
                    quoted: false,
                });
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

struct TemplateCursor {
    tokens: Vec<TemplateToken>,
    position: usize,
}

impl TemplateCursor {
    fn new(tokens: Vec<TemplateToken>) -> Self {
        Self {
            tokens,
            position: 0,
        }
    }

    fn peek(&self) -> Option<&TemplateToken> {
        self.tokens.get(self.position)
    }

    fn next_display(&self) -> String {
        self.peek()
            .map(TemplateToken::display)
            .unwrap_or_else(|| "end of definition".to_owned())
    }

    fn expect_keyword(&mut self, keyword: &str) -> Result<(), String> {
        match self.peek() {
            Some(TemplateToken::Word {
                text,
                quoted: false,
            }) if text.eq_ignore_ascii_case(keyword) => {
                self.position += 1;
                Ok(())
            }
            _ => Err(format!(
                "expected keyword {keyword}, found {}",
                self.next_display()
            )),
        }
    }

    fn expect_fixed_name(&mut self, expected: &str) -> Result<(), String> {
        match self.peek() {
            Some(TemplateToken::Word { text, .. }) if text == expected => {
                self.position += 1;
                Ok(())
            }
            _ => Err(format!(
                "expected identifier {expected}, found {}",
                self.next_display()
            )),
        }
    }

    fn expect_punctuation(
        &mut self,
        token: TemplateToken,
        description: &str,
    ) -> Result<(), String> {
        if self.peek() == Some(&token) {
            self.position += 1;
            Ok(())
        } else {
            Err(format!(
                "expected {description}, found {}",
                self.next_display()
            ))
        }
    }

    fn next_is_keyword(&self, keyword: &str) -> bool {
        matches!(
            self.peek(),
            Some(TemplateToken::Word {
                text,
                quoted: false
            }) if text.eq_ignore_ascii_case(keyword)
        )
    }

    fn consume_constraint_name(&mut self) -> Result<(), String> {
        match self.peek() {
            Some(TemplateToken::Word { text, quoted }) => {
                if text.is_empty() {
                    return Err("constraint name must not be empty".to_owned());
                }
                if !quoted
                    && SQLITE_KEYWORDS
                        .iter()
                        .any(|kw| kw.eq_ignore_ascii_case(text))
                {
                    return Err(format!(
                        "constraint name cannot be a bare SQL keyword: {text}"
                    ));
                }
                self.position += 1;
                Ok(())
            }
            _ => Err(format!(
                "expected constraint name, found {}",
                self.next_display()
            )),
        }
    }

    fn finish(&self) -> Result<(), String> {
        if self.position == self.tokens.len() {
            Ok(())
        } else {
            Err(format!("unexpected trailing token {}", self.next_display()))
        }
    }
}

/// Matches a stored table definition against the three approved templates.
///
/// Fixed object names are matched case-sensitively in lower case; SQL keywords
/// and declared type names are matched ASCII case-insensitively. Quoted
/// identifiers are accepted for names (double quotes and backticks handle
/// doubled-escape sequences, brackets end at `]`); bare identifiers consume
/// `$` as a subsequent character so names like `abc$check` are not split.
pub(super) fn match_directory_snapshots_template(sql: &str) -> Result<SnapshotTemplate, String> {
    let tokens = tokenize_template(sql)?;
    let mut cursor = TemplateCursor::new(tokens);

    cursor.expect_keyword("CREATE")?;
    cursor.expect_keyword("TABLE")?;
    cursor.expect_fixed_name(DIRECTORY_SNAPSHOTS_TABLE)?;
    cursor.expect_punctuation(TemplateToken::OpenParen, "(")?;
    cursor.expect_fixed_name("node_id")?;
    cursor.expect_keyword("TEXT")?;

    let template = if cursor.next_is_keyword("PRIMARY") {
        cursor.expect_keyword("PRIMARY")?;
        cursor.expect_keyword("KEY")?;
        cursor.expect_keyword("NOT")?;
        cursor.expect_keyword("NULL")?;
        SnapshotTemplate::InlinePrimaryKey
    } else {
        cursor.expect_keyword("NOT")?;
        cursor.expect_keyword("NULL")?;
        if cursor.next_is_keyword("CONSTRAINT") {
            cursor.expect_keyword("CONSTRAINT")?;
            cursor.consume_constraint_name()?;
            cursor.expect_keyword("UNIQUE")?;
            SnapshotTemplate::InlineUnique
        } else if cursor.next_is_keyword("UNIQUE") {
            cursor.expect_keyword("UNIQUE")?;
            SnapshotTemplate::InlineUnique
        } else {
            SnapshotTemplate::TableUnique
        }
    };

    cursor.expect_punctuation(TemplateToken::Comma, ",")?;
    cursor.expect_fixed_name("node_name")?;
    cursor.expect_keyword("TEXT")?;
    cursor.expect_keyword("NOT")?;
    cursor.expect_keyword("NULL")?;
    cursor.expect_punctuation(TemplateToken::Comma, ",")?;
    cursor.expect_fixed_name("version")?;
    cursor.expect_keyword("INTEGER")?;
    cursor.expect_keyword("NOT")?;
    cursor.expect_keyword("NULL")?;
    cursor.expect_punctuation(TemplateToken::Comma, ",")?;
    cursor.expect_fixed_name("snapshot")?;
    cursor.expect_keyword("BLOB")?;
    cursor.expect_keyword("NOT")?;
    cursor.expect_keyword("NULL")?;

    if template == SnapshotTemplate::TableUnique {
        cursor.expect_punctuation(TemplateToken::Comma, ",")?;
        if cursor.next_is_keyword("CONSTRAINT") {
            cursor.expect_keyword("CONSTRAINT")?;
            cursor.consume_constraint_name()?;
        }
        cursor.expect_keyword("UNIQUE")?;
        cursor.expect_punctuation(TemplateToken::OpenParen, "(")?;
        cursor.expect_fixed_name("node_id")?;
        cursor.expect_punctuation(TemplateToken::CloseParen, ")")?;
    }
    cursor.expect_punctuation(TemplateToken::CloseParen, ")")?;
    cursor.finish()?;
    Ok(template)
}

#[cfg(test)]
mod tests {
    use super::{SnapshotTemplate, match_directory_snapshots_template, tokenize_template};

    use crate::storage::MigrationContract;

    const PRIMARY_KEY_DDL: &str = "CREATE TABLE directory_snapshots (\n    node_id TEXT PRIMARY KEY NOT NULL,\n    node_name TEXT NOT NULL,\n    version INTEGER NOT NULL,\n    snapshot BLOB NOT NULL\n)";
    const INLINE_UNIQUE_DDL: &str = "CREATE TABLE directory_snapshots (\n    node_id TEXT NOT NULL UNIQUE,\n    node_name TEXT NOT NULL,\n    version INTEGER NOT NULL,\n    snapshot BLOB NOT NULL\n)";

    #[test]
    fn template_matcher_accepts_supported_ddl_variants() {
        assert_eq!(
            match_directory_snapshots_template(PRIMARY_KEY_DDL).unwrap(),
            SnapshotTemplate::InlinePrimaryKey
        );
        assert_eq!(
            match_directory_snapshots_template(INLINE_UNIQUE_DDL).unwrap(),
            SnapshotTemplate::InlineUnique
        );
        let table_unique = "create table directory_snapshots (\n    node_id TEXT NOT NULL,\n    node_name TEXT NOT NULL,\n    version INTEGER NOT NULL,\n    snapshot BLOB NOT NULL,\n    unique(node_id)\n)";
        assert_eq!(
            match_directory_snapshots_template(table_unique).unwrap(),
            SnapshotTemplate::TableUnique
        );

        let variants = [
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL CONSTRAINT abc$check UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT abc$check UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT \"check\"\"name\" UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT `abc``check` UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT [abc check] UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (/* CHECK (0) */ node_id TEXT NOT NULL, -- CHECK (0)\n node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT \"check\" UNIQUE(node_id))",
            "CREATE TABLE \"directory_snapshots\" (\"node_id\" TEXT NOT NULL UNIQUE, [node_name] TEXT NOT NULL, `version` INTEGER NOT NULL, \"snapshot\" BLOB NOT NULL)",
        ];
        for sql in variants {
            match_directory_snapshots_template(sql)
                .unwrap_or_else(|error| panic!("expected supported DDL {sql}: {error}"));
        }
    }

    #[test]
    fn template_matcher_rejects_unsupported_and_incomplete_markers() {
        let rejected = [
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL CHECK (length(node_id) = 64), node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL CHECK (0), version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, UNIQUE(node_id)) WITHOUT ROWID",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL) STRICT",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT check UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT primary UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, FOREIGN KEY(node_id) REFERENCES owners(id))",
            "CREATE TABLE directory_snapshots (node_id TEXT COLLATE NOCASE NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL DEFAULT 'x' UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT PRIMARY KEY ON CONFLICT REPLACE NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL) extra",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL);",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL UNIQUE, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL /* unterminated comment, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT \"unterminated UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT `unterminated UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT [unterminated UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT 'abc$check' UNIQUE(node_id))",
            "CREATE TABLE directory_snapshots (node_id TEXT NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL, CONSTRAINT 123 UNIQUE(node_id))",
            "CREATE TABLE alternative (node_id TEXT PRIMARY KEY NOT NULL, node_name TEXT NOT NULL, version INTEGER NOT NULL, snapshot BLOB NOT NULL)",
        ];
        for sql in rejected {
            assert!(
                match_directory_snapshots_template(sql).is_err(),
                "expected unsupported DDL to be rejected: {sql}"
            );
        }
        assert!(tokenize_template("CREATE TABLE t (a TEXT)").is_ok());
        assert!(matches!(MigrationContract::None, MigrationContract::None));
    }
}
