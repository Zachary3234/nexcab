use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rusqlite::config::DbConfig;
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::{Connection, OpenFlags};

use super::*;

const MIGRATION_TIMEOUT: Duration = Duration::from_secs(120);

pub(super) fn apply(db: &Path, from: i64, to: i64, declaration: &Value) -> Result<()> {
    let plan = declaration["plan"]
        .as_array()
        .filter(|_| declaration["driver"] == "builtin")
        .ok_or_else(|| blocked("migration must declare the builtin driver and a plan"))?;
    backup::check_companions(db, "staged database")?;
    let mut connection = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    connection.busy_timeout(Duration::from_secs(5))?;
    let mode: String = connection.pragma_query_value(None, "journal_mode", |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(blocked("staged database requires WAL"));
    }
    connection.pragma_update(None, "synchronous", "FULL")?;
    let full: i64 = connection.pragma_query_value(None, "synchronous", |row| row.get(0))?;
    if full != 2 {
        return Err(blocked("staged database requires synchronous FULL"));
    }
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    connection.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_FKEY, true)?;
    connection.pragma_update(None, "temp_store", "MEMORY")?;
    let deadline = Instant::now() + MIGRATION_TIMEOUT;
    connection.progress_handler(1000, Some(move || Instant::now() >= deadline))?;

    // The single-purpose connection rolls back an uncommitted transaction on
    // close. Only the engine issues transaction control and version changes.
    connection.execute_batch("BEGIN IMMEDIATE")?;
    let actual: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if actual != from {
        return Err(blocked(
            "the staged database is not at the declared source schema",
        ));
    }
    let created = Arc::new(Mutex::new(BTreeSet::new()));
    let mut version = from;
    for step in plan {
        version = version
            .checked_add(1)
            .filter(|version| *version <= i64::from(i32::MAX))
            .ok_or_else(|| blocked("the migration schema version is out of range"))?;
        if step["version"].as_i64() != Some(version) {
            return Err(blocked(format!(
                "migration plan is not contiguous at schema {version}"
            )));
        }
        let sql = step["sql"]
            .as_str()
            .ok_or_else(|| blocked("migration step has no SQL"))?;
        let tables = Arc::clone(&created);
        connection.authorizer(Some(move |context: AuthContext<'_>| {
            authorize(context, &tables)
        }))?;
        connection.execute_batch(sql).map_err(|error| {
            blocked(format!(
                "migration step for schema {version} failed: {error}"
            ))
        })?;
        connection.authorizer(None::<fn(AuthContext<'_>) -> Authorization>)?;
        connection.pragma_update(None, "user_version", version)?;
        if Instant::now() >= deadline {
            return Err(blocked("the migration timed out"));
        }
    }
    if version != to {
        return Err(blocked(
            "the migration plan does not reach the declared target schema",
        ));
    }
    for name in created
        .lock()
        .expect("migration authorizer did not panic")
        .iter()
    {
        let present: bool = connection.query_row(
            "SELECT EXISTS (SELECT 1 FROM main.sqlite_schema WHERE type = 'table' AND name = ?1)",
            [name],
            |row| row.get(0),
        )?;
        if !present {
            return Err(blocked(format!(
                "post-migration structure check failed: table {name} declared by the migration is missing"
            )));
        }
    }
    connection.execute_batch("COMMIT")?;
    connection.close().map_err(|(_, error)| error)?;
    backup::check_companions(db, "staged database")?;
    Ok(())
}

fn authorize(context: AuthContext<'_>, created: &Mutex<BTreeSet<String>>) -> Authorization {
    if context
        .database_name
        .is_some_and(|database| database != "main")
    {
        return Authorization::Deny;
    }
    match context.action {
        AuthAction::CreateTable { table_name } => {
            created
                .lock()
                .expect("migration authorizer did not panic")
                .insert(table_name.to_owned());
            Authorization::Allow
        }
        AuthAction::AlterTable {
            database_name: "main",
            ..
        }
        | AuthAction::CreateIndex { .. }
        | AuthAction::CreateTrigger { .. }
        | AuthAction::CreateView { .. }
        | AuthAction::Delete { .. }
        | AuthAction::DropIndex { .. }
        | AuthAction::DropTable { .. }
        | AuthAction::DropTrigger { .. }
        | AuthAction::DropView { .. }
        | AuthAction::Insert { .. }
        | AuthAction::Read { .. }
        | AuthAction::Recursive
        | AuthAction::Reindex { .. }
        | AuthAction::Select
        | AuthAction::Update { .. } => Authorization::Allow,
        AuthAction::Function { function_name }
            if !["load_extension", "readfile", "writefile", "fts3_tokenizer"]
                .iter()
                .any(|name| function_name.eq_ignore_ascii_case(name)) =>
        {
            Authorization::Allow
        }
        _ => Authorization::Deny,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        _directory: tempfile::TempDir,
        path: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("stage.sqlite");
            Connection::open(&path)
                .unwrap()
                .execute_batch(
                    "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
                     CREATE TABLE original (value TEXT); PRAGMA user_version = 1;",
                )
                .unwrap();
            Self {
                _directory: directory,
                path,
            }
        }

        fn version(&self) -> i64 {
            Connection::open(&self.path)
                .unwrap()
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .unwrap()
        }

        fn has_table(&self, name: &str) -> bool {
            Connection::open(&self.path)
                .unwrap()
                .query_row(
                    "SELECT EXISTS (SELECT 1 FROM main.sqlite_schema WHERE name = ?1)",
                    [name],
                    |row| row.get(0),
                )
                .unwrap()
        }
    }

    fn plan(second_sql: &str) -> Value {
        json!({
            "driver": "builtin",
            "plan": [
                {"version": 2, "name": "add_table", "sql": "CREATE TABLE changes (value TEXT)"},
                {"version": 3, "name": "edit_table", "sql": second_sql}
            ]
        })
    }

    #[test]
    fn continuous_migration_commits_schema_and_rows() {
        let scene = Fixture::new();
        let declaration = plan(
            "ALTER TABLE changes ADD COLUMN revision INTEGER; INSERT INTO changes VALUES ('done', 3);",
        );
        apply(&scene.path, 1, 3, &declaration).unwrap();
        assert_eq!(scene.version(), 3);
        let connection = Connection::open(&scene.path).unwrap();
        let value: (String, i64) = connection
            .query_row("SELECT * FROM changes", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap();
        assert_eq!(value, ("done".into(), 3));
    }

    #[test]
    fn rejected_migration_rolls_back_every_step() {
        for sql in [
            "CREATE TABLE changes (duplicate TEXT)",
            "COMMIT; CREATE TABLE unauthorised (value TEXT)",
            "PRAGMA journal_mode = WAL",
            "PRAGMA journal_mode = DELETE",
            "ATTACH DATABASE ':memory:' AS other",
            "CREATE TEMP TABLE work (value TEXT)",
            "CREATE VIRTUAL TABLE search USING fts5(value)",
            "DROP TABLE changes",
        ] {
            let scene = Fixture::new();
            assert!(apply(&scene.path, 1, 3, &plan(sql)).is_err(), "{sql}");
            assert_eq!(scene.version(), 1, "{sql}");
            assert!(!scene.has_table("changes"), "{sql}");
            assert!(!scene.has_table("unauthorised"), "{sql}");
            assert!(scene.has_table("original"), "{sql}");
        }
    }
}
