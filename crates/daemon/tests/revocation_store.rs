//! CAB-015 remote `relation.revoke` transaction matching rules.

use std::path::Path;

use nexcab_daemon::enrollment::{Direction, EnrollmentStore};
use rusqlite::{Connection, params};

const LOCAL: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SENDER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GRANT_INBOUND: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const GRANT_OUTBOUND: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const GRANT_REBUILT: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn set_relation(path: &Path, peer: &str, direction: &str, state: &str, epoch: i64, grant: &str) {
    let connection = Connection::open(path).expect("open db");
    connection
        .execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
             VALUES (?1, ?2, ?3, ?4, ?5, 'op-test') \
             ON CONFLICT(peer, direction) DO UPDATE SET state = excluded.state, \
             epoch = excluded.epoch, grant_id = excluded.grant_id",
            params![peer, direction, state, epoch, grant],
        )
        .expect("upsert relation");
}

fn row(path: &Path, direction: &str) -> (String, i64, String) {
    let connection = Connection::open(path).expect("open db");
    connection
        .query_row(
            "SELECT state, epoch, grant_id FROM relations WHERE peer = ?1 AND direction = ?2",
            params![SENDER, direction],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .expect("relation row")
}

fn grant(caller: &str, owner: &str, grant_id: &str) -> (String, String, String) {
    (caller.to_owned(), owner.to_owned(), grant_id.to_owned())
}

#[test]
fn remote_revoke_matches_sender_edges_and_current_grant_idempotently() {
    let temp = tempfile::tempdir().expect("temp");
    let db = temp.path().join("revoke.sqlite");
    nexcab_daemon::storage::create_database(&db, LOCAL).expect("create complete v1 database");
    let mut store = EnrollmentStore::open(&db).expect("store");
    set_relation(&db, SENDER, "inbound", "active", 1, GRANT_INBOUND);
    set_relation(&db, SENDER, "outbound", "active", 1, GRANT_OUTBOUND);

    // A grant whose identities do not involve both sender and local node is
    // ignored, as is a mismatched grant id for an active edge.
    let removed = store
        .revoke_grants_from_remote(
            LOCAL,
            SENDER,
            &[
                grant(
                    "f".repeat(64).as_str(),
                    "9".repeat(64).as_str(),
                    GRANT_INBOUND,
                ),
                grant(SENDER, LOCAL, "e".repeat(64).as_str()),
                grant(SENDER, LOCAL, GRANT_INBOUND),
            ],
            100,
        )
        .expect("remote revoke");
    assert_eq!(
        removed.len(),
        1,
        "only the matching inbound edge is revoked"
    );
    assert_eq!(removed[0].direction, Direction::Inbound);
    assert_eq!(removed[0].grant_id, GRANT_INBOUND);
    assert_eq!(
        removed[0].epoch, 1,
        "returned epoch is the pre-revoke value"
    );
    let (state, epoch, grant_id) = row(&db, "inbound");
    assert_eq!(
        (state.as_str(), epoch, grant_id.as_str()),
        ("revoked", 2, GRANT_INBOUND)
    );
    let (state, epoch, grant_id) = row(&db, "outbound");
    assert_eq!(
        (state.as_str(), epoch, grant_id.as_str()),
        ("active", 1, GRANT_OUTBOUND),
        "reverse edge stays active and untouched"
    );

    // Duplicate delivery is idempotent: no second epoch bump, no new record.
    let duplicate = store
        .revoke_grants_from_remote(LOCAL, SENDER, &[grant(SENDER, LOCAL, GRANT_INBOUND)], 101)
        .expect("duplicate remote revoke");
    assert!(duplicate.is_empty());
    assert_eq!(row(&db, "inbound").1, 2);

    // Revoking the outbound edge uses caller=local, owner=sender mapping.
    let removed = store
        .revoke_grants_from_remote(LOCAL, SENDER, &[grant(LOCAL, SENDER, GRANT_OUTBOUND)], 102)
        .expect("outbound remote revoke");
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].direction, Direction::Outbound);
    assert_eq!(removed[0].epoch, 1);
    let (state, epoch, _) = row(&db, "outbound");
    assert_eq!((state.as_str(), epoch), ("revoked", 2));

    // A rebuilt edge with a fresh grant id is not affected by a late
    // notification for the old grant id.
    set_relation(&db, SENDER, "inbound", "active", 3, GRANT_REBUILT);
    let late = store
        .revoke_grants_from_remote(LOCAL, SENDER, &[grant(SENDER, LOCAL, GRANT_INBOUND)], 103)
        .expect("late remote revoke");
    assert!(
        late.is_empty(),
        "stale grant id must not revoke rebuilt edge"
    );
    let (state, epoch, grant_id) = row(&db, "inbound");
    assert_eq!(
        (state.as_str(), epoch, grant_id.as_str()),
        ("active", 3, GRANT_REBUILT)
    );

    // The rebuilt edge revokes cleanly once its own grant id is listed.
    let removed = store
        .revoke_grants_from_remote(LOCAL, SENDER, &[grant(SENDER, LOCAL, GRANT_REBUILT)], 104)
        .expect("rebuilt remote revoke");
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].epoch, 3);
    assert_eq!(
        row(&db, "inbound"),
        ("revoked".to_owned(), 4, GRANT_REBUILT.to_owned())
    );
}
