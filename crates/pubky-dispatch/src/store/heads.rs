//! Every account's chain head, read without the account's lock, for an operator's check of
//! the heads against their marks after a restore (Dispatch spec 6.5).
//!
//! These reads run on one plain connection whose session is read only, so they need no
//! durability check, no migration and no instance lock, and run beside a running service or
//! against a hot standby. They change nothing.

use sqlx::{Connection, Executor, PgConnection, Row, postgres::PgConnectOptions};

use super::{StoreError, from_db, to_db};

/// An account's head as the database holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredHead {
    /// The current account's persisted activation requirement.
    pub activation: pubky_dispatch_core::records::AccountActivation,
    /// The identity's Pubky ID.
    pub id: String,
    /// The identity's Ed25519 public key.
    pub identity_key: [u8; 32],
    /// The generation the account serves.
    pub generation: u64,
    /// The newest chain item's `seq` and the chain hash there; `None` before the first.
    pub chain: Option<(u64, [u8; 32])>,
    /// The account's count of changed commits (Dispatch wire 7.3, "The state").
    pub state_version: u64,
    /// The tag written with the count's last move (Dispatch wire 7.3, "The state").
    pub state_tag: [u8; 16],
    /// When the account was created, in service time.
    pub created_at_ms: u64,
    /// The newest `identity.json` the account holds, in the carrying form the store keeps,
    /// not decoded: one that doesn't decode is the caller's to judge.
    pub identity_doc: Option<Vec<u8>>,
}

impl StoredHead {
    /// Its count of changed commits with their tag (Dispatch wire 7.3, "The state").
    pub fn count(&self) -> crate::account::Count {
        crate::account::Count {
            version: self.state_version,
            tag: self.state_tag,
        }
    }
}

/// Open one connection to `options` with a read-only session: every transaction on it is
/// read only, so it works against a hot standby and writes nothing.
pub async fn open_read_only_with(options: &PgConnectOptions) -> Result<PgConnection, StoreError> {
    let mut conn = PgConnection::connect_with(options).await?;
    if let Err(error) = conn
        .execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
        .await
    {
        let _ = conn.close().await;
        return Err(StoreError::from_db(error));
    }
    Ok(conn)
}

/// Up to `limit` account IDs after `after`, in order: one page of every account.
pub async fn ids_after(
    conn: &mut PgConnection,
    after: Option<&str>,
    limit: u32,
) -> Result<Vec<String>, StoreError> {
    let rows = sqlx::query(
        "SELECT id FROM accounts WHERE $1::TEXT IS NULL OR id > $1 ORDER BY id LIMIT $2",
    )
    .bind(after)
    .bind(to_db(u64::from(limit), "limit")?)
    .fetch_all(conn)
    .await
    .map_err(StoreError::from_db)?;
    rows.iter().map(|row| Ok(row.try_get("id")?)).collect()
}

/// What the selected SQL lifetime retains at the mark's position.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct MarkEvidence {
    /// The chain hash of the stub at the mark's position: the one at its `seq` in the
    /// sequence its generation belongs to, chained at or before that generation. A key change
    /// in place continues the sequence, so a position taken under a later generation of it
    /// names a stub chained under an earlier one (Dispatch spec 12.5; wire 3.3). A generation
    /// outside the account's sequence names no stub it holds (Dispatch wire 7.3, Table 1).
    pub(crate) stub: Option<[u8; 32]>,
    pub(crate) tag: Option<[u8; 16]>,
}

pub(crate) async fn evidence_at<'a>(
    reader: impl sqlx::PgExecutor<'a>,
    id: &str,
    stub: Option<(u64, u64)>,
    mark: &crate::marks::AccountMark,
) -> Result<MarkEvidence, StoreError> {
    if stub.is_none() && mark.state_version == 0 {
        return Ok(MarkEvidence::default());
    }
    let mut query = sqlx::QueryBuilder::new("SELECT ");
    if let Some((generation, seq)) = stub {
        query
            .push("(SELECT c.chain_hash FROM chain_items c WHERE c.account_id = a.id AND c.seq = ")
            .push_bind(to_db(seq, "seq")?)
            .push(" AND c.generation <= ")
            .push_bind(to_db(generation, "generation")?)
            .push(" AND a.sequence_from <= ")
            .push_bind(to_db(generation, "generation")?)
            .push(" AND a.generation >= ")
            .push_bind(to_db(generation, "generation")?)
            .push(")");
    } else {
        query.push("NULL::bytea");
    }
    query.push(" AS stub, (SELECT state_tag FROM state_history WHERE account_id = a.id AND state_version = ")
        .push_bind(to_db(mark.state_version, "state_version")?)
        .push(") AS tag FROM accounts a WHERE a.id = ").push_bind(id)
        .push(" AND a.created_at_ms = ").push_bind(to_db(mark.created_at_ms, "created_at_ms")?);
    let row = query
        .build()
        .fetch_optional(reader)
        .await
        .map_err(StoreError::from_db)?;
    let Some(row) = row else {
        return Ok(MarkEvidence::default());
    };
    let stub: Option<Vec<u8>> = row.try_get("stub")?;
    let tag: Option<Vec<u8>> = row.try_get("tag")?;
    Ok(MarkEvidence {
        stub: stub
            .map(|hash| {
                hash.try_into()
                    .map_err(|_| StoreError::Corrupt("chain_hash"))
            })
            .transpose()?,
        tag: tag.map(super::state_tag).transpose()?,
    })
}

/// The heads of the accounts `ids` names that are there now, in the order of their IDs.
pub async fn heads(conn: &mut PgConnection, ids: &[String]) -> Result<Vec<StoredHead>, StoreError> {
    let rows = sqlx::query(
        "SELECT id, identity_key, generation, chain_seq, chain_hash, state_version, state_tag, \
         created_at_ms, activation_requirement, identity_doc FROM accounts WHERE id = ANY($1) ORDER BY id",
    )
    .bind(ids)
    .fetch_all(conn)
    .await
    .map_err(StoreError::from_db)?;
    rows.iter()
        .map(|row| {
            let identity_key: Vec<u8> = row.try_get("identity_key")?;
            let chain = super::chain_head(row, "chain_seq and chain_hash")?;
            Ok(StoredHead {
                id: row.try_get("id")?,
                identity_key: <[u8; 32]>::try_from(identity_key.as_slice())
                    .map_err(|_| StoreError::Corrupt("identity_key"))?,
                generation: from_db(row.try_get("generation")?, "generation")?,
                chain,
                state_version: from_db(row.try_get("state_version")?, "state_version")?,
                state_tag: super::state_tag(row.try_get("state_tag")?)?,
                created_at_ms: from_db(row.try_get("created_at_ms")?, "created_at_ms")?,
                activation: pubky_dispatch_core::records::AccountActivation::parse(
                    row.try_get("activation_requirement")?,
                )
                .map_err(|_| StoreError::Corrupt("activation_requirement"))?,
                identity_doc: row.try_get("identity_doc")?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::{NewAccount, testing::test_database};
    use super::*;
    use crate::marks::{AccountMark, CreationAnchor};

    const T0: u64 = 1_767_225_600_000;

    #[tokio::test]
    async fn test_heads_evidence_reads_the_stub_of_the_marks_sequence() {
        // The chain hash of the stub an account holds at a position, for a fork past the mark
        // (Dispatch wire 7.3, Table 1). A key change in place continues the sequence (Dispatch
        // spec 12.5; wire 3.3): a position taken under generation 3 names the stub chained at
        // its seq under generation 2. A generation outside the sequence, one before the stub
        // was chained, a seq without a stub and another account name none.
        let Some(db) = test_database().await else {
            return;
        };
        let mut conn = PgConnection::connect_with(db.options()).await.unwrap();
        for (id, key, first, last) in [("one", [1; 32], 1u64, 1i64), ("continued", [2; 32], 2, 3)] {
            let account = NewAccount {
                activation: pubky_dispatch_core::records::AccountActivation::Ordinary,
                id: id.into(),
                identity_key: key,
                generation: first,
                created_at_ms: T0,
                limits: pubky_dispatch_core::records::Limits::default(),
                identity_doc: None,
                revoked_apps: Vec::new(),
                enrollment_hash: [0; 32],
                enrollment_store_id: [1; 16],
                stamped_time_ms: T0,
                stamped_by: [2; 16],
            };
            assert!(db.store().create_account(&account).await.unwrap());
            sqlx::query("UPDATE accounts SET generation = $2, last_seq = 2 WHERE id = $1")
                .bind(id)
                .bind(last)
                .execute(&mut conn)
                .await
                .unwrap();
            for (generation, seq) in [(first as i64, 1i64), (last, 2)] {
                sqlx::query(
                    "INSERT INTO chain_items (account_id, generation, seq, item_type, envelope, \
                     chain_hash, server_time_ms) VALUES ($1, $2, $3, 'op', '\\x7b7d', $4, 0)",
                )
                .bind(id)
                .bind(generation)
                .bind(seq)
                .bind([seq as u8; 32].as_slice())
                .execute(&mut conn)
                .await
                .unwrap();
            }
        }
        let mark = AccountMark {
            generation: 1,
            seq: 1,
            chain_hash: [0; 32],
            state_version: 0,
            state_tag: [0; 16],
            creation_anchor: CreationAnchor::Unproven,
            time_floor_ms: T0,
            key: [0; 32],
            created_at_ms: T0,
        };
        for (id, generation, seq, stub) in [
            ("one", 1, 1, Some([1; 32])),
            ("one", 1, 2, Some([2; 32])),
            ("one", 1, 3, None),
            ("one", 2, 1, None),
            ("continued", 3, 1, Some([1; 32])),
            ("continued", 2, 1, Some([1; 32])),
            ("continued", 3, 2, Some([2; 32])),
            ("continued", 2, 2, None),
            ("continued", 1, 1, None),
            ("continued", 4, 1, None),
            ("continued", 3, 3, None),
            ("none", 1, 1, None),
        ] {
            let found = evidence_at(&mut conn, id, Some((generation, seq)), &mark)
                .await
                .unwrap();
            assert_eq!(found.stub, stub, "{id} ({generation}, {seq})");
        }
        // The account created at another time is another account, which holds no stub of this one.
        let other = AccountMark {
            created_at_ms: T0 + 1,
            ..mark
        };
        let found = evidence_at(&mut conn, "one", Some((1, 1)), &other)
            .await
            .unwrap();
        assert_eq!(found.stub, None);
        conn.close().await.unwrap();
        db.drop_database().await.unwrap();
    }
}
