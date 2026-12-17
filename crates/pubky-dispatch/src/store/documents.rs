//! Deleting chain item documents no app may read any more (Dispatch wire 7.5): a superseded
//! record write, key bundle part, app record or renewed certificate, the entries of a
//! compacted or deleted claim. Each shows as its stub to every app once it isn't current,
//! whoever reads and wherever its cursor stands, so nothing a reader can be shown goes with
//! it. Its stub, which the chain, the signed heads and a later export verify by, stays; so
//! do the transition proofs apps hold, which name the stub, the record's current proof
//! (`shared_records`), a claim entry's (`claim_entries`) and a batch's for its retries
//! (`batches`), none of which this reads.
//!
//! The write paths note the items they may have superseded ([`AccountTxn::note_superseded`],
//! [`AccountTxn::note_app_documents`]); the transaction deletes, before it commits, those
//! the feed's own rule ([`super::CurrentDocs::shows_in_full_to_some_app`]) finds no app may
//! read.

use pubky_dispatch_core::{
    ops::{OpKind, SignedOp},
    sig::SignedDoc,
};
use sqlx::Row;

use super::{AccountTxn, FeedRow, StoreError, to_db};

/// The App ID an `app.put` or `cert.put` document concerns, from its signed bytes; `None`
/// for any other item.
pub(super) fn doc_app_of(op: &SignedDoc) -> Option<[u8; 16]> {
    let op = SignedOp::peek(op).ok()?;
    match &op.body().kind {
        OpKind::AppPut { .. } => op.body().app_id,
        OpKind::CertPut { target_app_id, .. } => Some(*target_app_id),
        _ => None,
    }
}

impl AccountTxn {
    /// Note chain items at `seqs` this transaction may have superseded.
    pub(super) fn note_superseded(&mut self, seqs: impl IntoIterator<Item = u64>) {
        self.superseded.extend(seqs);
    }

    /// Note that `app`'s record or renewed certificate may have changed, so its earlier
    /// `app.put` and `cert.put` documents may be superseded.
    pub(super) fn note_app_documents(&mut self, app: [u8; 16]) {
        self.documents_of_apps.insert(app);
    }

    /// The chain items of the current sequence among `seqs`, with their documents. An item
    /// whose stored row doesn't read is left out, so it keeps its document: what supersedes
    /// documents never fails the request it runs in over one it can't read (only a feed page
    /// over that item fails, as before), and the log names its `seq` alone.
    async fn chain_rows(&mut self, seqs: &[i64]) -> Result<Vec<FeedRow>, StoreError> {
        let head = self.head().clone();
        let rows = sqlx::query(
            "SELECT seq, item_type, item_bytes, envelope, chain_hash, proof, only_for \
             FROM chain_items WHERE account_id = $1 AND generation >= $2 AND seq = ANY($3) \
             AND item_bytes IS NOT NULL ORDER BY seq",
        )
        .bind(&head.id)
        .bind(to_db(head.sequence_from, "sequence_from")?)
        .bind(seqs)
        .fetch_all(self.conn())
        .await
        .map_err(StoreError::from_db)?;
        Ok(rows
            .iter()
            .filter_map(|row| match super::feed::row_of(row) {
                Ok(row) => Some(row),
                Err(_) => {
                    let seq: Option<i64> = row.try_get("seq").ok();
                    tracing::warn!(?seq, "a chain item doesn't read; it keeps its document");
                    None
                }
            })
            .collect())
    }

    /// Of the items at `seqs`, delete the documents no app may read in full any more, and
    /// their proofs; the others stay.
    async fn drop_documents_at(&mut self, seqs: &[i64]) -> Result<(), StoreError> {
        let rows = self.chain_rows(seqs).await?;
        if rows.is_empty() {
            return Ok(());
        }
        let head = self.head().clone();
        let generation = to_db(head.sequence_from, "sequence_from")?;
        let at: Vec<i64> = rows
            .iter()
            .map(|row| to_db(row.seq, "seq"))
            .collect::<Result<_, _>>()?;
        // What is current doesn't read: every item keeps its document. A database failure
        // is still a temporary one.
        let current =
            match super::feed::current_docs_at(self.conn(), &head.id, generation, &at).await {
                Ok(current) => current,
                Err(StoreError::Corrupt(_) | StoreError::OutOfRange(_)) => {
                    tracing::warn!("the current documents don't read; every item keeps its own");
                    return Ok(());
                }
                Err(error) => return Err(error),
            };
        let mut stale = Vec::new();
        for row in &rows {
            match current.shows_in_full_to_some_app(row) {
                Ok(true) => {}
                Ok(false) => stale.push(to_db(row.seq, "seq")?),
                Err(_) => {
                    tracing::warn!(
                        seq = row.seq,
                        "a chain item's document doesn't read; it keeps it"
                    );
                }
            }
        }
        if !stale.is_empty() {
            sqlx::query(
                "UPDATE chain_items SET item_bytes = NULL, proof = NULL, doc_app = NULL \
                 WHERE account_id = $1 AND generation >= $2 AND seq = ANY($3)",
            )
            .bind(&head.id)
            .bind(generation)
            .bind(&stale)
            .execute(self.conn())
            .await
            .map_err(StoreError::from_db)?;
        }
        Ok(())
    }

    /// Delete, before the commit, the documents this transaction superseded (the module's
    /// doc).
    pub(super) async fn drop_stale_documents(&mut self) -> Result<(), StoreError> {
        let mut seqs: Vec<i64> = std::mem::take(&mut self.superseded)
            .into_iter()
            .map(|seq| to_db(seq, "seq"))
            .collect::<Result<_, _>>()?;
        let apps: Vec<Vec<u8>> = std::mem::take(&mut self.documents_of_apps)
            .into_iter()
            .map(|app| app.to_vec())
            .collect();
        if !apps.is_empty() {
            let head = self.head().clone();
            let of_apps: Vec<i64> = sqlx::query_scalar(
                "SELECT seq FROM chain_items WHERE account_id = $1 AND generation >= $2 \
                 AND doc_app = ANY($3)",
            )
            .bind(&head.id)
            .bind(to_db(head.sequence_from, "sequence_from")?)
            .bind(&apps)
            .fetch_all(self.conn())
            .await
            .map_err(StoreError::from_db)?;
            seqs.extend(of_apps);
        }
        if seqs.is_empty() {
            return Ok(());
        }
        seqs.sort_unstable();
        seqs.dedup();
        self.drop_documents_at(&seqs).await?;
        Ok(())
    }
}
