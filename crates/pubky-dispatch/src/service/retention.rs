//! Chain stub retention at a request's step 4 (Dispatch wire 7.4.4 "Checkpoints", 9.1;
//! Dispatch spec 8.3), after the sweeps of `sweeps.rs`: with trusted time only, for a caller
//! that has verified, under the account's lock and in the request's transaction. It reads at
//! most `retention_per_request` kept stubs, the oldest first, and in that window:
//!
//! 1. **The cut**: the stubs that may go run from the oldest kept one up to the first that
//!    every current app's cursor hasn't passed and that is younger than `cursor_hold_ms` by
//!    its `server_time`, against the time base. The head item never goes. A cut inside a
//!    batch stops before the batch's first item.
//! 2. **The checkpoint**: once `checkpoint_behind` of them lie past the latest checkpoint,
//!    one is signed at the cut, the newest of them outside a batch; with
//!    `checkpoint_at_head`, at the head, once that many chain items were added since the
//!    last. The window holds at least a batch's eight items, so a batch at its start is
//!    always whole in it, and each request moves the cut on.
//! 3. **The drop**: the stubs up to the cut and no further than the latest checkpoint go,
//!    their `seq` and chain hash noted as the newest dropped, and with them the batch
//!    records whose proofs are gone and none of whose stubs is kept (wire 6.4 step 5).
//!
//! Nothing is signed or dropped with `chain_retention` off, for a staged account, which
//! doesn't serve the chain, or unless the verdict finds the account's state at or past its
//! mark (Dispatch wire 7.3 step 10, Table 1): keeping a stub is always safe.
//! Freezes aren't served, so there is no frozen account to stop at; the check comes with
//! the cooperative move (spec 12.5). Each write is in the request's transaction, so a
//! failure rolls the whole step back.
//!
//! Each run reads the oldest kept stub first and stops there when it can't go, so a request
//! with nothing to drop reads one stub, not `retention_per_request`; it still reads the held
//! `identity.json` and the apps' cursors for that.
//!
//! Current state never depends on a dropped row: records, claim entries and key bundle parts
//! keep their own signed operations and proofs, and the feed reads current documents through
//! them (store `feed.rs`).

use pubky_dispatch_core::{
    chain::ChainTip, ops::Position, records::IdentityDoc, signing::Signs as _,
};

use super::Service;
use crate::{
    keys::{ServiceSigner, sign_checkpoint},
    store::{AccountTxn, KeptStub, StoreError},
};

/// Where a current app's cursor stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cursor {
    /// The app isn't registered here yet: no app record of it is stored.
    Unregistered,
    /// Registered, and its cursor not moved yet.
    Unmoved,
    /// At this position.
    At(Position),
}

/// The cursors of the current apps: those the held `identity.json` lists, listed or in an
/// open renewal, neither revoked nor departed (Dispatch wire 7.4.4, 9.1).
pub(super) struct CurrentCursors {
    /// The held `identity.json`, verified.
    pub(super) held: IdentityDoc,
    /// Each current app's cursor.
    pub(super) cursors: Vec<([u8; 16], Cursor)>,
}

impl CurrentCursors {
    /// The newest `seq` of `generation` that every current app's cursor has passed, or
    /// that it doesn't need (Dispatch wire 7.4.4):
    /// - an app not registered here yet needs none of the stubs kept: its first read starts
    ///   at its registration (wire 7.4.4 "Start of a new app"), after them, and so does one
    ///   that registers again after a recovery in place, whose chain starts afresh;
    /// - a registered app whose cursor hasn't moved needs every stub from its registration,
    ///   whose `seq` isn't kept here, so it holds every one; so does a cursor of another
    ///   sequence.
    ///
    /// No bound with no app holding one.
    fn passed(&self, head: &crate::store::AccountHead) -> u64 {
        self.cursors
            .iter()
            .filter_map(|(_, cursor)| match cursor {
                Cursor::Unregistered => None,
                Cursor::At(at) => Some(head.seq_in_sequence(*at).unwrap_or(0)),
                Cursor::Unmoved => Some(0),
            })
            .min()
            .unwrap_or(u64::MAX)
    }

    /// The newest `seq` of the current sequence that every current app's cursor has passed,
    /// for forgetting deleted keys ([`deletes_passed`]).
    pub(super) fn deletes_passed(&self, head: &crate::store::AccountHead) -> Option<u64> {
        deletes_passed(&self.cursors, head)
    }
}

/// The newest `seq` of `head`'s sequence that every one of `cursors` has passed, for
/// forgetting deleted keys (Dispatch spec 10.3): `None` while some app holds every key, one
/// not registered here or without a cursor yet, which may still read the delete or, after a
/// provider loss, upload its copy of the record (spec 12.6), or one whose cursor is of
/// another sequence. `u64::MAX` with no app. Positions compare by `seq` alone within the
/// sequence (spec 12.5).
fn deletes_passed(cursors: &[([u8; 16], Cursor)], head: &crate::store::AccountHead) -> Option<u64> {
    let mut through = u64::MAX;
    for (_, cursor) in cursors {
        let Cursor::At(at) = cursor else {
            return None;
        };
        through = through.min(head.seq_in_sequence(*at)?);
    }
    Some(through)
}

impl Service {
    /// The current apps' cursors, `None` while no `identity.json` is held. Forgetting deleted
    /// keys and dropping chain stubs wait for the same apps.
    pub(super) async fn current_cursors(
        &self,
        txn: &mut AccountTxn,
    ) -> Result<Option<CurrentCursors>, StoreError> {
        let identity_key = txn.head().identity_key;
        let Some(held) = txn.held_identity().await? else {
            return Ok(None);
        };
        let held = IdentityDoc::verify(&held.doc, &identity_key)
            .map_err(|_| StoreError::Corrupt("the held identity.json"))?;
        let kept = txn.kept_app_ids().await?;
        let listed: Vec<[u8; 16]> = held
            .body()
            .apps
            .iter()
            .map(|listed| listed.app_id)
            .filter(|app| !kept.contains(app))
            .collect();
        let rows = txn.waited_cursors(&listed).await?;
        let cursors = listed
            .iter()
            .map(|app| {
                let cursor = match rows.iter().find(|(id, _, _)| id == app) {
                    Some((_, Some(at), _)) => Cursor::At(*at),
                    Some((_, None, true)) => Cursor::Unmoved,
                    None | Some((_, None, false)) => Cursor::Unregistered,
                };
                (*app, cursor)
            })
            .collect();
        Ok(Some(CurrentCursors { held, cursors }))
    }

    /// Step 4's chain stub retention at service time `base` (the module's doc), with
    /// `signer`, the key the verdict answers the account with; `healthy` when the verdict
    /// finds its state at or past its mark (Dispatch wire 7.3 step 10).
    pub(super) async fn retain_chain(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        healthy: bool,
        base: u64,
    ) -> Result<(), StoreError> {
        // A checkpoint is a signed head: none while another process may hold the database
        // (Dispatch spec 6.5).
        if !self.limits.chain_retention || !healthy || !self.lock_is_fresh() {
            return Ok(());
        }
        let head = txn.head().clone();
        let Some(head_mark) = head.head_tip() else {
            return Ok(());
        };
        let Some(current) = self.current_cursors(txn).await? else {
            return Ok(());
        };
        if !super::rules::names_this_service(
            Some(&current.held),
            &self.origin,
            &signer.public_key(),
        ) {
            return Ok(());
        }
        let retained = txn.chain_retention().await?;
        let after = retained.dropped.map_or(0, |(seq, _)| seq);
        let limits = &self.limits;
        let passed = current.passed(&head);
        let old = base.checked_sub(limits.cursor_hold_ms);
        let may_go = |stub: &KeptStub| {
            stub.seq < head_mark.seq
                && (stub.seq <= passed || old.is_some_and(|old| stub.server_time_ms <= old))
        };
        // The oldest kept stub first: while it may not go, nothing behind a checkpoint at the
        // cut can, so most requests read one stub, not the whole window. Only a checkpoint
        // at the head may still be due.
        let oldest = txn.kept_stubs(after, 1).await?;
        if !limits.checkpoint_at_head && !oldest.first().is_some_and(may_go) {
            if let Some((through, _)) = retained.dropped {
                txn.drop_spent_batches(through, limits.retention_per_request)
                    .await?;
            }
            return Ok(());
        }
        let window = txn.kept_stubs(after, limits.retention_per_request).await?;
        let mut cut = window.iter().take_while(|stub| may_go(stub)).count();
        // Counted before the batch edge: the stubs that may go are what a checkpoint waits
        // for, and the edge only says where it can be signed. Counted after it, a window
        // that ends inside a batch would wait for good.
        let may_go_past = |checkpoint: u64| {
            let count = window[..cut]
                .iter()
                .filter(|stub| stub.seq > checkpoint)
                .count();
            u64::try_from(count).unwrap_or(u64::MAX)
        };
        let mut checkpoint = retained.checkpoint.as_ref().map_or(0, |c| c.seq);
        let enough = may_go_past(checkpoint) >= limits.checkpoint_behind;
        if let Some(last) = cut.checked_sub(1).map(|at| window[at])
            && let Some(first) = txn.batch_across(last.seq).await?
        {
            cut = window[..cut]
                .iter()
                .take_while(|stub| stub.seq < first)
                .count();
        }
        let goes = &window[..cut];
        let at = if limits.checkpoint_at_head {
            let added = txn
                .chain_items_after(checkpoint, limits.checkpoint_behind)
                .await?;
            (added >= limits.checkpoint_behind).then(|| head.chain_tip())
        } else {
            goes.last()
                .filter(|stub| enough && stub.seq > checkpoint)
                .map(|stub| ChainTip {
                    generation: stub.generation,
                    seq: stub.seq,
                    chain_hash: stub.chain_hash,
                })
        };
        if let Some(at) = at {
            #[cfg(any(test, feature = "test-util"))]
            {
                let pause = self.checkpoint_sign_pause.lock().take();
                if let Some(pause) = pause {
                    pause.wait().await;
                }
            }
            // The storage reads above may have outlived the last confirmed instance lock.
            // Check at the signature itself, without an intervening await (Dispatch spec 6.5).
            if !self.lock_is_fresh() {
                return Ok(());
            }
            let Some(signed) = sign_checkpoint(signer, &head.identity_key, &head, &at) else {
                return Ok(());
            };
            txn.keep_checkpoint(&signed).await?;
            checkpoint = signed.seq;
        }
        let dropped = goes.iter().rev().find(|stub| stub.seq <= checkpoint);
        if let Some(through) = dropped {
            txn.drop_stubs_through(after, through).await?;
        }
        // Also when nothing more goes now: a batch's proofs may have gone since its stubs did.
        let through = dropped
            .map(|stub| stub.seq)
            .or(retained.dropped.map(|(seq, _)| seq));
        if let Some(through) = through {
            txn.drop_spent_batches(through, limits.retention_per_request)
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(sequence_from: u64, generation: u64) -> crate::store::AccountHead {
        crate::store::AccountHead {
            id: "a".into(),
            identity_key: [1; 32],
            generation,
            sequence_from,
            last_seq: 200,
            chain: None,
            state_version: 0,
            state_tag: [0; 16],
            stamped_time_ms: 0,
            stamped_by: [0; 16],
            created_at_ms: 0,
            activation: pubky_dispatch_core::records::AccountActivation::Ordinary,
        }
    }

    fn at(generation: u64, seq: u64) -> Cursor {
        Cursor::At(Position { generation, seq })
    }

    #[test]
    fn test_retention_checkpoint_names_its_stubs_generation() {
        // After a key change in place a kept stub of generation 1 is checkpointed under its
        // own generation, so an app continuing from the checkpoint verifies the generation-1
        // stubs after it (Dispatch spec 12.5; wire 10.5); one past the head's tip, or of a
        // sequence a provider loss ended, is not signed.
        let signer = ServiceSigner::new(std::sync::Arc::new(
            ed25519_dalek::SigningKey::from_bytes(&[9; 32]),
        ));
        let mut continued = head(1, 3);
        continued.chain = Some((50, [4; 32]));
        let stub = |generation, seq| ChainTip {
            generation,
            seq,
            chain_hash: [5; 32],
        };
        let signed = sign_checkpoint(&signer, &[1; 32], &continued, &stub(1, 40))
            .expect("a stub of the continued sequence");
        assert_eq!((signed.generation, signed.seq), (1, 40));
        assert!(sign_checkpoint(&signer, &[1; 32], &continued, &stub(3, 51)).is_none());
        let mut lost = head(2, 3);
        lost.chain = Some((50, [4; 32]));
        assert!(sign_checkpoint(&signer, &[1; 32], &lost, &stub(1, 40)).is_none());
        assert!(sign_checkpoint(&signer, &[1; 32], &lost, &stub(2, 40)).is_some());
    }

    #[test]
    fn test_retention_deletes_passed_compares_by_seq_within_the_sequence() {
        // After a key change in place, `2:30` is behind `1:95`: the lowest cursor is the
        // lowest seq, not the lowest generation.
        let cursors = [([1; 16], at(1, 95)), ([2; 16], at(2, 30))];
        assert_eq!(deletes_passed(&cursors, &head(1, 2)), Some(30));
        assert_eq!(deletes_passed(&[], &head(1, 2)), Some(u64::MAX));
    }

    #[test]
    fn test_retention_deletes_passed_held_by_an_app_without_a_cursor_of_the_sequence() {
        let ended = [([1; 16], at(1, 95)), ([2; 16], at(2, 30))];
        assert_eq!(deletes_passed(&ended, &head(2, 2)), None);
        for waiting in [Cursor::Unregistered, Cursor::Unmoved] {
            let cursors = [([1; 16], at(2, 30)), ([2; 16], waiting)];
            assert_eq!(deletes_passed(&cursors, &head(1, 2)), None);
        }
    }
}
