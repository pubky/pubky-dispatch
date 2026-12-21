//! Steps 8 to 10 of a batch (Dispatch wire 6.4) over an [`OpsState`]: the conditions against the
//! state before the batch, then each operation's permission, shape, per-kind limits and own
//! rules against the state the earlier ones left, then the cursor. Pure: it changes the state
//! it is given, and the endpoint applies it to a copy it drops on a refusal.
//!
//! Every rule is the core's (`pubky_dispatch_core::ops`, `claims`, `shared`); this module
//! decides only what each rule is called with.

use pubky_dispatch_core::{
    admission::{PeerEntry, PeerReason, ReplyGrant, ReplyOrigin},
    chain::ProofState,
    claims::{EntryContext, apply_entry},
    ops::{
        AppPutEffect, CertPutEffect, CursorMove, KeyBundleEffect, Limits, List, OpKind, Position,
        Quota, ReceiveKeyEffect, Refusal, SignedOp, StateAfter, StoredPart, Writer, check_app_put,
        check_cert_put, check_conditions, check_cursor, check_invite_code_put,
        check_key_bundle_put, check_quota, check_receive_key_put_with_floor, check_submission,
        covers, invite_code_delete, keys_through, parts_to_drop, proof_state,
    },
    records::{AppCert, AppRecord, ReceiveKeyRecord},
    scopes::Permission,
    shared::{ApplicationRef, RecordState, check_record_put},
    sig::SignedDoc,
};

use super::state::{Before, HeldInvite, HeldOrigin, HeldPart, HeldRecord, NewClaimEntry, OpsState};

/// A batch, as authenticated, to apply.
#[derive(Clone, Copy, Debug)]
pub struct Batch<'a> {
    /// Its signed operations, verified.
    pub ops: &'a [SignedOp],
    /// The certificate the writing app is checked against; `None` for the signer.
    pub writer: Option<&'a AppCert>,
    /// Its `cursor.set`, if any.
    pub cursor: Option<Position>,
    /// The `seq` its first operation takes.
    pub first_seq: u64,
    /// The per-kind limits.
    pub limits: &'a Limits,
}

/// What one operation left: the state its proof shows, and the app its chain item is shown
/// in full to, for a key bundle part (Dispatch wire 7.5).
#[derive(Clone, Debug, PartialEq)]
pub struct Applied {
    /// The proof's state.
    pub state: ProofState,
    /// The target app of a `key_bundle.put`.
    pub only_for: Option<[u8; 16]>,
}

/// Apply `batch` to `state` (Dispatch wire 6.4 steps 8 to 10). On a refusal `state` may be
/// partly changed: the caller drops it.
///
/// # Errors
///
/// The first refusal, by the order of steps 8 and 9, then a cursor that isn't one of the
/// account's positions (`400`).
pub fn apply(state: &mut OpsState, batch: &Batch<'_>) -> Result<Vec<Applied>, Refusal> {
    // Step 8: every condition, against the state before the batch.
    {
        let before = Before {
            state,
            writer: batch.writer,
        };
        for op in batch.ops {
            check_conditions(&op.body().conditions, &before)?;
        }
    }
    // Step 9: each operation against the state the earlier ones left.
    let writer = batch.writer.map_or(Writer::Signer, Writer::App);
    let mut applied = Vec::with_capacity(batch.ops.len());
    for (seq, op) in (batch.first_seq..).zip(batch.ops) {
        check_submission(op.body(), writer, state.now)?;
        let (after, only_for) = apply_op(state, batch, op, seq)?;
        let proof = proof_state(op, &after).map_err(Refusal::from)?;
        applied.push(Applied {
            state: proof,
            only_for,
        });
    }
    // Step 10: the cursor.
    if let Some(position) = batch.cursor {
        set_cursor(state, batch.writer, position)?;
    }
    Ok(applied)
}

/// `target`'s cursor position in the account's sequence, 0 before any; a cursor of another
/// sequence counts as 0, on the side of keeping parts.
fn cursor_of(state: &OpsState, target: &[u8; 16]) -> u64 {
    state
        .apps
        .get(target)
        .and_then(|app| app.cursor)
        .filter(|cursor| (state.sequence_from..=state.generation).contains(&cursor.generation))
        .map_or(0, |cursor| cursor.seq)
}

/// Drop `target`'s key bundle parts its cursor has passed and its `keys_through` covers, the
/// app holding their keys, unless `full`, a full-bundle request in force (Dispatch wire 6.2): at a
/// `cursor.set`, the one writer that moves a cursor, passes a part or ends a request's force.
/// A part passed before the gap below it was filled isn't covered yet, and goes at a later
/// move once it is.
fn drop_passed_parts(state: &mut OpsState, target: &[u8; 16], full: bool) {
    let Some(parts) = state.parts.get(target) else {
        return;
    };
    let spans: Vec<StoredPart> = parts
        .iter()
        .map(|part| StoredPart {
            first_epoch: part.put.first_epoch,
            last_epoch: part.put.last_epoch,
            seq: part.seq,
        })
        .collect();
    let cursor = cursor_of(state, target);
    let through = keys_through(state.listed_epochs.get(target).copied(), &spans, cursor);
    let gone = parts_to_drop(&spans, cursor, through, full);
    if gone.is_empty() {
        return;
    }
    // The parts that go raised keys_through; it keeps that height without them, so where it
    // starts rises to it (Dispatch wire 7.4.12).
    if let Some(through) = through {
        state.listed_epochs.insert(*target, through);
    }
    if let Some(parts) = state.parts.get_mut(target) {
        let mut index = 0;
        parts.retain(|_| {
            let keep = !gone.contains(&index);
            index += 1;
            keep
        });
    }
}

/// `cursor.set` (Dispatch wire 6.2): the current generation, and a `seq` given out already.
fn set_cursor(
    state: &mut OpsState,
    writer: Option<&AppCert>,
    position: Position,
) -> Result<(), Refusal> {
    // `OpsRequest::check_caller` refuses a signer's cursor at step 4; a batch built
    // otherwise has no app whose cursor would move.
    let Some(cert) = writer else {
        return Err(Refusal::bad_request(
            "Dispatch wire 6.2: the signer's batch carries no cursor.set",
        ));
    };
    // The cursor only moves forward: a position at or behind it leaves it where it is, and
    // isn't an error (Dispatch spec 8.3, Dispatch wire 6.2). A position of a generation a key
    // change in place continued is of the current sequence. A cursor held from outside the
    // sequence is no position in it, as `cursor_of` reads it.
    let sequence = state.sequence_from..=state.generation;
    let cursor = &mut state.apps.entry(cert.app_id()).or_default().cursor;
    let held = cursor
        .filter(|current| sequence.contains(&current.generation))
        .map(|current| current.seq);
    let continued = (state.sequence_from < state.generation).then_some(state.sequence_from);
    if check_cursor(
        position,
        state.generation,
        continued,
        state.newest_seq,
        held,
    )? == CursorMove::Moves
    {
        *cursor = Some(position);
        // The parts it now holds the keys of go (Dispatch wire 6.2), unless a full-bundle
        // request is still in force at its new position: the move that passes the part
        // completing a request ends its force, and may drop at once.
        let app = cert.app_id();
        let at = cursor_of(state, &app);
        let full = state.apps.get(&app).is_some_and(|held| in_force(held, at));
        drop_passed_parts(state, &app, full);
    }
    Ok(())
}

fn writer_app<'a>(batch: &Batch<'a>) -> Result<&'a AppCert, Refusal> {
    // `check_permission` lets only apps write these.
    batch
        .writer
        .ok_or_else(|| Refusal::bad_request("Dispatch wire 6.2: for an app only"))
}

/// One operation's per-kind limits and own rules (Dispatch wire 6.2, 6.8, 9.3), against the
/// state the earlier operations left, which it changes.
fn apply_op(
    state: &mut OpsState,
    batch: &Batch<'_>,
    op: &SignedOp,
    seq: u64,
) -> Result<(StateAfter, Option<[u8; 16]>), Refusal> {
    let body = op.body();
    let now = state.now;
    let after = match &body.kind {
        OpKind::RecordPut(put) => {
            let cert = writer_app(batch)?;
            let held = state.records.get(&put.key);
            let key_live = held.is_some_and(|h| !h.state.deleted);
            let current_bytes = held.filter(|_| key_live).map_or(0, |h| h.value_bytes);
            let new_bytes = if put.value_sealed.looks_like_delete() {
                0
            } else {
                u64::try_from(put.value_sealed.ct.len()).unwrap_or(u64::MAX)
            };
            let (live_keys, stored_bytes) = state.record_usage();
            check_quota(
                &Quota::Record {
                    live_keys,
                    stored_bytes,
                    key_live,
                    current_bytes,
                    new_bytes,
                },
                batch.limits,
            )?;
            let view = state.record_view(&put.key);
            check_record_put(
                put,
                &op.body().conditions,
                held.map(|h| (&h.state, h.revision)),
                state.data_epoch(),
                cert.holds_scope(&put.policy.read_scope),
                view.as_ref(),
            )?;
            let record = RecordState::after(put, state.generation, seq);
            let version = record.version;
            state.records.insert(
                put.key,
                HeldRecord {
                    state: record,
                    revision: ApplicationRef {
                        generation: state.generation,
                        seq,
                        item_hash: op.item_hash().map_err(Refusal::from)?,
                    },
                    value_bytes: new_bytes,
                    writer: cert.app_id(),
                    cert: cert.signed().clone(),
                    op: op.signed().clone(),
                    origin: HeldOrigin::Written {
                        proof: None,
                        upload_base: held.and_then(HeldRecord::upload_base),
                    },
                    divergent: false,
                },
            );
            StateAfter::Record(version)
        }
        OpKind::Claim(fields) => {
            let cert = writer_app(batch)?;
            let entry = fields.check()?;
            let writer = cert.app_id();
            let claim = {
                let current = |app: &[u8; 16]| state.is_served(app);
                let cx = EntryContext {
                    writer,
                    now,
                    can_read: cert.has_permission(Permission::ClaimsRead),
                    is_current: &current,
                    limits: batch.limits.claims,
                    tally: state.claim_tally(&writer),
                };
                let claim = apply_entry(state.claims.get(&entry.claim_key), &entry, &cx)?;
                let view = claim.view(&entry.claim_key, now, &current);
                (claim, view)
            };
            let (claim, view) = claim;
            state.claims.insert(entry.claim_key, claim);
            state.new_entries.push(NewClaimEntry {
                claim_key: entry.claim_key,
                step: fields.expected_step,
                seq,
                op: op.signed().clone(),
            });
            StateAfter::Claim(view)
        }
        OpKind::AllowPut { pubky, reason } => {
            let writer = writer_app(batch)?.app_id();
            let (list, outside) = match reason {
                PeerReason::Kept => (List::KeptPeers, state.totals.kept),
                PeerReason::Reply => (List::ReplyPeers, state.totals.replies),
            };
            let count = state
                .peers
                .values()
                .filter(|peer| peer.has_reason(*reason))
                .count();
            let present = state
                .peers
                .get(pubky)
                .is_some_and(|peer| peer.has_reason(*reason));
            check_quota(
                &Quota::List {
                    list,
                    entries: outside.saturating_add(len(count)),
                    present,
                },
                batch.limits,
            )?;
            let peer = state.peers.entry(*pubky).or_insert(PeerEntry {
                pubky: *pubky,
                kept: false,
                reply: None,
            });
            match reason {
                PeerReason::Kept => peer.kept = true,
                PeerReason::Reply => {
                    peer.reply.get_or_insert(ReplyGrant {
                        origin: ReplyOrigin::App(writer),
                        at: now,
                        last_used: None,
                    });
                }
            }
            state.answered_connect.insert(*pubky);
            StateAfter::Op
        }
        OpKind::AllowDelete { pubky, reason } => {
            if let Some(peer) = state.peers.get_mut(pubky) {
                match reason {
                    PeerReason::Kept => peer.kept = false,
                    PeerReason::Reply => peer.reply = None,
                }
                if !peer.kept && peer.reply.is_none() {
                    state.peers.remove(pubky);
                }
            }
            StateAfter::Op
        }
        OpKind::DenyPut { pubky } => {
            writer_app(batch)?;
            check_quota(
                &Quota::List {
                    list: List::Deny,
                    entries: state.totals.deny.saturating_add(len(state.deny.len())),
                    present: state.deny.contains(pubky),
                },
                batch.limits,
            )?;
            state.deny.insert(*pubky);
            state.answered_connect.insert(*pubky);
            StateAfter::Op
        }
        OpKind::DenyDelete { pubky } => {
            state.deny.remove(pubky);
            StateAfter::Op
        }
        OpKind::InviteCodePut(put) => {
            let cert = writer_app(batch)?;
            let held = state.invites.contains_key(&put.code_hash);
            check_quota(
                &Quota::InviteCode {
                    live: state.live_invites(),
                    held,
                },
                batch.limits,
            )?;
            check_invite_code_put(put, batch.limits.max_invite_uses, held)?;
            state.invites.insert(
                put.code_hash,
                HeldInvite {
                    max_uses: put.max_uses,
                    uses: 0,
                    writer: cert.app_id(),
                    expires_at: put.expires_at,
                },
            );
            StateAfter::Op
        }
        OpKind::InviteCodeDelete { code_hash } => {
            invite_code_delete(state.invites.remove(code_hash).is_some())?;
            StateAfter::Op
        }
        OpKind::AppPut { record } => {
            let cert = writer_app(batch)?;
            app_put(state, cert.app_id(), record)?
        }
        OpKind::ReceiveKeyPut { record } => {
            let cert = writer_app(batch)?;
            receive_key_put(state, cert, record)?
        }
        OpKind::KeyBundlePut(put) => {
            let after = key_bundle_put(state, op, put, seq)?;
            return Ok((after, Some(put.target_app_id)));
        }
        OpKind::CertPut {
            target_app_id,
            cert,
        } => {
            cert_put(state, target_app_id, cert)?;
            StateAfter::Op
        }
    };
    Ok((after, None))
}

fn len(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `app.put`, by [`check_app_put`]: a stored record moves the directory (Dispatch wire 7.4.10),
/// and drops a renewed certificate it now carries (Dispatch wire 3.8).
fn app_put(state: &mut OpsState, app: [u8; 16], record: &SignedDoc) -> Result<StateAfter, Refusal> {
    let new = AppRecord::verify(record, &state.identity).map_err(Refusal::from)?;
    let listed = state.doc.as_ref().and_then(|doc| doc.listed_cert(&app));
    let held = state.apps.get(&app).and_then(|a| a.record.as_ref());
    if check_app_put(&app, &new, listed, held)? != AppPutEffect::Unchanged {
        let now = state.now;
        let entry = state.apps.entry(app).or_default();
        if entry
            .renewed
            .as_ref()
            .is_some_and(|renewed| renewed.signed() == new.cert().signed())
        {
            entry.renewed = None;
        }
        entry.record = Some(new);
        entry.record_at = Some(now);
        state.directory_version = state.directory_version.saturating_add(1);
    }
    Ok(StateAfter::App { app_id: app })
}

/// `receive_key.put`, by [`check_receive_key_put_with_floor`]. An unchanged one's proof shows
/// the current `n` and kid (Dispatch wire 6.4 "No-ops"). A stored key moves the directory; an
/// app it makes reachable moves `apps_version` once the batch settles reachability
/// ([`OpsState::settle_directory`], Dispatch wire 7.4.10).
fn receive_key_put(
    state: &mut OpsState,
    cert: &AppCert,
    record: &SignedDoc,
) -> Result<StateAfter, Refusal> {
    let app = cert.app_id();
    let new = ReceiveKeyRecord::verify(record, cert).map_err(Refusal::from)?;
    let held = state.apps.get(&app);
    let current = held.and_then(|a| a.receive_key.as_ref());
    let highest_n = current
        .map(ReceiveKeyRecord::n)
        .or_else(|| state.highest_receive_n.get(&app).copied());
    let record_is_listed = held
        .and_then(|a| a.record.as_ref())
        .zip(state.doc.as_ref())
        .is_some_and(|(rec, doc)| doc.listed_cert(&app) == Some(rec.cert().hash()));
    let effect = check_receive_key_put_with_floor(
        &new,
        current,
        highest_n,
        held.is_some_and(|a| a.record.is_some()),
        record_is_listed,
        state.recovering,
        state.kids.contains(&new.kid()),
    )?;
    let shown = match (effect, current) {
        (ReceiveKeyEffect::Unchanged, Some(current)) => current.clone(),
        _ => {
            state.kids.insert(new.kid());
            state.highest_receive_n.insert(app, new.n());
            state.directory_version = state.directory_version.saturating_add(1);
            let entry = state.apps.entry(app).or_default();
            entry.receive_key = Some(new.clone());
            state.new_receive_keys.push((app, new.clone()));
            new
        }
    };
    Ok(StateAfter::ReceiveKey {
        n: shown.n(),
        kid: shown.kid(),
    })
}

/// Whether `app`'s full-bundle request is in force for dropping its parts, its cursor at
/// `cursor` (Dispatch wire 6.2): from the `POST /keys` until the cursor has passed the part
/// that completed it, or the part that replaced that one.
fn in_force(app: &super::state::HeldApp, cursor: u64) -> bool {
    app.full_requested.is_some() || app.full_completed.is_some_and(|done| cursor < done)
}

/// `key_bundle.put`, by [`check_key_bundle_put`], for an app the newest `identity.json` lists,
/// whatever its certificate's expiry. A pending full-bundle request ends once the stored
/// parts cover every data epoch from 1 to the current one (Dispatch wire 6.2).
fn key_bundle_put(
    state: &mut OpsState,
    op: &SignedOp,
    put: &pubky_dispatch_core::ops::KeyBundlePut,
    seq: u64,
) -> Result<StateAfter, Refusal> {
    let target = put.target_app_id;
    let withdrawn = state.kept.contains(&target);
    let epoch = state.data_epoch();
    let parts = state.parts.entry(target).or_default();
    let stored: Vec<_> = parts.iter().map(|part| part.put.clone()).collect();
    let bundle_seq = match check_key_bundle_put(put, state.doc.as_ref(), withdrawn, &stored)? {
        KeyBundleEffect::Unchanged => parts
            .iter()
            .find(|part| &part.put == put)
            .map_or(seq, |part| part.seq),
        KeyBundleEffect::Stores { replaces } => {
            let replaced: Vec<u64> = parts
                .iter()
                .enumerate()
                .filter(|(index, _)| replaces.contains(index))
                .map(|(_, part)| part.seq)
                .collect();
            let mut index = 0;
            parts.retain(|_| {
                let keep = !replaces.contains(&index);
                index += 1;
                keep
            });
            parts.push(HeldPart {
                put: put.clone(),
                seq,
                op: op.signed().clone(),
            });
            parts.sort_by_key(|part| part.put.first_epoch);
            let spans: Vec<StoredPart> = parts
                .iter()
                .map(|part| StoredPart {
                    first_epoch: part.put.first_epoch,
                    last_epoch: part.put.last_epoch,
                    seq: part.seq,
                })
                .collect();
            // A full-bundle request is in force from the `POST /keys` until the target's
            // cursor has passed the part that completed it, or the part that replaced that
            // one: until then the app hasn't read the parts it asked for, which may include
            // ones it passed before a restore (Dispatch wire 6.2). It is judged as it was before
            // this part, so this part's `seq` keeps a request it completes in force after.
            let full = state
                .apps
                .get(&target)
                .is_some_and(|app| in_force(app, cursor_of(state, &target)));
            if covers(&spans, epoch)
                && let Some(app) = state.apps.get_mut(&target)
                && app.full_requested.is_some()
            {
                app.full_requested = None;
                app.full_completed = Some(seq);
            }
            // A part that replaces the one that completed a request in force carries the
            // force on: the replaced item now shows as a stub, which the app passes without
            // fetching, so the force runs until the app passes this part (Dispatch wire 6.2).
            if full
                && let Some(app) = state.apps.get_mut(&target)
                && app
                    .full_completed
                    .is_some_and(|done| replaced.contains(&done))
            {
                app.full_completed = Some(seq);
            }
            // No stored part goes here but those this one replaces (Dispatch wire 6.2): the
            // part just stored is past every cursor, and a part the target's cursor has passed
            // and its `keys_through` covers went at the `cursor.set` that passed it, or at the
            // one that ended a request's force ([`set_cursor`]); `cursor.set` is the one
            // writer that moves a cursor, and `keys_through` rises only as a cursor passes
            // parts.
            seq
        }
    };
    Ok(StateAfter::KeyBundle { bundle_seq })
}

/// `cert.put`, by [`check_cert_put`], for an app the newest `identity.json` lists, whatever its
/// certificate's expiry.
fn cert_put(state: &mut OpsState, target: &[u8; 16], cert: &SignedDoc) -> Result<(), Refusal> {
    let renewed = AppCert::verify(cert, &state.identity).map_err(Refusal::from)?;
    let withdrawn = state.kept.contains(target);
    let held = state.apps.entry(*target).or_default();
    let record_cert = held.record.as_ref().map(AppRecord::cert);
    if check_cert_put(
        &renewed,
        record_cert,
        state.doc.as_ref(),
        withdrawn,
        held.renewed.as_ref(),
    )? == CertPutEffect::Stores
    {
        held.renewed = Some(renewed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::batch::state::{HeldApp, Needs};
    use pubky_dispatch_core::{
        claims::{Claim, ClaimTally},
        ops::{Condition, OpKind},
    };
    use serde_json::Value;

    fn chain() -> Value {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../spec/vectors/chain.json");
        serde_json::from_slice(&std::fs::read(path).expect("chain.json")).expect("json")
    }

    fn op(chain: &Value, index: usize) -> SignedOp {
        let signed: SignedDoc =
            serde_json::from_value(chain["items"][index]["item"].clone()).expect("op");
        SignedOp::peek(&signed).expect("op")
    }

    /// The wallet's record, from `chain.json`'s `app.put`.
    fn wallet(chain: &Value) -> AppRecord {
        let app_put = op(chain, 2);
        let OpKind::AppPut { record } = &app_put.body().kind else {
            panic!("not an app.put");
        };
        AppRecord::verify(record, &app_put.body().identity).expect("record")
    }

    #[test]
    fn test_batch_needs_names_what_the_batch_touches() {
        let chain = chain();
        // Seq 7's claim, conditioned on the record seq 8 updates.
        let ops = [op(&chain, 5), op(&chain, 6)];
        let needs = Needs::of(&ops);
        assert_eq!(needs.records.len(), 1);
        assert_eq!(needs.claims.len(), 1);
        assert!(needs.pubkys.is_empty() && needs.invites.is_empty() && needs.targets.is_empty());
        let OpKind::RecordPut(put) = &ops[1].body().kind else {
            panic!("not a record.put");
        };
        assert!(needs.records.contains(&put.key));
        assert!(matches!(
            ops[0].body().conditions.first(),
            Some(Condition::RecordVersion { key, .. }) if key == &put.key
        ));
    }

    #[test]
    fn test_batch_totals_count_the_rest_of_the_account() {
        let mut state = OpsState::new([1; 32], 1, 4, 1_000);
        state.totals.claims = ClaimTally {
            claims: 10,
            created_by_writer: 2,
            open_attempts_of_writer: 1,
        };
        let writer = [5; 16];
        state.claims.insert(
            [9; 32],
            Claim {
                creator: Some(writer),
                ..Claim::default()
            },
        );
        assert_eq!(
            state.claim_tally(&writer),
            ClaimTally {
                claims: 11,
                created_by_writer: 3,
                open_attempts_of_writer: 1,
            }
        );
        state.totals.live_invites = 3;
        state.invites.insert(
            [1; 32],
            HeldInvite {
                max_uses: 1,
                uses: 0,
                writer,
                expires_at: 2_000,
            },
        );
        state.invites.insert(
            [2; 32],
            HeldInvite {
                max_uses: 1,
                uses: 0,
                writer,
                expires_at: 1_000,
            },
        );
        assert_eq!(state.live_invites(), 4, "the expired code doesn't count");
        assert_eq!(state.record_usage(), (0, 0));
    }

    #[test]
    fn test_batch_cursor_is_for_apps_and_reached_positions() {
        let chain = chain();
        let record = wallet(&chain);
        let cert = record.cert().clone();
        let limits = Limits::default();
        let mut state = OpsState::new(cert.identity(), 1, 4, 1_000);
        state.apps.insert(
            cert.app_id(),
            HeldApp {
                record: Some(record),
                ..HeldApp::default()
            },
        );
        let batch = |writer, seq| Batch {
            ops: &[],
            writer,
            cursor: Some(Position { generation: 1, seq }),
            first_seq: 5,
            limits: &limits,
        };
        assert_eq!(
            apply(&mut state.clone(), &batch(None, 1))
                .expect_err("signer")
                .status(),
            400
        );
        assert_eq!(
            apply(&mut state.clone(), &batch(Some(&cert), 5))
                .expect_err("unreached")
                .status(),
            400
        );
        apply(&mut state, &batch(Some(&cert), 4)).expect("cursor");
        assert_eq!(
            state.apps[&cert.app_id()].cursor,
            Some(Position {
                generation: 1,
                seq: 4
            })
        );
        // Nothing else moved.
        assert_eq!(state.directory_version, 0);
    }

    #[test]
    fn test_batch_cursor_of_another_sequence_holds_no_position() {
        // A cursor held from outside the account's sequence is no position in it, as
        // `cursor_of` reads it: a `cursor.set` within the sequence moves it, whatever its `seq`
        // (Dispatch wire 6.2). Within the sequence, one at or behind the held cursor stays.
        let chain = chain();
        let record = wallet(&chain);
        let cert = record.cert().clone();
        let limits = Limits::default();
        let mut state = OpsState::new(cert.identity(), 3, 4, 1_000);
        state.sequence_from = 2;
        let held = |generation, seq| HeldApp {
            record: Some(record.clone()),
            cursor: Some(Position { generation, seq }),
            ..HeldApp::default()
        };
        let batch = |generation, seq| Batch {
            ops: &[],
            writer: Some(&cert),
            cursor: Some(Position { generation, seq }),
            first_seq: 5,
            limits: &limits,
        };
        state.apps.insert(cert.app_id(), held(1, 9));
        apply(&mut state, &batch(3, 2)).expect("cursor");
        assert_eq!(
            state.apps[&cert.app_id()].cursor,
            Some(Position {
                generation: 3,
                seq: 2
            })
        );
        state.apps.insert(cert.app_id(), held(2, 3));
        apply(&mut state, &batch(3, 2)).expect("cursor");
        assert_eq!(
            state.apps[&cert.app_id()].cursor,
            Some(Position {
                generation: 2,
                seq: 3
            })
        );
    }
}
