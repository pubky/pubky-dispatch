//! Stateful record write application, staging, follow/flagging, absence transitions, and
//! synchronous protocol callback views (Dispatch wire 6.2; Dispatch spec 8.2, 10.1, 10.3).
//!
//! Read-only record storage queries live in [`super::store`] and read-only write acceptance,
//! evidence dating, predecessor/regression evaluation, and repair checks live in
//! [`super::accept`].

use pubky_dispatch_core::enc::b64;
use pubky_dispatch_core::ops::{RecordVersion, SignedOp};
use pubky_dispatch_core::records::AppCert;
use pubky_dispatch_core::shared::ApplicationRef;

use super::accept::{QualifiedMark, evaluate_predecessor_and_regression};
use super::evidence::{DeleteState, FollowedWrite, Historical, Order, Placement};
use super::holds::DeletionHolds;
use super::inventory;
use super::store::{DutyCursor, RecordStore, keep_cert, owners_of_collection, set_care};
use super::{
    Accepted, Collection, CurrentAt, FLAGGED_WRITES_PER_RECORD, FlaggedWrite, HeldRecord,
    MissingFrom, ObservationSource, RecordContent, RefusedVersion, SeenMark, SharedRecord, Shown,
    Taken, UnconfirmedWrite, Unopened, absence_is_rollback, collection_prefix, cut_reason,
    flag_key, flag_prefix, record_key_of, seen_key, store_corrupt, unconfirmed_key,
};
use crate::app::MAX_SEEN_MARK_BYTES;
use crate::app::context::{ContextState, ReceiveContext};
use crate::app::deletion;
use crate::app::events::{AppEvent, Duty};
use crate::app::protocol::{
    LocalWrite, Protocol, RecordDeletion, RecordMarkContext, RecordObservation, RecordRepair,
    StoreFailure, WriteBase,
};
use crate::app::protocols::ProtocolSet;
use crate::app::put_back::RecordHold;
use crate::app::state::{Reader, Tx};
use crate::app::uploaded;
use crate::app::{AppError, FeedPosition, FiledCopy};
use crate::error::StoreError;

/// Read-only view of record storage and receive-context state needed by synchronous
/// protocol callbacks (`observe_record`, `record_lifetime_ended`, `record_let_go`,
/// `record_put_back`, `record_put_back_successor`) without borrowing `App` or `AppState`.
pub(in crate::app) struct RecordCallbackView<'a> {
    pub(in crate::app) records: RecordStore<'a>,
    pub(in crate::app) context: ContextState<'a>,
}

fn receive_context<'a>(
    view: &'a RecordCallbackView<'_>,
    owner: &'a str,
    tx: &'a Tx,
) -> ReceiveContext<'a> {
    ReceiveContext::new(
        view.context,
        view.records.protocols,
        owner,
        view.records.reader.read_only(),
        view.records.reader.ns(),
        false,
        &[],
        tx.pending_local(),
        tx.pending_writes(),
    )
}

fn stage_owner_writes(owner: &str, local: Vec<LocalWrite>, tx: &mut Tx) -> Result<(), AppError> {
    let bytes = crate::app::local_writes_bytes(&local);
    if bytes > crate::app::MAX_STEP_LOCAL_BYTES {
        return Err(StoreError::TooLarge {
            size: u64::try_from(bytes).unwrap_or(u64::MAX),
            cap: crate::app::MAX_STEP_LOCAL_BYTES as u64,
        }
        .into());
    }
    tx.local(&crate::app::protocols::qualify(owner, local))
}

/// Consult `hold`'s collection owner with a verified [`RecordDeletion`] view.
pub(in crate::app) fn with_deletion<T>(
    view: &RecordCallbackView<'_>,
    hold: &deletion::Observation,
    deletion: &SignedOp,
    tx: &Tx,
    consult: impl FnOnce(
        &dyn Protocol,
        &RecordDeletion<'_>,
        &ReceiveContext<'_>,
    ) -> Result<T, StoreFailure>,
) -> Result<T, AppError> {
    let owner = view
        .records
        .protocols
        .of_collection(&hold.collection)
        .ok_or_else(store_corrupt)?;
    let (opened, policy, writer, expected_version) = deletion::build_deletion_callback_data(
        &view.records,
        view.context.scope_keys,
        hold,
        deletion,
    )?;
    let input = RecordDeletion {
        collection: &hold.collection,
        key: &hold.key,
        version: hold.delete.version,
        original_in_current_generation: hold.authenticated
            && hold.generation == view.records.meta.generation
            && deletion.body().generation == hold.generation
            && hold.delete.version == RecordVersion::new(hold.generation, hold.seq),
        writer,
        item_hash: hold.delete.item_hash,
        seen: hold.seen.as_ref().map(|m| m.mark.as_slice()),
        page_time_ms: hold.page_time_ms,
        policy: opened.as_ref().map(|_| &policy),
        exact_version_authenticated: opened.is_some()
            && hold
                .predecessor
                .as_ref()
                .is_some_and(|prior| prior.exact && prior.dated_at_expected),
        exact_value: opened
            .as_deref()
            .filter(|_| hold.predecessor.as_ref().is_some_and(|prior| prior.exact)),
        base: WriteBase {
            repair: None,
            expected_version,
            held: hold.held,
            conditions: deletion.body().conditions.clone(),
            written_at_ms: hold.written_at_ms.filter(|_| hold.time_proved),
        },
    };
    let cx = receive_context(view, &hold.owner, tx);
    consult(owner.protocol.as_ref(), &input, &cx).map_err(AppError::Protocol)
}

/// First observation of a delete, or the first feed page for a retained record view.
/// A retry of either sees its observation already committed.
pub(in crate::app) fn take_put_back_observation(
    view: &RecordCallbackView<'_>,
    holds: &mut DeletionHolds,
    duty: DutyCursor,
    hold: RecordHold,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let deletion = SignedOp::peek(&hold.observation.operation).map_err(|_| store_corrupt())?;
    let answer = with_deletion(
        view,
        &hold.observation,
        &deletion,
        tx,
        |owner, input, cx| owner.record_put_back(input, cx),
    );
    holds.apply_observation_answer(hold, answer, &view.records, duty, tx)
}

/// `tell` the protocol of `collection` something of the record at `key`, and add its writes to
/// the commit.
fn tell_record_owner(
    view: &RecordCallbackView<'_>,
    key: [u8; 32],
    collection: &Collection,
    tx: &mut Tx,
    tell: impl FnOnce(
        &dyn Protocol,
        &RecordMarkContext<'_>,
        &ReceiveContext<'_>,
    ) -> Result<Vec<LocalWrite>, StoreFailure>,
) -> Result<(), AppError> {
    let owner = view
        .records
        .protocols
        .of_collection(&collection.name)
        .ok_or_else(store_corrupt)?;
    let record = RecordMarkContext {
        key,
        collection,
        identity: view.records.meta.identity,
        naming: view.records.naming,
    };
    let context = receive_context(view, &owner.name, tx);
    let local = tell(owner.protocol.as_ref(), &record, &context).map_err(AppError::Protocol)?;
    stage_owner_writes(&owner.name, local, tx)
}

/// Apply the collection owner's changes at the same verified boundary as its
/// native mark, including a later covering view of the delete (Dispatch spec 8.2).
fn end_record_lifetime(
    view: &RecordCallbackView<'_>,
    key: [u8; 32],
    collection: &Collection,
    version: RecordVersion,
    tx: &mut Tx,
) -> Result<(), AppError> {
    tell_record_owner(view, key, collection, tx, |protocol, record, context| {
        protocol.record_lifetime_ended(record, version, context)
    })?;
    tx.delete(&seen_key(&key))
}

/// Let go of a record of which the app has nothing but its mark, if that, and
/// which this commit keeps as `filed` (Dispatch spec 10.4).
pub(in crate::app) fn let_seen_go(
    view: &RecordCallbackView<'_>,
    collection: &Collection,
    filed: FiledCopy,
    tx: &mut Tx,
) -> Result<(), AppError> {
    tx.delete(&seen_key(&filed.key))?;
    tell_record_owner(
        view,
        filed.key,
        collection,
        tx,
        |protocol, record, context| protocol.record_let_go(record, &[filed], context),
    )
}

/// Stage the local store cleanup for letting a filed copy go: clear care, mark absence in
/// collection inventory if previously gone, and delete index row, record, and flags.
async fn stage_let_copy_go_cleanup(
    records: &RecordStore<'_>,
    copy: &SharedRecord,
    held_gone: Option<FeedPosition>,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let key = copy.key;
    let collection_id = records.collection_id(&copy.collection);
    set_care(records.reader, &collection_id, &key, false, tx).await?;
    if let Some(gone) = held_gone {
        inventory::observe_member(
            records,
            &collection_id,
            &key,
            gone,
            inventory::Member::Absent,
            tx,
        )
        .await?;
    }
    let index = collection_prefix(&collection_id);
    tx.delete(&format!("{index}{}", b64(&key)))?;
    tx.delete(&record_key_of(&key))?;
    tx.delete_prefix(&flag_prefix(&key))
}

/// Stage letting go of one deleted record copy once its history files (`filed`) account for it.
pub(super) async fn stage_let_copy_go(
    view: &RecordCallbackView<'_>,
    copy: &SharedRecord,
    held: Option<HeldRecord>,
    filed: &[FiledCopy],
    tx: &mut Tx,
) -> Result<(), AppError> {
    let key = copy.key;
    let collection = Collection::new(&copy.collection, copy.policy.clone());
    // The protocol hears of the end of a lifetime as at any other delete: of a collection that
    // has them, by the delete that ended it, if the service proved one.
    let deleted = held.as_ref().and_then(HeldRecord::proved_delete);
    let owner = view.records.protocols.of_collection(&copy.collection);
    let has_lifetimes =
        owner.is_some_and(|owner| owner.protocol.mark_ends_at_delete(&copy.collection));
    match deleted.filter(|_| has_lifetimes) {
        Some(version) => end_record_lifetime(view, key, &collection, version, tx)?,
        None => tx.delete(&seen_key(&key))?,
    }
    tell_record_owner(view, key, &collection, tx, |protocol, record, context| {
        protocol.record_let_go(record, filed, context)
    })?;
    stage_let_copy_go_cleanup(&view.records, copy, held.and_then(|h| h.gone_at()), tx).await
}

/// Commit what the collection owner learned with the accepted record (Dispatch spec 8.2,
/// 12.4) and clear care status once observed.
async fn observe_readable_record(
    view: &RecordCallbackView<'_>,
    key: &[u8; 32],
    record: &HeldRecord,
    previous: Option<&HeldRecord>,
    source: ObservationSource,
    newer: bool,
    tx: &mut Tx,
) -> Result<(), AppError> {
    if !record.authenticated || matches!(record.content, RecordContent::Unreadable(_)) {
        return Ok(());
    }
    let records = &view.records;
    let Some(owner) = records.protocols.of_collection(&record.collection) else {
        return Ok(());
    };
    let prior_divergence = match tx.pending_state(&uploaded::divergent_key(key)) {
        Some(held) => held,
        None => uploaded::is_divergent(records.reader, key).await?,
    };
    let current = records
        .record_source_current(
            key,
            &record.collection,
            source,
            record.applied,
            record.observed,
            tx,
        )
        .await?;
    let divergent = source.divergent(current, prior_divergence, newer);
    if record.content.value().is_some() {
        let accepted = record.shared(key, divergent, records.protocols);
        let before = previous.map(|held| held.shared(key, prior_divergence, records.protocols));
        let input = RecordObservation {
            record: &accepted,
            previous: before.as_ref(),
            operation: &record.op,
            application: record.applied,
            current,
        };
        let context = receive_context(view, &owner.name, tx);
        let local = owner
            .protocol
            .observe_record(&input, &context)
            .map_err(AppError::Protocol)?;
        stage_owner_writes(&owner.name, local, tx)?;
    }
    if !divergent
        && !record.needs_care(records.protocols)
        && !record.waits_for_file(records.protocols)
    {
        let collection_id = records.collection_id(&record.collection);
        set_care(records.reader, &collection_id, key, false, tx).await?;
    }
    Ok(())
}

/// Withdraw only the matching content when its authenticated date disqualifies the writer's
/// grant, or when an unconfirmed first write is now refused (Dispatch spec 10.3), keeping the
/// application's next-write base.
pub(super) async fn retire_refused_grant(
    records: &RecordStore<'_>,
    key: &[u8; 32],
    checked: Option<&RefusedVersion>,
    tx: &mut Tx,
) -> Result<(), AppError> {
    if let Some(RefusedVersion::Follow(followed)) = checked
        && let Some(mut held) = records.held_in(key, tx).await?
        && held.item_hash == followed.0.applied.item_hash
        && (followed.0.written_at_ms.is_some()
            || held.content == RecordContent::Unreadable(Unopened::Unconfirmed))
    {
        held.content = RecordContent::Unreadable(Unopened::Refused);
        if let Some(time) = followed.0.written_at_ms {
            held.written_at_ms = Some(time);
        }
        if held.follow.is_none() {
            let mut write = followed.0.clone();
            write.applied = held.applied;
            held.follow = Some(write);
        }
        records.put_held(tx, key, &held).await?;
    }
    Ok(())
}

/// Record the reason for refusing a write whose signature identifies its writer, capping entries
/// per record at [`FLAGGED_WRITES_PER_RECORD`] by evicting the lowest shown version first, and
/// queue [`AppEvent::WriteFlagged`] on `tx` for post-commit delivery.
pub(super) async fn flag_write(
    reader: &Reader,
    shown: Shown,
    writer: [u8; 16],
    reason: String,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let Shown {
        key,
        version,
        write,
    } = shown;
    let key = &key;
    let reason = cut_reason(reason);
    let flagged = FlaggedWrite {
        key: *key,
        version,
        writer,
        reason: reason.clone(),
    };
    let entry = flag_key(key, &write);
    let prefix = flag_prefix(key);
    let mut present: Vec<(String, Option<RecordVersion>)> = reader
        .scan::<FlaggedWrite>(&prefix)
        .await?
        .into_iter()
        .map(|(rest, kept)| (format!("{prefix}{rest}"), Some(kept.version)))
        .filter(|(at, _)| tx.pending_state(at) != Some(false))
        .collect();
    for rest in tx.pending_put_keys(&prefix) {
        let at = format!("{prefix}{rest}");
        match present.iter_mut().find(|(held, _)| *held == at) {
            Some(held) => held.1 = None,
            None => present.push((at, None)),
        }
    }
    if !present.iter().any(|(at, _)| *at == entry) {
        let over = (present.len() + 1).saturating_sub(FLAGGED_WRITES_PER_RECORD);
        let mut stored: Vec<(String, RecordVersion)> = present
            .into_iter()
            .filter_map(|(at, version)| Some((at, version?)))
            .collect();
        stored.sort_by_key(|(_, version)| *version);
        for (at, _) in stored.iter().take(over) {
            tx.delete(at)?;
        }
    }
    tx.put(&entry, &flagged)?;
    tx.report(AppEvent::WriteFlagged {
        key: *key,
        writer,
        reason,
    });
    Ok(())
}

/// Date matching deletion holds when `write` carries a deletion timestamp.
fn date_deletion(
    holds: &mut DeletionHolds,
    key: &[u8; 32],
    write: &FollowedWrite,
    cert: Option<&AppCert>,
    tx: &mut Tx,
) -> Result<(), AppError> {
    if let Some(t) = write.written_at_ms.filter(|_| write.deleted) {
        let auth = write.version.authenticated.then_some(write.version.version);
        holds.date_matching(
            key,
            write.applied.item_hash,
            t,
            cert,
            auth,
            write.proof.as_ref(),
            tx,
        )?;
    }
    Ok(())
}

/// Follow a refused write's version when it is the Dispatch's current one for a held record so
/// the next write builds on it (Dispatch spec 8.2). Reports emitted events on `tx`.
pub(super) async fn follow_write(
    records: &RecordStore<'_>,
    holds: &mut DeletionHolds,
    key: &[u8; 32],
    mut write: FollowedWrite,
    placement: Placement,
    tx: &mut Tx,
) -> Result<(), AppError> {
    date_deletion(holds, key, &write, None, tx)?;
    let time = write.written_at_ms;
    let Some(mut held) = records.held_in(key, tx).await? else {
        return Ok(());
    };
    let current = placement.at.filter(|_| placement.historical.is_none());
    let was_deleted = held.kept_over_delete(records.protocols);
    let taken = write
        .delete
        .as_ref()
        .is_some_and(|delete| delete.state == DeleteState::Taken);
    let mut changed = false;
    if write.applied.item_hash == held.item_hash {
        write.retain(held.write_version(), held.proof.as_ref());
    }
    if let Some(mut followed) = held
        .follow
        .take_if(|f| f.applied.item_hash == write.applied.item_hash)
    {
        followed.retain(write.version, write.proof.as_ref());
        followed.written_at_ms = time.or(followed.written_at_ms);
        // A delete that passes every check names nobody, whatever it lacked before. Shown
        // with less later, it stays taken. Once the write is named, any kept delete is dead.
        followed.named = write.named || (followed.named && !taken);
        if followed.named {
            followed.delete = None;
        } else {
            let before = followed.delete.as_ref().map(|delete| delete.state);
            if write.delete.as_ref().map(|delete| delete.state) >= before {
                followed.delete = write.delete.take();
            }
        }
        if current.is_some() {
            followed.applied = write.applied;
        }
        write = followed;
    } else if current.is_some() && placement.selects_base && placement.base != Order::Equal {
        changed = taken;
        if !write.named && !taken {
            tx.report(AppEvent::WriteNotTaken { key: *key });
        }
    } else {
        return Ok(());
    }
    if let Some(at) = current {
        held.reconcile_base(at, Some((write, placement.upload_version)));
    } else {
        held.follow = Some(write);
    }
    if let Some(f) = held
        .follow
        .as_ref()
        .filter(|f| f.applied.item_hash == held.item_hash)
    {
        held.version = f.version.version;
        held.authenticated = f.version.authenticated;
        held.proof = f.proof.clone();
        held.written_at_ms = time.or(held.written_at_ms);
    }
    if changed || held.kept_over_delete(records.protocols) != was_deleted {
        tx.report(AppEvent::RecordChanged { key: *key });
    }
    records.put_held(tx, key, &held).await
}

/// Lifetime-mark posture of an accepted write's collection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LifetimeMark {
    /// Collection does not end seen marks at delete.
    None,
    /// Collection uses lifetime marks; this write does not end the mark.
    Keep,
    /// Collection uses lifetime marks and this qualified, base-selecting delete ends it.
    End,
}

/// Source of the seen mark evaluated by [`stage_seen_mark`].
enum MarkSource<'a> {
    /// Pre-validated qualified mark returned by `qualify_record_mark`.
    Qualified(Vec<u8>),
    /// Prior stored seen mark to feed into `Protocol::record_seen`.
    Prior(Option<&'a [u8]>),
}

/// Intermediate local state loaded before optional put-back evaluation and write installation.
pub(super) struct TakePrep {
    pub(super) held: Option<HeldRecord>,
    seen: Option<SeenMark>,
    qualified: QualifiedMark,
    proved_followed: Option<ApplicationRef>,
    reopened: bool,
    current: Option<FeedPosition>,
    observed: FeedPosition,
    selects_base: bool,
    lifetime: LifetimeMark,
    settling_own: bool,
    pub(super) check_put_back: bool,
}

/// Prepare an accepted write for installation: date matching deletions, enforce the owed-deletion
/// barrier, persist the writer certificate, and load held/seen state and qualification context.
/// Returns `Ok(None)` when an earlier owed deletion holds this write (`Taken::Waits`).
pub(super) async fn prepare_take_write(
    records: &RecordStore<'_>,
    holds: &mut DeletionHolds,
    accepted: &Accepted,
    settling_own: bool,
    tx: &mut Tx,
) -> Result<Option<TakePrep>, AppError> {
    let key = accepted.key;
    let placement = accepted.placement;
    date_deletion(holds, &key, &accepted.write, Some(&accepted.cert), tx)?;
    if !settling_own {
        let owner = records
            .protocols
            .of_collection(&accepted.collection.name)
            .map(|o| o.name.as_str());
        if holds.has_earlier_owed_deletion(records, key, owner, accepted.write.applied) {
            return Ok(None);
        }
    }
    let owner = records.protocols.of_collection(&accepted.collection.name);
    keep_cert(&accepted.cert, tx)?;
    let held = records.held_in(&key, tx).await?;
    let seen: Option<SeenMark> = records.reader.get_in_tx(&seen_key(&key), tx).await?;
    let qualified_outcome = accepted.content.value().and_then(|value| {
        let input = RecordMarkContext {
            key,
            collection: &accepted.collection,
            identity: records.meta.identity,
            naming: records.naming,
        };
        owner?
            .protocol
            .qualify_record_mark(&input, seen.as_ref().map(|m| m.mark.as_slice()), value)
    });
    let proved_followed = held
        .as_ref()
        .filter(|h| accepted.time.is_some() && !h.gone)
        .and_then(|h| h.follow.as_ref())
        .filter(|f| !f.named && f.applied.item_hash == accepted.write.applied.item_hash)
        .map(|f| f.applied);
    let reopened = proved_followed.is_some()
        || held.as_ref().is_some_and(|h| {
            h.item_hash == accepted.write.applied.item_hash
                && (h.content == RecordContent::Unreadable(Unopened::Unconfirmed)
                    || ((h.content.waits_for_key()
                        || (h.content == RecordContent::Unreadable(Unopened::Refused)
                            && (qualified_outcome.is_some()
                                || h.follow.as_ref().is_some_and(|f| !f.named))))
                        && !matches!(accepted.content, RecordContent::Unreadable(_))))
        });
    let current = placement.at.filter(|_| placement.historical.is_none());
    let observed = current
        .or_else(|| held.as_ref().map(|h| h.observed))
        .ok_or_else(store_corrupt)?;
    let selects_base = current.is_some() && placement.selects_base;
    let lifetime_mark = accepted.collection.policy.permanent.is_none()
        && owner.is_some_and(|o| o.protocol.mark_ends_at_delete(&accepted.collection.name));
    let needs_current = qualified_outcome.is_some()
        || (lifetime_mark && accepted.content == RecordContent::Deleted);
    let qualifiable = if needs_current
        && placement.historical.is_none()
        && accepted.write.version.authenticated
        && !accepted.doubtful
    {
        let covers = records
            .record_source_current(
                &key,
                &accepted.collection.name,
                accepted.observation,
                accepted.write.applied,
                observed,
                tx,
            )
            .await?;
        let previous = match tx.pending_state(&uploaded::divergent_key(&key)) {
            Some(held) => held,
            None => uploaded::is_divergent(records.reader, &key).await?,
        };
        covers
            && !accepted.observation.divergent(
                covers,
                previous,
                placement.content == Order::Newer && !reopened,
            )
    } else {
        false
    };
    let qualified = QualifiedMark::from_outcome(qualified_outcome, qualifiable);
    let check_put_back = accepted.current_for_publication() && qualified.valid_for_put_back();
    let lifetime = if !lifetime_mark {
        LifetimeMark::None
    } else if selects_base && qualifiable && accepted.content == RecordContent::Deleted {
        LifetimeMark::End
    } else {
        LifetimeMark::Keep
    };
    Ok(Some(TakePrep {
        held,
        seen,
        qualified,
        proved_followed,
        reopened,
        current,
        observed,
        selects_base,
        lifetime,
        settling_own,
        check_put_back,
    }))
}

/// Resolve an already-held record when an accepted non-reopened write is `Equal`,
/// `Historical`, or `Older`, preserving lifetime-end, held-record persistence, change
/// notification, historical short-circuit, and readable-observation ordering.
async fn apply_existing_write(
    view: &RecordCallbackView<'_>,
    holds: &mut DeletionHolds,
    accepted: Accepted,
    previous: HeldRecord,
    prep: &TakePrep,
    tx: &mut Tx,
) -> Result<Taken, AppError> {
    let records = &view.records;
    let key = accepted.key;
    let placement = accepted.placement;

    if placement.content == Order::Equal {
        let confirms = if let CurrentAt::KeyAtKnownTip(tip, divergent) = accepted.current_at
            && matches!(placement.historical, Some(Historical::Overtaken(..)))
            && previous.observed.generation == tip.generation
            && previous.observed.seq > tip.version
            && records.cert.holds_scope(&previous.policy.read_scope)
            && previous.matches_accepted_view(&accepted)
        {
            uploaded::is_divergent(records.reader, &key).await? == divergent
        } else {
            false
        };
        let mut upgraded = previous.clone();
        upgraded.retain_equal_evidence(&accepted, confirms);
        if prep.selects_base {
            upgraded.select_equal_write(
                accepted.write,
                prep.observed,
                placement.upload_version,
                records.meta.generation,
            );
        }
        let end_lifetime = prep.lifetime == LifetimeMark::End
            && upgraded.content == RecordContent::Deleted
            && upgraded.follow.is_none();
        let notify_changed = previous.kept_over_delete(records.protocols)
            && !upgraded.kept_over_delete(records.protocols);
        if end_lifetime {
            end_record_lifetime(view, key, &accepted.collection, upgraded.version, tx)?;
        }
        if upgraded != previous {
            records.put_held(tx, &key, &upgraded).await?;
        }
        if notify_changed {
            tx.report(AppEvent::RecordChanged { key });
        }
        if let Some(h) = placement.historical.filter(|_| !confirms) {
            return Ok(Taken::Historical(h));
        }
        observe_readable_record(
            view,
            &key,
            &upgraded,
            Some(&previous),
            accepted.observation,
            false,
            tx,
        )
        .await?;
        return Ok(
            if matches!(
                upgraded.content,
                RecordContent::Unreadable(
                    Unopened::Refused | Unopened::Unconfirmed | Unopened::DoesNotOpen
                )
            ) {
                Taken::Flagged
            } else {
                Taken::Equal
            },
        );
    }
    if let Some(h) = placement.historical {
        follow_write(records, holds, &key, accepted.write, placement, tx).await?;
        return Ok(Taken::Historical(h));
    }
    match placement.content {
        Order::Older(write) => {
            if prep.selects_base && accepted.current_at.viewed() {
                follow_write(records, holds, &key, accepted.write, placement, tx).await?;
            }
            Ok(Taken::Older(write))
        }
        Order::Equal | Order::Newer | Order::Overtaken(_, _) => Err(store_corrupt()),
    }
}

/// Pure synchronous seen-mark staging for an accepted write. Stages `hw/<key>` puts/deletes or
/// [`Duty::RecordUncheckable`] into `tx` and returns `Some(version)` when the write ends a
/// collection lifetime mark.
fn stage_seen_mark(
    protocols: &ProtocolSet,
    accepted: &Accepted,
    source: MarkSource<'_>,
    own: bool,
    lifetime: LifetimeMark,
    duty: DutyCursor,
    tx: &mut Tx,
) -> Result<Option<RecordVersion>, AppError> {
    let key = accepted.key;
    let new_value = accepted.content.value();
    let keeps_mark = (own
        && (accepted.content == RecordContent::Deleted || accepted.content.waits_for_key()))
        || (lifetime != LifetimeMark::None && new_value.is_none());
    let marked = match source {
        MarkSource::Qualified(mark) => Some(mark),
        MarkSource::Prior(_) if keeps_mark => None,
        MarkSource::Prior(prior) => protocols.record_seen(
            &accepted.collection.name,
            if own { None } else { prior },
            new_value,
        ),
    };
    match marked {
        Some(mark) if mark.len() > MAX_SEEN_MARK_BYTES => {
            if own {
                tx.delete(&seen_key(&key))?;
            }
            let to = owners_of_collection(protocols, &accepted.collection.name);
            tx.stage_duty(
                duty.next,
                duty.epoch,
                to,
                Duty::RecordUncheckable {
                    key,
                    writer: accepted.writer,
                    generation: accepted.write.version.version.generation,
                    version: accepted.write.version.version.version,
                    mark_bytes: u64::try_from(mark.len()).unwrap_or(u64::MAX),
                },
            )?;
            Ok(None)
        }
        Some(mark) => {
            tx.put(&seen_key(&key), &SeenMark { mark })?;
            Ok(None)
        }
        None if lifetime == LifetimeMark::End => Ok(Some(accepted.write.version.version)),
        None if own && !keeps_mark => {
            tx.delete(&seen_key(&key))?;
            Ok(None)
        }
        None => Ok(None),
    }
}

/// Pure synchronous assembly of the [`HeldRecord`] installed for a newly accepted write,
/// carrying forward prior observation and follow metadata when the write does not select a
/// new base.
fn build_installed_record(
    accepted: Accepted,
    previous: Option<&HeldRecord>,
    generation: u64,
    observed: FeedPosition,
    selects_base: bool,
    reopened: bool,
    proved_followed: Option<ApplicationRef>,
) -> HeldRecord {
    let live_in = accepted.content.live_in(
        &accepted.collection.policy,
        previous.and_then(|h| h.live_in),
        generation,
    );
    let mut record = accepted.into_held(observed, live_in);
    if let Some(previous) = previous.filter(|_| !selects_base) {
        record.upload_version = previous.upload_version;
        record.observed = previous.observed;
        record.gone = previous.gone;
        if let Some(followed) = proved_followed {
            record.applied = followed;
        } else {
            if reopened {
                record.applied = previous.applied;
            }
            if previous.content != RecordContent::Unreadable(Unopened::Unconfirmed)
                || previous
                    .follow
                    .as_ref()
                    .is_some_and(|f| f.applied.item_hash != record.item_hash)
            {
                record.follow = previous.follow.clone();
            }
        }
    }
    record
}

/// Apply an accepted record write after optional put-back resolution: retire successor
/// receipts, resolve `Equal`/`Historical`/`Older` short-circuits, evaluate predecessor and
/// regression rules, deliver any new deletion observation, update seen-mark/lifetime/readable
/// observation, and persist the resulting [`HeldRecord`] in `tx`. All informational events are
/// staged on `tx` for post-commit delivery.
#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_accepted_write(
    view: &RecordCallbackView<'_>,
    holds: &mut DeletionHolds,
    duty: DutyCursor,
    mut accepted: Accepted,
    mut prep: TakePrep,
    repair: Option<RecordRepair>,
    page_time_ms: Option<u64>,
    tx: &mut Tx,
) -> Result<Taken, AppError> {
    let records = &view.records;
    let key = accepted.key;
    let placement = accepted.placement;

    if prep.selects_base
        && let Some(at) = prep.current
    {
        holds.retire_for_successor(
            records,
            key,
            accepted.write.applied.item_hash,
            RecordVersion::new(at.generation, at.seq),
            tx,
        )?;
    }

    if prep.reopened
        && prep.qualified.is_requested()
        && let Some(h) = placement.historical
    {
        follow_write(records, holds, &key, accepted.write, placement, tx).await?;
        return Ok(Taken::Historical(h));
    }

    if !prep.reopened
        && (matches!(placement.content, Order::Equal | Order::Older(_))
            || placement.historical.is_some())
        && let Some(previous) = prep.held.take()
    {
        return apply_existing_write(view, holds, accepted, previous, &prep, tx).await;
    }

    let mut verdict = evaluate_predecessor_and_regression(
        records.protocols,
        records.meta,
        records.own_doc.body().recovery_from,
        &accepted,
        prep.held.as_ref(),
        prep.seen.as_ref(),
        std::mem::take(&mut prep.qualified),
        repair,
        prep.settling_own,
        page_time_ms,
    );
    if let Some(obs) = verdict.deletion_observation.take()
        && !holds.knows(&obs.id())
    {
        let hold = RecordHold::from_observation(obs, view.context.cursor.at_service);
        take_put_back_observation(view, holds, duty, hold, tx)?;
    }

    if let Some(reason) = verdict.regression {
        let shown = Shown {
            key,
            version: accepted.write.version.version,
            write: accepted.write.applied.item_hash,
        };
        accepted.write.named = verdict.name_writer;
        let writer = accepted.writer;
        let replaces_unconfirmed = prep.held.as_ref().is_some_and(|h| {
            h.content == RecordContent::Unreadable(Unopened::Unconfirmed)
                && (h
                    .follow
                    .as_ref()
                    .is_none_or(|f| f.applied.item_hash == accepted.write.applied.item_hash)
                    || (prep.selects_base && placement.base == Order::Newer))
        });
        if prep.held.is_none() || replaces_unconfirmed {
            let refused = accepted.into_first_refusal(prep.observed);
            records.put_held(tx, &key, &refused).await?;
        } else {
            follow_write(records, holds, &key, accepted.write, placement, tx).await?;
        }
        if verdict.name_writer {
            flag_write(records.reader, shown, writer, reason, tx).await?;
        } else {
            tx.report(AppEvent::RecordChanged { key });
        }
        return Ok(Taken::Flagged);
    }

    let mark_source = match verdict.marked_value {
        Some(mark) => MarkSource::Qualified(mark),
        None => MarkSource::Prior(prep.seen.as_ref().map(|m| m.mark.as_slice())),
    };
    let end_lifetime = stage_seen_mark(
        records.protocols,
        &accepted,
        mark_source,
        verdict.own,
        prep.lifetime,
        duty,
        tx,
    )?;

    let collection = accepted.collection.clone();
    let observation = accepted.observation;
    let record = build_installed_record(
        accepted,
        prep.held.as_ref(),
        records.meta.generation,
        prep.observed,
        prep.selects_base,
        prep.reopened,
        prep.proved_followed,
    );
    if let Some(version) = end_lifetime {
        end_record_lifetime(view, key, &collection, version, tx)?;
    }
    if placement.historical.is_none() {
        observe_readable_record(
            view,
            &key,
            &record,
            prep.held.as_ref(),
            observation,
            !prep.reopened,
            tx,
        )
        .await?;
    }
    records.put_held(tx, &key, &record).await?;
    tx.report(AppEvent::RecordChanged { key });
    Ok(if let Some(h) = placement.historical {
        Taken::Historical(h)
    } else if prep.reopened {
        Taken::Reopened
    } else {
        Taken::New
    })
}

/// Apply a signed absence according to what the request could return (Dispatch spec 10.3.1,
/// Dispatch wire 7.4.9). Returns `Ok(Err(reason))` when a protected put-back hold or permanent
/// record proves a rollback alarm, or `Ok(Ok(current))` otherwise.
pub(super) async fn note_absent(
    records: &RecordStore<'_>,
    holds: &mut DeletionHolds,
    cursor_generation: u64,
    key: &[u8; 32],
    current: CurrentAt,
    from: MissingFrom<'_>,
    tx: &mut Tx,
) -> Result<Result<bool, &'static str>, AppError> {
    let v = match current {
        CurrentAt::Answer(v) | CurrentAt::Listing(v) => v,
        CurrentAt::KeyAtKnownTip(..)
        | CurrentAt::Itself
        | CurrentAt::Local
        | CurrentAt::BeforeUpload(_) => return Ok(Ok(false)),
    };
    let at = FeedPosition {
        generation: v.generation,
        seq: v.version,
    };
    if uploaded::record_upload(records.reader, key)
        .await?
        .is_some_and(|upload| !records.covers_upload(at, upload))
    {
        return Ok(Ok(false));
    }
    let held: Option<HeldRecord> = records.reader.get_in_tx(&record_key_of(key), tx).await?;
    if let MissingFrom::LiveListing(collection) = from
        && !held
            .as_ref()
            .is_some_and(|held| held.collection == collection && held.live())
    {
        return Err(store_corrupt());
    }
    let held = records.check_held(key, held, None)?;
    if let Some(held) = &held
        && records
            .listing_upload(&held.collection)
            .await?
            .is_some_and(|upload| !records.covers_upload(at, upload))
    {
        return Ok(Ok(false));
    }
    let can_report_absence = if v.generation != records.meta.generation {
        false
    } else if matches!(from, MissingFrom::LiveListing(_)) {
        true
    } else {
        match holds.check_absence(records, cursor_generation, key, at)? {
            Ok(ok) => ok,
            Err(reason) => return Ok(Err(reason)),
        }
    };
    let is_current = can_report_absence
        && held
            .as_ref()
            .is_none_or(|h| records.covers_record_base(h, at));
    let may_have_unconfirmed = held.as_ref().is_some_and(HeldRecord::may_have_unconfirmed);
    if let Some(mut held) = held.filter(|_| is_current) {
        let perm_rollback = held.content != RecordContent::Deleted
            && records.cert.holds_scope(&held.policy.read_scope)
            && absence_is_rollback(
                &held.policy,
                held.live_in.filter(|seen| *seen <= at.generation),
                at.generation,
                records
                    .own_doc
                    .body()
                    .recovery_from
                    .filter(|lost| *lost < at.generation),
            );
        if perm_rollback {
            return Ok(Err(
                "Dispatch spec 10.3.1: a permanent record seen live reads absent",
            ));
        }
        let moved = held.holds_copy()
            && records
                .protocols
                .has_history(&held.collection, &held.policy)
            && !held.kept_over_delete(records.protocols);
        if (from == MissingFrom::Key || moved) && (!held.gone || held.observed != at) {
            if moved {
                tx.report(AppEvent::RecordChanged { key: *key });
            }
            held.reconcile_base(at, None);
            records.put_held(tx, key, &held).await?;
        }
    }
    if from == MissingFrom::Key {
        if is_current && may_have_unconfirmed {
            let unconf = unconfirmed_key(key);
            if records
                .reader
                .get_in_tx::<UnconfirmedWrite>(&unconf, tx)
                .await?
                .is_some()
            {
                tx.delete(&unconf)?;
            }
        }
        holds.retire_receipts_at(*key, tx, |r| {
            records.cert.holds_scope(&r.read_scope)
                && records.covers(
                    at,
                    FeedPosition {
                        generation: r.generation,
                        seq: r.seq,
                    },
                )
        })?;
    }
    Ok(Ok(is_current))
}

/// Retire deletion receipts for `key` when the held record has already moved past the deletion
/// as gone or as a superseding authenticated write.
pub(in crate::app) async fn retire_completed_deletion(
    records: &RecordStore<'_>,
    holds: &mut DeletionHolds,
    key: [u8; 32],
    tx: &mut Tx,
) -> Result<(), AppError> {
    if let Some(held) = records.held_for(&key, None).await? {
        if held.gone {
            holds.retire_for_scope(key, records.cert, tx)?;
        } else if held.authenticated {
            holds.retire_for_successor(records, key, held.item_hash, held.version, tx)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use std::sync::{Arc, Mutex};

    use pubky_dispatch_core::chain::{
        CHAIN_VERSION, ChainEnvelope, ItemType, ProofBody, ProofState, Stub, TransitionProof,
    };
    use pubky_dispatch_core::ident::{NamingKey, Policy};
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey, ScopeKeys};
    use pubky_dispatch_core::message::Message;
    use pubky_dispatch_core::ops::{BatchRef, Condition, IdInputs, OpBody, OpKind, RecordPut};
    use pubky_dispatch_core::records::{
        AppCertBody, IdentityBody, IdentityDoc, IdentityPolicy, Inbox, ListedApp, RemovedApp,
    };
    use pubky_dispatch_core::sealed::SealedValue;
    use pubky_dispatch_core::sig::SignedDoc;

    use super::super::accept::{
        finalize_write_acceptance, missing_writer_certs, peek_write_target,
        prepare_write_acceptance,
    };
    use super::super::evidence::{place_write, position};
    use super::*;
    use crate::app::chain::ChainView;
    use crate::app::checked::CheckedWrites;
    use crate::app::duty_delivery::EventDelivery;
    use crate::app::events::EPOCH_LEN;
    use crate::app::feed::FeedState;
    use crate::app::history::HistoryCache;
    use crate::app::protocol::{MissedEntries, PutBack, ReceivedMessage, ResendNeeded};
    use crate::app::records::{
        DeleteBase, Evidence, ExpectedRecord, FLAG_PREFIX, FailedCheck, Refused, WriteGrant,
        WriterCerts, care_key,
    };
    use crate::app::state::{Cursor, DutyEpoch, Meta};
    use crate::store::{MemoryStore, StoreHandle};

    fn reported(tx: &mut Tx) -> Vec<AppEvent> {
        let mut next_duty = 0;
        let mut events = EventDelivery::default();
        let epoch = DutyEpoch {
            epoch: [0; EPOCH_LEN],
        };
        tx.take_duties().apply(&mut next_duty, epoch, &mut events);
        events.pending().to_vec()
    }

    type ObservedRecord = ([u8; 32], Option<Vec<u8>>, Option<Vec<u8>>);
    type LifetimeEnded = ([u8; 32], RecordVersion);
    type ObservedDeletion = ([u8; 32], RecordVersion, bool);

    struct TestProtocol {
        collection: Collection,
        regress_if_value: Option<Vec<u8>>,
        mark_len_override: Option<usize>,
        forbid_delete: bool,
        history: bool,
        lifetime_mark: bool,
        write_local_on_observe: bool,
        call_log: Arc<Mutex<Vec<&'static str>>>,
        observed_records: Arc<Mutex<Vec<ObservedRecord>>>,
        lifetime_ended: Arc<Mutex<Vec<LifetimeEnded>>>,
        observed_deletions: Arc<Mutex<Vec<ObservedDeletion>>>,
    }

    impl TestProtocol {
        fn simple(collection: Collection) -> Self {
            Self {
                collection,
                regress_if_value: None,
                mark_len_override: None,
                forbid_delete: false,
                history: false,
                lifetime_mark: false,
                write_local_on_observe: false,
                call_log: Arc::new(Mutex::new(Vec::new())),
                observed_records: Arc::new(Mutex::new(Vec::new())),
                lifetime_ended: Arc::new(Mutex::new(Vec::new())),
                observed_deletions: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl Protocol for TestProtocol {
        fn name(&self) -> String {
            "sample".into()
        }
        fn has_keys(&self, _scope: &str) -> bool {
            true
        }
        fn sent_between_own_apps(&self, _kind: &str) -> bool {
            false
        }
        fn check_scopes(&self, _: &Message, _: &AppCert, _: &AppCert) -> Result<(), String> {
            Ok(())
        }
        fn accepts(&self, _: &AppCert) -> Vec<String> {
            Vec::new()
        }
        fn check_body(&self, _: &ReceivedMessage) -> Result<(), String> {
            Ok(())
        }
        fn resend_needed(&self, _: &ResendNeeded) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
        fn missed(&self, _: &MissedEntries) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
        fn collections(&self) -> Vec<Collection> {
            vec![self.collection.clone()]
        }
        fn history_of(&self, _collection: &str, policy: &Policy) -> Option<crate::app::History> {
            self.call_log.lock().unwrap().push("has_history");
            self.history.then(|| crate::app::History {
                record: crate::app::RecordTarget {
                    collection: Collection::new("sample-history", policy.clone().permanent(None)),
                    natural_key: b"hist".to_vec(),
                },
                folder: "/pub/sample-history/".into(),
            })
        }
        fn delete_forbidden(&self, _collection: &str) -> bool {
            self.call_log.lock().unwrap().push("delete_forbidden");
            self.forbid_delete
        }
        fn mark_ends_at_delete(&self, _collection: &str) -> bool {
            self.lifetime_mark
        }
        fn observe_record(
            &self,
            observation: &RecordObservation<'_>,
            _context: &ReceiveContext<'_>,
        ) -> Result<Vec<LocalWrite>, StoreFailure> {
            let value = observation.record.content.value().map(|v| v.to_vec());
            let prev = observation
                .previous
                .and_then(|r| r.content.value().map(|v| v.to_vec()));
            self.observed_records.lock().unwrap().push((
                observation.record.key,
                value.clone(),
                prev,
            ));
            if self.write_local_on_observe {
                return Ok(vec![LocalWrite::Put {
                    key: b"obs".to_vec(),
                    value: value.unwrap_or_default(),
                }]);
            }
            Ok(Vec::new())
        }
        fn record_lifetime_ended(
            &self,
            record: &RecordMarkContext<'_>,
            version: RecordVersion,
            _context: &ReceiveContext<'_>,
        ) -> Result<Vec<LocalWrite>, StoreFailure> {
            self.lifetime_ended
                .lock()
                .unwrap()
                .push((record.key, version));
            Ok(vec![LocalWrite::Put {
                key: b"life".to_vec(),
                value: version.version.to_be_bytes().to_vec(),
            }])
        }
        fn record_put_back(
            &self,
            deletion: &RecordDeletion<'_>,
            _context: &ReceiveContext<'_>,
        ) -> Result<Option<PutBack>, StoreFailure> {
            self.observed_deletions.lock().unwrap().push((
                *deletion.key,
                deletion.version,
                deletion.exact_value.is_some(),
            ));
            Ok(None)
        }
        fn record_regression(
            &self,
            _collection: &str,
            _seen: Option<&[u8]>,
            new_value: Option<&[u8]>,
            _base: WriteBase,
        ) -> Option<String> {
            if let Some(bad) = &self.regress_if_value
                && new_value == Some(bad.as_slice())
            {
                return Some("regressive value".into());
            }
            None
        }
        fn record_seen(
            &self,
            _collection: &str,
            _prior: Option<&[u8]>,
            new_value: Option<&[u8]>,
        ) -> Option<Vec<u8>> {
            if let Some(len) = self.mark_len_override {
                return Some(vec![b'x'; len]);
            }
            new_value.map(|v| v.to_vec())
        }
    }

    struct Harness {
        store: StoreHandle,
        reader: Reader,
        id_key: IdentityKey,
        service_key: IdentityKey,
        own_keys: AppKeys,
        other_keys: AppKeys,
        own_cert: AppCert,
        other_cert: AppCert,
        meta: Meta,
        doc: IdentityDoc,
        naming: NamingKey,
        scope_keys: ScopeKeys,
        checked: CheckedWrites,
        cursor: Cursor,
        feed: FeedState,
        history: HistoryCache,
        collection: Collection,
        protocols: ProtocolSet,
        holds: DeletionHolds,
        reload: Arc<AtomicBool>,
        chain: Option<ChainView>,
        call_log: Arc<Mutex<Vec<&'static str>>>,
        resolve_refresh_doc: Option<IdentityDoc>,
        resolve_grant_override: Option<WriteGrant>,
        observed_records: Arc<Mutex<Vec<ObservedRecord>>>,
        lifetime_ended: Arc<Mutex<Vec<LifetimeEnded>>>,
        observed_deletions: Arc<Mutex<Vec<ObservedDeletion>>>,
    }

    impl Harness {
        fn new(protocol: TestProtocol) -> Self {
            Self::with_scopes(protocol, &["sample"], &["sample"])
        }

        fn with_scopes(protocol: TestProtocol, own_scopes: &[&str], other_scopes: &[&str]) -> Self {
            let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
            let reader = Reader::new("client/test", store.clone());
            let id_key = IdentityKey::from_secret([11; 32]);
            let service_key = IdentityKey::from_secret([12; 32]);
            let own_keys = AppKeys::from_secrets([13; 32], [14; 32]);
            let other_keys = AppKeys::from_secrets([15; 32], [16; 32]);
            let own_cert = AppCert::issue(
                &id_key,
                AppCertBody::new(
                    id_key.public(),
                    own_keys.signing_public(),
                    own_keys.bundle_public(),
                    own_scopes.iter().map(|s| (*s).to_owned()).collect(),
                    &[],
                    100,
                    10_000,
                ),
            )
            .unwrap();
            let other_cert = AppCert::issue(
                &id_key,
                AppCertBody::new(
                    id_key.public(),
                    other_keys.signing_public(),
                    other_keys.bundle_public(),
                    other_scopes.iter().map(|s| (*s).to_owned()).collect(),
                    &[],
                    100,
                    10_000,
                ),
            )
            .unwrap();
            let mut body = IdentityBody::first(
                id_key.public(),
                [0; 16],
                Inbox::new("https://dispatch.example", service_key.public()),
                IdentityPolicy::default(),
            );
            body.apps.push(ListedApp {
                app_id: own_cert.app_id(),
                cert: own_cert.hash(),
            });
            body.apps.push(ListedApp {
                app_id: other_cert.app_id(),
                cert: other_cert.hash(),
            });
            let doc = IdentityDoc::sign(&id_key, body).unwrap();
            let meta = Meta {
                identity: id_key.public(),
                app_id: own_cert.app_id(),
                origin: "https://dispatch.example".into(),
                service_key: service_key.public(),
                generation: 1,
            };
            let naming = id_key.naming_key();
            let scope_keys = ScopeKeys::derive_range(&id_key, &["sample".into()], 1, 1);
            let collection = protocol.collection.clone();
            let call_log = Arc::clone(&protocol.call_log);
            let observed_records = Arc::clone(&protocol.observed_records);
            let lifetime_ended = Arc::clone(&protocol.lifetime_ended);
            let observed_deletions = Arc::clone(&protocol.observed_deletions);
            let protocols = ProtocolSet::new(vec![Arc::new(protocol)]).unwrap();
            Self {
                store,
                reader,
                id_key,
                service_key,
                own_keys,
                other_keys,
                own_cert,
                other_cert,
                meta,
                doc,
                naming,
                scope_keys,
                checked: CheckedWrites::default(),
                cursor: Cursor {
                    generation: 1,
                    ..Cursor::default()
                },
                feed: FeedState::for_join(),
                history: HistoryCache::default(),
                collection,
                protocols,
                holds: DeletionHolds::default(),
                reload: Arc::new(AtomicBool::new(false)),
                chain: None,
                call_log,
                resolve_refresh_doc: None,
                resolve_grant_override: None,
                observed_records,
                lifetime_ended,
                observed_deletions,
            }
        }

        fn set_store(&mut self, store: StoreHandle) {
            self.reader = Reader::new("client/test", store.clone());
            self.store = store;
        }

        fn records(&self) -> RecordStore<'_> {
            RecordStore::new(
                &self.reader,
                &self.meta,
                &self.doc,
                &self.naming,
                &self.own_cert,
                &self.checked,
                &self.protocols,
            )
        }

        fn callback_view_and_holds(&mut self) -> (RecordCallbackView<'_>, &mut DeletionHolds) {
            let view = RecordCallbackView {
                records: RecordStore::new(
                    &self.reader,
                    &self.meta,
                    &self.doc,
                    &self.naming,
                    &self.own_cert,
                    &self.checked,
                    &self.protocols,
                ),
                context: ContextState {
                    meta: &self.meta,
                    cert: &self.own_cert,
                    own_doc: &self.doc,
                    naming: &self.naming,
                    scope_keys: &self.scope_keys,
                    checked: &self.checked,
                    cursor: &self.cursor,
                    service_time: None,
                    feed: &self.feed,
                    history: &self.history,
                    restore_active: false,
                    chain_gap: false,
                    keys_deleted: false,
                },
            };
            (view, &mut self.holds)
        }

        fn make_signed_write(
            &self,
            writer: &AppKeys,
            natural: &[u8],
            expected_version: RecordVersion,
            json: &[u8],
            epoch: u64,
        ) -> (RecordPut, SignedOp) {
            self.make_signed_write_with_conditions(
                writer,
                natural,
                expected_version,
                json,
                epoch,
                Vec::new(),
            )
        }

        fn make_signed_write_with_conditions(
            &self,
            writer: &AppKeys,
            natural: &[u8],
            expected_version: RecordVersion,
            json: &[u8],
            epoch: u64,
            conditions: Vec<Condition>,
        ) -> (RecordPut, SignedOp) {
            let coll_id = self.collection.id(&self.id_key.public(), &self.naming);
            let blind = self.naming.record_blind(&coll_id, natural);
            let key = self
                .naming
                .record_key(&coll_id, natural, &self.collection.policy)
                .unwrap();
            let scope_key = self
                .id_key
                .scope_key(epoch, &self.collection.policy.read_scope);
            let value_sealed = SealedValue::seal(
                &scope_key,
                &self.id_key.public(),
                epoch,
                &self.collection.policy.read_scope,
                &key,
                json,
            )
            .unwrap();
            let put = RecordPut {
                key,
                collection: coll_id,
                policy: self.collection.policy.clone(),
                expected_version,
                value_sealed,
                id_inputs: IdInputs { blinded_key: blind },
            };
            let op = SignedOp::sign(
                writer,
                OpBody {
                    identity: self.id_key.public(),
                    app_id: Some(writer.app_id_bytes()),
                    generation: 1,
                    batch: BatchRef {
                        id: [7; 16],
                        count: 1,
                    },
                    conditions,
                    kind: OpKind::RecordPut(put.clone()),
                },
            )
            .unwrap();
            (put, op)
        }

        fn make_proof(
            &self,
            put: &RecordPut,
            op: &SignedOp,
            seq: u64,
            time: u64,
            prev_chain_hash: [u8; 32],
        ) -> (SignedDoc, [u8; 32]) {
            let item_hash = op.item_hash().unwrap();
            let env = ChainEnvelope {
                chain_version: CHAIN_VERSION,
                generation: 1,
                seq,
                prev_chain_hash,
                server_time: time,
                item_type: ItemType::Op,
                item_hash,
                batch: Some(BatchRef {
                    id: [7; 16],
                    count: 1,
                }),
            };
            let stub = Stub::of(&env);
            let hash = stub.chain_hash;
            let body = ProofBody::new(
                stub,
                b64(&put.key),
                &ProofState::Record {
                    version: RecordVersion::new(1, seq),
                    deleted: put.value_sealed.looks_like_delete(),
                    revision: ApplicationRef {
                        generation: 1,
                        seq,
                        item_hash,
                    },
                },
            );
            let proof = TransitionProof::sign(&self.service_key, &self.id_key.public(), body)
                .unwrap()
                .signed()
                .clone();
            (proof, hash)
        }

        #[allow(clippy::too_many_arguments)]
        fn make_accepted(
            &self,
            put: &RecordPut,
            op: &SignedOp,
            cert: &AppCert,
            seq: u64,
            time: Option<u64>,
            authenticated: bool,
            content: RecordContent,
            held: Option<&HeldRecord>,
        ) -> Accepted {
            let item_hash = op.item_hash().unwrap();
            let version = RecordVersion::new(1, seq);
            let applied = ApplicationRef {
                generation: 1,
                seq,
                item_hash,
            };
            let write = FollowedWrite {
                version: pubky_dispatch_core::shared::WriteVersion {
                    version,
                    authenticated,
                    expected_version: put.expected_version,
                },
                applied,
                proof: None,
                written_at_ms: time,
                named: false,
                deleted: put.value_sealed.looks_like_delete(),
                delete: None,
            };
            let evidence = Evidence {
                op: op.signed(),
                cert: Some(cert.signed()),
                proof: None,
                stub: None,
                view_version: Some(version),
                view_revision: Some(applied),
                current_at: CurrentAt::Answer(version),
                observation: ObservationSource::View {
                    at: Some(position(1, seq)),
                    divergent: false,
                },
            };
            let placement =
                place_write(&self.records(), &write, cert.app_id(), &evidence, held).unwrap();
            Accepted {
                blinded_key: put.id_inputs.blinded_key,
                key: put.key,
                collection: self.collection.clone(),
                op: op.signed().clone(),
                cert: cert.clone(),
                write,
                placement,
                time,
                writer: cert.app_id(),
                current_at: CurrentAt::Answer(version),
                observation: evidence.observation,
                covers_uploads: true,
                content,
                doubtful: false,
            }
        }

        async fn run_accept_write(
            &mut self,
            evidence: &Evidence<'_>,
            expect: Option<ExpectedRecord<'_>>,
            tx: &Tx,
        ) -> Result<Result<Accepted, Refused>, AppError> {
            let Some(target) = peek_write_target(&self.records(), evidence, expect) else {
                return Ok(Err(Refused::Ignored));
            };
            let cert = if target.writer == self.own_cert.app_id() {
                self.own_cert.clone()
            } else if target.writer == self.other_cert.app_id() {
                self.other_cert.clone()
            } else {
                return Ok(Err(missing_writer_certs(&self.doc, &target, evidence)));
            };
            let Ok(op) = SignedOp::verify(
                evidence.op,
                &cert.signing_key(),
                &self.meta.identity,
                Some(&target.writer),
            ) else {
                return Ok(Err(missing_writer_certs(&self.doc, &target, evidence)));
            };
            let certs = WriterCerts {
                view: evidence.cert.map(|_| cert.clone()),
                known: vec![cert],
                op,
            };
            let prep = match prepare_write_acceptance(
                &self.records(),
                &self.own_keys.signing_public(),
                self.chain.as_ref(),
                target,
                &certs,
                evidence,
                tx,
            )
            .await?
            .0
            {
                Ok(prep) => prep,
                Err(refused) => return Ok(Err(refused)),
            };
            let check = prep.writer_check();
            self.call_log.lock().unwrap().push("resolve_writer");
            if let Some(next_doc) = self.resolve_refresh_doc.take() {
                self.doc = next_doc;
            }
            let Some((cert, standing)) = check.select(&certs, &self.doc) else {
                return Ok(Err(Refused::Ignored));
            };
            let grant = self
                .resolve_grant_override
                .unwrap_or_else(|| check.grant(&certs, &self.doc, &cert));
            finalize_write_acceptance(
                &self.records(),
                &self.scope_keys,
                &self.holds,
                prep,
                &certs,
                (cert, standing, grant, true),
                evidence,
                tx,
            )
            .await
        }

        async fn run_take_write_with_duty(
            &mut self,
            accepted: Accepted,
            page_time_ms: Option<u64>,
            duty: DutyCursor,
            tx: &mut Tx,
        ) -> Result<Taken, AppError> {
            let guard = crate::app::state::ReloadGuard::arm(Arc::clone(&self.reload));
            let start_writes = tx.pending_writes().len();
            let result = async {
                let (view, holds) = self.callback_view_and_holds();
                match prepare_take_write(&view.records, holds, &accepted, false, tx).await? {
                    None => Ok(Taken::Waits),
                    Some(prep) => {
                        apply_accepted_write(
                            &view,
                            holds,
                            duty,
                            accepted,
                            prep,
                            None,
                            page_time_ms,
                            tx,
                        )
                        .await
                    }
                }
            }
            .await;
            if result.is_ok() && tx.pending_writes().len() > start_writes {
                tx.arm_reload();
            }
            guard.finish(result)
        }

        async fn run_take_write(
            &mut self,
            accepted: Accepted,
            page_time_ms: Option<u64>,
            tx: &mut Tx,
        ) -> Result<Taken, AppError> {
            self.run_take_write_with_duty(
                accepted,
                page_time_ms,
                DutyCursor::new(
                    1,
                    DutyEpoch {
                        epoch: [1; EPOCH_LEN],
                    },
                ),
                tx,
            )
            .await
        }
    }

    #[tokio::test]
    async fn test_writer_put_held_care_index_and_corrupt_count_failure() {
        let collection = Collection::new("sample", Policy::new("sample", &["sample"]));
        let h = Harness::new(TestProtocol::simple(collection));
        let records = h.records();
        let (put, op) = h.make_signed_write(
            &h.other_keys,
            b"item-1",
            RecordVersion::NONE,
            br#"{"a":1}"#,
            1,
        );
        let accepted = h.make_accepted(
            &put,
            &op,
            &h.other_cert,
            2,
            Some(500),
            false,
            RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 }),
            None,
        );
        let held = accepted.into_held(position(1, 2), None);
        let mut tx = Tx::new("client/test");
        records.put_held(&mut tx, &put.key, &held).await.unwrap();
        tx.commit(&h.store).await.unwrap();

        let listed = records.records_listed_for_care("sample").await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0.key, put.key);
        assert!(!listed[0].1);

        let coll_id = records.collection_id("sample");
        let mut tx = Tx::new("client/test");
        set_care(records.reader, &coll_id, &put.key, false, &mut tx)
            .await
            .unwrap();
        tx.commit(&h.store).await.unwrap();
        assert!(
            records
                .records_listed_for_care("sample")
                .await
                .unwrap()
                .is_empty()
        );

        let list = care_key(&coll_id);
        let mut tx = Tx::new("client/test");
        tx.put(&list, &2u64).unwrap();
        tx.commit(&h.store).await.unwrap();
        assert!(matches!(
            records.records_listed_for_care("sample").await,
            Err(AppError::Store(StoreError::Corrupt))
        ));

        let mut tx = Tx::new("client/test");
        tx.put(&list, &0u64).unwrap();
        tx.put(&format!("{list}/{}", b64(&put.key)), &()).unwrap();
        tx.commit(&h.store).await.unwrap();
        let mut tx = Tx::new("client/test");
        assert!(matches!(
            set_care(records.reader, &coll_id, &put.key, false, &mut tx).await,
            Err(AppError::Store(StoreError::Corrupt))
        ));
    }

    #[tokio::test]
    async fn test_writer_flag_write_evicts_lowest_version_and_respects_tx_overlay() {
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/test", store.clone());
        let key = [4; 32];
        let writer = [8; 16];

        let mut tx = Tx::new("client/test");
        for i in 0..FLAGGED_WRITES_PER_RECORD {
            let mut hash = [0; 32];
            hash[0] = i as u8 + 1;
            flag_write(
                &reader,
                Shown {
                    key,
                    version: RecordVersion::new(1, (i as u64) + 2),
                    write: hash,
                },
                writer,
                format!("bad-{i}"),
                &mut tx,
            )
            .await
            .unwrap();
        }
        assert_eq!(reported(&mut tx).len(), FLAGGED_WRITES_PER_RECORD);
        tx.commit(&store).await.unwrap();

        let mut extra = [0; 32];
        extra[0] = 99;
        let mut tx = Tx::new("client/test");
        flag_write(
            &reader,
            Shown {
                key,
                version: RecordVersion::new(1, 20),
                write: extra,
            },
            writer,
            "newest".into(),
            &mut tx,
        )
        .await
        .unwrap();
        assert_eq!(reported(&mut tx).len(), 1);
        let evicted = flag_key(
            &key,
            &[
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
        );
        assert_eq!(tx.pending_state(&evicted), Some(false));
        tx.commit(&store).await.unwrap();
        let kept = reader.scan::<FlaggedWrite>(FLAG_PREFIX).await.unwrap();
        assert_eq!(kept.len(), FLAGGED_WRITES_PER_RECORD);
        assert!(
            reader
                .get::<FlaggedWrite>(&evicted)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_writer_follow_write_and_retire_refused_grant() {
        let collection = Collection::new("sample", Policy::new("sample", &["sample"]));
        let mut h = Harness::new(TestProtocol::simple(collection));
        let (put1, op1) = h.make_signed_write(
            &h.other_keys,
            b"item-2",
            RecordVersion::NONE,
            br#"{"v":1}"#,
            1,
        );
        let accepted1 = h.make_accepted(
            &put1,
            &op1,
            &h.other_cert,
            3,
            None,
            true,
            RecordContent::Value(br#"{"v":1}"#.to_vec()),
            None,
        );
        let held1 = accepted1.into_held(position(1, 3), None);
        let mut tx = Tx::new("client/test");
        h.records()
            .put_held(&mut tx, &put1.key, &held1)
            .await
            .unwrap();
        tx.commit(&h.store).await.unwrap();

        let (_, op2) = h.make_signed_write(
            &h.other_keys,
            b"item-2",
            RecordVersion::new(1, 3),
            br#"{"v":2}"#,
            1,
        );
        let hash2 = op2.item_hash().unwrap();
        let follow2 = FollowedWrite {
            version: pubky_dispatch_core::shared::WriteVersion {
                version: RecordVersion::new(1, 4),
                authenticated: true,
                expected_version: RecordVersion::new(1, 3),
            },
            applied: ApplicationRef {
                generation: 1,
                seq: 4,
                item_hash: hash2,
            },
            proof: None,
            written_at_ms: Some(700),
            named: false,
            deleted: false,
            delete: None,
        };
        let placement2 = Placement {
            content: Order::Newer,
            base: Order::Newer,
            selects_base: true,
            at: Some(position(1, 4)),
            historical: None,
            upload_version: None,
        };
        let mut tx = Tx::new("client/test");
        let records = RecordStore::new(
            &h.reader,
            &h.meta,
            &h.doc,
            &h.naming,
            &h.own_cert,
            &h.checked,
            &h.protocols,
        );
        follow_write(
            &records,
            &mut h.holds,
            &put1.key,
            follow2,
            placement2,
            &mut tx,
        )
        .await
        .unwrap();
        assert!(reported(&mut tx).contains(&AppEvent::WriteNotTaken { key: put1.key }));
        let updated = records.held_in(&put1.key, &tx).await.unwrap().unwrap();
        assert_eq!(updated.follow.as_ref().unwrap().applied.seq, 4);

        let mut tx = Tx::new("client/test");
        let self_follow = FollowedWrite {
            version: held1.write_version(),
            applied: held1.applied,
            proof: None,
            written_at_ms: Some(600),
            named: true,
            deleted: false,
            delete: None,
        };
        let checked = RefusedVersion::follow(
            (
                self_follow,
                Placement {
                    content: Order::Equal,
                    base: Order::Equal,
                    selects_base: true,
                    at: Some(position(1, 3)),
                    historical: None,
                    upload_version: None,
                },
            ),
            true,
        );
        retire_refused_grant(&h.records(), &put1.key, Some(&checked), &mut tx)
            .await
            .unwrap();
        let retired = h.records().held_in(&put1.key, &tx).await.unwrap().unwrap();
        assert_eq!(
            retired.content,
            RecordContent::Unreadable(Unopened::Refused)
        );
        assert_eq!(retired.written_at_ms, Some(600));
    }

    #[tokio::test]
    async fn test_writer_accept_write_end_to_end_order_standing_and_permanent_rules() {
        // 1. Protocol ordering: `has_history` MUST precede `resolve_writer`; `resolve_writer`
        // refreshing `own_doc` mid-flight takes effect; `Unheld` exits BEFORE `delete_forbidden`.
        let policy = Policy::new("sample", &["sample"]).with_delete_scope("sample-del");
        let collection = Collection::new("sample", policy);
        let mut proto = TestProtocol::simple(collection.clone());
        proto.forbid_delete = true;
        let mut h = Harness::with_scopes(proto, &["sample"], &["sample", "sample-del"]);
        let tx = Tx::new("client/test");

        let (put_del, op_del) =
            h.make_signed_write(&h.other_keys, b"item-ord", RecordVersion::new(1, 2), b"", 1);
        let (proof_del, _) = h.make_proof(&put_del, &op_del, 3, 500, [0; 32]);
        let ev_unheld = Evidence {
            op: op_del.signed(),
            cert: None,
            proof: Some(&proof_del),
            stub: None,
            view_version: Some(RecordVersion::new(1, 3)),
            view_revision: Some(ApplicationRef {
                generation: 1,
                seq: 3,
                item_hash: op_del.item_hash().unwrap(),
            }),
            current_at: CurrentAt::Answer(RecordVersion::new(1, 3)),
            observation: ObservationSource::View {
                at: Some(position(1, 3)),
                divergent: false,
            },
        };
        h.resolve_grant_override = Some(WriteGrant::Unheld);
        let res = h.run_accept_write(&ev_unheld, None, &tx).await.unwrap();
        assert!(matches!(res, Err(Refused::Unheld(_))));
        assert_eq!(
            *h.call_log.lock().unwrap(),
            vec!["has_history", "resolve_writer"]
        );

        // 2. Authorized delete on a delete-forbidden collection runs lazy `delete_forbidden`
        // AFTER `resolve_writer` and refuses as `Invalid(Grant)` (no rollback alarm).
        h.resolve_grant_override = None;
        h.call_log.lock().unwrap().clear();
        let h_other_cert = h.other_cert.signed().clone();
        let ev_view = Evidence {
            cert: Some(&h_other_cert),
            ..ev_unheld
        };
        let res = h.run_accept_write(&ev_view, None, &tx).await.unwrap();
        assert!(matches!(
            res,
            Err(Refused::Invalid {
                check: FailedCheck::Grant,
                ..
            })
        ));
        assert_eq!(
            *h.call_log.lock().unwrap(),
            vec!["has_history", "resolve_writer", "delete_forbidden"]
        );

        // 3. `resolve_writer` refreshing `own_doc` mid-flight to mark writer removed at t=400
        // changes the standing decision using the post-refresh `own_doc`.
        let mut removed_body = IdentityBody::first(
            h.id_key.public(),
            [0; 16],
            Inbox::new("https://dispatch.example", h.service_key.public()),
            IdentityPolicy::default(),
        );
        removed_body.version = 2;
        removed_body.apps.push(ListedApp {
            app_id: h.own_cert.app_id(),
            cert: h.own_cert.hash(),
        });
        removed_body.removed.push(RemovedApp {
            app_id: h.other_cert.app_id(),
            distrust_from: 400,
        });
        let removed_doc = IdentityDoc::sign(&h.id_key, removed_body).unwrap();
        let (put_live, op_live) = h.make_signed_write(
            &h.other_keys,
            b"item-refresh",
            RecordVersion::NONE,
            br#"{"v":1}"#,
            1,
        );
        let (proof_live, _) = h.make_proof(&put_live, &op_live, 4, 500, [0; 32]);
        let ev_live = Evidence {
            op: op_live.signed(),
            cert: Some(&h_other_cert),
            proof: Some(&proof_live),
            stub: None,
            view_version: Some(RecordVersion::new(1, 4)),
            view_revision: Some(ApplicationRef {
                generation: 1,
                seq: 4,
                item_hash: op_live.item_hash().unwrap(),
            }),
            current_at: CurrentAt::Answer(RecordVersion::new(1, 4)),
            observation: ObservationSource::View {
                at: Some(position(1, 4)),
                divergent: false,
            },
        };
        h.resolve_refresh_doc = Some(removed_doc);
        let res = h.run_accept_write(&ev_live, None, &tx).await.unwrap();
        assert!(matches!(
            res,
            Err(Refused::Invalid {
                check: FailedCheck::Grant,
                ..
            })
        ));

        // 4. Permanent collection: proven delete raises Misbehaviour; create over live permanent
        // raises Misbehaviour; missing scope key yields Unreadable(KeyNotHeld { data_epoch: 2 }).
        let perm_coll = Collection::new(
            "sample",
            Policy::new("sample", &["sample"]).permanent(Some(1)),
        );
        let mut hp = Harness::new(TestProtocol::simple(perm_coll));
        let hp_other_cert = hp.other_cert.signed().clone();
        let (put_pdel, op_pdel) =
            hp.make_signed_write(&hp.other_keys, b"perm-1", RecordVersion::new(1, 2), b"", 1);
        let (proof_pdel, _) = hp.make_proof(&put_pdel, &op_pdel, 3, 500, [0; 32]);
        let ev_pdel = Evidence {
            op: op_pdel.signed(),
            cert: Some(&hp_other_cert),
            proof: Some(&proof_pdel),
            stub: None,
            view_version: Some(RecordVersion::new(1, 3)),
            view_revision: Some(ApplicationRef {
                generation: 1,
                seq: 3,
                item_hash: op_pdel.item_hash().unwrap(),
            }),
            current_at: CurrentAt::Answer(RecordVersion::new(1, 3)),
            observation: ObservationSource::View {
                at: Some(position(1, 3)),
                divergent: false,
            },
        };
        assert!(matches!(
            hp.run_accept_write(&ev_pdel, None, &tx).await.unwrap(),
            Err(Refused::Misbehaviour(_))
        ));

        // Unopened key epoch 2 yields Unreadable(KeyNotHeld { data_epoch: 2 }).
        let (put_ep2, op_ep2) = hp.make_signed_write(
            &hp.other_keys,
            b"perm-2",
            RecordVersion::NONE,
            br#"{"e":2}"#,
            2,
        );
        let (proof_ep2, _) = hp.make_proof(&put_ep2, &op_ep2, 5, 600, [0; 32]);
        let ev_ep2 = Evidence {
            op: op_ep2.signed(),
            cert: Some(&hp_other_cert),
            proof: Some(&proof_ep2),
            stub: None,
            view_version: Some(RecordVersion::new(1, 5)),
            view_revision: Some(ApplicationRef {
                generation: 1,
                seq: 5,
                item_hash: op_ep2.item_hash().unwrap(),
            }),
            current_at: CurrentAt::Answer(RecordVersion::new(1, 5)),
            observation: ObservationSource::View {
                at: Some(position(1, 5)),
                divergent: false,
            },
        };
        let acc_ep2 = hp
            .run_accept_write(&ev_ep2, None, &tx)
            .await
            .unwrap()
            .ok()
            .unwrap();
        assert_eq!(
            acc_ep2.content,
            RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 })
        );

        // 5. History collection with held copy: authorized delete returns KeptCopy.
        let hist_coll = Collection::new("sample", Policy::new("sample", &["sample"]));
        let mut hist_proto = TestProtocol::simple(hist_coll);
        hist_proto.history = true;
        let mut hh = Harness::new(hist_proto);
        let hh_other_cert = hh.other_cert.signed().clone();
        let (put_h1, op_h1) = hh.make_signed_write(
            &hh.other_keys,
            b"hist-1",
            RecordVersion::NONE,
            br#"{"h":1}"#,
            1,
        );
        let acc_h1 = hh.make_accepted(
            &put_h1,
            &op_h1,
            &hh.other_cert,
            2,
            Some(200),
            true,
            RecordContent::Value(br#"{"h":1}"#.to_vec()),
            None,
        );
        let mut wtx = Tx::new("client/test");
        hh.records()
            .put_held(
                &mut wtx,
                &put_h1.key,
                &acc_h1.into_held(position(1, 2), None),
            )
            .await
            .unwrap();
        wtx.commit(&hh.store).await.unwrap();
        let (put_hdel, op_hdel) =
            hh.make_signed_write(&hh.other_keys, b"hist-1", RecordVersion::new(1, 2), b"", 1);
        let (proof_hdel, _) = hh.make_proof(&put_hdel, &op_hdel, 3, 500, [0; 32]);
        let ev_hdel = Evidence {
            op: op_hdel.signed(),
            cert: Some(&hh_other_cert),
            proof: Some(&proof_hdel),
            stub: None,
            view_version: Some(RecordVersion::new(1, 3)),
            view_revision: Some(ApplicationRef {
                generation: 1,
                seq: 3,
                item_hash: op_hdel.item_hash().unwrap(),
            }),
            current_at: CurrentAt::Answer(RecordVersion::new(1, 3)),
            observation: ObservationSource::View {
                at: Some(position(1, 3)),
                divergent: false,
            },
        };
        assert!(matches!(
            hh.run_accept_write(&ev_hdel, None, &tx).await.unwrap(),
            Err(Refused::KeptCopy(_))
        ));

        // 6. Proof contradicting the verified chain hash at the same seq raises Misbehaviour.
        hh.chain = Some(ChainView::anchored(1, 3, [0xEE; 32]));
        assert!(matches!(
            hh.run_accept_write(&ev_hdel, None, &tx).await.unwrap(),
            Err(Refused::Misbehaviour(_))
        ));
    }

    #[tokio::test]
    async fn test_writer_take_write_end_to_end_reload_guard_replay_regression_and_delete() {
        let collection = Collection::new("sample", Policy::new("sample", &["sample"]));
        let mut proto = TestProtocol::simple(collection);
        proto.regress_if_value = Some(br#"{"bad":true}"#.to_vec());
        let mut h = Harness::new(proto);

        // 1. Owed earlier deletion blocks foreign write at seq 5 with Taken::Waits.
        let (put_v1, op_v1) = h.make_signed_write(
            &h.other_keys,
            b"item-3",
            RecordVersion::NONE,
            br#"{"ok":1}"#,
            1,
        );
        let accepted_v1 = h.make_accepted(
            &put_v1,
            &op_v1,
            &h.other_cert,
            5,
            Some(500),
            true,
            RecordContent::Value(br#"{"ok":1}"#.to_vec()),
            None,
        );
        let earlier_del = deletion::Observation {
            key: put_v1.key,
            owner: "sample".into(),
            collection: "sample".into(),
            delete: DeleteBase {
                version: RecordVersion::new(1, 2),
                item_hash: [9; 32],
            },
            operation: op_v1.signed().clone(),
            proof: None,
            authenticated: true,
            cert: h.other_cert.signed().clone(),
            generation: 1,
            seq: 2,
            page_time_ms: Some(200),
            held: true,
            seen: None,
            predecessor: None,
            written_at_ms: Some(200),
            time_proved: true,
        };
        let mut tx = Tx::new_with_reload("client/test", Arc::clone(&h.reload));
        h.holds
            .stage_deletion(earlier_del.clone(), &mut tx)
            .unwrap();
        let out_wait = h
            .run_take_write(accepted_v1.clone(), Some(500), &mut tx)
            .await
            .unwrap();
        assert_eq!(out_wait, Taken::Waits);
        h.holds.remove_deletion(&earlier_del.id(), &mut tx).unwrap();
        tx.commit(&h.store).await.unwrap();
        assert!(!h.reload.load(AtomicOrdering::SeqCst));

        // 2. Real `take_write` stages held record + hw/ mark and arms `tx.arm_reload()`:
        // dropping `tx` uncommitted triggers reload.
        {
            let mut dropped_tx = Tx::new_with_reload("client/test", Arc::clone(&h.reload));
            let out = h
                .run_take_write(accepted_v1.clone(), Some(500), &mut dropped_tx)
                .await
                .unwrap();
            assert_eq!(out, Taken::New);
        }
        assert!(h.reload.swap(false, AtomicOrdering::SeqCst));

        // Commit cleanly and verify `hw/` mark persisted.
        let mut tx = Tx::new_with_reload("client/test", Arc::clone(&h.reload));
        let out = h
            .run_take_write(accepted_v1, Some(500), &mut tx)
            .await
            .unwrap();
        assert_eq!(out, Taken::New);
        tx.commit(&h.store).await.unwrap();
        assert!(!h.reload.load(AtomicOrdering::SeqCst));
        assert_eq!(
            h.records()
                .reader
                .get::<SeenMark>(&seen_key(&put_v1.key))
                .await
                .unwrap()
                .unwrap()
                .mark,
            br#"{"ok":1}"#
        );

        // 3. Replay (Order::Equal) returns Taken::Equal and invokes readable observation.
        let held_now = h
            .records()
            .held_for(&put_v1.key, None)
            .await
            .unwrap()
            .unwrap();
        let replay = h.make_accepted(
            &put_v1,
            &op_v1,
            &h.other_cert,
            5,
            Some(500),
            true,
            RecordContent::Value(br#"{"ok":1}"#.to_vec()),
            Some(&held_now),
        );
        let obs_before = h.observed_records.lock().unwrap().len();
        let mut tx = Tx::new("client/test");
        let out_eq = h.run_take_write(replay, Some(500), &mut tx).await.unwrap();
        assert_eq!(out_eq, Taken::Equal);
        assert_eq!(h.observed_records.lock().unwrap().len(), obs_before + 1);

        // 4. Regressive write is flagged and followed without replacing held content.
        let (put_bad, op_bad) = h.make_signed_write(
            &h.other_keys,
            b"item-3",
            RecordVersion::new(1, 5),
            br#"{"bad":true}"#,
            1,
        );
        let accepted_bad = h.make_accepted(
            &put_bad,
            &op_bad,
            &h.other_cert,
            6,
            Some(600),
            true,
            RecordContent::Value(br#"{"bad":true}"#.to_vec()),
            Some(&held_now),
        );
        let mut tx = Tx::new("client/test");
        let out_bad = h
            .run_take_write(accepted_bad, Some(600), &mut tx)
            .await
            .unwrap();
        assert_eq!(out_bad, Taken::Flagged);
        tx.commit(&h.store).await.unwrap();
        let after_bad = h
            .records()
            .held_for(&put_bad.key, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after_bad.content.value(), Some(br#"{"ok":1}"#.as_slice()));
        assert_eq!(after_bad.follow.as_ref().unwrap().applied.seq, 6);
        assert_eq!(
            h.records()
                .reader
                .scan::<FlaggedWrite>(FLAG_PREFIX)
                .await
                .unwrap()
                .len(),
            1
        );

        // 5. Foreign non-history delete delivers deletion observation: when a flagged followed
        // write sits ahead of the held value (`after_bad.follow.is_some()`), `exact_value` is
        // withheld (`false`); on a clean held record with no intervening follow, `exact_value`
        // is delivered (`true`).
        let (put_del, op_del) = h.make_signed_write_with_conditions(
            &h.other_keys,
            b"item-3",
            RecordVersion::new(1, 5),
            b"",
            1,
            vec![Condition::RecordCurrent {
                key: put_v1.key,
                revision: held_now.applied,
                deleted: false,
            }],
        );
        let accepted_del = h.make_accepted(
            &put_del,
            &op_del,
            &h.other_cert,
            7,
            Some(700),
            true,
            RecordContent::Deleted,
            Some(&held_now),
        );
        let mut tx = Tx::new("client/test");
        let out_del = h
            .run_take_write(accepted_del, Some(700), &mut tx)
            .await
            .unwrap();
        assert_eq!(out_del, Taken::New);
        let dels = h.observed_deletions.lock().unwrap().clone();
        assert_eq!(dels, vec![(put_v1.key, RecordVersion::new(1, 7), false)]);

        let (put_clean, op_clean) = h.make_signed_write(
            &h.other_keys,
            b"item-clean",
            RecordVersion::NONE,
            br#"{"ok":1}"#,
            1,
        );
        let accepted_clean = h.make_accepted(
            &put_clean,
            &op_clean,
            &h.other_cert,
            8,
            Some(800),
            true,
            RecordContent::Value(br#"{"ok":1}"#.to_vec()),
            None,
        );
        let mut tx = Tx::new("client/test");
        assert_eq!(
            h.run_take_write(accepted_clean, Some(800), &mut tx)
                .await
                .unwrap(),
            Taken::New
        );
        tx.commit(&h.store).await.unwrap();
        let held_clean = h
            .records()
            .held_for(&put_clean.key, None)
            .await
            .unwrap()
            .unwrap();
        let (put_clean_del, op_clean_del) = h.make_signed_write_with_conditions(
            &h.other_keys,
            b"item-clean",
            RecordVersion::new(1, 8),
            b"",
            1,
            vec![Condition::RecordCurrent {
                key: put_clean.key,
                revision: held_clean.applied,
                deleted: false,
            }],
        );
        let accepted_clean_del = h.make_accepted(
            &put_clean_del,
            &op_clean_del,
            &h.other_cert,
            9,
            Some(900),
            true,
            RecordContent::Deleted,
            Some(&held_clean),
        );
        let mut tx = Tx::new("client/test");
        assert_eq!(
            h.run_take_write(accepted_clean_del, Some(900), &mut tx)
                .await
                .unwrap(),
            Taken::New
        );
        let dels = h.observed_deletions.lock().unwrap().clone();
        assert_eq!(
            dels,
            vec![
                (put_v1.key, RecordVersion::new(1, 7), false),
                (put_clean.key, RecordVersion::new(1, 9), true),
            ]
        );

        // 6. Oversized seen mark stages Duty::RecordUncheckable instead of writing hw/.
        let mut proto_big = TestProtocol::simple(h.collection.clone());
        proto_big.mark_len_override = Some(MAX_SEEN_MARK_BYTES + 1);
        let mut h_big = Harness::new(proto_big);
        let (put_big, op_big) = h_big.make_signed_write(
            &h_big.other_keys,
            b"item-big",
            RecordVersion::NONE,
            br#"{"ok":2}"#,
            1,
        );
        let accepted_big = h_big.make_accepted(
            &put_big,
            &op_big,
            &h_big.other_cert,
            2,
            Some(200),
            true,
            RecordContent::Value(br#"{"ok":2}"#.to_vec()),
            None,
        );
        let mut tx = Tx::new("client/test");
        let out_big = h_big
            .run_take_write(accepted_big, Some(200), &mut tx)
            .await
            .unwrap();
        assert_eq!(out_big, Taken::New);
        assert_eq!(tx.pending_state(&seen_key(&put_big.key)), None);
        assert!(tx.staged_next_duty().is_some());
    }

    #[tokio::test]
    async fn test_writer_note_absent_permanent_rollback_and_history_copy() {
        // 1. Live permanent record reading absent returns rollback Err.
        let perm_coll = Collection::new(
            "sample",
            Policy::new("sample", &["sample"]).permanent(Some(1)),
        );
        let mut hp = Harness::new(TestProtocol::simple(perm_coll));
        let (put_p, op_p) = hp.make_signed_write(
            &hp.other_keys,
            b"perm-abs",
            RecordVersion::NONE,
            br#"{"v":1}"#,
            1,
        );
        let acc_p = hp.make_accepted(
            &put_p,
            &op_p,
            &hp.other_cert,
            2,
            Some(200),
            true,
            RecordContent::Value(br#"{"v":1}"#.to_vec()),
            None,
        );
        let mut tx = Tx::new("client/test");
        hp.records()
            .put_held(
                &mut tx,
                &put_p.key,
                &acc_p.into_held(position(1, 2), Some(1)),
            )
            .await
            .unwrap();
        tx.commit(&hp.store).await.unwrap();
        let mut tx = Tx::new("client/test");
        let records = RecordStore::new(
            &hp.reader,
            &hp.meta,
            &hp.doc,
            &hp.naming,
            &hp.own_cert,
            &hp.checked,
            &hp.protocols,
        );
        let res = note_absent(
            &records,
            &mut hp.holds,
            1,
            &put_p.key,
            CurrentAt::Answer(RecordVersion::new(1, 3)),
            MissingFrom::Key,
            &mut tx,
        )
        .await
        .unwrap();
        assert!(res.is_err());

        // 2. History-backed copy reading absent marks gone and emits RecordChanged.
        let hist_coll = Collection::new("sample", Policy::new("sample", &["sample"]));
        let mut hist_proto = TestProtocol::simple(hist_coll);
        hist_proto.history = true;
        let mut hh = Harness::new(hist_proto);
        let (put_h, op_h) = hh.make_signed_write(
            &hh.other_keys,
            b"hist-abs",
            RecordVersion::NONE,
            br#"{"v":1}"#,
            1,
        );
        let acc_h = hh.make_accepted(
            &put_h,
            &op_h,
            &hh.other_cert,
            2,
            Some(200),
            true,
            RecordContent::Value(br#"{"v":1}"#.to_vec()),
            None,
        );
        let mut tx = Tx::new("client/test");
        hh.records()
            .put_held(&mut tx, &put_h.key, &acc_h.into_held(position(1, 2), None))
            .await
            .unwrap();
        tx.commit(&hh.store).await.unwrap();
        let mut tx = Tx::new("client/test");
        let records = RecordStore::new(
            &hh.reader,
            &hh.meta,
            &hh.doc,
            &hh.naming,
            &hh.own_cert,
            &hh.checked,
            &hh.protocols,
        );
        let res = note_absent(
            &records,
            &mut hh.holds,
            1,
            &put_h.key,
            CurrentAt::Answer(RecordVersion::new(1, 3)),
            MissingFrom::Key,
            &mut tx,
        )
        .await
        .unwrap();
        assert_eq!(res, Ok(true));
        assert!(reported(&mut tx).contains(&AppEvent::RecordChanged { key: put_h.key }));
        assert!(
            records
                .held_in(&put_h.key, &tx)
                .await
                .unwrap()
                .unwrap()
                .gone
        );
    }

    #[tokio::test]
    async fn test_writer_stage_let_copy_go_clears_record_index_care_and_flags() {
        let collection = Collection::new("sample", Policy::new("sample", &["sample"]));
        let h = Harness::new(TestProtocol::simple(collection));
        let records = h.records();
        let (put, op) = h.make_signed_write(
            &h.other_keys,
            b"item-5",
            RecordVersion::NONE,
            br#"{"v":1}"#,
            1,
        );
        let accepted = h.make_accepted(
            &put,
            &op,
            &h.other_cert,
            4,
            Some(400),
            false,
            RecordContent::Value(br#"{"v":1}"#.to_vec()),
            None,
        );
        let held = accepted.into_held(position(1, 4), None);
        let shared = held.shared(&put.key, false, records.protocols);

        let mut tx = Tx::new("client/test");
        records.put_held(&mut tx, &put.key, &held).await.unwrap();
        flag_write(
            records.reader,
            Shown {
                key: put.key,
                version: RecordVersion::new(1, 5),
                write: [5; 32],
            },
            h.other_cert.app_id(),
            "old flag".into(),
            &mut tx,
        )
        .await
        .unwrap();
        tx.commit(&h.store).await.unwrap();

        let mut tx = Tx::new("client/test");
        stage_let_copy_go_cleanup(&records, &shared, Some(position(1, 6)), &mut tx)
            .await
            .unwrap();
        tx.commit(&h.store).await.unwrap();

        assert!(records.held_for(&put.key, None).await.unwrap().is_none());
        assert!(records.records_of("sample").await.unwrap().is_empty());
        assert!(
            records
                .records_listed_for_care("sample")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            records
                .reader
                .scan::<FlaggedWrite>(FLAG_PREFIX)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn test_apply_accepted_write_equal_replace_and_regression_commit_recovery_without_app() {
        use crate::app::history::HistoryIndex;
        use crate::app::order::FeedEpoch;
        use crate::app::session::{CommitMeta, StoreSession};
        use crate::app::state::PROTOCOL_PREFIX;
        use crate::store::{Fault, FaultStore, StateStore};

        async fn commit_with(
            session: &mut StoreSession,
            next_duty: &mut u64,
            duty_epoch: DutyEpoch,
            events: &mut EventDelivery,
            history: &mut HistoryIndex,
            tx: Tx,
        ) -> Result<(), AppError> {
            session
                .writer(
                    CommitMeta {
                        epoch: FeedEpoch::new(1, None),
                        service_time: None,
                        alarm: None,
                        next_duty,
                        duty_epoch,
                    },
                    events,
                    Some(history),
                )
                .commit(tx)
                .await
        }

        let obs_local_key = [
            PROTOCOL_PREFIX,
            crate::app::protocols::qualified_key("sample", b"obs").as_slice(),
        ]
        .concat();
        let life_local_key = [
            PROTOCOL_PREFIX,
            crate::app::protocols::qualified_key("sample", b"life").as_slice(),
        ]
        .concat();
        let duty_epoch = DutyEpoch {
            epoch: [9; EPOCH_LEN],
        };

        // 1A. Equal live upgrade on a history copy kept over gone: `put_held` + `RecordChanged` +
        // real `observe_readable_record` local writes, suppressed on failed save and replayed.
        let coll = Collection::new("sample", Policy::new("sample", &["sample"]));
        let mut proto_eq = TestProtocol::simple(coll.clone());
        proto_eq.history = true;
        proto_eq.write_local_on_observe = true;
        let mut h_eq = Harness::new(proto_eq);
        let backing_eq = Arc::new(MemoryStore::new());
        let seed_eq = StoreHandle::inline(Arc::clone(&backing_eq) as Arc<dyn StateStore>);
        h_eq.set_store(seed_eq.clone());

        let (put_eq, op_eq) = h_eq.make_signed_write(
            &h_eq.other_keys,
            b"item-eq",
            RecordVersion::NONE,
            br#"{"eq":1}"#,
            1,
        );
        let mut held_gone = h_eq
            .make_accepted(
                &put_eq,
                &op_eq,
                &h_eq.other_cert,
                2,
                None,
                false,
                RecordContent::Value(br#"{"eq":1}"#.to_vec()),
                None,
            )
            .into_held(position(1, 2), None);
        held_gone.gone = true;
        let mut seed_tx = Tx::new("client/test");
        h_eq.records()
            .put_held(&mut seed_tx, &put_eq.key, &held_gone)
            .await
            .unwrap();
        seed_tx.commit(&seed_eq).await.unwrap();

        let fault_eq = Arc::new(FaultStore::new(
            Arc::clone(&backing_eq) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        h_eq.set_store(StoreHandle::inline(
            Arc::clone(&fault_eq) as Arc<dyn StateStore>
        ));
        let mut session = StoreSession::new(h_eq.store.clone(), "client/test".to_owned());
        let mut events = EventDelivery::default();
        let mut history = HistoryIndex::default();
        let mut next_duty = 1u64;

        let eq_upgrade = h_eq.make_accepted(
            &put_eq,
            &op_eq,
            &h_eq.other_cert,
            2,
            Some(200),
            true,
            RecordContent::Value(br#"{"eq":1}"#.to_vec()),
            Some(&held_gone),
        );
        let mut tx = session.tx();
        assert_eq!(
            h_eq.run_take_write_with_duty(
                eq_upgrade.clone(),
                Some(200),
                DutyCursor::new(next_duty, duty_epoch),
                &mut tx,
            )
            .await
            .unwrap(),
            Taken::Equal
        );
        assert!(matches!(
            commit_with(
                &mut session,
                &mut next_duty,
                duty_epoch,
                &mut events,
                &mut history,
                tx,
            )
            .await,
            Err(AppError::Store(StoreError::Unavailable))
        ));
        assert!(session.needs_reload());
        assert!(events.pending().is_empty());
        assert!(
            h_eq.records()
                .held_for(&put_eq.key, None)
                .await
                .unwrap()
                .unwrap()
                .gone
        );
        assert!(
            h_eq.records()
                .reader
                .get_raw(&obs_local_key)
                .await
                .unwrap()
                .is_none()
        );

        session.clear_reloaded();
        let mut tx = session.tx();
        assert_eq!(
            h_eq.run_take_write_with_duty(
                eq_upgrade,
                Some(200),
                DutyCursor::new(next_duty, duty_epoch),
                &mut tx,
            )
            .await
            .unwrap(),
            Taken::Equal
        );
        commit_with(
            &mut session,
            &mut next_duty,
            duty_epoch,
            &mut events,
            &mut history,
            tx,
        )
        .await
        .unwrap();
        assert!(!session.needs_reload());
        let upgraded = h_eq
            .records()
            .held_for(&put_eq.key, None)
            .await
            .unwrap()
            .unwrap();
        assert!(!upgraded.gone && upgraded.authenticated);
        assert_eq!(
            h_eq.records()
                .reader
                .get_raw(&obs_local_key)
                .await
                .unwrap()
                .as_deref(),
            Some(br#"{"eq":1}"#.as_slice())
        );
        assert_eq!(
            events.pending(),
            &[AppEvent::RecordChanged { key: put_eq.key }]
        );

        // 1B. Equal delete upgrade on a lifetime-mark collection runs `end_record_lifetime` +
        // `put_held`, suppresses `seen` deletion & local write on failed save, and replays cleanly.
        let mut proto_life = TestProtocol::simple(coll.clone());
        proto_life.lifetime_mark = true;
        let mut h_life = Harness::new(proto_life);
        let backing_life = Arc::new(MemoryStore::new());
        let seed_life = StoreHandle::inline(Arc::clone(&backing_life) as Arc<dyn StateStore>);
        h_life.set_store(seed_life.clone());

        let (put_del, op_del) = h_life.make_signed_write(
            &h_life.other_keys,
            b"item-life",
            RecordVersion::NONE,
            b"",
            1,
        );
        let held_unauth_del = h_life
            .make_accepted(
                &put_del,
                &op_del,
                &h_life.other_cert,
                2,
                None,
                false,
                RecordContent::Deleted,
                None,
            )
            .into_held(position(1, 2), None);
        let mut seed_tx = Tx::new("client/test");
        h_life
            .records()
            .put_held(&mut seed_tx, &put_del.key, &held_unauth_del)
            .await
            .unwrap();
        seed_tx
            .put(
                &seen_key(&put_del.key),
                &SeenMark {
                    mark: b"prior".to_vec(),
                },
            )
            .unwrap();
        seed_tx.commit(&seed_life).await.unwrap();

        let fault_life = Arc::new(FaultStore::new(
            Arc::clone(&backing_life) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        h_life.set_store(StoreHandle::inline(
            Arc::clone(&fault_life) as Arc<dyn StateStore>
        ));
        let mut session = StoreSession::new(h_life.store.clone(), "client/test".to_owned());
        let mut events = EventDelivery::default();
        let mut history = HistoryIndex::default();
        let mut next_duty = 1u64;

        let eq_del = h_life.make_accepted(
            &put_del,
            &op_del,
            &h_life.other_cert,
            2,
            Some(200),
            true,
            RecordContent::Deleted,
            Some(&held_unauth_del),
        );
        let mut tx = session.tx();
        assert_eq!(
            h_life
                .run_take_write_with_duty(
                    eq_del.clone(),
                    Some(200),
                    DutyCursor::new(next_duty, duty_epoch),
                    &mut tx,
                )
                .await
                .unwrap(),
            Taken::Equal
        );
        assert!(matches!(
            commit_with(
                &mut session,
                &mut next_duty,
                duty_epoch,
                &mut events,
                &mut history,
                tx,
            )
            .await,
            Err(AppError::Store(StoreError::Unavailable))
        ));
        assert!(session.needs_reload());
        assert!(
            h_life
                .records()
                .reader
                .get::<SeenMark>(&seen_key(&put_del.key))
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            h_life
                .records()
                .reader
                .get_raw(&life_local_key)
                .await
                .unwrap()
                .is_none()
        );

        session.clear_reloaded();
        let mut tx = session.tx();
        assert_eq!(
            h_life
                .run_take_write_with_duty(
                    eq_del,
                    Some(200),
                    DutyCursor::new(next_duty, duty_epoch),
                    &mut tx,
                )
                .await
                .unwrap(),
            Taken::Equal
        );
        commit_with(
            &mut session,
            &mut next_duty,
            duty_epoch,
            &mut events,
            &mut history,
            tx,
        )
        .await
        .unwrap();
        assert!(!session.needs_reload());
        assert!(
            h_life
                .records()
                .reader
                .get::<SeenMark>(&seen_key(&put_del.key))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            h_life
                .records()
                .held_for(&put_del.key, None)
                .await
                .unwrap()
                .unwrap()
                .authenticated
        );
        assert_eq!(
            h_life
                .records()
                .reader
                .get_raw(&life_local_key)
                .await
                .unwrap()
                .as_deref(),
            Some(&2u64.to_be_bytes()[..])
        );
        assert!(
            h_life
                .lifetime_ended
                .lock()
                .unwrap()
                .contains(&(put_del.key, RecordVersion::new(1, 2)))
        );

        // 2. Replace / newer write: `retire_for_successor` + `observe_readable_record` +
        // `put_held` + `[RecordUncheckable, RecordChanged]` FIFO, with failed-save recovery.
        let mut proto = TestProtocol::simple(coll);
        proto.mark_len_override = Some(MAX_SEEN_MARK_BYTES + 1);
        proto.regress_if_value = Some(br#"{"bad":true}"#.to_vec());
        proto.write_local_on_observe = true;
        let mut h = Harness::new(proto);
        let backing = Arc::new(MemoryStore::new());
        let seed_handle = StoreHandle::inline(Arc::clone(&backing) as Arc<dyn StateStore>);
        h.set_store(seed_handle.clone());

        let (put_v1, op_v1) = h.make_signed_write(
            &h.other_keys,
            b"item-rep",
            RecordVersion::NONE,
            br#"{"ok":1}"#,
            1,
        );
        let held_v1 = h
            .make_accepted(
                &put_v1,
                &op_v1,
                &h.other_cert,
                2,
                Some(200),
                true,
                RecordContent::Value(br#"{"ok":1}"#.to_vec()),
                None,
            )
            .into_held(position(1, 2), None);
        let (_, op_old_del) =
            h.make_signed_write(&h.other_keys, b"item-rep", RecordVersion::NONE, b"", 1);
        let old_obs = deletion::Observation {
            key: put_v1.key,
            owner: "sample".into(),
            collection: "sample".into(),
            delete: DeleteBase {
                version: RecordVersion::new(1, 1),
                item_hash: op_old_del.item_hash().unwrap(),
            },
            operation: op_old_del.signed().clone(),
            proof: None,
            authenticated: true,
            cert: h.other_cert.signed().clone(),
            generation: 1,
            seq: 1,
            page_time_ms: Some(100),
            held: true,
            seen: None,
            predecessor: None,
            written_at_ms: Some(100),
            time_proved: true,
        };
        let receipt_id = old_obs.id();
        let mut seed_tx = Tx::new("client/test");
        h.records()
            .put_held(&mut seed_tx, &put_v1.key, &held_v1)
            .await
            .unwrap();
        h.holds.stage_ended_receipt(&old_obs, &mut seed_tx).unwrap();
        seed_tx.commit(&seed_handle).await.unwrap();
        assert!(h.holds.contains_receipt(&receipt_id));

        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::None,
        ));
        h.set_store(StoreHandle::inline(
            Arc::clone(&fault) as Arc<dyn StateStore>
        ));
        let mut session = StoreSession::new(h.store.clone(), "client/test".to_owned());
        let mut events = EventDelivery::default();
        let mut history = HistoryIndex::default();
        let mut next_duty = 1u64;

        let (put_v2, op_v2) = h.make_signed_write(
            &h.other_keys,
            b"item-rep",
            RecordVersion::new(1, 2),
            br#"{"ok":2}"#,
            1,
        );
        let acc_v2 = h.make_accepted(
            &put_v2,
            &op_v2,
            &h.other_cert,
            3,
            Some(300),
            true,
            RecordContent::Value(br#"{"ok":2}"#.to_vec()),
            Some(&held_v1),
        );

        fault.fail_put_once(b"");
        let mut tx = session.tx();
        assert_eq!(
            h.run_take_write_with_duty(
                acc_v2.clone(),
                Some(300),
                DutyCursor::new(next_duty, duty_epoch),
                &mut tx,
            )
            .await
            .unwrap(),
            Taken::New
        );
        assert!(matches!(
            commit_with(
                &mut session,
                &mut next_duty,
                duty_epoch,
                &mut events,
                &mut history,
                tx,
            )
            .await,
            Err(AppError::Store(StoreError::Unavailable))
        ));
        assert!(session.needs_reload());
        assert_eq!(next_duty, 1);
        assert!(events.pending().is_empty());
        assert_eq!(
            h.records()
                .held_for(&put_v2.key, None)
                .await
                .unwrap()
                .unwrap()
                .version,
            RecordVersion::new(1, 2)
        );
        assert!(
            h.records()
                .reader
                .get_raw(&obs_local_key)
                .await
                .unwrap()
                .is_none()
        );

        // Reload holds & clear reload flag, then replay and commit cleanly.
        h.holds = DeletionHolds::load(&session.reader()).await.unwrap();
        assert!(h.holds.contains_receipt(&receipt_id));
        session.clear_reloaded();
        let mut tx = session.tx();
        assert_eq!(
            h.run_take_write_with_duty(
                acc_v2,
                Some(300),
                DutyCursor::new(next_duty, duty_epoch),
                &mut tx,
            )
            .await
            .unwrap(),
            Taken::New
        );
        commit_with(
            &mut session,
            &mut next_duty,
            duty_epoch,
            &mut events,
            &mut history,
            tx,
        )
        .await
        .unwrap();
        assert!(!session.needs_reload());
        assert_eq!(next_duty, 2);
        assert!(!h.holds.contains_receipt(&receipt_id));
        assert!(
            !DeletionHolds::load(&session.reader())
                .await
                .unwrap()
                .contains_receipt(&receipt_id)
        );
        assert_eq!(
            h.records()
                .held_for(&put_v2.key, None)
                .await
                .unwrap()
                .unwrap()
                .version,
            RecordVersion::new(1, 3)
        );
        assert_eq!(
            h.records()
                .reader
                .get_raw(&obs_local_key)
                .await
                .unwrap()
                .as_deref(),
            Some(br#"{"ok":2}"#.as_slice())
        );
        assert_eq!(events.pending().len(), 2);
        assert!(matches!(
            events.pending()[0],
            AppEvent::RecordUncheckable { key, .. } if key == put_v2.key
        ));
        assert_eq!(
            events.pending()[1],
            AppEvent::RecordChanged { key: put_v2.key }
        );

        // 3. Regression `WriteFlagged`: dropped tx arms reload, failed save suppresses event,
        // reload + replay commits `flag/` and delivers `WriteFlagged` once.
        let held_now = h
            .records()
            .held_for(&put_v2.key, None)
            .await
            .unwrap()
            .unwrap();
        let (put_bad, op_bad) = h.make_signed_write(
            &h.other_keys,
            b"item-rep",
            RecordVersion::new(1, 3),
            br#"{"bad":true}"#,
            1,
        );
        let acc_bad = h.make_accepted(
            &put_bad,
            &op_bad,
            &h.other_cert,
            4,
            Some(400),
            true,
            RecordContent::Value(br#"{"bad":true}"#.to_vec()),
            Some(&held_now),
        );
        let duty = DutyCursor::new(next_duty, duty_epoch);

        {
            let mut tx = session.tx();
            assert_eq!(
                h.run_take_write_with_duty(acc_bad.clone(), Some(400), duty, &mut tx)
                    .await
                    .unwrap(),
                Taken::Flagged
            );
        }
        assert!(session.needs_reload());
        assert_eq!(events.pending().len(), 2);
        assert!(
            h.records()
                .reader
                .scan::<FlaggedWrite>(FLAG_PREFIX)
                .await
                .unwrap()
                .is_empty()
        );

        session.clear_reloaded();
        fault.fail_put_once(b"");
        let mut tx = session.tx();
        assert_eq!(
            h.run_take_write_with_duty(acc_bad.clone(), Some(400), duty, &mut tx)
                .await
                .unwrap(),
            Taken::Flagged
        );
        assert!(matches!(
            commit_with(
                &mut session,
                &mut next_duty,
                duty_epoch,
                &mut events,
                &mut history,
                tx,
            )
            .await,
            Err(AppError::Store(StoreError::Unavailable))
        ));
        assert!(session.needs_reload());
        assert_eq!(events.pending().len(), 2);
        assert!(
            h.records()
                .reader
                .scan::<FlaggedWrite>(FLAG_PREFIX)
                .await
                .unwrap()
                .is_empty()
        );

        session.clear_reloaded();
        let mut tx = session.tx();
        assert_eq!(
            h.run_take_write_with_duty(acc_bad, Some(400), duty, &mut tx)
                .await
                .unwrap(),
            Taken::Flagged
        );
        commit_with(
            &mut session,
            &mut next_duty,
            duty_epoch,
            &mut events,
            &mut history,
            tx,
        )
        .await
        .unwrap();
        assert!(!session.needs_reload());
        assert_eq!(
            h.records()
                .reader
                .scan::<FlaggedWrite>(FLAG_PREFIX)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(events.pending().len(), 3);
        assert!(matches!(
            events.pending()[2],
            AppEvent::WriteFlagged { key, .. } if key == put_bad.key
        ));
    }

    #[tokio::test]
    async fn test_retire_for_successor_mid_loop_batch_too_large_and_subsequent_error_arm_reload() {
        use crate::store::{MAX_BATCH_BYTES, MAX_VALUE_BYTES};

        let ns = "client/test";
        let pad_empty = |key: &str| {
            let mut probe = Tx::new(ns);
            probe.put_raw(key, Vec::new()).unwrap();
            probe.size()
        };
        let fill_to = |tx: &mut Tx, target: u64| {
            tx.put_raw(
                "pad/a",
                vec![0u8; usize::try_from(MAX_VALUE_BYTES).unwrap()],
            )
            .unwrap();
            let rem = target - tx.size() - pad_empty("pad/b");
            tx.put_raw("pad/b", vec![0u8; usize::try_from(rem).unwrap()])
                .unwrap();
            assert_eq!(tx.size(), target);
        };

        let coll = Collection::new("sample", Policy::new("sample", &["sample"]));
        let mut h = Harness::new(TestProtocol::simple(coll));
        let (put_1, op_del_1) =
            h.make_signed_write(&h.other_keys, b"item-ovf", RecordVersion::NONE, b"", 1);
        let (_, op_del_2) =
            h.make_signed_write(&h.other_keys, b"item-ovf", RecordVersion::new(1, 1), b"", 1);
        let make_obs = |seq: u64, op: &SignedOp| deletion::Observation {
            key: put_1.key,
            owner: "sample".into(),
            collection: "sample".into(),
            delete: DeleteBase {
                version: RecordVersion::new(1, seq),
                item_hash: op.item_hash().unwrap(),
            },
            operation: op.signed().clone(),
            proof: None,
            authenticated: true,
            cert: h.other_cert.signed().clone(),
            generation: 1,
            seq,
            page_time_ms: Some(100),
            held: true,
            seen: None,
            predecessor: None,
            written_at_ms: Some(100),
            time_proved: true,
        };
        let obs_1 = make_obs(1, &op_del_1);
        let obs_2 = make_obs(2, &op_del_2);
        let id_1 = obs_1.id();
        let id_2 = obs_2.id();
        let mut seed_tx = Tx::new(ns);
        h.holds.stage_ended_receipt(&obs_1, &mut seed_tx).unwrap();
        h.holds.stage_ended_receipt(&obs_2, &mut seed_tx).unwrap();
        seed_tx.commit(&h.store).await.unwrap();
        assert!(h.holds.contains_receipt(&id_1));
        assert!(h.holds.contains_receipt(&id_2));

        // Measure the exact serialized delete size of receipt 1.
        let del_size = {
            let mut probe = Tx::new(ns);
            let mut scratch = DeletionHolds::load(&h.reader).await.unwrap();
            scratch
                .retire_receipts_at(put_1.key, &mut probe, |r| r.id() == id_1)
                .unwrap();
            probe.size()
        };

        // Part A: `retire_for_successor` hitting BatchTooLarge mid-loop (after receipt 1, on
        // receipt 2) preserves BOTH receipts in memory and arms `tx` reload on drop.
        {
            let reload = Arc::new(AtomicBool::new(false));
            {
                let mut tx = Tx::new_with_reload(ns, Arc::clone(&reload));
                fill_to(&mut tx, MAX_BATCH_BYTES - del_size);
                let records = RecordStore::new(
                    &h.reader,
                    &h.meta,
                    &h.doc,
                    &h.naming,
                    &h.own_cert,
                    &h.checked,
                    &h.protocols,
                );
                let err = h
                    .holds
                    .retire_for_successor(
                        &records,
                        put_1.key,
                        [0xAA; 32],
                        RecordVersion::new(1, 5),
                        &mut tx,
                    )
                    .unwrap_err();
                assert!(matches!(err, AppError::Store(StoreError::TooLarge { .. })));
                assert!(h.holds.contains_receipt(&id_1));
                assert!(h.holds.contains_receipt(&id_2));
            }
            assert!(reload.load(AtomicOrdering::Acquire));
        }

        // Part B: `retire_for_successor` succeeds inside `run_take_write_with_duty`, then
        // `apply_accepted_write` fails on `put_held` with BatchTooLarge: `ReloadGuard` arms
        // `h.reload` immediately on `Err`, and reloading from durable storage recovers receipts.
        let (put_next, op_next) = h.make_signed_write(
            &h.other_keys,
            b"item-ovf",
            RecordVersion::new(1, 2),
            br#"{"ok":3}"#,
            1,
        );
        let acc_next = h.make_accepted(
            &put_next,
            &op_next,
            &h.other_cert,
            5,
            Some(500),
            true,
            RecordContent::Value(br#"{"ok":3}"#.to_vec()),
            None,
        );
        let cert_size = {
            let mut probe = Tx::new(ns);
            keep_cert(&acc_next.cert, &mut probe).unwrap();
            probe.size()
        };
        let both_del_size = {
            let mut probe = Tx::new(ns);
            let mut scratch = DeletionHolds::load(&h.reader).await.unwrap();
            scratch
                .retire_receipts_at(put_1.key, &mut probe, |_| true)
                .unwrap();
            probe.size()
        };
        let mut tx = Tx::new_with_reload(ns, Arc::clone(&h.reload));
        fill_to(&mut tx, MAX_BATCH_BYTES - cert_size - both_del_size);
        let duty = DutyCursor::new(
            1,
            DutyEpoch {
                epoch: [5; EPOCH_LEN],
            },
        );
        let err = h
            .run_take_write_with_duty(acc_next, Some(500), duty, &mut tx)
            .await
            .unwrap_err();
        assert!(matches!(err, AppError::Store(StoreError::TooLarge { .. })));
        assert!(h.reload.load(AtomicOrdering::Acquire));
        let reloaded = DeletionHolds::load(&h.reader).await.unwrap();
        assert!(reloaded.contains_receipt(&id_1));
        assert!(reloaded.contains_receipt(&id_2));
    }

    #[test]
    fn test_stage_seen_mark_and_build_installed_record_pure_rules_without_store() {
        let id_key = IdentityKey::from_secret([71; 32]);
        let app_keys = AppKeys::from_secrets([72; 32], [73; 32]);
        let cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                app_keys.signing_public(),
                app_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let naming = id_key.naming_key();
        let policy = Policy::new("sample", &["sample"]);
        let collection = Collection::new("sample", policy.clone());
        let coll_id = collection.id(&id_key.public(), &naming);
        let blind = naming.record_blind(&coll_id, b"pure-key");
        let key = naming.record_key(&coll_id, b"pure-key", &policy).unwrap();
        let scope_key = id_key.scope_key(1, &policy.read_scope);

        let make_accepted = |seq: u64, content: RecordContent, upload_version: Option<u64>| {
            let raw = content.value().unwrap_or_default();
            let put = RecordPut {
                key,
                collection: coll_id,
                policy: policy.clone(),
                expected_version: RecordVersion::NONE,
                value_sealed: SealedValue::seal(
                    &scope_key,
                    &id_key.public(),
                    1,
                    &policy.read_scope,
                    &key,
                    raw,
                )
                .unwrap(),
                id_inputs: IdInputs { blinded_key: blind },
            };
            let op = SignedOp::sign(
                &app_keys,
                OpBody {
                    identity: id_key.public(),
                    app_id: Some(app_keys.app_id_bytes()),
                    generation: 1,
                    batch: BatchRef {
                        id: [8; 16],
                        count: 1,
                    },
                    conditions: Vec::new(),
                    kind: OpKind::RecordPut(put),
                },
            )
            .unwrap();
            let item_hash = op.item_hash().unwrap();
            let version = RecordVersion::new(1, seq);
            let applied = ApplicationRef {
                generation: 1,
                seq,
                item_hash,
            };
            Accepted {
                blinded_key: blind,
                key,
                collection: collection.clone(),
                op: op.signed().clone(),
                cert: cert.clone(),
                write: FollowedWrite {
                    version: pubky_dispatch_core::shared::WriteVersion {
                        version,
                        authenticated: true,
                        expected_version: RecordVersion::NONE,
                    },
                    applied,
                    proof: None,
                    written_at_ms: Some(1_000),
                    named: false,
                    deleted: content == RecordContent::Deleted,
                    delete: None,
                },
                placement: Placement {
                    content: Order::Newer,
                    base: Order::Newer,
                    selects_base: true,
                    at: Some(position(1, seq)),
                    historical: None,
                    upload_version,
                },
                time: Some(1_000),
                writer: cert.app_id(),
                current_at: CurrentAt::Answer(version),
                observation: ObservationSource::Applied,
                covers_uploads: true,
                content,
                doubtful: false,
            }
        };

        let protocols =
            ProtocolSet::new(vec![Arc::new(TestProtocol::simple(collection.clone()))]).unwrap();
        let duty = DutyCursor::new(
            1,
            DutyEpoch {
                epoch: [6; EPOCH_LEN],
            },
        );
        let acc_val = make_accepted(2, RecordContent::Value(br#"{"v":2}"#.to_vec()), Some(2));
        let acc_del = make_accepted(3, RecordContent::Deleted, None);

        // 1. Normal seen mark writes `hw/<key>` and returns `Ok(None)`.
        let mut tx = Tx::new("client/pure");
        assert_eq!(
            stage_seen_mark(
                &protocols,
                &acc_val,
                MarkSource::Prior(None),
                false,
                LifetimeMark::None,
                duty,
                &mut tx,
            )
            .unwrap(),
            None
        );
        assert_eq!(
            tx.pending_get::<SeenMark>(&seen_key(&key))
                .unwrap()
                .flatten()
                .map(|m| m.mark),
            Some(br#"{"v":2}"#.to_vec())
        );

        // 2. Oversize mark on own write deletes `hw/<key>` and stages `Duty::RecordUncheckable`.
        let mut tx_over = Tx::new("client/pure");
        assert_eq!(
            stage_seen_mark(
                &protocols,
                &acc_val,
                MarkSource::Qualified(vec![b'z'; MAX_SEEN_MARK_BYTES + 1]),
                true,
                LifetimeMark::None,
                duty,
                &mut tx_over,
            )
            .unwrap(),
            None
        );
        assert_eq!(tx_over.pending_state(&seen_key(&key)), Some(false));
        assert!(matches!(
            reported(&mut tx_over).as_slice(),
            [AppEvent::RecordUncheckable { key: k, .. }] if *k == key
        ));

        // 3. Lifetime-ending delete returns `Some(version)` without deleting `hw/<key>` yet.
        let mut tx_end = Tx::new("client/pure");
        assert_eq!(
            stage_seen_mark(
                &protocols,
                &acc_del,
                MarkSource::Prior(None),
                false,
                LifetimeMark::End,
                duty,
                &mut tx_end,
            )
            .unwrap(),
            Some(RecordVersion::new(1, 3))
        );
        assert_eq!(tx_end.pending_state(&seen_key(&key)), None);

        // 4. Own non-delete write with no mark clears `hw/<key>`, whereas own delete keeps mark.
        let mut tx_own_clear = Tx::new("client/pure");
        let acc_unopened = make_accepted(4, RecordContent::Unreadable(Unopened::Refused), None);
        assert_eq!(
            stage_seen_mark(
                &protocols,
                &acc_unopened,
                MarkSource::Prior(None),
                true,
                LifetimeMark::None,
                duty,
                &mut tx_own_clear,
            )
            .unwrap(),
            None
        );
        assert_eq!(tx_own_clear.pending_state(&seen_key(&key)), Some(false));

        let mut tx_own_del = Tx::new("client/pure");
        assert_eq!(
            stage_seen_mark(
                &protocols,
                &acc_del,
                MarkSource::Prior(None),
                true,
                LifetimeMark::None,
                duty,
                &mut tx_own_del,
            )
            .unwrap(),
            None
        );
        assert_eq!(tx_own_del.pending_state(&seen_key(&key)), None);

        // 5. `build_installed_record` preserves prior observation/follow when `!selects_base`
        // and updates `applied` when `proved_followed` is present.
        let mut previous = acc_val.clone().into_held(position(1, 10), None);
        previous.upload_version = Some(9);
        previous.gone = true;
        previous.follow = Some(acc_del.write.clone());

        let reopened_rec = build_installed_record(
            acc_val.clone(),
            Some(&previous),
            1,
            position(1, 2),
            false,
            true,
            None,
        );
        assert_eq!(reopened_rec.upload_version, Some(9));
        assert_eq!(reopened_rec.observed, position(1, 10));
        assert!(reopened_rec.gone);
        assert_eq!(reopened_rec.applied, previous.applied);
        assert_eq!(reopened_rec.follow, previous.follow);

        let proved = ApplicationRef {
            generation: 1,
            seq: 11,
            item_hash: [0xBB; 32],
        };
        let proved_rec = build_installed_record(
            acc_val.clone(),
            Some(&previous),
            1,
            position(1, 2),
            false,
            true,
            Some(proved),
        );
        assert_eq!(proved_rec.applied, proved);
        assert!(proved_rec.follow.is_none());

        let fresh_rec = build_installed_record(
            acc_val,
            Some(&previous),
            1,
            position(1, 20),
            true,
            false,
            None,
        );
        assert_eq!(fresh_rec.observed, position(1, 20));
        assert_eq!(fresh_rec.upload_version, Some(2));
        assert!(!fresh_rec.gone);
    }
}
