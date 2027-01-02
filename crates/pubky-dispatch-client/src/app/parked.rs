//! The entries stored locally, as a host sees and settles them (Dispatch spec 8.2).
//!
//! An entry the app stored locally and passed is tried again by later reads, or, for a
//! reason that isn't tried again ([`ParkReason::tried_again`]), kept until the host acts on
//! it. The host lists them ([`App::parked_entries`]), views one ([`App::parked_entry`]),
//! and either forgets one ([`App::forget_parked`]), being done with its message, or
//! releases one whose effect was uncertain to be tried once more
//! ([`App::release_parked`]). Each change is one commit.
//!
//! An entry is named by its local ID, which never changes, and the hash the listing gives
//! for it: a call whose hash doesn't match is refused, so a host never settles an entry it
//! didn't mean.

use std::sync::Arc;

use pubky_dispatch_core::enc::pubky_id;
use pubky_dispatch_core::message::{Message, MessagePlaintext, message_hash};
use pubky_dispatch_core::sig::SignedDoc;
use serde_json::Value;

use super::duty_delivery::read_kept_duties;
use super::error::Refusal;
use super::events::{AppEvent, ParkReason};
use super::feed::{DutyTarget, FeedState, processed_writes};
use super::protocol::EntryReceipt;
use super::protocols::ProtocolSet;
use super::session::CommitWriter;
use super::state::{ParkedEntry, Processed, Reader, Tx, key};
use super::{App, AppError};
use crate::error::StoreError;

/// An entry stored locally, as [`App::parked_entries`] lists it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParkedSummary {
    /// The entry's local ID, its handle: it never changes, across provider changes too.
    pub stored_id: u64,
    /// The `seq` the entry was read at, in [`ParkedSummary::generation`].
    pub seq: u64,
    /// The generation it was read at.
    pub generation: u64,
    /// Why it was stored.
    pub reason: ParkReason,
    /// What [`App::forget_parked`] and [`App::release_parked`] check the entry by: the
    /// message hash (Dispatch wire 5.1), or, for a stored plaintext that doesn't read as a
    /// message ([`ParkedSummary::readable`] `false`), the same hash of the bytes as stored.
    pub hash: [u8; 32],
    /// Whether the stored plaintext reads as a signed message with a `msg_id`. One that
    /// doesn't reads as corrupt: it can't run again, and can only be forgotten.
    pub readable: bool,
}

/// An entry stored locally (Dispatch spec 8.2), as [`App::parked_entry`] shows it: why, the
/// message as the protocol is handed it, and the reads in a row its receive step couldn't
/// finish. Sensitive: its `Debug` shows neither the plaintext nor the body.
#[derive(Clone)]
#[non_exhaustive]
pub struct ParkedMessage {
    /// The original verified feed observation, unchanged by local retries.
    pub receipt: EntryReceipt,
    /// The entry's local ID, which never changes.
    pub stored_id: u64,
    /// The `seq` the entry was read at, in [`ParkedMessage::generation`].
    pub seq: u64,
    /// The generation it was read at. Two stored entries can share a `seq` from different
    /// generations, since a provider loss starts a new sequence; the pair names the feed
    /// position, and [`ParkedMessage::stored_id`] the entry.
    pub generation: u64,
    /// The sender identity.
    pub sender: [u8; 32],
    /// Whether the app checked the sender's standing before the entry was stored: `false`
    /// for an entry stored as [`ParkReason::Unverifiable`], whose signing app wasn't
    /// checked against the sender identity's `identity.json`. A host doesn't show such
    /// content as from a verified sender. Every other entry passed the app's checks of
    /// the sender before it was stored: one stored as [`ParkReason::StoreUnavailable`] was
    /// stored because the protocol's receive step couldn't finish, after those checks.
    pub sender_verified: bool,
    /// When the inbox accepted it, service time in Unix milliseconds.
    pub accepted_at_ms: u64,
    /// Why it was stored.
    pub reason: ParkReason,
    /// The signed plaintext.
    pub plaintext: MessagePlaintext,
    /// The message, read by its common fields with every body member opaque, so the
    /// protocol's changed body rules never hide it; `None` when its JSON doesn't read as a
    /// message, as for an entry stored before its checks ran.
    pub message: Option<Message>,
    /// The sender's certificate, as the entry carried it.
    pub cert: SignedDoc,
    /// The reads in a row that ended with the protocol's store or the host keeping the
    /// receive step from finishing ([`super::Outcome::Retry`]); 0 for none.
    pub retry_reads: u32,
    /// Since when those reads ended so, app clock; `None` for none.
    pub retrying_since_ms: Option<u64>,
}

impl std::fmt::Debug for ParkedMessage {
    // The plaintext and body are message content: only what names the entry is shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = f.debug_struct("ParkedMessage");
        out.field("stored_id", &self.stored_id)
            .field("seq", &self.seq)
            .field("sender", &pubky_id(&self.sender))
            .field("sender_verified", &self.sender_verified)
            .field("accepted_at_ms", &self.accepted_at_ms)
            .field("reason", &self.reason);
        if let Some(message) = &self.message {
            out.field("kind", &message.kind)
                .field("msg_id", &message.msg_id);
        }
        out.field("retry_reads", &self.retry_reads).finish()
    }
}

/// A stored entry's plaintext as a message: its plaintext and its `msg_id`.
struct Opened {
    plaintext: MessagePlaintext,
    msg_id: String,
    kind: String,
}

/// `None` for stored bytes that don't read as a message with a `msg_id`.
fn opened(stored: &ParkedEntry) -> Option<Opened> {
    let plaintext = MessagePlaintext::decode(&stored.plaintext).ok()?;
    let json: Value = serde_json::from_slice(plaintext.json()).ok()?;
    let msg_id = json.get("msg_id")?.as_str()?.to_owned();
    let kind = json.get("kind")?.as_str()?.to_owned();
    Some(Opened {
        plaintext,
        msg_id,
        kind,
    })
}

/// The `msg_id` of the message an entry stored locally holds; `None` for stored bytes that
/// don't read as a message with one.
pub(crate) fn stored_msg_id(stored: &ParkedEntry) -> Option<String> {
    opened(stored).map(|opened| opened.msg_id)
}

fn summary(id: u64, stored: &ParkedEntry) -> ParkedSummary {
    let opened = opened(stored);
    ParkedSummary {
        stored_id: id,
        seq: stored.seq,
        generation: stored.generation,
        reason: stored.reason,
        hash: opened.as_ref().map_or_else(
            || message_hash(&stored.plaintext),
            |opened| opened.plaintext.hash(),
        ),
        readable: opened.is_some(),
    }
}

/// The local ID a kept duty event names, for those that name an entry stored locally.
fn names_stored(event: &AppEvent) -> Option<u64> {
    match event {
        AppEvent::Parked {
            id: Some(_),
            stored_id,
            ..
        }
        | AppEvent::EffectRefused { stored_id, .. }
        | AppEvent::EffectUncertain { stored_id, .. } => Some(*stored_id),
        _ => None,
    }
}

/// Summaries of all locally stored entries in ascending local ID order.
pub(super) fn list_summaries(feed: &FeedState) -> Vec<ParkedSummary> {
    feed.parked()
        .iter()
        .map(|(id, stored)| summary(*id, stored))
        .collect()
}

/// Inspect the locally stored entry at `id` from `feed`, returning `None` if absent.
pub(super) fn read_message(feed: &FeedState, id: u64) -> Result<Option<ParkedMessage>, AppError> {
    let Some(stored) = feed.parked().get(&id).cloned() else {
        return Ok(None);
    };
    let plaintext = MessagePlaintext::decode(&stored.plaintext)
        .map_err(|_| AppError::Store(StoreError::Corrupt))?;
    let message = super::protocols::kept_message(plaintext.json());
    let retry = feed.stored_retries().get(&id).copied();
    Ok(Some(ParkedMessage {
        receipt: stored.receipt,
        stored_id: id,
        seq: stored.seq,
        generation: stored.generation,
        sender: stored.sender,
        sender_verified: stored.reason != ParkReason::Unverifiable,
        accepted_at_ms: stored.accepted_at_ms,
        reason: stored.reason,
        plaintext,
        message,
        cert: stored.cert,
        retry_reads: retry.map_or(0, |r| r.reads),
        retrying_since_ms: retry.map(|r| r.since_ms),
    }))
}

/// Verify that `id` exists in `feed.parked()` and matches `hash`.
fn find_verified<'a>(
    feed: &'a FeedState,
    id: u64,
    hash: &[u8; 32],
) -> Result<&'a ParkedEntry, AppError> {
    let stored = feed.parked().get(&id).ok_or_else(|| {
        AppError::from(Refusal::Usage(format!(
            "no entry is stored locally at local ID {id}"
        )))
    })?;
    if summary(id, stored).hash != *hash {
        return Err(Refusal::Usage(format!(
            "the entry stored at local ID {id} has another hash: it isn't the one named"
        ))
        .into());
    }
    Ok(stored)
}

/// Pure update describing how to forget a stored message and all matching stored copies.
pub(super) struct ForgetPlan {
    going: Vec<u64>,
    processed: Option<([u8; 32], Opened)>,
}

/// Validate `id`, `hash`, and in-memory pending-effect guards before scanning stored duties.
fn prepare_forget_targets(
    feed: &FeedState,
    id: u64,
    hash: &[u8; 32],
) -> Result<ForgetPlan, AppError> {
    let stored = find_verified(feed, id, hash)?;
    let named = opened(stored);
    let named_checked = stored.reason != ParkReason::Unverifiable;
    // Every entry stored for the message, the named one first.
    let mut going = vec![id];
    for (other, copy) in feed.parked() {
        if *other == id || copy.sender != stored.sender {
            continue;
        }
        let same = match (&named, opened(copy)) {
            (Some(this), Some(copy)) if named_checked => copy.msg_id == this.msg_id,
            (Some(this), Some(copy)) => copy.plaintext.hash() == this.plaintext.hash(),
            (None, None) => copy.plaintext == stored.plaintext,
            _ => false,
        };
        if same {
            going.push(*other);
        }
    }
    // An effect a retry of one of them built and kept, unanswered, may still apply:
    // the read that settles it decides, not the forget.
    if let Some(kept) = feed
        .pending_effect()
        .and_then(|pending| pending.stored)
        .filter(|kept| going.contains(kept))
    {
        return Err(Refusal::NotNow(format!(
            "the effect of the entry at local ID {kept} is kept unanswered: try again \
             once a read has settled it"
        ))
        .into());
    }
    // The message stays processed if one of the entries had its sender's standing
    // checked and reads as a message.
    let processed = going.iter().find_map(|gone| {
        let entry = feed.parked().get(gone)?;
        if entry.reason == ParkReason::Unverifiable {
            return None;
        }
        opened(entry).map(|opened| (entry.sender, opened))
    });
    Ok(ForgetPlan { going, processed })
}

/// Reject forgetting any stored entry still named by an unacknowledged duty event.
fn check_forget_duties(plan: ForgetPlan, kept_duties: &[AppEvent]) -> Result<ForgetPlan, AppError> {
    if let Some(named) = kept_duties
        .iter()
        .filter_map(names_stored)
        .find(|named| plan.going.contains(named))
    {
        return Err(Refusal::Usage(format!(
            "a duty event not acknowledged yet names the entry at local ID {named}: \
             it can't be forgotten before the protocol acts on it"
        ))
        .into());
    }
    Ok(plan)
}

/// Validate and resolve forgetting `id` (verified by `hash`) against `feed` and unacknowledged
/// `kept_duties`, without touching durable storage or mutating `feed`.
#[cfg(test)]
pub(super) fn plan_forget(
    feed: &FeedState,
    kept_duties: &[AppEvent],
    id: u64,
    hash: &[u8; 32],
) -> Result<ForgetPlan, AppError> {
    let plan = prepare_forget_targets(feed, id, hash)?;
    check_forget_duties(plan, kept_duties)
}

/// Stage the deletes and optional processed-pair preservation for this forget update into `tx`.
pub(super) async fn stage_forget(
    plan: &ForgetPlan,
    reader: &Reader,
    now_ms: impl FnOnce() -> u64,
    tx: &mut Tx,
) -> Result<(), AppError> {
    for gone in &plan.going {
        tx.delete(&key::parked(*gone))?;
        tx.delete(&key::stored_retry(*gone))?;
    }
    if let Some((sender, this)) = &plan.processed {
        let pair = key::processed(sender, &this.msg_id);
        if !reader.exists(&pair).await? {
            let now = now_ms();
            let hash = this.plaintext.hash();
            processed_writes(tx, sender, &this.msg_id, &this.kind, hash, now)?;
        }
    }
    Ok(())
}

/// Apply a committed [`ForgetPlan`] to in-memory [`FeedState`], returning the count removed.
pub(super) fn apply_forget(plan: &ForgetPlan, feed: &mut FeedState) -> u64 {
    for gone in &plan.going {
        feed.remove_parked_and_retry(*gone);
    }
    u64::try_from(plan.going.len()).unwrap_or(u64::MAX)
}

/// Pure update describing how to release an uncertain stored entry for one more delivery attempt.
pub(super) struct ReleasePlan {
    id: u64,
    sender: [u8; 32],
    msg_id: String,
    released: ParkedEntry,
}

/// Validate and resolve releasing `id` (verified by `hash`) from [`ParkReason::Uncertain`] to
/// [`ParkReason::Released`].
pub(super) fn plan_release(
    feed: &FeedState,
    id: u64,
    hash: &[u8; 32],
) -> Result<ReleasePlan, AppError> {
    let stored = find_verified(feed, id, hash)?;
    if stored.reason != ParkReason::Uncertain {
        return Err(Refusal::Usage(format!(
            "the entry at local ID {id} is stored as {:?}, not Uncertain: it can't \
             be released",
            stored.reason
        ))
        .into());
    }
    let msg_id = opened(stored)
        .ok_or(AppError::Store(StoreError::Corrupt))?
        .msg_id;
    let released = ParkedEntry {
        reason: ParkReason::Released,
        released: true,
        ..stored.clone()
    };
    Ok(ReleasePlan {
        id,
        sender: stored.sender,
        msg_id,
        released,
    })
}

/// Stage removing the processed pair and marking the entry [`ParkReason::Released`] in `tx`.
pub(super) async fn stage_release(
    plan: &ReleasePlan,
    reader: &Reader,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let pair = key::processed(&plan.sender, &plan.msg_id);
    if let Some(processed) = reader.get::<Processed>(&pair).await? {
        tx.delete(&pair)?;
        tx.delete(&key::processed_at(
            processed.at_ms,
            &plan.sender,
            &plan.msg_id,
        ))?;
    }
    tx.put(&key::parked(plan.id), &plan.released)
}

/// Apply a committed [`ReleasePlan`] to in-memory [`FeedState`].
pub(super) fn apply_release(plan: ReleasePlan, feed: &mut FeedState) {
    feed.insert_parked(plan.id, plan.released);
}

/// Stage one chunk of [`Retell`] duty notices for permanently parked entries brought back by a
/// restore, advancing or clearing `key::RETELL` in `tx`.
pub(super) fn stage_retell_step(
    feed: &FeedState,
    duty: DutyTarget<'_>,
    mut retell: Retell,
    kept_duties: &[AppEvent],
    tx: &mut Tx,
) -> Result<(), AppError> {
    let named: std::collections::BTreeSet<u64> =
        kept_duties.iter().filter_map(names_stored).collect();
    let step: Vec<(u64, &ParkedEntry)> = feed
        .parked()
        .range(retell.next..retell.until)
        .filter(|(_, stored)| !stored.reason.tried_again())
        .take(RETELL_PER_COMMIT)
        .map(|(id, stored)| (*id, stored))
        .collect();
    for (id, stored) in &step {
        if named.contains(id) {
            continue;
        }
        duty.stage_parked(feed, tx, stored.seq, *id, stored.reason)?;
    }
    match step.last() {
        Some((last, _)) if step.len() == RETELL_PER_COMMIT => {
            retell.next = last.saturating_add(1);
            tx.put(key::RETELL, &retell)?;
        }
        _ => tx.delete(key::RETELL)?,
    }
    Ok(())
}

/// Validate, stage, commit, and apply forgetting stored entries matching `(id, hash)` through a
/// narrow [`CommitWriter`], leaving `feed` untouched if the commit fails.
pub(super) async fn commit_forget(
    feed: &mut FeedState,
    protocols: &ProtocolSet,
    id: u64,
    hash: &[u8; 32],
    now_ms: impl FnOnce() -> u64,
    writer: &mut CommitWriter<'_>,
) -> Result<u64, AppError> {
    let plan = prepare_forget_targets(feed, id, hash)?;
    let reader = writer.reader();
    let kept = read_kept_duties(&reader, protocols, writer.duty_epoch()).await?;
    let plan = check_forget_duties(plan, &kept)?;
    let mut tx = writer.tx();
    stage_forget(&plan, &reader, now_ms, &mut tx).await?;
    writer.commit(tx).await?;
    Ok(apply_forget(&plan, feed))
}

/// Validate, stage, commit, and apply releasing an uncertain stored entry `(id, hash)` through a
/// narrow [`CommitWriter`], leaving `feed` untouched if the commit fails.
pub(super) async fn commit_release(
    feed: &mut FeedState,
    id: u64,
    hash: &[u8; 32],
    writer: &mut CommitWriter<'_>,
) -> Result<(), AppError> {
    let plan = plan_release(feed, id, hash)?;
    let reader = writer.reader();
    let mut tx = writer.tx();
    stage_release(&plan, &reader, &mut tx).await?;
    writer.commit(tx).await?;
    apply_release(plan, feed);
    Ok(())
}

/// Tell the protocol again of the entries stored for good a restore brought back, in steps
/// ([`Retell`]), committing each chunk through a narrow [`CommitWriter`].
pub(crate) async fn retell_restored(
    feed: &FeedState,
    protocols: &ProtocolSet,
    writer: &mut CommitWriter<'_>,
) -> Result<(), AppError> {
    loop {
        let reader = writer.reader();
        let Some(retell) = reader.get::<Retell>(key::RETELL).await? else {
            return Ok(());
        };
        let kept = read_kept_duties(&reader, protocols, writer.duty_epoch()).await?;
        let mut tx = writer.tx();
        let duty = DutyTarget::new(protocols, writer.next_duty(), writer.duty_epoch());
        stage_retell_step(feed, duty, retell, &kept, &mut tx)?;
        writer.commit(tx).await?;
    }
}

impl App {
    /// The entries stored locally, in local ID order, which is the order they were stored
    /// in.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn parked_entries(&mut self) -> Result<Vec<ParkedSummary>, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            Ok(list_summaries(&self.state.feed))
        })
        .await
    }

    /// Whether a message that names `sender` as its sender waits undecided, so a host can put
    /// off what that message might change. It is answered from the app's own state, asking
    /// no service, and turns `false` with the read ([`App::receive`]) that decides the last such
    /// message, or once the last is no longer stored.
    ///
    /// Three kinds of entry count (Dispatch spec 8.2):
    /// - one the feed's cursor stays before that isn't processed, whatever it waits for: its
    ///   sender's check, its protocol's turn, a store that fails, an answer to its effect. One
    ///   already processed ahead of the cursor doesn't count;
    /// - one stored locally because its sender couldn't be checked
    ///   ([`ParkReason::Unverifiable`]);
    /// - one stored locally, for whatever reason, that doesn't read as a message
    ///   ([`ParkedSummary::readable`] `false`), as after damage to the store. Stored for a
    ///   reason that is tried again ([`ParkReason::tried_again`]), its next retry drops it, or
    ///   fails with [`StoreError::Corrupt`] when its bytes don't decode. Stored for any other
    ///   reason, no read ends it: it counts until the host forgets it ([`App::forget_parked`]).
    ///
    /// Any other stored entry doesn't count: its sender was checked and it reads as a message,
    /// so the host judges by its reason, sender and kind whether it matters
    /// ([`App::parked_entries`], [`App::parked_entry`]).
    ///
    /// **The sender is the one the feed names,** which may not be verified yet. An entry that
    /// names an identity falsely makes this `true` for that identity until a read drops it,
    /// or until the bounds on stored entries do, and nothing more: use the answer only to put
    /// something off, never as word from that identity.
    ///
    /// **What `false` leaves open.** A message no read has reached yet isn't known here, as
    /// after a read that says [`super::ReceiveReport::more`], and one the app can't open is
    /// passed, not kept back ([`AppEvent::Unopenable`]).
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn has_undecided_from(&mut self, sender: &[u8; 32]) -> Result<bool, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            // `held/` keeps each entry the cursor stays before; `seen/` marks those of them
            // that are processed.
            Ok(self
                .state
                .feed
                .has_undecided_from(sender, |stored| opened(stored).is_some()))
        })
        .await
    }

    /// The entry stored locally at local ID `id`, `None` when there is none. A duty event
    /// can name an entry that isn't there: one a restore told again from a backup that
    /// didn't carry the entry, such as a plain backup, which carries only the entries that
    /// wait (Dispatch spec 12.4 "Notices owed to the protocol"). Then the entry's content is
    /// gone, and `None` resolves nothing the event says: the message wasn't processed.
    ///
    /// # Errors
    ///
    /// A store failure; [`StoreError::Corrupt`] for a stored plaintext that doesn't decode
    /// ([`ParkedSummary::readable`]).
    pub async fn parked_entry(&mut self, id: u64) -> Result<Option<ParkedMessage>, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            read_message(&self.state.feed, id)
        })
        .await
    }

    /// Forget the entry stored locally at local ID `id`, whose [`ParkedSummary::hash`] is
    /// `hash`: the host and its protocol are done with its message (Dispatch spec 8.2). Any
    /// stored entry may be forgotten, whatever it was stored for, tried again or not.
    /// Returns how many entries went: forgetting is being done with the message, so every
    /// entry stored for it goes in the same commit. Nothing brings a forgotten entry back:
    /// a host that might want the message later, for example once the cause of a refusal
    /// is fixed, doesn't forget it.
    ///
    /// **The entries stored for the message.** For a named entry whose sender's standing
    /// was checked and that reads as a message, those with the same sender identity and
    /// `msg_id`, as the app's processed pairs name a message. For one stored as
    /// [`ParkReason::Unverifiable`], only those with the same message hash: the identity
    /// signed it, but whether the signing app is current in its `identity.json` wasn't
    /// checked, so its `msg_id` alone doesn't say which message of that identity it is. For
    /// one that doesn't read as a message ([`ParkedSummary::readable`] `false`), only those
    /// whose stored bytes have the same hash.
    ///
    /// **The message stays processed,** so a re-send of it is a duplicate, not applied
    /// (Dispatch spec 8.2, 11), unless none of the entries that go had its sender's standing
    /// checked and read as a message. The processed pair is written if none is kept, from
    /// such an entry, and goes with the other processed pairs after their retention.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotNow`], with nothing written, while the effect a retry of an entry that
    /// would go built is kept unanswered (Dispatch spec 12.5 "Kept batches"): it may still
    /// apply, so the read that settles it decides, and the host tries again once one has.
    /// The entry is then processed, gone, or stored again for what its effect came to.
    ///
    /// [`Refusal::Usage`], with nothing written:
    /// - for an ID with no entry stored, or a `hash` that isn't the entry's;
    /// - while a duty event the host hasn't acknowledged ([`App::ack_events`]) names an
    ///   entry that would go ([`AppEvent::Parked`], [`AppEvent::EffectRefused`],
    ///   [`AppEvent::EffectUncertain`]): those carry no content, so a protocol that hasn't
    ///   acted on one yet would lose the message.
    ///
    /// A store failure. If the commit returns [`StoreError::Unknown`], the entries and
    /// their associated writes changed together or all stayed as they were. Check
    /// [`App::parked_entries`] for the original ID and hash before retrying.
    pub async fn forget_parked(&mut self, id: u64, hash: &[u8; 32]) -> Result<u64, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            let clock = Arc::clone(&self.env.clock);
            let (feed, protocols, mut writer) = self.feed_commit_writer();
            let count =
                commit_forget(feed, protocols, id, hash, || clock.now_ms(), &mut writer).await?;
            self.forget_unawaited();
            Ok(count)
        })
        .await
    }

    /// Release the entry stored locally at local ID `id`, whose [`ParkedSummary::hash`] is
    /// `hash`, after its effect was uncertain ([`ParkReason::Uncertain`]), to be tried once
    /// more: in one commit its processed pair goes and it is stored as
    /// [`ParkReason::Released`], which a later read tries again as a fresh receive,
    /// building its effect again, with [`super::ReceivedMessage::released`] set so the
    /// protocol may decline. The service refuses the effect again where an operation
    /// depends on what its first application changed, such as a record write's expected
    /// version or a claim's step; otherwise its operations, and its local writes, may apply
    /// twice (Dispatch spec 8.2).
    ///
    /// The host releases it only once it knows the effect wasn't applied, such as from the
    /// shared state. A re-send of the message arriving before the run is applied as new,
    /// and the released entry is then a duplicate, reported with
    /// [`AppEvent::ReleasedDuplicate`], a duty event.
    ///
    /// A release can repeat: a released run whose effect is kept unanswered past the window
    /// again is stored as [`ParkReason::Uncertain`] again, and may be released again. Each
    /// run is bounded by that window, not by a count of releases.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for an ID with no entry stored, a `hash` that isn't the entry's,
    /// or an entry stored for another reason; [`StoreError::Corrupt`] for a stored
    /// plaintext that doesn't read as a message, or a store failure. If the commit
    /// returns [`StoreError::Unknown`], read [`App::parked_entries`] before retrying:
    /// a committed release marks the entry [`ParkReason::Released`] and removes its
    /// processed pair in the same commit.
    pub async fn release_parked(&mut self, id: u64, hash: &[u8; 32]) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            let (feed, _, mut writer) = self.feed_commit_writer();
            commit_release(feed, id, hash, &mut writer).await
        })
        .await
    }
}

/// How many entries a restore brought back one commit tells the protocol of again.
const RETELL_PER_COMMIT: usize = 64;

/// `retell`: telling the protocol again of the entries stored for good that a restore
/// brought back (Dispatch spec 12.4), from local ID `next` up to `until`, the IDs the
/// restore installed. Each step keeps a [`AppEvent::Parked`] duty event for at most
/// [`RETELL_PER_COMMIT`] of them and moves `next` past them in the same commit, so a crash
/// between steps tells none twice and none not at all; the last step deletes it. An entry a
/// duty event already kept in the store names isn't told again, as after a restore in place
/// that carried it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Retell {
    next: u64,
    until: u64,
}

impl Retell {
    /// Start telling, in the restore's commit, if it brings back an entry stored for good.
    pub(crate) fn start(feed: &FeedState, tx: &mut Tx) -> Result<(), AppError> {
        if feed
            .parked()
            .values()
            .any(|stored| !stored.reason.tried_again())
        {
            let retell = Retell {
                next: 0,
                until: feed.next_stored_id(),
            };
            tx.put(key::RETELL, &retell)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::message::{Message, Sender};
    use serde_json::Map;

    use super::*;
    use crate::app::events::{Duty, EPOCH_LEN, EventId, KeptDuty};
    use crate::app::state::{DutyEpoch, KeptEntry, PendingEffect};
    use crate::store::{MemoryStore, StateStore, StoreHandle};
    use crate::testing::{ProtocolSpec, TestProtocol};

    const NS: &str = "client/detached-parked";

    fn signed_pt(
        kind: &str,
        msg_id: &str,
        sender_seed: u8,
        tag: Option<u64>,
    ) -> (MessagePlaintext, [u8; 32]) {
        let id = IdentityKey::from_secret([sender_seed; 32]);
        let app = AppKeys::from_secrets([sender_seed + 1; 32], [sender_seed + 2; 32]);
        let mut body = Map::new();
        if let Some(tag) = tag {
            body.insert("tag".into(), serde_json::json!(tag));
        }
        let message = Message {
            kind: kind.into(),
            msg_id: msg_id.into(),
            created_at_ms: 1_000,
            from: Sender {
                identity: id.public(),
                app_id: app.app_id_bytes(),
            },
            to: [8; 32],
            refs: Vec::new(),
            body,
        };
        (message.sign(&app).unwrap(), id.public())
    }

    fn parked(seq: u64, sender: [u8; 32], reason: ParkReason, plaintext: Vec<u8>) -> ParkedEntry {
        ParkedEntry {
            receipt: EntryReceipt {
                entry_id: [seq as u8; 16],
                invite_code_hash: None,
                service_key: [3; 32],
                read_at_ms: 2_000,
            },
            seq,
            generation: 2,
            sender,
            cert: SignedDoc::from_parts(b"{}", &[0; 64]),
            accepted_at_ms: 1_000,
            plaintext,
            reason,
            round: 1,
            released: false,
            keys_at: None,
        }
    }

    #[tokio::test]
    async fn test_forget_and_release_plans_and_staging_without_app() {
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());
        let msg_id = "00000000-0000-4000-8000-000000000010";
        let (pt1, sender) = signed_pt("tasks.note", msg_id, 40, None);
        let (pt2, _) = signed_pt("tasks.note", msg_id, 40, Some(2));

        let mut feed = FeedState::for_join();
        feed.insert_parked(1, parked(10, sender, ParkReason::Refused, pt1.encode()));
        feed.insert_parked(
            2,
            parked(11, sender, ParkReason::Unverifiable, pt2.encode()),
        );
        feed.insert_parked(3, parked(12, sender, ParkReason::Uncertain, pt1.encode()));

        // Wrong hash and missing ID refuse with Usage.
        assert!(matches!(
            plan_forget(&feed, &[], 99, &pt1.hash()),
            Err(AppError::Refused(Refusal::Usage(_)))
        ));
        assert!(matches!(
            plan_forget(&feed, &[], 1, &[0; 32]),
            Err(AppError::Refused(Refusal::Usage(_)))
        ));

        // Unacknowledged duty naming any copy blocks forget with Usage.
        let unacked = vec![AppEvent::Parked {
            id: Some(EventId::new([1; EPOCH_LEN], 1)),
            seq: 10,
            stored_id: 1,
            reason: ParkReason::Refused,
        }];
        assert!(matches!(
            plan_forget(&feed, &unacked, 1, &pt1.hash()),
            Err(AppError::Refused(Refusal::Usage(_)))
        ));

        // Pending effect naming a copy blocks forget with NotNow.
        feed.set_pending_effect(PendingEffect {
            body: Vec::new(),
            seq: 10,
            sender,
            msg_id: msg_id.into(),
            hash: pt1.hash(),
            accepted_at_ms: 1_000,
            kind: "tasks.note".into(),
            local: Vec::new(),
            cursor_to: None,
            past_held: false,
            generation: 2,
            stored: Some(1),
            deadlines: Vec::new(),
            kept_ms: 1_000,
            forget: Vec::new(),
            entry: KeptEntry {
                receipt: EntryReceipt {
                    entry_id: [1; 16],
                    invite_code_hash: None,
                    service_key: [3; 32],
                    read_at_ms: 2_000,
                },
                cert: SignedDoc::from_parts(b"{}", &[0; 64]),
                plaintext: pt1.encode(),
            },
        });
        assert!(matches!(
            plan_forget(&feed, &[], 1, &pt1.hash()),
            Err(AppError::Refused(Refusal::NotNow(_)))
        ));
        feed.clear_pending_effect();

        // Unverifiable forget matches ONLY identical hash (not entry 1 or 3 which have pt1).
        let unv_plan = plan_forget(&feed, &[], 2, &pt2.hash()).unwrap();
        assert_eq!(unv_plan.going, vec![2]);
        assert!(unv_plan.processed.is_none());

        // Checked forget matches all copies sharing (sender, msg_id) and writes processed pair.
        let plan = plan_forget(&feed, &[], 1, &pt1.hash()).unwrap();
        assert_eq!(plan.going, vec![1, 2, 3]);
        {
            let mut tx = Tx::new(NS);
            stage_forget(&plan, &reader, || 5_000, &mut tx)
                .await
                .unwrap();
            tx.commit(&handle).await.unwrap();
        }
        assert!(
            reader
                .exists(&key::processed(&sender, msg_id))
                .await
                .unwrap()
        );
        assert_eq!(apply_forget(&plan, &mut feed), 3);
        assert!(feed.parked().is_empty());

        // Release requires Uncertain, removes processed pair, and rewrites as Released.
        feed.insert_parked(5, parked(20, sender, ParkReason::Refused, pt1.encode()));
        assert!(matches!(
            plan_release(&feed, 5, &pt1.hash()),
            Err(AppError::Refused(Refusal::Usage(_)))
        ));
        feed.insert_parked(6, parked(21, sender, ParkReason::Uncertain, pt1.encode()));
        let rel = plan_release(&feed, 6, &pt1.hash()).unwrap();
        {
            let mut tx = Tx::new(NS);
            stage_release(&rel, &reader, &mut tx).await.unwrap();
            tx.commit(&handle).await.unwrap();
        }
        apply_release(rel, &mut feed);
        assert!(
            !reader
                .exists(&key::processed(&sender, msg_id))
                .await
                .unwrap()
        );
        assert_eq!(
            feed.parked().get(&6).map(|p| (p.reason, p.released)),
            Some((ParkReason::Released, true))
        );

        // Retell skips already-named entries and deletes RETELL when done.
        let proto = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "tasks".into(),
            accepts: vec!["tasks.note".into()],
            ..ProtocolSpec::default()
        }));
        let protocols = ProtocolSet::from(proto);
        let duty = DutyTarget::new(
            &protocols,
            1,
            DutyEpoch {
                epoch: [2; EPOCH_LEN],
            },
        );
        let mut retell_tx = Tx::new(NS);
        retell_tx
            .put(key::RETELL, &Retell { next: 0, until: 10 })
            .unwrap();
        stage_retell_step(
            &feed,
            duty,
            Retell { next: 0, until: 10 },
            &[],
            &mut retell_tx,
        )
        .unwrap();
        retell_tx.commit(&handle).await.unwrap();
        assert!(!reader.exists(key::RETELL).await.unwrap());
        let saved: KeptDuty = reader.get(&key::duty(1)).await.unwrap().unwrap();
        assert!(matches!(
            saved.duty,
            Duty::Parked {
                stored_id: 5,
                reason: ParkReason::Refused,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn test_commit_forget_release_and_retell_preserve_state_on_failed_save_without_app() {
        use crate::app::duty_delivery::EventDelivery;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::store::{Fault, FaultStore};

        let ns = "client/parked-commit-writer";
        let backing = Arc::new(MemoryStore::new());
        let seed_handle = StoreHandle::inline(Arc::clone(&backing) as Arc<dyn StateStore>);
        let proto = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "tasks".into(),
            accepts: vec!["tasks.note".into()],
            ..ProtocolSpec::default()
        }));
        let protocols = ProtocolSet::from(proto);
        let msg_forget = "00000000-0000-4000-8000-000000000021";
        let msg_release = "00000000-0000-4000-8000-000000000022";
        let msg_retell = "00000000-0000-4000-8000-000000000023";
        let (pt_f, sender) = signed_pt("tasks.note", msg_forget, 50, None);
        let (pt_r, _) = signed_pt("tasks.note", msg_release, 50, None);
        let (pt_t, _) = signed_pt("tasks.note", msg_retell, 50, None);

        let entry_f = parked(10, sender, ParkReason::Refused, pt_f.encode());
        let entry_r = parked(11, sender, ParkReason::Uncertain, pt_r.encode());
        let entry_t = parked(12, sender, ParkReason::Refused, pt_t.encode());
        let mut seed_tx = Tx::new(ns);
        seed_tx.put(&key::parked(1), &entry_f).unwrap();
        seed_tx.put(&key::parked(2), &entry_r).unwrap();
        seed_tx.put(&key::parked(3), &entry_t).unwrap();
        processed_writes(
            &mut seed_tx,
            &sender,
            msg_release,
            "tasks.note",
            pt_r.hash(),
            1_000,
        )
        .unwrap();
        seed_tx
            .put(key::RETELL, &Retell { next: 3, until: 4 })
            .unwrap();
        seed_tx.commit(&seed_handle).await.unwrap();

        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::None,
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut feed = FeedState::load(&session.reader()).await.unwrap();
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [4; EPOCH_LEN],
        };

        // 1. `commit_forget` leaves `feed` and store intact on commit error, converges on retry.
        fault.fail_put_once(b"");
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_forget(
                &mut feed,
                &protocols,
                1,
                &pt_f.hash(),
                || 5_000,
                &mut writer,
            )
            .await
            .unwrap_err()
        };
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert!(session.needs_reload());
        assert!(feed.parked().contains_key(&1));
        assert!(session.reader().exists(&key::parked(1)).await.unwrap());
        assert!(
            !session
                .reader()
                .exists(&key::processed(&sender, msg_forget))
                .await
                .unwrap()
        );

        session.clear_reloaded();
        let forgotten = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_forget(
                &mut feed,
                &protocols,
                1,
                &pt_f.hash(),
                || 5_000,
                &mut writer,
            )
            .await
            .unwrap()
        };
        assert_eq!(forgotten, 1);
        assert!(!feed.parked().contains_key(&1));
        assert!(!session.reader().exists(&key::parked(1)).await.unwrap());
        assert!(
            session
                .reader()
                .exists(&key::processed(&sender, msg_forget))
                .await
                .unwrap()
        );

        // 2. `commit_release` leaves entry Uncertain and processed pair intact on commit error.
        fault.fail_put_once(b"");
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_release(&mut feed, 2, &pt_r.hash(), &mut writer)
                .await
                .unwrap_err()
        };
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert_eq!(
            feed.parked().get(&2).map(|p| p.reason),
            Some(ParkReason::Uncertain)
        );
        assert!(
            session
                .reader()
                .exists(&key::processed(&sender, msg_release))
                .await
                .unwrap()
        );

        session.clear_reloaded();
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_release(&mut feed, 2, &pt_r.hash(), &mut writer)
                .await
                .unwrap();
        }
        assert_eq!(
            feed.parked().get(&2).map(|p| (p.reason, p.released)),
            Some((ParkReason::Released, true))
        );
        assert!(
            !session
                .reader()
                .exists(&key::processed(&sender, msg_release))
                .await
                .unwrap()
        );

        // 3. `retell_restored` keeps RETELL and emits zero duties on commit error, converges on retry.
        fault.fail_put_once(b"");
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            retell_restored(&feed, &protocols, &mut writer)
                .await
                .unwrap_err()
        };
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert!(session.reader().exists(key::RETELL).await.unwrap());
        assert_eq!(next_duty, 1);
        assert!(events.pending().is_empty());

        session.clear_reloaded();
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            retell_restored(&feed, &protocols, &mut writer)
                .await
                .unwrap();
        }
        assert!(!session.reader().exists(key::RETELL).await.unwrap());
        assert_eq!(next_duty, 2);
        assert!(matches!(
            events.pending(),
            [AppEvent::Parked {
                stored_id: 3,
                reason: ParkReason::Refused,
                ..
            }]
        ));
    }

    #[tokio::test]
    async fn test_commit_forget_validates_id_hash_and_pending_effect_before_duty_scan() {
        use crate::app::duty_delivery::EventDelivery;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::store::{Fault, FaultStore};

        let ns = "client/parked-precedence";
        let backing = Arc::new(MemoryStore::new());
        let seed_handle = StoreHandle::inline(Arc::clone(&backing) as Arc<dyn StateStore>);
        let proto = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "tasks".into(),
            accepts: vec!["tasks.note".into()],
            ..ProtocolSpec::default()
        }));
        let protocols = ProtocolSet::from(proto);
        let msg_id = "00000000-0000-4000-8000-000000000031";
        let (pt, sender) = signed_pt("tasks.note", msg_id, 50, None);
        let entry = parked(10, sender, ParkReason::Refused, pt.encode());
        let mut seed_tx = Tx::new(ns);
        seed_tx.put(&key::parked(1), &entry).unwrap();
        seed_tx.commit(&seed_handle).await.unwrap();

        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::None,
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut feed = FeedState::load(&session.reader()).await.unwrap();
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [5; EPOCH_LEN],
        };

        let scans_before = fault.scans();
        fault.fail_scan(key::DUTY_PREFIX.as_bytes(), 0);

        // 1. Missing ID refuses with Usage without scanning `duty/`.
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_forget(&mut feed, &protocols, 99, &pt.hash(), || 5_000, &mut writer)
                .await
                .unwrap_err()
        };
        assert!(matches!(err, AppError::Refused(Refusal::Usage(_))));
        assert_eq!(fault.scans(), scans_before);

        // 2. Wrong hash refuses with Usage without scanning `duty/`.
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_forget(&mut feed, &protocols, 1, &[0xFF; 32], || 5_000, &mut writer)
                .await
                .unwrap_err()
        };
        assert!(matches!(err, AppError::Refused(Refusal::Usage(_))));
        assert_eq!(fault.scans(), scans_before);

        // 3. Pending effect naming the entry refuses with NotNow without scanning `duty/`.
        feed.set_pending_effect(PendingEffect {
            body: Vec::new(),
            seq: 10,
            sender,
            msg_id: msg_id.into(),
            hash: pt.hash(),
            accepted_at_ms: 1_000,
            kind: "tasks.note".into(),
            local: Vec::new(),
            cursor_to: None,
            past_held: false,
            generation: 2,
            stored: Some(1),
            deadlines: Vec::new(),
            kept_ms: 1_000,
            forget: Vec::new(),
            entry: KeptEntry {
                receipt: EntryReceipt {
                    entry_id: [1; 16],
                    invite_code_hash: None,
                    service_key: [3; 32],
                    read_at_ms: 2_000,
                },
                cert: SignedDoc::from_parts(b"{}", &[0; 64]),
                plaintext: pt.encode(),
            },
        });
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_forget(&mut feed, &protocols, 1, &pt.hash(), || 5_000, &mut writer)
                .await
                .unwrap_err()
        };
        assert!(matches!(err, AppError::Refused(Refusal::NotNow(_))));
        assert_eq!(fault.scans(), scans_before);

        // 4. Once in-memory checks pass, the `duty/` scan executes and hits the armed fault;
        // retrying succeeds cleanly.
        feed.clear_pending_effect();
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_forget(&mut feed, &protocols, 1, &pt.hash(), || 5_000, &mut writer)
                .await
                .unwrap_err()
        };
        assert_eq!(err, AppError::Store(StoreError::Unavailable));
        assert_eq!(fault.scans(), scans_before + 1);

        let forgotten = {
            let mut writer = session.test_writer(
                FeedEpoch::new(2, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            commit_forget(&mut feed, &protocols, 1, &pt.hash(), || 5_000, &mut writer)
                .await
                .unwrap()
        };
        assert_eq!(forgotten, 1);
        assert!(!feed.parked().contains_key(&1));
    }
}
