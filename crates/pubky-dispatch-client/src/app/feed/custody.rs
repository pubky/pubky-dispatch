//! Scoped feed custody, outcome resolution, effect error classification, entry opening,
//! and processed-pair retirement peeled out of `impl App` (Dispatch spec 8.2, 11, 12.5).
//!
//! [`FeedCustody`] borrows only feed state, event delivery, [`DutyTarget`], [`Clock`], and
//! narrow config scalars -- never `App`, `AppState`, network clients, outbox, holds, keys,
//! certificates, cursor, chain, provider, or histories.

use std::collections::HashMap;

use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::message::MessagePlaintext;
use pubky_dispatch_core::ops::MAX_BATCH_ENTRIES;
use pubky_dispatch_core::receive::Received;

use super::super::chain::ChainView;
use super::super::claims::ObligationDeadline;
use super::super::context::{ClaimFetch, ContextWrites};
use super::super::duty_delivery::EventDelivery;
use super::super::error::{AppError, RefusalPlace, refused_at, refused_for_good};
use super::super::events::{AppEvent, Duty, KeptRefusal, ParkReason};
use super::super::parked::stored_msg_id;
use super::super::protocol::{
    DeferCustody, Effect, LocalWrite, MAX_STEP_LOCAL_BYTES, Need, Outcome, RETRY_EVENT_READS,
    StoreFailure, local_writes_bytes,
};
use super::super::protocols::{ProtocolSet, kind_of_plaintext};
use super::super::records::Collection;
use super::super::state::{
    Cursor, DutyEpoch, ParkedEntry, PendingEffect, Processed, Reader, RetryEntry, Tx, key,
};
use super::state::FeedState;
use super::{
    CACHED_RECORD_BYTES, Entry, KEPT_MARK_BYTES, Read, Sent, Step, local_size, processed_writes,
};
use crate::client::Batch;
use crate::clock::Clock;
use crate::error::{ClientError, TransportError};
use crate::store::MAX_VALUE_BYTES;

/// Narrow duty-staging target carrying only the protocol registry and duty counter/epoch.
///
/// Only feed/custody duties (never outbox message-give-up duties) can be staged through this
/// type, keeping outbox hold teardown strictly inside outbox ownership.
#[derive(Clone, Copy)]
pub(crate) struct DutyTarget<'a> {
    pub(crate) protocols: &'a ProtocolSet,
    pub(crate) next_duty: u64,
    pub(crate) duty_epoch: DutyEpoch,
}

impl<'a> DutyTarget<'a> {
    /// Construct a narrow duty-staging target from borrowed protocol registry and duty metadata.
    pub(crate) fn new(protocols: &'a ProtocolSet, next_duty: u64, duty_epoch: DutyEpoch) -> Self {
        Self {
            protocols,
            next_duty,
            duty_epoch,
        }
    }

    /// Resolve recipient protocols for a message kind: the kind's registered owner, or every
    /// registered protocol when no protocol owns the kind.
    pub(crate) fn owners_of_kind(&self, kind: &str) -> Vec<String> {
        match self.protocols.of_kind(kind) {
            Some(owner) => vec![owner.name.clone()],
            None => self.protocols.names(),
        }
    }

    /// Resolve recipient protocols for a duty naming `stored_id` in `feed.parked()`.
    pub(crate) fn owners_of_stored(&self, feed: &FeedState, stored_id: u64) -> Vec<String> {
        let kind = feed
            .parked()
            .get(&stored_id)
            .and_then(|stored| kind_of_plaintext(&stored.plaintext));
        match kind.as_deref() {
            Some(kind) => self.owners_of_kind(kind),
            None => self.protocols.names(),
        }
    }

    /// Stage `duty` for recipient protocols `to` in `tx`.
    pub(super) fn stage(&self, tx: &mut Tx, to: Vec<String>, duty: Duty) -> Result<(), AppError> {
        tx.stage_duty(self.next_duty, self.duty_epoch, to, duty)
    }

    /// Stage a [`Duty::Parked`] duty for a permanently stored entry.
    pub(crate) fn stage_parked(
        &self,
        feed: &FeedState,
        tx: &mut Tx,
        seq: u64,
        stored_id: u64,
        reason: ParkReason,
    ) -> Result<(), AppError> {
        let to = self.owners_of_stored(feed, stored_id);
        self.stage(
            tx,
            to,
            Duty::Parked {
                seq,
                stored_id,
                reason,
            },
        )
    }

    /// Stage a [`Duty::ReleasedDuplicate`] duty for a released stored copy that ended as a
    /// duplicate.
    fn stage_released_duplicate(
        &self,
        feed: &FeedState,
        tx: &mut Tx,
        (seq, stored_id): (u64, u64),
        sender: [u8; 32],
        msg_id: &str,
        conflicting: bool,
    ) -> Result<(), AppError> {
        let to = self.owners_of_stored(feed, stored_id);
        self.stage(
            tx,
            to,
            Duty::ReleasedDuplicate {
                seq,
                stored_id,
                sender,
                msg_id: msg_id.to_owned(),
                conflicting,
            },
        )
    }

    /// Stage a protocol callback's local writes under `owner`'s prefix, or stage a
    /// [`Duty::LocalWritesRefused`] notice if the writes exceed [`MAX_STEP_LOCAL_BYTES`].
    pub(super) fn stage_protocol_writes_or_refuse(
        &self,
        owner: String,
        writes: Vec<LocalWrite>,
        call: KeptRefusal,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if local_writes_bytes(&writes) > MAX_STEP_LOCAL_BYTES {
            self.stage(tx, vec![owner], Duty::LocalWritesRefused { call })
        } else {
            tx.local(&super::super::protocols::qualify(&owner, writes))
        }
    }
}

/// Per-step context passed into [`FeedCustody::resolve_outcome`].
#[derive(Clone, Copy)]
pub(super) struct OutcomeStep<'a> {
    pub(super) owner_name: &'a str,
    pub(super) parked: bool,
    pub(super) has_foreign_op: bool,
    pub(super) current_data_epoch: u64,
    pub(super) retirement_bytes: u64,
}

/// Validated remote effect ready for room check, signing, and submission.
pub(super) struct EffectToSend {
    pub(super) effect: Effect,
    pub(super) records: Vec<([u8; 32], Collection)>,
    pub(super) claims: Vec<[u8; 32]>,
    pub(super) deadlines: Vec<([u8; 32], ObligationDeadline)>,
    pub(super) forget: Vec<String>,
    pub(super) outcome_bytes: u64,
}

/// Next action returned by [`FeedCustody::resolve_outcome`] for `App::apply`.
pub(super) enum ApplyAction {
    /// Entry step finished completely without further async I/O.
    Done(Step),
    /// Check room for `retirement_bytes`, then drop as processed (check 10).
    DropMessage { reason: String },
    /// Commit read and fetch the requested claims.
    NeedClaims(Vec<Need>),
    /// Admit into bounded waiting pool as `AwaitingAdmission` with qualified local writes.
    AwaitAdmission { local: Vec<LocalWrite> },
    /// Optionally fetch key parts and admit into bounded waiting pool as `AwaitingKey`.
    AwaitKey { data_epoch: u64 },
    /// Effect exceeded local or value size caps: check park room and park as `EffectTooLarge`.
    TooLarge,
    /// Check room for `outcome_bytes`, then stage ops-free effect (and wake outbox if `!consume`).
    CommitLocal {
        local: Vec<LocalWrite>,
        forget: Vec<String>,
        consume: bool,
        outcome_bytes: u64,
    },
    /// Check room for `outcome_bytes`, then sign and submit the remote effect batch.
    SendEffect(Box<EffectToSend>),
}

/// Next action returned by [`FeedCustody::resolve_sent`] after an effect batch submission.
pub(super) enum SentFollowUp {
    /// Submission outcome finished without further async I/O.
    Done(Step),
    /// Re-read written records/claims and retry effect construction after `409 conflict`.
    RetryConflict {
        next_tries: usize,
        current: serde_json::Value,
    },
    /// Fetch key bundle parts after `409 stale_epoch` and hold.
    FetchKeysAndHold,
    /// Batch exceeded store size before send: check park room and park as `EffectTooLarge`.
    TooLarge,
}

/// Narrow disjoint-borrow owner for all feed custody, retry, deferral, outcome resolution,
/// and processed-pair retirement operations.
///
/// Compile-time isolated from `App`, `AppState`, network clients, outbox, holds, keys,
/// certificates, cursor, chain, provider, and histories.
pub(super) struct FeedCustody<'a> {
    pub(super) feed: &'a mut FeedState,
    pub(super) events: &'a mut EventDelivery,
    pub(super) duty: DutyTarget<'a>,
    pub(super) clock: &'a dyn Clock,
    pub(super) ns: &'a str,
    pub(super) keys_held: u64,
    pub(super) park_after_ms: u64,
}

impl FeedCustody<'_> {
    /// Store `entry` locally for `reason` under its local ID (allocating a new ID for a feed
    /// entry), migrating or dropping retry counts and staging its event or durable duty in `tx`
    /// (Dispatch spec 8.2). Returns the local ID.
    pub(super) fn park(
        &mut self,
        entry: &Entry,
        plaintext: &MessagePlaintext,
        reason: ParkReason,
        tx: &mut Tx,
    ) -> Result<u64, AppError> {
        if reason.bounded() {
            return Err(super::super::corrupt());
        }
        let id = match entry.stored {
            Some(id) => id,
            None => self.feed.allocate_stored_id(tx)?,
        };
        let parked = ParkedEntry {
            receipt: entry.receipt,
            seq: entry.seq,
            generation: entry.generation,
            sender: entry.sender,
            cert: entry.cert.clone(),
            accepted_at_ms: entry.accepted_at_ms,
            plaintext: plaintext.encode(),
            reason,
            round: self.feed.parked_round().number,
            // Stored again, a released entry stays released, whatever it waits for now.
            released: entry
                .stored
                .is_some_and(|stored| self.feed.is_released(stored)),
            // The step of an entry that waits for a key ran with the keys held now.
            keys_at: reason.awaited_epoch().map(|_| self.keys_held),
        };
        tx.put(&key::parked(id), &parked)?;
        tx.arm_reload();
        self.feed.insert_parked(id, parked);
        if reason.tried_again() {
            if reason.awaited_epoch().is_some() {
                self.feed.stage_drop_retries(
                    entry.stored.is_none().then_some(entry.seq),
                    id,
                    tx,
                )?;
            } else if entry.stored.is_none() {
                self.feed.stage_migrate_retry_to_stored(entry.seq, id, tx)?;
            }
            tx.report(AppEvent::Parked {
                id: None,
                seq: entry.seq,
                stored_id: id,
                reason,
            });
        } else {
            self.feed
                .stage_drop_retries(entry.stored.is_none().then_some(entry.seq), id, tx)?;
            self.duty
                .stage_parked(self.feed, tx, entry.seq, id, reason)?;
        }
        Ok(id)
    }

    /// Park an entry for a permanent effect refusal or bound failure and stage the matching
    /// [`Duty::EffectRefused`] notice in the same transaction.
    pub(super) fn park_and_refuse(
        &mut self,
        entry: &Entry,
        received: &Received,
        reason: ParkReason,
        code: Option<String>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let stored_id = self.park(entry, &received.plaintext, reason, tx)?;
        let to = self.duty.owners_of_kind(&received.message.kind);
        self.duty.stage(
            tx,
            to,
            Duty::EffectRefused {
                seq: entry.seq,
                stored_id,
                sender: entry.sender,
                msg_id: received.message.msg_id.clone(),
                kind: received.message.kind.clone(),
                code,
            },
        )
    }

    /// Record a processed message that was dropped at `check`, retiring stored copies and
    /// emitting [`AppEvent::MessageDropped`].
    pub(super) fn drop_processed(
        &mut self,
        entry: &Entry,
        received: &Received,
        check: u8,
        reason: String,
        read: &mut Read,
    ) -> Result<Step, AppError> {
        self.note_processed(entry, received, &[], read)?;
        self.events.push(AppEvent::MessageDropped {
            seq: entry.seq,
            check,
            reason,
        });
        Ok(Step::Pass)
    }

    /// Stage disposal of an entry whose message was processed before (check 9), staging a
    /// [`Duty::ReleasedDuplicate`] duty if it was a host-released stored entry.
    pub(super) fn duplicate(
        &mut self,
        entry: &Entry,
        msg_id: &str,
        conflicting: bool,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        if let Some(id) = entry.stored
            && self.feed.is_released(id)
        {
            self.duty.stage_released_duplicate(
                self.feed,
                tx,
                (entry.seq, id),
                entry.sender,
                msg_id,
                conflicting,
            )?;
        }
        self.feed.stage_unpark(entry.stored, tx)?;
        self.events.push(AppEvent::Duplicate {
            seq: entry.seq,
            conflicting,
        });
        Ok(())
    }

    /// Stage the outcome of a receive step that returned [`Outcome::Retry`] (Dispatch spec 8.2).
    /// Samples `self.clock` lazily only when the decision depends on time.
    pub(super) fn retry_later(
        &mut self,
        entry: &Entry,
        plaintext: &MessagePlaintext,
        parked: bool,
        failure: StoreFailure,
        tx: &mut Tx,
    ) -> Result<Step, AppError> {
        if failure.is_of_entry() && !parked {
            self.park(entry, plaintext, ParkReason::StoreRejected, tx)?;
            return Ok(Step::Pass);
        }
        let now_ms = self.clock.now_ms();
        let previous = match entry.stored {
            Some(id) => self.feed.stored_retries().get(&id).copied(),
            None => self.feed.retries().get(&entry.seq).copied(),
        };
        let base = previous.unwrap_or(RetryEntry {
            reads: 0,
            since_ms: now_ms,
        });
        let next_retry = RetryEntry {
            reads: base.reads.saturating_add(1),
            since_ms: base.since_ms,
        };
        self.feed
            .stage_record_retry(entry.stored, entry.seq, next_retry, tx)?;
        if next_retry.reads >= RETRY_EVENT_READS || parked {
            self.events.push(AppEvent::StoreFailing {
                seq: entry.seq,
                stored_id: entry.stored,
                reads: next_retry.reads,
                since_ms: next_retry.since_ms,
                failure,
            });
        }
        if !parked && now_ms.saturating_sub(next_retry.since_ms) >= self.park_after_ms {
            self.park(entry, plaintext, ParkReason::StoreUnavailable, tx)?;
            Ok(Step::Pass)
        } else {
            Ok(Step::Hold)
        }
    }

    /// Hold an input for its protocol, or store it locally where later reads can retry it.
    /// Samples `self.clock` lazily only for feed entries using [`DeferCustody::AfterBoundedWait`].
    pub(super) fn defer(
        &mut self,
        entry: &Entry,
        plaintext: &MessagePlaintext,
        custody: DeferCustody,
        tx: &mut Tx,
    ) -> Result<Step, AppError> {
        if let Some(id) = entry.stored {
            self.feed.stage_drop_retries(None, id, tx)?;
            let needs_repark = self
                .feed
                .parked()
                .get(&id)
                .is_some_and(|stored| stored.reason != ParkReason::ProtocolDeferred);
            if needs_repark {
                self.park(entry, plaintext, ParkReason::ProtocolDeferred, tx)?;
            }
            return Ok(Step::Hold);
        }
        self.feed.stage_clear_retry(entry.seq, tx)?;
        let elapsed = match custody {
            DeferCustody::Immediate => true,
            DeferCustody::AfterBoundedWait => {
                self.feed
                    .feed_wait_elapsed(entry.seq, self.clock.now_ms(), self.park_after_ms)
            }
        };
        if !elapsed {
            return Ok(Step::Hold);
        }
        self.park(entry, plaintext, ParkReason::ProtocolDeferred, tx)?;
        Ok(Step::Pass)
    }

    /// Resolve one `protocol.receive()` [`Outcome`] and its [`ContextWrites`] into either an
    /// immediate custody/event transition or a narrow [`ApplyAction`] for `App::apply`.
    pub(super) fn resolve_outcome(
        &mut self,
        entry: &Entry,
        received: &Received,
        outcome: Outcome,
        writes: ContextWrites,
        step: OutcomeStep<'_>,
        tx: &mut Tx,
    ) -> Result<ApplyAction, AppError> {
        let consume = matches!(outcome, Outcome::Consume);
        let mut effect = match outcome {
            Outcome::Drop { reason } => return Ok(ApplyAction::DropMessage { reason }),
            Outcome::Need(needs) => return Ok(ApplyAction::NeedClaims(needs)),
            Outcome::Retry(failure) => {
                let s = self.retry_later(entry, &received.plaintext, step.parked, failure, tx)?;
                return Ok(ApplyAction::Done(s));
            }
            Outcome::Defer { reason, custody } => {
                let s = self.defer(entry, &received.plaintext, custody, tx)?;
                self.events.push(AppEvent::ProtocolDeferred {
                    seq: entry.seq,
                    stored_id: entry.stored,
                    protocol: step.owner_name.to_owned(),
                    reason,
                });
                return Ok(ApplyAction::Done(s));
            }
            // Passed, not processed: no processed pair, so a re-send is delivered again.
            Outcome::Pass => return Ok(ApplyAction::Done(Step::Pass)),
            Outcome::AwaitAdmission => {
                return Ok(ApplyAction::AwaitAdmission { local: Vec::new() });
            }
            Outcome::AwaitAdmissionWithCustody(custody) => {
                let local =
                    super::super::protocols::qualify(step.owner_name, custody.into_writes());
                return Ok(ApplyAction::AwaitAdmission { local });
            }
            Outcome::AwaitKey { data_epoch } => {
                return Ok(ApplyAction::AwaitKey { data_epoch });
            }
            Outcome::Consume => Effect::default(),
            Outcome::Apply(effect) => effect,
        };
        if !consume && writes.not_now.is_some() {
            return Ok(ApplyAction::AwaitKey {
                data_epoch: step.current_data_epoch,
            });
        }
        let ContextWrites {
            ops,
            local,
            records,
            claims,
            deadlines,
            not_now: _,
            over_local_bound,
            forget,
        } = writes;
        let forget: Vec<String> = forget.into_iter().collect();
        if !consume {
            effect.ops = ops.into_iter().chain(effect.ops).collect();
        }
        effect.local = local.into_iter().chain(effect.local).collect();
        if over_local_bound
            || local_writes_bytes(&effect.local)
                .saturating_add(super::super::forget::forget_bytes(&forget))
                > MAX_STEP_LOCAL_BYTES
        {
            return Ok(ApplyAction::TooLarge);
        }
        effect.local = super::super::protocols::qualify(step.owner_name, effect.local);
        if step.has_foreign_op
            || super::super::batch::refuse_lifecycle_ops(effect.ops.iter().map(|(_, kind)| kind))
                .is_err()
        {
            self.park_and_refuse(entry, received, ParkReason::LifecycleOperation, None, tx)?;
            return Ok(ApplyAction::Done(Step::Pass));
        }
        if effect.ops.len() >= MAX_BATCH_ENTRIES {
            self.park_and_refuse(entry, received, ParkReason::TooManyOperations, None, tx)?;
            return Ok(ApplyAction::Done(Step::Pass));
        }
        let value_over_cap = effect.local.iter().any(|write| {
            matches!(write, LocalWrite::Put { value, .. }
                if u64::try_from(value.len()).unwrap_or(u64::MAX) > MAX_VALUE_BYTES)
        });
        if value_over_cap {
            return Ok(ApplyAction::TooLarge);
        }
        let outcome_bytes = local_size(self.ns, &effect.local)
            .saturating_add(super::super::forget::forget_bytes(&forget) as u64)
            .saturating_add(if consume { 0 } else { step.retirement_bytes })
            .saturating_add(
                (effect.ops.len() as u64).saturating_mul(CACHED_RECORD_BYTES + KEPT_MARK_BYTES),
            );
        if effect.ops.is_empty() {
            return Ok(ApplyAction::CommitLocal {
                local: effect.local,
                forget,
                consume,
                outcome_bytes,
            });
        }
        Ok(ApplyAction::SendEffect(Box::new(EffectToSend {
            effect,
            records,
            claims,
            deadlines,
            forget,
            outcome_bytes,
        })))
    }

    /// Resolve a [`Sent`] effect submission outcome into immediate custody/pair updates or
    /// a [`SentFollowUp`] for `App::apply`.
    pub(super) fn resolve_sent(
        &mut self,
        entry: &Entry,
        received: &Received,
        sent: Sent,
        tries_so_far: usize,
        max_tries: usize,
        read: &mut Read,
    ) -> Result<SentFollowUp, AppError> {
        match sent {
            Sent::Applied => {
                read.pairs.insert(
                    (entry.sender, received.message.msg_id.clone()),
                    received.hash(),
                );
                Ok(SentFollowUp::Done(Step::Pass))
            }
            Sent::Conflict(current) => {
                let next_tries = tries_so_far.saturating_add(1);
                if next_tries >= max_tries {
                    Ok(SentFollowUp::Done(Step::Hold))
                } else {
                    Ok(SentFollowUp::RetryConflict {
                        next_tries,
                        current,
                    })
                }
            }
            Sent::StaleEpoch => Ok(SentFollowUp::FetchKeysAndHold),
            Sent::Quota => {
                self.park(entry, &received.plaintext, ParkReason::Quota, &mut read.tx)?;
                Ok(SentFollowUp::Done(Step::Pass))
            }
            Sent::TooLarge => Ok(SentFollowUp::TooLarge),
            Sent::Refused(code) => {
                self.park_and_refuse(
                    entry,
                    received,
                    ParkReason::Refused,
                    Some(code),
                    &mut read.tx,
                )?;
                Ok(SentFollowUp::Done(Step::Pass))
            }
            // A first send isn't a resend; the entry was stored if it ever is.
            Sent::Uncertain => Ok(SentFollowUp::Done(Step::Pass)),
        }
    }

    /// Stage an ops-free effect into `read`: either consume with only local writes and unpark,
    /// or record processed pair, local writes, copy retirement, forgets, and `MessageReceived`.
    pub(super) fn local_effect(
        &mut self,
        entry: &Entry,
        received: &Received,
        local: &[LocalWrite],
        forget: &[String],
        consume: bool,
        read: &mut Read,
    ) -> Result<(), AppError> {
        if consume {
            read.tx.local(local)?;
            self.feed.stage_unpark(entry.stored, &mut read.tx)?;
        } else {
            let event = AppEvent::MessageReceived {
                receipt: entry.receipt,
                seq: entry.seq,
                kind: received.message.kind.clone(),
                msg_id: received.message.msg_id.clone(),
                sender: entry.sender,
            };
            self.note_processed(entry, received, local, read)?;
            read.tx.report(event);
        }
        for key in forget {
            read.tx.delete(key)?;
        }
        Ok(())
    }

    /// Successful processing retires all non-uncertain stored copies of `(sender, msg_id)`
    /// atomically (Dispatch spec 11). An independently uncertain effect still needs the host's
    /// decision.
    pub(super) fn retire_processed(
        &mut self,
        sender: &[u8; 32],
        msg_id: &str,
        hash: [u8; 32],
        current: Option<u64>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let copies: Vec<_> = self
            .feed
            .parked()
            .iter()
            .filter_map(|(id, stored)| {
                if &stored.sender != sender || stored.reason == ParkReason::Uncertain {
                    return None;
                }
                let plaintext = MessagePlaintext::decode(&stored.plaintext).ok()?;
                (stored_msg_id(stored).as_deref() == Some(msg_id)).then_some((
                    *id,
                    stored.seq,
                    stored.released,
                    plaintext.hash() != hash,
                ))
            })
            .collect();
        for (id, seq, released, conflicting) in copies {
            if Some(id) != current {
                if released {
                    self.duty.stage_released_duplicate(
                        self.feed,
                        tx,
                        (seq, id),
                        *sender,
                        msg_id,
                        conflicting,
                    )?;
                }
                if conflicting
                    && !released
                    && self
                        .feed
                        .parked()
                        .get(&id)
                        .is_some_and(|stored| stored.reason == ParkReason::Unverifiable)
                {
                    self.events.push(AppEvent::MessageDropped {
                        seq,
                        check: 9,
                        reason: "the pair is processed; the copy's sender standing is unchecked"
                            .into(),
                    });
                } else {
                    self.events.push(AppEvent::Duplicate { seq, conflicting });
                }
                self.feed.stage_unpark(Some(id), tx)?;
            }
        }
        self.feed.stage_unpark(current, tx)
    }

    fn note_processed(
        &mut self,
        entry: &Entry,
        received: &Received,
        local: &[LocalWrite],
        read: &mut Read,
    ) -> Result<(), AppError> {
        let now_ms = self.clock.now_ms();
        processed_writes(
            &mut read.tx,
            &entry.sender,
            &received.message.msg_id,
            &received.message.kind,
            received.hash(),
            now_ms,
        )?;
        read.pairs.insert(
            (entry.sender, received.message.msg_id.clone()),
            received.hash(),
        );
        read.tx.local(local)?;
        self.retire_processed(
            &entry.sender,
            &received.message.msg_id,
            received.hash(),
            entry.stored,
            &mut read.tx,
        )
    }

    /// Stage the post-settlement feed/custody/cursor/chain tail of an applied effect in `tx`
    /// without `&App` (Dispatch spec 8.2, 11).
    pub(super) fn commit_effect_tail(
        &mut self,
        cursor: &mut Cursor,
        chain: Option<&mut ChainView>,
        pending: &PendingEffect,
        put_back_limit: u64,
        now_ms: u64,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        processed_writes(
            tx,
            &pending.sender,
            &pending.msg_id,
            &pending.kind,
            pending.hash,
            now_ms,
        )?;
        tx.local(&pending.local)?;
        for key in &pending.forget {
            tx.delete(key)?;
        }
        self.retire_processed(
            &pending.sender,
            &pending.msg_id,
            pending.hash,
            pending.stored,
            tx,
        )?;
        if pending.stored.is_none() {
            self.feed.stage_clear_retry(pending.seq, tx)?;
        }
        if pending.stored.is_some() {
            // Stored before, and passed then.
        } else if pending.past_held {
            self.feed.stage_mark_seen(pending.seq, tx)?;
        } else {
            self.feed.advance_cursor(
                cursor,
                pending.seq,
                Some(pending.accepted_at_ms),
                put_back_limit,
                tx,
            )?;
        }
        tx.delete(key::PENDING_EFFECT)?;
        tx.put(key::CURSOR, cursor)?;
        if let Some(chain) = chain {
            chain.write(tx)?;
        }
        tx.arm_reload();
        self.feed.clear_pending_effect();
        tx.report(AppEvent::MessageReceived {
            receipt: pending.entry.receipt,
            seq: pending.seq,
            kind: pending.kind.clone(),
            msg_id: pending.msg_id.clone(),
            sender: pending.sender,
        });
        Ok(())
    }

    /// Stage dropping `PENDING_EFFECT`, parking the entry as [`ParkReason::Uncertain`], writing
    /// its processed pair, advancing or marking `seen/`, updating `CURSOR`, and staging both
    /// [`Duty::Parked`] and [`Duty::EffectUncertain`] in one transaction (Dispatch spec 8.2, 11,
    /// 12.5).
    pub(super) fn effect_uncertain(
        &mut self,
        cursor: &mut Cursor,
        pending: &PendingEffect,
        put_back_limit: u64,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let now_ms = self.clock.now_ms();
        tx.delete(key::PENDING_EFFECT)?;
        let reason = ParkReason::Uncertain;
        let stored = pending.stored.and_then(|id| {
            self.feed
                .parked()
                .get(&id)
                .cloned()
                .map(|entry| (id, entry))
        });
        let (id, parked) = match stored {
            Some((id, stored)) => (id, ParkedEntry { reason, ..stored }),
            None => (
                self.feed.allocate_stored_id(tx)?,
                ParkedEntry {
                    receipt: pending.entry.receipt,
                    seq: pending.seq,
                    generation: pending.generation,
                    sender: pending.sender,
                    cert: pending.entry.cert.clone(),
                    accepted_at_ms: pending.accepted_at_ms,
                    plaintext: pending.entry.plaintext.clone(),
                    reason,
                    round: self.feed.parked_round().number,
                    released: false,
                    keys_at: None,
                },
            ),
        };
        tx.put(&key::parked(id), &parked)?;
        tx.arm_reload();
        self.feed.insert_parked(id, parked);
        self.feed
            .stage_drop_retries(pending.stored.is_none().then_some(pending.seq), id, tx)?;
        // Write the processed pair in the same commit as parking Uncertain so a re-send is a
        // duplicate and never applies the effect again (Dispatch spec 11, 12.5 "Kept batches").
        processed_writes(
            tx,
            &pending.sender,
            &pending.msg_id,
            &pending.kind,
            pending.hash,
            now_ms,
        )?;
        if pending.stored.is_some() {
            // Stored before, and passed then.
        } else if pending.past_held {
            self.feed.stage_mark_seen(pending.seq, tx)?;
        } else {
            self.feed.advance_cursor(
                cursor,
                pending.seq,
                Some(pending.accepted_at_ms),
                put_back_limit,
                tx,
            )?;
            if cursor.seq > cursor.at_service && cursor.deferred_since_ms.is_none() {
                cursor.deferred_since_ms = Some(now_ms);
            }
        }
        self.duty
            .stage_parked(self.feed, tx, pending.seq, id, reason)?;
        let attempts =
            super::super::provider::attempts_in(&Batch::from_body(pending.body.clone())?);
        let to = self.duty.owners_of_kind(&pending.kind);
        self.duty.stage(
            tx,
            to,
            Duty::EffectUncertain {
                seq: pending.seq,
                stored_id: id,
                sender: pending.sender,
                msg_id: pending.msg_id.clone(),
                kind: pending.kind.clone(),
                attempts,
            },
        )?;
        tx.put(key::CURSOR, cursor)?;
        tx.arm_reload();
        self.feed.clear_pending_effect();
        Ok(())
    }
}

/// Look up whether `(sender, msg_id)` was already processed in the uncommitted page overlay
/// (`pairs`) or in durable storage (`reader`).
pub(super) async fn processed_hash(
    reader: &Reader,
    pairs: &HashMap<([u8; 32], String), [u8; 32]>,
    sender: &[u8; 32],
    msg_id: &str,
) -> Result<Option<[u8; 32]>, AppError> {
    if let Some(hash) = pairs.get(&(*sender, msg_id.to_owned())) {
        return Ok(Some(*hash));
    }
    Ok(reader
        .get::<Processed>(&key::processed(sender, msg_id))
        .await?
        .map(|processed| processed.hash))
}

/// Compute `(past_held, cursor_to)` for an effect batch before signing (Dispatch spec 8.2).
pub(super) fn plan_cursor_to(parked: bool, seq: u64, blocked: Option<u64>) -> (bool, Option<u64>) {
    let past_held = blocked.is_some_and(|b| b < seq);
    let cursor_to = if parked {
        None
    } else if past_held {
        blocked.map(|b| b.saturating_sub(1))
    } else {
        Some(seq)
    };
    (past_held, cursor_to)
}

/// Classification of a failed claim read requested via [`Outcome::Need`].
pub(super) enum ClaimNeedError {
    /// Permanent refusal or unknown refusal code handed back to the protocol as [`ClaimFetch::Refused`].
    Refused(String),
    /// Transient or unverified failure: hold the entry for a later read.
    Wait,
    /// Fatal error propagated out of the read.
    Propagate(AppError),
}

/// Deduplicate requested claim reads against `fetched` and enforce `max_reads`. Returns
/// `None` when no new claim is requested or the total would exceed `max_reads`.
pub(super) fn plan_claim_needs(
    needs: &[Need],
    fetched: &[([u8; 32], ClaimFetch)],
    max_reads: usize,
) -> Option<Vec<[u8; 32]>> {
    let mut new: Vec<[u8; 32]> = Vec::new();
    for need in needs {
        match need {
            Need::Claim(key) => {
                if !fetched.iter().any(|(k, _)| k == key) && !new.contains(key) {
                    new.push(*key);
                }
            }
        }
    }
    if new.is_empty() || fetched.len().saturating_add(new.len()) > max_reads {
        None
    } else {
        Some(new)
    }
}

/// Classify a failed claim read during [`Outcome::Need`] (Dispatch spec 12.7 step 5, wire 7.6).
pub(super) fn classify_claim_need_error(error: AppError) -> ClaimNeedError {
    match error {
        AppError::Dispatch(ref answer) if answer.is_not_hosted() => ClaimNeedError::Wait,
        AppError::Dispatch(ref answer) => match refused_for_good(&error)
            .map(ErrorCode::as_str)
            .or(answer.unknown_refusal())
        {
            Some(code) => ClaimNeedError::Refused(code.to_owned()),
            None => ClaimNeedError::Wait,
        },
        AppError::InvalidData(_) => ClaimNeedError::Wait,
        AppError::Transport(ref transport) if *transport != TransportError::GaveWay => {
            ClaimNeedError::Wait
        }
        error @ (AppError::Transport(_)
        | AppError::ExpiredUnsent
        | AppError::PushRelay(_)
        | AppError::Store(_)
        | AppError::Protocol(_)
        | AppError::Alarm(_)
        | AppError::Refused(_)
        | AppError::NotAnsweringAsAccount { .. }
        | AppError::Kept { .. }
        | AppError::Ahead { .. }) => ClaimNeedError::Propagate(error),
    }
}

/// Mode under which an effect batch is submitted to the Dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EffectSendMode {
    /// Initial submission of a newly kept effect in the current generation.
    FirstSend,
    /// Resending a previously kept effect in the current generation.
    ResendCurrent,
    /// Resending a previously kept effect signed for an earlier generation before a move/loss.
    ResendEarlier,
}

/// Action to take when submitting a kept effect batch fails with an error.
pub(super) enum EffectSubmitErrorAction {
    /// Earlier-generation `409 conflict` after an import proves the batch applied: commit
    /// without proofs.
    CommitWithoutProofs,
    /// Outcome can no longer be determined: park the entry as uncertain and drop the kept
    /// effect.
    Uncertain,
    /// Keep the effect stored and return the error from the read.
    KeepAndReturnErr(AppError),
    /// Drop `PENDING_EFFECT` and return the mapped [`Sent`] outcome.
    DropAndReturn(Sent),
    /// Drop `PENDING_EFFECT` and propagate the error from the read.
    DropAndReturnErr(AppError),
}

/// Classify an effect batch submission error across first-send, current-generation resend,
/// and earlier-generation resend modes, sampling `answer_decides` lazily only when a
/// pre-lookup caller refusal or earlier-generation `stale_generation` requires the window
/// check (Dispatch wire 6.4, Dispatch spec 8.2, 12.5).
pub(super) fn classify_effect_submit_error(
    error: AppError,
    mode: EffectSendMode,
    answer_decides: impl FnOnce() -> bool,
) -> EffectSubmitErrorAction {
    if mode == EffectSendMode::ResendEarlier {
        if matches!(
            &error,
            AppError::Dispatch(ClientError::Dispatch {
                code: ErrorCode::Conflict,
                ..
            })
        ) {
            return EffectSubmitErrorAction::CommitWithoutProofs;
        }
        if matches!(
            &error,
            AppError::Dispatch(ClientError::Dispatch {
                code: ErrorCode::StaleGeneration,
                ..
            })
        ) {
            return if answer_decides() {
                EffectSubmitErrorAction::DropAndReturn(Sent::Refused(
                    ErrorCode::StaleGeneration.as_str().to_owned(),
                ))
            } else {
                EffectSubmitErrorAction::Uncertain
            };
        }
    }
    if mode != EffectSendMode::FirstSend {
        match refused_at(&error) {
            Some(RefusalPlace::Caller) => {
                return if answer_decides() {
                    EffectSubmitErrorAction::KeepAndReturnErr(error)
                } else {
                    EffectSubmitErrorAction::Uncertain
                };
            }
            Some(RefusalPlace::Bytes) => return EffectSubmitErrorAction::Uncertain,
            Some(RefusalPlace::AfterLookup) | None => {}
        }
    }
    let Some(code) = refused_for_good(&error) else {
        return EffectSubmitErrorAction::KeepAndReturnErr(error);
    };
    if mode == EffectSendMode::ResendEarlier {
        return EffectSubmitErrorAction::DropAndReturn(Sent::Refused(code.as_str().to_owned()));
    }
    match code {
        ErrorCode::Conflict => {
            if let AppError::Dispatch(ClientError::Dispatch { current, .. }) = error {
                EffectSubmitErrorAction::DropAndReturn(Sent::Conflict(current))
            } else {
                EffectSubmitErrorAction::DropAndReturn(Sent::Refused(code.as_str().to_owned()))
            }
        }
        ErrorCode::StaleEpoch => EffectSubmitErrorAction::DropAndReturn(Sent::StaleEpoch),
        ErrorCode::QuotaExceeded | ErrorCode::TooLarge => {
            EffectSubmitErrorAction::DropAndReturn(Sent::Quota)
        }
        ErrorCode::NotCurrent | ErrorCode::CertExpired | ErrorCode::StaleGeneration => {
            EffectSubmitErrorAction::DropAndReturnErr(error)
        }
        ErrorCode::BadRequest
        | ErrorCode::BadSignature
        | ErrorCode::StaleTimestamp
        | ErrorCode::NotAdmitted
        | ErrorCode::PermissionMissing
        | ErrorCode::NotFound
        | ErrorCode::StaleKey
        | ErrorCode::StaleIdentity
        | ErrorCode::IdentityNeeded
        | ErrorCode::Moved
        | ErrorCode::RateLimited
        | ErrorCode::Staged
        | ErrorCode::Unavailable
        | ErrorCode::RecoveryRequired => {
            EffectSubmitErrorAction::DropAndReturn(Sent::Refused(code.as_str().to_owned()))
        }
    }
}

/// Scan up to 256 expired processed-pair time-index entries before `cutoff_ms` and stage
/// deleting each pair and its time index into `tx` (Dispatch spec 11).
pub(super) async fn stage_prune_processed(
    reader: &Reader,
    cutoff_ms: u64,
    tx: &mut Tx,
) -> Result<(), AppError> {
    let prefix = b"proct/";
    let page = reader.scan_raw_page(prefix, None, 256).await?;
    for (raw, _) in page {
        let Some(rest) = raw
            .get(prefix.len()..)
            .and_then(|rest| std::str::from_utf8(rest).ok())
        else {
            continue;
        };
        let mut parts = rest.splitn(3, '/');
        let (Some(at), Some(sender), Some(msg_id)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let Ok(at) = super::super::state::parse_num(at) else {
            continue;
        };
        if at >= cutoff_ms {
            break;
        }
        let sender = pubky_dispatch_core::enc::pubky_key(sender)
            .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))?;
        tx.delete(&key::processed(&sender, msg_id))?;
        tx.delete(&key::processed_at(at, &sender, msg_id))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use pubky_dispatch_core::admission::PeerReason;
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::message::{Message, Sender};
    use pubky_dispatch_core::ops::{OpKind, Position};
    use pubky_dispatch_core::records::{AppCert, AppCertBody, Standing};
    use pubky_dispatch_core::sig::SignedDoc;
    use serde_json::Map;

    use super::*;
    use crate::app::Protocol;
    use crate::app::events::{EPOCH_LEN, KeptDuty};
    use crate::app::protocol::{AdmissionCustody, EntryReceipt};
    use crate::app::state::{HeldEntry, KeptEntry, RetryEntry};
    use crate::clock::TestClock;
    use crate::error::StoreError;
    use crate::store::{Fault as StoreFault, FaultStore, MemoryStore, StateStore, StoreHandle};
    use crate::testing::{ProtocolSpec, TestProtocol};

    const NS: &str = "client/detached-feed-custody";

    fn protocols() -> ProtocolSet {
        let tasks = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "tasks".into(),
            accepts: vec!["tasks.note".into()],
            ..ProtocolSpec::default()
        }));
        let chat = Arc::new(TestProtocol::new(ProtocolSpec {
            name: "chat".into(),
            accepts: vec!["chat.msg".into()],
            ..ProtocolSpec::default()
        }));
        ProtocolSet::new(vec![tasks as Arc<dyn Protocol>, chat]).unwrap()
    }

    fn duty_target(protocols: &ProtocolSet) -> DutyTarget<'_> {
        DutyTarget::new(
            protocols,
            1,
            DutyEpoch {
                epoch: [5; EPOCH_LEN],
            },
        )
    }

    fn signed_received(kind: &str, msg_id: &str, sender_seed: u8) -> (Received, [u8; 32]) {
        let id = IdentityKey::from_secret([sender_seed; 32]);
        let app = AppKeys::from_secrets([sender_seed + 1; 32], [sender_seed + 2; 32]);
        let cert = AppCert::issue(
            &id,
            AppCertBody::new(
                id.public(),
                app.signing_public(),
                app.bundle_public(),
                vec!["tasks".into()],
                &[],
                100,
                100_000,
            ),
        )
        .unwrap();
        let message = Message {
            kind: kind.into(),
            msg_id: msg_id.into(),
            created_at_ms: 1_500,
            from: Sender {
                identity: id.public(),
                app_id: app.app_id_bytes(),
            },
            to: [9; 32],
            refs: Vec::new(),
            body: Map::new(),
        };
        let plaintext = message.sign(&app).unwrap();
        let received = Received {
            message,
            plaintext,
            cert,
            standing: Standing::Listed,
        };
        (received, id.public())
    }

    fn make_entry(seq: u64, stored: Option<u64>, sender: [u8; 32]) -> Entry {
        Entry {
            receipt: EntryReceipt {
                entry_id: [seq as u8; 16],
                invite_code_hash: None,
                service_key: [7; 32],
                read_at_ms: 2_000,
            },
            seq,
            generation: 2,
            stored,
            sender,
            cert: SignedDoc::from_parts(b"{}", &[0; 64]),
            accepted_at_ms: 1_500,
        }
    }

    fn make_custody<'a>(
        feed: &'a mut FeedState,
        events: &'a mut EventDelivery,
        protocols: &'a ProtocolSet,
        clock: &'a dyn Clock,
    ) -> FeedCustody<'a> {
        FeedCustody {
            feed,
            events,
            duty: duty_target(protocols),
            clock,
            ns: NS,
            keys_held: 7,
            park_after_ms: 1_000,
        }
    }

    #[tokio::test]
    async fn test_stage_park_retry_later_and_unpark_without_app() {
        struct PanicClock;
        impl Clock for PanicClock {
            fn now_ms(&self) -> u64 {
                panic!("entry-specific StoreRejected must not read clock")
            }
        }

        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());
        let protocols = protocols();
        let clock = TestClock::new(10_000);
        let (received, sender) =
            signed_received("tasks.note", "00000000-0000-4000-8000-000000000001", 10);
        let entry = make_entry(4, None, sender);
        let mut feed = FeedState::for_join();
        let mut events = EventDelivery::default();

        // Bounded reason must be rejected by park (must use bounded waiting pool).
        let mut reject_tx = Tx::new(NS);
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock).park(
                &entry,
                &received.plaintext,
                ParkReason::Unverifiable,
                &mut reject_tx,
            ),
            Err(AppError::Store(StoreError::Corrupt))
        ));

        // Transient retries count up, emit StoreFailing at threshold, and park as
        // StoreUnavailable once park_after_ms elapses, migrating retry/4 -> sretry/1.
        let mut tx = Tx::new(NS);
        let step1 = make_custody(&mut feed, &mut events, &protocols, &clock)
            .retry_later(
                &entry,
                &received.plaintext,
                false,
                StoreFailure::unavailable(StoreError::Unavailable),
                &mut tx,
            )
            .unwrap();
        assert_eq!(step1, Step::Hold);
        assert_eq!(
            feed.retries().get(&4),
            Some(&RetryEntry {
                reads: 1,
                since_ms: 10_000,
            })
        );
        assert!(events.pending().is_empty());

        clock.advance_ms(500);
        let step2 = make_custody(&mut feed, &mut events, &protocols, &clock)
            .retry_later(
                &entry,
                &received.plaintext,
                false,
                StoreFailure::unavailable(StoreError::Unavailable),
                &mut tx,
            )
            .unwrap();
        assert_eq!(step2, Step::Hold);
        assert!(events.pending().is_empty());

        clock.advance_ms(500);
        let step3 = make_custody(&mut feed, &mut events, &protocols, &clock)
            .retry_later(
                &entry,
                &received.plaintext,
                false,
                StoreFailure::unavailable(StoreError::Unavailable),
                &mut tx,
            )
            .unwrap();
        assert_eq!(step3, Step::Pass);
        assert!(matches!(
            events.pending().last(),
            Some(AppEvent::StoreFailing {
                seq: 4,
                stored_id: None,
                reads: 3,
                since_ms: 10_000,
                ..
            })
        ));
        assert!(feed.retries().is_empty());
        assert_eq!(feed.stored_retries().get(&1).map(|r| r.reads), Some(3));
        assert_eq!(
            feed.parked().get(&1).map(|p| p.reason),
            Some(ParkReason::StoreUnavailable)
        );
        tx.commit(&handle).await.unwrap();
        assert!(!reader.exists(&key::retry(4)).await.unwrap());
        assert!(reader.exists(&key::stored_retry(1)).await.unwrap());
        assert!(reader.exists(&key::parked(1)).await.unwrap());

        // Entry-specific StoreRejected parks immediately without reading the clock.
        let entry2 = make_entry(5, None, sender);
        let mut tx2 = Tx::new(NS);
        let step_rejected = make_custody(&mut feed, &mut events, &protocols, &PanicClock)
            .retry_later(
                &entry2,
                &received.plaintext,
                false,
                StoreFailure::of_entry(StoreError::Corrupt),
                &mut tx2,
            )
            .unwrap();
        assert_eq!(step_rejected, Step::Pass);
        assert_eq!(
            feed.parked().get(&2).map(|p| p.reason),
            Some(ParkReason::StoreRejected)
        );
        tx2.commit(&handle).await.unwrap();
        assert!(reader.exists(&key::parked(2)).await.unwrap());
        assert!(!reader.exists(&key::duty(1)).await.unwrap());

        // Permanent park reason stages durable Parked duty scoped to `tasks`.
        let entry3 = make_entry(6, None, sender);
        let mut tx3 = Tx::new(NS);
        let stored3 = make_custody(&mut feed, &mut events, &protocols, &clock)
            .park(&entry3, &received.plaintext, ParkReason::Refused, &mut tx3)
            .unwrap();
        assert_eq!(stored3, 3);
        tx3.commit(&handle).await.unwrap();
        let saved_duty: KeptDuty = reader.get(&key::duty(1)).await.unwrap().unwrap();
        assert_eq!(saved_duty.to, vec!["tasks".to_string()]);
        assert!(matches!(
            saved_duty.duty,
            Duty::Parked {
                seq: 6,
                stored_id: 3,
                reason: ParkReason::Refused,
            }
        ));

        // Unpark removes parked/1 and sretry/1 together.
        let mut unpark_tx = Tx::new(NS);
        feed.stage_unpark(Some(1), &mut unpark_tx).unwrap();
        unpark_tx.commit(&handle).await.unwrap();
        assert!(!reader.exists(&key::parked(1)).await.unwrap());
        assert!(!reader.exists(&key::stored_retry(1)).await.unwrap());

        // Retrying an already-parked stored entry with an entry-specific store failure increments
        // sretry/1, emits StoreFailing on the first read, holds, and never re-parks as StoreRejected.
        let mut parked_feed = FeedState::for_join();
        let mut parked_events = EventDelivery::default();
        let mut p_tx = Tx::new(NS);
        assert_eq!(
            make_custody(&mut parked_feed, &mut parked_events, &protocols, &clock)
                .park(&entry, &received.plaintext, ParkReason::Quota, &mut p_tx)
                .unwrap(),
            1
        );
        let stored_entry = make_entry(4, Some(1), sender);
        let mut r_tx = Tx::new(NS);
        let stored_step = make_custody(&mut parked_feed, &mut parked_events, &protocols, &clock)
            .retry_later(
                &stored_entry,
                &received.plaintext,
                true,
                StoreFailure::of_entry(StoreError::Corrupt),
                &mut r_tx,
            )
            .unwrap();
        assert_eq!(stored_step, Step::Hold);
        assert_eq!(parked_feed.stored_retries()[&1].reads, 1);
        assert!(matches!(
            parked_events.pending().last(),
            Some(AppEvent::StoreFailing {
                stored_id: Some(1),
                reads: 1,
                ..
            })
        ));
        assert_eq!(parked_feed.parked()[&1].reason, ParkReason::Quota);

        // Defer branches: feed AfterBoundedWait before/after park_after_ms, stored non-deferred
        // repark, and stored already-ProtocolDeferred no-op on parked/id.
        let mut defer_feed = FeedState::for_join();
        let mut defer_events = EventDelivery::default();
        let defer_entry = make_entry(20, None, sender);
        let t0 = clock.now_ms();
        defer_feed.insert_held(
            20,
            HeldEntry {
                since_ms: t0,
                receipt: defer_entry.receipt,
                accepted_at_ms: defer_entry.accepted_at_ms,
                sender,
            },
        );
        defer_feed.set_retry(
            20,
            RetryEntry {
                reads: 1,
                since_ms: t0,
            },
        );
        let mut d_tx1 = Tx::new(NS);
        assert_eq!(
            make_custody(&mut defer_feed, &mut defer_events, &protocols, &clock)
                .defer(
                    &defer_entry,
                    &received.plaintext,
                    DeferCustody::AfterBoundedWait,
                    &mut d_tx1,
                )
                .unwrap(),
            Step::Hold
        );
        assert!(!defer_feed.retries().contains_key(&20));
        assert_eq!(d_tx1.pending_state(&key::retry(20)), Some(false));
        assert!(defer_feed.parked().is_empty());

        clock.advance_ms(1_000);
        let mut d_tx2 = Tx::new(NS);
        assert_eq!(
            make_custody(&mut defer_feed, &mut defer_events, &protocols, &clock)
                .defer(
                    &defer_entry,
                    &received.plaintext,
                    DeferCustody::AfterBoundedWait,
                    &mut d_tx2,
                )
                .unwrap(),
            Step::Pass
        );
        assert_eq!(defer_feed.parked()[&1].reason, ParkReason::ProtocolDeferred);

        let quota_entry = make_entry(21, None, sender);
        let mut q_tx = Tx::new(NS);
        assert_eq!(
            make_custody(&mut defer_feed, &mut defer_events, &protocols, &clock)
                .park(
                    &quota_entry,
                    &received.plaintext,
                    ParkReason::Quota,
                    &mut q_tx
                )
                .unwrap(),
            2
        );
        defer_feed.set_stored_retry(
            2,
            RetryEntry {
                reads: 1,
                since_ms: clock.now_ms(),
            },
        );
        let stored_q = make_entry(21, Some(2), sender);
        let mut d_tx3 = Tx::new(NS);
        assert_eq!(
            make_custody(&mut defer_feed, &mut defer_events, &protocols, &clock)
                .defer(
                    &stored_q,
                    &received.plaintext,
                    DeferCustody::AfterBoundedWait,
                    &mut d_tx3,
                )
                .unwrap(),
            Step::Hold
        );
        assert!(!defer_feed.stored_retries().contains_key(&2));
        assert_eq!(d_tx3.pending_state(&key::stored_retry(2)), Some(false));
        assert_eq!(d_tx3.pending_state(&key::parked(2)), Some(true));
        assert_eq!(defer_feed.parked()[&2].reason, ParkReason::ProtocolDeferred);

        defer_feed.set_stored_retry(
            2,
            RetryEntry {
                reads: 2,
                since_ms: clock.now_ms(),
            },
        );
        let mut d_tx4 = Tx::new(NS);
        assert_eq!(
            make_custody(&mut defer_feed, &mut defer_events, &protocols, &clock)
                .defer(
                    &stored_q,
                    &received.plaintext,
                    DeferCustody::AfterBoundedWait,
                    &mut d_tx4,
                )
                .unwrap(),
            Step::Hold
        );
        assert!(!defer_feed.stored_retries().contains_key(&2));
        assert_eq!(d_tx4.pending_state(&key::stored_retry(2)), Some(false));
        assert_eq!(d_tx4.pending_state(&key::parked(2)), None);
        assert_eq!(d_tx4.pending_writes().len(), 1);
    }

    #[tokio::test]
    async fn test_feed_custody_resolve_outcome_covers_all_outcomes_and_bounds_without_app() {
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());
        let reload = Arc::new(AtomicBool::new(false));
        let protocols = protocols();
        let clock = TestClock::new(50_000);
        let (received, sender) =
            signed_received("tasks.note", "00000000-0000-4000-8000-000000000051", 51);
        let entry = make_entry(11, None, sender);
        let step_ctx = OutcomeStep {
            owner_name: "tasks",
            parked: false,
            has_foreign_op: false,
            current_data_epoch: 4,
            retirement_bytes: 500,
        };
        let allow_op = OpKind::AllowPut {
            pubky: [3; 32],
            reason: PeerReason::Reply,
        };

        let mut feed = FeedState::for_join();
        let mut events = EventDelivery::default();
        let mut tx = Tx::new_with_reload(NS, Arc::clone(&reload));

        // Drop, Need, Pass, AwaitAdmission, AwaitAdmissionWithCustody, AwaitKey, writes.not_now.
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::Drop { reason: "bad".into() },
                    ContextWrites::default(),
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::DropMessage { reason } if reason == "bad"
        ));
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::Need(vec![Need::Claim([1; 32])]),
                    ContextWrites::default(),
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::NeedClaims(needs) if needs.len() == 1
        ));
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::Pass,
                    ContextWrites::default(),
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::Done(Step::Pass)
        ));
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::AwaitAdmission,
                    ContextWrites::default(),
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::AwaitAdmission { local } if local.is_empty()
        ));
        let mut adm = AdmissionCustody::default();
        adm.try_push(LocalWrite::Put {
            key: b"k".to_vec(),
            value: b"v".to_vec(),
        })
        .unwrap();
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::AwaitAdmissionWithCustody(adm),
                    ContextWrites::default(),
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::AwaitAdmission { local } if local.len() == 1
        ));
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::AwaitKey { data_epoch: 3 },
                    ContextWrites::default(),
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::AwaitKey { data_epoch: 3 }
        ));
        let not_now_writes = ContextWrites {
            not_now: Some("missing key".into()),
            ..ContextWrites::default()
        };
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::Apply(Effect::default()),
                    not_now_writes,
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::AwaitKey { data_epoch: 4 }
        ));

        // Defer (Immediate) parks as ProtocolDeferred and emits ProtocolDeferred event.
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::Defer {
                        reason: "wait",
                        custody: DeferCustody::Immediate,
                    },
                    ContextWrites::default(),
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::Done(Step::Pass)
        ));
        assert!(matches!(
            events.pending().last(),
            Some(AppEvent::ProtocolDeferred {
                seq: 11,
                protocol,
                reason: "wait",
                ..
            }) if protocol == "tasks"
        ));

        // Consume ignores context_ops and omits retirement_bytes.
        let mut consume_writes = ContextWrites::default();
        consume_writes.ops.push((Vec::new(), allow_op.clone()));
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::Consume,
                    consume_writes,
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::CommitLocal {
                consume: true,
                outcome_bytes: 0,
                ..
            }
        ));

        // Over local bound -> TooLarge; foreign op -> LifecycleOperation park; >= MAX_BATCH_ENTRIES -> TooManyOperations park.
        let over_writes = ContextWrites {
            over_local_bound: true,
            ..ContextWrites::default()
        };
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::Apply(Effect::default()),
                    over_writes,
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::TooLarge
        ));
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::Apply(Effect {
                        ops: vec![(Vec::new(), allow_op.clone())],
                        local: Vec::new(),
                    }),
                    ContextWrites::default(),
                    OutcomeStep {
                        has_foreign_op: true,
                        ..step_ctx
                    },
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::Done(Step::Pass)
        ));
        assert_eq!(
            feed.parked().values().last().map(|p| p.reason),
            Some(ParkReason::LifecycleOperation)
        );
        let mut app_put_tx = Tx::new(NS);
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::Apply(Effect {
                        ops: vec![(
                            Vec::new(),
                            OpKind::AppPut {
                                record: SignedDoc::from_parts(b"{}", &[0; 64]),
                            },
                        )],
                        local: Vec::new(),
                    }),
                    ContextWrites::default(),
                    step_ctx,
                    &mut app_put_tx,
                )
                .unwrap(),
            ApplyAction::Done(Step::Pass)
        ));
        let app_put_id = *feed.parked().keys().next_back().unwrap();
        assert_eq!(
            feed.parked()[&app_put_id].reason,
            ParkReason::LifecycleOperation
        );
        let Some(Some(refused_duty)) = app_put_tx.pending_get::<KeptDuty>(&key::duty(2)).unwrap()
        else {
            panic!("expected staged EffectRefused duty");
        };
        assert!(matches!(
            refused_duty.duty,
            Duty::EffectRefused {
                seq: 11,
                stored_id,
                code: None,
                ..
            } if stored_id == app_put_id
        ));
        let too_many_ops: Vec<_> = (0..MAX_BATCH_ENTRIES)
            .map(|_| (Vec::new(), allow_op.clone()))
            .collect();
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::Apply(Effect {
                        ops: too_many_ops,
                        local: Vec::new(),
                    }),
                    ContextWrites::default(),
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::Done(Step::Pass)
        ));
        assert_eq!(
            feed.parked().values().last().map(|p| p.reason),
            Some(ParkReason::TooManyOperations)
        );
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_outcome(
                    &entry,
                    &received,
                    Outcome::Apply(Effect {
                        ops: Vec::new(),
                        local: vec![LocalWrite::Put {
                            key: b"big".to_vec(),
                            value: vec![0_u8; MAX_STEP_LOCAL_BYTES + 1],
                        }],
                    }),
                    ContextWrites::default(),
                    step_ctx,
                    &mut tx,
                )
                .unwrap(),
            ApplyAction::TooLarge
        ));

        // Valid remote effect merges ContextWrites.local ahead of Effect.local, qualifies both
        // under the owner prefix, preserves ContextWrites.forget, and sizes outcome_bytes.
        let ctx_writes = ContextWrites {
            local: vec![LocalWrite::Put {
                key: b"a".to_vec(),
                value: b"1".to_vec(),
            }],
            forget: BTreeSet::from(["proc/old".into()]),
            ..ContextWrites::default()
        };
        let send_action = make_custody(&mut feed, &mut events, &protocols, &clock)
            .resolve_outcome(
                &entry,
                &received,
                Outcome::Apply(Effect {
                    ops: vec![(Vec::new(), allow_op)],
                    local: vec![LocalWrite::Put {
                        key: b"b".to_vec(),
                        value: b"2".to_vec(),
                    }],
                }),
                ctx_writes,
                step_ctx,
                &mut tx,
            )
            .unwrap();
        match send_action {
            ApplyAction::SendEffect(plan) => {
                assert_eq!(plan.effect.ops.len(), 1);
                assert_eq!(
                    plan.effect.local,
                    vec![
                        LocalWrite::Put {
                            key: b"tasks/a".to_vec(),
                            value: b"1".to_vec(),
                        },
                        LocalWrite::Put {
                            key: b"tasks/b".to_vec(),
                            value: b"2".to_vec(),
                        },
                    ]
                );
                assert_eq!(plan.forget, vec!["proc/old".to_string()]);
                assert!(plan.outcome_bytes > CACHED_RECORD_BYTES + KEPT_MARK_BYTES + 500);
            }
            _ => panic!("expected SendEffect"),
        }

        // local_effect failed commit arms reload and replay commits processed pair cleanly.
        let mut fail_read = Read::new(Tx::new_with_reload(NS, Arc::clone(&reload)), None);
        make_custody(&mut feed, &mut events, &protocols, &clock)
            .local_effect(&entry, &received, &[], &[], false, &mut fail_read)
            .unwrap();
        let fault = StoreHandle::inline(Arc::new(FaultStore::new(
            Arc::clone(&memory) as Arc<dyn StateStore>,
            StoreFault::FailBefore(1),
        )));
        assert_eq!(
            fail_read.tx.commit(&fault).await,
            Err(AppError::Store(StoreError::Unavailable))
        );
        assert!(reload.load(Ordering::Acquire));
        assert!(
            processed_hash(&reader, &HashMap::new(), &sender, &received.message.msg_id)
                .await
                .unwrap()
                .is_none()
        );
        reload.store(false, Ordering::Release);

        let mut ok_read = Read::new(Tx::new_with_reload(NS, Arc::clone(&reload)), None);
        make_custody(&mut feed, &mut events, &protocols, &clock)
            .local_effect(&entry, &received, &[], &[], false, &mut ok_read)
            .unwrap();
        ok_read.tx.commit(&handle).await.unwrap();
        assert!(!reload.load(Ordering::Acquire));
        assert_eq!(
            processed_hash(&reader, &HashMap::new(), &sender, &received.message.msg_id)
                .await
                .unwrap(),
            Some(received.hash())
        );
    }

    #[test]
    fn test_feed_custody_resolve_sent_covers_all_sent_outcomes_without_app() {
        let protocols = protocols();
        let clock = TestClock::new(10_000);
        let (received, sender) =
            signed_received("tasks.note", "00000000-0000-4000-8000-000000000052", 52);
        let entry = make_entry(12, None, sender);
        let mut feed = FeedState::for_join();
        let mut events = EventDelivery::default();
        let mut read = Read::new(Tx::new(NS), None);

        // Applied inserts into read.pairs and passes.
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_sent(&entry, &received, Sent::Applied, 0, 2, &mut read)
                .unwrap(),
            SentFollowUp::Done(Step::Pass)
        ));
        assert_eq!(
            read.pairs.get(&(sender, received.message.msg_id.clone())),
            Some(&received.hash())
        );

        // Conflict retries under max_tries and holds once exhausted.
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_sent(
                    &entry,
                    &received,
                    Sent::Conflict(serde_json::json!({"v": 3})),
                    0,
                    2,
                    &mut read,
                )
                .unwrap(),
            SentFollowUp::RetryConflict { next_tries: 1, current } if current == serde_json::json!({"v": 3})
        ));
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_sent(
                    &entry,
                    &received,
                    Sent::Conflict(serde_json::Value::Null),
                    1,
                    2,
                    &mut read,
                )
                .unwrap(),
            SentFollowUp::Done(Step::Hold)
        ));

        // StaleEpoch, TooLarge, Uncertain, Quota, Refused.
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_sent(&entry, &received, Sent::StaleEpoch, 0, 2, &mut read)
                .unwrap(),
            SentFollowUp::FetchKeysAndHold
        ));
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_sent(&entry, &received, Sent::TooLarge, 0, 2, &mut read)
                .unwrap(),
            SentFollowUp::TooLarge
        ));
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_sent(&entry, &received, Sent::Uncertain, 0, 2, &mut read)
                .unwrap(),
            SentFollowUp::Done(Step::Pass)
        ));
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_sent(&entry, &received, Sent::Quota, 0, 2, &mut read)
                .unwrap(),
            SentFollowUp::Done(Step::Pass)
        ));
        assert_eq!(
            feed.parked().get(&1).map(|p| p.reason),
            Some(ParkReason::Quota)
        );
        assert!(matches!(
            make_custody(&mut feed, &mut events, &protocols, &clock)
                .resolve_sent(
                    &entry,
                    &received,
                    Sent::Refused("bad_request".into()),
                    0,
                    2,
                    &mut read,
                )
                .unwrap(),
            SentFollowUp::Done(Step::Pass)
        ));
        assert_eq!(
            feed.parked().get(&2).map(|p| p.reason),
            Some(ParkReason::Refused)
        );
    }

    #[test]
    fn test_plan_cursor_to_claim_needs_and_effect_submit_errors_without_app() {
        assert_eq!(plan_cursor_to(true, 10, None), (false, None));
        assert_eq!(plan_cursor_to(false, 10, None), (false, Some(10)));
        assert_eq!(plan_cursor_to(false, 10, Some(6)), (true, Some(5)));
        assert_eq!(plan_cursor_to(false, 5, Some(6)), (false, Some(5)));

        let k1 = [1; 32];
        let k2 = [2; 32];
        let k3 = [3; 32];
        let fetched = vec![(k1, ClaimFetch::Refused("not_found".into()))];
        assert_eq!(
            plan_claim_needs(
                &[Need::Claim(k1), Need::Claim(k2), Need::Claim(k2)],
                &fetched,
                2
            ),
            Some(vec![k2])
        );
        assert_eq!(plan_claim_needs(&[Need::Claim(k1)], &fetched, 4), None);
        assert_eq!(
            plan_claim_needs(&[Need::Claim(k2), Need::Claim(k3)], &fetched, 2),
            None
        );

        let dispatch = |status: u16, code: ErrorCode, current: serde_json::Value| {
            AppError::Dispatch(ClientError::Dispatch {
                status,
                code,
                message: String::new(),
                current,
                known_version: None,
                retry_after: None,
                head_present: false,
            })
        };
        assert!(matches!(
            classify_claim_need_error(dispatch(403, ErrorCode::PermissionMissing, serde_json::Value::Null)),
            ClaimNeedError::Refused(code) if code == "permission_missing"
        ));
        assert!(matches!(
            classify_claim_need_error(AppError::Dispatch(ClientError::UnknownCode {
                status: 422,
                code: "custom_refusal".into(),
                retry_after: None,
            })),
            ClaimNeedError::Refused(code) if code == "custom_refusal"
        ));
        assert!(matches!(
            classify_claim_need_error(dispatch(
                503,
                ErrorCode::Unavailable,
                serde_json::Value::Null
            )),
            ClaimNeedError::Wait
        ));
        assert!(matches!(
            classify_claim_need_error(AppError::InvalidData("bad".into())),
            ClaimNeedError::Wait
        ));
        assert!(matches!(
            classify_claim_need_error(AppError::Transport(TransportError::Timeout)),
            ClaimNeedError::Wait
        ));
        assert!(matches!(
            classify_claim_need_error(AppError::Transport(TransportError::GaveWay)),
            ClaimNeedError::Propagate(AppError::Transport(TransportError::GaveWay))
        ));

        // FirstSend never checks answer_decides; Conflict carries current, NotCurrent drops & errs.
        assert!(matches!(
            classify_effect_submit_error(
                dispatch(409, ErrorCode::Conflict, serde_json::json!({"v": 2})),
                EffectSendMode::FirstSend,
                || panic!("FirstSend must not check answer_decides"),
            ),
            EffectSubmitErrorAction::DropAndReturn(Sent::Conflict(v)) if v == serde_json::json!({"v": 2})
        ));
        assert!(matches!(
            classify_effect_submit_error(
                dispatch(403, ErrorCode::NotCurrent, serde_json::Value::Null),
                EffectSendMode::FirstSend,
                || panic!("FirstSend must not check answer_decides"),
            ),
            EffectSubmitErrorAction::DropAndReturnErr(AppError::Dispatch(_))
        ));
        assert!(matches!(
            classify_effect_submit_error(
                dispatch(400, ErrorCode::BadRequest, serde_json::Value::Null),
                EffectSendMode::FirstSend,
                || panic!("FirstSend must not check answer_decides"),
            ),
            EffectSubmitErrorAction::DropAndReturn(Sent::Refused(code)) if code == "bad_request"
        ));
        assert!(matches!(
            classify_effect_submit_error(
                dispatch(403, ErrorCode::NotCurrent, serde_json::Value::Null),
                EffectSendMode::ResendCurrent,
                || true,
            ),
            EffectSubmitErrorAction::KeepAndReturnErr(AppError::Dispatch(_))
        ));
        assert!(matches!(
            classify_effect_submit_error(
                dispatch(403, ErrorCode::NotCurrent, serde_json::Value::Null),
                EffectSendMode::ResendCurrent,
                || false,
            ),
            EffectSubmitErrorAction::Uncertain
        ));
        assert!(matches!(
            classify_effect_submit_error(
                dispatch(400, ErrorCode::BadRequest, serde_json::Value::Null),
                EffectSendMode::ResendCurrent,
                || panic!("Bytes refusal must not read answer_decides"),
            ),
            EffectSubmitErrorAction::Uncertain
        ));
        assert!(matches!(
            classify_effect_submit_error(
                dispatch(409, ErrorCode::Conflict, serde_json::Value::Null),
                EffectSendMode::ResendEarlier,
                || panic!("earlier Conflict must not check window"),
            ),
            EffectSubmitErrorAction::CommitWithoutProofs
        ));
        assert!(matches!(
            classify_effect_submit_error(
                dispatch(409, ErrorCode::StaleGeneration, serde_json::Value::Null),
                EffectSendMode::ResendEarlier,
                || true,
            ),
            EffectSubmitErrorAction::DropAndReturn(Sent::Refused(code)) if code == "stale_generation"
        ));
        assert!(matches!(
            classify_effect_submit_error(
                dispatch(409, ErrorCode::StaleGeneration, serde_json::Value::Null),
                EffectSendMode::ResendEarlier,
                || false,
            ),
            EffectSubmitErrorAction::Uncertain
        ));
    }

    #[tokio::test]
    async fn test_stage_effect_uncertain_failed_commit_reload_and_replay_without_app() {
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());
        let reload = Arc::new(AtomicBool::new(false));
        let protocols = protocols();
        let clock = TestClock::new(5_000);
        let (received, sender) =
            signed_received("tasks.note", "00000000-0000-4000-8000-000000000002", 20);
        let batch = Batch::cursor_only(Position {
            generation: 2,
            seq: 8,
        });
        let pending = PendingEffect {
            body: batch.body().to_vec(),
            seq: 8,
            sender,
            msg_id: "00000000-0000-4000-8000-000000000002".into(),
            hash: received.hash(),
            accepted_at_ms: 4_000,
            kind: "tasks.note".into(),
            local: Vec::new(),
            cursor_to: Some(8),
            past_held: false,
            generation: 2,
            stored: None,
            deadlines: Vec::new(),
            kept_ms: 4_100,
            forget: Vec::new(),
            entry: KeptEntry {
                receipt: EntryReceipt {
                    entry_id: [8; 16],
                    invite_code_hash: None,
                    service_key: [3; 32],
                    read_at_ms: 4_050,
                },
                cert: SignedDoc::from_parts(b"{}", &[0; 64]),
                plaintext: received.plaintext.encode(),
            },
        };
        let initial_cursor = Cursor {
            generation: 2,
            seq: 7,
            at_service: 7,
            deferred_since_ms: None,
            time_ms: 3_000,
            sent: 7,
        };
        {
            let mut seed = Tx::new(NS);
            seed.put(key::CURSOR, &initial_cursor).unwrap();
            seed.put(key::PENDING_EFFECT, &pending).unwrap();
            seed.put(
                &key::retry(8),
                &RetryEntry {
                    reads: 2,
                    since_ms: 3_900,
                },
            )
            .unwrap();
            seed.commit(&handle).await.unwrap();
        }

        let mut feed = FeedState::load(&reader).await.unwrap();
        let mut cursor = initial_cursor;
        let mut events = EventDelivery::default();
        let mut failing_tx = Tx::new_with_reload(NS, Arc::clone(&reload));
        make_custody(&mut feed, &mut events, &protocols, &clock)
            .effect_uncertain(&mut cursor, &pending, u64::MAX, &mut failing_tx)
            .unwrap();
        let fault = StoreHandle::inline(Arc::new(FaultStore::new(
            Arc::clone(&memory) as Arc<dyn StateStore>,
            StoreFault::FailBefore(1),
        )));
        assert_eq!(
            failing_tx.commit(&fault).await,
            Err(AppError::Store(StoreError::Unavailable))
        );
        assert!(reload.load(Ordering::Acquire));
        assert!(reader.exists(key::PENDING_EFFECT).await.unwrap());
        assert!(!reader.exists(&key::parked(1)).await.unwrap());
        reload.store(false, Ordering::Release);

        let mut reloaded_feed = FeedState::load(&reader).await.unwrap();
        let mut reloaded_cursor: Cursor = reader.get(key::CURSOR).await.unwrap().unwrap();
        let mut ok_tx = Tx::new_with_reload(NS, Arc::clone(&reload));
        make_custody(&mut reloaded_feed, &mut events, &protocols, &clock)
            .effect_uncertain(&mut reloaded_cursor, &pending, u64::MAX, &mut ok_tx)
            .unwrap();
        ok_tx.commit(&handle).await.unwrap();
        assert!(!reload.load(Ordering::Acquire));
        assert!(!reader.exists(key::PENDING_EFFECT).await.unwrap());
        assert!(!reader.exists(&key::retry(8)).await.unwrap());
        assert_eq!(reloaded_cursor.seq, 8);
        assert_eq!(reloaded_cursor.deferred_since_ms, Some(5_000));
        assert_eq!(
            reader.get::<Cursor>(key::CURSOR).await.unwrap(),
            Some(reloaded_cursor)
        );
        assert_eq!(
            reader
                .get::<ParkedEntry>(&key::parked(1))
                .await
                .unwrap()
                .map(|p| p.reason),
            Some(ParkReason::Uncertain)
        );
        assert_eq!(
            processed_hash(&reader, &HashMap::new(), &sender, &pending.msg_id)
                .await
                .unwrap(),
            Some(received.hash())
        );
        let d1: KeptDuty = reader.get(&key::duty(1)).await.unwrap().unwrap();
        let d2: KeptDuty = reader.get(&key::duty(2)).await.unwrap().unwrap();
        assert_eq!(d1.to, vec!["tasks".to_string()]);
        assert_eq!(d2.to, vec!["tasks".to_string()]);
        assert!(matches!(
            d1.duty,
            Duty::Parked {
                seq: 8,
                stored_id: 1,
                reason: ParkReason::Uncertain,
            }
        ));
        assert!(matches!(
            d2.duty,
            Duty::EffectUncertain {
                seq: 8,
                stored_id: 1,
                ..
            }
        ));
    }

    #[tokio::test]
    async fn test_stage_retire_processed_and_prune_processed_without_app() {
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());
        let protocols = protocols();
        let clock = TestClock::new(5_000);
        let msg_id = "00000000-0000-4000-8000-000000000003";
        let (rec_main, sender) = signed_received("tasks.note", msg_id, 30);
        let id = IdentityKey::from_secret([30; 32]);
        let app = AppKeys::from_secrets([31; 32], [32; 32]);
        let mut alt_body = Map::new();
        alt_body.insert("n".into(), serde_json::json!(1));
        let pt_diff = Message {
            kind: "tasks.note".into(),
            msg_id: msg_id.into(),
            created_at_ms: 1_500,
            from: Sender {
                identity: id.public(),
                app_id: app.app_id_bytes(),
            },
            to: [9; 32],
            refs: Vec::new(),
            body: alt_body,
        }
        .sign(&app)
        .unwrap();
        assert_ne!(rec_main.hash(), pt_diff.hash());

        let mut feed = FeedState::for_join();
        let make_parked =
            |seq: u64, reason: ParkReason, released: bool, pt: &MessagePlaintext| ParkedEntry {
                receipt: EntryReceipt {
                    entry_id: [seq as u8; 16],
                    invite_code_hash: None,
                    service_key: [1; 32],
                    read_at_ms: 2_000,
                },
                seq,
                generation: 2,
                sender,
                cert: SignedDoc::from_parts(b"{}", &[0; 64]),
                accepted_at_ms: 1_500,
                plaintext: pt.encode(),
                reason,
                round: 1,
                released,
                keys_at: None,
            };
        feed.insert_parked(
            1,
            make_parked(10, ParkReason::Released, true, &rec_main.plaintext),
        );
        feed.insert_parked(
            2,
            make_parked(11, ParkReason::Unverifiable, false, &pt_diff),
        );
        feed.insert_parked(
            3,
            make_parked(12, ParkReason::Uncertain, false, &rec_main.plaintext),
        );

        let reserved = feed
            .retirement_bytes(NS, duty_target(&protocols), &sender, msg_id, None, 1)
            .unwrap();
        let mut events = EventDelivery::default();
        let mut tx = Tx::new(NS);
        make_custody(&mut feed, &mut events, &protocols, &clock)
            .retire_processed(&sender, msg_id, rec_main.hash(), None, &mut tx)
            .unwrap();
        assert!(reserved >= tx.size());
        assert!(!feed.parked().contains_key(&1));
        assert!(!feed.parked().contains_key(&2));
        assert!(feed.parked().contains_key(&3));
        assert!(events.pending().iter().any(|e| matches!(
            e,
            AppEvent::Duplicate {
                seq: 10,
                conflicting: false,
            }
        )));
        assert!(events.pending().iter().any(|e| matches!(
            e,
            AppEvent::MessageDropped {
                seq: 11,
                check: 9,
                ..
            }
        )));
        tx.commit(&handle).await.unwrap();
        let saved: KeptDuty = reader.get(&key::duty(1)).await.unwrap().unwrap();
        assert!(matches!(
            saved.duty,
            Duty::ReleasedDuplicate {
                seq: 10,
                stored_id: 1,
                conflicting: false,
                ..
            }
        ));

        // Prune processed pairs older than cutoff, keeping pairs at/after cutoff.
        {
            let mut seed = Tx::new(NS);
            processed_writes(&mut seed, &sender, "m-old", "tasks.note", [1; 32], 1_000).unwrap();
            processed_writes(&mut seed, &sender, "m-keep", "tasks.note", [2; 32], 2_000).unwrap();
            seed.commit(&handle).await.unwrap();
        }
        let mut prune_tx = Tx::new(NS);
        stage_prune_processed(&reader, 2_000, &mut prune_tx)
            .await
            .unwrap();
        prune_tx.commit(&handle).await.unwrap();
        assert!(
            !reader
                .exists(&key::processed(&sender, "m-old"))
                .await
                .unwrap()
        );
        assert!(
            reader
                .exists(&key::processed(&sender, "m-keep"))
                .await
                .unwrap()
        );
    }

    #[tokio::test]
    async fn test_stage_commit_effect_tail_failed_commit_reload_and_replay_without_app() {
        let memory = Arc::new(MemoryStore::new());
        let handle = StoreHandle::inline(Arc::clone(&memory) as Arc<dyn StateStore>);
        let reader = Reader::new(NS, handle.clone());
        let reload = Arc::new(AtomicBool::new(false));
        let protocols = protocols();
        let clock = TestClock::new(5_000);
        let msg_id = "00000000-0000-4000-8000-000000000041";
        let (received, sender) = signed_received("tasks.note", msg_id, 41);
        let batch = Batch::cursor_only(Position {
            generation: 2,
            seq: 10,
        });
        let pending = PendingEffect {
            body: batch.body().to_vec(),
            seq: 10,
            sender,
            msg_id: msg_id.into(),
            hash: received.hash(),
            accepted_at_ms: 4_500,
            kind: "tasks.note".into(),
            local: vec![LocalWrite::Put {
                key: b"tasks/applied".to_vec(),
                value: b"ok".to_vec(),
            }],
            cursor_to: Some(10),
            past_held: false,
            generation: 2,
            stored: None,
            deadlines: Vec::new(),
            kept_ms: 4_600,
            forget: vec!["stale/key".into()],
            entry: KeptEntry {
                receipt: EntryReceipt {
                    entry_id: [10; 16],
                    invite_code_hash: None,
                    service_key: [3; 32],
                    read_at_ms: 4_550,
                },
                cert: SignedDoc::from_parts(b"{}", &[0; 64]),
                plaintext: received.plaintext.encode(),
            },
        };
        let initial_cursor = Cursor {
            generation: 2,
            seq: 9,
            at_service: 9,
            deferred_since_ms: None,
            time_ms: 3_000,
            sent: 9,
        };
        {
            let mut seed = Tx::new(NS);
            seed.put(key::CURSOR, &initial_cursor).unwrap();
            seed.put(key::PENDING_EFFECT, &pending).unwrap();
            seed.put("stale/key", &1_u64).unwrap();
            seed.put(
                &key::retry(10),
                &RetryEntry {
                    reads: 1,
                    since_ms: 4_000,
                },
            )
            .unwrap();
            seed.commit(&handle).await.unwrap();
        }

        let mut feed = FeedState::load(&reader).await.unwrap();
        let mut cursor = initial_cursor;
        let mut events = EventDelivery::default();
        let mut fail_tx = Tx::new_with_reload(NS, Arc::clone(&reload));
        make_custody(&mut feed, &mut events, &protocols, &clock)
            .commit_effect_tail(&mut cursor, None, &pending, u64::MAX, 5_000, &mut fail_tx)
            .unwrap();
        let fault = StoreHandle::inline(Arc::new(FaultStore::new(
            Arc::clone(&memory) as Arc<dyn StateStore>,
            StoreFault::FailBefore(1),
        )));
        assert_eq!(
            fail_tx.commit(&fault).await,
            Err(AppError::Store(StoreError::Unavailable))
        );
        assert!(reload.load(Ordering::Acquire));
        assert!(reader.exists(key::PENDING_EFFECT).await.unwrap());
        assert!(reader.exists("stale/key").await.unwrap());
        reload.store(false, Ordering::Release);

        let mut reloaded_feed = FeedState::load(&reader).await.unwrap();
        let mut reloaded_cursor: Cursor = reader.get(key::CURSOR).await.unwrap().unwrap();
        let mut ok_tx = Tx::new_with_reload(NS, Arc::clone(&reload));
        make_custody(&mut reloaded_feed, &mut events, &protocols, &clock)
            .commit_effect_tail(
                &mut reloaded_cursor,
                None,
                &pending,
                u64::MAX,
                5_000,
                &mut ok_tx,
            )
            .unwrap();
        ok_tx.commit(&handle).await.unwrap();
        assert!(!reload.load(Ordering::Acquire));
        assert!(!reloaded_feed.has_pending_effect());
        assert_eq!(reloaded_cursor.seq, 10);
        assert!(!reader.exists(key::PENDING_EFFECT).await.unwrap());
        assert!(!reader.exists(&key::retry(10)).await.unwrap());
        assert!(!reader.exists("stale/key").await.unwrap());
        assert_eq!(
            processed_hash(&reader, &HashMap::new(), &sender, msg_id)
                .await
                .unwrap(),
            Some(received.hash())
        );

        let past_held = PendingEffect {
            seq: 12,
            past_held: true,
            msg_id: "00000000-0000-4000-8000-000000000042".into(),
            forget: Vec::new(),
            local: Vec::new(),
            ..pending
        };
        let mut ph_tx = Tx::new(NS);
        make_custody(&mut reloaded_feed, &mut events, &protocols, &clock)
            .commit_effect_tail(
                &mut reloaded_cursor,
                None,
                &past_held,
                u64::MAX,
                5_100,
                &mut ph_tx,
            )
            .unwrap();
        ph_tx.commit(&handle).await.unwrap();
        assert_eq!(reloaded_cursor.seq, 10);
        assert!(reloaded_feed.seen().contains(&12));
        assert!(reader.exists(&key::seen(12)).await.unwrap());
    }

    #[test]
    fn test_prepare_stored_retry_without_app() {
        use crate::app::peer::PeerRequests;

        let (received, sender) =
            signed_received("tasks.note", "00000000-0000-4000-8000-000000000043", 43);
        let mut feed = FeedState::for_join();
        let make_parked = |seq: u64, reason: ParkReason, bytes: Vec<u8>| ParkedEntry {
            receipt: EntryReceipt {
                entry_id: [seq as u8; 16],
                invite_code_hash: None,
                service_key: [1; 32],
                read_at_ms: 2_000,
            },
            seq,
            generation: 2,
            sender,
            cert: SignedDoc::from_parts(b"{}", &[0; 64]),
            accepted_at_ms: 1_500,
            plaintext: bytes,
            reason,
            round: 1,
            released: false,
            keys_at: None,
        };
        feed.insert_parked(
            1,
            make_parked(5, ParkReason::Quota, received.plaintext.encode()),
        );
        feed.insert_parked(
            2,
            make_parked(6, ParkReason::Refused, received.plaintext.encode()),
        );
        feed.insert_parked(3, make_parked(7, ParkReason::Quota, b"not-valid".to_vec()));

        let mut peers = PeerRequests::default();
        let (entry, decoded) = feed
            .prepare_stored_retry(&mut peers, 1)
            .unwrap()
            .expect("retriable entry must be prepared");
        assert_eq!(entry.stored, Some(1));
        assert_eq!(entry.seq, 5);
        assert_eq!(decoded.hash(), received.hash());

        assert!(feed.prepare_stored_retry(&mut peers, 2).unwrap().is_none());
        assert!(feed.prepare_stored_retry(&mut peers, 99).unwrap().is_none());
        assert_eq!(
            feed.prepare_stored_retry(&mut peers, 3).err(),
            Some(AppError::Store(StoreError::Corrupt))
        );
    }
}
