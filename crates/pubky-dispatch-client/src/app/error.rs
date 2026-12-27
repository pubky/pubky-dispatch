//! The app layer's errors ([`AppError`]), its alarms ([`Alarm`]) and its refusals
//! ([`Refusal`]).
//!
//! No text quotes a body, a message, a key or a document: each names the rule or the
//! member that failed.

use std::ops::Range;

use pubky_dispatch_core::http::{ErrorCode, Retry};

use crate::error::{BatchError, ClientError, StoreError, TransportError};

/// Evidence of misbehaviour that stops the app (Dispatch spec 4.3, 10.1). The app keeps it
/// in its store and shows it to the user, and asks nothing more of the service it stopped at.
///
/// It reads its own `identity.json` further, at each [`super::App::receive`]. The alarm ends
/// ([`super::AppEvent::AlarmEnded`]) in the commit in which the app follows a later
/// generation: the signer declared a provider loss, at the same service or another one, or
/// moved the identity or changed the service key (Dispatch spec 12.5, 12.6). Later answers
/// of the same service never end it. A backup carries no alarm: a restored app starts
/// without one.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum Alarm {
    /// The service rolled back or forked its chain, or signed an answer that contradicts
    /// itself (Dispatch spec 10.1). The user resolves it by moving to another provider or by
    /// declaring a provider loss.
    Rollback {
        /// The rule the chain broke.
        reason: String,
    },
    /// A protocol on top found, in what the service signed about its own data, that the
    /// service went back on its state or contradicts itself, and raised the alarm
    /// ([`super::App::raise_rollback`], Dispatch spec 10.1). Resolved as [`Alarm::Rollback`].
    ProtocolRollback {
        /// The protocol that raised it.
        protocol: String,
        /// The rule the service broke, without content.
        reason: String,
    },
    /// Two `identity.json` bodies of the own identity at one version (Dispatch spec 4.3).
    Equivocation {
        /// The version.
        version: u64,
    },
    /// An own `identity.json` that goes back, or lists again an App ID an earlier version
    /// listed in `removed` (Dispatch spec 4.3).
    IdentityRollback {
        /// The rule the document broke.
        reason: String,
    },
    /// A time signed by the service key that is earlier than one the app verified before
    /// (Dispatch spec 10.1).
    ServiceTimeBackwards {
        /// The highest time verified before, in Unix milliseconds.
        highest: u64,
        /// The earlier time now signed.
        signed: u64,
    },
}

impl std::fmt::Display for Alarm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Alarm::Rollback { reason } => write!(f, "rollback or fork: {reason}"),
            Alarm::ProtocolRollback { protocol, reason } => {
                write!(f, "rollback found by {protocol}: {reason}")
            }
            Alarm::Equivocation { version } => {
                write!(
                    f,
                    "equivocation: two identity.json bodies at version {version}"
                )
            }
            Alarm::IdentityRollback { reason } => write!(f, "identity.json rollback: {reason}"),
            Alarm::ServiceTimeBackwards { highest, signed } => {
                write!(f, "the service signed time {signed} after {highest}")
            }
        }
    }
}

/// A rule of the app layer that refuses a call (nothing was sent or changed).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The app stopped on an alarm ([`super::App::alarm`]): it reads only its own
    /// `identity.json`, until a later generation ends the alarm ([`Alarm`]).
    Stopped,
    /// Another copy of the app took over: this one is paused ([`super::Pause`], Dispatch spec
    /// 3.6) until a restore on this device.
    Paused,
    /// The app left its identity (Dispatch spec 12.3) or was removed from it.
    Left,
    /// The app isn't current any more, or its account is gone (Dispatch spec 12.2, 12.7): it
    /// reads and writes nothing more.
    Gone,
    /// A signed notice forbids attempts and writes to the app's own account.
    RecoveryRequired {
        /// The followed generation.
        generation: u64,
    },
    /// The approval doesn't pass the app's checks (Dispatch wire 3.10); the text names the
    /// step.
    Approval(String),
    /// The store holds no app with this App ID.
    NotJoined,
    /// The backup's naming key could not be authenticated (Dispatch spec 12.4).
    BackupNamingKey,
    /// The call doesn't apply now: the text says why.
    NotNow(String),
    /// A value the protocol or the host gave breaks a rule: the text names it.
    Usage(String),
    /// A protocol of the app refuses the app's own certificate
    /// ([`super::Protocol::check_own_certificate`]): nothing was written.
    Certificate {
        /// The protocol's name.
        protocol: String,
        /// The rule the certificate breaks, without content.
        reason: String,
    },
    /// A restore in place ([`super::App::restore`]) would carry more of what the store
    /// holds of the earlier installation than one commit takes beside the backup, which
    /// fits on its own, built onto an empty store: the duty events not acknowledged and the
    /// protocol calls owed that the backup doesn't carry itself, counted here, and the rest
    /// of the state a restore in place keeps, such as deny entries beyond the backup's,
    /// recipient and message holds ([`super::App::hold_queued`], [`super::App::hold_message`]),
    /// deletion observations, put-back holds, kept record replacements, a refused
    /// certificate, and the hold the restore gives each message that store queued after the
    /// backup, which may be what doesn't fit when both counts are zero. Nothing was written.
    ///
    /// Restoring onto an empty store always works, since the backup fits on its own: the
    /// host clears the app's namespace itself, as no API of the app does that for it, and
    /// restores again. What only that store held is then gone, the messages it queued after
    /// the backup with it.
    ///
    /// To restore in place instead, the host first makes the store hold less, through the
    /// app loaded on it: it acknowledges the duty events it has acted on
    /// ([`super::App::ack_events`]), lets the protocol answer the owed calls, and delivers
    /// or withdraws the messages the store still queues ([`super::App::flush_outbox`],
    /// [`super::App::withdraw_queued`]), acknowledging their events. A message no longer
    /// queued needs no hold, and its sent copy or give-up mark stays in the store at no
    /// cost to the restore. Then it restores again.
    CarriedTooLarge {
        /// The duty events the store holds that the backup doesn't carry itself.
        duty_events: u64,
        /// The protocol calls the store owes, and a restore would owe again, that the
        /// backup doesn't carry itself.
        owed_calls: u64,
    },
    /// [`super::App::backup`] or [`super::App::backup_layered`] took no backup: the duty
    /// events the protocols haven't acknowledged, which every backup carries, don't fit the
    /// restore's one commit on a new device beside the rest of it (Dispatch spec 12.4). A duty
    /// can't be rebuilt from the service, so none is left out. Nothing was written. The host
    /// acknowledges the duty events its protocols have acted on ([`super::App::ack_events`]),
    /// then takes the backup again. It names the duty events a backup carries as such; the
    /// notices of dropped stored entries travel with their custody, and a backup too large
    /// for those is refused with the store's size refusal.
    DutiesTooLarge {
        /// The duty events the backup would carry.
        duty_events: u64,
    },
    /// [`super::App::queue_stored`] queued nothing: the message can no longer be delivered
    /// safely, or no longer fits. Nothing was written and no event raised.
    WontDeliver(WontDeliver),
    /// A write waits behind batches kept from earlier calls, which a write sends again
    /// first, one per call, and none of which it overtakes: its own batch is kept unsent
    /// behind them ([`AppError::Kept`]), to go after them. The host reads
    /// ([`super::App::receive`]), which sends the kept batches again oldest first, and finds
    /// its batch's fate with [`super::App::kept_batch`]. A batch that may wait is kept so
    /// without a resend of any ([`super::OpBatch::may_wait`]). Inside [`AppError::Ahead`]
    /// nothing of the write is kept.
    KeptBatchesAhead(KeptAhead),
    /// After a provider loss, the new service's deny list has no room for this app's deny
    /// entries: `over` of them don't fit, and the service merged nothing of the upload, or
    /// the app's own denials are more than any list holds and it sent nothing (Dispatch wire
    /// 7.4.14 "Lists"). No deny entry is dropped, since a dropped one could admit a peer the
    /// app's copy denies, and the app sends no kept peer before its deny entries. The
    /// recovery stays at its list step and runs it again at the next call. The host asks the
    /// user which peers to unblock ([`super::App::undeny`]), from
    /// [`super::App::recovery_deny_entries`] or the new service's deny list. With
    /// `lists.manage` each unblock frees one entry; with `lists.read` alone, one the new
    /// service already holds frees nothing.
    DenyListFull {
        /// How many of the app's new deny entries don't fit.
        over: u64,
    },
}

/// Why [`super::App::queue_stored`] queued nothing ([`Refusal::WontDeliver`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WontDeliver {
    /// Past the message's replay deadline, [`super::SENT_RETENTION_MS`] from its
    /// `created_at` less the clock tolerance, by the later of the device clock and a service
    /// time the app verified: a recipient that processed it may have forgotten the pair, and
    /// would process a copy as new (Dispatch spec 11).
    PastReplayWindow {
        /// The deadline, Unix milliseconds.
        until_ms: u64,
    },
    /// This app gave the message's delivery up already, and told the protocol so then
    /// ([`super::AppEvent::MessageUndelivered`] or [`super::AppEvent::DeliveryUnknown`]).
    GivenUp,
    /// Its outbox record is over the store's sizes.
    TooLarge,
}

/// The batch kept from an earlier call that a write waits behind ([`Refusal::KeptBatchesAhead`],
/// [`AppError::Ahead`]): the oldest, which goes first.
///
/// While its resend fails it blocks the batches behind it, since no write overtakes
/// another. That lasts at most until its answer window ends, [`super::KEPT_BATCH_ANSWER_MS`]
/// after its first send (`answer_until_ms`): past it no answer tells whether the Dispatch
/// applied it, so it isn't sent again, and goes, reported with its attempts
/// ([`super::AppEvent::KeptBatchDropped`]). Until then a host waits, and reads. One never
/// sent has no window: it goes at its first send that the Dispatch answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeptAhead {
    /// The oldest kept batch's ID ([`super::App::kept_batch`]).
    pub batch_id: [u8; 16],
    /// The time its first send was stamped at, service time in Unix milliseconds: at or
    /// before the send, and up to about a day before it, since a first send is stamped at a
    /// held service time while one under a day old is held (Dispatch spec 12.5 "Kept
    /// batches"). `None` while it was never sent.
    pub kept_since_ms: Option<u64>,
    /// When its answer window ends; `None` while it was never sent, which has no window.
    pub answer_until_ms: Option<u64>,
    /// How many batches are kept from earlier calls.
    pub kept: u64,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Stopped => f.write_str("the app stopped on an alarm"),
            Refusal::Paused => f.write_str(
                "another copy of the app took over: this one is paused until a restore on this device",
            ),
            Refusal::Left => f.write_str("the app left its identity or was removed"),
            Refusal::RecoveryRequired { generation } => write!(
                f,
                "the service requires recovery for generation {generation}"
            ),
            Refusal::Gone => f.write_str("the app isn't current any more, or its account is gone"),
            Refusal::Approval(why) => write!(f, "approval refused: {why}"),
            Refusal::NotJoined => f.write_str("no app with this App ID in the store"),
            Refusal::BackupNamingKey => f.write_str(
                "Cannot authenticate the backup's naming key. Use a backup carrying a signed part, ask the signer to issue the app's key bundle again, or recover with the identity key and approve the app again.",
            ),
            Refusal::NotNow(why) => write!(f, "not now: {why}"),
            Refusal::Usage(why) => write!(f, "usage: {why}"),
            Refusal::Certificate { protocol, reason } => {
                write!(
                    f,
                    "the protocol `{protocol}` refuses the certificate: {reason}"
                )
            }
            Refusal::WontDeliver(WontDeliver::PastReplayWindow { until_ms }) => {
                write!(
                    f,
                    "not queued: past the message's replay deadline, {until_ms}"
                )
            }
            Refusal::WontDeliver(WontDeliver::GivenUp) => {
                f.write_str("not queued: the message's delivery was given up")
            }
            Refusal::WontDeliver(WontDeliver::TooLarge) => {
                f.write_str("not queued: the message's outbox record is over the store's sizes")
            }
            Refusal::KeptBatchesAhead(ahead) => match ahead.kept_since_ms {
                Some(since) => write!(
                    f,
                    "kept behind {} batches kept from earlier calls, the oldest first sent at {since}",
                    ahead.kept
                ),
                None => write!(
                    f,
                    "kept behind {} batches kept from earlier calls, the oldest never sent",
                    ahead.kept
                ),
            },
            Refusal::DenyListFull { over } => write!(
                f,
                "the new service's deny list has no room for {over} of the app's deny entries"
            ),
            Refusal::DutiesTooLarge { duty_events } => write!(
                f,
                "the backup would carry {duty_events} duty events not acknowledged, more than \
                 one restore commit takes: acknowledge the duty events acted on, then back up again"
            ),
            Refusal::CarriedTooLarge {
                duty_events,
                owed_calls,
            } => write!(
                f,
                "the restore in place would carry {duty_events} duty events not acknowledged, \
                 {owed_calls} owed calls and the rest of the earlier installation's state, more \
                 than one commit takes beside the backup"
            ),
        }
    }
}

/// A failure of the app layer.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum AppError {
    /// The caller's new batch reached its first-handoff cutoff before sending. The
    /// client has durably retired it. No earlier body from this submission can apply.
    #[error("the batch expired before its first handoff and was retired")]
    ExpiredUnsent,
    /// An answer of the Dispatch, or a check of the base client, that failed. A `409
    /// conflict` and the like arrive here; the app decided what to do with it.
    #[error(transparent)]
    Dispatch(ClientError),
    /// The request didn't reach the Dispatch, or its answer didn't come back; it is resent
    /// with the same bytes.
    #[error(transparent)]
    Transport(TransportError),
    /// The push relay refused or failed a device registration (Dispatch spec 9 step 2).
    #[error(transparent)]
    PushRelay(#[from] super::push::PushRelayError),
    /// The host store failed. After [`StoreError::Unknown`] the app reads its state again
    /// before it goes on.
    #[error(transparent)]
    Store(StoreError),
    /// The protocol's own store failed in a callback the app must make, such as
    /// [`super::Protocol::provider_lost`]: the step waits, and the next call makes the
    /// callback again. The app's store didn't fail.
    #[error("the protocol's store failed: {}", .0.error())]
    Protocol(super::protocol::StoreFailure),
    /// Data from the network or the store that doesn't verify or doesn't read: the text
    /// names the rule.
    #[error("invalid data: {0}")]
    InvalidData(String),
    /// An alarm: the app stopped (Dispatch spec 3.6, 4.3, 10.1).
    #[error("alarm: {0}")]
    Alarm(Alarm),
    /// A rule of the app layer refused the call.
    #[error("refused: {0}")]
    Refused(Refusal),
    /// The Dispatch answers as for an account it doesn't host, an error the pinned service key
    /// didn't sign (an unsigned `404`), and the identity publishes no
    /// `identity.json`: the account may have been erased (Dispatch spec 12.7). Nothing
    /// authenticates an erasure, so the app waits: it takes the account as gone only once
    /// both hold at 5 tries at least 6 hours apart over 24 hours by its clock, then stops
    /// with [`super::AppEvent::AccountGone`]. Until then each read, and
    /// [`super::App::check_for_move`], counts a try and fails with this; `since_ms` is the
    /// first try of the wait, app clock. An answer the pinned key doesn't verify in any
    /// other case stays [`ClientError::BadServiceSignature`].
    ///
    /// It is an error, not a stopped read: nothing was read, and the app tries again at its
    /// next call, as for a service it can't reach. It is the app's own conclusion from the
    /// Dispatch's answer, the Homeserver and the wait it keeps (`erasing`), so it is an
    /// [`AppError`], not a [`ClientError`], which only says what one answer showed.
    #[error("the Dispatch doesn't answer as the account's, since {since_ms} (app clock)")]
    NotAnsweringAsAccount {
        /// The first try of the wait, app clock, in Unix milliseconds.
        since_ms: u64,
    },
    /// The call's own batch was signed and kept, and couldn't be settled now; `error` says
    /// why. Most often the network failed, or the Dispatch answered `429 rate_limited`,
    /// `503`, `410 moved`, `401 stale_timestamp` or `409 identity_needed`, or an answer
    /// didn't verify; also a refusal about the caller met before the batch was sent, such as `403
    /// cert_expired` on the service time read first, an alarm, or a failed commit after the
    /// batch was kept. The app sends it again, the same bytes, before its next write and at
    /// the start of its next read ([`super::App::submit_batch`], [`super::App::receive`]),
    /// once nothing holds it back, and the Dispatch answers a batch it applied with its
    /// original proofs (Dispatch wire 6.4 step 5), so the caller doesn't build it again: what
    /// the batch settles is committed when that answer comes.
    ///
    /// The store decides it: a call of [`super::App::submit_batch`] or
    /// [`super::App::write_claim`], or one that writes through them such as
    /// [`super::App::put_record`], fails with this exactly when its own batch is still kept
    /// under `opq/` when it returns. Any other error means the batch isn't kept: it was
    /// never signed or stored, a batch kept from an earlier call couldn't be sent first
    /// ([`AppError::Ahead`]), or it was refused for good and dropped. When the store can't
    /// be read to tell, the call fails with that store error, bare: whether the batch is
    /// kept can't be told then, and a kept one goes again with the next write or read.
    /// Other calls keep their own signed artifacts elsewhere and may fail bare after keeping
    /// one: [`super::App::rotate`] its receive key registration, a join its batch, and the
    /// delivery of the app record its batch; each is sent again by itself (`STATE.md`).
    /// [`AppError::code`] and [`AppError::unkept`] see through this variant.
    #[error("the batch is kept, to be sent again: {error}")]
    Kept {
        /// The batch's ID, under which it is kept.
        batch_id: [u8; 16],
        /// Why it couldn't be settled now.
        error: Box<AppError>,
    },
    /// A write's resend of the oldest batch kept from an earlier call failed with `error`,
    /// on the network or the Dispatch, other than `410 moved`: nothing of the write was kept
    /// or sent, since no write overtakes a kept batch. `ahead` names that batch and how long
    /// it has been kept ([`KeptAhead`]). A batch that may wait fails with this too when it was
    /// built before what a kept one writes and any is left after the resend, also when that
    /// passed, or ended in `410 moved` ([`super::OpBatch::may_wait`]).
    /// [`AppError::code`] and [`AppError::unkept`] see through this variant.
    #[error("a batch kept from an earlier call is ahead and couldn't be sent: {error}")]
    Ahead {
        /// The kept batch ahead.
        ahead: KeptAhead,
        /// Why its resend failed, or [`Refusal::KeptBatchesAhead`] when it wasn't sent.
        error: Box<AppError>,
    },
}

impl AppError {
    /// The error code of an answer of the Dispatch, also of one that left the call's batch
    /// kept ([`AppError::Kept`]).
    pub fn code(&self) -> Option<ErrorCode> {
        match self.unkept() {
            AppError::Dispatch(error) => error.code(),
            _ => None,
        }
    }

    /// The text of the error code [`AppError::code`] names, for a log: also of a code this
    /// client doesn't know ([`ClientError::UnknownCode`]), which that leaves out.
    pub fn code_text(&self) -> Option<&str> {
        match self.unkept() {
            AppError::Dispatch(error) => error.code_text(),
            _ => None,
        }
    }

    /// The wait a Dispatch asks for that answered `429 rate_limited`, or an unknown code that asks
    /// to try again later (Dispatch wire 7.6): from `now`, by the device clock. An answer given
    /// before the body was read asks for one too, though it is final for nothing (Dispatch wire
    /// 7.1). Zero seconds are no wait.
    pub(super) fn asked_wait(&self, now: u64) -> Option<Range<u64>> {
        let AppError::Dispatch(answer) = self else {
            return None;
        };
        let seconds = match answer {
            ClientError::BodyUnread {
                code: ErrorCode::RateLimited,
                retry_after,
                ..
            } => *retry_after,
            ClientError::Dispatch { retry_after, .. }
            | ClientError::UnknownCode { retry_after, .. } => {
                let asks = answer.retry() == Some(Retry::AfterRetryAfter);
                retry_after.filter(|_| asks)
            }
            _ => None,
        };
        let wait_ms = seconds?.saturating_mul(1000);
        (wait_ms > 0).then(|| now..now.saturating_add(wait_ms))
    }

    /// [`AppError::code_text`], and the code of an answer given before the body was read
    /// ([`ClientError::BodyUnread`]): what an app that waits after the error waits for.
    pub(super) fn waited_code(&self) -> Option<&str> {
        match self.unkept() {
            AppError::Dispatch(ClientError::BodyUnread { code, .. }) => Some(code.as_str()),
            _ => self.code_text(),
        }
    }

    /// The error, without the [`AppError::Kept`] or [`AppError::Ahead`] around it.
    pub fn unkept(&self) -> &AppError {
        match self {
            AppError::Kept { error, .. } | AppError::Ahead { error, .. } => error.unkept(),
            other => other,
        }
    }

    /// Whether the app ended the request itself for a call that waits
    /// ([`super::App::reads_give_way_to`]). That is the app's own doing: it tells nothing of any
    /// server, and is no answer that a step could go on with.
    pub(super) fn gave_way(&self) -> bool {
        matches!(self.unkept(), Self::Transport(TransportError::GaveWay))
    }

    /// Whether the request failed on its way, so that it may pass later unchanged. One the app
    /// ended itself ([`AppError::gave_way`]) didn't fail. A step that goes on without an answer it
    /// can't get now asks this, so an ended request is the call's error there.
    pub(super) fn failed_on_the_way(&self) -> bool {
        matches!(self, Self::Transport(error) if *error != TransportError::GaveWay)
    }

    /// Whether the Dispatch refused the request, or it failed on its way
    /// ([`AppError::failed_on_the_way`]).
    pub(super) fn refused_or_failed(&self) -> bool {
        matches!(self, Self::Dispatch(_)) || self.failed_on_the_way()
    }

    /// The ID of the call's own batch, when the call kept it ([`AppError::Kept`]).
    pub fn kept_batch(&self) -> Option<[u8; 16]> {
        match self {
            AppError::Kept { batch_id, .. } => Some(*batch_id),
            _ => None,
        }
    }

    /// `error` of a call whose own batch `batch_id` was kept, given whether the store still
    /// keeps it: [`AppError::Kept`] when it does, `error` as it is when it doesn't.
    pub(crate) fn kept_or(batch_id: [u8; 16], error: AppError, still_kept: bool) -> AppError {
        if still_kept {
            AppError::Kept {
                batch_id,
                error: Box::new(error),
            }
        } else {
            error
        }
    }
}

/// Where the service made a refusal for good of a batch sent again (Dispatch wire 6.4), which
/// decides what the refusal tells of the batch. A batch whose ID the service holds is
/// answered at the batch ID lookup (step 5), by its original proofs or `409 conflict`,
/// before any later check; what comes before that lookup tells nothing of whether it was
/// applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RefusalPlace {
    /// At or after the batch ID lookup: the batch was never applied. `409 conflict` (step
    /// 5, or a condition or rule at steps 8 and 9), `409 stale_generation` (step 6), `403
    /// permission_missing` (step 9), `409 stale_epoch` (a sealed field's rule, step 9),
    /// `429 quota_exceeded` (step 9).
    AfterLookup,
    /// Before the lookup, about the caller: every request the app sends gets it until
    /// something outside the batch changes, so it tells nothing of the batch, which stays
    /// kept, the same bytes, and is handled as the same answer to any request.
    /// Authentication's `401 bad_signature`, `401 stale_timestamp`, `403 not_current`, `403
    /// cert_expired`, `410 moved` and `503 staged` (Dispatch wire 7.2, 7.3), and `403
    /// not_admitted` (step 1, a caller of another identity, decided from the request's
    /// identity and the account, not from the batch). `410 moved` is the one of these that
    /// lets feed reads go on (Dispatch wire 7.3 step 8); that is fine: during a freeze every
    /// write is refused, the cursor move included, so the feed can't advance at that
    /// service with or without a kept effect in front of it, and stopping the read at the
    /// `410` and having the move carry the effect across loses nothing.
    ///
    /// `401 stale_timestamp`, `410 moved` and `503 staged` are listed for completeness: they
    /// never reach [`refused_at`], since [`refused_for_good`] leaves them out (their Retry is
    /// not "No"), and they are retried as any transient answer is, the batch kept as it is.
    Caller,
    /// Before the lookup, about these bytes: the same bytes get the same answer, so the
    /// batch is never answered and is handled at once as one kept past the window: an
    /// effect's entry stored as uncertain, a batch dropped with its attempts. It is
    /// uncertain, not refused: a batch applied under an earlier service can be refused for
    /// its shape by a later one. `400` (steps 2 to 4), a body over its call's cap, which the
    /// client refuses before sending it as `413 too_large` (step 2; the Dispatch's own answer
    /// there comes before it reads the body, so it binds no body and is final for nothing),
    /// and every code not classified above.
    ///
    /// `400`, `413 too_large` and `404 not_found` also come from step 9, an operation's
    /// shape or its rules (an invite code not held), after the lookup, which would prove the
    /// batch never applied. The answer can't tell them apart from the request's: its body
    /// is the code, a message that isn't normative, and `current`, which none of them
    /// carries, with no operation named (Dispatch wire 7.6). So they are taken as before the
    /// lookup, the weaker reading: the entry is stored as uncertain where it was in fact
    /// refused.
    ///
    /// Step 9 also answers about the bytes with codes this takes as about the caller: `401
    /// bad_signature` for a `key_bundle.put` bundle, for an `app.put` record and for a
    /// `receive_key.put` record that don't verify, and `403 not_current` for an `app.put`
    /// whose certificate isn't the one `identity.json` lists. A `key_bundle.put` never
    /// reaches an app's batch: it is the signer's, and step 9 checks permission (`403
    /// permission_missing`) before shape. The caller's own `app.put` is checked at
    /// authentication, before the lookup, where such a refusal is about the caller: any
    /// batch carrying it is authenticated against that record, the batch's first `app.put`
    /// naming the caller (Dispatch wire 7.2, 6.4 step 7). The app's own `app.put` and
    /// `receive_key.put` go in batches of their own, sent again by their own steps
    /// (joining, the record's delivery, a registration, a move's or a loss's
    /// re-registration), never through a kept effect or a kept batch, whose answers this
    /// classifies. A protocol's effect and a host's batch may carry none of them
    /// (`refuse_lifecycle_ops`), which is what makes [`RefusalPlace::Caller`] safe until
    /// the wire's answers name the operation: otherwise one refused at step 9 would be held
    /// here as about the caller until the window ends.
    Bytes,
}

/// The place of a refusal for good of a batch sent again ([`RefusalPlace`]).
pub(crate) fn refusal_place(code: ErrorCode) -> RefusalPlace {
    match code {
        ErrorCode::Conflict
        | ErrorCode::StaleGeneration
        | ErrorCode::PermissionMissing
        | ErrorCode::StaleEpoch
        | ErrorCode::QuotaExceeded => RefusalPlace::AfterLookup,
        ErrorCode::BadSignature
        | ErrorCode::StaleTimestamp
        | ErrorCode::NotCurrent
        | ErrorCode::CertExpired
        | ErrorCode::Moved
        | ErrorCode::Staged
        | ErrorCode::NotAdmitted => RefusalPlace::Caller,
        _ => RefusalPlace::Bytes,
    }
}

/// The place of an error that refuses a batch for good; `None` for any other error.
pub(crate) fn refused_at(error: &AppError) -> Option<RefusalPlace> {
    refused_for_good(error).map(refusal_place)
}

/// Whether `error` says the request never left: the transport made no connection, or
/// refused the origin ([`TransportError::Connect`], [`TransportError::Refused`]). Any other
/// failure may have reached the Dispatch.
pub(crate) fn never_left(error: &AppError) -> bool {
    matches!(
        error.unkept(),
        AppError::Transport(TransportError::Connect(_) | TransportError::Refused(_))
    )
}

/// Whether the Dispatch refused these exact bytes for good, so that sending them again can't
/// pass (Dispatch spec 6.4): the Retry column says "No", or allows the call only once it is
/// built again (after re-reading, with the key bundle, signed again or sealed again), or the
/// batch met a full limit (`429 quota_exceeded`). That one could pass once the limit frees,
/// but often only a later write of this identity frees it, so the batch is over rather than
/// held in front of that write: limits are checked after the batch ID (Dispatch wire 6.4 steps
/// 5 and 9), so it was never applied (Dispatch spec 6.4 "Full limits"). Every other failure
/// may pass with the same bytes later: `429 rate_limited`, `503`, `401 stale_timestamp` (the
/// request is signed again, the body isn't), `409 identity_needed`, `410 moved`, a
/// transport failure, an answer whose signature didn't verify or that didn't read, which
/// may not be the service's (Dispatch wire 2.1, 7.1), or one given before the body was read
/// ([`ClientError::BodyUnread`]), which may answer other bytes. An answer with a code this
/// client doesn't know ([`ClientError::UnknownCode`]) is final for no bytes, whatever its
/// status (Dispatch wire 7.6): where the service refused isn't known, so a batch it answers
/// stays kept, as on a refusal about the caller ([`RefusalPlace::Caller`]). Only a
/// [`ClientError::Dispatch`] is final: an answer that verified with the request as sent, its
/// body included (Dispatch wire 7.1, 7.6); and a body over its call's cap, which the client
/// refuses before sending it ([`ClientError::BodyOverCap`]), as `413 too_large`.
pub(crate) fn refused_for_good(error: &AppError) -> Option<ErrorCode> {
    // A body over its call's cap, refused before it was sent: the same bytes are refused
    // every time, as the Dispatch's `413 too_large` refuses them (Dispatch wire 7.1).
    if let AppError::Dispatch(ClientError::BodyOverCap { .. }) = error {
        return Some(ErrorCode::TooLarge);
    }
    let AppError::Dispatch(ClientError::Dispatch { code, .. }) = error else {
        return None;
    };
    match code.retry() {
        Retry::No
        | Retry::AfterReread
        | Retry::AfterKeyBundle
        | Retry::AfterResigning
        | Retry::AfterResealing
        | Retry::WhenLimitFrees => Some(*code),
        Retry::WithNewTimestamp
        | Retry::AfterDeliveringIdentity
        | Retry::AtNextService
        | Retry::AfterRetryAfter
        | Retry::Yes
        | Retry::HeldForNextGeneration => None,
    }
}

impl From<ClientError> for AppError {
    fn from(error: ClientError) -> Self {
        match error {
            ClientError::DisplayReadPending => {
                Refusal::NotNow("the display read is awaiting its original response".into()).into()
            }
            ClientError::OwnRecoveryRequired { generation } => {
                Refusal::RecoveryRequired { generation }.into()
            }
            ClientError::Transport(error) => AppError::Transport(error),
            other => AppError::Dispatch(other),
        }
    }
}

impl From<TransportError> for AppError {
    fn from(error: TransportError) -> Self {
        AppError::Transport(error)
    }
}

impl From<StoreError> for AppError {
    fn from(error: StoreError) -> Self {
        AppError::Store(error)
    }
}

impl From<BatchError> for AppError {
    fn from(error: BatchError) -> Self {
        AppError::Store(error.into())
    }
}

impl From<pubky_dispatch_core::Error> for AppError {
    fn from(error: pubky_dispatch_core::Error) -> Self {
        AppError::InvalidData(error.to_string())
    }
}

impl From<Refusal> for AppError {
    fn from(refusal: Refusal) -> Self {
        AppError::Refused(refusal)
    }
}

impl From<Alarm> for AppError {
    fn from(alarm: Alarm) -> Self {
        AppError::Alarm(alarm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{SentRequest, check_response};
    use crate::transport::{Header, Request, Response};
    use pubky_dispatch_core::chain::ChainError;
    use pubky_dispatch_core::http::{ResponseParts, header, sign_response};

    /// The answer `code` to a request, signed with the service key over `answered`'s
    /// request as received, its body field the body's hash where `body_read`, checked
    /// against the request the client sent.
    fn checked_refusal(code: ErrorCode, body_read: bool, answered: &str) -> AppError {
        let key = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let request = |path: &str| Request {
            method: "POST".into(),
            origin: "https://dispatch.example".into(),
            path_and_query: path.into(),
            headers: vec![Header::new(header::SIGNATURE, "c2ln")],
            body: b"{}".to_vec(),
            timeout: crate::transport::TimeoutClass::Bulk,
        };
        let body = serde_json::json!({ "code": code.as_str(), "message": "m" })
            .to_string()
            .into_bytes();
        let time = "2026-01-01T00:00:00.000Z";
        let signature = sign_response(
            &key,
            &ResponseParts {
                status: code.status(),
                request: SentRequest::of(&request(answered)).received(body_read),
                server_time: time,
                head: None,
                body: &body,
            },
        );
        let response = Response {
            status: code.status(),
            headers: vec![
                Header::new(
                    header::SERVICE_SIGNATURE,
                    &pubky_dispatch_core::enc::b64(&signature),
                ),
                Header::new(header::SERVER_TIME, time),
            ],
            body,
        };
        let sent = SentRequest::of(&request("/v1/x/ops"));
        check_response(&key.verifying_key().to_bytes(), &[1; 32], &sent, &response)
            .unwrap_err()
            .into()
    }

    /// `code` refuses for good only an answer that binds the request as sent, its body
    /// included: the same answer over the empty body field, or to another request, doesn't
    /// (Dispatch wire 7.1, 7.6).
    fn final_only_with_the_full_binding(code: ErrorCode) {
        assert_eq!(
            refused_for_good(&checked_refusal(code, true, "/v1/x/ops")),
            Some(code)
        );
        assert_eq!(
            refused_for_good(&checked_refusal(code, false, "/v1/x/ops")),
            None
        );
        assert_eq!(
            refused_for_good(&checked_refusal(code, true, "/v1/x/ops?x=1")),
            None
        );
    }

    macro_rules! final_refusals {
        ($($name:ident => $code:ident),* $(,)?) => {
            $(
                #[test]
                fn $name() {
                    final_only_with_the_full_binding(ErrorCode::$code);
                }
            )*
        };
    }

    final_refusals! {
        test_refused_for_good_bad_request_needs_the_full_binding => BadRequest,
        test_refused_for_good_bad_signature_needs_the_full_binding => BadSignature,
        test_refused_for_good_not_admitted_needs_the_full_binding => NotAdmitted,
        test_refused_for_good_permission_missing_needs_the_full_binding => PermissionMissing,
        test_refused_for_good_not_current_needs_the_full_binding => NotCurrent,
        test_refused_for_good_cert_expired_needs_the_full_binding => CertExpired,
        test_refused_for_good_not_found_needs_the_full_binding => NotFound,
        test_refused_for_good_stale_identity_needs_the_full_binding => StaleIdentity,
        test_refused_for_good_too_large_needs_the_full_binding => TooLarge,
        test_refused_for_good_conflict_needs_the_full_binding => Conflict,
        test_refused_for_good_stale_epoch_needs_the_full_binding => StaleEpoch,
        test_refused_for_good_stale_generation_needs_the_full_binding => StaleGeneration,
        test_refused_for_good_stale_key_needs_the_full_binding => StaleKey,
        test_refused_for_good_quota_exceeded_needs_the_full_binding => QuotaExceeded,
    }

    #[test]
    fn test_refused_for_good_members_are_the_final_codes() {
        // Every code `refused_for_good` takes has its test above.
        let tested = [
            ErrorCode::BadRequest,
            ErrorCode::BadSignature,
            ErrorCode::NotAdmitted,
            ErrorCode::PermissionMissing,
            ErrorCode::NotCurrent,
            ErrorCode::CertExpired,
            ErrorCode::NotFound,
            ErrorCode::StaleIdentity,
            ErrorCode::TooLarge,
            ErrorCode::Conflict,
            ErrorCode::StaleEpoch,
            ErrorCode::StaleGeneration,
            ErrorCode::StaleKey,
            ErrorCode::QuotaExceeded,
        ];
        for code in ErrorCode::ALL {
            let error = AppError::Dispatch(ClientError::Dispatch {
                status: code.status(),
                code,
                message: "m".into(),
                current: serde_json::Value::Null,
                known_version: None,
                retry_after: None,
                head_present: false,
            });
            assert_eq!(
                refused_for_good(&error).is_some(),
                tested.contains(&code),
                "{code}"
            );
        }
    }

    #[test]
    fn test_refused_for_good_takes_a_body_over_its_cap() {
        // Refused before it was sent: the same bytes are over the cap every time.
        let error = AppError::Dispatch(ClientError::BodyOverCap { cap: 16 });
        assert_eq!(refused_for_good(&error), Some(ErrorCode::TooLarge));
        assert_eq!(refused_at(&error), Some(RefusalPlace::Bytes));
    }

    #[test]
    fn test_app_error_maps_client_failures() {
        let transport: AppError = ClientError::Transport(TransportError::Timeout).into();
        assert_eq!(transport, AppError::Transport(TransportError::Timeout));
        let unpinned: AppError = ClientError::Unpinned.into();
        assert!(matches!(
            unpinned,
            AppError::Dispatch(ClientError::Unpinned)
        ));
        assert_eq!(unpinned.code(), None);
        let chain: AppError = ClientError::Chain(ChainError::Proof("x".into())).into();
        assert!(matches!(chain, AppError::Dispatch(ClientError::Chain(_))));
    }

    fn answer(code: ErrorCode) -> AppError {
        AppError::Dispatch(ClientError::Dispatch {
            status: code.status(),
            code,
            message: String::new(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: None,
            head_present: false,
        })
    }

    /// An answer with a code no version of this client knows.
    fn unknown(status: u16) -> AppError {
        AppError::Dispatch(ClientError::UnknownCode {
            status,
            code: "teapot".into(),
            retry_after: None,
        })
    }

    #[test]
    fn test_unknown_code_is_final_for_nothing() {
        // Whatever its status: it tells nothing of an earlier send of the same bytes
        // (Dispatch wire 7.6).
        for status in [400, 403, 404, 408, 409, 425, 429, 500, 503] {
            let error = unknown(status);
            assert_eq!(refused_for_good(&error), None, "{status}");
            assert_eq!(refused_at(&error), None, "{status}");
            assert_eq!(error.code(), None, "{status}");
            assert_eq!(error.code_text(), Some("teapot"), "{status}");
            let kept = AppError::Kept {
                batch_id: [1; 16],
                error: Box::new(error),
            };
            assert_eq!(kept.code_text(), Some("teapot"), "{status}");
        }
        assert_eq!(answer(ErrorCode::Moved).code_text(), Some("moved"));
    }

    #[test]
    fn test_refused_for_good_keeps_what_may_pass_unchanged() {
        for code in [
            ErrorCode::RateLimited,
            ErrorCode::Unavailable,
            ErrorCode::Staged,
            ErrorCode::StaleTimestamp,
            ErrorCode::IdentityNeeded,
            ErrorCode::Moved,
        ] {
            assert_eq!(refused_for_good(&answer(code)), None, "{code}");
        }
        for code in [
            ErrorCode::BadRequest,
            ErrorCode::PermissionMissing,
            ErrorCode::NotCurrent,
            ErrorCode::Conflict,
            ErrorCode::StaleEpoch,
            ErrorCode::StaleGeneration,
            ErrorCode::TooLarge,
            ErrorCode::QuotaExceeded,
        ] {
            assert_eq!(refused_for_good(&answer(code)), Some(code), "{code}");
        }
        for error in [
            AppError::Dispatch(ClientError::BadServiceSignature { status: 502 }),
            AppError::Dispatch(ClientError::InvalidResponse("x".into())),
            AppError::Transport(TransportError::Timeout),
        ] {
            assert_eq!(refused_for_good(&error), None, "{error:?}");
        }
        // An answer given before the body was read binds the request without its body: it
        // is final for nothing, whatever its code (Dispatch wire 7.1).
        for (status, code) in [
            (413, ErrorCode::TooLarge),
            (404, ErrorCode::NotFound),
            (429, ErrorCode::RateLimited),
        ] {
            let error = AppError::Dispatch(ClientError::BodyUnread {
                status,
                code,
                retry_after: None,
            });
            assert_eq!(refused_for_good(&error), None, "{code}");
            assert_eq!(refused_at(&error), None, "{code}");
        }
    }

    /// Also one that didn't read the body asks for a wait, and none is too long to count with.
    #[test]
    fn test_asked_wait_is_the_retry_after_of_a_rate_limit() {
        let unread = |status, code| {
            AppError::Dispatch(ClientError::BodyUnread {
                status,
                code,
                retry_after: Some(5),
            })
        };
        let read = |code, retry_after| {
            AppError::Dispatch(ClientError::Dispatch {
                status: 429,
                code,
                message: String::new(),
                current: serde_json::Value::Null,
                known_version: None,
                retry_after,
                head_present: false,
            })
        };
        let limited = ErrorCode::RateLimited;
        for (error, wait) in [
            (read(limited, Some(5)), Some(7..5_007)),
            (read(limited, Some(u64::MAX)), Some(7..u64::MAX)),
            (read(limited, None), None),
            (read(limited, Some(0)), None),
            (read(ErrorCode::QuotaExceeded, Some(5)), None),
            (unread(429, limited), Some(7..5_007)),
            (unread(413, ErrorCode::TooLarge), None),
            (AppError::Transport(TransportError::Timeout), None),
        ] {
            assert_eq!(error.asked_wait(7), wait, "{error:?}");
        }
    }

    #[test]
    fn test_alarm_text_names_the_rule_only() {
        let alarm = Alarm::ServiceTimeBackwards {
            highest: 5,
            signed: 3,
        };
        assert_eq!(alarm.to_string(), "the service signed time 3 after 5");
        assert!(
            AppError::Alarm(Alarm::Equivocation { version: 2 })
                .to_string()
                .contains("version 2")
        );
        assert!(
            AppError::Refused(Refusal::Stopped)
                .to_string()
                .contains("stopped")
        );
    }
}
