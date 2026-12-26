//! The signer's error type.
//!
//! Every failure has a typed variant, so a host can tell a refusal it shows the user from a
//! key or storage failure it reports. Messages name the rule that failed and never carry a
//! secret, and they don't repeat the text of a document or request that failed a check.

use pubky_dispatch_client::{ClientError, StoreError, TransportError};
use pubky_dispatch_core::records::AppRequestStep;

use crate::alert::Alert;
use crate::key::KeyError;
use crate::protocol::ProtocolError;

/// A failure of the signer.
#[derive(Debug, thiserror::Error, Clone, PartialEq)]
#[non_exhaustive]
pub enum SignerError {
    /// The identity key couldn't be loaded, stored or used.
    #[error("identity key: {0}")]
    Key(#[from] KeyError),
    /// The one-time key of a take-over couldn't be loaded or deleted, or isn't the one the
    /// hand-over is sealed to (Dispatch wire 3.12).
    #[error("one-time hand-over key: {0}")]
    HandoverKey(#[source] KeyError),
    /// A rule refused what was asked: the signer shows the user why.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// A protocol the host registered is malformed, or gave the signer something the Dispatch's
    /// rules don't allow. This is a fault of the host's set-up, not of the request.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// Data that didn't verify or parse, such as a document from the network.
    #[error("invalid data: {0}")]
    InvalidData(#[source] pubky_dispatch_core::Error),
    /// A call to the Dispatch failed. A call that may not have arrived is resent with the same
    /// bytes by [`crate::Signer::resume`].
    #[error(transparent)]
    Dispatch(#[from] ClientError),
    /// The identity's Homeserver couldn't be read or written.
    #[error("homeserver: {0}")]
    Homeserver(TransportError),
    /// The host's store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Reading or constructing the signer's local records failed.
    #[error("signer records: {0}")]
    Records(#[from] RecordsFault),
    /// A signed artifact kept in the signer's records no longer verifies or parses.
    /// This is distinct from invalid caller input or an invalid network answer.
    #[error("stored signer data: {0}")]
    StoredData(#[source] pubky_dispatch_core::Error),
    /// Another install is the identity's signer, as the newest `identity.json` or the backup
    /// names it, so this one signs nothing until the user has it take over (Dispatch spec 4.3,
    /// 12.8): [`crate::Signer::restore`], from the backup, or with the key alone when the
    /// backup is missing, unreadable or stale ([`crate::Signer::survey_key_recovery`]).
    #[error("another install is the identity's signer")]
    NotNamed {
        /// That install's signer ID.
        install: [u8; 16],
    },
    /// A rollback or an equivocation: the signer shows it to the user instead of building on
    /// it (Dispatch spec 4.3, Dispatch wire 3.3 "Never back").
    #[error("alarm: {0:?}")]
    Alarm(Alert),
    /// The hand-over took effect: the Dispatch holds the version after the one handed over,
    /// naming `install`, so this install deleted the identity key and its records (Dispatch
    /// wire 3.12, Dispatch spec 12.8). That install is the hand-over's target, or one that
    /// restored the target's backup in the meantime: the Dispatch's copy can't tell them apart.
    #[error("the identity was handed over, and this install deleted its key and records")]
    HandedOver {
        /// The signer ID the Dispatch's copy names.
        install: [u8; 16],
    },
}

impl SignerError {
    /// Whether this is the service's answer that it holds another account of the identity
    /// than the records name ([`ClientError::is_creation_conflict`]): no answer to what was
    /// asked, so no step goes on past it as past a failed request (Dispatch spec 12.8).
    pub(crate) fn is_creation_conflict(&self) -> bool {
        matches!(self, Self::Dispatch(error) if error.is_creation_conflict())
    }
}

impl From<pubky_dispatch_core::Error> for SignerError {
    fn from(error: pubky_dispatch_core::Error) -> Self {
        match error {
            pubky_dispatch_core::Error::LaterVersion(_) => Refusal::WrittenByLaterVersion.into(),
            error => Self::InvalidData(error),
        }
    }
}

/// Which of the signer's two atomic local records could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignerRecord {
    /// The signer's state.
    State,
    /// The exact flow kept for retry.
    Flow,
}

/// A failure of the signer's local record format or of constructing its next write.
///
/// A failed host read or commit is instead [`SignerError::Store`]. A refused write or
/// internal invariant does not mean the existing records can be discarded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RecordsFault {
    /// A current local record could not be decoded. No stored value appears in the error.
    #[error("{record:?} cannot be decoded at line {line} column {column}")]
    Undecodable {
        /// The record being read.
        record: SignerRecord,
        /// The decoder's one-based line.
        line: usize,
        /// The decoder's column.
        column: usize,
    },
    /// The state is of another format version than this signer's, such as one a later version
    /// wrote. Never set up or restored over, and no damage: every call refuses it and changes
    /// nothing, and the user updates the app, which then opens it (Dispatch spec 12.8).
    #[error("invalid state header")]
    InvalidHeader,
    /// The state belongs to a different identity than its namespace. Never set up over: this
    /// identity is restored, or set up on a separate, empty store.
    #[error("state belongs to another identity")]
    OtherIdentity,
    /// A flow is present without the state committed together with it.
    #[error("flow without state")]
    Incomplete,
    /// A stored signer record breaks a binding checked before every write.
    #[error("stored signer state is damaged: {0}")]
    Damaged(&'static str),
    /// The bounded write batch refused a write before calling the host store.
    #[error("{0}")]
    WriteRefused(pubky_dispatch_client::store::BatchError),
    /// Serializing a local record or signed artifact failed.
    #[error("records cannot be encoded")]
    Encode,
    /// An internal requirement failed; this is not evidence of unreadable stored data.
    #[error("{0}")]
    Invariant(&'static str),
}

/// A body a version of `identity.json` or an enrollment must fit in (Dispatch wire 3.3, 3.7, 7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SizedBody {
    /// Its delivery, `PUT /identity`.
    Delivery,
    /// An enrollment, `POST /enroll` (a future move's carrying the document, or a provider-loss
    /// enrollment carrying its tombstones).
    Enrollment,
}

impl std::fmt::Display for SizedBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Delivery => "delivery",
            Self::Enrollment => "enrollment",
        })
    }
}

/// A rule of the Dispatch or of a protocol said no.
///
/// The `Display` text names the rule only. The fields carry what a host shows the user, such as
/// the scopes no registered protocol owns.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// The scopes break the Dispatch's scope rule: at most 32, each a name or `name:<sub>`, each
    /// once, and never a name beside one of its own sub-scopes (Dispatch spec 3.3, Dispatch wire
    /// 3.1). The reason is the core's, naming the part of the rule that failed.
    #[error("refused: {0}")]
    Scopes(String),
    /// Scopes whose names no registered protocol owns (Dispatch wire 3.9 step 1). The host tells
    /// the user which protocol support is missing.
    #[error("refused: {} scope(s) that no registered protocol owns", scopes.len())]
    UnknownScopes {
        /// The scopes, in the order they were asked for.
        scopes: Vec<String>,
    },
    /// A protocol's own rule on its scopes, or on its grant paths, refused them (Dispatch spec 1,
    /// 3.4).
    #[error("refused by the rules of protocol {protocol}: {reason}")]
    ProtocolRule {
        /// The protocol's name.
        protocol: String,
        /// The protocol's reason.
        reason: String,
    },
    /// A scope only one app at a time may hold, as its protocol says
    /// ([`crate::Protocol::one_app`]), is in the certificate the newest `identity.json` lists
    /// for another app (Dispatch spec 3.3, Dispatch wire 3.9 step 7). It is free once a version
    /// no longer lists that app, or lists a certificate without the scope for it.
    #[error("refused: a scope only one app at a time may hold, and another app holds it")]
    ScopeTaken {
        /// The scope, the first of the request's that is taken.
        scope: String,
        /// The app that holds it.
        app_id: [u8; 16],
    },
    /// A decline of a path that isn't one the user may decline: only a path a protocol added
    /// to the app's grant, and the app asks for, is (Dispatch spec 3.4, Dispatch wire 3.9). The
    /// app's record and backup paths never are.
    #[error("refused: a path the user can't decline")]
    NotDeclinable {
        /// The path.
        path: String,
    },
    /// The app request fails a check of Dispatch wire 3.9.
    #[error("refused: {reason}")]
    AppRequest {
        /// The step that refused it. At [`AppRequestStep::AppLimit`] the request itself is
        /// sound and the list of apps is full.
        step: AppRequestStep,
        /// The rule that failed, as the core names it.
        reason: String,
    },
    /// The effective authority of a previously confirmed app request has changed
    /// (Dispatch spec 12.1). Show the current terms and obtain a new confirmation.
    #[error("refused: the app approval terms changed")]
    ApprovalChanged,
    /// The app isn't listed in the newest `identity.json`, so it has no certificate to renew.
    #[error("refused: the app isn't listed")]
    NotListed,
    /// The approval's version is delivered, but its claim is held: the Dispatch isn't confirmed
    /// to hold the signer's newest version since a rollback or an equivocation, named here
    /// when its alert is still held ([`crate::Signer::clear_alert`]).
    #[error("refused: the claim is held until the Dispatch is confirmed")]
    ClaimHeld {
        /// The rollback or equivocation alert behind it, if still held.
        alert: Option<crate::alert::Alert>,
    },
    /// The app hasn't joined: the Dispatch holds no record of it, so it takes no certificate or
    /// bundle for it yet (Dispatch wire 6.2, spec 12.1 step 2).
    #[error("refused: the app hasn't joined the Dispatch")]
    NotJoined,
    /// The store already holds this identity's signer records, so it isn't set up again.
    #[error("refused: the signer is already set up for this identity")]
    AlreadySetUp,
    /// This install's records are behind a newer `identity.json` it signed itself, so it
    /// signs nothing until they are restored (Dispatch wire 3.13): [`crate::Signer::restore`],
    /// from the signer backup, or with the key alone when the backup is missing, unreadable
    /// or stale ([`crate::Signer::survey_key_recovery`]).
    #[error("refused: this install's records are behind its own version {version}")]
    RecordsBehind {
        /// The newer version.
        version: u64,
    },
    /// That App ID is revoked, being revoked, or seen departing: it gets no new certificate
    /// or key (Dispatch spec 12.2).
    #[error("refused: the App ID is revoked or being revoked")]
    CutOff,
    /// This install is handing the identity over to the app `to_app`: it signs nothing but
    /// the abort until the hand-over takes effect or is aborted (Dispatch wire 3.12).
    #[error("refused: the identity is being handed over")]
    HandingOver {
        /// The new signer's App ID.
        to_app: [u8; 16],
    },
    /// The device clock and the Dispatch's signed time differ by more than the clock tolerance
    /// (Dispatch spec 10.1): a certificate would be stamped with a time the Dispatch doesn't
    /// share, so none is issued or renewed until they agree.
    #[error("refused: the device clock is off the Dispatch's time")]
    ClockOff {
        /// The device clock, in Unix milliseconds.
        device_ms: u64,
        /// The Dispatch's signed time, in Unix milliseconds.
        dispatch_ms: u64,
    },
    /// The version or enrollment would not fit `body`'s cap: a delivery (`PUT /identity`'s body
    /// cap), or an enrollment (`POST /enroll`'s) (Dispatch spec 12.5, 12.6, 19 question 26;
    /// Dispatch wire 3.3, 3.7, 7.1). Every non-removal version is priced conservatively with a
    /// full `prev` hash, `version` and `data_epoch` at `2^53 - 1`, open `renewed` entries closed
    /// and 16 bytes of headroom so a later removal always fits its delivery. Growing versions
    /// also require room for a future move's enrollment; a provider loss is judged only by its
    /// own enrollment and delivery. Nothing is signed. At removal, the signer first drops closed
    /// entries of removed apps in the order of Dispatch wire 3.3 and signs the removal whenever
    /// its own delivery fits, raising [`crate::Alert::IdentityNearLimit`] instead of refusing
    /// for a future move's enrollment.
    #[error("refused: identity.json would be over the size a {body} may carry")]
    IdentityTooLarge {
        /// The body that wouldn't fit.
        body: SizedBody,
        /// Its size, in bytes.
        bytes: u64,
        /// Its cap, in bytes.
        limit: u64,
    },
    /// No hand-over is in progress to abort, or a take-back was signed for it, which ends it
    /// instead (Dispatch wire 3.12).
    #[error("refused: no hand-over is in progress")]
    NotHandingOver,
    /// The identity's account at its Dispatch is erased (Dispatch spec 12.7): nothing more is
    /// signed for it.
    #[error("refused: the account is erased")]
    Erased,
    /// The Dispatch refused the erasure (`409 conflict`) while it still holds this install's
    /// mark, as during a move (Dispatch wire 7.4.16). Nothing was erased: `identity.json` is
    /// published again, and the grant reminders the erasure raised are withdrawn.
    #[error("refused: the Dispatch refused the erasure")]
    ErasureRefused,
    /// No erasure is in progress to abort.
    #[error("refused: no erasure is in progress")]
    NotErasing,
    /// An erasure request went unanswered, so it may have erased the account: the erasure
    /// can't be aborted, and [`crate::Signer::resume`] sends it again, after a check, to learn
    /// the outcome. Once an unsigned `404` has been met, `resume` only reads, until the `404`
    /// has held for 24 hours or an answer the pinned key signs ends the wait
    /// ([`Refusal::ErasureUnconfirmed`]).
    #[error("refused: the erasure may have reached the Dispatch")]
    ErasureUnanswered,
    /// The account looks erased: after a request in doubt, a check or a retry met an unsigned
    /// `404` at `since_ms`, by the device clock, which may be an intermediary's and which
    /// nobody can authenticate, and no answer the pinned key signs has come since. The erasure is
    /// done at the first run 24 hours on that meets the `404` again; an answer the pinned key
    /// signs before that, an error included, ends the wait, and the next `404` starts it
    /// again (Dispatch wire 7.4.16, spec 12.7 step 5). No answer, and an unsigned answer other
    /// than a `404`, leave it as it is. Nothing else is signed meanwhile, and revocations are
    /// refused.
    #[error("refused: the account looks erased, unconfirmed until 24 hours have passed")]
    ErasureUnconfirmed {
        /// When a check first met the `404`, in Unix milliseconds, by the device clock.
        since_ms: u64,
    },
    /// This install is taking the identity over: it signs nothing but its first delivery
    /// until that has won (Dispatch wire 3.12). A signer opened on a take-over the store holds
    /// answers this to every step, [`crate::Signer::resume`] included: close it and go on with
    /// [`crate::Signer::resume_take_over`].
    #[error("refused: the identity is being taken over")]
    TakingOver,
    /// The app request shown for a hand-over names no one-time key to seal it to (Dispatch wire
    /// 3.9, 3.12). The new signer makes a request that asks for one
    /// ([`crate::new_handover_key`]).
    #[error("refused: the app request asks for no hand-over")]
    NoHandOverAsked,
    /// The target of a hand-over isn't current at the Dispatch with the certificate the newest
    /// `identity.json` lists for it (Dispatch wire 3.12, 7.4.17).
    #[error("refused: the hand-over's target isn't current")]
    TargetNotCurrent,
    /// A revocation is asked for whose version isn't delivered yet, or an earlier time the user
    /// picked to distrust a removed app from isn't in a version yet: no hand-over until it is.
    /// The hand-over carries the records, not a revocation in progress, so one the Dispatch
    /// hadn't taken would never be sent, nor that time kept (Dispatch spec 12.2, Dispatch wire
    /// 3.12). [`crate::Signer::run_due`] completes either.
    #[error("refused: a revocation is owed")]
    RevocationOwed,
    /// A reduction's closing delivery is owed: no hand-over until it is made (Dispatch wire
    /// 3.12).
    #[error("refused: a closing delivery is owed")]
    ClosingOwed,
    /// The take-over's check 3 failed (Dispatch wire 3.12): the Dispatch's copy of `identity.json`
    /// isn't the version handed over, or the Homeserver's is newer or another at its version.
    /// An abort that won, a newer version, or a Dispatch that went back. Nothing was sent, and
    /// nothing received is kept. Or this install already signed a version at the number its
    /// first delivery would have, or above: for an earlier take-over that didn't win, as when
    /// the old signer's records went back, or as the signer before it handed the identity over,
    /// as for an abort that lost. Nothing changes then. The way on is the old signer's: it
    /// calls the hand-over off, if it still stands, which signs a version above it, and hands
    /// over again, as often as it takes to be above the version signed here. That doesn't
    /// raise a generation: where the one handed over is lower than that of a take-over this
    /// one would replace, the way on is the identity key, with
    /// [`crate::Signer::take_over_signing`].
    #[error(
        "refused: the version handed over isn't the current one, or isn't above one signed here: \
         the old signer hands over again from a higher version, or, if only its generation is \
         lower, the holder of the identity key takes over signing here"
    )]
    StaleHandOver,
    /// The Dispatch holds a newer version naming `install`, but the proof that it holds the
    /// identity isn't there yet: its signer backup on the Homeserver, holding a newer version
    /// naming it (Dispatch wire 3.12). This install signs nothing, as one that isn't named,
    /// keeps the key and the hand-over, and looks for the proof again at each run; if that
    /// install is lost, the user takes the identity back ([`crate::Signer::take_back`]).
    #[error("refused: another install's version holds no proof yet")]
    SuccessorUnproven {
        /// The signer ID the Dispatch's copy names.
        install: [u8; 16],
    },
    /// Nothing to take back: the Dispatch doesn't show another install's version after the one
    /// handed over, or that install's proof is there, or no hand-over is in progress (Dispatch
    /// wire 3.12).
    #[error("refused: nothing to take back")]
    NothingToTakeBack,
    /// The store's records name a take-over they don't hold, or a hand-over from this install
    /// took effect: [`crate::Signer::resume_take_over`] has nothing to go on with.
    #[error("refused: no take-over is in progress")]
    NotTakingOver,
    /// The take-over was cancelled: the Dispatch holds a newer version that isn't this
    /// install's first delivery, as after an abort (Dispatch wire 3.12). What was received, the
    /// records and the take-over, are deleted.
    #[error("refused: the take-over was cancelled")]
    TakeOverCancelled,
    /// The Homeserver holds no signer backup to restore from (Dispatch wire 3.13). The way on
    /// is a recovery with the key alone: [`crate::Signer::survey_key_recovery_new`] (or
    /// [`crate::Signer::survey_key_recovery`] in place), then the restore again with the
    /// user's [`crate::KeyRecoveryConfirmed`].
    #[error("refused: there is no signer backup; recover with the identity key")]
    NoBackup,
    /// The signer backup is stale: the Dispatch holds another version than the backup's or
    /// the one it builds on, or the Homeserver a newer one or another at its version (Dispatch
    /// wire 3.13 "Restoring"). The way on is a recovery with the key alone, as for
    /// [`Refusal::NoBackup`].
    #[error("refused: the signer backup is stale; recover with the identity key")]
    StaleBackup,
    /// A recovery with the identity key alone doesn't go ahead, for the reason given (Dispatch
    /// spec 12.8); nothing was signed.
    #[error("refused: the recovery with the identity key doesn't go ahead: {0:?}")]
    KeyRecovery(KeyRecoveryStop),
    /// The newest `identity.json` doesn't list that App ID in `removed`.
    #[error("refused: the App ID isn't in removed")]
    NotRemoved,
    /// An alarm's alert was cleared, and the re-delivery that confirms the Dispatch holds this
    /// signer's newest version hasn't succeeded yet: nothing new is signed until it has
    /// ([`crate::Signer::resume`] sends it).
    #[error("refused: the Dispatch isn't confirmed since an alarm")]
    DispatchUnconfirmed,
    /// A hand-over take-over or abort won at the Dispatch, and its Homeserver signer backup
    /// has not yet been written and read back to confirm sole signership: nothing new is
    /// published or signed until that confirmation succeeds (Dispatch spec 12.8; wire 3.12,
    /// 3.13; [`crate::Signer::resume`] retries it).
    #[error("refused: the hand-over backup confirmation hasn't succeeded yet")]
    HandOverBackupUnconfirmed,
    /// There is no ordinary recovery that the holder can stop before its version is signed
    /// (Dispatch spec 12.8). A signed delivery or other pending work resumes normally.
    #[error("refused: no ordinary key recovery is pending before its signed version")]
    NoPendingKeyRecovery,
    /// The call needs a pending first creation it can use at the service named: none is
    /// pending there, or the service's account, store or erasures aren't those it was signed
    /// for (Dispatch account binding 3).
    #[error("refused: no first creation is pending that this service matches")]
    FirstEnrollmentUnavailable,
    /// The identity was set up elsewhere, before this install signed a first creation or while
    /// that was pending ([`crate::Alert::FirstEnrollmentHeld`]). The user can restore the
    /// signer (Dispatch account binding 3 and spec 12.8).
    #[error("refused: this identity was set up elsewhere during first enrollment")]
    FirstEnrollmentHeld,
    /// First discovery found an account an install set up, or left with its backup written, or
    /// its mark, before this install signed a creation. The user can restore the signer
    /// (Dispatch account binding 3 and spec 12.8).
    #[error("refused: the service already has this identity's account or its mark")]
    FirstAccountPresent,
    /// The store holds no signer records for this identity.
    #[error("refused: the signer isn't set up for this identity")]
    NotSetUp,
    /// The Homeserver holds a signer backup this install can't open: found by a restore, the
    /// way on is a recovery with the key alone, as for [`Refusal::NoBackup`]; found before an
    /// enrollment's first version was delivered, nothing is written or delivered until the
    /// user deals with it ([`crate::Alert::UnreadableBackupBeforeEnrollment`]). Found by
    /// [`crate::Signer::create`] over a first setup's records that don't read, nothing is
    /// written either: the same call goes on once the file is gone or opens.
    #[error("refused: the Homeserver holds a signer backup this install can't open")]
    UnreadableBackup,
    /// A later version of the signer wrote what this call would build on or write over: the
    /// signer backup, a hand-over, a copy of `identity.json`, or, for a renewal of one app, its
    /// certificate, which names a Dispatch permission this version doesn't know or holds
    /// `suite_keys` (Dispatch wire 3.8). What this one signs, or its backup, would drop what it doesn't read, so nothing is
    /// signed or sent and nothing is written over it (Dispatch spec 12.8). Only a revocation
    /// still goes to the Dispatch; a certificate holds back the renewal of its own app only.
    /// The host tells the user to update the app: the updated one makes the same call.
    #[error("refused: a later version of the signer wrote this; update the app")]
    WrittenByLaterVersion,
    /// A flow is in progress, or a restore's version naming this install is owed or in flight,
    /// which comes before any other step until its delivery has won or been refused for good
    /// (Dispatch wire 3.13): [`crate::Signer::resume`] finishes it first. While that version
    /// can't be signed for its size and another install's version is in force, only a purge
    /// or a removal goes in its place.
    #[error("refused: a flow is in progress")]
    FlowInProgress,
    /// A provider loss is declared and the new service hasn't taken its version yet (Dispatch
    /// spec 12.6 step 1): nothing else is signed meanwhile. [`crate::Signer::resume`] goes on
    /// with it, and [`crate::Signer::declare_provider_loss`] declares it again, at the same
    /// service or another.
    #[error("refused: a recovery is in progress")]
    Recovering,
    /// The Homeserver holds no `identity.json`, which the records don't explain: another
    /// install may have signed and published newer versions there, deleted since, so a
    /// provider loss isn't declared on this install's records alone (Dispatch spec 12.6 step
    /// 1). [`crate::Signer::declare_provider_loss_confirming_records`] declares it once the
    /// user confirms no other install signs.
    #[error("refused: the Homeserver holds no identity.json")]
    HomeserverCopyMissing,
    /// The Homeserver's `identity.json` doesn't verify, which the signer's own steps never
    /// leave. At a provider loss it is refused as [`Refusal::HomeserverCopyMissing`] is, with
    /// the same way past it. Found before a first creation is signed or replaced, or before an
    /// account another install left unfinished is taken on, nothing is signed:
    /// [`crate::Signer::resume`] goes on once the user removed the file or it verifies again
    /// (Dispatch account binding 3). So does [`crate::Signer::create`] over a first setup's
    /// records that don't read.
    #[error("refused: the Homeserver's identity.json doesn't verify")]
    HomeserverCopyUnreadable,
    /// The Dispatch holds a newer `identity.json` that this install didn't sign, which it
    /// adopted; the change asked for wasn't made, and may be asked for again on top of it
    /// (Dispatch spec 4.3).
    #[error("refused: the Dispatch holds a newer version, {version}, which the signer adopted")]
    Superseded {
        /// The adopted version.
        version: u64,
    },
}

/// Why a recovery with the identity key alone doesn't go ahead (Dispatch spec 12.8). It builds
/// on the copy of `identity.json` the account's service holds, so it needs a service that
/// serves the account and holds the newest version anyone saw. Where it doesn't, the way on
/// is a provider loss declared with the key alone, at a service the user picks
/// ([`crate::Signer::survey_provider_loss_with_key`],
/// [`crate::Signer::declare_provider_loss_with_key`]), which works from whatever the store
/// holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRecoveryStop {
    /// No copy of `identity.json` the identity key signed was found, on the Homeserver, in a
    /// backup that opens or in this install's records, so no service is known to recover
    /// at: the user gives the one that serves the account
    /// ([`crate::Signer::survey_key_recovery_new_at`]).
    NoCopy,
    /// The service the newest copy names, or the one the user gave, doesn't serve the
    /// account: it holds none, only its mark, or a staged or recovering one, or answers with
    /// an error it signs, except `503 unavailable`, which is the call's own error: the
    /// service answers later. Where the account moved since that copy, the user gives the
    /// service that serves it ([`crate::Signer::survey_key_recovery_new_at`]). Where the first
    /// setup never finished and the Homeserver holds no document and no backup, the way on is
    /// [`crate::Signer::create`] with the same key, on an empty store.
    NotServing,
    /// The service's copy is missing, doesn't verify, or names another origin or service key
    /// than the one that answered; or its account discovery verified and its answer about the
    /// account doesn't, as for an account that hasn't followed a service key change; or a
    /// pending recovery's service answers under another key than the one the recovery enrolls
    /// with.
    DispatchCopy,
    /// A copy newer than the service's was seen, at `seen_version`: on the Homeserver, in the
    /// signer backup or in this install's records, or this install's own epochs show one.
    /// The service holds an older version, `dispatch_version`, and building on it would undo
    /// what came after. So does a backup of an account created there later than the one the
    /// service serves, whatever its version.
    ServiceBehind {
        /// The version of the service's copy.
        dispatch_version: u64,
        /// The version of the copy seen.
        seen_version: u64,
    },
    /// What the survey shows changed since the user confirmed it: survey again and confirm.
    SurveyChanged,
}

/// The signer's result type.
pub type Result<T> = std::result::Result<T, SignerError>;
