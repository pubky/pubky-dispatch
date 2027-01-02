//! Pure outbound delivery state machine, failure classification, replay-deadline judgment,
//! and sealing helpers (Dispatch spec 7, 8.1, 11; Dispatch wire 4.3, 5.1, 7.4.3, 7.4.5, 7.6).

use std::sync::Arc;

use pubky_dispatch_core::http::{ErrorCode, Retry};
use pubky_dispatch_core::records::{IdentityDoc, Inbox};
use serde_json::Value;

use super::{
    OutboxItem, Sealed, UNDELIVERABLE_MAX_MS, UNDELIVERABLE_MS, UNDELIVERABLE_TRIES,
    UndeliverableReason,
};
use crate::app::directory::{Address, CachedDirectory, Route};
use crate::app::error::{AppError, Refusal};
use crate::app::lane::{Brought, LaneRequest, Step};
use crate::app::peer::PeerRequests;
use crate::client::answers::AppendAnswer;
use crate::error::ClientError;

/// How many times one delivery seals again after `409 stale_key` before it waits for the
/// next flush, which reads the directory before it seals.
pub(super) const RESEALS: usize = 2;

/// The most bytes of a failure's text an outbox record keeps (`last_error`, a refusal's
/// reason): the text is for a person to read, and comes from the transport or a service,
/// so nothing bounds it before here.
pub(crate) const MAX_DIAGNOSTIC_BYTES: usize = 512;

/// What one delivery try came to.
pub(super) enum Tried {
    /// Nothing yet: it goes on with the answer to this request.
    Ask(LaneRequest),
    /// Nothing yet: it goes on at once.
    Again,
    /// Nothing yet: [`Step::GivesWay`].
    GivesWay,
    /// Nothing yet: [`Step::GivesBack`].
    GivesBack,
    /// The current hold decision stopped the remaining delivery work, without an answer.
    Held,
    Withdraw,
    Accepted(AppendAnswer),
    Queued(String),
    /// The service says it doesn't host the recipient. This alone never counts
    /// toward giving up the message (Dispatch spec 11).
    UnconfirmedNotHosted(String),
    /// Queued without a verified service time to judge its replay deadline by, which is no try.
    Untimed(String),
    /// Queued for a bounded time after a refusal that may lift.
    Undeliverable(String, UndeliverableReason),
    Failed(String),
}

/// Where a flush has a message to one recipient go: the first deliveries before the re-sends,
/// which the recipient may have already, and of each the oldest first. Between messages the
/// Dispatch promises no order (Dispatch spec 5).
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::app) struct Place {
    pub(super) resend: bool,
    pub(super) queued_ms: u64,
    pub(in crate::app) msg_id: String,
}

#[cfg(test)]
impl Place {
    pub(in crate::app) fn new(resend: bool, queued_ms: u64, msg_id: &str) -> Self {
        Self {
            resend,
            queued_ms,
            msg_id: msg_id.to_owned(),
        }
    }
}

/// Replay-deadline lifecycle for a single delivery attempt (Dispatch spec 11).
/// Replaces three loose booleans `(begun, sets_deadline, maybe_accepted)` so only the three
/// reachable states exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeadlineMode {
    /// Nothing has started this try yet.
    Unstarted,
    /// Started without a prior replay deadline; commits one before its first append and is
    /// not judged by it until an append may have been accepted.
    FirstSend,
    /// Started with a prior replay deadline, or an append of this try may have been accepted,
    /// so delivery proceeds only by its replay deadline.
    Enforced,
}

/// Whether a try delivers the own `identity.json` to the recipient's Dispatch: once if the last
/// answer known shows an older version there, and once whatever it showed, if the Dispatch says
/// it needs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwnIdentity {
    IfOlder,
    Delivered,
    /// `409 identity_needed`.
    Needed,
    DeliveredAgain,
}

/// Delivery target paired with its own-identity hand-over progress, so switching targets or
/// own-document versions resets hand-over progress by construction.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TargetSession {
    at: (Address, u64),
    own_identity: OwnIdentity,
}

/// What one try of a message keeps from one request of its lane to the next (`lane.rs`). A try
/// cut short keeps nothing: the next begins again, with what the outbox holds. One whose lane gave
/// back its place, or that has the recipient's `identity.json` read again, goes on after that.
pub(in crate::app) struct Trying {
    pub(in crate::app) msg_id: String,
    /// What the app acted by when the step under way began ([`super::App::authority`]).
    authority: [[u8; 32]; 2],
    deadline: DeadlineMode,
    /// Where the message goes, as far as the try got, and the version of the own
    /// `identity.json` then, paired with whether that version went there.
    target: Option<TargetSession>,
    directory: DirectoryForSeal,
    /// The times the message was sealed again after `409 stale_key`.
    resealed: usize,
    /// What waits for the recipient's `identity.json` to be read again.
    reread: Option<Reread>,
    /// [`super::OutboxDelivery::unreached`].
    pub(in crate::app) unreached: bool,
}

/// What the last directory read can contribute to this try's next seal (Dispatch spec 8.1).
enum DirectoryForSeal {
    Empty,
    /// The answer was already out of date when it came.
    Unkept,
    /// A directory and its mark from [`PeerRequests::directory_read`].
    Held(Box<CachedDirectory>, Arc<()>),
}

impl DirectoryForSeal {
    /// Drop stale answers before routing. Learning of a newer directory while
    /// waiting for a turn invalidates the old answer without spending the
    /// lane's one reread, even if the recipient's document also changed.
    fn needs_reread(&mut self, requests: &PeerRequests, doc: &IdentityDoc) -> bool {
        let reread = match self {
            Self::Empty => return false,
            Self::Held(read, mark) if !requests.shows_newest(mark, read.directory_version) => false,
            Self::Held(read, _) if read.is_under(doc) => return false,
            Self::Held(..) | Self::Unkept => true,
        };
        *self = Self::Empty;
        reread
    }

    fn held(&self) -> Option<&CachedDirectory> {
        match self {
            Self::Held(read, _) => Some(read),
            Self::Empty | Self::Unkept => None,
        }
    }
}

/// Why a try has the recipient's `identity.json` read again, whatever the age of the copy held.
pub(super) enum Reread {
    /// What this service answered at this generation puts it in doubt. If the newest copy names
    /// another of either the message goes there, otherwise it stays queued with this text.
    Address(Inbox, u64, String),
    /// The service it names says that it doesn't host the recipient.
    NotHosted(HostingRefusal),
    /// `409 stale_key` names an app the copy held doesn't list: its `current`.
    NewApp(Value),
}

/// The recipient document and sender authority in use when the service
/// said it didn't host the recipient (Dispatch spec 4.3, 11).
pub(super) struct HostingRefusal {
    pub(super) document: [u8; 32],
    pub(super) authority: [[u8; 32]; 2],
    /// The last read begun before the refusal (`super::peer::ReadBegan::number`).
    pub(super) reads: u64,
    pub(super) why: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum HostingCheck {
    /// The document or the sender changed. Try again with the current information.
    Changed,
    ReadAgain,
    Unconfirmed,
    Confirmed,
}

impl HostingRefusal {
    /// Only a read begun after the refusal that brings the same document
    /// confirms it, and only while the sender still acts by the same authority.
    pub(super) fn check(
        &self,
        document: [u8; 32],
        authority: [[u8; 32]; 2],
        read: Option<Brought>,
    ) -> HostingCheck {
        if self.document != document || self.authority != authority {
            return HostingCheck::Changed;
        }
        match read {
            Some(Brought::Copy(number, copy)) if copy == document => {
                if number > self.reads {
                    HostingCheck::Confirmed
                } else {
                    HostingCheck::ReadAgain
                }
            }
            _ => HostingCheck::Unconfirmed,
        }
    }
}

impl Trying {
    pub(in crate::app) fn of(msg_id: &str) -> Self {
        Self {
            msg_id: msg_id.to_owned(),
            authority: [[0; 32]; 2],
            deadline: DeadlineMode::Unstarted,
            target: None,
            directory: DirectoryForSeal::Empty,
            resealed: 0,
            reread: None,
            unreached: false,
        }
    }

    pub(super) fn set_authority(&mut self, authority: [[u8; 32]; 2]) {
        self.authority = authority;
    }

    pub(super) fn authority(&self) -> [[u8; 32]; 2] {
        self.authority
    }

    pub(super) fn is_begun(&self) -> bool {
        !matches!(self.deadline, DeadlineMode::Unstarted)
    }

    /// Begin the try once: if the item carried no replay deadline yet, it enters
    /// [`DeadlineMode::FirstSend`]; otherwise [`DeadlineMode::Enforced`].
    pub(super) fn begin(&mut self, has_deadline: bool) {
        if matches!(self.deadline, DeadlineMode::Unstarted) {
            self.deadline = if has_deadline {
                DeadlineMode::Enforced
            } else {
                DeadlineMode::FirstSend
            };
        }
    }

    /// Whether it waits for the recipient's `identity.json` to be read again.
    pub(in crate::app) fn rereads(&self) -> bool {
        self.reread.is_some()
    }

    pub(super) fn take_reread(&mut self) -> Option<Reread> {
        self.reread.take()
    }

    pub(super) fn set_reread(&mut self, reread: Reread) {
        self.reread = Some(reread);
    }

    /// The answer to an append doesn't count, so the message may have been accepted.
    pub(in crate::app) fn answer_lost(&mut self) {
        debug_assert!(self.is_begun());
        if matches!(self.deadline, DeadlineMode::FirstSend) {
            self.deadline = DeadlineMode::Enforced;
        }
    }

    /// Whether the message goes only by its replay deadline: it carried one when the try began,
    /// or an append of this try may have been accepted (Dispatch spec 11).
    pub(super) fn by_deadline(&self) -> bool {
        !matches!(self.deadline, DeadlineMode::FirstSend)
    }

    /// Record the current recipient address and own `identity.json` version. Whenever either
    /// changes, hand-over progress resets to [`OwnIdentity::IfOlder`].
    pub(super) fn note_target(&mut self, at: (Address, u64)) {
        if self.target.as_ref().is_none_or(|target| target.at != at) {
            self.target = Some(TargetSession {
                at,
                own_identity: OwnIdentity::IfOlder,
            });
        }
    }

    pub(super) fn own_identity(&self) -> OwnIdentity {
        self.target
            .as_ref()
            .map_or(OwnIdentity::IfOlder, |target| target.own_identity)
    }

    /// Mark own `identity.json` as needed after `409 identity_needed`, returning `false` if
    /// it was already delivered a second time for this target.
    pub(super) fn request_own_identity_if_allowed(&mut self) -> bool {
        let Some(target) = self.target.as_mut() else {
            return true;
        };
        if target.own_identity == OwnIdentity::DeliveredAgain {
            return false;
        }
        target.own_identity = OwnIdentity::Needed;
        true
    }

    /// The recipient's Dispatch answered to the own `identity.json`.
    pub(in crate::app) fn handed_over(&mut self) {
        if let Some(target) = self.target.as_mut() {
            target.own_identity = match target.own_identity {
                OwnIdentity::Needed | OwnIdentity::DeliveredAgain => OwnIdentity::DeliveredAgain,
                OwnIdentity::IfOlder | OwnIdentity::Delivered => OwnIdentity::Delivered,
            };
        }
    }

    /// The recipient's directory was read. `directory` is the one to send by, `None` when it is to
    /// be read again (`App::take_directory_read`), and `mark` its mark from then on.
    pub(in crate::app) fn directory_came(
        &mut self,
        directory: Option<CachedDirectory>,
        mark: Arc<()>,
    ) {
        self.directory = match directory {
            Some(read) => DirectoryForSeal::Held(Box::new(read), mark),
            None => DirectoryForSeal::Unkept,
        };
    }

    pub(in crate::app) fn needs_directory_reread(
        &mut self,
        requests: &PeerRequests,
        doc: &IdentityDoc,
    ) -> bool {
        self.directory.needs_reread(requests, doc)
    }

    pub(super) fn held_directory(&self) -> Option<&CachedDirectory> {
        self.directory.held()
    }

    pub(super) fn clear_directory(&mut self) {
        self.directory = DirectoryForSeal::Empty;
    }

    pub(super) fn at_reseal_cap(&self) -> bool {
        self.resealed == RESEALS
    }

    pub(super) fn can_reseal(&self) -> bool {
        self.resealed < RESEALS
    }

    pub(super) fn note_reseal(&mut self) {
        self.resealed = self.resealed.saturating_add(1);
    }
}

/// Whether the delivery of `item` ends whatever a try would give: its replay deadline
/// passed, or the firm bound of an undeliverable one (Dispatch spec 11).
/// Reads `kept_window_now` and `now` lazily so only the checks that apply observe the clock.
pub(super) fn is_too_old(
    item: &OutboxItem,
    kept_window_now: impl FnOnce() -> u64,
    now: impl FnOnce() -> u64,
) -> bool {
    let expired = |until| kept_window_now() > until;
    let undeliverable = |since| now().saturating_sub(since) >= UNDELIVERABLE_MAX_MS;
    item.replay_until_ms.is_some_and(expired) || item.undeliverable_ms.is_some_and(undeliverable)
}

/// Whether the delivery of `item`, just refused in a way that may lift
/// ([`UndeliverableReason`]), ends: after [`UNDELIVERABLE_MS`] of such answers at
/// [`UNDELIVERABLE_TRIES`] spaced tries, or after [`UNDELIVERABLE_MAX_MS`] however few
/// tries (Dispatch spec 11).
pub(super) fn is_undeliverable_exhausted(item: &OutboxItem, now: impl FnOnce() -> u64) -> bool {
    item.undeliverable_ms.is_some_and(|since| {
        let elapsed = now().saturating_sub(since);
        elapsed >= UNDELIVERABLE_MAX_MS
            || (elapsed >= UNDELIVERABLE_MS && item.undeliverable_tries >= UNDELIVERABLE_TRIES)
    })
}

/// Whether an existing sealed envelope on an outbox row is still reusable for `doc`.
/// One that was never sent isn't reused either: the recipient may have removed an app since.
pub(super) fn seal_still_valid(sealed: &Sealed, envelope_sent: bool, doc: &IdentityDoc) -> bool {
    envelope_sent && sealed.origin == doc.inbox().url && sealed.generation == doc.generation()
}

/// Pure replay-deadline judgment for [`super::App::replay_deadline_decision`] (Dispatch spec 11).
/// Preserves the short-circuits and clock-observation order: `kept_window_now` runs only when
/// a deadline applies and `decision` is not `Withdraw`, and `advanced_service_now` runs only
/// after `kept_window_now` confirms the local bound has not passed.
pub(super) fn evaluate_replay_deadline(
    replay_until_ms: Option<u64>,
    kept_window_now: impl FnOnce() -> u64,
    advanced_service_now: impl FnOnce() -> Option<u64>,
    decision: Option<Tried>,
) -> Option<Tried> {
    if matches!(decision, Some(Tried::Withdraw)) {
        return decision;
    }
    let Some(until) = replay_until_ms else {
        return decision;
    };
    if kept_window_now() > until {
        return Some(Tried::Withdraw);
    }
    let Some(now) = advanced_service_now() else {
        return decision.or_else(|| {
            Some(Tried::Untimed(
                "a fresh service clock sample is needed".into(),
            ))
        });
    };
    if now > until {
        Some(Tried::Withdraw)
    } else {
        decision
    }
}

/// Result of resolving a pending recipient `identity.json` reread in [`super::App::deliver_inner`].
pub(super) enum RereadOutcome {
    /// Proceed with delivery using the newly fetched document.
    Continue,
    /// Record a `409 stale_key` update against the newly fetched document, then continue.
    TakeStaleKey(Value),
    /// The read that came back was not newer than the refusal; keep waiting on another read.
    ReadAgain(HostingRefusal),
    /// Stop delivery with this outcome.
    Stop(Tried),
}

/// Pure resolution of a pending [`Reread`] once a recipient document has been loaded.
/// Returns `(record_peer_reread, outcome)`.
pub(super) fn resolve_reread(
    reread: Reread,
    doc: &IdentityDoc,
    authority: [[u8; 32]; 2],
    read: Option<Brought>,
) -> (bool, RereadOutcome) {
    match reread {
        Reread::Address(answered, generation, why) => {
            if *doc.inbox() == answered && doc.generation() == generation {
                (true, RereadOutcome::Stop(Tried::Queued(why)))
            } else {
                (true, RereadOutcome::Continue)
            }
        }
        Reread::NotHosted(refusal) => match refusal.check(doc.hash(), authority, read) {
            HostingCheck::Changed => (true, RereadOutcome::Continue),
            HostingCheck::ReadAgain => (true, RereadOutcome::ReadAgain(refusal)),
            HostingCheck::Unconfirmed => (true, RereadOutcome::Stop(Tried::Queued(refusal.why))),
            HostingCheck::Confirmed => (
                true,
                RereadOutcome::Stop(Tried::Undeliverable(
                    refusal.why,
                    UndeliverableReason::NotHosted,
                )),
            ),
        },
        Reread::NewApp(current) => (false, RereadOutcome::TakeStaleKey(current)),
    }
}

/// Outcome of applying a [`Tried`] result to `item` at the end of [`super::App::try_item_inner`].
pub(super) enum TryOutcome {
    /// Return this lane step immediately without persisting `item`.
    Step(Step),
    /// Commit acceptance for this message.
    Accept(AppendAnswer),
    /// Give up and remove the outbox row.
    GiveUp,
    /// Persist permanent refusal and end delivery.
    KeepRefused,
    /// Persist updated `item`, skipping the write if `check_tries_only` and only `tries` changed,
    /// then optionally note a refusal backoff.
    Save {
        check_tries_only: bool,
        note_refused: bool,
    },
}

/// Apply `tried` to `item` and determine the persistence action for [`super::App::try_item_inner`].
/// Reads `now` lazily only on variants that record timestamps (`Undeliverable` and `Failed`),
/// preserving the separate clock observations for counting and exhaustion checks.
pub(super) fn apply_tried(
    item: &mut OutboxItem,
    unreached: bool,
    tried: Tried,
    mut now: impl FnMut() -> u64,
) -> TryOutcome {
    let counts = !matches!(tried, Tried::Untimed(_));
    let (mut ends, mut note_refused) = (false, false);
    match tried {
        Tried::Ask(request) => return TryOutcome::Step(Step::Ask(request)),
        Tried::Again => return TryOutcome::Step(Step::Again),
        Tried::GivesWay => return TryOutcome::Step(Step::GivesWay),
        Tried::GivesBack => return TryOutcome::Step(Step::GivesBack),
        Tried::Held => {}
        Tried::Withdraw => ends = true,
        Tried::Accepted(answer) => return TryOutcome::Accept(answer),
        Tried::Queued(why) | Tried::Untimed(why) | Tried::UnconfirmedNotHosted(why) => {
            item.last_error = Some(why);
        }
        Tried::Undeliverable(why, reason) => {
            item.last_error = Some(why);
            item.count_undeliverable(now(), reason);
            ends = is_undeliverable_exhausted(item, now);
            note_refused = reason != UndeliverableReason::UnknownCode;
        }
        Tried::Failed(why) => item.failed = Some((why, now())),
    }
    if ends {
        return TryOutcome::GiveUp;
    }
    item.tries = item.tries.saturating_add(u64::from(counts));
    item.unreached = unreached;
    if item.failed.is_some() {
        TryOutcome::KeepRefused
    } else {
        TryOutcome::Save {
            check_tries_only: item.unreached,
            note_refused,
        }
    }
}

/// Classify a non-local error returned while writing an owed reply grant to the own Dispatch:
/// only `NotCurrent` / `CertExpired` enters bounded undeliverable tracking; every other own
/// Dispatch error stays `Queued` (Dispatch spec 11).
pub(super) fn classify_grant_error(error: &AppError) -> Tried {
    let why = diagnostic(error);
    match error.code() {
        Some(ErrorCode::NotCurrent | ErrorCode::CertExpired) => {
            Tried::Undeliverable(why, UndeliverableReason::NotCurrent)
        }
        _ => Tried::Queued(why),
    }
}

/// Seal the item's signed plaintext to the recipient apps `routes` of `doc`'s identity, chosen
/// at `apps_version`.
pub(super) fn seal(
    item: &OutboxItem,
    doc: &IdentityDoc,
    routes: &[Route],
    apps_version: u64,
) -> Result<Sealed, AppError> {
    let recipients: Vec<_> = routes.iter().map(|route| route.recipient).collect();
    let envelope = pubky_dispatch_core::envelope::seal_retained(
        &item.to,
        &recipients,
        &item.plaintext()?.encode(),
        item.notify,
    )?;
    Ok(Sealed {
        envelope,
        apps_version,
        origin: doc.inbox().url.clone(),
        generation: doc.generation(),
    })
}

/// The try goes on with the answer to `request`, if it can be made.
pub(super) fn asked(request: Result<LaneRequest, AppError>) -> Result<Tried, AppError> {
    match request {
        Ok(request) => Ok(Tried::Ask(request)),
        Err(error) => queued_or(error),
    }
}

/// Whether `error` is an answer whose service signature is missing or doesn't verify with
/// the key pinned (Dispatch wire 7.1).
pub(super) fn is_unverified(error: &AppError) -> bool {
    matches!(
        error.unkept(),
        AppError::Dispatch(ClientError::BadServiceSignature { .. })
    )
}

/// A failure's text as an outbox record keeps it: cut to [`MAX_DIAGNOSTIC_BYTES`] at a
/// character boundary. What a failure says must never decide whether the message it
/// answers stays queued: every text a record takes from an error goes through here.
pub(in crate::app) fn diagnostic(error: &impl std::fmt::Display) -> String {
    let mut text = error.to_string();
    if text.len() > MAX_DIAGNOSTIC_BYTES {
        let mut end = MAX_DIAGNOSTIC_BYTES;
        while !text.is_char_boundary(end) {
            end = end.saturating_sub(1);
        }
        text.truncate(end);
    }
    text
}

/// Whether an error is the app's own (an alarm, the store, its pause, a request it ended for a
/// call that waits) rather than the network's or the Dispatch's, which the outbox retries.
pub(in crate::app) fn is_local(error: &AppError) -> bool {
    error.gave_way()
        || matches!(
            error.unkept(),
            AppError::Alarm(_) | AppError::Store(_) | AppError::Refused(Refusal::Paused)
        )
}

/// A failed try: failed for good only when the Dispatch refused it for good, the Retry column
/// of Dispatch spec 6.4 saying "No"; queued again for everything else (the network, `429`,
/// `503`, a refusal of the app's rules that may lift). `403 not_admitted`, `403 not_current`,
/// `403 cert_expired` and the `404` of an identity the service doesn't host stay queued for a
/// bounded time (Dispatch spec 11): admission changes when the counterparty adds a kept peer or
/// an invite (Dispatch spec 7), a renewal makes a certificate current again, also one that
/// expired (Dispatch wire 3.8), and a lost account comes back or the counterparty moves. So does
/// a refusal whose code this client doesn't know, which is final for no bytes (Dispatch wire
/// 7.6). Before mapping a `403 not_admitted` to a request that
/// presented the message's invite code, the try drops the code ([`code_refused`]).
pub(super) fn queued_or(error: AppError) -> Result<Tried, AppError> {
    match &error {
        _ if error.gave_way() => Err(error),
        AppError::Alarm(_) | AppError::Store(_) | AppError::Refused(Refusal::Paused) => Err(error),
        AppError::Dispatch(ClientError::Dispatch {
            code: ErrorCode::NotAdmitted,
            ..
        }) => Ok(Tried::Undeliverable(
            diagnostic(&error),
            UndeliverableReason::NotAdmitted,
        )),
        AppError::Dispatch(ClientError::Dispatch {
            code: ErrorCode::NotCurrent | ErrorCode::CertExpired,
            ..
        }) => Ok(Tried::Undeliverable(
            diagnostic(&error),
            UndeliverableReason::NotCurrent,
        )),
        AppError::Dispatch(answer) if answer.is_not_hosted() => {
            Ok(Tried::UnconfirmedNotHosted(diagnostic(&error)))
        }
        AppError::Dispatch(ClientError::Dispatch { code, .. }) if code.retry() == Retry::No => {
            Ok(Tried::Failed(diagnostic(&error)))
        }
        AppError::Dispatch(answer) if answer.unknown_refusal().is_some() => Ok(
            Tried::Undeliverable(diagnostic(&error), UndeliverableReason::UnknownCode),
        ),
        _ => Ok(Tried::Queued(diagnostic(&error))),
    }
}

/// Whether a failed request drops the message's invite code from later tries: it
/// `presented` the code and was answered `403 not_admitted`, which [`queued_or`] keeps
/// queued. The refusal doesn't say whether the code was at fault, and an append that
/// presents a code needs a usable one even from an admitted sender (Dispatch spec 7,
/// Redeeming), so later tries present none and rely on ordinary admission (Dispatch spec
/// 11). Only a verified answer is a `ClientError::Dispatch`. Every other answer keeps the
/// code: `503`, `410 moved`, `404`, `403 not_current`, `403 cert_expired`, a network failure and
/// an answer that doesn't verify say nothing about it.
pub(super) fn code_refused(presented: bool, error: &AppError) -> bool {
    presented
        && matches!(
            error,
            AppError::Dispatch(ClientError::Dispatch {
                code: ErrorCode::NotAdmitted,
                ..
            })
        )
}

#[cfg(test)]
mod tests {
    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::records::{IdentityBody, IdentityPolicy};

    use super::*;
    use crate::app::send::DeliveryOrigin;

    fn sample_item() -> OutboxItem {
        OutboxItem {
            origin: DeliveryOrigin::Original,
            to: [1; 32],
            kind: "sample.note".into(),
            msg_id: "m1".into(),
            plaintext: Vec::new(),
            notify: false,
            invite_code: None,
            grant_reply: false,
            sealed: None,
            envelope_sent: false,
            resend_queued: false,
            queued_ms: 1_000,
            tries: 0,
            last_error: None,
            failed: None,
            replay_until_ms: None,
            undeliverable_ms: None,
            undeliverable_tries: 0,
            undeliverable_last_ms: None,
            undeliverable_reason: None,
            unreached: false,
        }
    }

    fn make_doc(key: &IdentityKey, generation: u64, version: u64, url: &str) -> IdentityDoc {
        let mut body = IdentityBody::first(
            key.public(),
            [1; 16],
            Inbox::new(url, [9; 32]),
            IdentityPolicy::default(),
        );
        body.generation = generation;
        body.version = version;
        IdentityDoc::sign(key, body).unwrap()
    }

    fn dispatch_error(code: ErrorCode) -> AppError {
        AppError::Dispatch(ClientError::Dispatch {
            status: code.status(),
            code,
            message: String::new(),
            current: Value::Null,
            known_version: None,
            retry_after: None,
            head_present: false,
        })
    }

    #[test]
    fn test_send_not_hosted_needs_a_later_matching_read() {
        let document = [1; 32];
        let authority = [[2; 32], [3; 32]];
        let refusal = HostingRefusal {
            document,
            authority,
            reads: 7,
            why: String::new(),
        };
        let check = |read| refusal.check(document, authority, read);
        for number in [6, 7] {
            assert_eq!(
                check(Some(Brought::Copy(number, document))),
                HostingCheck::ReadAgain
            );
        }
        for read in [
            None,
            Some(Brought::Cut),
            Some(Brought::Nothing),
            Some(Brought::Copy(8, [4; 32])),
        ] {
            assert_eq!(check(read), HostingCheck::Unconfirmed);
        }
        let fresh = Some(Brought::Copy(8, document));
        assert_eq!(check(fresh), HostingCheck::Confirmed);
        assert_eq!(
            refusal.check([4; 32], authority, fresh),
            HostingCheck::Changed
        );
        assert_eq!(
            refusal.check(document, [[2; 32], [5; 32]], fresh),
            HostingCheck::Changed
        );
    }

    #[test]
    fn test_send_superseded_directory_spares_the_reread_even_when_the_document_changed() {
        let world = crate::app::tests::World::new();
        let doc = world.next_doc(|_| {});
        let newer = world.next_doc(|_| {});
        let to = doc.identity();
        let mut requests = PeerRequests::default();
        let mut trying = Trying::of("note");
        let read = CachedDirectory {
            origin: doc.inbox().url.clone(),
            service_key: doc.inbox().service_key,
            generation: doc.generation(),
            identity_version: doc.version(),
            directory_version: 3,
            apps_version: 1,
            apps: Vec::new(),
            stale: false,
            read_ms: 0,
        };
        trying.directory_came(Some(read.clone()), requests.directory_read(&to));
        assert!(!trying.needs_directory_reread(&requests, &doc));
        assert_eq!(trying.held_directory(), Some(&read));

        requests.directory_shown(&to, 4);
        assert!(!trying.needs_directory_reread(&requests, &newer));
        assert!(trying.held_directory().is_none());

        // With only the document changed the old answer costs one reread,
        // just like an answer that could not be kept in the first place.
        for answer in [Some(read), None] {
            trying.directory_came(answer, requests.directory_read(&to));
            assert!(trying.needs_directory_reread(&requests, &newer));
            assert!(trying.held_directory().is_none());
            assert!(!trying.needs_directory_reread(&requests, &newer));
        }
    }

    #[test]
    fn test_send_failures_split_into_retry_and_refusal() {
        assert!(matches!(
            queued_or(dispatch_error(ErrorCode::RateLimited)),
            Ok(Tried::Queued(_))
        ));
        assert!(matches!(
            queued_or(dispatch_error(ErrorCode::Unavailable)),
            Ok(Tried::Queued(_))
        ));
        assert!(matches!(
            queued_or(dispatch_error(ErrorCode::NotAdmitted)),
            Ok(Tried::Undeliverable(_, UndeliverableReason::NotAdmitted))
        ));
        for code in [ErrorCode::NotCurrent, ErrorCode::CertExpired] {
            assert!(matches!(
                queued_or(dispatch_error(code)),
                Ok(Tried::Undeliverable(_, UndeliverableReason::NotCurrent))
            ));
        }
        // The `404` of an identity the service doesn't host may lift, any other is for good.
        let not_found = |current| {
            queued_or(AppError::Dispatch(ClientError::Dispatch {
                status: 404,
                code: ErrorCode::NotFound,
                message: String::new(),
                current,
                known_version: None,
                retry_after: None,
                head_present: false,
            }))
        };
        assert!(matches!(
            not_found(pubky_dispatch_core::http::not_hosted_current()),
            Ok(Tried::UnconfirmedNotHosted(_))
        ));
        assert!(matches!(not_found(Value::Null), Ok(Tried::Failed(_))));
        assert!(matches!(
            queued_or(dispatch_error(ErrorCode::Conflict)),
            Ok(Tried::Queued(_))
        ));
        assert!(matches!(
            queued_or(dispatch_error(ErrorCode::TooLarge)),
            Ok(Tried::Failed(_))
        ));
        assert!(matches!(
            queued_or(dispatch_error(ErrorCode::PermissionMissing)),
            Ok(Tried::Failed(_))
        ));
        assert!(matches!(
            queued_or(AppError::Transport(crate::error::TransportError::Timeout)),
            Ok(Tried::Queued(_))
        ));
        assert!(queued_or(AppError::Store(crate::error::StoreError::Unavailable)).is_err());
        // Ended by the app for a call that waits, which counts as no try.
        let ended = AppError::Transport(crate::error::TransportError::GaveWay);
        assert!(queued_or(ended).is_err());
    }

    /// A refusal with an unknown code keeps the message for a bounded time, with a reason of
    /// its own, and never drops its invite code; one whose status asks to try again later
    /// keeps it as any outage does (Dispatch wire 7.6, Dispatch spec 11).
    #[test]
    fn test_send_unknown_code_keeps_the_message_queued() {
        let unknown = |status| {
            AppError::Dispatch(ClientError::UnknownCode {
                status,
                code: "teapot".into(),
                retry_after: None,
            })
        };
        for status in [400, 403, 404, 409, 413] {
            assert!(!code_refused(true, &unknown(status)), "{status}");
            let Ok(Tried::Undeliverable(text, UndeliverableReason::UnknownCode)) =
                queued_or(unknown(status))
            else {
                panic!("{status}: not queued for a bounded time");
            };
            assert!(text.contains("teapot"), "{text}");
            assert!(text.contains(&status.to_string()), "{text}");
        }
        for status in [408, 425, 429, 500, 503] {
            assert!(
                matches!(queued_or(unknown(status)), Ok(Tried::Queued(_))),
                "{status}"
            );
        }
    }

    /// Only a `403 not_admitted` to a request that presented the code drops it (Dispatch
    /// spec 11).
    #[test]
    fn test_send_invite_code_is_dropped_only_by_not_admitted_with_it() {
        assert!(code_refused(true, &dispatch_error(ErrorCode::NotAdmitted)));
        assert!(!code_refused(
            false,
            &dispatch_error(ErrorCode::NotAdmitted)
        ));
        for code in [
            ErrorCode::NotCurrent,
            ErrorCode::Staged,
            ErrorCode::Unavailable,
            ErrorCode::Moved,
            ErrorCode::RateLimited,
        ] {
            assert!(!code_refused(true, &dispatch_error(code)), "{code:?}");
        }
        assert!(!code_refused(
            true,
            &AppError::Transport(crate::error::TransportError::Timeout)
        ));
        assert!(!code_refused(
            true,
            &AppError::Dispatch(ClientError::BadServiceSignature { status: 403 })
        ));
    }

    /// Every kind of failed try keeps its service's or transport's text cut to the bound,
    /// its code still first.
    #[test]
    fn test_send_failures_keep_a_long_text_cut_short() {
        let long = "m".repeat(MAX_DIAGNOSTIC_BYTES * 4);
        let dispatch = |code: ErrorCode| {
            AppError::Dispatch(ClientError::Dispatch {
                status: code.status(),
                code,
                message: long.clone(),
                current: Value::Null,
                known_version: None,
                retry_after: None,
                head_present: false,
            })
        };
        let connect = AppError::Transport(crate::error::TransportError::Connect(long.clone()));
        for (error, code) in [
            (dispatch(ErrorCode::Unavailable), "unavailable"),
            (dispatch(ErrorCode::NotAdmitted), "not_admitted"),
            (dispatch(ErrorCode::NotCurrent), "not_current"),
            (dispatch(ErrorCode::PermissionMissing), "permission_missing"),
            (connect, "connection failed"),
        ] {
            let (Ok(Tried::Queued(text))
            | Ok(Tried::Undeliverable(text, _))
            | Ok(Tried::Failed(text))) = queued_or(error)
            else {
                panic!("{code}: not a failed try");
            };
            assert_eq!(text.len(), MAX_DIAGNOSTIC_BYTES, "{code}");
            assert!(text.contains(code), "{code}");
        }
    }

    #[test]
    fn test_trying_deadline_target_handover_and_reseal_transitions() {
        let key = IdentityKey::from_secret([2; 32]);
        let doc1 = make_doc(&key, 1, 1, "https://one.example");
        let doc2 = make_doc(&key, 2, 2, "https://two.example");

        let mut trying = Trying::of("m1");
        assert!(!trying.is_begun());
        assert!(trying.by_deadline());

        // Starting without a prior deadline enters FirstSend until answer_lost().
        trying.begin(false);
        assert!(trying.is_begun());
        assert!(!trying.by_deadline());
        trying.answer_lost();
        assert!(trying.by_deadline());

        // Starting with an existing deadline enforces immediately.
        let mut enforced = Trying::of("m2");
        enforced.begin(true);
        assert!(enforced.is_begun());
        assert!(enforced.by_deadline());

        // Target session pairs address + own_doc version with OwnIdentity progress.
        let at1 = (Address::of(&doc1), 1);
        let at2 = (Address::of(&doc2), 1);
        trying.note_target(at1.clone());
        assert_eq!(trying.own_identity(), OwnIdentity::IfOlder);
        trying.handed_over();
        assert_eq!(trying.own_identity(), OwnIdentity::Delivered);
        assert!(trying.request_own_identity_if_allowed());
        assert_eq!(trying.own_identity(), OwnIdentity::Needed);
        trying.handed_over();
        assert_eq!(trying.own_identity(), OwnIdentity::DeliveredAgain);
        assert!(!trying.request_own_identity_if_allowed());

        // Switching target resets hand-over progress to IfOlder.
        trying.note_target(at2);
        assert_eq!(trying.own_identity(), OwnIdentity::IfOlder);
        assert!(trying.request_own_identity_if_allowed());

        // Reseal cap boundaries.
        assert!(trying.can_reseal() && !trying.at_reseal_cap());
        for _ in 0..RESEALS {
            trying.note_reseal();
        }
        assert!(!trying.can_reseal() && trying.at_reseal_cap());
    }

    #[test]
    fn test_is_too_old_undeliverable_and_replay_deadline_boundaries() {
        let mut item = sample_item();
        // Neither bound set: neither clock closure is called.
        assert!(!is_too_old(
            &item,
            || panic!("kept_window_now must not run"),
            || panic!("now must not run")
        ));

        item.replay_until_ms = Some(5_000);
        assert!(!is_too_old(&item, || 5_000, || panic!("now must not run")));
        assert!(is_too_old(&item, || 5_001, || panic!("now must not run")));

        // Expired replay deadline short-circuits before checking undeliverable_ms.
        item.undeliverable_ms = Some(10_000);
        assert!(is_too_old(&item, || 5_001, || panic!("now must not run")));
        // Live replay deadline checks kept_window_now first, then now.
        let order = std::cell::RefCell::new(Vec::new());
        assert!(!is_too_old(
            &item,
            || {
                order.borrow_mut().push("kept");
                5_000
            },
            || {
                order.borrow_mut().push("now");
                10_000
            },
        ));
        assert_eq!(*order.borrow(), vec!["kept", "now"]);

        item.replay_until_ms = None;
        assert!(!is_undeliverable_exhausted(&sample_item(), || panic!(
            "now must not run when undeliverable_ms is None"
        )));
        item.undeliverable_ms = Some(10_000);
        item.undeliverable_tries = UNDELIVERABLE_TRIES - 1;
        assert!(!is_undeliverable_exhausted(&item, || {
            10_000 + UNDELIVERABLE_MS
        }));
        item.undeliverable_tries = UNDELIVERABLE_TRIES;
        assert!(!is_undeliverable_exhausted(&item, || {
            10_000 + UNDELIVERABLE_MS - 1
        }));
        assert!(is_undeliverable_exhausted(&item, || {
            10_000 + UNDELIVERABLE_MS
        }));

        item.undeliverable_tries = 1;
        assert!(!is_too_old(
            &item,
            || panic!("kept_window_now must not run"),
            || 10_000 + UNDELIVERABLE_MAX_MS - 1
        ));
        assert!(is_too_old(
            &item,
            || panic!("kept_window_now must not run"),
            || 10_000 + UNDELIVERABLE_MAX_MS
        ));
        assert!(is_undeliverable_exhausted(&item, || {
            10_000 + UNDELIVERABLE_MAX_MS
        }));

        // Replay deadline evaluation preserves Withdraw precedence, short-circuits, and order.
        assert!(matches!(
            evaluate_replay_deadline(
                Some(100),
                || panic!("kept_window_now must not run on Withdraw"),
                || panic!("advanced_service_now must not run on Withdraw"),
                Some(Tried::Withdraw),
            ),
            Some(Tried::Withdraw)
        ));
        assert!(
            evaluate_replay_deadline(
                None,
                || panic!("kept_window_now must not run without deadline"),
                || panic!("advanced_service_now must not run without deadline"),
                None,
            )
            .is_none()
        );
        assert!(matches!(
            evaluate_replay_deadline(
                Some(100),
                || 101,
                || panic!("advanced_service_now must not run after local expiry"),
                None,
            ),
            Some(Tried::Withdraw)
        ));
        let deadline_order = std::cell::RefCell::new(Vec::new());
        assert!(matches!(
            evaluate_replay_deadline(
                Some(100),
                || {
                    deadline_order.borrow_mut().push("kept");
                    50
                },
                || {
                    deadline_order.borrow_mut().push("service");
                    None
                },
                None,
            ),
            Some(Tried::Untimed(_))
        ));
        assert_eq!(*deadline_order.borrow(), vec!["kept", "service"]);
        assert!(matches!(
            evaluate_replay_deadline(Some(100), || 50, || None, Some(Tried::Held)),
            Some(Tried::Held)
        ));
        assert!(matches!(
            evaluate_replay_deadline(Some(100), || 50, || Some(101), None),
            Some(Tried::Withdraw)
        ));
        assert!(evaluate_replay_deadline(Some(100), || 50, || Some(100), None).is_none());
    }

    #[test]
    fn test_resolve_reread_seal_validity_and_grant_errors() {
        let key = IdentityKey::from_secret([3; 32]);
        let doc = make_doc(&key, 2, 3, "https://inbox.example");
        let auth = [[7; 32], [8; 32]];

        // Address reread stops when inbox and generation still match; continues when changed.
        let (recorded, outcome) = resolve_reread(
            Reread::Address(doc.inbox().clone(), 2, "same".into()),
            &doc,
            auth,
            None,
        );
        assert!(recorded);
        assert!(matches!(outcome, RereadOutcome::Stop(Tried::Queued(w)) if w == "same"));

        let (recorded, outcome) = resolve_reread(
            Reread::Address(doc.inbox().clone(), 1, "moved".into()),
            &doc,
            auth,
            None,
        );
        assert!(recorded);
        assert!(matches!(outcome, RereadOutcome::Continue));

        // NotHosted reread covers Confirmed and ReadAgain.
        let refusal = HostingRefusal {
            document: doc.hash(),
            authority: auth,
            reads: 5,
            why: "gone".into(),
        };
        let (recorded, outcome) = resolve_reread(
            Reread::NotHosted(refusal),
            &doc,
            auth,
            Some(Brought::Copy(6, doc.hash())),
        );
        assert!(recorded);
        assert!(matches!(
            outcome,
            RereadOutcome::Stop(Tried::Undeliverable(_, UndeliverableReason::NotHosted))
        ));

        // NewApp does not consume a peer reread slot.
        let (recorded, outcome) = resolve_reread(
            Reread::NewApp(serde_json::json!({"a": 1})),
            &doc,
            auth,
            None,
        );
        assert!(!recorded);
        assert!(matches!(outcome, RereadOutcome::TakeStaleKey(_)));

        // Seal validity requires envelope_sent + matching origin and generation.
        let sealed = Sealed {
            envelope: pubky_dispatch_core::envelope::seal_retained(
                &[1; 32],
                &[pubky_dispatch_core::envelope::Recipient::new(
                    pubky_dispatch_core::keys::ReceiveKey::generate(0)
                        .unwrap()
                        .public,
                )],
                &[],
                false,
            )
            .unwrap(),
            apps_version: 1,
            origin: "https://inbox.example".into(),
            generation: 2,
        };
        assert!(!seal_still_valid(&sealed, false, &doc));
        assert!(seal_still_valid(&sealed, true, &doc));
        let moved_doc = make_doc(&key, 3, 4, "https://inbox.example");
        assert!(!seal_still_valid(&sealed, true, &moved_doc));

        // Grant error classifier keeps NotAdmitted queued (own Dispatch), only NotCurrent/CertExpired undeliverable.
        assert!(matches!(
            classify_grant_error(&dispatch_error(ErrorCode::NotCurrent)),
            Tried::Undeliverable(_, UndeliverableReason::NotCurrent)
        ));
        assert!(matches!(
            classify_grant_error(&dispatch_error(ErrorCode::CertExpired)),
            Tried::Undeliverable(_, UndeliverableReason::NotCurrent)
        ));
        assert!(matches!(
            classify_grant_error(&dispatch_error(ErrorCode::NotAdmitted)),
            Tried::Queued(_)
        ));
    }

    #[test]
    fn test_apply_tried_outcomes_and_counters() {
        // Early lane steps and non-timestamped outcomes must not read the clock.
        let mut step_item = sample_item();
        for tried in [
            Tried::Again,
            Tried::GivesWay,
            Tried::GivesBack,
            Tried::Held,
            Tried::Withdraw,
            Tried::UnconfirmedNotHosted("unconfirmed".into()),
        ] {
            let _ = apply_tried(&mut step_item, false, tried, || {
                panic!("now must not run for non-timestamped outcomes")
            });
        }

        // Untimed does not increment tries and does not read the clock.
        let mut item = sample_item();
        assert!(matches!(
            apply_tried(&mut item, false, Tried::Untimed("no clock".into()), || {
                panic!("now must not run for Untimed")
            }),
            TryOutcome::Save {
                check_tries_only: false,
                note_refused: false
            }
        ));
        assert_eq!(item.tries, 0);
        assert_eq!(item.last_error.as_deref(), Some("no clock"));

        // Queued while unreached marks check_tries_only, increments tries, and reads no clock.
        assert!(matches!(
            apply_tried(&mut item, true, Tried::Queued("down".into()), || {
                panic!("now must not run for Queued")
            }),
            TryOutcome::Save {
                check_tries_only: true,
                note_refused: false
            }
        ));
        assert_eq!(item.tries, 1);
        assert!(item.unreached);

        // Undeliverable sets note_refused except for UnknownCode; gives up once exhausted.
        let mut undeliverable_calls = 0usize;
        assert!(matches!(
            apply_tried(
                &mut item,
                false,
                Tried::Undeliverable("unknown".into(), UndeliverableReason::UnknownCode),
                || {
                    undeliverable_calls += 1;
                    3_000
                },
            ),
            TryOutcome::Save {
                check_tries_only: false,
                note_refused: false
            }
        ));
        assert_eq!(undeliverable_calls, 2);

        assert!(matches!(
            apply_tried(
                &mut item,
                false,
                Tried::Undeliverable("denied".into(), UndeliverableReason::NotAdmitted),
                || 4_000,
            ),
            TryOutcome::Save {
                check_tries_only: false,
                note_refused: true
            }
        ));
        // Exhaustion uses its own clock read after count_undeliverable: with the same timestamp
        // at UNDELIVERABLE_MAX_MS - 1 twice it stays queued (control), whereas a 1 ms tick
        // between the two clock reads triggers GiveUp.
        let mut control_item = sample_item();
        control_item.undeliverable_ms = Some(3_000);
        control_item.undeliverable_tries = 1;
        control_item.undeliverable_last_ms = Some(3_000);
        control_item.undeliverable_reason = Some(UndeliverableReason::NotAdmitted);
        let mut boundary_item = control_item.clone();

        let mut control_calls = 0usize;
        assert!(matches!(
            apply_tried(
                &mut control_item,
                false,
                Tried::Undeliverable("control".into(), UndeliverableReason::NotAdmitted),
                || {
                    control_calls += 1;
                    3_000 + UNDELIVERABLE_MAX_MS - 1
                },
            ),
            TryOutcome::Save {
                check_tries_only: false,
                note_refused: true
            }
        ));
        assert_eq!(control_calls, 2);

        let mut boundary_calls = 0usize;
        assert!(matches!(
            apply_tried(
                &mut boundary_item,
                false,
                Tried::Undeliverable("boundary".into(), UndeliverableReason::NotAdmitted),
                || {
                    boundary_calls += 1;
                    if boundary_calls == 1 {
                        3_000 + UNDELIVERABLE_MAX_MS - 1
                    } else {
                        3_000 + UNDELIVERABLE_MAX_MS
                    }
                },
            ),
            TryOutcome::GiveUp
        ));
        assert_eq!(boundary_calls, 2);

        // Withdraw gives up without reading the clock; Failed reads once and routes to KeepRefused.
        let mut withdraw_item = sample_item();
        assert!(matches!(
            apply_tried(&mut withdraw_item, false, Tried::Withdraw, || {
                panic!("now must not run for Withdraw")
            }),
            TryOutcome::GiveUp
        ));
        let mut failed_item = sample_item();
        let mut failed_calls = 0usize;
        assert!(matches!(
            apply_tried(
                &mut failed_item,
                false,
                Tried::Failed("too large".into()),
                || {
                    failed_calls += 1;
                    6_000
                }
            ),
            TryOutcome::KeepRefused
        ));
        assert_eq!(failed_calls, 1);
        assert_eq!(failed_item.failed, Some(("too large".into(), 6_000)));
        assert_eq!(failed_item.tries, 1);
    }

    struct ScriptedClock {
        current: std::sync::atomic::AtomicU64,
        scripted: std::sync::Mutex<std::collections::VecDeque<u64>>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl ScriptedClock {
        fn new(start_ms: u64) -> Self {
            Self {
                current: std::sync::atomic::AtomicU64::new(start_ms),
                scripted: std::sync::Mutex::new(std::collections::VecDeque::new()),
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn push_readings(&self, readings: &[u64]) {
            let mut queue = self.scripted.lock().unwrap();
            queue.extend(readings.iter().copied());
        }

        fn reset_calls(&self) {
            self.calls.store(0, std::sync::atomic::Ordering::SeqCst);
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn scripted_remaining(&self) -> usize {
            self.scripted.lock().unwrap().len()
        }
    }

    impl crate::clock::Clock for ScriptedClock {
        fn now_ms(&self) -> u64 {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if let Some(next) = self.scripted.lock().unwrap().pop_front() {
                self.current
                    .store(next, std::sync::atomic::Ordering::SeqCst);
                next
            } else {
                self.current.load(std::sync::atomic::Ordering::SeqCst)
            }
        }
    }

    type CommitHook = Box<dyn FnOnce() + Send>;

    struct OutboxCommitHookStore {
        inner: Arc<dyn crate::store::StateStore>,
        target_key: std::sync::Mutex<Option<Vec<u8>>>,
        on_outbox_put: std::sync::Mutex<Option<CommitHook>>,
        outbox_puts: std::sync::atomic::AtomicUsize,
    }

    impl OutboxCommitHookStore {
        fn new(inner: Arc<dyn crate::store::StateStore>) -> Self {
            Self {
                inner,
                target_key: std::sync::Mutex::new(None),
                on_outbox_put: std::sync::Mutex::new(None),
                outbox_puts: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn arm(&self, key: Vec<u8>, hook: impl FnOnce() + Send + 'static) {
            self.outbox_puts
                .store(0, std::sync::atomic::Ordering::SeqCst);
            *self.target_key.lock().unwrap() = Some(key);
            *self.on_outbox_put.lock().unwrap() = Some(Box::new(hook));
        }

        fn outbox_puts(&self) -> usize {
            self.outbox_puts.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn maybe_fire(&self, batch: &crate::store::WriteBatch) {
            let matches = {
                let target = self.target_key.lock().unwrap();
                target.as_ref().is_some_and(|want| {
                    batch.writes().iter().any(|write| {
                        matches!(write, crate::store::Write::Put { key, .. } if key == want)
                    })
                })
            };
            if matches {
                self.outbox_puts
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let hook = self.on_outbox_put.lock().unwrap().take();
                if let Some(hook) = hook {
                    hook();
                }
            }
        }
    }

    impl crate::store::StateStore for OutboxCommitHookStore {
        fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, crate::error::StoreError> {
            self.inner.get(ns, key)
        }

        fn scan(
            &self,
            ns: &str,
            prefix: &[u8],
            after: Option<&[u8]>,
            limit: u32,
        ) -> Result<Vec<crate::store::KeyValue>, crate::error::StoreError> {
            self.inner.scan(ns, prefix, after, limit)
        }

        fn commit(&self, batch: crate::store::WriteBatch) -> Result<(), crate::error::StoreError> {
            self.maybe_fire(&batch);
            self.inner.commit(batch)
        }

        fn acquire(
            &self,
            ns: &str,
            owner: crate::store::StoreOwner,
        ) -> Result<crate::store::AcquireOutcome, crate::error::StoreError> {
            self.inner.acquire(ns, owner)
        }

        fn commit_if(
            &self,
            ns: &str,
            owner: crate::store::StoreOwner,
            batch: crate::store::WriteBatch,
        ) -> Result<crate::store::CommitOutcome, crate::error::StoreError> {
            self.maybe_fire(&batch);
            self.inner.commit_if(ns, owner, batch)
        }
    }

    fn note_to_bob(world: &crate::app::tests::World, text: &str) -> super::super::OutgoingMessage {
        let mut body = serde_json::Map::new();
        body.insert("text".into(), serde_json::json!(text));
        super::super::OutgoingMessage::new(world.bob.public(), "sample.note", body)
    }

    /// A backward clock step between `kept_window_now` and `clock.elapsed` inside
    /// `replay_deadline_decision` invalidates the live service-time sample, so sending waits
    /// until fresh service time arrives instead of delivering with a stale `elapsed` value.
    #[tokio::test]
    async fn test_send_replay_deadline_backward_clock_step_waits_for_fresh_time() {
        use crate::clock::Clock as _;

        let world = crate::app::tests::World::new();
        let peer = crate::testing::PeerDispatch::new(
            crate::app::tests::identity("bob"),
            crate::testing::PEER_ORIGIN,
            Arc::clone(&world.clock),
            Arc::clone(&world.homeserver),
        );
        peer.add_app(
            "shop",
            &crate::testing::AppSpec::new(&["sample-a"]),
            &["sample.note", "sample.resend"],
            false,
        )
        .unwrap();
        let router = Arc::new(crate::testing::Router::new());
        router.add_dispatch(crate::testing::DISPATCH_ORIGIN, &world.dispatch);
        router.add(crate::testing::PEER_ORIGIN, peer.transport());

        let t0 = world.clock.now_ms();
        let clock = Arc::new(ScriptedClock::new(t0));
        let store = Arc::new(OutboxCommitHookStore::new(
            Arc::clone(&world.store) as Arc<dyn crate::store::StateStore>
        ));
        let mut env = world.signer.env_with(
            Arc::clone(&store) as Arc<dyn crate::store::StateStore>,
            Arc::clone(&router) as Arc<dyn crate::transport::Transport>,
        );
        env.clock = Arc::clone(&clock) as Arc<dyn crate::clock::Clock>;

        let request = world.approve(&crate::app::tests::app_keys("wallet"), &["sample-a"]);
        let mut app = crate::app::App::join(
            env,
            world.protocol.clone(),
            crate::app::tests::World::config(),
            request,
        )
        .await
        .unwrap();

        let (msg_id, delivery) = app.send(note_to_bob(&world, "first")).await.unwrap();
        assert!(matches!(delivery, super::super::Delivery::Accepted { .. }));
        let received_before = peer.received().len();
        assert_eq!(received_before, 1);

        // Queue a re-send: it carries a live replay deadline and has not been sealed/sent yet.
        app.queue_again(&msg_id).await.unwrap();
        app.fresh_service_time().await.unwrap();
        assert!(app.time_fresh_at.is_some());

        // Short-circuit checks on is_too_old and App::replay_deadline_decision without
        // disturbing the monotonic clock run.
        let mut no_bounds = sample_item();
        clock.reset_calls();
        assert!(!is_too_old(
            &no_bounds,
            || app.kept_window_now(),
            || app.now()
        ));
        assert_eq!(clock.calls(), 0);
        no_bounds.replay_until_ms = Some(t0 - 1);
        no_bounds.undeliverable_ms = Some(0);
        clock.reset_calls();
        assert!(is_too_old(
            &no_bounds,
            || app.kept_window_now(),
            || app.now()
        ));
        assert_eq!(clock.calls(), 1);

        let record = app.outbox_record(&msg_id).await.unwrap();
        assert!(record.replay_until_ms.is_some());
        clock.reset_calls();
        assert!(matches!(
            app.replay_deadline_decision(&record, Some(Tried::Withdraw)),
            Some(Tried::Withdraw)
        ));
        assert_eq!(clock.calls(), 0);
        let mut without_deadline = sample_item();
        without_deadline.replay_until_ms = None;
        clock.reset_calls();
        assert!(
            app.replay_deadline_decision(&without_deadline, None)
                .is_none()
        );
        assert_eq!(clock.calls(), 0);
        clock.reset_calls();
        assert!(matches!(
            app.replay_deadline_decision(&no_bounds, None),
            Some(Tried::Withdraw)
        ));
        assert_eq!(clock.calls(), 1);

        // During flush_outbox, deliver_inner saves the freshly sealed item right before calling
        // replay_deadline_decision. Step the clock backward between kept_window_now (t0) and
        // clock.elapsed (t0 - 5_000): sending must wait as Untimed instead of delivering.
        let hook_fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fired_flag = Arc::clone(&hook_fired);
        let clock_for_hook = Arc::clone(&clock);
        store.arm(super::super::out_key(&msg_id).into_bytes(), move || {
            fired_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            clock_for_hook.push_readings(&[t0, t0 - 5_000]);
        });

        let report = app.flush_outbox().await.unwrap();
        assert!(hook_fired.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(clock.scripted_remaining(), 0);
        assert!(report.done.is_empty(), "{report:?}");
        assert_eq!(report.queued, vec![msg_id.clone()]);
        assert_eq!(peer.received().len(), received_before);
        assert!(matches!(
            app.delivery(&msg_id).await.unwrap(),
            Some(super::super::Delivery::Queued {
                tries: 0,
                last_error: Some(ref err),
                ..
            }) if err.contains("fresh service clock sample")
        ));

        // While own Dispatch cannot provide fresh service time, flushing keeps waiting.
        world
            .dispatch
            .fail_next(crate::testing::Fault::Unreachable {
                path: "feed".into(),
                after: 0,
            });
        let still_waiting = app.flush_outbox().await.unwrap();
        assert!(still_waiting.done.is_empty(), "{still_waiting:?}");
        assert_eq!(still_waiting.queued, vec![msg_id.clone()]);
        assert_eq!(peer.received().len(), received_before);

        // Once fresh service time arrives on the new clock run, the next flush delivers.
        let delivered = app.flush_outbox().await.unwrap();
        assert_eq!(delivered.done, vec![msg_id.clone()], "{delivered:?}");
        assert!(delivered.queued.is_empty(), "{delivered:?}");
        assert_eq!(peer.received().len(), received_before + 1);
    }

    /// Refusal retry delay (`note_refused`) must sample the clock after the awaited `save_item`
    /// commit completes so a slow save does not consume the retry interval.
    #[tokio::test]
    async fn test_send_refusal_backoff_samples_clock_after_save_item() {
        use crate::clock::Clock as _;
        const SAVE_DELAY_MS: u64 = 5 * 60_000;

        let world = crate::app::tests::World::new();
        let peer = crate::testing::PeerDispatch::new(
            crate::app::tests::identity("bob"),
            crate::testing::PEER_ORIGIN,
            Arc::clone(&world.clock),
            Arc::clone(&world.homeserver),
        );
        peer.add_app(
            "shop",
            &crate::testing::AppSpec::new(&["sample-a"]),
            &["sample.note", "sample.resend"],
            false,
        )
        .unwrap();
        let router = Arc::new(crate::testing::Router::new());
        router.add_dispatch(crate::testing::DISPATCH_ORIGIN, &world.dispatch);
        router.add(crate::testing::PEER_ORIGIN, peer.transport());

        let store = Arc::new(OutboxCommitHookStore::new(
            Arc::clone(&world.store) as Arc<dyn crate::store::StateStore>
        ));
        let env = world.signer.env_with(
            Arc::clone(&store) as Arc<dyn crate::store::StateStore>,
            Arc::clone(&router) as Arc<dyn crate::transport::Transport>,
        );
        let request = world.approve(&crate::app::tests::app_keys("wallet"), &["sample-a"]);
        let mut app = crate::app::App::join(
            env,
            world.protocol.clone(),
            crate::app::tests::World::config(),
            request,
        )
        .await
        .unwrap();

        peer.lock().admitted = Some(Default::default());
        let (msg_id, _) = app.send(note_to_bob(&world, "refused")).await.unwrap();

        // Advance past the initial hourly window so the next flush asks Bob and enters the
        // hourly refusal backoff regime with the existing sealed envelope reused.
        world.clock.advance_ms(super::super::UNDELIVERABLE_RETRY_MS);
        let t1 = world.clock.now_ms();

        let hook_fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fired_flag = Arc::clone(&hook_fired);
        let clock_for_hook = Arc::clone(&world.clock);
        store.arm(super::super::out_key(&msg_id).into_bytes(), move || {
            fired_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            clock_for_hook.advance_ms(SAVE_DELAY_MS);
        });

        let report = app.flush_outbox().await.unwrap();
        assert!(hook_fired.load(std::sync::atomic::Ordering::SeqCst));
        // Only the post-refusal save_item put occurred during this flush (existing seal reused).
        assert_eq!(store.outbox_puts(), 1);
        assert_eq!(report.queued, vec![msg_id.clone()]);
        assert_eq!(app.lanes.refused_at(&msg_id), Some(t1 + SAVE_DELAY_MS));

        let asked_of_bob = || {
            router
                .log()
                .iter()
                .filter(|line| line.contains(crate::testing::PEER_ORIGIN))
                .count()
        };

        // At t1 + UNDELIVERABLE_RETRY_MS (before the post-save interval finishes), the item
        // must still rest instead of spending the save delay out of its retry window.
        world
            .clock
            .set_ms(t1 + super::super::UNDELIVERABLE_RETRY_MS);
        let before = asked_of_bob();
        app.flush_outbox().await.unwrap();
        assert_eq!(asked_of_bob(), before);

        world
            .clock
            .set_ms(t1 + SAVE_DELAY_MS + super::super::UNDELIVERABLE_RETRY_MS - 1);
        app.flush_outbox().await.unwrap();
        assert_eq!(asked_of_bob(), before);

        // One millisecond later, the full post-save retry interval has elapsed.
        world
            .clock
            .set_ms(t1 + SAVE_DELAY_MS + super::super::UNDELIVERABLE_RETRY_MS);
        app.flush_outbox().await.unwrap();
        assert!(asked_of_bob() > before);
    }
}
