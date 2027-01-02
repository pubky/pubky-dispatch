//! Claims, the app's side (Dispatch spec 6.3, 8.3, 10.2; Dispatch wire 6.2 `claim`, 6.5, 6.8,
//! 7.4.8).
//!
//! The app doesn't decide what an obligation is or when to act on it: that is the
//! protocol's. It gives the protocol the claim primitives:
//!
//! - [`ClaimOp`] builds the entries (`attempt`, `done` with its basis, `failed`, `unknown`)
//!   for a batch, with conditions; [`App::write_claim`] writes one and checks an `attempt`'s
//!   proof before the protocol carries the attempt out (Dispatch wire 6.5 "Binding").
//! - [`App::read_claim`] reads a claim and checks its entries and proofs (Dispatch wire
//!   7.4.8); [`App::read_claims`] reads many at once, from the list of claims, whose views
//!   also stand for a read of each claim the app holds as listed.
//! - The app keeps, per claim key, the newest claim view and the proof that shows it
//!   SETTLED, with the deadline it computes itself for the obligation, as evidence until
//!   the later of the bounds of Dispatch wire 6.8 "Pinned deadline and evidence" has passed
//!   (`claim/<claim_key>`), and the signed entries it saw
//!   (`clent/<claim_key>/<generation>/<step>`).
//!   Entries in the feed update both. A Dispatch that shows nothing for a claim the app holds
//!   evidence of, before the service may delete it, has rolled back (Dispatch spec 6.3),
//!   unless the app took a provider loss since it last saw the claim (`clloss`,
//!   `clseen/<claim_key>`; Dispatch spec 12.6 step 5).
//! - [`App::claim_doubt`] answers the doubtful and orphaned rules (Dispatch spec 10.2, 12.2
//!   step 3; Dispatch wire 6.8 "Doubtful claims"): no automatic attempt on such a claim.

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::chain::{ChainEnvelope, TransitionProof, check_attempt_proof};
use pubky_dispatch_core::claims::{
    Basis, ClaimEntry, ClaimStatus, ClaimView, EntryKind, MAX_CLAIM_AGE_MS, Outcome,
    RECONCILIATION_MS, SERVICE_AHEAD_BOUND_MS,
};
use pubky_dispatch_core::enc::{b64, serde_b64, unb64_array};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::{Condition, OpKind, SignedOp};
use pubky_dispatch_core::records::{AppCert, IdentityDoc, Standing};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::batch::OpBatch;
use super::checked::CheckedWrites;
use super::error::{Alarm, Refusal};
use super::events::AppEvent;
use super::records::KeptOp;
use super::records::store::RecordStore;
use super::session::CommitWriter;
use super::state::{Meta, Reader, ServiceTime, Tx, key};
use super::writer_certs::WriterCertCache;
use super::{App, AppError};
use crate::client::answers::{ClaimAnswer, ClaimEntryItem, ClaimPage};
use crate::clock::Clock;
use crate::error::ClientError;

const CLAIM_PREFIX: &str = "claim/";
const ENTRY_PREFIX: &str = "clent/";
/// A claim the app follows that a read reads again (`clread/<claim_key>`), with when it was
/// marked, device time: the oldest marks go first.
const REREAD_PREFIX: &str = "clread/";
/// The feed showed the stub of an operation since the claims the app follows were last
/// marked to read again (`clstub`).
pub(crate) const STUB_SEEN: &str = "clstub";

/// The generation the newest provider loss the app took ended (`clloss`), written in the
/// commit that takes the loss: from then on the app notes where it sees each claim
/// ([`SeenAt`]). Absent before one.
pub(super) const LAST_LOSS: &str = "clloss";
/// Where the app saw a claim, once it took a provider loss (`clseen/<claim_key>`).
const SEEN_PREFIX: &str = "clseen/";

/// The most claims one read reads again one by one after its feed showed the stub of an
/// operation (Dispatch wire 7.5). Each is a request of its own (`GET /claims/{claim_key}`), so
/// the bound keeps a read's cost and time bounded when the app follows many claims at once,
/// while covering the claims a protocol has in flight together, such as one obligation's
/// attempt and its outcome, in one read. 16 is also how many entries stored locally a read
/// tries again ([`super::PARKED_RETRIES_PER_READ`]). The claims past it stay marked, oldest
/// mark first, for the next read. The claims that the list of claims answers for come on top.
pub const CLAIM_REREADS_PER_READ: usize = 16;

/// From how many claims to read again a read asks for a page of the list of claims first
/// (`GET /claims`, Dispatch wire 7.4.8), and how many of them a page must show for the read to
/// ask for the next one. A page is one request, but it carries the account's other claims too:
/// about 0.5 KB for each, 0.5 MB for a full page of 1000, beside 4.5 KB for the read of one
/// claim with two entries. At 10 Mbit/s a full page takes about 0.4 s, as long as four round
/// trips of 100 ms, which is what it saves for five claims.
const CLAIMS_PER_LISTED_PAGE: usize = 5;

pub(crate) fn claim_key_of(claim_key: &[u8; 32]) -> String {
    format!("{CLAIM_PREFIX}{}", b64(claim_key))
}

pub(super) fn reread_key(claim_key: &[u8; 32]) -> String {
    format!("{REREAD_PREFIX}{}", b64(claim_key))
}

fn decode_claim_key(rest: &str) -> Result<[u8; 32], AppError> {
    unb64_array::<32>(rest).map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))
}

fn seen_key(claim_key: &[u8; 32]) -> String {
    format!("{SEEN_PREFIX}{}", b64(claim_key))
}

/// The entries the app keeps of a claim.
fn entries_prefix(claim_key: &[u8; 32]) -> String {
    format!("{ENTRY_PREFIX}{}/", b64(claim_key))
}

/// An entry by its step at the service of `generation`, whose proof it carries: the steps
/// start anew after a provider loss, and the lost service's entries are still evidence.
fn entry_key(claim_key: &[u8; 32], generation: u64, step: u64) -> String {
    let prefix = entries_prefix(claim_key);
    format!("{prefix}{}/{}", key::num(generation), key::num(step))
}

/// The deadline the app computes itself for an obligation, which decides with the claim's
/// pinned one how long it keeps the claim's evidence (Dispatch wire 6.8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObligationDeadline {
    /// The app hasn't said.
    #[default]
    NotKnown,
    /// The app computes none: what created the obligation sets no deadline.
    NoDeadline,
    /// `d + 1 ms`, as an `attempt` would pin it, in Unix milliseconds.
    At(u64),
}

/// A claim entry for a batch (Dispatch wire 6.2 `claim`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimOp {
    entry: ClaimEntry,
}

impl ClaimOp {
    /// `attempt` (row 1): a new attempt, orphaned after `orphan_after_s` seconds, pinning
    /// `deadline` (`d + 1 ms`, [`pubky_dispatch_core::claims::attempt_deadline`]) or none.
    pub fn attempt(
        claim_key: [u8; 32],
        expected_step: u64,
        attempt_id: [u8; 16],
        orphan_after_s: u64,
        deadline: Option<u64>,
    ) -> Self {
        Self::of(
            claim_key,
            expected_step,
            attempt_id,
            EntryKind::Attempt {
                orphan_after: orphan_after_s,
                deadline,
            },
        )
    }

    /// `done` (rows 2 to 4), with its basis and at most one `evidence_ref`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Usage`] for basis `evidence` without `evidence_ref` (Dispatch wire 6.8
    /// "Malformed").
    pub fn done(
        claim_key: [u8; 32],
        expected_step: u64,
        attempt_id: [u8; 16],
        basis: Basis,
        evidence_ref: Option<[u8; 32]>,
    ) -> Result<Self, AppError> {
        if basis == Basis::Evidence && evidence_ref.is_none() {
            return Err(Refusal::Usage(
                "Dispatch wire 6.8: basis evidence without evidence_ref".into(),
            )
            .into());
        }
        Ok(Self::of(
            claim_key,
            expected_step,
            attempt_id,
            EntryKind::Done {
                basis,
                evidence_ref,
            },
        ))
    }

    /// `failed` (row 5).
    pub fn failed(claim_key: [u8; 32], expected_step: u64, attempt_id: [u8; 16]) -> Self {
        Self::of(claim_key, expected_step, attempt_id, EntryKind::Failed)
    }

    /// `unknown` (row 6).
    pub fn unknown(claim_key: [u8; 32], expected_step: u64, attempt_id: [u8; 16]) -> Self {
        Self::of(claim_key, expected_step, attempt_id, EntryKind::Unknown)
    }

    fn of(claim_key: [u8; 32], expected_step: u64, attempt_id: [u8; 16], kind: EntryKind) -> Self {
        Self {
            entry: ClaimEntry {
                claim_key,
                attempt_id,
                expected_step,
                kind,
            },
        }
    }

    /// The entry.
    pub fn entry(&self) -> &ClaimEntry {
        &self.entry
    }

    /// The operation, for a batch.
    pub fn kind(&self) -> OpKind {
        OpKind::Claim(self.entry.fields())
    }
}

/// What a service showed of a claim, with the times, on its clock, that say from when it may
/// delete the claim (Dispatch wire 6.8).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Shown {
    /// The newest claim view seen.
    view: Value,
    /// The service time of the newest entry seen, from its stub.
    last_entry_ms: Option<u64>,
    /// The service time when this claim was first observed without entries (such as a
    /// tombstone read by another app), giving a finite retention bound for pin-to-"none"
    /// tombstones (Dispatch wire 6.8).
    #[serde(default)]
    observed_at_ms: Option<u64>,
    /// The service time of the last read that showed an attempt of the claim unresolved: its
    /// last entry comes no earlier (Dispatch wire 6.8).
    #[serde(default)]
    unresolved_at_ms: Option<u64>,
    /// Whether a read found the claim of this view gone once the service may have deleted it.
    /// An attempt the view shows open is orphaned from then on, and
    /// [`AppEvent::ClaimPinDiffers`] isn't raised again at each such read.
    #[serde(default)]
    deleted: bool,
}

impl Shown {
    fn view(&self) -> Result<ClaimView, AppError> {
        Ok(ClaimView::from_value(&self.view)?)
    }

    /// Hold `view`, of the same claim, unless the held one is of a later step. Returns whether
    /// it did.
    fn hold(&mut self, view: &ClaimView) -> bool {
        let newer = self.view().ok().is_none_or(|held| view.step >= held.step);
        if newer {
            self.view = view.to_value();
        }
        newer
    }

    /// Whether `view`, shown at `at`, is of a claim started again since the service deleted the
    /// held one: a `read` shows it where one found that gone, or it lacks an attempt of the held
    /// claim, comes after everything seen of it, and the service may have deleted it by then.
    fn started_again(&self, view: &ClaimView, at: u64, read: bool) -> bool {
        read && self.deleted
            || self.view().is_ok_and(|held| {
                lacks_attempt_of(view, &held)
                    && self.last_entry_from_ms(false) < Some(at)
                    && self.may_have_deleted(&held, at)
            })
    }

    /// The times of a read answered `at`, whose view was taken before ([`KeptClaim::take`]).
    fn note_read(&mut self, read: &ClaimRead, at: u64) {
        if !finished_or_failed(&read.view) && self.view == read.view.to_value() {
            self.unresolved_at_ms = self.unresolved_at_ms.max(Some(at));
        }
        if read.entries.is_empty() {
            self.observed_at_ms.get_or_insert(at);
        }
        for entry in &read.entries {
            self.note_entry(entry.at_ms);
        }
    }

    /// The time of an entry seen.
    fn note_entry(&mut self, at_ms: u64) {
        self.last_entry_ms = self.last_entry_ms.max(Some(at_ms));
    }

    /// Time base for local evidence retention: the time a finished claim's last entry is known
    /// to come no earlier than, otherwise the observation time recorded for an entryless
    /// tombstone (Dispatch wire 6.8). So the evidence stays as long as the service keeps the
    /// claim.
    fn evidence_time_ms(&self) -> Option<u64> {
        self.last_entry_from_ms(true).or(self.observed_at_ms)
    }

    /// The latest service time the claim's last entry is known to come no earlier than
    /// (Dispatch wire 6.8): that of the newest entry seen, or of the last read that showed an
    /// attempt unresolved. The first read without entries counts only while the view isn't
    /// `resolved`: it may be of the finished claim, whose last entry came before it.
    fn last_entry_from_ms(&self, resolved: bool) -> Option<u64> {
        let known = self.last_entry_ms.max(self.unresolved_at_ms);
        if resolved {
            known
        } else {
            known.max(self.observed_at_ms)
        }
    }

    /// From when the service may delete the claim, as far as it showed ([`deletable_from`]).
    fn deletable_from(&self, view: &ClaimView) -> Option<u64> {
        deletable_from(view, self.last_entry_from_ms(finished_or_failed(view)))
    }

    /// Whether the service may have deleted the claim of `view`, the held one, by `at`. A finished
    /// one without that time is pinned to "none" and shown without its entries, such as a SETTLED
    /// tombstone read by a second app: the app doesn't know the last entry's time, so nothing
    /// proves a deletion early (Dispatch spec 6.3, 10.2; Dispatch wire 6.8).
    fn may_have_deleted(&self, view: &ClaimView, at: u64) -> bool {
        self.deletable_from(view)
            .map_or(finished_or_failed(view), |from| at >= from)
    }
}

/// `claim/<claim_key>`: what the app keeps of a claim.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct KeptClaim {
    /// The newest view, of the last service that showed one, but a SETTLED one stays.
    #[serde(flatten)]
    shown: Shown,
    /// The proof that shows the claim SETTLED, the newest one.
    settled_proof: Option<SignedDoc>,
    /// The deadline the app computes itself.
    own_deadline: ObligationDeadline,
    /// What still counts of the claims before the one of `shown`.
    earlier: Option<Earlier>,
}

impl KeptClaim {
    pub(crate) fn view(&self) -> Result<ClaimView, AppError> {
        self.shown.view()
    }

    /// Take `view`, which the service of `generation` showed at `at`, in a `read` of the claim or
    /// in an entry, unless the held one is of a later step. Returns what the times of the answer
    /// that showed `view` go to, or `None` where it isn't of what the app holds.
    ///
    /// A claim starts anew, whatever its step, at the service after a provider loss, and once its
    /// service deleted the one before ([`Shown::started_again`]). What then still counts of the
    /// claim before stays in `earlier`. Any other view that lacks an attempt of the held one is
    /// from before it, or of a claim the service started before it might: it changes nothing,
    /// unless it is the first to show the obligation SETTLED.
    ///
    /// Once this app has seen a claim SETTLED, never let a non-SETTLED view (such as a
    /// recreated FREE claim at a later step) replace it (Dispatch spec 6.3, 10.2; Dispatch
    /// wire 6.8). Beside the SETTLED view of a lost service, `loss` then holds what the next
    /// one shows ([`SeenAt::beside`]); beside one of the same service nothing is held.
    fn take<'a>(
        &'a mut self,
        view: &ClaimView,
        at: u64,
        read: bool,
        generation: u64,
        mut loss: Option<&'a mut SinceLoss>,
    ) -> Option<&'a mut Shown> {
        let settled = view.status == ClaimStatus::Settled;
        let held = self.view().ok();
        let held_settled = held
            .as_ref()
            .is_some_and(|held| held.status == ClaimStatus::Settled);
        let lost = loss
            .as_ref()
            .is_some_and(|loss| loss.view_lost() && generation > loss.lost);
        // What the service of `generation` showed of the claim before.
        let shown = match &loss {
            Some(loss) if lost => loss.seen.beside.as_ref(),
            _ => Some(&self.shown),
        };
        let again = shown.is_some_and(|shown| shown.started_again(view, at, read));
        let other = !again
            && shown
                .and_then(|shown| shown.view().ok())
                .is_some_and(|held| lacks_attempt_of(view, &held));
        if let Some(loss) = &mut loss {
            loss.seen.claim = loss.seen.claim.max(generation);
            loss.seen.beside.take_if(|_| again);
        }
        if other && (held_settled || !settled) {
            return None;
        }
        if held_settled && !settled {
            let loss = loss.filter(|_| lost)?;
            let beside = loss.seen.beside.get_or_insert_default();
            beside.hold(view);
            return Some(beside);
        }
        if lost || again || other {
            if let Some(held) = &held {
                let time = self.shown.evidence_time_ms();
                let earlier = self.earlier.get_or_insert_default();
                if !settled {
                    earlier.left(held, view);
                } else if held_settled {
                    earlier.settled(held, time);
                }
            }
            // Its times are those this service showed of it before, if any: never those of the
            // claim before.
            let beside = loss.as_mut().and_then(|loss| loss.seen.beside.take());
            self.shown = Shown {
                view: Value::Null,
                ..beside.unwrap_or_default()
            };
        }
        if self.shown.hold(view) {
            if let Some(earlier) = &mut self.earlier {
                earlier
                    .attempts
                    .retain(|left| view.attempt(&left.attempt_id).is_none());
            }
            if let Some(loss) = loss {
                loss.seen.view = loss.seen.view.max(generation);
            }
        }
        Some(&mut self.shown)
    }

    /// Keep `proof`, which shows the claim SETTLED, unless the kept one is newer.
    fn keep_settled_proof(&mut self, proof: &TransitionProof) {
        let of = |proof: &TransitionProof| (proof.envelope().generation, proof.envelope().seq);
        let kept = self.settled_proof.as_ref();
        let kept = kept.and_then(|kept| TransitionProof::peek(kept).ok());
        if kept.is_none_or(|kept| of(&kept) <= of(proof)) {
            self.settled_proof = Some(proof.signed().clone());
        }
    }

    /// Whether an attempt of a claim before still counts beside the kept `view`, which doesn't
    /// show it: not once the claim is SETTLED.
    fn unresolved(&self, view: &ClaimView) -> bool {
        view.status != ClaimStatus::Settled
            && self
                .earlier
                .as_ref()
                .is_some_and(|earlier| earlier.possibly_duplicate || !earlier.attempts.is_empty())
    }

    /// What a `404` is judged by: what a service since the loss showed, else the kept view.
    fn current<'a>(&'a mut self, loss: Option<&'a mut SinceLoss>) -> &'a mut Shown {
        loss.and_then(|loss| loss.seen.beside.as_mut())
            .unwrap_or(&mut self.shown)
    }

    /// Whether the claim is known not to be there any more ([`ClaimEvidence::gone`]).
    fn gone(&self, loss: Option<&SinceLoss>) -> bool {
        match loss {
            Some(loss) if loss.view_lost() => {
                let beside = loss.seen.beside.as_ref();
                beside.is_none_or(|beside| beside.deleted)
            }
            _ => self.shown.deleted,
        }
    }

    /// Until when the evidence of `view`, the kept one, stays: `None` for good, or while an
    /// attempt is unresolved. Never before that of the SETTLED evidence it replaced ends, or
    /// before a service since the loss may delete what it showed beside it.
    fn keep_until(&self, view: &ClaimView, loss: Option<&SinceLoss>) -> Option<u64> {
        if !finished_or_failed(view) || self.unresolved(view) {
            return None;
        }
        let earlier = self.earlier.as_ref();
        if self.own_deadline == ObligationDeadline::NoDeadline
            && earlier.is_some_and(|earlier| earlier.settled_pinned)
        {
            return None;
        }
        let until = keep_until(view, self.own_deadline, self.shown.evidence_time_ms())?;
        let settled = earlier.and_then(|earlier| earlier.settled_until_ms);
        let beside = loss
            .and_then(|loss| loss.seen.beside.as_ref())
            .and_then(|beside| beside.deletable_from(&beside.view().ok()?));
        [Some(until), settled, beside].into_iter().flatten().max()
    }
}

/// What still counts of the claims that came before the kept one: at a service lost since, or
/// before a service deleted the claim and it was started again.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Earlier {
    /// The attempts left open or `unknown` that the kept view doesn't show.
    attempts: Vec<LeftAttempt>,
    /// Whether an attempt, which the view that replaced its own didn't show, was `failed` by an
    /// app other than its owner: the next one is possibly a duplicate (Dispatch wire 6.8).
    possibly_duplicate: bool,
    /// Until when the SETTLED evidence that the kept one replaced stays, by its own pin or
    /// times: the latest.
    settled_until_ms: Option<u64>,
    /// Whether that evidence had a deadline pinned: an early pin, for good, where the app
    /// computes none.
    settled_pinned: bool,
}

impl Earlier {
    /// Keep what `held` leaves in doubt that `view`, of the claim after it, doesn't show.
    fn left(&mut self, held: &ClaimView, view: &ClaimView) {
        self.attempts.extend(LeftAttempt::left_by(held));
        self.possibly_duplicate |= held.attempts.iter().any(|a| {
            a.outcome == Outcome::Failed
                && a.resolved_by.is_some_and(|by| by != a.owner)
                && view.attempt(&a.attempt_id).is_none()
        });
    }

    /// Keep the bound of `held`, SETTLED, whose evidence counts from `time`. One without a
    /// bound yet stays for good.
    fn settled(&mut self, held: &ClaimView, time: Option<u64>) {
        let until = keep_until(held, ObligationDeadline::NotKnown, time).unwrap_or(u64::MAX);
        self.settled_until_ms = self.settled_until_ms.max(Some(until));
        self.settled_pinned |= held.deadline.is_some();
    }
}

/// `clseen/<claim_key>`: where the app saw a claim since it took a provider loss (`clloss`).
/// A claim without one was last seen before that loss, at generation 0 here.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct SeenAt {
    /// The newest generation whose service showed the claim.
    claim: u64,
    /// The generation whose service showed the kept view.
    view: u64,
    /// What a service since the loss showed of the claim while the kept view is the lost one's
    /// SETTLED one, which stays. That service must hold the claim as it showed it here.
    beside: Option<Shown>,
}

/// An attempt last shown unresolved: it may have been carried out (Dispatch spec 12.6 step 5;
/// Dispatch wire 6.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct LeftAttempt {
    #[serde(with = "serde_b64")]
    attempt_id: [u8; 16],
    /// Marked `unknown`; open otherwise.
    unknown: bool,
}

impl LeftAttempt {
    /// Those of `view`.
    fn left_by(view: &ClaimView) -> impl Iterator<Item = Self> {
        view.attempts.iter().filter_map(|a| {
            matches!(a.outcome, Outcome::Open | Outcome::Unknown).then_some(Self {
                attempt_id: a.attempt_id,
                unknown: a.outcome == Outcome::Unknown,
            })
        })
    }
}

/// Where the app saw a claim, against the newest provider loss it took.
struct SinceLoss {
    /// The generation that loss ended.
    lost: u64,
    seen: SeenAt,
}

impl SinceLoss {
    /// Whether no service since the loss showed the app the claim: the one followed may never
    /// have held it.
    fn claim_lost(&self) -> bool {
        self.seen.claim <= self.lost
    }

    /// Whether the kept view is the lost service's.
    fn view_lost(&self) -> bool {
        self.seen.view <= self.lost
    }
}

/// `clent/<claim_key>/<generation>/<step>`: a signed entry and its proof, as evidence for uploads.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct KeptEntry {
    op: SignedDoc,
    proof: SignedDoc,
    seq: u64,
}

/// The evidence the app keeps for a claim.
///
/// Whether the claim is still there and whose word `view` is are two questions (Dispatch spec
/// 6.3, 12.6):
///
/// | `gone` | `view_lost` | The claim |
/// |---|---|---|
/// | `false` | `false` | is there, as far as the app knows, as `view` shows it |
/// | `true` | `false` | was found deleted by a read, at the service that showed `view` |
/// | `true` | `true` | was at a service lost since, and none after the loss shows one, or a read found that one deleted too |
/// | `false` | `true` | was SETTLED at a service lost since, and one after the loss shows it otherwise |
///
/// Neither says whether an attempt was carried out, which [`App::claim_doubt`] judges, nor that
/// `view` counts no more: a claim seen SETTLED stays so.
#[derive(Clone, Debug, PartialEq)]
pub struct ClaimEvidence {
    /// The newest claim view seen.
    pub view: ClaimView,
    /// The transition proof that shows the claim SETTLED, if one was seen.
    pub settled_proof: Option<SignedDoc>,
    /// The deadline the app computes itself.
    pub own_deadline: ObligationDeadline,
    /// Until when the app keeps the evidence, service time; `None` for good (an early pin)
    /// or for a claim with an attempt still unresolved.
    pub keep_until_ms: Option<u64>,
    /// Whether the claim is known not to be there any more. `false` doesn't say that it is:
    /// only a read does. A SETTLED claim found deleted stays gone when its service starts
    /// another one under the same key.
    pub gone: bool,
    /// Whether the service that showed `view` is lost since. It says nothing of what the one
    /// followed now shows.
    pub view_lost: bool,
}

/// A claim entry read with its proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimEntryRead {
    /// The claim's step before the entry.
    pub step: u64,
    /// The entry's `seq`.
    pub seq: u64,
    /// The writer.
    pub writer: Option<[u8; 16]>,
    /// The entry.
    pub entry: ClaimEntry,
    /// When the service applied it, from its proof.
    pub at_ms: u64,
}

/// A claim as `GET /claims/{claim_key}` shows it, checked (Dispatch wire 7.4.8).
#[derive(Clone, Debug, PartialEq)]
pub struct ClaimRead {
    /// The claim view.
    pub view: ClaimView,
    /// The entries, oldest first; none for a tombstone.
    pub entries: Vec<ClaimEntryRead>,
}

/// The outcome of reading a claim from the Dispatch with its kept evidence (Dispatch spec
/// 6.3, 10.2 "Finished claims"; Dispatch wire 6.8, 7.4.8).
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum ClaimLookup {
    /// The Dispatch returned the claim (live or tombstone) and the signed entries and proofs
    /// from that same checked answer.
    Found {
        /// The checked claim view and entries.
        read: ClaimRead,
        /// The signed entries and proofs from that same service answer.
        entries: Vec<ClaimEntryItem>,
    },
    /// The Dispatch returned `404` after the claim's deletion time while this app still
    /// keeps evidence of the claim (until its own retention bound, Dispatch wire 6.8), or
    /// after a provider loss since this app last saw the claim (Dispatch spec 12.6 step 5).
    /// The kept view may still show an attempt `open` or `unknown`: this app doesn't know its
    /// outcome. Distinct from [`Self::Absent`], because a recovery upload can later bring the
    /// claim's attempt back.
    DeletedAfterFinish(Box<ClaimEvidence>),
    /// The Dispatch holds nothing for the key and this app keeps no evidence of it.
    Absent,
}

impl ClaimLookup {
    /// The live or tombstone claim returned by the service, if present.
    pub fn into_read(self) -> Option<ClaimRead> {
        match self {
            Self::Found { read, .. } => Some(read),
            Self::DeletedAfterFinish(_) | Self::Absent => None,
        }
    }

    pub(crate) fn into_fetch(self) -> super::context::ClaimFetch {
        match self {
            Self::Found { read, .. } => super::context::ClaimFetch::Read(read),
            Self::DeletedAfterFinish(evidence) => {
                super::context::ClaimFetch::DeletedAfterFinish(evidence)
            }
            Self::Absent => super::context::ClaimFetch::Absent,
        }
    }
}

/// An entry the Dispatch took, with its proof.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct ClaimWritten {
    /// The claim view after the entry; for a [`ClaimWritten::repeated`] entry, the view the
    /// Dispatch's `409 conflict` showed.
    pub view: ClaimView,
    /// The entry's transition proof, bound to the operation: for a
    /// [`ClaimWritten::repeated`] entry, the proof of the app's own earlier entry.
    pub proof: TransitionProof,
    /// The attempt the entry and its proof are about: the one the call asked for.
    pub attempt_id: [u8; 16],
    /// Whether the Dispatch had already applied this app's own entry at the step the call
    /// asked for, of the same type and attempt: the call's own entry was refused (`409
    /// conflict`), and this is that entry's outcome ([`App::write_claim`]). It need not be
    /// the caller's own earlier call whose answer was lost, such as a kept batch sent again:
    /// it may be an entry the app kept from its feed, written by another device of the app
    /// or by an effect's batch, under the same attempt ID.
    pub repeated: bool,
}

/// Why no automatic attempt relies on a claim (Dispatch spec 10.2, 12.2 step 3; Dispatch wire
/// 6.8 "Doubtful claims").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimDoubt {
    /// Attempts marked `unknown`.
    pub unknown: Vec<[u8; 16]>,
    /// Open attempts orphaned now: their owner isn't current, or `orphan_after` has passed,
    /// or they came from a recovery upload, or a service lost since left them open, or a read
    /// found their claim deleted, so this app doesn't know how they ended.
    pub orphaned: Vec<[u8; 16]>,
    /// The next `attempt` would be flagged `possibly_duplicate`.
    pub next_possibly_duplicate: bool,
    /// Uploads after a provider loss conflict.
    pub divergent: bool,
    /// An entry by an app the own `identity.json` lists as removed, after its
    /// `distrust_from`.
    pub after_distrust: bool,
    /// The pinned deadline is earlier than the app's own, or the app computes none (Dispatch
    /// wire 6.8).
    pub early_pin: bool,
}

impl ClaimDoubt {
    /// Whether any rule makes the claim doubtful.
    pub fn doubtful(&self) -> bool {
        !self.unknown.is_empty()
            || !self.orphaned.is_empty()
            || self.next_possibly_duplicate
            || self.divergent
            || self.after_distrust
            || self.early_pin
    }
}

/// The pin of a claim view: `None` while no attempt pinned one, `Some(None)` for a pin to
/// "none" (Dispatch wire 6.8).
fn pin_of(view: &ClaimView) -> Option<Option<u64>> {
    if view.attempts.is_empty() {
        None
    } else {
        Some(view.deadline)
    }
}

/// Whether the pin differs from the app's own deadline: early, later, or "none" beside a
/// deadline (Dispatch wire 6.8).
fn pin_differs(view: &ClaimView, own: ObligationDeadline) -> bool {
    match (pin_of(view), own) {
        (Some(Some(pinned)), ObligationDeadline::At(own)) => pinned != own,
        (Some(Some(_)), ObligationDeadline::NoDeadline) => true,
        (Some(None), ObligationDeadline::At(_)) => true,
        _ => false,
    }
}

/// Until when evidence is kept (Dispatch wire 6.8 "Pinned deadline and evidence"); `None` for
/// good (an early pin, or a pin to "none" with no observed entry time yet).
fn keep_until(view: &ClaimView, own: ObligationDeadline, proof_time: Option<u64>) -> Option<u64> {
    match (pin_of(view), own) {
        (Some(Some(pinned)), ObligationDeadline::At(own)) => {
            Some(pinned.max(own).saturating_add(RECONCILIATION_MS))
        }
        // A pinned deadline where the app computes none is an early pin: kept for good.
        (Some(Some(_)), ObligationDeadline::NoDeadline) => None,
        (Some(Some(pinned)), ObligationDeadline::NotKnown) => {
            Some(pinned.saturating_add(RECONCILIATION_MS))
        }
        (_, ObligationDeadline::At(own)) => proof_time.map(|t| {
            own.saturating_add(RECONCILIATION_MS)
                .max(t.saturating_add(MAX_CLAIM_AGE_MS))
        }),
        (_, _) => proof_time.map(|t| t.saturating_add(MAX_CLAIM_AGE_MS)),
    }
}

/// From when the service may delete a claim (Dispatch wire 6.8): once it is finished or its
/// every attempt failed, which a claim the view shows unresolved may have become since. No
/// later entry brings this forward: the pin is fixed, and a claim pinned to "none" is kept
/// from its last entry.
fn deletable_from(view: &ClaimView, last_entry: Option<u64>) -> Option<u64> {
    match pin_of(view)? {
        Some(pinned) => Some(pinned.saturating_add(RECONCILIATION_MS)),
        None => last_entry.map(|last| last.saturating_add(MAX_CLAIM_AGE_MS)),
    }
}

/// Whether the claims of `page` come after `after`, the key it was asked for after, in the
/// order of their keys, the last one its `next` where it has one (Dispatch wire 7.4.8): so a
/// listing gets on with each page; and whether each is a tombstone only as a finished claim is
/// ([`check_tombstone`]). `Err` names the contradiction.
pub(super) fn check_claim_page(
    after: Option<[u8; 32]>,
    page: &ClaimPage,
) -> Result<(), &'static str> {
    let mut last = after;
    for view in &page.claims {
        if last.is_some_and(|last| view.claim_key <= last) {
            return Err("Dispatch wire 7.4.8: a page of claims out of order");
        }
        last = Some(view.claim_key);
        check_tombstone(view)?;
    }
    if page.next.is_some() && (page.claims.is_empty() || page.next != last) {
        return Err("Dispatch wire 7.4.8: a page of claims whose next isn't its last claim");
    }
    Ok(())
}

/// Whether `view`, if it is a tombstone, is one of a finished claim: SETTLED by a `done`, with
/// every attempt `done` or `failed`, none current and no next one (Dispatch wire 6.8). `Err`
/// names the contradiction.
fn check_tombstone(view: &ClaimView) -> Result<(), &'static str> {
    let compacted = finished(view)
        && view.attempts.iter().any(|a| a.outcome == Outcome::Done)
        && view.owner.is_none()
        && view.attempt_id.is_none()
        && !view.next_possibly_duplicate;
    if view.tombstone && !compacted {
        return Err("Dispatch wire 6.8: a tombstone of a claim that isn't finished");
    }
    Ok(())
}

/// Whether the app holds a claim as finished: SETTLED with every attempt `done` or
/// `failed`, the state that compacts it (Dispatch wire 6.8 "Tombstones"). A SETTLED claim with
/// an attempt still open isn't: that attempt's outcome comes as a stub too (Dispatch wire 7.5).
fn finished(view: &ClaimView) -> bool {
    view.status == ClaimStatus::Settled && finished_or_failed(view)
}

/// Whether a claim the app holds is one it reads again after its feed showed the stub of an
/// operation (Dispatch wire 7.5): any claim it doesn't hold as finished, and whose view it can
/// read, but one whose every attempt failed past the time the service may delete it (Dispatch
/// wire 6.8 "Failed claims"), which nothing changes any more, with no attempt of a claim before
/// it still counting, which a SETTLED view ends.
fn followed(kept: &KeptClaim, now: u64) -> bool {
    let Ok(view) = kept.view() else {
        return true;
    };
    if finished(&view) {
        return false;
    }
    let deletable = finished_or_failed(&view)
        .then(|| kept.shown.deletable_from(&view))
        .flatten();
    deletable.is_none_or(|from| now < from) || kept.unresolved(&view)
}

/// Whether `view` lacks an attempt that `held` shows: it is of an earlier step, or of another
/// claim under the same key, since a claim keeps its attempts. The same ID opened at another time
/// is another attempt, written again.
fn lacks_attempt_of(view: &ClaimView, held: &ClaimView) -> bool {
    held.attempts.iter().any(|held| {
        view.attempt(&held.attempt_id)
            .is_none_or(|a| a.opened_at != held.opened_at)
    })
}

fn finished_or_failed(view: &ClaimView) -> bool {
    let resolved = view
        .attempts
        .iter()
        .all(|a| matches!(a.outcome, Outcome::Done | Outcome::Failed));
    !view.attempts.is_empty() && resolved
}

/// What the app keeps of a claim.
pub(crate) async fn read_kept_claim(
    reader: &Reader,
    claim_key: &[u8; 32],
) -> Result<Option<KeptClaim>, AppError> {
    reader.get(&claim_key_of(claim_key)).await
}

/// Where the app saw a claim, against the newest provider loss it took, as `tx` leaves it;
/// `None` before one.
async fn read_since_loss(
    reader: &Reader,
    claim_key: &[u8; 32],
    tx: Option<&Tx>,
) -> Result<Option<SinceLoss>, AppError> {
    let Some(lost) = reader.get(LAST_LOSS).await? else {
        return Ok(None);
    };
    let key = seen_key(claim_key);
    let seen = match tx {
        Some(tx) => reader.get_in_tx(&key, tx).await?,
        None => reader.get(&key).await?,
    };
    let mut loss = SinceLoss {
        lost,
        seen: seen.unwrap_or_default(),
    };
    if loss.claim_lost() {
        // The service that showed it is lost too.
        loss.seen.beside = None;
    }
    Ok(Some(loss))
}

/// Write what the app keeps of a claim, and where it saw it.
fn stage_claim(
    tx: &mut Tx,
    claim_key: &[u8; 32],
    kept: &KeptClaim,
    loss: Option<&SinceLoss>,
) -> Result<(), AppError> {
    tx.put(&claim_key_of(claim_key), kept)?;
    if let Some(loss) = loss {
        tx.put(&seen_key(claim_key), &loss.seen)?;
    }
    Ok(())
}

/// The highest service time verified, or the device clock without one.
fn effective_service_time(service_time: Option<ServiceTime>, now: u64) -> u64 {
    service_time.map_or(now, |time| time.highest_ms)
}

/// Read the service key for `generation`: the followed one's, one the app left, or one the
/// own `identity.json` lists (Dispatch wire 3.3).
async fn read_service_key(
    reader: &Reader,
    meta: &Meta,
    own_doc: &IdentityDoc,
    generation: u64,
) -> Result<Option<[u8; 32]>, AppError> {
    if generation == meta.generation {
        return Ok(Some(meta.service_key));
    }
    let kept = reader
        .get::<super::provider::GenerationRecord>(&super::provider::keys::generation(generation))
        .await?;
    Ok(kept
        .map(|record| record.service_key)
        .or_else(|| own_doc.service_key_of(generation)))
}

/// Verified certificates kept for one of the identity's own apps (`ocert/<app_id>/`).
async fn read_own_app_certs(
    reader: &Reader,
    checked: &CheckedWrites,
    identity: [u8; 32],
    app_id: &[u8; 16],
) -> Result<Vec<AppCert>, AppError> {
    let prefix = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(app_id)
    );
    Ok(reader
        .scan::<SignedDoc>(&prefix)
        .await?
        .into_iter()
        .filter_map(|(_, signed)| checked.cert(&signed, &identity).ok())
        .collect())
}

/// A certificate the app knows for `app_id`: its own, or one kept from its own apps.
async fn cert_of_writer(
    reader: &Reader,
    checked: &CheckedWrites,
    meta: &Meta,
    own_cert: &AppCert,
    app_id: &[u8; 16],
) -> Result<Option<AppCert>, AppError> {
    if *app_id == meta.app_id {
        return Ok(Some(own_cert.clone()));
    }
    Ok(read_own_app_certs(reader, checked, meta.identity, app_id)
        .await?
        .into_iter()
        .next())
}

/// Read the evidence kept locally for `claim_key`.
async fn read_claim_evidence(
    reader: &Reader,
    claim_key: &[u8; 32],
) -> Result<Option<ClaimEvidence>, AppError> {
    let Some(kept) = read_kept_claim(reader, claim_key).await? else {
        return Ok(None);
    };
    let view = kept.view()?;
    let loss = read_since_loss(reader, claim_key, None).await?;
    let keep_until_ms = kept.keep_until(&view, loss.as_ref());
    Ok(Some(ClaimEvidence {
        view,
        gone: kept.gone(loss.as_ref()),
        view_lost: loss.is_some_and(|loss| loss.view_lost()),
        settled_proof: kept.settled_proof,
        own_deadline: kept.own_deadline,
        keep_until_ms,
    }))
}

/// The outcome of the app's own earlier entry at the step `entry` asked for, when
/// `error` is the Dispatch's `409 conflict` whose claim shows that step taken by it
/// ([`App::write_claim`]).
async fn find_repeated_entry(
    reader: &Reader,
    meta: &Meta,
    own_doc: &IdentityDoc,
    signing: &[u8; 32],
    entry: &ClaimEntry,
    error: &AppError,
) -> Result<Option<ClaimWritten>, AppError> {
    let Some(view) = claim_conflict(error) else {
        return Ok(None);
    };
    if view.claim_key != entry.claim_key || Some(view.step) != entry.expected_step.checked_add(1) {
        return Ok(None);
    }
    let me = meta.app_id;
    let identity = meta.identity;
    // Of any generation since the newest provider loss, the newest first: a claim keeps its
    // entries and steps through a move or a key change. The same attempt: an own entry under
    // another attempt ID, another device's or an effect's, is not this call's to carry out
    // (Dispatch spec 3.1 "Several devices").
    let lost: Option<u64> = reader.get(LAST_LOSS).await?;
    let entries = reader
        .scan::<KeptEntry>(&entries_prefix(&entry.claim_key))
        .await?;
    let own = entries.into_iter().rev().find_map(|(_, kept)| {
        let op = SignedOp::verify(&kept.op, signing, &identity, Some(&me)).ok()?;
        let OpKind::Claim(fields) = &op.body().kind else {
            return None;
        };
        let held = fields.check().ok()?;
        let same = lost.is_none_or(|lost| op.body().generation > lost)
            && held.claim_key == entry.claim_key
            && held.expected_step == entry.expected_step
            && held.attempt_id == entry.attempt_id;
        same.then_some((kept, op, held))
    });
    let Some((kept, op, held)) = own else {
        return Ok(None);
    };
    let Some(service_key) = read_service_key(reader, meta, own_doc, op.body().generation).await?
    else {
        return Ok(None);
    };
    let Ok(proof) = TransitionProof::verify(&kept.proof, &service_key, &identity) else {
        return Ok(None);
    };
    if proof.check_binds(&op).is_err() {
        return Ok(None);
    }
    let resolved_by_me = |outcome: Outcome| {
        view.attempt(&entry.attempt_id)
            .is_some_and(|a| a.outcome == outcome && a.resolved_by == Some(me))
    };
    let holds = match (&entry.kind, &held.kind) {
        // An orphaned attempt may be resolved `unknown` by any app (Dispatch spec 10.2):
        // the caller doesn't hold it any more.
        (EntryKind::Attempt { .. }, EntryKind::Attempt { .. }) => {
            view.status == ClaimStatus::Attempting
                && view.owner == Some(me)
                && view.attempt_id == Some(held.attempt_id)
                && view
                    .attempt(&held.attempt_id)
                    .is_some_and(|a| a.outcome == Outcome::Open && !a.orphaned)
                && check_attempt_proof(&proof, &held, &me, own_doc.generation()).is_ok()
        }
        (EntryKind::Done { .. }, EntryKind::Done { .. }) => {
            view.status == ClaimStatus::Settled && resolved_by_me(Outcome::Done)
        }
        (EntryKind::Failed, EntryKind::Failed) => resolved_by_me(Outcome::Failed),
        (EntryKind::Unknown, EntryKind::Unknown) => resolved_by_me(Outcome::Unknown),
        (
            EntryKind::Attempt { .. }
            | EntryKind::Done { .. }
            | EntryKind::Failed
            | EntryKind::Unknown,
            EntryKind::Attempt { .. }
            | EntryKind::Done { .. }
            | EntryKind::Failed
            | EntryKind::Unknown,
        ) => false,
    };
    Ok(holds.then_some(ClaimWritten {
        view,
        proof,
        attempt_id: held.attempt_id,
        repeated: true,
    }))
}

/// The checks of a claim answer; `Err` names the contradiction (Dispatch wire 7.4.8).
async fn verify_claim_answer(
    reader: &Reader,
    checked: &CheckedWrites,
    meta: &Meta,
    own_doc: &IdentityDoc,
    own_cert: &AppCert,
    claim_key: &[u8; 32],
    answer: &ClaimAnswer,
) -> Result<Result<ClaimRead, String>, AppError> {
    let identity = meta.identity;
    let generation = meta.generation;
    if answer.claim.claim_key != *claim_key {
        return Ok(Err("Dispatch wire 7.4.8: a claim of another key".into()));
    }
    if let Err(reason) = check_tombstone(&answer.claim) {
        return Ok(Err(reason.into()));
    }
    let mut entries = Vec::new();
    let mut next = None;
    for item in &answer.entries {
        let Ok(op) = SignedOp::peek(&item.op) else {
            return Ok(Err("Dispatch wire 7.4.8: an entry that doesn't read".into()));
        };
        let OpKind::Claim(fields) = &op.body().kind else {
            return Ok(Err(
                "Dispatch wire 7.4.8: an entry that isn't a claim".into()
            ));
        };
        let Ok(entry) = fields.check() else {
            return Ok(Err("Dispatch wire 7.4.8: a malformed entry".into()));
        };
        if entry.claim_key != *claim_key || entry.expected_step != item.step {
            return Ok(Err(
                "Dispatch wire 7.4.8: an entry of another claim or step".into(),
            ));
        }
        let Ok(peeked) = TransitionProof::peek(&item.proof) else {
            return Ok(Err("Dispatch wire 7.4.8: a proof that doesn't read".into()));
        };
        let of = peeked.envelope().generation;
        let key = read_service_key(reader, meta, own_doc, of).await?;
        let verified =
            key.and_then(|key| TransitionProof::verify(&item.proof, &key, &identity).ok());
        match &verified {
            Some(proof) => {
                if proof.check_binds(&op).is_err()
                    || proof.body().step != item.step.checked_add(1)
                    || (of == generation && proof.envelope().seq != item.seq)
                {
                    return Ok(Err(
                        "Dispatch wire 7.4.8: a proof that doesn't name its entry".into(),
                    ));
                }
            }
            None if of == generation => {
                return Ok(Err(
                    "Dispatch wire 7.4.8: a proof that doesn't verify".into()
                ));
            }
            None => {}
        }
        if let Some(writer) = op.body().app_id
            && let Some(cert) = cert_of_writer(reader, checked, meta, own_cert, &writer).await?
            && SignedOp::verify(&item.op, &cert.signing_key(), &identity, Some(&writer)).is_err()
        {
            return Ok(Err(
                "Dispatch wire 7.4.8: an entry its writer didn't sign".into()
            ));
        }
        next = item.step.checked_add(1);
        entries.push(ClaimEntryRead {
            step: item.step,
            seq: item.seq,
            writer: op.body().app_id,
            entry,
            at_ms: verified.as_ref().unwrap_or(&peeked).envelope().server_time,
        });
    }
    if let Some(next) = next
        && next != answer.claim.step
    {
        // A claim rebuilt from uploads after a provider loss lists the entries written
        // here: an upload's step has none, so the claim's step may be past the last
        // entry's, never before it. Only on a claim the view says is rebuilt, for an
        // identity whose identity.json carries `recovery_from`, which it keeps from
        // then on, whatever the app's own history (Dispatch wire 7.4.8, 7.4.14, 10.5).
        let after_loss = next < answer.claim.step
            && answer.claim.rebuilt
            && own_doc.body().recovery_from.is_some();
        if !after_loss {
            return Ok(Err(
                "Dispatch wire 7.4.8: the claim's step doesn't follow its last entry".into(),
            ));
        }
    }
    Ok(Ok(ClaimRead {
        view: answer.claim.clone(),
        entries,
    }))
}

/// What a read of the claim of `view`, just listed, would answer, from the store: `None`
/// unless `view` equals the held one in every member and the app holds the entry of each of
/// its steps, so that nothing was written on the claim since (Dispatch wire 7.4.8).
async fn read_held_claim_answer(
    reader: &Reader,
    checked: &CheckedWrites,
    meta: &Meta,
    own_doc: &IdentityDoc,
    own_cert: &AppCert,
    view: &ClaimView,
) -> Result<Option<(ClaimRead, Vec<ClaimEntryItem>)>, AppError> {
    let claim_key = &view.claim_key;
    let Some(kept) = read_kept_claim(reader, claim_key).await? else {
        return Ok(None);
    };
    let loss = read_since_loss(reader, claim_key, None).await?;
    let same = !kept.shown.deleted
        && loss.is_none_or(|loss| !loss.view_lost())
        && kept.view().is_ok_and(|held| held == *view);
    if !same || view.rebuilt || view.divergent {
        return Ok(None);
    }
    // By step, the one of the newest generation: a scan gives the oldest first.
    let mut held = BTreeMap::new();
    let prefix = entries_prefix(claim_key);
    for (_, kept) in reader.scan::<KeptEntry>(&prefix).await? {
        let Ok(proof) = TransitionProof::peek(&kept.proof) else {
            return Ok(None);
        };
        let Some(step) = proof.body().step.and_then(|next| next.checked_sub(1)) else {
            return Ok(None);
        };
        held.insert(step, (kept, ClaimView::from_value(&proof.body().state)));
    }
    let mut entries = Vec::new();
    for step in 0..view.step {
        let Some((kept, Ok(state))) = held.remove(&step) else {
            return Ok(None);
        };
        if lacks_attempt_of(view, &state) {
            return Ok(None);
        }
        entries.push(ClaimEntryItem {
            step,
            seq: kept.seq,
            op: kept.op,
            proof: kept.proof,
        });
    }
    let answer = ClaimAnswer {
        claim: view.clone(),
        entries,
    };
    // Held entries that don't pass the checks of an answer aren't the service's fault: the
    // claim is read.
    let read =
        verify_claim_answer(reader, checked, meta, own_doc, own_cert, claim_key, &answer).await?;
    Ok(read.ok().map(|read| (read, answer.entries)))
}

/// Stage pruning every claim whose retention bound lies strictly before `horizon`.
async fn stage_prune_claim_evidence(
    reader: &Reader,
    horizon: u64,
    tx: &mut Tx,
) -> Result<u64, AppError> {
    let mut dropped = 0u64;
    for (rest, kept) in reader.scan::<KeptClaim>(CLAIM_PREFIX).await? {
        let Ok(view) = kept.view() else {
            continue;
        };
        let past = |loss: Option<&SinceLoss>| {
            kept.keep_until(&view, loss)
                .is_some_and(|until| until < horizon)
        };
        if past(None) {
            let claim_key = unb64_array::<32>(&rest)
                .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))?;
            let loss = read_since_loss(reader, &claim_key, None).await?;
            if !past(loss.as_ref()) {
                continue;
            }
            tx.delete(&seen_key(&claim_key))?;
            tx.delete(&claim_key_of(&claim_key))?;
            tx.delete_prefix(&entries_prefix(&claim_key))?;
            tx.delete(&reread_key(&claim_key))?;
            dropped = dropped.saturating_add(1);
        }
    }
    Ok(dropped)
}

/// Compute the doubtful and orphaned rules for `claim_key` from kept local state.
async fn read_claim_doubt(
    reader: &Reader,
    doc: &IdentityDoc,
    service_time: Option<ServiceTime>,
    clock: &dyn Clock,
    claim_key: &[u8; 32],
) -> Result<Option<ClaimDoubt>, AppError> {
    let Some(kept) = read_kept_claim(reader, claim_key).await? else {
        return Ok(None);
    };
    let view = kept.view()?;
    let now = effective_service_time(service_time, clock.now_ms());
    let current = |owner: &[u8; 16]| doc.listed_cert(owner).is_some() && !doc.lists_removed(owner);
    let mut doubt = ClaimDoubt {
        next_possibly_duplicate: view.next_possibly_duplicate,
        divergent: view.divergent,
        ..ClaimDoubt::default()
    };
    let loss = read_since_loss(reader, claim_key, None).await?;
    let lost = loss.is_some_and(|loss| loss.view_lost());
    // An attempt a claim before left open is an orphan, as the service after a loss takes it
    // from an upload (Dispatch spec 12.6 step 3), until the claim is SETTLED.
    if kept.unresolved(&view)
        && let Some(earlier) = kept.earlier
    {
        doubt.next_possibly_duplicate |= earlier.possibly_duplicate;
        for attempt in earlier.attempts {
            if attempt.unknown {
                doubt.unknown.push(attempt.attempt_id);
            } else {
                doubt.orphaned.push(attempt.attempt_id);
            }
        }
    }
    for attempt in &view.attempts {
        match attempt.outcome {
            Outcome::Unknown => doubt.unknown.push(attempt.attempt_id),
            Outcome::Open => {
                let aged = now
                    >= attempt
                        .opened_at
                        .saturating_add(attempt.orphan_after.saturating_mul(1000));
                if lost
                    || attempt.orphaned
                    || aged
                    || kept.shown.deleted
                    || !current(&attempt.owner)
                {
                    doubt.orphaned.push(attempt.attempt_id);
                }
            }
            Outcome::Done | Outcome::Failed => {}
        }
    }
    let prefix = entries_prefix(claim_key);
    for (_, entry) in reader.scan::<KeptEntry>(&prefix).await? {
        let (Ok(op), Ok(proof)) = (
            SignedOp::peek(&entry.op),
            TransitionProof::peek(&entry.proof),
        ) else {
            continue;
        };
        // A claim entry uses only the app's removal cutoff (Dispatch wire 7.4.14).
        if let Some(writer) = op.body().app_id
            && let Standing::Removed { distrust_from, .. } = doc.standing(&writer, &[0; 32])
            && proof.envelope().server_time > distrust_from
        {
            doubt.after_distrust = true;
        }
    }
    doubt.early_pin = match (pin_of(&view), kept.own_deadline) {
        (Some(Some(pinned)), ObligationDeadline::At(own)) => pinned < own,
        (Some(Some(_)), ObligationDeadline::NoDeadline) => true,
        (Some(Some(_)), ObligationDeadline::NotKnown)
        | (
            Some(None) | None,
            ObligationDeadline::At(_)
            | ObligationDeadline::NoDeadline
            | ObligationDeadline::NotKnown,
        ) => false,
    };
    Ok(Some(doubt))
}

/// Outcome of judging a `404` for a claim the app may hold evidence of (Dispatch spec 6.3,
/// 12.6 step 5).
enum MissingClaimOutcome {
    /// Service dropped a claim it was not allowed to delete yet: caller must raise rollback.
    Rollback,
    /// Service honestly deleted the claim past its bound; `tx` now marks it deleted.
    MarkDeleted { pin_differs: bool },
    /// Claim is held locally and already marked deleted (or missing only due to provider loss).
    Unchanged,
    /// No readable local claim evidence exists for this key (either no row or unreadable view,
    /// matching pre-refactor `check_missing_claim` behavior without a second lookup).
    None,
}

/// Judge a `404` on `claim_key` at verified service time `at` and stage marking the claim
/// deleted into `tx` when the deletion is honest and newly observed.
async fn stage_missing_claim(
    reader: &Reader,
    claim_key: &[u8; 32],
    at: u64,
    tx: &mut Tx,
) -> Result<MissingClaimOutcome, AppError> {
    let Some(mut kept) = read_kept_claim(reader, claim_key).await? else {
        return Ok(MissingClaimOutcome::None);
    };
    let mut loss = read_since_loss(reader, claim_key, None).await?;
    let lost = loss.as_ref().is_some_and(SinceLoss::claim_lost);
    let shown = kept.current(loss.as_mut());
    let Ok(view) = shown.view() else {
        return Ok(MissingClaimOutcome::None);
    };
    let honest = shown.may_have_deleted(&view, at);
    if !honest && !lost {
        return Ok(MissingClaimOutcome::Rollback);
    }
    // Once: a claim held unresolved is read again after every stub. One missing only for the
    // loss isn't deleted: its pin is judged from the deletion time on.
    if honest && !shown.deleted {
        shown.deleted = true;
        stage_claim(tx, claim_key, &kept, loss.as_ref())?;
        return Ok(MissingClaimOutcome::MarkDeleted {
            pin_differs: pin_differs(&view, kept.own_deadline),
        });
    }
    Ok(MissingClaimOutcome::Unchanged)
}

/// Verify a feed claim entry's transition proof against its service key and chain stub.
/// Returns `Ok(None)` if the signature does not verify, `Err` if a verified proof contradicts
/// the op or stub (rollback), or `Ok(Some(proof))` if bound.
fn verify_feed_claim_proof(
    op: &SignedOp,
    signed_proof: &SignedDoc,
    envelope: &ChainEnvelope,
    service_key: &[u8; 32],
    identity: &[u8; 32],
) -> Result<Option<TransitionProof>, &'static str> {
    let Ok(proof) = TransitionProof::verify(signed_proof, service_key, identity) else {
        return Ok(None);
    };
    if proof.check_binds(op).is_err()
        || proof.envelope().seq != envelope.seq
        || proof.body().chain.chain_hash
            != pubky_dispatch_core::chain::Stub::of(envelope).chain_hash
    {
        return Err("Dispatch wire 6.5: a claim entry's proof isn't its stub's");
    }
    Ok(Some(proof))
}

/// Stage one verified claim entry and its proof into `tx`. Returns `None` if `proof` carries
/// no readable claim view, or `Some(changed)` indicating whether the kept claim view or
/// settled proof changed (so the caller should emit [`AppEvent::ClaimChanged`]).
async fn stage_claim_entry(
    reader: &Reader,
    entry: &ClaimEntry,
    op: &SignedDoc,
    proof: &TransitionProof,
    deadline: Option<ObligationDeadline>,
    tx: &mut Tx,
) -> Result<Option<bool>, AppError> {
    let Ok(view) = ClaimView::from_value(&proof.body().state) else {
        return Ok(None);
    };
    let claim_key = entry.claim_key;
    // Through `tx`: an earlier entry of the claim may be in the same commit.
    let mut kept: KeptClaim = reader
        .get_in_tx(&claim_key_of(&claim_key), tx)
        .await?
        .unwrap_or_default();
    let held = (kept.shown.view.clone(), kept.settled_proof.clone());
    let mut loss = read_since_loss(reader, &claim_key, Some(tx)).await?;
    // A kept SETTLED view keeps its `last_entry_ms` and proof too, while the entry,
    // `own_deadline` and the writer are recorded either way.
    let (generation, at) = (proof.envelope().generation, proof.envelope().server_time);
    if let Some(shown) = kept.take(&view, at, false, generation, loss.as_mut()) {
        shown.note_entry(at);
        if view.status == ClaimStatus::Settled {
            kept.keep_settled_proof(proof);
        }
    }
    // Raised when what the app holds changed: an entry it already kept, met again (a
    // kept batch's answer, then its item in the feed), changes nothing.
    let changed = held != (kept.shown.view.clone(), kept.settled_proof.clone());
    if let Some(deadline) = deadline {
        kept.own_deadline = deadline;
    }
    stage_claim(tx, &claim_key, &kept, loss.as_ref())?;
    // A claim started again has the steps of the one before: the newer entry stays.
    let key = entry_key(&claim_key, generation, entry.expected_step);
    let seq = proof.envelope().seq;
    let at_step: Option<KeptEntry> = reader.get_in_tx(&key, tx).await?;
    if at_step.is_none_or(|kept| kept.seq <= seq) {
        let (op, proof) = (op.clone(), proof.signed().clone());
        tx.put(&key, &KeptEntry { op, proof, seq })?;
    }
    Ok(Some(changed))
}

/// Set the deadline the app computes itself for the obligation of `claim_key` through
/// `writer` (Dispatch wire 6.8), reporting [`AppEvent::ClaimPinDiffers`] post-commit when a
/// read already found the claim deleted and the pin differs from `deadline`.
pub(super) async fn set_obligation_deadline(
    claim_key: &[u8; 32],
    deadline: ObligationDeadline,
    writer: &mut CommitWriter<'_>,
) -> Result<(), AppError> {
    let reader = writer.reader();
    let Some(mut kept) = read_kept_claim(&reader, claim_key).await? else {
        return Ok(());
    };
    // The read that found the claim gone judged its pin beside the earlier one.
    let changed = deadline != kept.own_deadline;
    let mut loss = read_since_loss(&reader, claim_key, None).await?;
    let shown = kept.current(loss.as_mut());
    let differs =
        shown.deleted && changed && shown.view().is_ok_and(|view| pin_differs(&view, deadline));
    kept.own_deadline = deadline;
    let mut tx = writer.tx();
    tx.put(&claim_key_of(claim_key), &kept)?;
    if differs {
        tx.report(AppEvent::ClaimPinDiffers {
            claim_key: *claim_key,
        });
    }
    writer.commit(tx).await
}

/// Drop claim evidence whose retention has passed using only `service_time`, `now_ms`, and
/// `writer` (Dispatch wire 6.8). Without a verified service time nothing goes.
pub(super) async fn prune_claim_evidence(
    service_time: Option<ServiceTime>,
    now_ms: u64,
    writer: &mut CommitWriter<'_>,
) -> Result<u64, AppError> {
    let Some(service) = service_time.map(|t| t.highest_ms) else {
        return Ok(0);
    };
    let horizon = service.min(now_ms.saturating_add(SERVICE_AHEAD_BOUND_MS));
    let reader = writer.reader();
    let mut tx = writer.tx();
    let dropped = stage_prune_claim_evidence(&reader, horizon, &mut tx).await?;
    writer.commit(tx).await?;
    Ok(dropped)
}

/// Keep a checked read of a claim, answered `at` that service time, with the signed `entries`
/// it came with.
async fn keep_claim_read(
    records: &RecordStore<'_>,
    renewal: Option<&AppCert>,
    claim_key: &[u8; 32],
    (read, at): (&ClaimRead, u64),
    entries: &[ClaimEntryItem],
    tx: &mut Tx,
) -> Result<(), AppError> {
    let reader = records.reader;
    let mut kept = read_kept_claim(reader, claim_key)
        .await?
        .unwrap_or_default();
    let mut loss = read_since_loss(reader, claim_key, None).await?;
    // A kept SETTLED view keeps its times and proof too, while the returned entries and
    // writers are kept either way.
    let generation = records.meta.generation;
    let shown = kept.take(&read.view, at, true, generation, loss.as_mut());
    let taken = shown.map(|shown| shown.note_read(read, at)).is_some();
    for (entry, item) in read.entries.iter().zip(entries) {
        // Read before, by the checks of the answer.
        let proof = TransitionProof::peek(&item.proof)?;
        let key = entry_key(claim_key, proof.envelope().generation, entry.step);
        let row = KeptEntry {
            op: item.op.clone(),
            proof: item.proof.clone(),
            seq: item.seq,
        };
        if reader.get(&key).await?.as_ref() != Some(&row) {
            tx.put(&key, &row)?;
        }
        super::writer_certs::note_entry_writer(records, renewal, &item.op, tx).await?;
        let state = ClaimView::from_value(&proof.body().state).ok();
        if taken && state.is_some_and(|s| s.status == ClaimStatus::Settled) {
            kept.keep_settled_proof(&proof);
        }
    }
    stage_claim(tx, claim_key, &kept, loss.as_ref())?;
    // Any read of the claim is the read again a stub asked for (Dispatch wire 7.5).
    tx.delete(&reread_key(claim_key))
}

/// The kept `entry` as evidence, with a certificate of its writer that verifies it; `None`
/// where the app holds none.
async fn entry_op(
    records: &RecordStore<'_>,
    renewal: Option<&AppCert>,
    entry: &KeptEntry,
    cache: &mut WriterCertCache,
) -> Result<Option<KeptOp>, AppError> {
    let writer = SignedOp::peek(&entry.op)
        .ok()
        .and_then(|op| op.body().app_id);
    let Some(writer) = writer else {
        return Ok(None);
    };
    let cert = super::writer_certs::entry_writer_cert(
        records,
        renewal,
        &entry.op,
        &entry.proof,
        &writer,
        cache,
    )
    .await?;
    Ok(cert.map(|cert| KeptOp {
        op: entry.op.clone(),
        cert: cert.signed().clone(),
        proof: Some(entry.proof.clone()),
    }))
}

/// The entries kept for `claim_key`, each paired with a verifying writer certificate.
pub(super) async fn kept_claim_ops(
    records: &RecordStore<'_>,
    renewal: Option<&AppCert>,
    claim_key: &[u8; 32],
) -> Result<Vec<KeptOp>, AppError> {
    let mut cache = WriterCertCache::default();
    let mut ops = Vec::new();
    let prefix = entries_prefix(claim_key);
    for (_, entry) in records.reader.scan::<KeptEntry>(&prefix).await? {
        ops.extend(entry_op(records, renewal, &entry, &mut cache).await?);
    }
    Ok(ops)
}

/// The claim entries kept across all claims with verifying writer certificates, SETTLED/
/// tombstone proofs, and count of uncertifiable omitted entries (Dispatch spec 6.3, 12.5, 12.6).
pub(super) async fn claim_evidence_items(
    records: &RecordStore<'_>,
    renewal: Option<&AppCert>,
    mut details: Option<&mut super::LossInventoryDetails>,
) -> Result<(Vec<KeptOp>, Vec<SignedDoc>, u64), AppError> {
    let mut cache = WriterCertCache::default();
    let mut ops = Vec::new();
    let mut left_out = 0u64;
    let mut omit = |entry: KeptEntry| {
        left_out = left_out.saturating_add(1);
        if let Some(details) = details.as_deref_mut() {
            details.omitted.push(super::OmittedClaimEntry {
                op: entry.op,
                proof: entry.proof,
            });
        }
    };
    for (_, entry) in records.reader.scan::<KeptEntry>(ENTRY_PREFIX).await? {
        match entry_op(records, renewal, &entry, &mut cache).await? {
            Some(op) => ops.push(op),
            None => omit(entry),
        }
    }
    let proofs = records
        .reader
        .scan::<KeptClaim>(CLAIM_PREFIX)
        .await?
        .into_iter()
        .filter_map(|(_, kept)| kept.settled_proof)
        .collect();
    Ok((ops, proofs, left_out))
}

/// Every claim kept in `reader` that a rule makes doubtful at the current effective service time.
pub(super) async fn doubtful_claims(
    reader: &Reader,
    own_doc: &IdentityDoc,
    service_time: Option<ServiceTime>,
    clock: &dyn Clock,
) -> Result<Vec<([u8; 32], ClaimDoubt)>, AppError> {
    let mut out = Vec::new();
    for (rest, _) in reader.scan_raw(CLAIM_PREFIX).await? {
        let claim_key = decode_claim_key(&rest)?;
        if let Some(doubt) =
            read_claim_doubt(reader, own_doc, service_time, clock, &claim_key).await?
            && doubt.doubtful()
        {
            out.push((claim_key, doubt));
        }
    }
    Ok(out)
}

/// Stage an answered claim entry's proof, view, and writer certificate note into `tx`,
/// returning `Some(claim_key)` when the stored view or proof changed.
pub(super) async fn keep_claim_proof(
    records: &RecordStore<'_>,
    renewal: Option<&AppCert>,
    op: &SignedOp,
    proof: &TransitionProof,
    deadline: Option<ObligationDeadline>,
    tx: &mut Tx,
) -> Result<Option<[u8; 32]>, AppError> {
    let OpKind::Claim(fields) = &op.body().kind else {
        return Ok(None);
    };
    let Ok(entry) = fields.check() else {
        return Ok(None);
    };
    keep_checked_claim_proof(records, renewal, &entry, op.signed(), proof, deadline, tx).await
}

/// Stage an already-checked claim entry's proof, view, and writer certificate note into `tx`.
async fn keep_checked_claim_proof(
    records: &RecordStore<'_>,
    renewal: Option<&AppCert>,
    entry: &ClaimEntry,
    signed_op: &SignedDoc,
    proof: &TransitionProof,
    deadline: Option<ObligationDeadline>,
    tx: &mut Tx,
) -> Result<Option<[u8; 32]>, AppError> {
    if let Some(changed) =
        stage_claim_entry(records.reader, entry, signed_op, proof, deadline, tx).await?
    {
        super::writer_certs::note_entry_writer(records, renewal, signed_op, tx).await?;
        return Ok(changed.then_some(entry.claim_key));
    }
    Ok(None)
}

impl App {
    /// The evidence the app keeps for `claim_key`.
    ///
    /// # Errors
    ///
    /// A store failure, or a kept view that doesn't read.
    pub async fn claim_evidence(
        &self,
        claim_key: &[u8; 32],
    ) -> Result<Option<ClaimEvidence>, AppError> {
        read_claim_evidence(&self.reader(), claim_key).await
    }

    /// Set the deadline the app computes itself for the obligation of `claim_key` (Dispatch
    /// wire 6.8). For a claim a read found deleted, raises [`AppEvent::ClaimPinDiffers`] when
    /// the pin differs from the new deadline.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn set_obligation_deadline(
        &mut self,
        claim_key: &[u8; 32],
        deadline: ObligationDeadline,
    ) -> Result<(), AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            let mut writer = self.commit_writer();
            set_obligation_deadline(claim_key, deadline, &mut writer).await
        })
        .await
    }

    /// Write one claim entry, with `conditions`, in a batch of its own (Dispatch wire 6.2), and
    /// keep its proof. For an `attempt` the proof must show the app's own open attempt, of
    /// the generation its `identity.json` names, before the deadline (Dispatch wire 6.5
    /// "Binding"); only then may the protocol carry the attempt out. An `attempt` whose proof
    /// binds the operation but shows another state is written `failed`, and the call fails.
    ///
    /// **An entry this app already wrote.** A caller whose earlier call failed after the
    /// Dispatch took its entry, the answer lost, makes the call again; the earlier batch, kept,
    /// goes first, in this call or in a read before it, and takes the step, so the Dispatch
    /// refuses this call's entry with `409 conflict`. When that conflict's claim shows the
    /// step this entry asked for taken by the app's own entry, of the same type and the same
    /// attempt, whose proof the app holds, the call returns that entry's outcome instead of
    /// the conflict, marked [`ClaimWritten::repeated`]. For an `attempt` the claim must show
    /// that attempt open, not orphaned, current and owned by this app, and its proof passes
    /// the checks above. For `done`, `failed` and `unknown` the claim must show the attempt
    /// resolved so by this app. Anything else is the conflict, an `attempt` under another
    /// ID included: the app's own attempt that holds the claim may be another device's, or
    /// an effect's, and only the protocol can tell whether it carries that one out; it sees
    /// the attempt in the conflict's claim ([`claim_conflict`]). A kept batch this call
    /// settles raises [`AppEvent::ClaimChanged`] as any settle does, when it changes the
    /// view or proof the app holds.
    ///
    /// # Errors
    ///
    /// The Dispatch's refusal, such as `409 conflict` with the claim in `current`; a rollback
    /// for a proof stamped at or after the attempt's deadline; [`AppError::InvalidData`] for
    /// an attempt written `failed` after an unexpected proof; as
    /// [`App::submit_batch`].
    pub async fn write_claim(
        &mut self,
        op: ClaimOp,
        conditions: Vec<Condition>,
        deadline: ObligationDeadline,
    ) -> Result<ClaimWritten, AppError> {
        Box::pin(async move {
            let batch = OpBatch::new()
                .op_if(op.kind(), conditions)
                .obligation_deadline(op.entry.claim_key, deadline);
            let (submitted, views) = match self.submit_checked(batch, false).await {
                Ok(answered) => answered,
                Err(error) => {
                    return match find_repeated_entry(
                        &self.reader(),
                        &self.state.meta,
                        &self.state.own_doc,
                        &self.state.keys.signing_public(),
                        &op.entry,
                        &error,
                    )
                    .await?
                    {
                        Some(written) => Ok(written),
                        None => Err(error),
                    };
                }
            };
            let proof = submitted.proofs.first().cloned().ok_or_else(|| {
                AppError::InvalidData(
                    "Dispatch wire 6.5: a claim entry answered without its proof".into(),
                )
            })?;
            // An attempt's view is the one its checked proof shows.
            let view = match views.into_iter().next() {
                Some(view) => view,
                None => ClaimView::from_value(&proof.body().state)?,
            };
            Ok(ClaimWritten {
                view,
                proof,
                attempt_id: op.entry.attempt_id,
                repeated: false,
            })
        })
        .await
    }

    /// The checks of the proof of an own attempt the Dispatch applied (Dispatch wire 6.5
    /// "Binding", 6.8 "Deadline"): a proof stamping it at or after its deadline is a
    /// rollback; one that doesn't show the app's own open attempt, of the generation its
    /// `identity.json` names, has the attempt written `failed`, and `Err` names why.
    pub(crate) async fn check_own_attempt(
        &mut self,
        entry: &ClaimEntry,
        proof: &TransitionProof,
    ) -> Result<Result<ClaimView, String>, AppError> {
        // A stopped app takes no proof and writes nothing (Dispatch spec 3.6, 4.3, 10.1), even
        // when an alarm stopped it during the call that sent the attempt.
        self.refuse_when_stopped()?;
        if let EntryKind::Attempt { deadline, .. } = entry.kind
            && deadline.is_some_and(|d| proof.envelope().server_time >= d)
        {
            return Err(self
                .raise(Alarm::Rollback {
                    reason: "Dispatch wire 6.8: an attempt stamped at or after its deadline".into(),
                })
                .await);
        }
        let me = self.state.meta.app_id;
        let generation = self.state.own_doc.generation();
        match check_attempt_proof(proof, entry, &me, generation) {
            Ok(view) => Ok(Ok(view)),
            Err(error) => {
                let step = proof.body().step.unwrap_or_default();
                let failed = ClaimOp::failed(entry.claim_key, step, entry.attempt_id);
                // Best effort: the attempt is refused to the protocol either way, and an
                // open attempt nobody carries out ends orphaned (Dispatch spec 10.2).
                let _ = self.submit_new(OpBatch::new().op(failed.kind())).await;
                Ok(Err(error.to_string()))
            }
        }
    }

    /// Read a claim (`GET /claims/{claim_key}`, Dispatch wire 7.4.8) and check it: each entry
    /// is a `claim` of this key at its step, signed by its writer where the app knows the
    /// writer's certificate, and bound by its proof, which verifies with the service key and
    /// shows the next step; the claim's step follows the last entry. The view and a proof
    /// showing it SETTLED are kept. `None` when the Dispatch holds nothing for the key;
    /// callers that need to distinguish a finished claim deleted after its window (with kept
    /// evidence still retained) from one that never existed use
    /// [`Self::read_claim_with_evidence`].
    ///
    /// # Errors
    ///
    /// A rollback for an answer that contradicts itself, or for a claim the app holds
    /// evidence of that the Dispatch shows nothing for before it may delete it, but for one
    /// last seen before a provider loss (Dispatch spec 6.3, 12.6 step 5); a failed call or
    /// commit.
    pub async fn read_claim(
        &mut self,
        claim_key: &[u8; 32],
    ) -> Result<Option<ClaimRead>, AppError> {
        Ok(self.read_claim_with_evidence(claim_key).await?.into_read())
    }

    /// A fresh claim and the signed entries and proofs from that same checked service answer
    /// (Dispatch spec 6.3, 10.2; Dispatch wire 6.8, 7.4.8). A tombstone can have no entries.
    /// When the Dispatch answers `404` after a claim's deletion time, or after a provider loss
    /// since the app last saw the claim, while this app still keeps evidence of it, returns
    /// [`ClaimLookup::DeletedAfterFinish`] carrying that kept evidence (retained until its own
    /// retention bound) rather than [`ClaimLookup::Absent`].
    ///
    /// # Errors
    ///
    /// As [`Self::read_claim`].
    pub async fn read_claim_with_evidence(
        &mut self,
        claim_key: &[u8; 32],
    ) -> Result<ClaimLookup, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let answer = self.client.claim(claim_key).await;
            let time = self.client.latest_compared_time();
            self.take_claim_answer(claim_key, answer, time).await
        })
        .await
    }

    /// Take `answer`, the Dispatch's to `GET /claims/{claim_key}`
    /// ([`Self::read_claim_with_evidence`]), and `time`, the
    /// [`crate::client::DispatchClient::latest_compared_time`] of the client that asked.
    ///
    /// The claim is judged by that time, not by the highest one: an answer to a request made at
    /// the same time may be stamped later. Only an answer whose time counts in no comparison is
    /// judged by the highest.
    pub(super) async fn take_claim_answer(
        &mut self,
        claim_key: &[u8; 32],
        answer: Result<ClaimAnswer, ClientError>,
        time: Option<u64>,
    ) -> Result<ClaimLookup, AppError> {
        let taken = self.take(answer).await;
        let at = time
            .unwrap_or_else(|| effective_service_time(self.state.commit.service_time, self.now()));
        let answer = match taken {
            Ok(answer) => answer,
            // Without the account the service says nothing of the claim: it is unreachable
            // (Dispatch spec 12.7 step 5).
            Err(error)
                if error.code() == Some(ErrorCode::NotFound)
                    && !matches!(&error, AppError::Dispatch(answer) if answer.is_not_hosted()) =>
            {
                let reader = self.reader();
                let mut tx = self.tx()?;
                let absent = match stage_missing_claim(&reader, claim_key, at, &mut tx).await? {
                    MissingClaimOutcome::Rollback => {
                        return Err(self
                            .raise(Alarm::Rollback {
                                reason:
                                    "Dispatch spec 6.3: the Dispatch shows nothing for a claim \
                                         the app holds evidence of"
                                        .into(),
                            })
                            .await);
                    }
                    MissingClaimOutcome::MarkDeleted { pin_differs } => {
                        self.commit(tx).await?;
                        if pin_differs {
                            self.events.push(AppEvent::ClaimPinDiffers {
                                claim_key: *claim_key,
                            });
                        }
                        false
                    }
                    MissingClaimOutcome::Unchanged => false,
                    MissingClaimOutcome::None => true,
                };
                let deleted = if absent {
                    None
                } else {
                    read_claim_evidence(&reader, claim_key).await?
                };
                // Nothing more to read of it: a mark to read it again goes.
                if reader.exists(&reread_key(claim_key)).await? {
                    let mut tx = self.tx()?;
                    tx.delete(&reread_key(claim_key))?;
                    self.commit(tx).await?;
                }
                return Ok(match deleted {
                    Some(evidence) => ClaimLookup::DeletedAfterFinish(Box::new(evidence)),
                    None => ClaimLookup::Absent,
                });
            }
            Err(error) => return Err(error),
        };
        let read = match verify_claim_answer(
            &self.reader(),
            &self.state.checked,
            &self.state.meta,
            &self.state.own_doc,
            &self.state.cert,
            claim_key,
            &answer,
        )
        .await?
        {
            Ok(read) => read,
            Err(reason) => return Err(self.raise(Alarm::Rollback { reason }).await),
        };
        let mut tx = self.tx()?;
        keep_claim_read(
            &self.records(),
            self.kept_renewal(),
            claim_key,
            (&read, at),
            &answer.entries,
            &mut tx,
        )
        .await?;
        self.commit(tx).await?;
        Ok(ClaimLookup::Found {
            read,
            entries: answer.entries,
        })
    }

    /// Take `view`, which a page of the list of claims shows, as a read of that claim, where it
    /// says all that `GET /claims/{claim_key}` would: a tombstone has no entries, and nothing
    /// was written on a claim the app holds as listed ([`read_held_claim_answer`]; Dispatch wire
    /// 7.4.8). `None` for any other: only a read of the claim tells what was written on it.
    async fn take_listed(
        &mut self,
        view: &ClaimView,
        tx: &mut Tx,
    ) -> Result<Option<ClaimLookup>, AppError> {
        let (read, entries) = if view.tombstone {
            let view = view.clone();
            (
                ClaimRead {
                    view,
                    entries: Vec::new(),
                },
                Vec::new(),
            )
        } else {
            match read_held_claim_answer(
                &self.reader(),
                &self.state.checked,
                &self.state.meta,
                &self.state.own_doc,
                &self.state.cert,
                view,
            )
            .await?
            {
                Some(held) => held,
                None => return Ok(None),
            }
        };
        // One commit a page, but for a page whose claims don't fit one.
        if tx.size() > crate::store::MAX_BATCH_BYTES / 2 {
            let full = self.replace_tx(tx);
            self.commit(full).await?;
        }
        // The page was asked for alone, so the highest time is that of its answer.
        let at = effective_service_time(self.state.commit.service_time, self.now());
        keep_claim_read(
            &self.records(),
            self.kept_renewal(),
            &view.claim_key,
            (&read, at),
            &entries,
            tx,
        )
        .await?;
        Ok(Some(ClaimLookup::Found { read, entries }))
    }

    /// The page of the list of claims after `before`, or the first one (`GET /claims`, Dispatch
    /// wire 7.4.8), checked, and the commit for what is taken from it, which keeps its head.
    /// `None` for a page of an earlier generation than the one the app follows, or older than
    /// the newest state the app has seen or than `before`. One that contradicts the chain or
    /// itself is a rollback.
    async fn claim_page(
        &mut self,
        before: Option<&ClaimPage>,
    ) -> Result<Option<(ClaimPage, Tx)>, AppError> {
        let after = before.and_then(|page| page.next);
        let result = self.client.claims(after.as_ref(), None).await;
        let page = self.take(result).await?;
        let followed = page.head.generation == self.state.meta.generation;
        let mut tx = self.tx()?;
        if followed {
            if let Err(alarm) = self.note_answer_head(page.head, &[]) {
                return Err(self.raise(alarm).await);
            }
            // Before anything taken from the page can be kept without the head it came
            // with (Dispatch spec 10.1).
            if let Some(chain) = self.state.chain.as_mut() {
                chain.write(&mut tx)?;
            }
        }
        if followed && let Err(reason) = check_claim_page(after, &page) {
            self.commit(tx).await?;
            let reason = reason.into();
            return Err(self.raise(Alarm::Rollback { reason }).await);
        }
        // The newest head seen counts for the first page too: a claim an older page
        // doesn't show may be there by now.
        let newest = self.state.chain.as_ref().and_then(|chain| chain.newest);
        let older = newest.is_some_and(|newest| page.head.seq < newest.seq)
            || before.is_some_and(|before| page.seq < before.seq);
        if !followed || older {
            self.commit(tx).await?;
            return Ok(None);
        }
        Ok(Some((page, tx)))
    }

    /// Read the claims of `claim_keys`, and every other claim this app keeps evidence of, in
    /// few requests: from the pages of the list of claims (`GET /claims`, Dispatch wire
    /// 7.4.8), then one by one what the list can't answer for. It is for an app that needs the
    /// state of many claims at once, as after a restore (Dispatch spec 12.4 step 2).
    ///
    /// The map holds a lookup for each claim it read, and the app keeps what it learned, as
    /// if [`Self::read_claim_with_evidence`] had read each. A tombstone is taken from the
    /// list, and so is a claim whose listed view is the one the app holds, equal in every
    /// member, with the entry of each of its steps: nothing was written on it since. Any other
    /// claim the list shows unfinished is read with `GET /claims/{claim_key}`, for its
    /// entries; so is one the app keeps evidence of that the list doesn't show, to check that
    /// the Dispatch may have deleted it. A claim of `claim_keys` that neither shows is
    /// [`ClaimLookup::Absent`]. Nothing is kept of any other claim the list shows: it may be
    /// another protocol's.
    ///
    /// The call is bounded: once it asked for one page, it starts no request past its time
    /// budget ([`super::AppConfig::call_budget_ms`]), and it reads the claims of `claim_keys`
    /// one by one before the others. **A claim of `claim_keys` the map lacks wasn't reached,**
    /// which says nothing about it: read it with [`Self::read_claim`]. What was read before a
    /// failure stays kept, and the next call starts again at the first page.
    ///
    /// # Errors
    ///
    /// As [`Self::read_claim`]; a rollback also for a page whose head contradicts the chain,
    /// whose claims aren't in order or that shows as a tombstone a claim that isn't finished;
    /// [`Refusal::NotNow`] for a page of another generation than the one the app follows, or
    /// older than the newest state the app has seen: call again.
    pub async fn read_claims(
        &mut self,
        claim_keys: &[[u8; 32]],
    ) -> Result<BTreeMap<[u8; 32], ClaimLookup>, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let budget = self.begin_budget();
            let asked: BTreeSet<_> = claim_keys.iter().copied().collect();
            let mut found = BTreeMap::new();
            // What is read one by one: the claims the app keeps evidence of, and those the list
            // shows unfinished, but for those the list answers for.
            let mut singly = BTreeSet::new();
            for (rest, _) in self.reader().scan_raw(CLAIM_PREFIX).await? {
                singly.insert(decode_claim_key(&rest)?);
            }
            if asked.is_empty() && singly.is_empty() {
                return Ok(found);
            }
            let mut before: Option<ClaimPage> = None;
            loop {
                if before.is_some() && self.spent(&budget) {
                    return Ok(found);
                }
                let Some((page, mut tx)) = self.claim_page(before.as_ref()).await? else {
                    return Err(Refusal::NotNow(
                        "a page of claims isn't of the state the app has seen".into(),
                    )
                    .into());
                };
                for view in &page.claims {
                    let claim_key = view.claim_key;
                    if !asked.contains(&claim_key) && !singly.contains(&claim_key) {
                        continue;
                    }
                    if let Some(lookup) = self.take_listed(view, &mut tx).await? {
                        singly.remove(&claim_key);
                        found.insert(claim_key, lookup);
                    } else {
                        singly.insert(claim_key);
                    }
                }
                self.commit(tx).await?;
                if page.next.is_none() {
                    break;
                }
                before = Some(page);
            }
            for claim_key in &asked {
                if !found.contains_key(claim_key) && !singly.contains(claim_key) {
                    found.insert(*claim_key, ClaimLookup::Absent);
                }
            }
            let (first, others): (Vec<_>, Vec<_>) =
                singly.iter().partition(|key| asked.contains(*key));
            for claim_key in first.into_iter().chain(others) {
                if self.spent(&budget) {
                    break;
                }
                let lookup = self.read_claim_with_evidence(claim_key).await?;
                found.insert(*claim_key, lookup);
            }
            Ok(found)
        })
        .await
    }

    /// At the end of a read: read again the claims the app follows, after its feed showed
    /// the stub of an operation (Dispatch wire 7.5). A stub names no object, so it may be an
    /// entry of any claim the app holds and doesn't hold as finished, compacted since, its
    /// own entries included: every such claim is marked (`clread/`), in the commit that
    /// clears the feed's note of the stub (`clstub`, written with the page that passed it,
    /// so a crash loses no mark). With [`CLAIMS_PER_LISTED_PAGE`] marked or more, the list of
    /// claims answers for those it can first ([`Self::reread_from_list`]); a list that fails
    /// on the network or the Dispatch, or is older than the state the app has seen, leaves
    /// them marked, and an answer of a later generation ends the call, as it does for a read
    /// of a claim. Then at most [`CLAIM_REREADS_PER_READ`] of those left, the oldest marks first,
    /// are read (`GET /claims/{claim_key}`, one request each): one at least, whatever the
    /// time, so no mark stays for good. [`AppEvent::ClaimChanged`] is raised for each whose
    /// held view or SETTLED proof the read changed. A claim read is unmarked in the commit of
    /// what it read; the rest stay marked for the next read. A read that fails on the network or the Dispatch stops the
    /// reads here, its claim and the rest still marked, and the feed's read still succeeds;
    /// an alarm or a store failure fails it. Reading a claim writes no chain item, so it
    /// shows no stub and can't mark again by itself. An app without `claims.read` can't
    /// read claims, and marks none.
    ///
    /// Returns whether marks are left that this read didn't reach, past its budget of
    /// [`CLAIM_REREADS_PER_READ`] or its time: the next read goes on with them.
    pub(crate) async fn reread_claims(
        &mut self,
        budget: Option<&super::CallBudget>,
    ) -> Result<bool, AppError> {
        if !self.state.cert.has_permission(Permission::ClaimsRead) {
            return Ok(false);
        }
        let reader = self.reader();
        if reader.exists(STUB_SEEN).await? {
            let now = effective_service_time(self.state.commit.service_time, self.now());
            let marked: std::collections::BTreeSet<String> = reader
                .scan_raw(REREAD_PREFIX)
                .await?
                .into_iter()
                .map(|(rest, _)| rest)
                .collect();
            let at = self.now();
            let mut tx = self.tx()?;
            for (rest, kept) in reader.scan::<KeptClaim>(CLAIM_PREFIX).await? {
                if !marked.contains(&rest) && followed(&kept, now) {
                    tx.put(&format!("{REREAD_PREFIX}{rest}"), &at)?;
                }
            }
            tx.delete(STUB_SEEN)?;
            self.commit(tx).await?;
        }
        let mut marks = reader.scan::<u64>(REREAD_PREFIX).await?;
        if marks.len() >= CLAIMS_PER_LISTED_PAGE && !budget.is_some_and(|b| self.spent(b)) {
            match self.reread_from_list(&marks, budget).await {
                Ok(()) => {}
                Err(error) if error.refused_or_failed() => {}
                Err(error) => return Err(error),
            }
            marks = reader.scan::<u64>(REREAD_PREFIX).await?;
        }
        marks.sort_by(|(a_key, a_at), (b_key, b_at)| a_at.cmp(b_at).then(a_key.cmp(b_key)));
        let left = marks.len() > CLAIM_REREADS_PER_READ;
        for (index, (rest, _)) in marks.into_iter().take(CLAIM_REREADS_PER_READ).enumerate() {
            if index > 0 && budget.is_some_and(|budget| self.spent(budget)) {
                return Ok(true);
            }
            let claim_key = decode_claim_key(&rest)?;
            let held =
                |kept: Option<KeptClaim>| kept.map(|kept| (kept.shown.view, kept.settled_proof));
            let before = held(read_kept_claim(&reader, &claim_key).await?);
            if before.is_none() {
                // No longer held: its evidence went.
                let mut tx = self.tx()?;
                tx.delete(&reread_key(&claim_key))?;
                self.commit(tx).await?;
                continue;
            }
            match self.read_claim_with_evidence(&claim_key).await {
                Ok(_) => {}
                Err(error) if error.refused_or_failed() => return Ok(false),
                Err(error) => return Err(error),
            }
            if held(read_kept_claim(&reader, &claim_key).await?) != before {
                self.events.push(AppEvent::ClaimChanged { claim_key });
            }
        }
        Ok(left)
    }

    /// Read again, from pages of the list of claims, those of `marks` that a page answers for
    /// ([`Self::take_listed`]; Dispatch wire 7.4.8, 7.5): they are unmarked in the page's commit,
    /// and [`AppEvent::ClaimChanged`] is raised as for a read of each. The others stay marked,
    /// for a read of their own: one written on since that isn't finished, one that no page
    /// showed, and one whose page wasn't read. Another page follows only while the last one
    /// showed [`CLAIMS_PER_LISTED_PAGE`] of them, as many are left, and there is time.
    async fn reread_from_list(
        &mut self,
        marks: &[(String, u64)],
        budget: Option<&super::CallBudget>,
    ) -> Result<(), AppError> {
        let mut left = BTreeSet::new();
        for (rest, _) in marks {
            left.insert(decode_claim_key(rest)?);
        }
        let held = |kept: KeptClaim| (kept.shown.view, kept.settled_proof);
        let mut before: Option<ClaimPage> = None;
        loop {
            let Some((page, mut tx)) = self.claim_page(before.as_ref()).await? else {
                return Ok(());
            };
            let mut shown = 0usize;
            for view in &page.claims {
                let claim_key = view.claim_key;
                if !left.remove(&claim_key) {
                    continue;
                }
                shown = shown.saturating_add(1);
                // The mark of one no longer held goes with the reads one by one.
                let Some(kept) = read_kept_claim(&self.reader(), &claim_key).await?.map(held)
                else {
                    continue;
                };
                if self.take_listed(view, &mut tx).await?.is_none() {
                    continue;
                }
                let now: Option<KeptClaim> = self
                    .reader()
                    .get_in_tx(&claim_key_of(&claim_key), &tx)
                    .await?;
                if now.map(held) != Some(kept) {
                    self.events.push(AppEvent::ClaimChanged { claim_key });
                }
            }
            self.commit(tx).await?;
            if page.next.is_none()
                || shown < CLAIMS_PER_LISTED_PAGE
                || left.len() < CLAIMS_PER_LISTED_PAGE
                || budget.is_some_and(|budget| self.spent(budget))
            {
                return Ok(());
            }
            before = Some(page);
        }
    }

    /// Drop the evidence whose retention has passed (Dispatch wire 6.8): every bound lies
    /// before the earlier of the highest verified service time and the device clock plus 24
    /// hours. Returns how many claims' evidence went. Without a verified service time
    /// nothing goes.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn prune_claim_evidence(&mut self) -> Result<u64, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            let service_time = self.state.commit.service_time;
            let now = self.now();
            let mut writer = self.commit_writer();
            prune_claim_evidence(service_time, now, &mut writer).await
        })
        .await
    }

    /// The doubtful and orphaned rules for `claim_key`, from the view and entries the app
    /// keeps (Dispatch spec 10.2, 12.2 step 3; Dispatch wire 6.8). `None` for a claim it keeps
    /// nothing of.
    ///
    /// # Errors
    ///
    /// A store failure, or a kept view that doesn't read.
    pub async fn claim_doubt(&self, claim_key: &[u8; 32]) -> Result<Option<ClaimDoubt>, AppError> {
        read_claim_doubt(
            &self.reader(),
            &self.state.own_doc,
            self.state.commit.service_time,
            self.env.clock.as_ref(),
            claim_key,
        )
        .await
    }

    /// The entries the app keeps of the claim `claim_key`, each with a certificate of its
    /// writer that verifies it and its proof: the operations of [`App::shared_evidence`] for
    /// one claim, without reading the others. An entry with no such certificate is left out
    /// here too.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn kept_claim_ops(&self, claim_key: &[u8; 32]) -> Result<Vec<KeptOp>, AppError> {
        kept_claim_ops(&self.records(), self.kept_renewal(), claim_key).await
    }

    /// Every claim the app keeps that a rule makes doubtful.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn doubtful_claims(&self) -> Result<Vec<([u8; 32], ClaimDoubt)>, AppError> {
        doubtful_claims(
            &self.reader(),
            &self.state.own_doc,
            self.state.commit.service_time,
            self.env.clock.as_ref(),
        )
        .await
    }

    /// A `claim` chain item from the feed (Dispatch spec 8.3): checked against its stub and
    /// proof, then kept.
    pub(crate) async fn feed_claim_entry(
        &mut self,
        op: &SignedOp,
        proof: Option<&SignedDoc>,
        envelope: &ChainEnvelope,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let OpKind::Claim(fields) = &op.body().kind else {
            return Ok(());
        };
        let Ok(entry) = fields.check() else {
            return Ok(());
        };
        let Some(signed) = proof else {
            return Ok(());
        };
        // Checked with the service key of the item's own generation: after a move or a key
        // change the feed carries earlier services' items (Dispatch wire 7.4.8).
        let identity = self.state.meta.identity;
        let Some(service_key) = self.service_key_of(envelope.generation).await? else {
            return Ok(());
        };
        let proof = match verify_feed_claim_proof(op, signed, envelope, &service_key, &identity) {
            Ok(Some(proof)) => proof,
            Ok(None) => return Ok(()),
            Err(reason) => {
                return Err(self
                    .raise(Alarm::Rollback {
                        reason: reason.into(),
                    })
                    .await);
            }
        };
        if let Some(claim_key) = keep_checked_claim_proof(
            &self.records(),
            self.kept_renewal(),
            &entry,
            op.signed(),
            &proof,
            None,
            tx,
        )
        .await?
        {
            self.events.push(AppEvent::ClaimChanged { claim_key });
        }
        Ok(())
    }
}

/// Whether an error is the Dispatch's `409 conflict` on a claim, whose `current` holds the
/// claim view, read for the caller.
pub fn claim_conflict(error: &AppError) -> Option<ClaimView> {
    let AppError::Dispatch(ClientError::Dispatch {
        code: ErrorCode::Conflict,
        current,
        ..
    }) = error
    else {
        return None;
    };
    ClaimView::from_value(current.get("claim")?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pubky_dispatch_core::claims::{AttemptView, ClaimStatus};

    const DAY: u64 = 86_400_000;

    fn view(deadline: Option<u64>, status: ClaimStatus, outcome: Outcome) -> ClaimView {
        ClaimView {
            claim_key: [1; 32],
            status,
            owner: None,
            attempt_id: None,
            step: 2,
            attempts: vec![AttemptView {
                attempt_id: [2; 16],
                owner: [3; 16],
                outcome,
                opened_at: 0,
                orphan_after: 60,
                orphaned: false,
                possibly_duplicate: false,
                duplicate: false,
                resolved_by: Some([3; 16]),
            }],
            tombstone: true,
            deadline,
            divergent: false,
            next_possibly_duplicate: false,
            rebuilt: false,
        }
    }

    #[test]
    fn test_claims_evidence_kept_to_the_later_deadline_plus_the_window() {
        let v = view(Some(10 * DAY), ClaimStatus::Settled, Outcome::Done);
        assert_eq!(
            keep_until(&v, ObligationDeadline::At(12 * DAY), Some(0)),
            Some(12 * DAY + RECONCILIATION_MS)
        );
        assert_eq!(
            keep_until(&v, ObligationDeadline::NotKnown, Some(0)),
            Some(10 * DAY + RECONCILIATION_MS)
        );
        // Tombstone read without entries still has its pinned deadline retention bound.
        assert_eq!(
            keep_until(&v, ObligationDeadline::NotKnown, None),
            Some(10 * DAY + RECONCILIATION_MS)
        );
        // An early pin: kept for good.
        assert_eq!(
            keep_until(&v, ObligationDeadline::NoDeadline, Some(0)),
            None
        );
    }

    #[test]
    fn test_claims_evidence_pinned_to_none_kept_400_days_after_its_proof() {
        let v = view(None, ClaimStatus::Settled, Outcome::Done);
        assert_eq!(
            keep_until(&v, ObligationDeadline::NoDeadline, Some(5)),
            Some(5 + MAX_CLAIM_AGE_MS)
        );
        // Beside a deadline of its own: the later of the two.
        let own = MAX_CLAIM_AGE_MS + DAY;
        assert_eq!(
            keep_until(&v, ObligationDeadline::At(own), Some(0)),
            Some(own + RECONCILIATION_MS)
        );
    }

    #[test]
    fn test_claims_kept_without_the_later_members_loads() {
        // A row without `unresolved_at_ms` and `deleted` reads as one that never set them, and
        // its first read without entries still counts while the view is unresolved.
        let kept = KeptClaim {
            shown: Shown {
                view: view(None, ClaimStatus::Attempting, Outcome::Open).to_value(),
                last_entry_ms: Some(DAY),
                observed_at_ms: Some(2 * DAY),
                ..Shown::default()
            },
            settled_proof: None,
            own_deadline: ObligationDeadline::At(DAY),
            earlier: None,
        };
        let mut stored = serde_json::to_value(&kept).unwrap();
        let members = stored.as_object_mut().unwrap();
        let mut names: Vec<&String> = members.keys().collect();
        names.sort();
        assert_eq!(
            names,
            [
                "deleted",
                "earlier",
                "last_entry_ms",
                "observed_at_ms",
                "own_deadline",
                "settled_proof",
                "unresolved_at_ms",
                "view"
            ]
        );
        assert!(members.remove("unresolved_at_ms").is_some());
        assert!(members.remove("deleted").is_some());
        let read = serde_json::from_value::<KeptClaim>(stored).unwrap();
        assert_eq!(read, kept);
        assert_eq!(read.shown.last_entry_from_ms(false), Some(2 * DAY));
        assert_eq!(read.shown.last_entry_from_ms(true), Some(DAY));
    }

    #[test]
    fn test_claims_failed_is_followed_until_the_service_may_delete_it() {
        // Pinned to "none", its last entry came no earlier than the last read that showed the
        // attempt open.
        let kept = KeptClaim {
            shown: Shown {
                view: view(None, ClaimStatus::Free, Outcome::Failed).to_value(),
                last_entry_ms: Some(DAY),
                unresolved_at_ms: Some(2 * DAY),
                ..Shown::default()
            },
            settled_proof: None,
            own_deadline: ObligationDeadline::NoDeadline,
            earlier: None,
        };
        let deletable = 2 * DAY + MAX_CLAIM_AGE_MS;
        assert!(followed(&kept, deletable - 1));
        assert!(!followed(&kept, deletable));
    }

    #[test]
    fn test_claims_last_unresolved_read_never_moves_back() {
        let open = view(None, ClaimStatus::Attempting, Outcome::Open);
        let mut shown = Shown::default();
        assert!(shown.hold(&open));
        let read = ClaimRead {
            view: open,
            entries: Vec::new(),
        };
        for now in [2 * DAY, DAY] {
            shown.note_read(&read, now);
            assert_eq!(shown.unresolved_at_ms, Some(2 * DAY));
        }
        shown.note_read(&read, 3 * DAY);
        assert_eq!(shown.unresolved_at_ms, Some(3 * DAY));
        assert_eq!(shown.observed_at_ms, Some(2 * DAY));
    }

    #[test]
    fn test_claims_view_after_a_loss_notes_the_newest_generation() {
        // The service of generation 1 was lost with an attempt open; 2 starts the claim anew,
        // and 3, moved to, shows it before an item of 2 is read.
        let of = |attempt_id, status, outcome| {
            let mut of = view(None, status, outcome);
            of.attempts[0].attempt_id = attempt_id;
            of
        };
        let lost = of([9; 16], ClaimStatus::Attempting, Outcome::Open);
        for (status, outcome, left) in [
            (ClaimStatus::Attempting, Outcome::Open, 1),
            (ClaimStatus::Settled, Outcome::Done, 0),
        ] {
            let mut kept = KeptClaim::default();
            assert!(kept.shown.hold(&lost));
            let mut loss = SinceLoss {
                lost: 1,
                seen: SeenAt::default(),
            };
            let anew = of([2; 16], status, outcome);
            for (generation, newest) in [(2, 2), (3, 3), (2, 3)] {
                assert!(
                    kept.take(&anew, 0, false, generation, Some(&mut loss))
                        .is_some()
                );
                assert_eq!((loss.seen.claim, loss.seen.view), (newest, newest));
                assert_eq!(kept.shown.view, anew.to_value());
            }
            let earlier = kept.earlier.unwrap_or_default();
            assert_eq!(earlier.attempts.len(), left, "{status:?}");
        }
    }

    #[test]
    fn test_claims_settled_after_each_loss_is_kept_to_the_latest_bound() {
        let mut kept = KeptClaim::default();
        for (generation, pinned) in [(1, 90), (2, 30), (3, 10)] {
            let mut loss = SinceLoss {
                lost: generation - 1,
                seen: SeenAt::default(),
            };
            let settled = view(Some(pinned * DAY), ClaimStatus::Settled, Outcome::Done);
            kept.take(&settled, 0, false, generation, Some(&mut loss));
            assert_eq!(kept.view().unwrap(), settled);
            let until = Some(90 * DAY + RECONCILIATION_MS);
            assert_eq!(kept.keep_until(&settled, Some(&loss)), until);
        }
    }

    #[test]
    fn test_claims_another_claim_is_taken_once_the_held_one_may_be_deleted() {
        // Whatever the held view shows and the app knows of its times, another claim is refused
        // only until then, at any step. An entry of the held claim met late stays refused.
        use ClaimStatus::{Attempting, Free, Settled};
        let read = |view: &ClaimView| ClaimRead {
            view: view.clone(),
            entries: Vec::new(),
        };
        for (status, outcome) in [
            (Attempting, Outcome::Open),
            (Free, Outcome::Unknown),
            (Free, Outcome::Failed),
            (Settled, Outcome::Done),
        ] {
            for pinned in [Some(10 * DAY), None] {
                for by_read in [false, true] {
                    let case = format!("{outcome:?}, {pinned:?}, by a read: {by_read}");
                    let held = view(pinned, status, outcome);
                    let mut kept = KeptClaim::default();
                    let shown = kept.take(&held, DAY, by_read, 1, None).unwrap();
                    if by_read {
                        shown.note_read(&read(&held), DAY);
                    } else {
                        shown.note_entry(DAY);
                    }
                    let from = match pinned {
                        Some(pinned) => pinned + RECONCILIATION_MS,
                        // A finished claim whose last entry isn't known: at any time after.
                        None if by_read && finished_or_failed(&held) => DAY + 1,
                        None => DAY + MAX_CLAIM_AGE_MS,
                    };
                    for step in [1, 2, 3] {
                        let mut other = view(None, status, outcome);
                        other.attempts[0].attempt_id = [7; 16];
                        other.step = step;
                        for read in [false, true] {
                            let mut kept = kept.clone();
                            assert!(kept.take(&other, from - 1, read, 1, None).is_none());
                            assert_eq!(kept.view().unwrap(), held, "{case}, {step}");
                            assert!(kept.take(&other, from, read, 1, None).is_some());
                            assert_eq!(kept.view().unwrap(), other, "{case}, {step}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_claims_open_attempt_is_not_finished_and_is_deletable_from_the_same_time() {
        let open = view(Some(DAY), ClaimStatus::Attempting, Outcome::Open);
        assert!(!finished_or_failed(&open));
        assert_eq!(deletable_from(&open, None), Some(DAY + RECONCILIATION_MS));
        let done = view(Some(DAY), ClaimStatus::Settled, Outcome::Done);
        assert!(finished_or_failed(&done));
        assert_eq!(
            deletable_from(&done, Some(0)),
            Some(DAY + RECONCILIATION_MS)
        );
        assert_eq!(deletable_from(&done, None), Some(DAY + RECONCILIATION_MS));
    }

    #[test]
    fn test_claims_done_on_evidence_needs_its_ref() {
        assert!(ClaimOp::done([1; 32], 1, [2; 16], Basis::Evidence, None).is_err());
        let op = ClaimOp::done([1; 32], 1, [2; 16], Basis::Evidence, Some([3; 32])).unwrap();
        let OpKind::Claim(fields) = op.kind() else {
            panic!("a claim")
        };
        assert_eq!(fields.check().unwrap(), *op.entry());
    }

    #[test]
    fn test_claims_doubt_names_each_rule() {
        let none = ClaimDoubt::default();
        assert!(!none.doubtful());
        let orphaned = ClaimDoubt {
            orphaned: vec![[1; 16]],
            ..ClaimDoubt::default()
        };
        assert!(orphaned.doubtful());
    }

    fn claim_store() -> (Reader, crate::store::StoreHandle) {
        let store = crate::store::StoreHandle::inline(std::sync::Arc::new(
            crate::store::MemoryStore::new(),
        ));
        (Reader::new("client/claim-test", store.clone()), store)
    }

    fn claim_identity_and_doc() -> (
        pubky_dispatch_core::keys::IdentityKey,
        AppCert,
        Meta,
        IdentityDoc,
    ) {
        use crate::testing::{AppSpec, issue_cert};
        use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
        use pubky_dispatch_core::records::{IdentityBody, IdentityPolicy, Inbox, ListedApp};

        let id = IdentityKey::from_secret([81; 32]);
        let app = AppKeys::from_secrets([82; 32], [83; 32]);
        let cert = issue_cert(&id, &app, &AppSpec::new(&["notes"]), 1_000).unwrap();
        let mut body = IdentityBody::first(
            id.public(),
            [0; 16],
            Inbox::new("https://own.example", [84; 32]),
            IdentityPolicy::default(),
        );
        body.apps.push(ListedApp {
            app_id: cert.app_id(),
            cert: cert.hash(),
        });
        let doc = IdentityDoc::sign(&id, body).unwrap();
        let meta = Meta {
            identity: id.public(),
            app_id: cert.app_id(),
            origin: "https://own.example".into(),
            service_key: [84; 32],
            generation: 1,
        };
        (id, cert, meta, doc)
    }

    #[tokio::test]
    async fn test_verify_claim_answer_rejects_contradictions_and_accepts_tombstone() {
        let (reader, _store) = claim_store();
        let checked = CheckedWrites::default();
        let (_, cert, meta, doc) = claim_identity_and_doc();
        let claim_key = [1; 32];

        // Valid finished tombstone with no entries passes verification.
        let good = ClaimAnswer {
            claim: view(Some(10 * DAY), ClaimStatus::Settled, Outcome::Done),
            entries: Vec::new(),
        };
        let verified =
            verify_claim_answer(&reader, &checked, &meta, &doc, &cert, &claim_key, &good)
                .await
                .unwrap();
        assert!(verified.is_ok());

        // Wrong claim_key is rejected as a contradiction.
        let wrong_key = verify_claim_answer(&reader, &checked, &meta, &doc, &cert, &[9; 32], &good)
            .await
            .unwrap();
        assert!(wrong_key.is_err());

        // Tombstone with an open attempt is rejected.
        let bad_tomb = ClaimAnswer {
            claim: view(Some(10 * DAY), ClaimStatus::Attempting, Outcome::Open),
            entries: Vec::new(),
        };
        let bad_tomb_res =
            verify_claim_answer(&reader, &checked, &meta, &doc, &cert, &claim_key, &bad_tomb)
                .await
                .unwrap();
        assert!(bad_tomb_res.is_err());

        // Entry with unreadable op is rejected.
        let corrupt_entry = ClaimAnswer {
            claim: ClaimView {
                tombstone: false,
                ..view(Some(10 * DAY), ClaimStatus::Settled, Outcome::Done)
            },
            entries: vec![ClaimEntryItem {
                step: 0,
                seq: 1,
                op: SignedDoc {
                    body: "not-base64!".into(),
                    sig: "bad".into(),
                },
                proof: SignedDoc {
                    body: "bad".into(),
                    sig: "bad".into(),
                },
            }],
        };
        let corrupt_res = verify_claim_answer(
            &reader,
            &checked,
            &meta,
            &doc,
            &cert,
            &claim_key,
            &corrupt_entry,
        )
        .await
        .unwrap();
        assert!(corrupt_res.is_err());
    }

    #[tokio::test]
    async fn test_claim_evidence_doubt_held_read_and_prune_without_app() {
        let (reader, store) = claim_store();
        let checked = CheckedWrites::default();
        let (_, cert, meta, doc) = claim_identity_and_doc();
        let key_open = [1; 32];
        let key_settled = [2; 32];

        // Store an open claim with an early pin (pinned < own deadline) and an aged open attempt.
        let open_view = ClaimView {
            claim_key: key_open,
            tombstone: false,
            ..view(Some(5 * DAY), ClaimStatus::Attempting, Outcome::Open)
        };
        let open_kept = KeptClaim {
            shown: Shown {
                view: open_view.to_value(),
                last_entry_ms: Some(DAY),
                ..Shown::default()
            },
            settled_proof: None,
            own_deadline: ObligationDeadline::At(10 * DAY),
            earlier: None,
        };
        // Store a settled claim whose retention expires at 10 * DAY + RECONCILIATION_MS.
        let settled_view = ClaimView {
            claim_key: key_settled,
            ..view(Some(10 * DAY), ClaimStatus::Settled, Outcome::Done)
        };
        let settled_kept = KeptClaim {
            shown: Shown {
                view: settled_view.to_value(),
                last_entry_ms: Some(DAY),
                ..Shown::default()
            },
            settled_proof: None,
            own_deadline: ObligationDeadline::NotKnown,
            earlier: None,
        };

        let mut tx = Tx::new("client/claim-test");
        stage_claim(&mut tx, &key_open, &open_kept, None).unwrap();
        stage_claim(&mut tx, &key_settled, &settled_kept, None).unwrap();
        tx.put(&reread_key(&key_settled), &1_000u64).unwrap();
        tx.commit(&store).await.unwrap();

        // read_claim_evidence returns the stored view and retention bound.
        let ev = read_claim_evidence(&reader, &key_settled)
            .await
            .unwrap()
            .unwrap();
        let retention = 10 * DAY + RECONCILIATION_MS;
        assert_eq!(ev.keep_until_ms, Some(retention));

        // read_claim_doubt detects orphaned attempt (unlisted owner + aged) and early_pin.
        let doubt = read_claim_doubt(
            &reader,
            &doc,
            None,
            &crate::clock::TestClock::new(2 * DAY),
            &key_open,
        )
        .await
        .unwrap()
        .unwrap();
        assert!(doubt.doubtful());
        assert!(doubt.early_pin);
        assert_eq!(doubt.orphaned, vec![[2; 16]]);

        // read_held_claim_answer returns None when step entries are missing or view is rebuilt/divergent.
        assert!(
            read_held_claim_answer(&reader, &checked, &meta, &doc, &cert, &open_view)
                .await
                .unwrap()
                .is_none()
        );
        let rebuilt = ClaimView {
            rebuilt: true,
            ..open_view
        };
        assert!(
            read_held_claim_answer(&reader, &checked, &meta, &doc, &cert, &rebuilt)
                .await
                .unwrap()
                .is_none()
        );

        // Pruning at exact retention boundary keeps the settled claim; 1 ms past prunes it + reread mark.
        let mut tx = Tx::new("client/claim-test");
        assert_eq!(
            stage_prune_claim_evidence(&reader, retention, &mut tx)
                .await
                .unwrap(),
            0
        );
        let mut tx = Tx::new("client/claim-test");
        assert_eq!(
            stage_prune_claim_evidence(&reader, retention + 1, &mut tx)
                .await
                .unwrap(),
            1
        );
        tx.commit(&store).await.unwrap();
        assert!(
            read_kept_claim(&reader, &key_settled)
                .await
                .unwrap()
                .is_none()
        );
        assert!(!reader.exists(&reread_key(&key_settled)).await.unwrap());
        assert!(read_kept_claim(&reader, &key_open).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn test_stage_missing_claim_enforces_rollback_loss_and_pin_differs_without_app() {
        let (reader, store) = claim_store();
        let claim_key = [14; 32];
        let settled_view = ClaimView {
            claim_key,
            ..view(Some(10 * DAY), ClaimStatus::Settled, Outcome::Done)
        };
        let kept = KeptClaim {
            shown: Shown {
                view: settled_view.to_value(),
                last_entry_ms: Some(DAY),
                ..Shown::default()
            },
            settled_proof: None,
            // Differs from pinned 10 * DAY so honest deletion reports pin_differs.
            own_deadline: ObligationDeadline::At(12 * DAY),
            earlier: None,
        };
        let mut tx = Tx::new("client/claim-test");
        stage_claim(&mut tx, &claim_key, &kept, None).unwrap();
        tx.commit(&store).await.unwrap();

        let deletable = 10 * DAY + RECONCILIATION_MS;
        // Missing before the service may delete it triggers Rollback.
        let mut tx = Tx::new("client/claim-test");
        assert!(matches!(
            stage_missing_claim(&reader, &claim_key, deletable - 1, &mut tx)
                .await
                .unwrap(),
            MissingClaimOutcome::Rollback
        ));

        // After a provider loss not yet showing the claim, premature disappearance is Unchanged.
        let mut tx = Tx::new("client/claim-test");
        tx.put(LAST_LOSS, &2u64).unwrap();
        tx.commit(&store).await.unwrap();
        let mut tx = Tx::new("client/claim-test");
        assert!(matches!(
            stage_missing_claim(&reader, &claim_key, deletable - 1, &mut tx)
                .await
                .unwrap(),
            MissingClaimOutcome::Unchanged
        ));

        // Honest deletion at/past deletable marks deleted once and flags pin_differs.
        let mut tx = Tx::new("client/claim-test");
        tx.delete(LAST_LOSS).unwrap();
        tx.commit(&store).await.unwrap();
        let mut tx = Tx::new("client/claim-test");
        assert!(matches!(
            stage_missing_claim(&reader, &claim_key, deletable, &mut tx)
                .await
                .unwrap(),
            MissingClaimOutcome::MarkDeleted { pin_differs: true }
        ));
        tx.commit(&store).await.unwrap();
        assert!(
            read_kept_claim(&reader, &claim_key)
                .await
                .unwrap()
                .unwrap()
                .shown
                .deleted
        );

        // Repeat check on an already-deleted claim is idempotent Unchanged.
        let mut tx = Tx::new("client/claim-test");
        assert!(matches!(
            stage_missing_claim(&reader, &claim_key, deletable + DAY, &mut tx)
                .await
                .unwrap(),
            MissingClaimOutcome::Unchanged
        ));
    }

    #[tokio::test]
    async fn test_set_obligation_deadline_reports_pin_differs_only_after_commit_and_recovers_on_failure()
     {
        use std::sync::Arc;

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::order::FeedEpoch;
        use crate::app::session::StoreSession;
        use crate::app::state::DutyEpoch;
        use crate::error::StoreError;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

        let ns = "client/claim-deadline-test";
        let backing = Arc::new(MemoryStore::new());
        let claim_key = [21; 32];
        let deleted_view = ClaimView {
            claim_key,
            ..view(Some(10 * DAY), ClaimStatus::Settled, Outcome::Done)
        };
        let initial = KeptClaim {
            shown: Shown {
                view: deleted_view.to_value(),
                deleted: true,
                last_entry_ms: Some(DAY),
                ..Shown::default()
            },
            settled_proof: None,
            own_deadline: ObligationDeadline::NotKnown,
            earlier: None,
        };
        let mut seed_tx = Tx::new(ns);
        stage_claim(&mut seed_tx, &claim_key, &initial, None).unwrap();
        seed_tx
            .commit(&StoreHandle::inline(
                Arc::clone(&backing) as Arc<dyn StateStore>
            ))
            .await
            .unwrap();

        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [3; EPOCH_LEN],
        };
        let new_deadline = ObligationDeadline::At(12 * DAY);

        // Failing commit emits zero ClaimPinDiffers and leaves KeptClaim unchanged.
        let err = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            set_obligation_deadline(&claim_key, new_deadline, &mut writer)
                .await
                .unwrap_err()
        };
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert!(session.needs_reload());
        assert!(events.pending().is_empty());
        assert_eq!(
            read_kept_claim(&session.reader(), &claim_key)
                .await
                .unwrap()
                .unwrap()
                .own_deadline,
            ObligationDeadline::NotKnown
        );

        // Replay after reload persists `own_deadline` and delivers ClaimPinDiffers post-commit.
        session.clear_reloaded();
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            set_obligation_deadline(&claim_key, new_deadline, &mut writer)
                .await
                .unwrap();
        }
        assert!(!session.needs_reload());
        assert_eq!(
            read_kept_claim(&session.reader(), &claim_key)
                .await
                .unwrap()
                .unwrap()
                .own_deadline,
            new_deadline
        );
        assert_eq!(
            events.take_report(),
            vec![AppEvent::ClaimPinDiffers { claim_key }]
        );

        // Setting the same deadline again emits no duplicate ClaimPinDiffers.
        {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            set_obligation_deadline(&claim_key, new_deadline, &mut writer)
                .await
                .unwrap();
        }
        assert!(events.pending().is_empty());
    }

    #[tokio::test]
    async fn test_prune_claim_evidence_commits_and_recovers_from_failed_save_without_app() {
        use std::sync::Arc;

        use crate::app::duty_delivery::EventDelivery;
        use crate::app::events::EPOCH_LEN;
        use crate::app::order::FeedEpoch;
        use crate::app::session::{CommitMeta, StoreSession};
        use crate::app::state::DutyEpoch;
        use crate::error::StoreError;
        use crate::store::{Fault, FaultStore, MemoryStore, StateStore, StoreHandle};

        let ns = "client/claim-prune-test";
        let backing = Arc::new(MemoryStore::new());
        let claim_key = [22; 32];
        let settled_view = ClaimView {
            claim_key,
            ..view(Some(10 * DAY), ClaimStatus::Settled, Outcome::Done)
        };
        let retention = 10 * DAY + RECONCILIATION_MS;
        let kept = KeptClaim {
            shown: Shown {
                view: settled_view.to_value(),
                last_entry_ms: Some(DAY),
                ..Shown::default()
            },
            settled_proof: None,
            own_deadline: ObligationDeadline::NotKnown,
            earlier: None,
        };
        let mut seed_tx = Tx::new(ns);
        stage_claim(&mut seed_tx, &claim_key, &kept, None).unwrap();
        seed_tx.put(&reread_key(&claim_key), &1_000u64).unwrap();
        seed_tx
            .commit(&StoreHandle::inline(
                Arc::clone(&backing) as Arc<dyn StateStore>
            ))
            .await
            .unwrap();

        let fault = Arc::new(FaultStore::new(
            Arc::clone(&backing) as Arc<dyn StateStore>,
            Fault::FailBefore(1),
        ));
        let mut session = StoreSession::new(
            StoreHandle::inline(Arc::clone(&fault) as Arc<dyn StateStore>),
            ns.to_owned(),
        );
        let mut events = EventDelivery::default();
        let mut next_duty = 1u64;
        let duty_epoch = DutyEpoch {
            epoch: [4; EPOCH_LEN],
        };

        // 1. Without a verified service time, nothing is pruned.
        let pruned_none = {
            let mut writer = session.test_writer(
                FeedEpoch::new(1, None),
                &mut next_duty,
                duty_epoch,
                &mut events,
            );
            prune_claim_evidence(None, retention + 10 * DAY, &mut writer)
                .await
                .unwrap()
        };
        assert_eq!(pruned_none, 0);
        assert_eq!(fault.commits(), 0);
        assert!(
            read_kept_claim(&session.reader(), &claim_key)
                .await
                .unwrap()
                .is_some()
        );

        // 2. Service time far ahead is clamped by `now + SERVICE_AHEAD_BOUND_MS`, so a device
        // clock below `retention - SERVICE_AHEAD_BOUND_MS` keeps the evidence.
        let far_service = Some(ServiceTime {
            key: [1; 32],
            highest_ms: retention + 10 * DAY,
            offset_ms: Some(0),
        });
        let pruned_clamped = {
            let mut writer = session.writer(
                CommitMeta {
                    epoch: FeedEpoch::new(1, None),
                    service_time: far_service.as_ref(),
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                None,
            );
            prune_claim_evidence(far_service, retention - SERVICE_AHEAD_BOUND_MS, &mut writer)
                .await
                .unwrap()
        };
        assert_eq!(pruned_clamped, 0);
        assert_eq!(fault.commits(), 0);
        assert!(
            read_kept_claim(&session.reader(), &claim_key)
                .await
                .unwrap()
                .is_some()
        );

        // 3. Past horizon: failing commit #1 leaves evidence intact and marks reload needed.
        let err = {
            let mut writer = session.writer(
                CommitMeta {
                    epoch: FeedEpoch::new(1, None),
                    service_time: far_service.as_ref(),
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                None,
            );
            prune_claim_evidence(
                far_service,
                retention - SERVICE_AHEAD_BOUND_MS + 1,
                &mut writer,
            )
            .await
            .unwrap_err()
        };
        assert!(matches!(err, AppError::Store(StoreError::Unavailable)));
        assert_eq!(fault.commits(), 1);
        assert!(session.needs_reload());
        assert!(
            read_kept_claim(&session.reader(), &claim_key)
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            session
                .reader()
                .exists(&reread_key(&claim_key))
                .await
                .unwrap()
        );

        // 4. Reload and replay prunes the claim and its reread mark cleanly.
        session.clear_reloaded();
        let pruned = {
            let mut writer = session.writer(
                CommitMeta {
                    epoch: FeedEpoch::new(1, None),
                    service_time: far_service.as_ref(),
                    alarm: None,
                    next_duty: &mut next_duty,
                    duty_epoch,
                },
                &mut events,
                None,
            );
            prune_claim_evidence(
                far_service,
                retention - SERVICE_AHEAD_BOUND_MS + 1,
                &mut writer,
            )
            .await
            .unwrap()
        };
        assert_eq!(pruned, 1);
        assert!(!session.needs_reload());
        assert!(
            read_kept_claim(&session.reader(), &claim_key)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            !session
                .reader()
                .exists(&reread_key(&claim_key))
                .await
                .unwrap()
        );
    }
}
