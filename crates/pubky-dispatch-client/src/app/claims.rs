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
//!   7.4.8).
//! - The app keeps, per claim key, the newest claim view and the proof that shows it
//!   SETTLED, with the deadline it computes itself for the obligation, as evidence until
//!   the later of the bounds of Dispatch wire 6.8 "Pinned deadline and evidence" has passed
//!   (`claim/<claim_key>`), and the signed entries it saw (`clent/<claim_key>/<step>`).
//!   Entries in the feed update both. A Dispatch that shows nothing for a claim the app holds
//!   evidence of, before the service may delete it, has rolled back (Dispatch spec 6.3).
//! - [`App::claim_doubt`] answers the doubtful and orphaned rules (Dispatch spec 10.2, 12.2
//!   step 3; Dispatch wire 6.8 "Doubtful claims"): no automatic attempt on such a claim.

use pubky_dispatch_core::chain::{ChainEnvelope, TransitionProof, check_attempt_proof};
use pubky_dispatch_core::claims::{
    Basis, ClaimEntry, ClaimStatus, ClaimView, EntryKind, MAX_CLAIM_AGE_MS, Outcome,
    RECONCILIATION_MS, SERVICE_AHEAD_BOUND_MS,
};
use pubky_dispatch_core::enc::{b64, unb64_array};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::{Condition, OpKind, SignedOp};
use pubky_dispatch_core::records::{AppCert, Standing};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::batch::OpBatch;
use super::error::{Alarm, Refusal};
use super::events::AppEvent;
use super::records::KeptOp;
use super::state::{Tx, key};
use super::{App, AppError};
use crate::client::answers::{ChainItem, ClaimAnswer};
use crate::error::ClientError;
use std::collections::BTreeSet;

const CLAIM_PREFIX: &str = "claim/";
/// Signed entries of a claim (`clent/<claim_key>/<incarnation>/<step>`), kept per
/// incarnation so a claim created again never mixes with the one before.
const ENTRY_PREFIX: &str = "clent/";
/// A claim the app follows that a read reads again (`clread/<claim_key>`), with when it was
/// marked, device time: the oldest marks go first.
const REREAD_PREFIX: &str = "clread/";
/// The feed showed the stub of an operation since the claims the app follows were last
/// marked to read again (`clstub`).
pub(crate) const STUB_SEEN: &str = "clstub";

/// The most claims one read reads again after its feed showed the stub of an operation
/// (Dispatch wire 7.5). Each is a request of its own (`GET /claims/{claim_key}`), so the
/// bound keeps a read's cost and time bounded when the app follows many claims at once,
/// while covering the claims a protocol has in flight together, such as one obligation's
/// attempt and its outcome, in one read. 16 is also how many entries stored locally a read
/// tries again ([`super::PARKED_RETRIES_PER_READ`]). The claims past it stay marked, oldest
/// mark first, for the next read.
pub const CLAIM_REREADS_PER_READ: usize = 16;

pub(crate) fn claim_key_of(claim_key: &[u8; 32]) -> String {
    format!("{CLAIM_PREFIX}{}", b64(claim_key))
}

pub(super) fn reread_key(claim_key: &[u8; 32]) -> String {
    format!("{REREAD_PREFIX}{}", b64(claim_key))
}

/// The prefix of the kept entries of a claim, of every incarnation.
fn claim_entries(claim_key: &[u8; 32]) -> String {
    format!("{ENTRY_PREFIX}{}/", b64(claim_key))
}

/// The prefix of the kept entries of one incarnation of a claim ([`incarnation`]).
fn incarnation_entries(claim_key: &[u8; 32], incarnation: &[u8; 16]) -> String {
    format!("{}{}/", claim_entries(claim_key), b64(incarnation))
}

fn entry_key(claim_key: &[u8; 32], incarnation: &[u8; 16], step: u64) -> String {
    format!(
        "{}{}",
        incarnation_entries(claim_key, incarnation),
        key::num(step)
    )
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

/// One incarnation of a claim as the app saw it: its newest view, the proof that shows it
/// SETTLED, and the times that bound its evidence (Dispatch wire 6.8).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct ClaimSlot {
    /// The newest view seen.
    view: Value,
    /// The transition proof that shows it SETTLED, if seen.
    settled_proof: Option<SignedDoc>,
    /// The newest entry's time, service time.
    last_entry_ms: Option<u64>,
    /// When a read first showed the view without its entries, service time.
    observed_at_ms: Option<u64>,
    /// The latest verified service time the view showed an attempt `open` or `unknown`:
    /// whatever resolves it comes later.
    unresolved_ms: Option<u64>,
    /// The generation whose service showed the view (Dispatch spec 12.6).
    generation: u64,
    /// The verified service time of a `404` that showed the claim gone.
    deleted_at_ms: Option<u64>,
}

/// What showed a claim view.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Shown<'a> {
    /// A read (`GET /claims`), which shows the claim as it is now: at `observed`, the
    /// service time (`verified` when verified), with its entries' times and proofs.
    Read {
        observed: u64,
        verified: Option<u64>,
        entries: &'a [(u64, SignedDoc)],
    },
    /// An entry the service applied at `at`, with its proof.
    Entry { at: u64, proof: &'a SignedDoc },
}

impl ClaimSlot {
    fn new(generation: u64) -> Self {
        Self {
            view: Value::Null,
            settled_proof: None,
            last_entry_ms: None,
            observed_at_ms: None,
            unresolved_ms: None,
            generation,
            deleted_at_ms: None,
        }
    }

    fn view(&self) -> Result<ClaimView, AppError> {
        Ok(ClaimView::from_value(&self.view)?)
    }

    #[cfg(test)]
    fn settled(&self) -> bool {
        self.view().is_ok_and(|v| v.status == ClaimStatus::Settled)
    }

    /// Time base for local evidence retention: the newest entry's time when known, otherwise
    /// the observation time recorded for an entryless view (Dispatch wire 6.8).
    fn evidence_time_ms(&self) -> Option<u64> {
        self.last_entry_ms.or(self.observed_at_ms)
    }

    /// Whether an entry stamped `at` is older than what this slot saw of its claim.
    fn older_than(&self, at: u64) -> bool {
        [
            self.last_entry_ms,
            self.observed_at_ms,
            self.unresolved_ms,
            self.deleted_at_ms,
        ]
        .into_iter()
        .flatten()
        .max()
        .is_some_and(|seen| at < seen)
    }

    /// Whether an attempt in the view may still be resolved: one is `open` or `unknown`,
    /// and the service wasn't seen to delete the claim.
    fn unresolved(&self) -> bool {
        self.deleted_at_ms.is_none() && self.view().is_ok_and(|v| !finished_or_failed(&v))
    }

    /// Until when the app keeps this slot, with `own` the deadline it computes: for good
    /// (`None`) while an attempt in it may still be resolved, then to the evidence bound
    /// ([`keep_until`]; Dispatch wire 6.8 "Pinned deadline and evidence").
    fn kept_until(&self, own: ObligationDeadline) -> Option<u64> {
        let view = self.view().ok()?;
        if self.unresolved() {
            return None;
        }
        keep_until(&view, own, self.evidence_time_ms())
    }

    /// Take what showed the view, which the caller has found is of this slot's claim. A
    /// SETTLED view is never replaced by one that isn't (Dispatch spec 10.2), nor by one
    /// behind it. Returns whether the view took the place of the one held.
    fn take(&mut self, view: &ClaimView, generation: u64, shown: Shown<'_>) -> bool {
        let held = self.view().ok();
        let replaces = held.as_ref().is_none_or(|held| {
            held.step <= view.step
                && (held.status != ClaimStatus::Settled || view.status == ClaimStatus::Settled)
        });
        if replaces {
            self.view = view.to_value();
            self.generation = generation;
        }
        let seen = match shown {
            Shown::Read {
                observed,
                verified,
                entries,
            } => {
                if entries.is_empty() {
                    self.observed_at_ms.get_or_insert(observed);
                }
                for (at, proof) in entries {
                    self.take_entry(*at, proof);
                }
                verified
            }
            Shown::Entry { at, proof } => {
                self.take_entry(at, proof);
                Some(at)
            }
        };
        if !finished_or_failed(view)
            && let Some(seen) = seen
        {
            self.unresolved_ms = Some(self.unresolved_ms.map_or(seen, |t| t.max(seen)));
        }
        replaces
    }

    /// Take an entry stamped `at` with its proof: its time, and the proof when it shows the
    /// claim SETTLED and is no older than the one held.
    fn take_entry(&mut self, at: u64, proof: &SignedDoc) {
        let older = self.older_than(at);
        self.last_entry_ms = Some(self.last_entry_ms.map_or(at, |t| t.max(at)));
        let settles = TransitionProof::peek(proof)
            .ok()
            .and_then(|p| ClaimView::from_value(&p.body().state).ok())
            .is_some_and(|s| s.status == ClaimStatus::Settled);
        if settles && (!older || self.settled_proof.is_none()) {
            self.settled_proof = Some(proof.clone());
        }
    }

    /// Merge `other`, a later sight of the same SETTLED claim: its view when not behind,
    /// and the later of each time, so the bound never gets shorter.
    fn merge(&mut self, other: &ClaimSlot) {
        let later = |a: Option<u64>, b: Option<u64>| a.max(b);
        if let Ok(view) = other.view()
            && self.view().is_ok_and(|held| held.step <= view.step)
        {
            self.view = other.view.clone();
            self.generation = other.generation;
            if other.settled_proof.is_some() {
                self.settled_proof.clone_from(&other.settled_proof);
            }
        }
        self.settled_proof = self.settled_proof.take().or(other.settled_proof.clone());
        self.last_entry_ms = later(self.last_entry_ms, other.last_entry_ms);
        self.observed_at_ms = later(self.observed_at_ms, other.observed_at_ms);
        self.unresolved_ms = later(self.unresolved_ms, other.unresolved_ms);
        // Seen again at or after it was seen gone: the claim is back.
        let back = other.deleted_at_ms.is_none()
            && self.deleted_at_ms.is_some_and(|gone| {
                other.evidence_time_ms().max(other.unresolved_ms) >= Some(gone)
            });
        self.deleted_at_ms = if back {
            None
        } else {
            self.deleted_at_ms.or(other.deleted_at_ms)
        };
    }

    /// Whether this slot shows its claim must still be at the service at `now`, the highest
    /// verified service time, so a service showing otherwise rolled back (Dispatch spec 6.3,
    /// 10.2): not seen gone, not from a generation a declared provider loss ended, whose
    /// new service holds only uploads (Dispatch spec 12.6), and before any time it may have
    /// been deleted.
    fn proves_present(&self, now: Option<u64>, recovery_from: Option<u64>) -> bool {
        self.deleted_at_ms.is_none()
            && !before_loss(self.generation, recovery_from)
            && self.view().is_ok_and(|view| {
                let base = if finished_or_failed(&view) {
                    self.last_entry_ms
                } else {
                    self.last_entry_ms.max(self.unresolved_ms)
                };
                !can_have_been_deleted(&view, base, now)
            })
    }

    fn evidence(&self, own: ObligationDeadline) -> Result<ClaimEvidence, AppError> {
        Ok(ClaimEvidence {
            view: self.view()?,
            settled_proof: self.settled_proof.clone(),
            own_deadline: own,
            keep_until_ms: self.kept_until(own),
        })
    }
}

/// Whether a view of `generation` comes from before a declared provider loss
/// (`recovery_from` in the own identity.json; Dispatch spec 12.6).
fn before_loss(generation: u64, recovery_from: Option<u64>) -> bool {
    recovery_from.is_some_and(|lost| generation <= lost)
}

/// The first attempt of a claim, which names its incarnation: a claim created again after a
/// deletion starts with an attempt of its own.
fn incarnation(view: &ClaimView) -> [u8; 16] {
    view.attempts.first().map_or([0; 16], |a| a.attempt_id)
}

/// Whether two views show the same incarnation of a claim: the same pin, and the attempts
/// of one the first attempts of the other.
fn same_claim(a: &ClaimView, b: &ClaimView) -> bool {
    let (short, long) = if a.attempts.len() <= b.attempts.len() {
        (a, b)
    } else {
        (b, a)
    };
    !short.attempts.is_empty()
        && pin_of(a) == pin_of(b)
        && short
            .attempts
            .iter()
            .zip(&long.attempts)
            .all(|(x, y)| x.attempt_id == y.attempt_id)
}

/// `claim/<claim_key>`: what the app keeps of an obligation's claim (Dispatch spec 6.3, 10.2;
/// Dispatch wire 6.8). `current` is the claim as the service last showed it, any status;
/// `settled` the SETTLED evidence, which only SETTLED evidence of the same incarnation
/// extends and nothing replaces or shortens; `unseen` the claims the service deleted while
/// an attempt in them was unresolved, doubtful until their bound.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct KeptClaim {
    /// The deadline the app computes itself for the obligation.
    own_deadline: ObligationDeadline,
    current: Option<ClaimSlot>,
    settled: Vec<ClaimSlot>,
    unseen: Vec<ClaimSlot>,
}

impl KeptClaim {
    fn empty() -> Self {
        Self {
            own_deadline: ObligationDeadline::NotKnown,
            current: None,
            settled: Vec::new(),
            unseen: Vec::new(),
        }
    }

    /// The claim as the service last showed it: `None` once it showed it gone.
    pub(crate) fn view(&self) -> Option<ClaimView> {
        self.current
            .as_ref()
            .filter(|cur| cur.deleted_at_ms.is_none())
            .and_then(|cur| cur.view().ok())
    }

    fn slots(&self) -> impl Iterator<Item = &ClaimSlot> {
        self.current.iter().chain(&self.settled)
    }

    /// The incarnations whose entries the app keeps.
    fn incarnations(&self) -> BTreeSet<[u8; 16]> {
        self.slots()
            .chain(&self.unseen)
            .filter_map(|slot| slot.view().ok())
            .map(|view| incarnation(&view))
            .collect()
    }

    /// How many SETTLED incarnations are kept.
    #[cfg(test)]
    pub(crate) fn settled_count(&self) -> usize {
        self.settled.len()
    }

    /// What it holds, to tell whether an update changed it.
    fn shown(&self) -> Vec<(Value, Option<SignedDoc>, Option<u64>)> {
        self.slots()
            .chain(&self.unseen)
            .map(|s| (s.view.clone(), s.settled_proof.clone(), s.deleted_at_ms))
            .collect()
    }

    /// Take a view of the claim, shown by the service of `generation`. The current claim is what
    /// the service shows: a read replaces it, and so does an entry of another incarnation newer
    /// than all the current one saw, or any view after a `404`. A SETTLED view is then offered to
    /// the SETTLED evidence ([`Self::offer`]). Returns whether the view's incarnation is held, so
    /// its entry is kept.
    fn take(
        &mut self,
        view: &ClaimView,
        generation: u64,
        shown: Shown<'_>,
        recovery_from: Option<u64>,
    ) -> bool {
        let same = self
            .current
            .as_ref()
            .filter(|cur| cur.deleted_at_ms.is_none())
            .and_then(|cur| cur.view().ok())
            .is_some_and(|held| same_claim(&held, view));
        let current = same
            || match (shown, &self.current) {
                (Shown::Entry { at, .. }, Some(cur)) => !cur.older_than(at),
                _ => true,
            };
        if current && !same {
            if let Some(gone) = self.current.take() {
                self.gone_unseen(&gone);
            }
            self.current = Some(ClaimSlot::new(generation));
        }
        let mut sighting = ClaimSlot::new(generation);
        let slot = match self.current.as_mut() {
            Some(cur) if current => cur,
            _ => &mut sighting,
        };
        let took = slot.take(view, generation, shown);
        if view.status != ClaimStatus::Settled {
            return current;
        }
        // SETTLED evidence is kept even from a view the current claim is ahead of.
        let mut offered = slot.clone();
        if !took {
            // The claim's entries seen on the same side of a declared loss are its entries.
            let side = |g| before_loss(g, recovery_from);
            offered = ClaimSlot::new(generation);
            if side(slot.generation) == side(generation) {
                offered.last_entry_ms = slot.last_entry_ms;
            }
            offered.take(view, generation, shown);
        }
        self.offer(offered, recovery_from) || current
    }

    /// Keep `slot`, a SETTLED view: it extends the SETTLED evidence of the same incarnation,
    /// from the same side of a declared provider loss; another incarnation is kept beside it,
    /// unless one held refuses at least as long whatever deadline the app computes, and it
    /// takes the place of those it does that for ([`dominates`]). Returns whether it is kept.
    fn offer(&mut self, slot: ClaimSlot, recovery_from: Option<u64>) -> bool {
        let Ok(view) = slot.view() else {
            return false;
        };
        let side = |s: &ClaimSlot| before_loss(s.generation, recovery_from);
        for held in &mut self.settled {
            if side(held) == side(&slot) && held.view().is_ok_and(|h| same_claim(&h, &view)) {
                held.merge(&slot);
                return true;
            }
        }
        if self
            .settled
            .iter()
            .any(|held| dominates(held, &slot, recovery_from))
        {
            return false;
        }
        self.settled
            .retain(|held| !dominates(&slot, held, recovery_from));
        self.settled.push(slot);
        true
    }

    /// A claim held that the service no longer shows: one with an attempt unresolved keeps
    /// the claim doubtful until its bound (Dispatch wire 6.8 "Doubtful claims").
    fn gone_unseen(&mut self, slot: &ClaimSlot) {
        let Ok(view) = slot.view() else {
            return;
        };
        if finished_or_failed(&view) {
            return;
        }
        match self
            .unseen
            .iter_mut()
            .find(|held| held.view().is_ok_and(|h| same_claim(&h, &view)))
        {
            Some(held) => held.merge(slot),
            None => self.unseen.push(slot.clone()),
        }
    }

    /// Whether `slot`, a claim deleted unseen, is kept at `reference` (Dispatch wire 6.8).
    fn unseen_kept(&self, slot: &ClaimSlot, reference: u64) -> bool {
        slot.view().is_ok_and(|view| {
            keep_until(&view, self.own_deadline, slot.evidence_time_ms())
                .is_none_or(|until| until >= reference)
        })
    }

    /// The service shows nothing for the claim (`404`), verified at `now`: a rollback while
    /// a view held proves the claim present ([`ClaimSlot::proves_present`]). Otherwise, with
    /// a verified time, every view held is marked gone.
    fn missing(&mut self, now: Option<u64>, recovery_from: Option<u64>) -> Result<(), ()> {
        if self
            .slots()
            .any(|slot| slot.proves_present(now, recovery_from))
        {
            return Err(());
        }
        let Some(now) = now else {
            return Ok(());
        };
        let mut gone = Vec::new();
        for slot in self.current.iter_mut().chain(&mut self.settled) {
            if slot.deleted_at_ms.is_none() {
                slot.deleted_at_ms = Some(now);
                gone.push(slot.clone());
            }
        }
        for slot in &gone {
            self.gone_unseen(slot);
        }
        Ok(())
    }

    /// Whether `view`, read now, is a rollback: a claim held SETTLED stays SETTLED until the
    /// service may delete it (Dispatch spec 6.3, 10.2).
    fn rolled_back(&self, view: &ClaimView, now: Option<u64>, recovery_from: Option<u64>) -> bool {
        view.status != ClaimStatus::Settled
            && self
                .settled
                .iter()
                .any(|slot| slot.proves_present(now, recovery_from))
    }

    /// Drop what is past its bound at `reference`; returns whether nothing is left.
    fn prune(&mut self, reference: u64) -> bool {
        let own = self.own_deadline;
        let live = |slot: &ClaimSlot| slot.kept_until(own).is_none_or(|until| until >= reference);
        self.current = self.current.take().filter(live);
        self.settled.retain(live);
        let unseen = std::mem::take(&mut self.unseen);
        self.unseen = unseen
            .into_iter()
            .filter(|slot| self.unseen_kept(slot, reference))
            .collect();
        self.current.is_none() && self.settled.is_empty() && self.unseen.is_empty()
    }

    /// The SETTLED evidence the app still keeps of the claim, which refuses any fresh
    /// `attempt` on it: the one rule every attempt the app signs goes by (Dispatch spec
    /// 10.2; Dispatch wire 6.8 "Pinned deadline and evidence"). `own` is the deadline the
    /// attempt comes with; when known it decides in place of the one stored. Evidence is
    /// kept at its bound itself, judged at `reference` ([`App::evidence_reference`]), and for
    /// good without a verified service time.
    pub(crate) fn settled_evidence(
        &self,
        own: Option<ObligationDeadline>,
        reference: Option<u64>,
    ) -> Option<ClaimEvidence> {
        let own = own
            .filter(|own| *own != ObligationDeadline::NotKnown)
            .unwrap_or(self.own_deadline);
        self.settled
            .iter()
            .find(|slot| {
                reference.is_none_or(|reference| {
                    slot.kept_until(own).is_none_or(|until| until >= reference)
                })
            })
            .and_then(|slot| slot.evidence(own).ok())
    }

    /// The evidence to show for the claim: the SETTLED evidence that refuses a fresh attempt,
    /// judged at `reference`, else the SETTLED evidence held that lasts longest, else the
    /// current claim.
    fn evidence(&self, reference: Option<u64>) -> Option<ClaimEvidence> {
        let own = self.own_deadline;
        let longest = || {
            self.settled
                .iter()
                .max_by_key(|slot| slot.kept_until(own).unwrap_or(u64::MAX))
                .and_then(|slot| slot.evidence(own).ok())
        };
        self.settled_evidence(None, reference)
            .or_else(longest)
            .or_else(|| {
                self.current
                    .as_ref()
                    .and_then(|slot| slot.evidence(own).ok())
            })
    }

    /// Whether the claim was deleted while this app last saw an attempt on it unresolved,
    /// and that is kept at `reference`.
    fn outcome_not_seen(&self, reference: Option<u64>) -> bool {
        self.unseen
            .iter()
            .any(|slot| reference.is_none_or(|reference| self.unseen_kept(slot, reference)))
    }

    /// Whether the service shows a claim not SETTLED while SETTLED evidence still refuses.
    fn recreated_after_settled(&self, reference: Option<u64>) -> bool {
        self.view()
            .is_some_and(|view| view.status != ClaimStatus::Settled)
            && self.settled_evidence(None, reference).is_some()
    }
}

/// Whether the SETTLED evidence `a` refuses at least as long as `b` and shows the claim
/// present at least as long, whatever deadline the app computes: the same pin, from the
/// same side of a declared provider loss, and, pinned to "none", entries no older.
fn dominates(a: &ClaimSlot, b: &ClaimSlot, recovery_from: Option<u64>) -> bool {
    let (Ok(va), Ok(vb)) = (a.view(), b.view()) else {
        return false;
    };
    before_loss(a.generation, recovery_from) == before_loss(b.generation, recovery_from)
        && pin_of(&va) == pin_of(&vb)
        && (a.unresolved() || !b.unresolved())
        && match pin_of(&va) {
            Some(Some(_)) => true,
            _ => {
                a.evidence_time_ms().is_none()
                    || (a.evidence_time_ms() >= b.evidence_time_ms()
                        && a.last_entry_ms >= b.last_entry_ms)
            }
        }
}

/// `clent/<claim_key>/<incarnation>/<step>`: a signed entry and its proof, as evidence for
/// uploads.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct KeptEntry {
    op: SignedDoc,
    proof: SignedDoc,
    seq: u64,
}

/// The evidence the app keeps for a claim.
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
        entries: Vec<crate::client::answers::ClaimEntryItem>,
    },
    /// The Dispatch returned `404` after the claim's deletion time while this app still
    /// keeps evidence of the finished claim (until its own retention bound, Dispatch wire
    /// 6.8). Distinct from [`Self::Absent`], because a recovery upload can later bring the
    /// claim's attempt back.
    DeletedAfterFinish(Box<ClaimEvidence>),
    /// The Dispatch returned a non-SETTLED claim (recreated after deletion) while this app
    /// still keeps SETTLED evidence of the claim within its retention bound (Dispatch spec
    /// 6.3, 10.2; Dispatch wire 6.8). Carries the kept SETTLED evidence beside the fresh view
    /// so the protocol above sees the obligation done.
    RecreatedAfterSettled {
        /// The fresh claim view and entries returned by the service.
        read: ClaimRead,
        /// The signed entries and proofs from that same service answer.
        entries: Vec<crate::client::answers::ClaimEntryItem>,
        /// The kept SETTLED evidence retained until its own retention bound.
        evidence: Box<ClaimEvidence>,
    },
    /// The Dispatch holds nothing for the key and this app keeps no evidence of it.
    Absent,
}

impl ClaimLookup {
    /// The live or tombstone claim returned by the service, if present.
    pub fn into_read(self) -> Option<ClaimRead> {
        match self {
            Self::Found { read, .. } | Self::RecreatedAfterSettled { read, .. } => Some(read),
            Self::DeletedAfterFinish(_) | Self::Absent => None,
        }
    }

    pub(crate) fn into_fetch(self) -> super::context::ClaimFetch {
        match self {
            Self::Found { read, .. } => super::context::ClaimFetch::Read(read),
            Self::DeletedAfterFinish(evidence) => {
                super::context::ClaimFetch::DeletedAfterFinish(evidence)
            }
            Self::RecreatedAfterSettled { read, evidence, .. } => {
                super::context::ClaimFetch::RecreatedAfterSettled { read, evidence }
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
    /// or they came from a recovery upload.
    pub orphaned: Vec<[u8; 16]>,
    /// The next `attempt` would be flagged `possibly_duplicate`.
    pub next_possibly_duplicate: bool,
    /// Uploads after a provider loss conflict.
    pub divergent: bool,
    /// An entry by an app the own `identity.json` lists as removed, after its
    /// `distrust_from`.
    pub after_distrust: bool,
    /// The pinned deadline is earlier than the app's own (Dispatch wire 6.8), including a
    /// pinned deadline where the app computes none.
    pub early_pin: bool,
    /// A non-SETTLED claim was recreated for this key while this app still holds SETTLED
    /// evidence within its retention bound (Dispatch spec 6.3, 10.2; Dispatch wire 6.8).
    pub recreated_after_settled: bool,
    /// The service deleted the claim while this app last saw an attempt on it `open` or
    /// `unknown`, so it never saw that attempt's outcome; kept as long as the claim's
    /// evidence (Dispatch wire 6.8 "Doubtful claims").
    pub outcome_not_seen: bool,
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
            || self.recreated_after_settled
            || self.outcome_not_seen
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

/// The time evidence is judged at (Dispatch wire 6.8 "Pinned deadline and evidence"): the
/// highest verified service time, at most the device clock plus 24 hours; `None` without a
/// verified time, which keeps all evidence.
fn evidence_reference(service: Option<u64>, device_now: u64) -> Option<u64> {
    service.map(|service| service.min(device_now.saturating_add(SERVICE_AHEAD_BOUND_MS)))
}

/// From when the service may delete a finished or failed claim (Dispatch wire 6.8).
fn deletable_from(view: &ClaimView, last_entry: Option<u64>) -> Option<u64> {
    match pin_of(view)? {
        Some(pinned) => Some(pinned.saturating_add(RECONCILIATION_MS)),
        None => last_entry.map(|last| last.saturating_add(MAX_CLAIM_AGE_MS)),
    }
}

/// Whether the service may honestly have deleted the claim of `view` by `now`, the highest
/// service time verified (Dispatch spec 6.3, 10.2; Dispatch wire 6.8): either the deletion
/// time has arrived, or `view` is a finished or failed claim pinned to "none" whose entries
/// this app never saw (such as a tombstone read by another app), so the last entry's time
/// isn't known and early deletion can't be proved.
///
/// An attempt still `open` or `unknown` in `view` doesn't prevent it: another app may have resolved
/// it since, while this app read nothing, and every later attempt names the pinned deadline (rows 1
/// to 6). The claim then goes from the same pinned deadline plus 30 days, or, pinned to "none", 400
/// days after a last entry no earlier than `base`: the newest entry this app saw, or, while it saw
/// an attempt unresolved, the latest time it saw that, since what resolves it comes later. So the
/// bound below is never later than an honest deletion. Before it, a claim gone is a rollback.
/// Without a verified service time nothing shows the deletion was allowed: the device clock never
/// stands in for it.
fn can_have_been_deleted(view: &ClaimView, base: Option<u64>, now: Option<u64>) -> bool {
    let Some(now) = now else {
        return false;
    };
    if finished_or_failed(view) && pin_of(view) == Some(None) && base.is_none() {
        return true;
    }
    deletable_from(view, base).is_some_and(|from| now >= from)
}

/// Whether the app holds a claim as finished: SETTLED with every attempt `done` or
/// `failed`, the state that compacts it (Dispatch wire 6.8 "Tombstones"). A SETTLED claim with
/// an attempt still open isn't: that attempt's outcome comes as a stub too (Dispatch wire 7.5).
fn finished(view: &ClaimView) -> bool {
    view.status == ClaimStatus::Settled && finished_or_failed(view)
}

fn followed_view(view: &ClaimView, last_entry_ms: Option<u64>, now: u64) -> bool {
    if finished(view) {
        return false;
    }
    let deletable = finished_or_failed(view)
        .then(|| deletable_from(view, last_entry_ms))
        .flatten();
    deletable.is_none_or(|from| now < from)
}

/// Whether a claim the app holds is one it reads again after its feed showed the stub of an
/// operation (Dispatch wire 7.5): any claim the service still shows that it doesn't hold as
/// finished, but one whose every attempt failed past the time the service may delete it
/// (Dispatch wire 6.8 "Failed claims"), which nothing changes any more.
fn followed(kept: &KeptClaim, now: u64) -> bool {
    kept.current
        .as_ref()
        .filter(|cur| cur.deleted_at_ms.is_none())
        .is_some_and(|cur| match cur.view() {
            Ok(view) => followed_view(&view, cur.last_entry_ms, now),
            Err(_) => true,
        })
}

fn finished_or_failed(view: &ClaimView) -> bool {
    let resolved = view
        .attempts
        .iter()
        .all(|a| matches!(a.outcome, Outcome::Done | Outcome::Failed));
    !view.attempts.is_empty() && resolved
}

impl App {
    /// What the app keeps of a claim.
    pub(crate) async fn kept_claim(
        &self,
        claim_key: &[u8; 32],
    ) -> Result<Option<KeptClaim>, AppError> {
        self.reader().get(&claim_key_of(claim_key)).await
    }

    /// What the app keeps of a claim, with what `tx` staged for it, such as earlier items of
    /// a feed page.
    async fn kept_claim_in(
        &self,
        claim_key: &[u8; 32],
        tx: &Tx,
    ) -> Result<Option<KeptClaim>, AppError> {
        match tx.staged(&claim_key_of(claim_key)) {
            Some(bytes) => bytes.map(|bytes| super::state::decode(&bytes)).transpose(),
            None => self.kept_claim(claim_key).await,
        }
    }

    /// The evidence the app keeps for `claim_key`.
    ///
    /// # Errors
    ///
    /// A store failure, or a kept view that doesn't read.
    pub async fn claim_evidence(
        &self,
        claim_key: &[u8; 32],
    ) -> Result<Option<ClaimEvidence>, AppError> {
        Ok(self
            .kept_claim(claim_key)
            .await?
            .and_then(|kept| kept.evidence(self.evidence_reference())))
    }

    /// Set the deadline the app computes itself for the obligation of `claim_key` (Dispatch
    /// wire 6.8).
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
            let Some(mut kept) = self.kept_claim(claim_key).await? else {
                return Ok(());
            };
            kept.own_deadline = deadline;
            let mut tx = self.tx()?;
            tx.put(&claim_key_of(claim_key), &kept)?;
            self.commit(tx).await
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
                    return match self.repeated_entry(&op.entry, &error).await? {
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

    /// Refuse a fresh `attempt` on `claim_key`, coming with `deadline`, while this app still
    /// keeps SETTLED evidence of the claim ([`KeptClaim::settled_evidence`]).
    pub(crate) async fn check_attempt_not_settled(
        &self,
        claim_key: &[u8; 32],
        deadline: Option<ObligationDeadline>,
    ) -> Result<(), AppError> {
        let Some(kept) = self.kept_claim(claim_key).await? else {
            return Ok(());
        };
        match kept.settled_evidence(deadline, self.evidence_reference()) {
            Some(_) => Err(Refusal::ClaimAlreadySettled {
                claim_key: *claim_key,
            }
            .into()),
            None => Ok(()),
        }
    }

    /// The outcome of the app's own earlier entry at the step `entry` asked for, when `error` is
    /// the Dispatch's `409 conflict` whose claim shows that step taken by it
    /// ([`App::write_claim`]): the entry the app keeps at that step of the conflict's claim
    /// (`clent/`) is its own, of the same type and attempt, signed by its key and bound by a proof
    /// of the service key of its generation; for an `attempt`, the claim shows that attempt open,
    /// not orphaned, current and the app's, and its proof passes the checks of an own attempt
    /// (Dispatch wire 6.5 "Binding"); for an outcome, the claim shows the attempt resolved so by
    /// the app. `None` otherwise: the conflict stands.
    async fn repeated_entry(
        &self,
        entry: &ClaimEntry,
        error: &AppError,
    ) -> Result<Option<ClaimWritten>, AppError> {
        let Some(view) = claim_conflict(error) else {
            return Ok(None);
        };
        if view.claim_key != entry.claim_key
            || Some(view.step) != entry.expected_step.checked_add(1)
        {
            return Ok(None);
        }
        // Kept under the incarnation the conflict's claim shows.
        let key = entry_key(&entry.claim_key, &incarnation(&view), entry.expected_step);
        let Some(kept) = self.reader().get::<KeptEntry>(&key).await? else {
            return Ok(None);
        };
        let me = self.state.meta.app_id;
        let identity = self.state.meta.identity;
        let Ok(op) = SignedOp::verify(
            &kept.op,
            &self.state.keys.signing_public(),
            &identity,
            Some(&me),
        ) else {
            return Ok(None);
        };
        let Some(held) = (match &op.body().kind {
            OpKind::Claim(fields) => fields.check().ok(),
            _ => None,
        }) else {
            return Ok(None);
        };
        // The same attempt: an own entry under another attempt ID, another device's or an
        // effect's, is not this call's to carry out (Dispatch spec 3.1 "Several devices").
        if held.claim_key != entry.claim_key
            || held.expected_step != entry.expected_step
            || held.attempt_id != entry.attempt_id
        {
            return Ok(None);
        }
        let Some(service_key) = self.service_key_of(op.body().generation).await? else {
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
                    && check_attempt_proof(&proof, &held, &me, self.state.own_doc.generation())
                        .is_ok()
            }
            (EntryKind::Done { .. }, EntryKind::Done { .. }) => {
                view.status == ClaimStatus::Settled && resolved_by_me(Outcome::Done)
            }
            (EntryKind::Failed, EntryKind::Failed) => resolved_by_me(Outcome::Failed),
            (EntryKind::Unknown, EntryKind::Unknown) => resolved_by_me(Outcome::Unknown),
            _ => false,
        };
        Ok(holds.then_some(ClaimWritten {
            view,
            proof,
            attempt_id: held.attempt_id,
            repeated: true,
        }))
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
    /// evidence of that the Dispatch shows nothing for before it may delete it (Dispatch spec
    /// 6.3); a failed call or commit.
    pub async fn read_claim(
        &mut self,
        claim_key: &[u8; 32],
    ) -> Result<Option<ClaimRead>, AppError> {
        Ok(Box::pin(self.read_claim_inner(claim_key))
            .await?
            .into_read())
    }

    pub(crate) async fn read_claim_inner(
        &mut self,
        claim_key: &[u8; 32],
    ) -> Result<ClaimLookup, AppError> {
        Box::pin(self.read_claim_with_evidence(claim_key)).await
    }

    /// A fresh claim and the signed entries and proofs from that same checked service answer
    /// (Dispatch spec 6.3, 10.2; Dispatch wire 6.8, 7.4.8). A tombstone can have no entries.
    /// When the Dispatch answers `404` after a finished claim's deletion time while this app
    /// still keeps evidence of it, returns [`ClaimLookup::DeletedAfterFinish`] carrying that
    /// kept evidence (retained until its own retention bound) rather than
    /// [`ClaimLookup::Absent`]. When the Dispatch returns a non-SETTLED claim recreated after
    /// deletion while this app still keeps SETTLED evidence within its retention bound,
    /// returns [`ClaimLookup::RecreatedAfterSettled`] carrying that kept evidence beside the
    /// fresh view.
    ///
    /// # Errors
    ///
    /// As [`Self::read_claim`].
    pub async fn read_claim_with_evidence(
        &mut self,
        claim_key: &[u8; 32],
    ) -> Result<ClaimLookup, AppError> {
        self.ready_local().await?;
        self.refuse_when_stopped()?;
        let result = self.client.claim(claim_key).await;
        let taken = self.take(result).await;
        let mut tx = self.tx()?;
        let lookup = Box::pin(self.keep_claim_read(claim_key, taken, &mut tx)).await?;
        self.commit(tx).await?;
        Ok(lookup)
    }

    async fn keep_claim_read(
        &mut self,
        claim_key: &[u8; 32],
        taken: Result<ClaimAnswer, AppError>,
        tx: &mut Tx,
    ) -> Result<ClaimLookup, AppError> {
        let answer = match taken {
            Ok(answer) => answer,
            Err(error) if error.code() == Some(ErrorCode::NotFound) => {
                let deleted = self.check_missing_claim(claim_key, tx).await?;
                // Nothing more to read of it: a mark to read it again goes.
                tx.delete(&reread_key(claim_key))?;
                return Ok(match deleted {
                    Some(evidence) => ClaimLookup::DeletedAfterFinish(Box::new(evidence)),
                    None => ClaimLookup::Absent,
                });
            }
            Err(error) => return Err(error),
        };
        let read = match self.check_claim_answer(claim_key, &answer).await? {
            Ok(read) => read,
            Err(reason) => return Err(self.raise(Alarm::Rollback { reason }).await),
        };
        let mut kept = self
            .kept_claim(claim_key)
            .await?
            .unwrap_or_else(KeptClaim::empty);
        let entries: Vec<(u64, SignedDoc)> = read
            .entries
            .iter()
            .zip(&answer.entries)
            .map(|(entry, item)| (entry.at_ms, item.proof.clone()))
            .collect();
        // The service followed now shows it (Dispatch spec 12.6).
        let shown = Shown::Read {
            observed: self.service_now(),
            verified: self.verified_service_now(),
            entries: &entries,
        };
        let before = kept.incarnations();
        kept.take(
            &read.view,
            self.state.meta.generation,
            shown,
            self.recovery_from(),
        );
        let inc = incarnation(&read.view);
        for (entry, item) in read.entries.iter().zip(&answer.entries) {
            tx.put(
                &entry_key(claim_key, &inc, entry.step),
                &KeptEntry {
                    op: item.op.clone(),
                    proof: item.proof.clone(),
                    seq: item.seq,
                },
            )?;
            self.note_entry_writer(&item.op, tx).await?;
        }
        Self::drop_entries(claim_key, &before, &kept, tx)?;
        tx.put(&claim_key_of(claim_key), &kept)?;
        // Any read of the claim is the read again a stub asked for (Dispatch wire 7.5).
        tx.delete(&reread_key(claim_key))?;
        if read.view.status != ClaimStatus::Settled
            && let Some(evidence) = kept.settled_evidence(None, self.evidence_reference())
        {
            return Ok(ClaimLookup::RecreatedAfterSettled {
                read,
                entries: answer.entries,
                evidence: Box::new(evidence),
            });
        }
        Ok(ClaimLookup::Found {
            read,
            entries: answer.entries,
        })
    }

    /// The generation a declared provider loss ended, if any (Dispatch spec 12.6).
    fn recovery_from(&self) -> Option<u64> {
        self.state.own_doc.body().recovery_from
    }

    /// Delete the kept entries of the incarnations of `before` that `kept` no longer holds.
    fn drop_entries(
        claim_key: &[u8; 32],
        before: &BTreeSet<[u8; 16]>,
        kept: &KeptClaim,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        for gone in before.difference(&kept.incarnations()) {
            tx.delete_prefix(&incarnation_entries(claim_key, gone))?;
        }
        Ok(())
    }

    /// At the end of a read: read again the claims the app follows, after its feed showed
    /// the stub of an operation (Dispatch wire 7.5). A stub names no object, so it may be an
    /// entry of any claim the app holds and doesn't hold as finished, compacted since, its
    /// own entries included: every such claim is marked (`clread/`), in the commit that
    /// clears the feed's note of the stub (`clstub`, written with the page that passed it,
    /// so a crash loses no mark). Then at most [`CLAIM_REREADS_PER_READ`] of them, the
    /// oldest marks first, are read (`GET /claims/{claim_key}`, one request each), and
    /// [`AppEvent::ClaimChanged`] is raised for each whose held view or SETTLED proof the
    /// read changed. A claim read is unmarked in the commit of what it read; the rest stay
    /// marked for the next read. A read that fails on the network or the Dispatch stops the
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
        if self.reader().exists(STUB_SEEN).await? {
            let now = self.service_now();
            let marked: std::collections::BTreeSet<String> = self
                .reader()
                .scan_raw(REREAD_PREFIX)
                .await?
                .into_iter()
                .map(|(rest, _)| rest)
                .collect();
            let at = self.now();
            let mut tx = self.tx()?;
            for (rest, kept) in self.reader().scan::<KeptClaim>(CLAIM_PREFIX).await? {
                if !marked.contains(&rest) && followed(&kept, now) {
                    tx.put(&format!("{REREAD_PREFIX}{rest}"), &at)?;
                }
            }
            tx.delete(STUB_SEEN)?;
            self.commit(tx).await?;
        }
        let mut marks = self.reader().scan::<u64>(REREAD_PREFIX).await?;
        marks.sort_by(|(a_key, a_at), (b_key, b_at)| a_at.cmp(b_at).then(a_key.cmp(b_key)));
        let left = marks.len() > CLAIM_REREADS_PER_READ;
        for (index, (rest, _)) in marks.into_iter().take(CLAIM_REREADS_PER_READ).enumerate() {
            if index > 0 && budget.is_some_and(|budget| self.spent(budget)) {
                return Ok(true);
            }
            let claim_key = unb64_array::<32>(&rest)
                .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))?;
            let held = |kept: Option<KeptClaim>| kept.map(|kept| kept.shown());
            let before = held(self.kept_claim(&claim_key).await?);
            if before.is_none() {
                // No longer held: its evidence went.
                let mut tx = self.tx()?;
                tx.delete(&reread_key(&claim_key))?;
                self.commit(tx).await?;
                continue;
            }
            match self.read_claim_inner(&claim_key).await {
                Ok(_) => {}
                Err(AppError::Transport(_) | AppError::Dispatch(_)) => return Ok(false),
                Err(error) => return Err(error),
            }
            if held(self.kept_claim(&claim_key).await?) != before {
                self.events.push(AppEvent::ClaimChanged { claim_key });
            }
        }
        Ok(left)
    }

    /// The checks of a claim answer; `Err` names the contradiction (Dispatch wire 7.4.8).
    ///
    /// Each proof is checked with the service key of its own generation, from the own
    /// `identity.json` and the generations the app followed: after a move or a key change
    /// the entries carry earlier services' proofs. A proof of the current generation that
    /// doesn't verify contradicts the signed answer. One of an earlier generation whose key
    /// the app doesn't know, or that doesn't verify with it, can't be checked: it is skipped,
    /// never an alarm on its own.
    async fn check_claim_answer(
        &mut self,
        claim_key: &[u8; 32],
        answer: &ClaimAnswer,
    ) -> Result<Result<ClaimRead, String>, AppError> {
        let identity = self.state.meta.identity;
        let generation = self.state.meta.generation;
        if answer.claim.claim_key != *claim_key {
            return Ok(Err("Dispatch wire 7.4.8: a claim of another key".into()));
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
            let key = self.service_key_of(of).await?;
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
                && let Some(cert) = self.cert_of(&writer).await?
                && SignedOp::verify(&item.op, &cert.signing_key(), &identity, Some(&writer))
                    .is_err()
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
        // A claim rebuilt from uploads after a declared provider loss, for an identity whose
        // identity.json carries `recovery_from`, which it keeps from then on, whatever the
        // app's own history (Dispatch spec 12.6; Dispatch wire 7.4.8, 7.4.14, 10.5).
        let rebuilt = answer.claim.rebuilt && self.state.own_doc.body().recovery_from.is_some();
        if let Some(next) = next
            && next != answer.claim.step
            // It lists the entries written here: an upload's step has none, so the claim's
            // step may be past the last entry's, never before it.
            && !(rebuilt && next < answer.claim.step)
        {
            return Ok(Err(
                "Dispatch wire 7.4.8: the claim's step doesn't follow its last entry".into(),
            ));
        }
        // A claim held SETTLED stays SETTLED until the service may delete it: any other answer
        // before then is a rollback (Dispatch spec 6.3, 10.2).
        if let Some(kept) = self.kept_claim(claim_key).await?
            && kept.rolled_back(
                &answer.claim,
                self.verified_service_now(),
                self.recovery_from(),
            )
        {
            return Ok(Err(
                "Dispatch spec 10.2: the Dispatch answered a SETTLED claim not SETTLED before \
                 its deletion time"
                    .into(),
            ));
        }
        Ok(Ok(ClaimRead {
            view: answer.claim.clone(),
            entries,
        }))
    }

    /// A certificate the app knows for `app_id`: its own, or one kept from its own apps.
    async fn cert_of(&self, app_id: &[u8; 16]) -> Result<Option<AppCert>, AppError> {
        if *app_id == self.state.meta.app_id {
            return Ok(Some(self.state.cert.clone()));
        }
        Ok(self.own_app_certs(app_id).await?.into_iter().next())
    }

    async fn own_app_certs(&self, app_id: &[u8; 16]) -> Result<Vec<AppCert>, AppError> {
        let prefix = format!(
            "ocert/{}/",
            pubky_dispatch_core::enc::zbase32_encode(app_id)
        );
        let identity = self.state.meta.identity;
        Ok(self
            .reader()
            .scan::<SignedDoc>(&prefix)
            .await?
            .into_iter()
            .filter_map(|(_, signed)| AppCert::verify(&signed, &identity).ok())
            .collect())
    }

    /// The Dispatch shows nothing for a claim: a rollback while the app holds evidence and
    /// the service may not delete the claim yet (Dispatch spec 6.3, 10.2; Dispatch wire 6.8).
    /// When the service deleted a finished claim honestly after its deletion time while this
    /// app still keeps evidence of it, returns that kept [`ClaimEvidence`] and leaves it in
    /// the store until its own retention bound.
    async fn check_missing_claim(
        &mut self,
        claim_key: &[u8; 32],
        tx: &mut Tx,
    ) -> Result<Option<ClaimEvidence>, AppError> {
        let Some(mut kept) = self.kept_claim(claim_key).await? else {
            return Ok(None);
        };
        let before = kept.clone();
        if kept
            .missing(self.verified_service_now(), self.recovery_from())
            .is_err()
        {
            return Err(self
                .raise(Alarm::Rollback {
                    reason:
                        "Dispatch spec 6.3: the Dispatch shows nothing for a claim the app holds \
                             evidence of"
                            .into(),
                })
                .await);
        }
        let own = kept.own_deadline;
        let differs = kept.slots().any(|slot| {
            let Ok(view) = slot.view() else {
                return false;
            };
            match (pin_of(&view), own) {
                (Some(Some(pinned)), ObligationDeadline::At(own)) => pinned != own,
                (Some(Some(_)), ObligationDeadline::NoDeadline) => true,
                (Some(None), ObligationDeadline::At(_)) => true,
                _ => false,
            }
        });
        if differs {
            self.events.push(AppEvent::ClaimPinDiffers {
                claim_key: *claim_key,
            });
        }
        if kept != before {
            tx.put(&claim_key_of(claim_key), &kept)?;
        }
        Ok(kept.evidence(self.evidence_reference()))
    }

    /// The highest service time verified, with no fallback to the device clock.
    fn verified_service_now(&self) -> Option<u64> {
        self.state.service_time.map(|time| time.highest_ms)
    }

    /// The time the app judges its claim evidence at ([`evidence_reference`]).
    pub(crate) fn evidence_reference(&self) -> Option<u64> {
        evidence_reference(self.verified_service_now(), self.now())
    }

    /// The highest service time verified, or the device clock without one.
    fn service_now(&self) -> u64 {
        self.state
            .service_time
            .map_or(self.now(), |time| time.highest_ms)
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
            let Some(reference) = self.evidence_reference() else {
                return Ok(0);
            };
            let mut tx = self.tx()?;
            let mut dropped = 0u64;
            for (rest, mut kept) in self.reader().scan::<KeptClaim>(CLAIM_PREFIX).await? {
                let claim_key = unb64_array::<32>(&rest)
                    .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))?;
                let before = kept.clone();
                if kept.prune(reference) {
                    tx.delete(&claim_key_of(&claim_key))?;
                    tx.delete_prefix(&claim_entries(&claim_key))?;
                    tx.delete(&reread_key(&claim_key))?;
                } else if kept != before {
                    Self::drop_entries(&claim_key, &before.incarnations(), &kept, &mut tx)?;
                    tx.put(&claim_key_of(&claim_key), &kept)?;
                } else {
                    continue;
                }
                dropped = dropped.saturating_add(1);
            }
            self.commit(tx).await?;
            Ok(dropped)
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
        let Some(kept) = self.kept_claim(claim_key).await? else {
            return Ok(None);
        };
        let now = self.service_now();
        let doc = &self.state.own_doc;
        let current =
            |owner: &[u8; 16]| doc.listed_cert(owner).is_some() && !doc.lists_removed(owner);
        let mut doubt = ClaimDoubt::default();
        let mut inspect_view = |v: &ClaimView| {
            doubt.next_possibly_duplicate |= v.next_possibly_duplicate;
            doubt.divergent |= v.divergent;
            for attempt in &v.attempts {
                match attempt.outcome {
                    Outcome::Unknown => {
                        if !doubt.unknown.contains(&attempt.attempt_id) {
                            doubt.unknown.push(attempt.attempt_id);
                        }
                    }
                    Outcome::Open => {
                        let aged = now
                            >= attempt
                                .opened_at
                                .saturating_add(attempt.orphan_after.saturating_mul(1000));
                        if (attempt.orphaned || aged || !current(&attempt.owner))
                            && !doubt.orphaned.contains(&attempt.attempt_id)
                        {
                            doubt.orphaned.push(attempt.attempt_id);
                        }
                    }
                    _ => {}
                }
            }
        };
        // Only the claim the service still shows: one it deleted while an attempt in it was
        // unresolved is over, its outcome not seen.
        if let Some(view) = kept.view() {
            inspect_view(&view);
        }
        let reference = self.evidence_reference();
        doubt.recreated_after_settled = kept.recreated_after_settled(reference);
        doubt.outcome_not_seen = kept.outcome_not_seen(reference);
        {
            for (_, entry) in self
                .reader()
                .scan::<KeptEntry>(&claim_entries(claim_key))
                .await?
            {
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
        }
        for slot in kept.slots() {
            match (pin_of(&slot.view()?), kept.own_deadline) {
                (Some(Some(pinned)), ObligationDeadline::At(own)) if pinned < own => {
                    doubt.early_pin = true;
                }
                (Some(Some(_)), ObligationDeadline::NoDeadline) => {
                    doubt.early_pin = true;
                }
                _ => {}
            }
        }
        Ok(Some(doubt))
    }

    /// The claim entries the app keeps, each with a certificate of its writer that verifies
    /// it, and the SETTLED and tombstone proofs: evidence for the uploads of a move or a
    /// recovery (Dispatch spec 6.3, 12.5, 12.6); and how many entries it keeps without one,
    /// which an upload can't carry (Dispatch wire 7.4.14).
    pub(crate) async fn claim_evidence_items(
        &self,
        mut details: Option<&mut super::LossInventoryDetails>,
    ) -> Result<(Vec<KeptOp>, Vec<SignedDoc>, u64), AppError> {
        let identity = self.state.meta.identity;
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
        {
            for (_, entry) in self.reader().scan::<KeptEntry>(ENTRY_PREFIX).await? {
                let Some(writer) = SignedOp::peek(&entry.op)
                    .ok()
                    .and_then(|op| op.body().app_id)
                else {
                    omit(entry);
                    continue;
                };
                // Only a certificate whose key verifies the entry: a Dispatch that forged an
                // entry in a writer's name gets nothing uploaded for it.
                let verifies = |cert: &AppCert| {
                    SignedOp::verify(&entry.op, &cert.signing_key(), &identity, Some(&writer))
                        .is_ok()
                };
                let cert = self
                    .writer_certs_held(&writer)
                    .await?
                    .into_iter()
                    .find(|cert| verifies(cert));
                match cert {
                    Some(cert) => ops.push(KeptOp {
                        op: entry.op,
                        cert: cert.signed().clone(),
                        proof: Some(entry.proof),
                    }),
                    None => omit(entry),
                }
            }
        }
        let mut proofs = Vec::new();
        for (_, kept) in self.reader().scan::<KeptClaim>(CLAIM_PREFIX).await? {
            // The current claim and the SETTLED evidence often hold the same proof: once.
            for proof in kept.slots().filter_map(|slot| slot.settled_proof.clone()) {
                if !proofs.contains(&proof) {
                    proofs.push(proof);
                }
            }
        }
        Ok((ops, proofs, left_out))
    }

    /// Every claim the app keeps that a rule makes doubtful.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn doubtful_claims(&self) -> Result<Vec<([u8; 32], ClaimDoubt)>, AppError> {
        let mut out = Vec::new();
        for (rest, _) in self.reader().scan_raw(CLAIM_PREFIX).await? {
            let claim_key = unb64_array::<32>(&rest)
                .map_err(|_| AppError::Store(crate::error::StoreError::Corrupt))?;
            if let Some(doubt) = self.claim_doubt(&claim_key).await?
                && doubt.doubtful()
            {
                out.push((claim_key, doubt));
            }
        }
        Ok(out)
    }

    /// An own claim entry the Dispatch answered: its proof and view kept.
    pub(crate) async fn keep_claim_proof(
        &mut self,
        op: &SignedOp,
        proof: &TransitionProof,
        deadline: Option<ObligationDeadline>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let OpKind::Claim(fields) = &op.body().kind else {
            return Ok(());
        };
        let Ok(entry) = fields.check() else {
            return Ok(());
        };
        self.keep_entry(&entry, op.signed(), proof, deadline, tx)
            .await
    }

    /// A `claim` chain item from the feed (Dispatch spec 8.3): checked against its stub and
    /// proof, then kept.
    pub(crate) async fn feed_claim_entry(
        &mut self,
        item: &ChainItem,
        envelope: &ChainEnvelope,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let Ok(op) = SignedOp::peek(&item.item) else {
            return Ok(());
        };
        let OpKind::Claim(fields) = &op.body().kind else {
            return Ok(());
        };
        let Ok(entry) = fields.check() else {
            return Ok(());
        };
        let Some(signed) = &item.proof else {
            return Ok(());
        };
        // Checked with the service key of the item's own generation: after a move or a key
        // change the feed carries earlier services' items (Dispatch wire 7.4.8).
        let identity = self.state.meta.identity;
        let Some(service_key) = self.service_key_of(envelope.generation).await? else {
            return Ok(());
        };
        let Ok(proof) = TransitionProof::verify(signed, &service_key, &identity) else {
            return Ok(());
        };
        if proof.check_binds(&op).is_err()
            || proof.envelope().seq != envelope.seq
            || proof.body().chain.chain_hash
                != pubky_dispatch_core::chain::Stub::of(envelope).chain_hash
        {
            return Err(self
                .raise(Alarm::Rollback {
                    reason: "Dispatch wire 6.5: a claim entry's proof isn't its stub's".into(),
                })
                .await);
        }
        self.keep_entry(&entry, &item.item, &proof, None, tx).await
    }

    async fn keep_entry(
        &mut self,
        entry: &ClaimEntry,
        op: &SignedDoc,
        proof: &TransitionProof,
        deadline: Option<ObligationDeadline>,
        tx: &mut Tx,
    ) -> Result<(), AppError> {
        let Ok(view) = ClaimView::from_value(&proof.body().state) else {
            return Ok(());
        };
        let claim_key = entry.claim_key;
        let mut kept = self
            .kept_claim_in(&claim_key, tx)
            .await?
            .unwrap_or_else(KeptClaim::empty);
        let held = kept.shown();
        let before = kept.incarnations();
        // A deadline not known leaves the one held.
        if let Some(deadline) = deadline.filter(|d| *d != ObligationDeadline::NotKnown) {
            kept.own_deadline = deadline;
        }
        let shown = Shown::Entry {
            at: proof.envelope().server_time,
            proof: proof.signed(),
        };
        if kept.take(
            &view,
            proof.envelope().generation,
            shown,
            self.recovery_from(),
        ) {
            tx.put(
                &entry_key(&claim_key, &incarnation(&view), entry.expected_step),
                &KeptEntry {
                    op: op.clone(),
                    proof: proof.signed().clone(),
                    seq: proof.envelope().seq,
                },
            )?;
        }
        Self::drop_entries(&claim_key, &before, &kept, tx)?;
        // Raised when what the app holds changed: an entry it already kept, met again (a
        // kept batch's answer, then its item in the feed), changes nothing.
        let changed = held != kept.shown();
        tx.put(&claim_key_of(&claim_key), &kept)?;
        self.note_entry_writer(op, tx).await?;
        if changed {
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

    fn settled_slot(deadline: Option<u64>) -> ClaimSlot {
        let mut slot = ClaimSlot::new(1);
        slot.view = view(deadline, ClaimStatus::Settled, Outcome::Done).to_value();
        slot.last_entry_ms = Some(0);
        slot
    }

    fn holding(settled: Vec<ClaimSlot>) -> KeptClaim {
        KeptClaim {
            settled,
            ..KeptClaim::empty()
        }
    }

    #[test]
    fn test_claims_settled_view_is_never_replaced_by_one_not_settled() {
        let mut settled = settled_slot(Some(DAY));
        let mut free = view(Some(DAY), ClaimStatus::Free, Outcome::Failed);
        free.step = 3;
        let read = Shown::Read {
            observed: 0,
            verified: None,
            entries: &[],
        };
        assert!(!settled.take(&free, 2, read));
        assert!(settled.settled());
        assert_eq!(settled.generation, 1);
    }

    #[test]
    fn test_claims_settled_evidence_kept_at_its_boundary() {
        let kept = holding(vec![settled_slot(Some(10 * DAY))]);
        let until = 10 * DAY + RECONCILIATION_MS;
        assert!(kept.settled_evidence(None, Some(until)).is_some());
        assert!(kept.settled_evidence(None, Some(until + 1)).is_none());
        assert!(kept.settled_evidence(None, None).is_some());
    }

    #[test]
    fn test_claims_evidence_reference_capped_at_device_time_plus_a_day() {
        assert_eq!(evidence_reference(None, DAY), None);
        assert_eq!(evidence_reference(Some(DAY), 5 * DAY), Some(DAY));
        assert_eq!(
            evidence_reference(Some(40 * DAY), DAY),
            Some(DAY + SERVICE_AHEAD_BOUND_MS)
        );
    }

    #[test]
    fn test_claims_settled_evidence_of_either_incarnation_refuses() {
        let kept = holding(vec![settled_slot(Some(DAY)), settled_slot(Some(50 * DAY))]);
        let evidence = kept.settled_evidence(None, Some(40 * DAY)).unwrap();
        assert_eq!(evidence.view.deadline, Some(50 * DAY));
        assert!(kept.settled_evidence(None, Some(90 * DAY)).is_none());
    }

    #[test]
    fn test_claims_settled_evidence_judged_by_the_attempts_own_deadline() {
        let kept = holding(vec![settled_slot(Some(DAY))]);
        let late = Some(DAY + RECONCILIATION_MS + 1);
        assert!(kept.settled_evidence(None, late).is_none());
        // An attempt with no deadline of its own meets an early pin: kept for good.
        assert!(
            kept.settled_evidence(Some(ObligationDeadline::NoDeadline), late)
                .is_some()
        );
        assert!(
            kept.settled_evidence(Some(ObligationDeadline::At(9 * DAY)), late)
                .is_some()
        );
        assert!(
            kept.settled_evidence(Some(ObligationDeadline::NotKnown), late)
                .is_none()
        );
    }

    /// A pin the exhaustive check uses, and its deadlines.
    const PIN: u64 = DAY;

    /// A view of incarnation `inc` (0 or 1) in `shape`: ATTEMPTING at step 1, FREE or
    /// SETTLED at step 2, ATTEMPTING again at step 3, SETTLED at step 4.
    fn shaped(inc: u8, shape: u8, pin: Option<u64>) -> ClaimView {
        let first = [inc * 2 + 1; 16];
        let second = [inc * 2 + 2; 16];
        let (status, step, attempts) = match shape {
            0 => (ClaimStatus::Attempting, 1, vec![(first, Outcome::Open)]),
            1 => (ClaimStatus::Free, 2, vec![(first, Outcome::Failed)]),
            2 => (ClaimStatus::Settled, 2, vec![(first, Outcome::Done)]),
            3 => (
                ClaimStatus::Attempting,
                3,
                vec![(first, Outcome::Failed), (second, Outcome::Open)],
            ),
            _ => (
                ClaimStatus::Settled,
                4,
                vec![(first, Outcome::Failed), (second, Outcome::Done)],
            ),
        };
        let mut v = view(pin, status, Outcome::Done);
        v.step = step;
        v.tombstone = v.status == ClaimStatus::Settled;
        v.attempts = attempts
            .into_iter()
            .map(|(attempt_id, outcome)| AttemptView {
                attempt_id,
                outcome,
                ..v.attempts[0].clone()
            })
            .collect();
        v
    }

    #[derive(Clone, Copy, Debug)]
    enum Event {
        Read(usize),
        Entry(usize),
        Missing,
        Own(ObligationDeadline),
        Loss,
        Advance(u64),
        Prune,
    }

    /// A claim as last shown, its generation, when its incarnation was first shown, and the
    /// latest entry and unresolved times seen of it.
    type ShownClaim = (ClaimView, u64, u64, Option<u64>, Option<u64>);

    /// What must be true of a claim, kept apart from how the app keeps it.
    #[derive(Clone, Debug)]
    struct Model {
        own: ObligationDeadline,
        recovery_from: Option<u64>,
        generation: u64,
        /// The claim as last shown, its generation, when its incarnation was first shown,
        /// and the latest entry and unresolved times seen of it.
        shown: Option<ShownClaim>,
        /// Each SETTLED view seen: its generation, evidence time and entry time.
        settled: Vec<(ClaimView, u64, u64, Option<u64>)>,
        /// Each claim deleted while an attempt in it was unresolved, with its evidence time.
        unseen: Vec<(ClaimView, u64)>,
    }

    /// From when the service may delete `view`, honestly, given the newest entry and the
    /// latest unresolved sighting the app saw of it; `None` when nothing shows it.
    fn earliest_deletion(
        view: &ClaimView,
        entry: Option<u64>,
        unresolved: Option<u64>,
    ) -> Option<u64> {
        match pin_of(view)? {
            Some(pinned) => Some(pinned + RECONCILIATION_MS),
            None if finished_or_failed(view) => entry.map(|t| t + MAX_CLAIM_AGE_MS),
            None => entry.max(unresolved).map(|t| t + MAX_CLAIM_AGE_MS),
        }
    }

    impl Model {
        fn counts(&self, generation: u64) -> bool {
            !before_loss(generation, self.recovery_from)
        }

        /// Whether the service showing nothing now is a rollback.
        fn early_missing(&self, now: u64) -> bool {
            let shown = self.shown.iter().any(|(v, g, _, e, u)| {
                self.counts(*g) && earliest_deletion(v, *e, *u).is_some_and(|d| now < d)
            });
            shown || self.early_settled(now)
        }

        fn early_settled(&self, now: u64) -> bool {
            self.settled.iter().any(|(v, g, _, e)| {
                self.counts(*g) && earliest_deletion(v, *e, None).is_some_and(|d| now < d)
            })
        }

        fn lose_shown(&mut self) {
            if let Some((v, _, first, _, _)) = self.shown.take()
                && !finished_or_failed(&v)
            {
                self.unseen.push((v, first));
            }
        }

        /// The time a SETTLED sighting's bound counts from: the newest entry seen of its
        /// claim on the same side of a declared loss, else when it was seen.
        fn settled_base(&self, view: &ClaimView, generation: u64, time: u64) -> u64 {
            let side = before_loss(generation, self.recovery_from);
            self.settled
                .iter()
                .filter(|(v, g, ..)| {
                    before_loss(*g, self.recovery_from) == side && same_claim(v, view)
                })
                .filter_map(|(.., entry)| *entry)
                .max()
                .unwrap_or(time)
        }

        /// What is past its bound at `now` need be kept no longer: a finished claim may be
        /// gone, and evidence and doubt end there, whatever deadline is set later.
        fn prune(&mut self, now: u64) {
            let own = self.own;
            let past = |v: &ClaimView, time: Option<u64>| {
                keep_until(v, own, time).is_some_and(|b| b < now)
            };
            if let Some((v, _, first, e, _)) = &self.shown
                && finished_or_failed(v)
                && past(v, e.or(Some(*first)))
            {
                self.shown = None;
            }
            let bases: Vec<u64> = self
                .settled
                .iter()
                .map(|(v, g, time, _)| self.settled_base(v, *g, *time))
                .collect();
            let mut bases = bases.into_iter();
            self.settled
                .retain(|(v, ..)| !bases.next().is_some_and(|base| past(v, Some(base))));
            self.unseen.retain(|(v, time)| !past(v, Some(*time)));
        }

        /// `view` shown now: the claim as the service shows it.
        fn show(&mut self, view: &ClaimView, now: u64, entry: bool) {
            let mut held = None;
            let (mut first, mut last, mut unresolved) = (now, None, None);
            match &self.shown {
                Some((h, g, f, e, u)) if same_claim(h, view) => {
                    held = Some((h.clone(), *g));
                    (first, last, unresolved) = (*f, *e, *u);
                }
                _ => self.lose_shown(),
            }
            // What a view shows of its claim counts even from a view behind the one held:
            // its entry, and that an attempt in it was unresolved then.
            if entry {
                last = Some(now);
            }
            if !finished_or_failed(view) {
                unresolved = Some(now);
            }
            let behind = held.as_ref().is_some_and(|(h, _)| {
                h.step > view.step
                    || (h.status == ClaimStatus::Settled && view.status != ClaimStatus::Settled)
            });
            let across = held
                .as_ref()
                .is_some_and(|(_, g)| !self.counts(*g) && self.counts(self.generation));
            let (shown, generation) = match held {
                Some((h, g)) if behind => (h, g),
                _ => (view.clone(), self.generation),
            };
            self.shown = Some((shown, generation, first, last, unresolved));
            if view.status == ClaimStatus::Settled {
                // Entries seen before a declared loss aren't the new service's.
                let at = if behind && across {
                    entry.then_some(now)
                } else {
                    last
                };
                self.settled
                    .push((view.clone(), self.generation, first, at));
            }
        }
    }

    /// Check the kept state against the model at `now`.
    fn check(kept: &KeptClaim, model: &Model, now: u64, trail: &[Event]) {
        let own = model.own;
        for (view, generation, time, _) in &model.settled {
            let base = model.settled_base(view, *generation, *time);
            let bound = keep_until(view, own, Some(base));
            if bound.is_some_and(|b| b < now) {
                continue;
            }
            let held = kept.settled.iter().any(|slot| {
                slot.kept_until(own)
                    .is_none_or(|until| bound.is_some_and(|b| until >= b))
            });
            assert!(
                held && kept.settled_evidence(None, Some(now)).is_some(),
                "SETTLED evidence lost or shortened after {trail:?}"
            );
        }
        for (view, time) in &model.unseen {
            if keep_until(view, own, Some(*time)).is_none_or(|b| b >= now) {
                assert!(
                    kept.outcome_not_seen(Some(now)),
                    "doubt lost after {trail:?}"
                );
            }
        }
        let expected = model
            .shown
            .as_ref()
            .map(|(v, ..)| (incarnation(v), v.step, v.status));
        let held = kept.view().map(|v| (incarnation(&v), v.step, v.status));
        assert_eq!(held, expected, "current claim after {trail:?}");
    }

    fn explore(
        kept: &KeptClaim,
        model: &Model,
        now: u64,
        events: &[Event],
        views: &[ClaimView],
        trail: &mut Vec<Event>,
        depth: usize,
    ) {
        if trail.len() == depth {
            return;
        }
        let proof = SignedDoc {
            body: String::new(),
            sig: String::new(),
        };
        for event in events {
            let (mut kept, mut model, mut now) = (kept.clone(), model.clone(), now);
            trail.push(*event);
            let rf = model.recovery_from;
            let alarm = match *event {
                Event::Read(i) => {
                    let v = &views[i];
                    let early = v.status != ClaimStatus::Settled && model.early_settled(now);
                    let raised = kept.rolled_back(v, Some(now), rf);
                    assert_eq!(raised, early, "rollback judged wrong after {trail:?}");
                    if !raised {
                        let read = Shown::Read {
                            observed: now,
                            verified: Some(now),
                            entries: &[],
                        };
                        kept.take(v, model.generation, read, rf);
                        model.show(v, now, false);
                    }
                    raised
                }
                Event::Entry(i) => {
                    let entry = Shown::Entry {
                        at: now,
                        proof: &proof,
                    };
                    kept.take(&views[i], model.generation, entry, rf);
                    model.show(&views[i], now, true);
                    false
                }
                Event::Missing => {
                    let early = model.early_missing(now);
                    let raised = kept.missing(Some(now), rf).is_err();
                    assert_eq!(raised, early, "404 judged wrong after {trail:?}");
                    if !raised {
                        model.lose_shown();
                    }
                    raised
                }
                Event::Own(own) => {
                    kept.own_deadline = own;
                    model.own = own;
                    false
                }
                Event::Loss => {
                    model.recovery_from = Some(model.generation);
                    model.generation += 1;
                    false
                }
                Event::Advance(by) => {
                    now += by;
                    false
                }
                Event::Prune => {
                    model.prune(now);
                    if kept.prune(now) {
                        kept = KeptClaim::empty();
                        model.own = ObligationDeadline::NotKnown;
                    }
                    false
                }
            };
            if !alarm {
                check(&kept, &model, now, trail);
                explore(&kept, &model, now, events, views, trail, depth);
            }
            trail.pop();
        }
    }

    /// Every sequence of up to four events over two incarnations, five shapes, two pins,
    /// two deadlines of the app's own, a declared provider loss, two lengths of time and a
    /// prune,
    /// checked against what must hold: SETTLED evidence, once seen, refuses a fresh attempt
    /// until its bound and is never lost or shortened before it; a claim deleted while an
    /// attempt in it was unresolved stays doubtful until its bound; a `404` or a view not
    /// SETTLED is a rollback exactly when a view seen shows the claim can't have gone yet;
    /// and the claim held is the one the service shows.
    #[test]
    fn test_claims_kept_state_holds_its_rules_over_every_short_sequence() {
        let mut views = Vec::new();
        for inc in 0..2 {
            for shape in 0..5 {
                for pin in [Some(PIN), None] {
                    views.push(shaped(inc, shape, pin));
                }
            }
        }
        let mut events: Vec<Event> = (0..views.len()).map(Event::Read).collect();
        events.extend(
            (0..views.len())
                .filter(|i| views[*i].status == ClaimStatus::Settled)
                .map(Event::Entry),
        );
        events.extend([
            Event::Missing,
            Event::Own(ObligationDeadline::At(100 * DAY)),
            Event::Own(ObligationDeadline::NoDeadline),
            Event::Loss,
            Event::Advance(32 * DAY),
            Event::Advance(401 * DAY),
            Event::Prune,
        ]);
        let model = Model {
            own: ObligationDeadline::NotKnown,
            recovery_from: None,
            generation: 1,
            shown: None,
            settled: Vec::new(),
            unseen: Vec::new(),
        };
        explore(
            &KeptClaim::empty(),
            &model,
            0,
            &events,
            &views,
            &mut Vec::new(),
            4,
        );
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
    fn test_claims_open_attempt_is_neither_finished_nor_deletable() {
        let open = view(Some(DAY), ClaimStatus::Attempting, Outcome::Open);
        assert!(!finished_or_failed(&open));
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
}
