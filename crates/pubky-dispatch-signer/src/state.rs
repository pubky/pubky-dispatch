//! The signer's records in the host's store, and the flow in progress.
//!
//! Everything lives in one namespace, `signer/<identity>`, under two keys: the records
//! (`SignerState`) and the flow in progress (`Flow`), always committed together. A flow
//! holds every artifact it signed before sending it, so a crash resends the same bytes and
//! nothing is signed twice (Dispatch wire 2.1). Nothing in the Dispatch spec fixes this layout;
//! it is the crate's own, versioned by [`SCHEMA_VERSION`].
//!
//! The records hold no secret of the identity: its key stays in the host's vault. A take-over's
//! flow holds the hand-over as the Dispatch served it, sealed to the install's one-time
//! key, until the secret it carries is in the vault (Dispatch wire 3.12). A saved approval holds the
//! app's sign-in link, whose secret protects only that sign-in, until its grant is attempted
//! (Dispatch wire 3.10.1).

use pubky_dispatch_client::client::Batch;
use pubky_dispatch_client::store::{OwnedStoreHandle, WriteBatch};
use pubky_dispatch_core::enc::zbase32_encode;
use pubky_dispatch_core::ops::SignedOp;
use pubky_dispatch_core::records::{
    AccountAssociation, AccountObservation, AppCert, AppClient, CarriedAccountObservation,
    DEFAULT_CERT_LIFETIME_MS, Enrollment, EnrollmentAnswer, EnrollmentIntent, IdentityDoc,
    IdentityPolicy, Limits, RemovedApp, RenewedCert, SignerBackup, SignerHandover, StoredPart,
};
use pubky_dispatch_core::scopes;
use pubky_dispatch_core::sig::SignedDoc;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::alert::{Alert, AlertOccurrence};
use crate::error::{RecordsFault, Result, SignerError, SignerRecord};
use crate::key::BackupView;
use crate::signer::{ApprovalConsent, gate};

/// The version of the records' layout.
pub const SCHEMA_VERSION: u32 = 1;

/// The prefix of the signer's namespace, which the identity's Pubky ID in z-base-32 follows.
pub const SIGNER_NAMESPACE_PREFIX: &str = "signer/";

const STATE_KEY: &[u8] = b"state";
const FLOW_KEY: &[u8] = b"flow";
/// The highest version signed by records that are gone, or that only wait to be deleted
/// ([`keep_spent`]). It only ever rises, and no row means that none was signed.
const SPENT_KEY: &[u8] = b"spent";

/// The signer's namespace for an identity: `signer/<identity>`.
pub fn signer_namespace(identity: &[u8; 32]) -> String {
    format!("{SIGNER_NAMESPACE_PREFIX}{}", zbase32_encode(identity))
}

/// What the user asked of an app's renewal that didn't happen (Dispatch spec 3.2): the scopes
/// and Dispatch permissions to remove and an earlier expiry, which make it a reduction, and
/// the scopes to add and a later expiry. A second one the user asks for the same app adds to
/// it, its parts standing where the two contradict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AskedRenewal {
    /// The app.
    pub(crate) app_id: [u8; 16],
    /// The scopes the user asked to remove.
    pub(crate) remove: Vec<String>,
    /// The Dispatch permissions the user's renewal would have removed, by name.
    pub(crate) remove_permissions: Vec<String>,
    /// The earliest expiry the user asked for, when earlier than the certificate's.
    pub(crate) expires_by: Option<u64>,
    /// The scopes the user asked to add.
    pub(crate) add: Vec<String>,
    /// The Dispatch permissions the user's renewal would have added, by name.
    pub(crate) add_permissions: Vec<String>,
    /// The latest expiry the user asked for, when later than the certificate's.
    pub(crate) expires_from: Option<u64>,
}

impl AskedRenewal {
    /// What renewing `old` into `new` asks of the app `app_id`.
    pub(crate) fn between(app_id: [u8; 16], old: &AppCert, new: &AppCert) -> Self {
        let missing = |held: &AppCert, from: &AppCert| -> Vec<String> {
            from.scopes()
                .iter()
                .filter(|scope| !scopes::holds(held.scopes(), scope))
                .cloned()
                .collect()
        };
        // By the names as signed, one this version doesn't know included, as
        // [`Self::met_by`] and a reduction compare them (Dispatch wire 3.8 "Reductions").
        let missing_permissions = |held: &AppCert, from: &AppCert| -> Vec<String> {
            let held = &held.body().permissions;
            from.body()
                .permissions
                .iter()
                .filter(|name| !held.contains(name))
                .cloned()
                .collect()
        };
        Self {
            app_id,
            remove: missing(new, old),
            remove_permissions: missing_permissions(new, old),
            expires_by: (new.expires_at() < old.expires_at()).then(|| new.expires_at()),
            add: missing(old, new),
            add_permissions: missing_permissions(old, new),
            expires_from: (new.expires_at() > old.expires_at()).then(|| new.expires_at()),
        }
    }

    /// Add what `later`, the user's newer request, asks. Where the two contradict, the newer
    /// stands: a scope or permission it asks to add leaves those to remove, and one it asks
    /// to remove those to add; a later expiry it asks ends the earlier one asked, and an
    /// earlier one the later. Parts that don't contradict add up: every scope and permission
    /// either asks to remove or to add, the earlier of two earlier expiries and the later of
    /// two later ones.
    pub(crate) fn merge(&mut self, later: &AskedRenewal) {
        merge_pair(&mut self.remove, &mut self.add, &later.remove, &later.add);
        merge_pair(
            &mut self.remove_permissions,
            &mut self.add_permissions,
            &later.remove_permissions,
            &later.add_permissions,
        );
        if later.expires_from.is_some() {
            self.expires_by = None;
        }
        if later.expires_by.is_some() {
            self.expires_from = None;
        }
        self.expires_by = match (self.expires_by, later.expires_by) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        self.expires_from = match (self.expires_from, later.expires_from) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
    }

    /// Whether the user asked to reduce the app: to remove a scope or a Dispatch permission, or
    /// to expire it earlier (Dispatch wire 3.8 "Reductions").
    pub(crate) fn reduction(&self) -> bool {
        !self.remove.is_empty() || !self.remove_permissions.is_empty() || self.expires_by.is_some()
    }

    /// Whether `cert` holds what the user asked: for a reduction, none of the scopes to
    /// remove, by the scope hierarchy, none of the Dispatch permissions to remove, and an expiry
    /// no later than asked; otherwise every scope and Dispatch permission to add and an expiry
    /// no earlier than asked, when something was asked.
    pub(crate) fn met_by(&self, cert: &AppCert) -> bool {
        if self.reduction() {
            self.remove
                .iter()
                .all(|scope| !scopes::holds(cert.scopes(), scope))
                && self
                    .remove_permissions
                    .iter()
                    .all(|name| !cert.body().permissions.contains(name))
                && self.expires_by.is_none_or(|by| cert.expires_at() <= by)
        } else {
            (!self.add.is_empty()
                || !self.add_permissions.is_empty()
                || self.expires_from.is_some())
                && self
                    .add
                    .iter()
                    .all(|scope| scopes::holds(cert.scopes(), scope))
                && self
                    .add_permissions
                    .iter()
                    .all(|name| cert.body().permissions.contains(name))
                && self
                    .expires_from
                    .is_none_or(|from| cert.expires_at() >= from)
        }
    }
}

/// Merge one pair of opposing change lists (`remove` vs `add`): items in the newer opposing
/// list cancel older ones, and remaining items from the newer lists are appended without
/// duplicates in their original order.
fn merge_pair(
    remove: &mut Vec<String>,
    add: &mut Vec<String>,
    later_remove: &[String],
    later_add: &[String],
) {
    remove.retain(|item| !later_add.contains(item));
    add.retain(|item| !later_remove.contains(item));
    for item in later_remove {
        if !remove.contains(item) {
            remove.push(item.clone());
        }
    }
    for item in later_add {
        if !add.contains(item) {
            add.push(item.clone());
        }
    }
}

/// The Dispatch the identity is enrolled at (Dispatch wire 3.7).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Service {
    /// The Dispatch origin, exactly as `identity.json` names it.
    pub(crate) origin: String,
    /// The account's service key, from the enrollment answer.
    pub(crate) service_key: [u8; 32],
    /// The limits the enrollment answer announced, which the Dispatch gives only then.
    pub(crate) limits: Limits,
    /// The account's original creation, retained from enrollment or the authenticated
    /// backup/hand-over with its document (Dispatch account-binding Sections 1 and 4).
    pub(crate) created: u64,
}

impl Service {
    fn check(&self) -> Result<()> {
        if !pubky_dispatch_core::records::is_origin(&self.origin)
            || self.created > pubky_dispatch_core::time::MAX_TIME_MS
        {
            return Err(RecordsFault::Invariant("invalid original account target").into());
        }
        Ok(())
    }

    /// Check the retained target against the identity-signed document it accompanies.
    pub(crate) fn check_document(&self, doc: &IdentityDoc) -> Result<()> {
        self.check()?;
        if self.origin != doc.inbox().url || self.service_key != doc.inbox().service_key {
            return Err(RecordsFault::Invariant("the document names another account").into());
        }
        Ok(())
    }
}

/// The `identity.json` an account that answers the notice holds, as a signed `409` to an
/// erasure showed it in `current.identity`, judged as every copy (Dispatch wire 7.4.16, spec
/// 4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ShownCopy {
    /// Its document hash; `None` where the account holds none.
    pub(crate) hash: Option<[u8; 32]>,
}

/// The newest `identity.json` a service accepted from this signer, or that it adopted: its
/// high-water mark (Dispatch spec 4.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Newest {
    /// The document, as signed.
    pub(crate) doc: SignedDoc,
    /// Its original account, retained with this exact document. A copy learned only from
    /// another install may establish who signs without establishing an account binding.
    pub(crate) account: Option<Service>,
    /// The document hash of the version it builds on; `None` for a first version and an
    /// adopted copy.
    pub(crate) prev: Option<[u8; 32]>,
    /// Whether it is published on the Homeserver.
    pub(crate) published: bool,
    /// The original service time from the delivery's verified transition proof when available
    /// (Dispatch wire 3.8). A later verified read supplies only a cutoff for an owed reduction.
    pub(crate) delivered_at: Option<u64>,
}

/// The removals a signer backup holds (Dispatch wire 3.13).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct BackedUp {
    /// The App IDs it revokes, those its version removes included.
    revoked: Vec<[u8; 16]>,
    /// The earliest time it shows to distrust an app from, for each app it shows one for: its
    /// version's `removed` entry's, or an earlier one waiting for the next version.
    distrusted: Vec<RemovedApp>,
}

impl BackedUp {
    /// The removals `view`, an opened backup, holds.
    pub(crate) fn of(view: &BackupView) -> Self {
        let removed = &view.identity_doc.body().removed;
        let mut revoked = view.revoked_apps.clone();
        revoked.extend(removed.iter().map(|removed| removed.app_id));
        revoked.sort_unstable();
        revoked.dedup();
        let mut distrusted: Vec<RemovedApp> = Vec::new();
        for time in removed.iter().chain(&view.pending_distrust) {
            match distrusted.iter_mut().find(|d| d.app_id == time.app_id) {
                Some(held) => held.distrust_from = held.distrust_from.min(time.distrust_from),
                None => distrusted.push(*time),
            }
        }
        Self {
            revoked,
            distrusted,
        }
    }

    /// Whether it holds every removal the records `state` hold beside those `doc` shows: each
    /// App ID revoked for good, and each earlier time to distrust one from
    /// ([`SignerState::picked_distrust`]).
    pub(crate) fn holds_removals_of(&self, state: &SignerState, doc: &IdentityDoc) -> bool {
        state.revoked().all(|app| self.revokes(app, doc))
            && state
                .picked_distrust(doc)
                .iter()
                .all(|picked| self.distrusts_from(picked))
    }

    /// Whether it holds every removal `copy`, another version, shows beside those `doc` does:
    /// `doc` written over `copy` then hides none.
    pub(crate) fn holds_removals_in(&self, copy: &IdentityDoc, doc: &IdentityDoc) -> bool {
        copy.body().removed.iter().all(|removed| {
            self.revokes(&removed.app_id, doc)
                && (!doc.trusts_past(removed) || self.distrusts_from(removed))
        })
    }

    /// Whether it or `doc` shows `app` removed for good.
    fn revokes(&self, app: &[u8; 16], doc: &IdentityDoc) -> bool {
        self.revoked.binary_search(app).is_ok() || doc.lists_removed(app)
    }

    /// Whether it shows the time `picked` or an earlier one for its app.
    fn distrusts_from(&self, picked: &RemovedApp) -> bool {
        self.distrusted
            .iter()
            .any(|held| held.app_id == picked.app_id && held.distrust_from <= picked.distrust_from)
    }
}

/// What a provider loss declared with the key alone keeps of the survey the user confirmed, until
/// this install's own backup is written (Dispatch spec 12.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KeyLoss {
    /// The hash of the bytes of the signer backup it read, for one that opened: the one other
    /// backup this install's own is written over, whatever account or install it names.
    pub(crate) backup: Option<[u8; 32]>,
    /// The ends the copies it read show for earlier certificates.
    pub(crate) ends: Vec<RenewedCert>,
}

mod alert_ledger {
    use crate::alert::Alert;

    /// Held alerts paired with their occurrence numbers and monotonic counter,
    /// encapsulated so callers cannot mutate the vectors or counter independently.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(crate) struct AlertLedger {
        alerts: Vec<Alert>,
        numbers: Vec<u64>,
        next: u64,
    }

    impl AlertLedger {
        pub(super) fn from_wire(alerts: Vec<Alert>, numbers: Vec<u64>, next: u64) -> Self {
            Self {
                alerts,
                numbers,
                next,
            }
        }

        pub(super) fn wire_parts(&self) -> (&[Alert], &[u64], u64) {
            (&self.alerts, &self.numbers, self.next)
        }

        pub(super) fn as_slice(&self) -> &[Alert] {
            &self.alerts
        }

        pub(super) fn numbered(&self) -> impl Iterator<Item = (&Alert, u64)> {
            self.alerts.iter().zip(self.numbers.iter().copied())
        }

        pub(super) fn remove_at(&mut self, index: usize) {
            self.alerts.remove(index);
            if index < self.numbers.len() {
                self.numbers.remove(index);
            }
        }

        pub(super) fn retain(&mut self, keep: impl FnMut(&Alert) -> bool) {
            self.alerts.retain(keep);
        }

        pub(super) fn retain_mut(&mut self, keep: impl FnMut(&mut Alert) -> bool) {
            self.alerts.retain_mut(keep);
        }

        pub(super) fn push_unique(&mut self, alert: Alert) {
            if !self.alerts.contains(&alert) {
                self.alerts.push(alert);
            }
        }

        pub(super) fn push_raw(&mut self, alert: Alert) {
            self.alerts.push(alert);
        }

        pub(super) fn update(
            &mut self,
            fresh: Alert,
            matches: impl Fn(&Alert) -> bool,
            raise_if_missing: impl FnOnce() -> bool,
        ) {
            if let Some(held) = self.alerts.iter_mut().find(|alert| matches(alert)) {
                *held = fresh;
            } else if raise_if_missing() {
                self.push_unique(fresh);
            }
        }

        pub(super) fn replace_alerts(&mut self, alerts: Vec<Alert>) {
            self.alerts = alerts;
        }

        pub(super) fn take_alerts(&mut self) -> Vec<Alert> {
            std::mem::take(&mut self.alerts)
        }

        pub(super) fn number_against(&mut self, before: &Self) {
            self.number_from(&before.alerts, &before.numbers, before.next);
        }

        pub(super) fn number_from(&mut self, alerts: &[Alert], numbers: &[u64], next: u64) {
            let mut next = self.next.max(next);
            let mut held: Vec<(&Alert, u64)> = alerts.iter().zip(numbers.iter().copied()).collect();
            let assigned = self
                .alerts
                .iter()
                .map(
                    |alert| match held.iter().position(|(was, _)| *was == alert) {
                        Some(at) => held.swap_remove(at).1,
                        None => {
                            let number = next;
                            next = next.saturating_add(1);
                            number
                        }
                    },
                )
                .collect();
            self.numbers = assigned;
            self.next = next;
        }

        pub(super) fn end_signing_alarms(&mut self) {
            let before = std::mem::take(&mut self.alerts);
            let numbers = std::mem::take(&mut self.numbers);
            self.alerts = before
                .iter()
                .filter(|alert| !alert.is_signing_alarm())
                .cloned()
                .collect();
            self.number_from(&before, &numbers, self.next);
        }

        pub(super) fn is_numbered(&self) -> bool {
            self.numbers.len() == self.alerts.len()
                && self
                    .numbers
                    .iter()
                    .enumerate()
                    .all(|(at, number)| *number < self.next && !self.numbers[..at].contains(number))
        }

        #[cfg(test)]
        pub(super) fn numbers(&self) -> &[u64] {
            &self.numbers
        }

        #[cfg(test)]
        pub(super) fn next_number(&self) -> u64 {
            self.next
        }

        #[cfg(test)]
        pub(super) fn set_for_test(&mut self, alerts: Vec<Alert>, numbers: Vec<u64>, next: u64) {
            self.alerts = alerts;
            self.numbers = numbers;
            self.next = next;
        }
    }
}

use alert_ledger::AlertLedger;

/// Provider-loss recovery state carried across retries and declarations (Dispatch spec 12.6).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RecoveryState {
    /// A provider loss is declared and its version not delivered yet (Dispatch spec 12.6 step
    /// 1): its own steps pass the recovery's gate ([`crate::signer::gate::recovery_key`])
    /// while an alarm about the lost service is held, and every other signing step is
    /// refused ([`crate::error::Refusal::Recovering`]).
    pub(crate) recovering: bool,
    /// The document a declared recovery builds on (Dispatch spec 12.6 step 1): the newest this
    /// install signed when it was first declared, a version in flight to the lost service
    /// included, since that service may have taken it and apps seen it. Kept while the
    /// recovery is declared again elsewhere, and dropped once its version is delivered.
    pub(crate) base: Option<SignedDoc>,
    /// The generation a declared recovery declares lost (Dispatch spec 12.6 step 1): its
    /// version is the next one, with `recovery_from` this. Kept while the recovery is
    /// declared again, since its base may be a recovery's own version not delivered yet, as
    /// one restored from a backup written mid-recovery.
    pub(crate) lost_generation: Option<u64>,
    /// The Homeserver's `identity.json` was missing or didn't verify when the recovery was
    /// declared, and the records explained it, or the user confirmed them anyway (Dispatch spec
    /// 12.6 step 1): a backup missing or unreadable is then written over without that copy.
    pub(crate) homeserver_copy_waived: bool,
    /// A provider loss declared with the key alone, from its declaration until this install's
    /// backup is written.
    pub(crate) key_loss: Option<KeyLoss>,
    /// The service the recovery in progress last went to, for its status (Dispatch spec 12.6
    /// step 1).
    pub(crate) origin: Option<String>,
    /// Each service an earlier declaration of the recovery in progress enrolled at, with
    /// the key its enrollment answered: declared again there, the signer reads under that
    /// key whether the earlier version was taken, since a service that took it may have
    /// changed its key since (Dispatch wire 3.7, 7.4.2, spec 12.5).
    pub(crate) services: Vec<Service>,
    /// A recovery declared in place, at the service that served the lost generation, after
    /// that service changed its key (Dispatch spec 12.5): that service, under the key it served
    /// the lost generation with. None where it kept its one key, which the version names
    /// (Dispatch wire 3.7).
    pub(crate) serving: Option<Service>,
    /// The staged admission a recovery started is the signer's to end (Dispatch spec 12.6 step
    /// 2): none of the listed apps holds `lists.manage`, a version delivered since gave one the
    /// permission, or the user asked. `POST /recovery/admission` is owed, sent again at every
    /// run, after publication, until `GET /apps` shows the wait ended or no wait, the next
    /// recovery starts another, or another install signs.
    pub(crate) admission_owed: bool,
}

/// Hand-over and take-over state (Dispatch wire 3.12, 3.13).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HandoverState {
    /// The hand-over this install is making, until it takes effect or is aborted (Dispatch wire
    /// 3.12): it signs nothing for the identity but the abort meanwhile.
    pub(crate) handing_over: Option<HandingOver>,
    /// This install is taking the identity over from a hand-over, until its first delivery
    /// has won and the received secret is in the vault (Dispatch wire 3.12). With `managed_by`
    /// it ended without winning ([`SignerState::ended_take_over`]).
    pub(crate) taking_over: bool,
    /// A take-over's or abort's version won, and its publication waits for its backup (Dispatch
    /// wire 3.12, 3.13): the old signer's deletion and split-brain check rely on that order.
    /// So does the publication of a recovery's version of this install's own that settled a
    /// restore (`Signer::own_recovery_in_force`).
    pub(crate) publish_after_backup: bool,
    /// The newest version is a hand-over take-over or abort (Dispatch spec 12.8; Dispatch wire
    /// 3.12, 3.13): another install's verified backup on the same `prev` at any version proves
    /// a conflicting outcome rather than a losing delivery, and its backup must be written and
    /// read back before publication or any further signing.
    pub(crate) outcome: bool,
    /// The document, by its hash, of the other install's signer backup that proved a conflict
    /// with that take-over or abort (Dispatch wire 3.13).
    pub(crate) conflict: Option<[u8; 32]>,
    /// The hand-over took effect, naming this install as the signer: committed before the key
    /// is deleted, so records a crash leaves behind are deleted on the next open and count as
    /// none for a new set-up (Dispatch spec 12.8).
    pub(crate) handed_over_to: Option<[u8; 16]>,
}

/// Revocation, tombstone, removal cutoff, and Homeserver cleanup state (Dispatch spec 12.2, 12.8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RevocationState {
    /// The App IDs revoked or seen departing, kept for good (Dispatch spec 12.2), but those
    /// held apart in `withheld_removals`: [`SignerState::revoked`] gives them all.
    pub(crate) tombstones: Vec<[u8; 16]>,
    /// The revocations asked for whose removal isn't delivered yet, with the earlier
    /// `distrust_from` the user picked, if any (Dispatch spec 12.2).
    pub(crate) revoking: Vec<Revoking>,
    /// The removed apps whose Homeserver record is still to be deleted (Dispatch spec 12.2
    /// step 4).
    pub(crate) cleanup: Vec<[u8; 16]>,
    /// The apps of `cleanup` whose [`Alert::GrantRevocationOwed`] was raised: once for each
    /// owed deletion, so the user can clear it while a deletion keeps failing.
    pub(crate) grant_reminded: Vec<[u8; 16]>,
    /// The removed apps a restore found whose record may still be on the Homeserver: the
    /// routine run checks them, a few at a time, and owes the deletion of those it finds.
    pub(crate) deletion_checks: Vec<[u8; 16]>,
    /// For apps the newest version removes, earlier times to distrust them from than its
    /// `removed` entries, picked and found by a recovery with the key alone, a provider loss
    /// declared with the key, or a restore: every version built from then on takes them
    /// (Dispatch spec 12.2, 12.8).
    pub(crate) earlier_distrust: Vec<pubky_dispatch_core::records::RemovedApp>,
    /// The removed App IDs, in order, that a backup read during the recovery in progress
    /// showed and the recovery's base doesn't list, which its enrollment, refusing a fixed
    /// set, can't refuse (Dispatch spec 12.6 step 1, 12.8): kept here, never also in
    /// `tombstones`, until a declaration whose enrollment refuses them all moves them there.
    pub(crate) withheld_removals: Vec<[u8; 16]>,
}

/// The signer's records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SignerState {
    /// The layout version.
    pub(crate) v: u32,
    /// The identity.
    pub(crate) identity: [u8; 32],
    /// This install's signer ID, picked at random when it first signs, and anew at a restore
    /// of a version it didn't sign itself (Dispatch spec 4.3, 12.8).
    pub(crate) install: [u8; 16],
    /// The Dispatch, once the enrollment is answered.
    pub(crate) service: Option<Service>,
    /// The newest version accepted or adopted.
    pub(crate) newest: Option<Newest>,
    /// The highest version this install committed a signed `identity.json` at, sent or not.
    /// Every new version is signed above it, so no version is signed twice with two bodies
    /// (Dispatch spec 4.3, 13.2).
    pub(crate) signed_through: u64,
    /// The hash of the version the last flow that held one delivers or delivered, set by every
    /// write of the records ([`save`]). It outlives a version refused for good, whose number
    /// alone doesn't tell it from another copy's (Dispatch spec 12.8).
    pub(crate) signed_last: Option<[u8; 32]>,
    /// The certificates the newest document references, as signed.
    pub(crate) certs: Vec<SignedDoc>,
    /// The key bundle parts stored for each listed app (Dispatch wire 3.5).
    pub(crate) bundle_parts: Vec<StoredPart>,
    /// The client ID of the newest auth request each listed app was approved with; an app
    /// without an entry is one whose client ID isn't known here (Dispatch wire 3.12 `clients`).
    pub(crate) clients: Vec<AppClient>,
    /// Another install that the newest document or the backup names as the signer. Beside
    /// `handover.taking_over`, the one that signs after a take-over ended without winning
    /// ([`SignerState::ended_take_over`]).
    pub(crate) managed_by: Option<[u8; 16]>,
    /// The version of a newer `identity.json` this install signed itself that the Dispatch or
    /// the Homeserver holds: the records are behind, and nothing is signed until a restore
    /// from the signer backup replaces them ([`crate::Signer::restore`]).
    pub(crate) records_behind: Option<u64>,
    /// The document hash of another body at the mark's version that the Homeserver
    /// published, which raised [`Alert::Equivocation`].
    pub(crate) homeserver_other: Option<[u8; 32]>,
    /// That copy, once the user has seen its alert: publication writes the Dispatch's copy over
    /// it (Dispatch wire 3.3 "Deliver, then publish").
    pub(crate) republish_over: Option<[u8; 32]>,
    /// A restore's backup write is owed: it raced another signer, so it is written once its
    /// delivery has won (Dispatch wire 3.13).
    pub(crate) backup_owed: bool,
    /// The removals the signer backup on the Homeserver is known to hold: those of the one
    /// this install last wrote, or was restored from; none before that. Whether that backup
    /// lacks a removal the records hold is read off the two
    /// ([`SignerState::backup_behind`]), never noted by the step that took the removal.
    pub(crate) backed_up: BackedUp,
    /// The full-bundle requests whose answer the Dispatch refused, not tried again until the
    /// app asks anew.
    pub(crate) refused_requests: Vec<RefusedRequest>,
    /// The service time at which the Dispatch took the first version this signer delivered
    /// that lists each app: no app left or was revoked before it (Dispatch spec 12.3).
    pub(crate) listed_at: Vec<([u8; 16], u64)>,
    /// Held alerts, occurrence numbers, and monotonic counter ([`SignerState::number_alerts`]).
    alerts: AlertLedger,
    /// The certificate lifetime new certificates get, in milliseconds (Dispatch spec 3.2).
    pub(crate) cert_lifetime_ms: u64,
    /// The automatic renewals in a row no record of their app has taken up, each by the app
    /// and the hash of the certificate it issued: at two for an app, the signer stops renewing
    /// it by itself (Dispatch spec 3.1). A renewal the user asks for, or a record carrying the
    /// newest certificate, takes the app out, as the app's removal does. Added in the commit
    /// of the renewing version, so a renewal counts once however its delivery goes, and
    /// dropped with its certificate when that version is never delivered
    /// ([`SignerState::prune_unreferenced`]). This install's own: a new install starts with
    /// none.
    pub(crate) untaken_renewals: Vec<([u8; 16], [u8; 32])>,
    /// The companion claims of approvals, signed once, until the host has delivered them
    /// (Dispatch wire 3.10).
    pub(crate) claims: Vec<PendingClaim>,
    /// The approvals the user confirmed by a sign-in link, one per request, each until the hour
    /// its consent stands is over (Dispatch wire 3.10.1).
    pub(crate) approvals: Vec<SavedApproval>,
    /// The Dispatch showed a rollback or an equivocation, and no delivery has succeeded since:
    /// the signer doesn't know that the Dispatch holds its high-water version, so it releases
    /// no claim.
    pub(crate) dispatch_unconfirmed: bool,
    /// The highest data epoch whose keys this signer ever sent in a bundle, by a rotation it
    /// gave up too. While it is above the newest version's `data_epoch`, some apps may hold
    /// keys of an epoch no version raised: before its next rotation the signer completes that
    /// epoch, giving every current app holding each keyed scope its keys through it and
    /// delivering a version that raises `data_epoch` to it, then rotates by one (Dispatch spec
    /// 3.2, 3.5).
    pub(crate) epoch_through: u64,
    /// The data epoch the versions after a removal go on to, one rotation each: the app removed
    /// may hold the keys of every epoch below it (Dispatch spec 12.8).
    pub(crate) rotates_to: u64,
    /// The version that was delivered again for its service time, because a closing delivery
    /// is owed and the delivery's answer was lost: its retry's answer must carry that time
    /// (Dispatch wire 7.4.2). It concerns only that version.
    pub(crate) time_asked: Option<u64>,
    /// The identity's account at its Dispatch is erased (Dispatch spec 12.7): the records stay,
    /// and nothing more is signed for that account.
    pub(crate) erased: bool,
    /// The highest generation of a version of this install's own it saw ahead of its
    /// records, with `records_behind`: a recovery with the key alone starts above it, whatever
    /// copies it finds then (Dispatch spec 12.8).
    pub(crate) generation_seen: u64,
    /// The renewals the user asked for, each as its app and the new certificate's hash, whose
    /// flow is in progress: one delivered ends that app's [`Alert::RenewalRefused`] for a
    /// renewal that reduced nothing, as the user's newest choice, and one refused is the
    /// user's, with what it asked (Dispatch spec 3.2). Emptied once the flow ends.
    pub(crate) user_renewals: Vec<([u8; 16], [u8; 32])>,
    /// What the user asked of each renewal that didn't happen, beside its
    /// [`Alert::RenewalRefused`]: whether the alert holds is judged from the certificate
    /// `identity.json` lists against it (Dispatch spec 3.2). One per app; it goes with the alert.
    pub(crate) asked_renewals: Vec<AskedRenewal>,
    /// Some version of the identity was published on the Homeserver, by this install or,
    /// for records restored or received, by the install they came from (Dispatch spec 4.3). A
    /// missing `identity.json` is explained without it only by an erasure (Dispatch spec 12.6
    /// step 1).
    pub(crate) ever_published: bool,
    /// The later step of [`crate::Signer::run_due`] the next run starts from: the one a run
    /// whose time passed didn't start, so each comes in turn whatever the device clock does
    /// (design note, section 4.5). Zero, the first, otherwise.
    pub(crate) due_from: u8,
    /// This install's records came from a version naming another install, and the version
    /// naming this install hasn't won yet (Dispatch wire 3.13).
    pub(crate) owes_own_version: bool,
    /// Provider-loss recovery state.
    pub(crate) recovery: RecoveryState,
    /// Hand-over and take-over state.
    pub(crate) handover: HandoverState,
    /// Revocation, tombstone, and cleanup state.
    pub(crate) revocation: RevocationState,
}

/// Flat v1 JSON wire representation of [`SignerState`] (exact 58-field schema order, no
/// `#[serde(flatten)]` so single-pass deserialization and error precedence stay intact).
#[derive(Deserialize)]
struct StateWire {
    v: u32,
    identity: [u8; 32],
    install: [u8; 16],
    service: Option<Service>,
    newest: Option<Newest>,
    signed_through: u64,
    signed_last: Option<[u8; 32]>,
    tombstones: Vec<[u8; 16]>,
    certs: Vec<SignedDoc>,
    bundle_parts: Vec<StoredPart>,
    clients: Vec<AppClient>,
    managed_by: Option<[u8; 16]>,
    records_behind: Option<u64>,
    homeserver_other: Option<[u8; 32]>,
    republish_over: Option<[u8; 32]>,
    revoking: Vec<Revoking>,
    cleanup: Vec<[u8; 16]>,
    grant_reminded: Vec<[u8; 16]>,
    deletion_checks: Vec<[u8; 16]>,
    backup_owed: bool,
    backed_up: BackedUp,
    handing_over: Option<HandingOver>,
    taking_over: bool,
    publish_after_backup: bool,
    handover_outcome: bool,
    handover_conflict: Option<[u8; 32]>,
    handed_over_to: Option<[u8; 16]>,
    refused_requests: Vec<RefusedRequest>,
    listed_at: Vec<([u8; 16], u64)>,
    alerts: Vec<Alert>,
    alert_numbers: Vec<u64>,
    next_alert_number: u64,
    cert_lifetime_ms: u64,
    untaken_renewals: Vec<([u8; 16], [u8; 32])>,
    claims: Vec<PendingClaim>,
    approvals: Vec<SavedApproval>,
    dispatch_unconfirmed: bool,
    epoch_through: u64,
    rotates_to: u64,
    time_asked: Option<u64>,
    erased: bool,
    recovering: bool,
    recovery_base: Option<SignedDoc>,
    lost_generation: Option<u64>,
    homeserver_copy_waived: bool,
    key_loss: Option<KeyLoss>,
    earlier_distrust: Vec<pubky_dispatch_core::records::RemovedApp>,
    generation_seen: u64,
    user_renewals: Vec<([u8; 16], [u8; 32])>,
    asked_renewals: Vec<AskedRenewal>,
    ever_published: bool,
    recovery_origin: Option<String>,
    recovery_services: Vec<Service>,
    recovery_serving: Option<Service>,
    withheld_removals: Vec<[u8; 16]>,
    due_from: u8,
    owes_own_version: bool,
    admission_owed: bool,
}

/// Borrowed v1 JSON wire view of [`SignerState`] for zero-clone serialization in exact v1
/// field order.
#[derive(Serialize)]
struct StateWireRef<'a> {
    v: u32,
    identity: &'a [u8; 32],
    install: &'a [u8; 16],
    service: &'a Option<Service>,
    newest: &'a Option<Newest>,
    signed_through: u64,
    signed_last: &'a Option<[u8; 32]>,
    tombstones: &'a [[u8; 16]],
    certs: &'a [SignedDoc],
    bundle_parts: &'a [StoredPart],
    clients: &'a [AppClient],
    managed_by: &'a Option<[u8; 16]>,
    records_behind: &'a Option<u64>,
    homeserver_other: &'a Option<[u8; 32]>,
    republish_over: &'a Option<[u8; 32]>,
    revoking: &'a [Revoking],
    cleanup: &'a [[u8; 16]],
    grant_reminded: &'a [[u8; 16]],
    deletion_checks: &'a [[u8; 16]],
    backup_owed: bool,
    backed_up: &'a BackedUp,
    handing_over: &'a Option<HandingOver>,
    taking_over: bool,
    publish_after_backup: bool,
    handover_outcome: bool,
    handover_conflict: &'a Option<[u8; 32]>,
    handed_over_to: &'a Option<[u8; 16]>,
    refused_requests: &'a [RefusedRequest],
    listed_at: &'a [([u8; 16], u64)],
    alerts: &'a [Alert],
    alert_numbers: &'a [u64],
    next_alert_number: u64,
    cert_lifetime_ms: u64,
    untaken_renewals: &'a [([u8; 16], [u8; 32])],
    claims: &'a [PendingClaim],
    approvals: &'a [SavedApproval],
    dispatch_unconfirmed: bool,
    epoch_through: u64,
    rotates_to: u64,
    time_asked: &'a Option<u64>,
    erased: bool,
    recovering: bool,
    recovery_base: &'a Option<SignedDoc>,
    lost_generation: &'a Option<u64>,
    homeserver_copy_waived: bool,
    key_loss: &'a Option<KeyLoss>,
    earlier_distrust: &'a [pubky_dispatch_core::records::RemovedApp],
    generation_seen: u64,
    user_renewals: &'a [([u8; 16], [u8; 32])],
    asked_renewals: &'a [AskedRenewal],
    ever_published: bool,
    recovery_origin: &'a Option<String>,
    recovery_services: &'a [Service],
    recovery_serving: &'a Option<Service>,
    withheld_removals: &'a [[u8; 16]],
    due_from: u8,
    owes_own_version: bool,
    admission_owed: bool,
}

impl From<StateWire> for SignerState {
    fn from(wire: StateWire) -> Self {
        Self {
            v: wire.v,
            identity: wire.identity,
            install: wire.install,
            service: wire.service,
            newest: wire.newest,
            signed_through: wire.signed_through,
            signed_last: wire.signed_last,
            certs: wire.certs,
            bundle_parts: wire.bundle_parts,
            clients: wire.clients,
            managed_by: wire.managed_by,
            records_behind: wire.records_behind,
            homeserver_other: wire.homeserver_other,
            republish_over: wire.republish_over,
            backup_owed: wire.backup_owed,
            backed_up: wire.backed_up,
            refused_requests: wire.refused_requests,
            listed_at: wire.listed_at,
            alerts: AlertLedger::from_wire(wire.alerts, wire.alert_numbers, wire.next_alert_number),
            cert_lifetime_ms: wire.cert_lifetime_ms,
            untaken_renewals: wire.untaken_renewals,
            claims: wire.claims,
            approvals: wire.approvals,
            dispatch_unconfirmed: wire.dispatch_unconfirmed,
            epoch_through: wire.epoch_through,
            rotates_to: wire.rotates_to,
            time_asked: wire.time_asked,
            erased: wire.erased,
            generation_seen: wire.generation_seen,
            user_renewals: wire.user_renewals,
            asked_renewals: wire.asked_renewals,
            ever_published: wire.ever_published,
            due_from: wire.due_from,
            owes_own_version: wire.owes_own_version,
            recovery: RecoveryState {
                recovering: wire.recovering,
                base: wire.recovery_base,
                lost_generation: wire.lost_generation,
                homeserver_copy_waived: wire.homeserver_copy_waived,
                key_loss: wire.key_loss,
                origin: wire.recovery_origin,
                services: wire.recovery_services,
                serving: wire.recovery_serving,
                admission_owed: wire.admission_owed,
            },
            handover: HandoverState {
                handing_over: wire.handing_over,
                taking_over: wire.taking_over,
                publish_after_backup: wire.publish_after_backup,
                outcome: wire.handover_outcome,
                conflict: wire.handover_conflict,
                handed_over_to: wire.handed_over_to,
            },
            revocation: RevocationState {
                tombstones: wire.tombstones,
                revoking: wire.revoking,
                cleanup: wire.cleanup,
                grant_reminded: wire.grant_reminded,
                deletion_checks: wire.deletion_checks,
                earlier_distrust: wire.earlier_distrust,
                withheld_removals: wire.withheld_removals,
            },
        }
    }
}

impl<'a> From<&'a SignerState> for StateWireRef<'a> {
    fn from(state: &'a SignerState) -> Self {
        let (alerts, alert_numbers, next_alert_number) = state.alerts.wire_parts();
        Self {
            v: state.v,
            identity: &state.identity,
            install: &state.install,
            service: &state.service,
            newest: &state.newest,
            signed_through: state.signed_through,
            signed_last: &state.signed_last,
            tombstones: &state.revocation.tombstones,
            certs: &state.certs,
            bundle_parts: &state.bundle_parts,
            clients: &state.clients,
            managed_by: &state.managed_by,
            records_behind: &state.records_behind,
            homeserver_other: &state.homeserver_other,
            republish_over: &state.republish_over,
            revoking: &state.revocation.revoking,
            cleanup: &state.revocation.cleanup,
            grant_reminded: &state.revocation.grant_reminded,
            deletion_checks: &state.revocation.deletion_checks,
            backup_owed: state.backup_owed,
            backed_up: &state.backed_up,
            handing_over: &state.handover.handing_over,
            taking_over: state.handover.taking_over,
            publish_after_backup: state.handover.publish_after_backup,
            handover_outcome: state.handover.outcome,
            handover_conflict: &state.handover.conflict,
            handed_over_to: &state.handover.handed_over_to,
            refused_requests: &state.refused_requests,
            listed_at: &state.listed_at,
            alerts,
            alert_numbers,
            next_alert_number,
            cert_lifetime_ms: state.cert_lifetime_ms,
            untaken_renewals: &state.untaken_renewals,
            claims: &state.claims,
            approvals: &state.approvals,
            dispatch_unconfirmed: state.dispatch_unconfirmed,
            epoch_through: state.epoch_through,
            rotates_to: state.rotates_to,
            time_asked: &state.time_asked,
            erased: state.erased,
            recovering: state.recovery.recovering,
            recovery_base: &state.recovery.base,
            lost_generation: &state.recovery.lost_generation,
            homeserver_copy_waived: state.recovery.homeserver_copy_waived,
            key_loss: &state.recovery.key_loss,
            earlier_distrust: &state.revocation.earlier_distrust,
            generation_seen: state.generation_seen,
            user_renewals: &state.user_renewals,
            asked_renewals: &state.asked_renewals,
            ever_published: state.ever_published,
            recovery_origin: &state.recovery.origin,
            recovery_services: &state.recovery.services,
            recovery_serving: &state.recovery.serving,
            withheld_removals: &state.revocation.withheld_removals,
            due_from: state.due_from,
            owes_own_version: state.owes_own_version,
            admission_owed: state.recovery.admission_owed,
        }
    }
}

impl Serialize for SignerState {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        StateWireRef::from(self).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SignerState {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        StateWire::deserialize(deserializer).map(Self::from)
    }
}

/// A hand-over this install is making (Dispatch wire 3.12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HandingOver {
    /// The new signer's App ID.
    pub(crate) to_app: [u8; 16],
    /// The original account of the handed-over version and its pending requests.
    pub(crate) account: Service,
    /// The version handed over, as signed: the newest the Dispatch accepted from this install.
    pub(crate) doc: SignedDoc,
    /// The hand-over, sealed to the new signer's one-time key and signed once, and sent again
    /// with the same bytes. It is ciphertext only the holder of that key opens.
    pub(crate) handover: SignerHandover,
    /// Where its `PUT /handover` is.
    pub(crate) sent: HandOverSent,
    /// The document hash of the abort, once it is signed: never taken for the new signer's
    /// version.
    pub(crate) abort: Option<[u8; 32]>,
    /// The take-back, once it is signed: kept to be sent again, the same bytes.
    pub(crate) take_back: Option<TakeBack>,
}

/// A take-back of the identity from a new signer that is lost (Dispatch wire 3.12).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TakeBack {
    /// The version, as signed: the Dispatch's copy's content, naming this install.
    pub(crate) doc: SignedDoc,
    /// The document hash of the Dispatch's copy it builds on.
    pub(crate) prev: [u8; 32],
    /// The install the Dispatch's copy named.
    pub(crate) from: [u8; 16],
}

/// Where a hand-over's `PUT /handover` is (Dispatch wire 7.4.17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum HandOverSent {
    /// Not answered yet: it is sent again, the same bytes.
    Pending,
    /// The Dispatch stores it for the new signer.
    Stored,
    /// The Dispatch refused it for good. An earlier send may still be stored, so the hand-over
    /// stays in progress until it takes effect or the user aborts it.
    Refused,
}

/// A take-over's first delivery (Dispatch wire 3.12), signed once with the received key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TakeOverDelivery {
    /// The version, as signed: the handed-over one plus 1, naming this install.
    pub(crate) doc: SignedDoc,
    /// The document hash of the handed-over version it builds on.
    pub(crate) prev: [u8; 32],
    /// Whether it won: the secret is put in the vault next, and nothing is sent again.
    pub(crate) won: bool,
}

/// A revocation asked for, until the version that removes the app is delivered.
///
/// `app_id` names it, and `distrust_from` is what the user asked. `revoked_at` and `taken_at`
/// say what a service did: they hold only while that service still shows the revocation
/// ([`Revoking::owed_again_at_service`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Revoking {
    /// The App ID.
    pub(crate) app_id: [u8; 16],
    /// An earlier `distrust_from` than the revocation time, which the user picked after a
    /// compromise. The user's: it is never cleared.
    pub(crate) distrust_from: Option<u64>,
    /// The revocation's time, from the proof of the Dispatch's answer (Dispatch wire 7.4.12).
    /// The service's: it says the service revoked the app.
    pub(crate) revoked_at: Option<u64>,
    /// The account and generation whose Dispatch answered the revocation; `None` until one
    /// did. Whether it still counts is [`SignerState::revocation_taken`]'s question. The
    /// service's: it says the service took the revocation.
    pub(crate) taken_at: Option<TakenAt>,
}

impl Revoking {
    /// Whether the Dispatch at `here`, an account and generation, took this revocation: one
    /// another account or generation took, or none took, is owed there
    /// ([`Revoking::owed_again_at_service`]). [`SignerState::revocation_taken`] and a restore
    /// ask this one question.
    pub(crate) fn taken_by(&self, here: Option<&TakenAt>) -> bool {
        here.is_some() && self.taken_at.as_ref() == here
    }

    /// This revocation, owed again at the service, which serves the app again as if it never
    /// took it, as one set back to an earlier copy of its database does, or another account or
    /// generation took it: every field that
    /// says the service did it is cleared, so the revocation is sent again and the version
    /// removing the app waits for its answer. The time it answered before still counts
    /// against the app: it goes into `distrust_from`, the earlier of the two (Dispatch spec
    /// 12.2).
    pub(crate) fn owed_again_at_service(&mut self) {
        if let Some(revoked_at) = self.revoked_at.take() {
            self.distrust_from = Some(
                self.distrust_from
                    .map_or(revoked_at, |picked| picked.min(revoked_at)),
            );
        }
        self.taken_at = None;
    }
}

/// The account, by its origin and original creation, and the generation a request went to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct TakenAt {
    /// The Dispatch origin.
    pub(crate) origin: String,
    /// The account's original creation.
    pub(crate) created: u64,
    /// The generation of the records' newest version when the request was sent.
    pub(crate) generation: u64,
}

/// A full-bundle request the Dispatch refused an answer to, by the time the app asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RefusedRequest {
    /// The app.
    pub(crate) app_id: [u8; 16],
    /// When it asked (`full_bundle_requested`, Dispatch wire 7.4.12).
    pub(crate) requested: u64,
}

/// An approval's companion claim, signed with the version that lists its certificate and
/// released to the host once the Dispatch took that version (Dispatch wire 3.10).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PendingClaim {
    /// The document hash of the app request it answers.
    pub(crate) request: [u8; 32],
    /// The approved app.
    pub(crate) app_id: [u8; 16],
    /// The document hash of its certificate.
    pub(crate) cert: [u8; 32],
    /// The capabilities to approve the Pubky grant for: those the auth request asks for, in
    /// its order, less the paths the user declined (Dispatch spec 3.4).
    pub(crate) caps: String,
    /// The claim's plaintext: the approval's JSON bytes, then the identity key's signature.
    #[serde(with = "pubky_dispatch_core::enc::serde_b64_vec")]
    pub(crate) plaintext: Vec<u8>,
}

/// An approval by a sign-in link, from the user's yes on (Dispatch wire 3.10.1). What it signed
/// is the request's [`PendingClaim`], in the same records.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SavedApproval {
    /// The document hash of the app request.
    pub(crate) request: [u8; 32],
    /// The app that asks.
    pub(crate) app_id: [u8; 16],
    /// When the user said yes, by the device clock.
    pub(crate) approved_at: u64,
    /// How far it is.
    pub(crate) step: ApprovalStep,
}

/// How far a [`SavedApproval`] is, with what its next step needs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ApprovalStep {
    /// The user said yes. No claim was sealed.
    Confirmed {
        /// The sign-in link, with its secret.
        link: String,
        /// The terms and declines the user confirmed.
        consent: Box<ApprovalConsent>,
    },
    /// The claim is sealed: a POST of it may have started.
    Sealed {
        /// The sign-in link, with its secret.
        link: String,
        /// The sealed claim, posted again as these bytes.
        sealed: Bytes,
        /// The device time before which the relay asked for no other POST.
        not_before: u64,
    },
    /// The grant may have gone out: it is never asked for again.
    Attempted,
    /// The host confirmed the grant.
    Granted,
}

impl std::fmt::Debug for SavedApproval {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SavedApproval")
            .field("app_id", &zbase32_encode(&self.app_id))
            .finish_non_exhaustive()
    }
}

impl SignerState {
    /// Whether the records cut `app_id` off: revoked for good, a removal a recovery holds
    /// apart included ([`SignerState::revoked`]), or a revocation asked for.
    pub(crate) fn cut_off(&self, app_id: &[u8; 16]) -> bool {
        self.revoked().any(|kept| kept == app_id)
            || self.revocation.revoking.iter().any(|r| &r.app_id == app_id)
    }

    /// Whether these records hold `claim`: only while they can still release it. They never
    /// release the claim of an app they cut off, however it was cut off, nor any claim once
    /// another install manages them or they are behind a newer version of this install's own.
    /// Neither of those two ends in place: only a restore or a recovery ends them, and it
    /// builds new records, which hold no claim (Dispatch spec 4.3, 12.8; Dispatch wire 3.10.1).
    /// A claim these records don't hold is neither released nor kept.
    pub(crate) fn holds(&self, claim: &PendingClaim) -> bool {
        self.managed_by.is_none() && self.records_behind.is_none() && !self.cut_off(&claim.app_id)
    }

    /// The claim these records hold for `request` ([`SignerState::holds`]), as loaded, before
    /// any write has dropped the claims they no longer hold.
    pub(crate) fn held_claim(&self, request: &[u8; 32]) -> Option<&PendingClaim> {
        self.claims
            .iter()
            .find(|claim| &claim.request == request && self.holds(claim))
    }

    /// End the saved approvals that are `over`, each with the claim signed for it: without
    /// the user's yes, nothing releases it (Dispatch wire 3.10.1).
    pub(crate) fn end_approvals(&mut self, over: impl Fn(&SavedApproval) -> bool) {
        let (ended, kept): (Vec<_>, _) = std::mem::take(&mut self.approvals)
            .into_iter()
            .partition(over);
        self.approvals = kept;
        self.claims
            .retain(|claim| ended.iter().all(|saved| saved.request != claim.request));
    }

    /// Drop every claim these records no longer hold ([`SignerState::holds`]), and with the
    /// signer's role or the account every saved approval: nothing here finishes one again.
    fn drop_unheld_claims(&mut self) {
        if self.managed_by.is_some() || self.records_behind.is_some() || self.erased {
            self.end_approvals(|_| true);
        }
        let claims = std::mem::take(&mut self.claims);
        self.claims = claims
            .into_iter()
            .filter(|claim| self.holds(claim))
            .collect();
    }

    /// Keep the client ID of the auth request that `app_id` is approved with, in place of an
    /// earlier request's (Dispatch wire 3.12 `clients`).
    pub(crate) fn note_client(&mut self, app_id: [u8; 16], client_id: &str) {
        self.clients.retain(|client| client.app_id != app_id);
        self.clients.push(AppClient {
            app_id,
            client_id: client_id.to_owned(),
        });
    }

    /// The client ID kept for `app_id`, if one is known.
    pub(crate) fn client_id(&self, app_id: &[u8; 16]) -> Option<&str> {
        self.clients
            .iter()
            .find(|client| client.app_id == *app_id)
            .map(|client| client.client_id.as_str())
    }

    /// Keep only the certificates the newest version references, of its apps and its
    /// `renewed` entries, the client IDs of its apps, the claims of certificates it lists, and
    /// the untaken renewals of certificates it references: a version that wasn't delivered
    /// leaves none of its own behind, nor counts as a renewal the app left untaken. A declared
    /// recovery's base counts as the newest version too, since the recovery's version is built
    /// on it. The claims of records another install manages, or that are behind, are dropped at
    /// every write whatever the versions list ([`SignerState::holds`]).
    #[cfg(test)]
    pub(crate) fn prune_unreferenced(&mut self) -> Result<()> {
        self.prune_unreferenced_verified().map(drop)
    }

    /// As [`SignerState::prune_unreferenced`], returning the verified documents checked along
    /// the way so an immediate [`save_checked`] need not verify them again.
    pub(crate) fn prune_unreferenced_verified(&mut self) -> Result<VerifiedDocs> {
        let identity = self.identity;
        let newest = self.newest_doc()?;
        let recovery_base = self
            .recovery
            .base
            .as_ref()
            .map(|base| stored_identity(base, &identity))
            .transpose()?;
        let docs: Vec<&IdentityDoc> = newest.iter().chain(recovery_base.iter()).collect();
        let referenced = |hash: &[u8; 32]| {
            docs.iter().any(|doc| {
                doc.body().apps.iter().any(|a| &a.cert == hash)
                    || doc.body().renewed.iter().any(|r| &r.cert == hash)
            })
        };
        self.certs = self
            .certificates()?
            .into_iter()
            .filter(|cert| referenced(&cert.hash()))
            .map(|cert| cert.signed().clone())
            .collect();
        self.clients.retain(|client| {
            docs.iter()
                .any(|doc| doc.listed_cert(&client.app_id).is_some())
        });
        self.untaken_renewals.retain(|(_, cert)| referenced(cert));
        self.claims.retain(|claim| {
            docs.iter()
                .any(|doc| doc.listed_cert(&claim.app_id) == Some(claim.cert))
        });
        Ok(VerifiedDocs {
            identity,
            newest,
            recovery_base,
        })
    }

    /// The earlier times to distrust apps from that `doc` doesn't show, the earliest for each
    /// app: those picked in a revocation, and those a restore, a repair or a recovery found
    /// ([`RevocationState::earlier_distrust`]), for each app revoked for good that `doc` still
    /// lists or removes from a later time. A backup of `doc` carries every one (Dispatch wire
    /// 3.12, 3.13).
    pub(crate) fn picked_distrust(
        &self,
        doc: &IdentityDoc,
    ) -> Vec<pubky_dispatch_core::records::RemovedApp> {
        let asked = self.revocation.revoking.iter().filter_map(|r| {
            r.distrust_from
                .map(|distrust_from| pubky_dispatch_core::records::RemovedApp {
                    app_id: r.app_id,
                    distrust_from,
                })
        });
        let mut picked: Vec<pubky_dispatch_core::records::RemovedApp> = Vec::new();
        for time in asked.chain(self.revocation.earlier_distrust.iter().copied()) {
            if !doc.trusts_past(&time) || !self.revoked().any(|app| *app == time.app_id) {
                continue;
            }
            match picked.iter_mut().find(|p| p.app_id == time.app_id) {
                Some(p) => p.distrust_from = p.distrust_from.min(time.distrust_from),
                None => picked.push(time),
            }
        }
        picked
    }

    /// Whether the records hold a removal, or an earlier time to distrust an app from, that
    /// the signer backup may lack ([`SignerState::backed_up`]) and the newest version doesn't
    /// show, however the records came to hold it. The backup is then sealed again from the
    /// records and written at the next run that may sign (Dispatch spec 12.8).
    pub(crate) fn backup_behind(&self) -> Result<bool> {
        Ok(self
            .newest_doc()?
            .is_some_and(|newest| !self.backed_up.holds_removals_of(self, &newest)))
    }

    /// The records of a new identity, for this install.
    pub(crate) fn new(identity: [u8; 32], install: [u8; 16]) -> Self {
        Self {
            v: SCHEMA_VERSION,
            identity,
            install,
            service: None,
            newest: None,
            signed_through: 0,
            signed_last: None,
            certs: Vec::new(),
            bundle_parts: Vec::new(),
            clients: Vec::new(),
            managed_by: None,
            records_behind: None,
            homeserver_other: None,
            republish_over: None,
            backup_owed: false,
            backed_up: BackedUp::default(),
            refused_requests: Vec::new(),
            listed_at: Vec::new(),
            alerts: AlertLedger::default(),
            cert_lifetime_ms: DEFAULT_CERT_LIFETIME_MS,
            untaken_renewals: Vec::new(),
            claims: Vec::new(),
            approvals: Vec::new(),
            dispatch_unconfirmed: false,
            epoch_through: 0,
            rotates_to: 0,
            time_asked: None,
            erased: false,
            generation_seen: 0,
            user_renewals: Vec::new(),
            asked_renewals: Vec::new(),
            ever_published: false,
            due_from: 0,
            owes_own_version: false,
            recovery: RecoveryState::default(),
            handover: HandoverState::default(),
            revocation: RevocationState::default(),
        }
    }

    /// This installation has neither selected an account nor signed a document version for
    /// one. `signed_through` can still be above 0, from earlier records that are gone
    /// ([`fresh`]).
    pub(crate) fn before_first_version(&self) -> bool {
        self.service.is_none() && self.newest.is_none()
    }

    /// The lowest version this install may sign next, over `base` where it builds on one:
    /// above both that version and every one it signed, with these records or with earlier
    /// ones that are gone (Dispatch spec 4.3, wire 3.3). Every version is numbered by it but
    /// the two whose number is fixed: an account's first, always 1; and a take-over's first
    /// delivery, always the one after the version handed over (Dispatch wire 3.12), so a
    /// hand-over is refused where this answers a higher one.
    pub(crate) fn next_version(&self, base: Option<&IdentityDoc>) -> Result<u64> {
        base.map_or(0, IdentityDoc::version)
            .max(self.signed_through)
            .checked_add(1)
            .ok_or(RecordsFault::Invariant("the version can't go higher").into())
    }

    /// A take-over or abort won. Its backup must be confirmed before publication or
    /// further signing (Dispatch wire 3.12, 3.13).
    pub(crate) fn note_handover_outcome(&mut self) {
        self.handover.outcome = true;
        self.handover.publish_after_backup = true;
    }

    /// A recovery can owe a backup too. Only an abort or take-over holds signing for
    /// confirmation of that backup (Dispatch wire 3.12).
    pub(crate) fn handover_backup_unconfirmed(&self) -> bool {
        self.handover.outcome && self.backup_owed
    }

    /// Settle this install's hand-over after delivery (Dispatch wire 3.12). An abort
    /// needs a backup read-back. A take-back names the install it replaced. Replaying
    /// the same version keeps any conflict already seen for it.
    pub(crate) fn settle_hand_over(&mut self, delivered: &IdentityDoc, replay: bool) {
        let handing = self.handover.handing_over.as_ref();
        let aborted = handing.is_some_and(|h| h.abort == Some(delivered.hash()));
        let taken_back_from = handing
            .and_then(|h| h.take_back.as_ref())
            .filter(|t| &t.doc == delivered.signed())
            .map(|t| t.from);
        if aborted {
            self.note_handover_outcome();
        } else if !replay {
            self.handover.outcome = false;
            self.handover.conflict = None;
        }
        if aborted || taken_back_from.is_some() {
            self.handover.handing_over = None;
            self.retain_alerts(|a| !matches!(a, Alert::ManagedByOtherInstall { .. }));
        }
        if let Some(from) = taken_back_from {
            self.alert(Alert::TakenBack { from });
        }
    }

    /// Whether the take-over they hold ended without winning, refused or cancelled, and only
    /// the deletion of its one-time key and of these records is left, which
    /// [`crate::Signer::resume_take_over`] finishes (Dispatch wire 3.12). They are written so
    /// before anything is deleted. Until then they refuse every step as during the take-over.
    pub(crate) fn ended_take_over(&self) -> bool {
        self.handover.taking_over && self.managed_by.is_some()
    }

    /// Whether only the deletion of these records is left: a hand-over that took effect, or a
    /// take-over that ended without winning. Records are written so before they are deleted,
    /// and that write keeps what they signed as spent ([`save`]).
    fn awaits_deletion(&self) -> bool {
        self.handover.handed_over_to.is_some() || self.ended_take_over()
    }

    /// The account and generation these records send to now: the Dispatch they name and
    /// their newest version's generation. `None` while they name no Dispatch or version.
    pub(crate) fn sending_to(&self) -> Option<TakenAt> {
        let service = self.service.as_ref()?;
        let newest = self.newest.as_ref()?;
        let doc = stored_identity(&newest.doc, &self.identity).ok()?;
        Some(TakenAt {
            origin: service.origin.clone(),
            created: service.created,
            generation: doc.generation(),
        })
    }

    fn revocation_taken_at(&self, here: Option<&TakenAt>, app_id: &[u8; 16]) -> bool {
        let Some(here) = here else {
            return false;
        };
        self.revocation
            .revoking
            .iter()
            .any(|r| &r.app_id == app_id && r.taken_by(Some(here)))
    }

    /// Whether the Dispatch these records send to now took the revocation of `app_id`, so it
    /// serves the app no more: one another account or generation took is sent again
    /// (Dispatch spec 12.2 step 1, 12.6 step 1).
    pub(crate) fn revocation_taken(&self, app_id: &[u8; 16]) -> bool {
        let here = self.sending_to();
        self.revocation_taken_at(here.as_ref(), app_id)
    }

    /// Bring each [`Alert::RevocationPending`] that says the Dispatch took the revocation in
    /// line with the Dispatch these records send to now, as after a restore at another
    /// service or an adopted copy of a later generation. An alert is never dropped here: the
    /// newest version may be one no Dispatch took yet, as a restore's backup, a key recovery's
    /// copy or a refused delivery leaves it. Only a version the Dispatch is known to hold
    /// settles a revocation ([`SignerState::revocations_done_in`]).
    pub(crate) fn settle_revocation_alerts(&mut self) {
        let mut here: Option<Option<TakenAt>> = None;
        let existing = self.alerts.take_alerts();
        let mut alerts = Vec::with_capacity(existing.len());
        for alert in existing {
            let alert = match alert {
                Alert::RevocationPending {
                    app_id,
                    at_dispatch: true,
                } => {
                    let target = here.get_or_insert_with(|| self.sending_to());
                    let taken = self.revocation_taken_at(target.as_ref(), &app_id);
                    Alert::RevocationPending {
                        app_id,
                        at_dispatch: taken,
                    }
                }
                other => other,
            };
            if !alerts.contains(&alert) {
                alerts.push(alert);
            }
        }
        self.alerts.replace_alerts(alerts);
    }

    /// The Dispatch holds `held`: it answered its delivery with success, or served it as its
    /// verified copy. A revocation whose app `held` no longer lists is done, so its alerts go
    /// (Dispatch spec 12.2).
    pub(crate) fn revocations_done_in(&mut self, held: &IdentityDoc) {
        self.alerts.retain(|alert| match alert {
            Alert::RevocationPending { app_id, .. } | Alert::RevocationUnconfirmed { app_id } => {
                held.listed_cert(app_id).is_some()
            }
            _ => true,
        });
    }

    /// Every App ID the records revoke for good: the tombstones, then those held apart from
    /// them (Dispatch spec 12.2, 12.6 step 1). Only an enrollment's body, sized against its
    /// cap, reads the tombstones alone.
    pub(crate) fn revoked(&self) -> impl Iterator<Item = &[u8; 16]> {
        self.revocation
            .tombstones
            .iter()
            .chain(&self.revocation.withheld_removals)
    }

    /// The newest document, verified.
    pub(crate) fn newest_doc(&self) -> Result<Option<IdentityDoc>> {
        self.newest
            .as_ref()
            .map(|n| stored_identity(&n.doc, &self.identity))
            .transpose()
    }

    pub(crate) fn certificates(&self) -> Result<Vec<AppCert>> {
        self.certs
            .iter()
            .map(|cert| AppCert::verify(cert, &self.identity).map_err(SignerError::StoredData))
            .collect()
    }

    /// Check state read from the store. A failed binding here describes the stored value.
    pub(crate) fn check_stored_copies(&self) -> Result<()> {
        self.check_stored_copies_verified().map(drop)
    }

    fn check_stored_copies_verified(&self) -> Result<Option<IdentityDoc>> {
        self.check_copies_with(None, true)
            .map_err(|error| match error {
                SignerError::Records(RecordsFault::Invariant(binding)) => {
                    RecordsFault::Damaged(binding).into()
                }
                other => other,
            })
    }

    /// Check the signed copies independently of the service and of caller-supplied keys.
    /// When `preverified` comes directly from [`SignerState::prune_unreferenced_verified`],
    /// `newest`, `certs`, and `recovery_base` were already verified on this state; exact bytes
    /// for `identity`, `newest`, and `recovery_base` are still confirmed against `preverified`.
    /// Returns the verified `recovery_base` document when `need_recovery_base` is set (or when
    /// freshly verified from `self.recovery_base`) for flow exclusion checks.
    fn check_copies_with(
        &self,
        preverified: Option<&VerifiedDocs>,
        need_recovery_base: bool,
    ) -> Result<Option<IdentityDoc>> {
        if let Some(verified) = preverified
            && verified.identity != self.identity
        {
            return Err(RecordsFault::Invariant("verified copies for another identity").into());
        }
        for service in self
            .service
            .iter()
            .chain(self.recovery.serving.iter())
            .chain(&self.recovery.services)
        {
            service.check()?;
        }
        match (&self.newest, preverified) {
            (Some(newest), preverified) => {
                let owned;
                let doc = match preverified {
                    Some(verified) => verified
                        .newest
                        .as_ref()
                        .filter(|doc| doc.signed() == &newest.doc)
                        .ok_or(RecordsFault::Invariant("missing verified newest copy"))?,
                    None => {
                        owned = stored_identity(&newest.doc, &self.identity)?;
                        &owned
                    }
                };
                if let Some(account) = &newest.account {
                    account.check_document(doc)?;
                } else if self.managed_by != Some(doc.body().signer)
                    || doc.body().signer == self.install
                {
                    return Err(RecordsFault::Invariant(
                        "an owned version has no original account",
                    )
                    .into());
                }
            }
            (None, Some(verified)) if verified.newest.is_some() => {
                return Err(RecordsFault::Invariant("stale verified newest copy").into());
            }
            (None, _) => {}
        }
        if preverified.is_none() {
            self.certificates()?;
        }
        let recovery_base = match (&self.recovery.base, preverified) {
            (Some(base), Some(verified)) => {
                let doc = verified
                    .recovery_base
                    .as_ref()
                    .filter(|doc| doc.signed() == base)
                    .ok_or(RecordsFault::Invariant("missing verified recovery base"))?;
                need_recovery_base.then(|| doc.clone())
            }
            (None, Some(verified)) => {
                if verified.recovery_base.is_some() {
                    return Err(RecordsFault::Invariant("stale verified recovery base").into());
                }
                None
            }
            (Some(base), None) => Some(stored_identity(base, &self.identity)?),
            (None, None) => None,
        };
        if let Some(handing) = &self.handover.handing_over {
            handing
                .account
                .check_document(&stored_identity(&handing.doc, &self.identity)?)?;
            handing
                .handover
                .verify(&self.identity, &handing.to_app)
                .map_err(SignerError::StoredData)?;
            if let Some(take_back) = &handing.take_back {
                stored_identity(&take_back.doc, &self.identity)?;
            }
        }
        Ok(recovery_base)
    }

    /// Held alerts in display order.
    pub(crate) fn alerts(&self) -> &[Alert] {
        self.alerts.as_slice()
    }

    /// Read only on committed state. Staged edits get their numbers at commit.
    pub(crate) fn numbered_alerts(&self) -> impl Iterator<Item = (&Alert, u64)> {
        self.alerts.numbered()
    }

    /// Clear only the occurrence shown and its renewal request (Dispatch spec 3.2).
    pub(crate) fn without_alert(&self, shown: &AlertOccurrence) -> Option<Self> {
        let at = self
            .numbered_alerts()
            .position(|(alert, number)| number == shown.number && alert == &shown.alert)?;
        let mut state = self.clone();
        state.alerts.remove_at(at);
        state.keep_asked_with_alerts();
        Some(state)
    }

    /// Edits are staged. The commit numbers the resulting alerts against the
    /// previous records, so a change of facts keeps its place but gets a new number.
    pub(crate) fn retain_alerts(&mut self, keep: impl FnMut(&Alert) -> bool) {
        self.alerts.retain(keep);
    }

    /// A held reduction warning follows the apps still owed a closing delivery
    /// (Dispatch wire 3.8), even when the signer can now attempt it.
    pub(crate) fn note_open_reductions(&mut self, owed: &[[u8; 16]], stalled: bool) {
        let mut raise = stalled && !owed.is_empty();
        self.alerts.retain_mut(|alert| match alert {
            Alert::ReductionNotClosed { .. } if owed.is_empty() => false,
            Alert::ReductionNotClosed { apps } => {
                owed.clone_into(apps);
                raise = false;
                true
            }
            _ => true,
        });
        if raise {
            self.alert(Alert::ReductionNotClosed {
                apps: owed.to_vec(),
            });
        }
    }

    /// Update the first matching alert in place. Some warnings may be updated
    /// while held but must not be raised again after the user cleared them.
    pub(crate) fn update_alert(
        &mut self,
        fresh: Alert,
        matches: impl Fn(&Alert) -> bool,
        raise_if_missing: impl FnOnce() -> bool,
    ) {
        self.alerts.update(fresh, matches, raise_if_missing);
    }

    /// Keep what the user asked only beside the alert it goes with: an alert cleared, by the user
    /// or by its rule, takes it along (Dispatch spec 3.2).
    pub(crate) fn keep_asked_with_alerts(&mut self) {
        let alerts = self.alerts.as_slice();
        self.asked_renewals.retain(|asked| {
            alerts.iter().any(|alert| {
                matches!(alert, Alert::RenewalRefused { app_id, by_user: true, .. }
                    if *app_id == asked.app_id)
            })
        });
    }

    /// Leave out warnings tied to the old installation or its pending work.
    fn restorable_alerts(&self) -> impl Iterator<Item = Alert> {
        self.alerts
            .as_slice()
            .iter()
            .filter(|alert| {
                !matches!(
                    alert,
                    Alert::FirstEnrollmentHeld
                        | Alert::RecordsBehind { .. }
                        | Alert::ManagedByOtherInstall { .. }
                        | Alert::RenewalsStopped { .. }
                        | Alert::LapsingWithOpenAttempts { .. }
                        | Alert::RenewalRefused { .. }
                        | Alert::AdmissionNotEnded
                        | Alert::TakeOverRefused
                        | Alert::KeyNotInstalled
                )
            })
            .cloned()
    }

    /// Start rebuilt records with the alerts that survive restore, including
    /// their occurrence numbers and the counter for later alerts.
    pub(crate) fn restore_alerts(&mut self, kept: &Self) {
        self.alerts
            .replace_alerts(kept.restorable_alerts().collect());
        self.number_alerts(kept);
    }

    /// Alerts raised while rebuilding the records come before any additional
    /// alerts kept on this install.
    pub(crate) fn merge_restored_alerts(&mut self, kept: &Self) {
        for alert in kept.restorable_alerts() {
            self.alert(alert);
        }
        self.number_alerts(kept);
    }

    /// Number the held alerts as occurrences, against the records `before` they replace: an
    /// alert held there unchanged keeps its number, and any other, raised since or with facts
    /// that changed, takes the next number, which no earlier occurrence had. So an alert
    /// cleared and raised again later is another occurrence, and clearing names the one the
    /// user saw ([`crate::Signer::clear_alert`]).
    pub(crate) fn number_alerts(&mut self, before: &SignerState) {
        self.alerts.number_against(&before.alerts);
    }

    /// [`SignerState::number_alerts`], against alerts held with `numbers`, and a counter at
    /// `next`: never lowered.
    fn number_alerts_from(&mut self, alerts: &[Alert], numbers: &[u64], next: u64) {
        self.alerts.number_from(alerts, numbers, next);
    }

    /// End the signing alarms covered by a confirmed provider loss (Dispatch spec 12.6).
    /// Reconcile against the alerts before removal: rebuilding the records may have
    /// added alerts that don't have numbers yet.
    pub(crate) fn end_signing_alarms(&mut self) {
        self.alerts.end_signing_alarms();
    }

    /// Whether every held alert has a number of its own.
    fn alerts_numbered(&self) -> bool {
        self.alerts.is_numbered()
    }

    /// Whether the removals held apart are in strictly ascending order and none is also a
    /// tombstone.
    fn withheld_removals_kept_apart(&self) -> bool {
        self.revocation
            .withheld_removals
            .windows(2)
            .all(|pair| pair[0] < pair[1])
            && !self
                .revocation
                .tombstones
                .iter()
                .any(|app| self.revocation.withheld_removals.binary_search(app).is_ok())
    }

    /// The end of a staged admission is owed no more: the wait ended, or was the one of an
    /// earlier recovery or signer (Dispatch spec 12.6 step 2).
    pub(crate) fn admission_settled(&mut self) {
        self.recovery.admission_owed = false;
        self.alerts
            .retain(|alert| *alert != Alert::AdmissionNotEnded);
    }

    /// Add `alert` unless it is held already.
    pub(crate) fn alert(&mut self, alert: Alert) {
        self.alerts.push_unique(alert);
    }

    /// Note the size of the newest version, `bytes` in the body it comes nearest to filling,
    /// its delivery or a move's enrollment carrying it, whose cap is `limit` (Dispatch wire
    /// 3.7, 7.1): [`Alert::IdentityNearLimit`] past three quarters of it, replacing an
    /// earlier one, or none.
    pub(crate) fn note_size(&mut self, bytes: usize, limit: usize) {
        if bytes.saturating_mul(4) > limit.saturating_mul(3) {
            self.warn_size(bytes as u64, limit as u64);
        } else {
            self.alerts
                .retain(|alert| !matches!(alert, Alert::IdentityNearLimit { .. }));
        }
    }

    /// Report the limiting body's size, including when a removal has to drop entries
    /// or cannot fit (Dispatch wire 3.3, 3.7).
    pub(crate) fn warn_size(&mut self, bytes: u64, limit: u64) {
        self.alerts
            .retain(|alert| !matches!(alert, Alert::IdentityNearLimit { .. }));
        self.alerts
            .push_raw(Alert::IdentityNearLimit { bytes, limit });
    }
}

/// Where a delivery of a new version is (Dispatch spec 4.3, 12.8; Dispatch wire 3.13).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DeliverStep {
    /// Signed and committed; the backup holding it is next.
    Signed,
    /// The backup holding it is on the Homeserver; the delivery is next.
    BackupWritten,
}

/// Local progress of the exact existing enrollment for a key-only recovery (Dispatch spec 12.8).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum KeyEnrollmentStep {
    /// No send can start until this step has been durably replaced.
    Unsent,
    /// The original request may have reached the service.
    Sending,
    /// An authenticated success from the selected service key and creation.
    Applied(Box<EnrollmentAnswer>),
}

/// A distinct recovery's enrollment, before discovery or retained for exact retries
/// (Dispatch account binding 2-3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum RecoveryEnrollment {
    /// The authorized destination has not supplied its authenticated association yet.
    Preparing {
        nonce: [u8; 16],
        policy: IdentityPolicy,
        revoked_apps: Vec<[u8; 16]>,
    },
    /// The original observation and the complete signed action selected from it.
    Ready {
        observation: CarriedAccountObservation,
        enrollment: SignedDoc,
    },
}

impl RecoveryEnrollment {
    /// Verify the ordinary recovery's selected serving account and its signed existing intent.
    pub(crate) fn existing(
        &self,
        identity: &[u8; 32],
        origin: &str,
    ) -> Result<(AccountObservation, Enrollment)> {
        let Self::Ready {
            observation,
            enrollment,
        } = self
        else {
            return Err(RecordsFault::Invariant("a key recovery without its enrollment").into());
        };
        let observed = observation
            .verify(identity, origin)
            .map_err(SignerError::StoredData)?;
        let signed =
            Enrollment::verify(enrollment, identity, origin).map_err(SignerError::StoredData)?;
        if observed.body().association != AccountAssociation::Account
            || signed.body().intent != observed.enrollment_intent()?
            || signed.body().identity_doc.is_some()
            || !signed.revoked_apps().is_empty()
        {
            return Err(RecordsFault::Invariant("another key recovery enrollment").into());
        }
        Ok((observed, signed))
    }

    /// Permanent exclusions are the retained tombstones outside the verified recovery base
    /// (Dispatch spec 12.6 step 1), every one where a recovery with the key alone found no
    /// copy to build on (spec 12.8). Later revocations of listed apps remain deferred work.
    pub(crate) fn check_exclusions(&self, state: &SignerState, origin: &str) -> Result<()> {
        let base = state
            .recovery
            .base
            .as_ref()
            .map(|base| stored_identity(base, &state.identity))
            .transpose()?;
        Self::check_exclusions_with(state, base.as_ref(), || match self {
            Self::Preparing { revoked_apps, .. } => Ok(revoked_apps.clone()),
            Self::Ready { enrollment, .. } => {
                Ok(Enrollment::verify(enrollment, &state.identity, origin)
                    .map_err(SignerError::StoredData)?
                    .revoked_apps()
                    .to_vec())
            }
        })
    }

    fn check_exclusions_with(
        state: &SignerState,
        base: Option<&IdentityDoc>,
        excluded: impl FnOnce() -> Result<Vec<[u8; 16]>>,
    ) -> Result<()> {
        if base.is_none() && state.newest.is_some() {
            return Err(RecordsFault::Invariant("a recovery enrollment has no base").into());
        }
        let mut excluded = excluded()?;
        let mut expected: Vec<_> = state
            .revocation
            .tombstones
            .iter()
            .copied()
            .filter(|app| base.is_none_or(|base| base.listed_cert(app).is_none()))
            .collect();
        expected.sort_unstable();
        expected.dedup();
        excluded.sort_unstable();
        if excluded != expected {
            return Err(
                RecordsFault::Invariant("recovery exclusions disagree with records").into(),
            );
        }
        Ok(())
    }
}

/// Signed copies verified during pruning or copy checking, reused within one load or save.
pub(crate) struct VerifiedDocs {
    identity: [u8; 32],
    newest: Option<IdentityDoc>,
    recovery_base: Option<IdentityDoc>,
}

/// Artifacts already verified while checking a [`Flow`].
#[derive(Default)]
struct FlowVerified {
    signed_hash: Option<[u8; 32]>,
    recovery_exclusions: Option<Vec<[u8; 16]>>,
}

/// The flow in progress, with every artifact it signed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Flow {
    /// Enrolling a new identity at a Dispatch (Dispatch spec 4.3, Dispatch wire 3.7).
    Enroll {
        /// The Dispatch origin.
        origin: String,
        /// The nonce retained before discovery.
        nonce: [u8; 16],
        /// The signed enrollment once discovery supplies its original observation.
        enrollment: Option<SignedDoc>,
        /// The policy the first `identity.json` carries.
        policy: IdentityPolicy,
    },
    /// First setup found an account or surviving mark before signing a creation.
    FirstAccountPresent {
        /// The origin the user selected for setup.
        origin: String,
        /// The original authenticated discovery (Dispatch account binding 2.1).
        observation: CarriedAccountObservation,
    },
    /// Recovering from a provider loss (Dispatch spec 12.6 step 1): enrolling at the service
    /// at `origin`, then signing the next generation's `identity.json` with `recovery_from`,
    /// which a delivery then takes there.
    Recover {
        /// The service's origin.
        origin: String,
        /// Preparation or the exact signed enrollment and its original target.
        enrollment: RecoveryEnrollment,
    },
    /// Renewing an app's certificate (Dispatch spec 3.2, Dispatch wire 3.8), or completing a data
    /// epoch before a rotation: storing the new certificate and the key bundles at the Dispatch,
    /// batch by batch, then delivering the version.
    Renew {
        /// The original target of the signed batches and version.
        account: Service,
        /// The signed batches, each sent again with the same bytes until it is answered.
        batches: Vec<RenewBatch>,
        /// How many batches the Dispatch took.
        sent: usize,
        /// The renewing version, as signed.
        doc: SignedDoc,
        /// The document hash of the version it builds on.
        prev: Option<[u8; 32]>,
        /// The App IDs of the current apps that get no part of its rotation on purpose. The
        /// repair of an interrupted one goes by this: what holds then may differ from what held
        /// at the signing.
        left_out: Vec<[u8; 16]>,
    },
    /// Taking the identity over from a hand-over (Dispatch wire 3.12), until the first
    /// delivery has won and the secret is in the vault.
    TakingOver {
        /// The hand-over as the Dispatch served it, sealed to this install's one-time key: the
        /// secret is opened from it in memory, to sign and to send, and goes to the vault only
        /// once the delivery has won.
        handover: SignerHandover,
        /// This app's App ID, the hand-over's target.
        app_id: [u8; 16],
        /// The first delivery, once check 3 has passed and it is signed.
        delivery: Option<TakeOverDelivery>,
    },
    /// Erasing the identity's account at its Dispatch (Dispatch spec 12.7, Dispatch wire 7.4.16):
    /// first `identity.json` and the app records leave the Homeserver, then the erasure is
    /// sent until it is answered.
    Erase {
        /// The original authorized account, retained through unknown outcomes.
        account: Service,
        /// The Homeserver's files are deleted.
        unpublished: bool,
        /// The App IDs whose grant reminder this erasure raised: withdrawn if it ends without
        /// erasing the account.
        reminded: Vec<[u8; 16]>,
        /// An erasure request went out with no definitive application result: it may have
        /// landed (including after signed unavailable), so the
        /// signed `404` of an identity the service doesn't host now means it did, and an
        /// unsigned `404` does once it has held for 24 hours (Dispatch wire 7.4.16).
        unanswered: bool,
        /// The device time a check first met an unsigned `404` after the request in
        /// doubt, kept until an answer the pinned key signs: erased but unconfirmed, the
        /// erasure done at the first run 24 hours on (Dispatch wire 7.4.16, spec 12.7 step 5).
        first_404_ms: Option<u64>,
        /// The copy a signed `409` at an account that answers the notice showed it to hold,
        /// which the erasure names in place of the mark's, its retries included; `None`
        /// until one did (Dispatch wire 7.4.16).
        shown: Option<ShownCopy>,
    },
    /// Recovering with the identity key alone (Dispatch spec 12.8): the `existing` enrollment
    /// at the service the newest copy names, sent again with the same bytes until answered,
    /// then the records rebuilt and the version naming this install signed, in one commit,
    /// once the survey the user confirmed still reads the same.
    KeyRecover {
        /// The service's origin.
        origin: String,
        /// The observation and the signed `existing` enrollment selected from it.
        enrollment: RecoveryEnrollment,
        /// Whether the selected enrollment can already be stopped before signing its version.
        step: KeyEnrollmentStep,
        /// The digest of the survey the user confirmed.
        digest: [u8; 32],
        /// The listed apps the user chose to drop.
        dropped: Vec<[u8; 16]>,
        /// Whether the records were made for it, on a store that held none or unusable ones:
        /// a refusal before the version is signed deletes them.
        fresh: bool,
    },
    /// Delivering a new `identity.json` version, then publishing it.
    Deliver {
        /// The original target of this signed version, kept through every retry.
        account: Service,
        /// The new version, as signed.
        doc: SignedDoc,
        /// The document hash of the version it builds on.
        prev: Option<[u8; 32]>,
        /// The backup holding it, sealed and signed once.
        backup: Option<SignerBackup>,
        /// Where it is.
        step: DeliverStep,
    },
}

impl Flow {
    /// Check the complete original creation against an independently selected origin.
    pub(crate) fn first_creation_at(
        &self,
        identity: &[u8; 32],
        expected_origin: &str,
    ) -> Result<Option<Enrollment>> {
        let Self::Enroll {
            enrollment: Some(signed),
            nonce,
            policy,
            ..
        } = self
        else {
            return Ok(None);
        };
        let enrollment = Enrollment::verify(signed, identity, expected_origin)
            .map_err(SignerError::StoredData)?;
        if enrollment.body().nonce != *nonce
            || enrollment.body().policy != *policy
            || enrollment.body().identity_doc.is_some()
            || !enrollment.revoked_apps().is_empty()
            || !matches!(enrollment.body().intent, EnrollmentIntent::Create { .. })
        {
            return Err(RecordsFault::Damaged("another initial enrollment").into());
        }
        Ok(Some(enrollment))
    }

    /// The chosen service where first setup stopped before signing any enrollment.
    pub(crate) fn first_account_origin(&self) -> Option<&str> {
        match self {
            Self::FirstAccountPresent { origin, .. } => Some(origin),
            _ => None,
        }
    }

    /// A first setup stopped before signing has no pending action for a restore to displace.
    pub(crate) fn blocks_restore(&self) -> bool {
        self.first_account_origin().is_none()
    }

    /// Whether this is a take-over from a hand-over that isn't known to have won. Only its
    /// one-time key, which may be lost, goes on with it; the old signer holds the identity key
    /// still.
    pub(crate) fn is_undecided_take_over(&self) -> bool {
        match self {
            Self::TakingOver { delivery, .. } => {
                delivery.as_ref().is_none_or(|delivery| !delivery.won)
            }
            _ => false,
        }
    }

    /// The signed version this flow delivers, once it holds one.
    pub(crate) fn signed(&self) -> Option<&SignedDoc> {
        match self {
            Self::Renew { doc, .. } | Self::Deliver { doc, .. } => Some(doc),
            Self::TakingOver { delivery, .. } => delivery.as_ref().map(|d| &d.doc),
            _ => None,
        }
    }

    /// The App IDs the enrollment of a provider loss names revoked for good, where it verifies
    /// for `identity` (Dispatch spec 12.6 step 1). They count as the records' own, whose state
    /// may be the part that no longer reads.
    pub(crate) fn enrolled_revoked(&self, identity: &[u8; 32]) -> Vec<[u8; 16]> {
        match self {
            Self::Recover {
                origin,
                enrollment: RecoveryEnrollment::Ready { enrollment, .. },
            } => Enrollment::verify(enrollment, identity, origin)
                .map(|signed| signed.revoked_apps().to_vec())
                .unwrap_or_default(),
            Self::Recover {
                enrollment: RecoveryEnrollment::Preparing { revoked_apps, .. },
                ..
            } => revoked_apps.clone(),
            _ => Vec::new(),
        }
    }

    pub(crate) fn check_state(&self, state: &SignerState) -> Result<()> {
        self.check_state_with(state, None).map(drop)
    }

    fn check_state_with(
        &self,
        state: &SignerState,
        verified_base: Option<Option<&IdentityDoc>>,
    ) -> Result<Option<[u8; 32]>> {
        let checked = self.check_copies_verified(&state.identity)?;
        if matches!(self, Self::FirstAccountPresent { .. }) && !state.before_first_version() {
            return Err(RecordsFault::Invariant("first setup already selected an account").into());
        }
        if matches!(self, Self::Recover { .. }) {
            let owned;
            let base = match verified_base {
                Some(base) => base,
                None => {
                    owned = state
                        .recovery
                        .base
                        .as_ref()
                        .map(|base| stored_identity(base, &state.identity))
                        .transpose()?;
                    owned.as_ref()
                }
            };
            RecoveryEnrollment::check_exclusions_with(state, base, || {
                checked.recovery_exclusions.ok_or_else(|| {
                    RecordsFault::Invariant("recovery flow did not verify exclusions").into()
                })
            })?;
        }
        Ok(checked.signed_hash)
    }

    pub(crate) fn check_copies(&self, identity: &[u8; 32]) -> Result<()> {
        self.check_copies_verified(identity).map(drop)
    }

    fn check_copies_verified(&self, identity: &[u8; 32]) -> Result<FlowVerified> {
        let mut verified = FlowVerified::default();
        match self {
            Self::Enroll { origin, .. } => {
                if !pubky_dispatch_core::records::is_origin(origin) {
                    return Err(RecordsFault::Damaged("invalid enrollment origin").into());
                }
                self.first_creation_at(identity, origin)?;
            }
            Self::FirstAccountPresent {
                origin,
                observation,
            } => {
                let observed = observation
                    .verify(identity, origin)
                    .map_err(SignerError::StoredData)?;
                if observed.body().association == AccountAssociation::Absent {
                    return Err(
                        RecordsFault::Invariant("first setup recorded an absent account").into(),
                    );
                }
            }
            Self::KeyRecover {
                origin,
                enrollment,
                step,
                ..
            } => {
                let (observed, signed) = enrollment.existing(identity, origin)?;
                if let KeyEnrollmentStep::Applied(answer) = step {
                    answer.check(&signed).map_err(SignerError::StoredData)?;
                    if answer.service_key != observed.body().service_key
                        || Some(answer.created) != signed.body().intent.created()
                    {
                        return Err(RecordsFault::Invariant(
                            "another key recovery enrollment result",
                        )
                        .into());
                    }
                }
            }
            Self::Recover { origin, enrollment } => {
                if !pubky_dispatch_core::records::is_origin(origin) {
                    return Err(RecordsFault::Invariant("invalid recovery origin").into());
                }
                match enrollment {
                    RecoveryEnrollment::Preparing { revoked_apps, .. } => {
                        if revoked_apps
                            .windows(2)
                            .any(|ids| matches!(ids, [a, b] if a >= b))
                        {
                            return Err(
                                RecordsFault::Invariant("unordered recovery exclusions").into()
                            );
                        }
                        verified.recovery_exclusions = Some(revoked_apps.clone());
                    }
                    RecoveryEnrollment::Ready {
                        observation,
                        enrollment,
                    } => {
                        let observed = observation
                            .verify(identity, origin)
                            .map_err(SignerError::StoredData)?;
                        let signed = Enrollment::verify(enrollment, identity, origin)
                            .map_err(SignerError::StoredData)?;
                        if signed.body().intent != observed.enrollment_intent()?
                            || signed.body().identity_doc.is_some()
                        {
                            return Err(
                                RecordsFault::Invariant("another recovery enrollment").into()
                            );
                        }
                        verified.recovery_exclusions = Some(signed.revoked_apps().to_vec());
                    }
                }
            }
            Self::Renew {
                account,
                batches,
                doc,
                ..
            } => {
                let checked = stored_identity(doc, identity)?;
                account.check_document(&checked)?;
                for batch in batches {
                    batch.read(identity)?;
                }
                verified.signed_hash = Some(checked.hash());
            }
            Self::TakingOver {
                handover,
                app_id,
                delivery,
            } => {
                handover
                    .verify(identity, app_id)
                    .map_err(SignerError::StoredData)?;
                if let Some(delivery) = delivery {
                    let checked = stored_identity(&delivery.doc, identity)?;
                    verified.signed_hash = Some(checked.hash());
                }
            }
            Self::Deliver {
                account,
                doc,
                backup,
                ..
            } => {
                let checked = stored_identity(doc, identity)?;
                account.check_document(&checked)?;
                if let Some(backup) = backup {
                    backup.verify(identity).map_err(SignerError::StoredData)?;
                }
                verified.signed_hash = Some(checked.hash());
            }
            Self::Erase { account, .. } => account.check()?,
        }
        Ok(verified)
    }
}

/// One signed batch of a renewal or an epoch's completion, and the key bundle parts it stores.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RenewBatch {
    /// The batch, as signed.
    pub(crate) bytes: Bytes,
    /// The key bundle parts it stores (Dispatch wire 3.5).
    pub(crate) parts: Vec<StoredPart>,
}

impl RenewBatch {
    /// Read and authenticate the exact operations this signer kept before sending them.
    pub(crate) fn read(&self, identity: &[u8; 32]) -> Result<Batch> {
        let batch = Batch::from_body(self.bytes.0.clone()).map_err(|_| {
            SignerError::StoredData(pubky_dispatch_core::Error::Invalid(
                "stored renewal batch does not parse".into(),
            ))
        })?;
        for op in batch.ops() {
            SignedOp::verify(op.signed(), identity, identity, None).map_err(|_| {
                SignerError::StoredData(pubky_dispatch_core::Error::Invalid(
                    "stored renewal operation does not verify for the signer".into(),
                ))
            })?;
        }
        Ok(batch)
    }
}

/// Verify an identity document read from the signer's own state or flow.
pub(crate) fn stored_identity(signed: &SignedDoc, identity: &[u8; 32]) -> Result<IdentityDoc> {
    IdentityDoc::verify(signed, identity).map_err(SignerError::StoredData)
}

/// Bytes kept as they were signed, stored in base64url.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct Bytes(
    #[serde(with = "pubky_dispatch_core::enc::serde_b64_vec")] pub(crate) Vec<u8>,
);

/// Delete the records and the flow of `identity`, in one atomic write: once the identity was
/// handed over, or a take-over ended without winning, whose records keep what they signed as
/// spent before this ([`save`]), or a recovery ended before it signed anything (Dispatch spec
/// 12.8). The version spent stays.
pub(crate) async fn delete(store: &mut OwnedStoreHandle, identity: &[u8; 32]) -> Result<()> {
    let ns = signer_namespace(identity);
    let mut batch = WriteBatch::new();
    for key in [STATE_KEY, FLOW_KEY] {
        batch.delete(&ns, key).map_err(RecordsFault::WriteRefused)?;
    }
    store.commit(batch).await?;
    Ok(())
}

/// Have `batch` keep every version that `state` signed as spent. The number never goes down.
/// One that doesn't read stays as it is: nothing says that `state` signed above it, and a
/// lower number would let a hand-over in that is refused while it doesn't read.
async fn keep_spent(
    store: &OwnedStoreHandle,
    batch: &mut WriteBatch,
    state: &SignerState,
) -> Result<()> {
    let kept = match spent(store).await {
        Err(SignerError::Records(_)) => return Ok(()),
        kept => kept?,
    };
    if state.signed_through > kept {
        let ns = signer_namespace(&state.identity);
        batch
            .put(&ns, SPENT_KEY, encode(&state.signed_through)?)
            .map_err(RecordsFault::WriteRefused)?;
    }
    Ok(())
}

/// The highest version signed here by records that are gone or only wait to be deleted, 0 for
/// none.
///
/// The number alone: two bodies at one version need the same number, whatever their
/// generations ([`IdentityDoc::compare`]). Of two numbers, the higher at the lower generation,
/// each is only an older version to whoever holds the other, until one is signed above both
/// numbers at the higher generation or a later one. A generation kept here could also shut
/// hand-overs out for good: the old signer can always sign above a number, but can't raise a
/// generation.
///
/// # Errors
///
/// [`RecordsFault::Damaged`] when it doesn't read; the store's.
pub(crate) async fn spent(store: &OwnedStoreHandle) -> Result<u64> {
    match store.get(SPENT_KEY).await? {
        Some(bytes) => serde_json::from_slice(&bytes)
            .map_err(|_| RecordsFault::Damaged("the spent version doesn't read").into()),
        None => Ok(0),
    }
}

/// New records of `identity` for the install `install`, for a `store` that holds none to go on
/// with. They sign above the version [`spent`] keeps. One that doesn't read counts as none:
/// it never holds back the holder of the identity key, whose calls these records are for.
pub(crate) async fn fresh(
    store: &OwnedStoreHandle,
    identity: [u8; 32],
    install: [u8; 16],
) -> Result<SignerState> {
    let mut state = SignerState::new(identity, install);
    state.signed_through = match spent(store).await {
        Err(SignerError::Records(_)) => 0,
        spent => spent?,
    };
    Ok(state)
}

/// Whether the store holds records for `identity` that a new set-up would replace: any but
/// those of a hand-over that took effect, which are only waiting to be deleted.
pub(crate) async fn set_up(store: &OwnedStoreHandle, identity: &[u8; 32]) -> Result<bool> {
    Ok(load(store, identity)
        .await?
        .is_some_and(|(state, _)| state.handover.handed_over_to.is_none()))
}

/// Read the records and the flow of `identity`; `None` when the store holds none.
pub(crate) async fn load(
    store: &OwnedStoreHandle,
    identity: &[u8; 32],
) -> Result<Option<(SignerState, Option<Flow>)>> {
    let records = read(store, identity).await?;
    let Some(state) = records.state? else {
        if !matches!(records.flow, Ok(None)) {
            return Err(RecordsFault::Incomplete.into());
        }
        return Ok(None);
    };
    let flow = records.flow?;
    let verified_base = state.check_stored_copies_verified()?;
    if let Some(flow) = &flow {
        flow.check_state_with(&state, Some(verified_base.as_ref()))?;
    }
    Ok(Some((state, flow)))
}

/// Independently decoded current records, read together while the namespace is owned.
/// A decoded state has the current header and requested identity; its copies are not yet
/// authenticated. Only the explicit confirmed restore may retain it after a copy fails.
pub(crate) struct ReadRecords {
    pub(crate) state: Result<Option<SignerState>>,
    pub(crate) flow: Result<Option<Flow>>,
}

impl ReadRecords {
    /// Refuse the records of another version of the signer, whatever this one makes of the flow
    /// beside the state (Dispatch spec 12.8).
    pub(crate) fn check_version(&self) -> Result<()> {
        match self.state {
            Err(SignerError::Records(RecordsFault::InvalidHeader)) => {
                Err(RecordsFault::InvalidHeader.into())
            }
            _ => Ok(()),
        }
    }

    /// Whether these records, which don't read or verify as a pair, show no more than a first
    /// set-up: no version above `spent`, alarm or removal in what still reads, and a state of
    /// this identity and format version, where its header says (Dispatch spec 12.8).
    pub(crate) fn show_only_a_first_set_up(&self, spent: u64) -> bool {
        let state = match &self.state {
            Ok(Some(state)) => {
                state.before_first_version()
                    && state.signed_through <= spent
                    && state.recovery.base.is_none()
                    && gate::refusal(state).is_none()
                    && state.revoked().next().is_none()
                    && state.epoch_through == 0
            }
            Ok(None) => true,
            Err(error) => !matches!(
                error,
                SignerError::Records(RecordsFault::InvalidHeader | RecordsFault::OtherIdentity)
            ),
        };
        state
            && matches!(
                &self.flow,
                Err(_) | Ok(None | Some(Flow::Enroll { .. } | Flow::FirstAccountPresent { .. }))
            )
    }
}

/// The one member every version of the state holds in the same form, read before anything else:
/// a later version may change every other one.
#[derive(Debug, Deserialize)]
struct StateVersion {
    v: u32,
}

/// Whose state it is, read before the rest of a state of this version.
#[derive(Debug, Deserialize)]
struct StateIdentity {
    identity: [u8; 32],
}

/// Whether `bytes` starts with a JSON object (`{` after optional JSON whitespace).
///
/// `serde_json` accepts positional JSON arrays for structs, while the single-member
/// [`StateVersion`] header check rejects multi-element arrays before decoding the full state.
/// Restricting the single-pass fast path to inputs beginning with `{` keeps valid objects on
/// the fast path while preserving the exact header-check rejection and error precedence for
/// non-object inputs.
fn starts_with_json_object(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .copied()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        == Some(b'{')
}

fn check_state_header(bytes: &[u8], identity: &[u8; 32]) -> Result<()> {
    let StateVersion { v } = decode(bytes, SignerRecord::State)?;
    if v != SCHEMA_VERSION {
        return Err(RecordsFault::InvalidHeader.into());
    }
    let owner: StateIdentity = decode(bytes, SignerRecord::State)?;
    if &owner.identity != identity {
        return Err(RecordsFault::OtherIdentity.into());
    }
    Ok(())
}

fn decode_state(bytes: &[u8], identity: &[u8; 32]) -> Result<SignerState> {
    let state = if starts_with_json_object(bytes) {
        match decode::<SignerState>(bytes, SignerRecord::State) {
            Ok(state) => {
                if state.v != SCHEMA_VERSION {
                    return Err(RecordsFault::InvalidHeader.into());
                }
                if &state.identity != identity {
                    return Err(RecordsFault::OtherIdentity.into());
                }
                state
            }
            Err(full_err) => {
                check_state_header(bytes, identity)?;
                return Err(full_err);
            }
        }
    } else {
        check_state_header(bytes, identity)?;
        decode(bytes, SignerRecord::State)?
    };
    if !state.alerts_numbered() {
        return Err(RecordsFault::Invariant("the stored alerts aren't numbered").into());
    }
    if !state.withheld_removals_kept_apart() {
        return Err(RecordsFault::Invariant(
            "the stored removals held apart aren't in order or are kept too",
        )
        .into());
    }
    Ok(state)
}

pub(crate) async fn read(store: &OwnedStoreHandle, identity: &[u8; 32]) -> Result<ReadRecords> {
    if store.namespace() != signer_namespace(identity) {
        return Err(RecordsFault::Invariant("another store namespace").into());
    }
    let bytes = store.get(STATE_KEY).await?;
    let flow = store.get(FLOW_KEY).await?;
    let state = bytes
        .map(|bytes| decode_state(&bytes, identity))
        .transpose();
    let flow = flow
        .map(|bytes| decode(&bytes, SignerRecord::Flow))
        .transpose();
    Ok(ReadRecords { state, flow })
}

/// The alerts of the records a write replaces, and their numbers: what the write numbers its
/// own alerts against.
#[derive(Deserialize)]
struct StoredAlerts {
    install: [u8; 16],
    alerts: Vec<Alert>,
    alert_numbers: Vec<u64>,
    next_alert_number: u64,
}

/// Commit the records and the flow together, in one atomic write. Before writing, it numbers
/// `state`'s alerts against the records it replaces, when they are the same install's, and
/// so takes `state` by `&mut`: the caller keeps the state as written. Every write drops the
/// claims the records no longer hold ([`SignerState::holds`]), whichever step ended them, and
/// keeps the hash of the version `flow` holds. The write that leaves only the records' deletion
/// keeps the versions they signed as spent, so from then on nothing needs those records: a new
/// set-up may replace them, and [`delete`] may delete them.
pub(crate) async fn save(
    store: &mut OwnedStoreHandle,
    state: &mut SignerState,
    flow: Option<&Flow>,
) -> Result<()> {
    save_checked(store, state, flow, None).await
}

/// As [`save`], reusing `preverified` documents from [`SignerState::prune_unreferenced_verified`]
/// when `flow` is `None`.
pub(crate) async fn save_checked(
    store: &mut OwnedStoreHandle,
    state: &mut SignerState,
    flow: Option<&Flow>,
    preverified: Option<&VerifiedDocs>,
) -> Result<()> {
    debug_assert!(preverified.is_none() || flow.is_none());
    state.drop_unheld_claims();
    // Numbered against the records this write replaces, when they are this install's: an
    // alert they hold keeps its number, and the counter never goes below theirs, whatever
    // the state was built from. A later occurrence of an alert a host cleared can then never
    // take the cleared one's number. Records that can't be read give no numbers.
    let stored = store.get(STATE_KEY).await?;
    if let Some(stored) = stored
        .and_then(|bytes| serde_json::from_slice::<StoredAlerts>(&bytes).ok())
        .filter(|stored| stored.install == state.install)
    {
        state.number_alerts_from(
            &stored.alerts,
            &stored.alert_numbers,
            stored.next_alert_number,
        );
    }
    if !state.alerts_numbered() {
        return Err(RecordsFault::Invariant("the alerts to write aren't numbered").into());
    }
    if !state.withheld_removals_kept_apart() {
        return Err(RecordsFault::Invariant(
            "the removals held apart aren't in order or are kept too",
        )
        .into());
    }
    let verified_base = state
        .check_copies_with(preverified, flow.is_some())
        .map_err(|_| {
            RecordsFault::Invariant("the state to write contains an invalid signed copy")
        })?;
    if let Some(flow) = flow {
        let signed_hash = flow
            .check_state_with(state, Some(verified_base.as_ref()))
            .map_err(|_| {
                RecordsFault::Invariant("the flow to write contains an invalid signed copy")
            })?;
        if let Some(hash) = signed_hash {
            state.signed_last = Some(hash);
        }
    }
    let ns = signer_namespace(&state.identity);
    let mut batch = WriteBatch::new();
    batch
        .put(&ns, STATE_KEY, encode(state)?)
        .map_err(RecordsFault::WriteRefused)?;
    match flow {
        Some(flow) => batch
            .put(&ns, FLOW_KEY, encode(flow)?)
            .map_err(RecordsFault::WriteRefused)?,
        None => batch
            .delete(&ns, FLOW_KEY)
            .map_err(RecordsFault::WriteRefused)?,
    };
    if state.awaits_deletion() {
        keep_spent(store, &mut batch, state).await?;
    }
    store.commit(batch).await?;
    Ok(())
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| RecordsFault::Encode.into())
}

fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8], record: SignerRecord) -> Result<T> {
    // The decoder's message can quote the stored value, which may hold signed records:
    // only the position is kept.
    serde_json::from_slice(bytes).map_err(|e| {
        RecordsFault::Undecodable {
            record,
            line: e.line(),
            column: e.column(),
        }
        .into()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The signer's state, stored under the current format's names.
    #[test]
    fn test_state_stores_the_current_names() {
        let state = SignerState::new([1; 32], [2; 16]);
        let text = String::from_utf8(encode(&state).unwrap()).unwrap();
        assert!(text.contains(r#""dispatch_unconfirmed":false"#), "{text}");
    }

    #[test]
    fn test_state_restore_keeps_alert_numbers_across_filtered_and_merged_alerts() {
        let mut kept = SignerState::new([1; 32], [2; 16]);
        kept.alerts.set_for_test(
            vec![
                Alert::ClockOff,
                Alert::KeyNotInstalled,
                Alert::BackupMissing,
            ],
            vec![7, 2, 5],
            12,
        );

        let mut rebuilt = SignerState::new([1; 32], [2; 16]);
        rebuilt.restore_alerts(&kept);
        assert_eq!(rebuilt.alerts(), [Alert::ClockOff, Alert::BackupMissing]);
        assert_eq!(rebuilt.alerts.numbers(), [7, 5]);
        assert_eq!(rebuilt.alerts.next_number(), 12);

        let mut merged = SignerState::new([1; 32], [2; 16]);
        merged.alert(Alert::RecordsReplaced);
        merged.alert(Alert::BackupMissing);
        merged.merge_restored_alerts(&kept);
        assert_eq!(
            merged.alerts(),
            [
                Alert::RecordsReplaced,
                Alert::BackupMissing,
                Alert::ClockOff
            ]
        );
        assert_eq!(merged.alerts.numbers(), [12, 5, 7]);
        assert_eq!(merged.alerts.next_number(), 13);
    }

    #[test]
    fn test_state_ending_signing_alarms_keeps_each_occurrence_and_numbers_new_alerts() {
        let mut state = SignerState::new([1; 32], [2; 16]);
        let alarm = Alert::Equivocation {
            source: crate::alert::Source::Dispatch,
            version: 4,
        };
        state.alerts.set_for_test(
            vec![Alert::ClockOff, alarm, Alert::ClockOff],
            vec![7, 3, 9],
            12,
        );
        state.alert(Alert::RecordsReplaced);

        state.end_signing_alarms();

        assert_eq!(
            state.alerts(),
            [Alert::ClockOff, Alert::ClockOff, Alert::RecordsReplaced]
        );
        assert_eq!(state.alerts.numbers(), [7, 9, 12]);
        assert_eq!(state.alerts.next_number(), 13);
    }

    /// The records a write replaces number its alerts: a state rebuilt for the same install,
    /// with a fresh counter, can't give a cleared alert's number to a later occurrence.
    #[tokio::test]
    async fn test_state_save_never_lowers_an_installs_alert_numbers() {
        use pubky_dispatch_client::store::{MemoryStore, StoreHandle};
        let store = StoreHandle::new(std::sync::Arc::new(MemoryStore::new()));
        let mut owned = store.acquire(&signer_namespace(&[1; 32])).await.unwrap();
        let (clock, missing) = (Alert::ClockOff, Alert::BackupMissing);
        let fresh = || SignerState::new([1; 32], [2; 16]);

        // Held: the clock alert as 0, the missing backup as 1.
        let mut first = fresh();
        first.alert(clock.clone());
        first.alert(missing.clone());
        first.number_alerts(&fresh());
        save(&mut owned, &mut first, None).await.unwrap();
        assert_eq!(first.alerts.numbers(), [0, 1]);
        // The missing backup is cleared.
        let mut cleared = first.clone();
        cleared.retain_alerts(|alert| *alert != missing);
        cleared.number_alerts(&first);
        save(&mut owned, &mut cleared, None).await.unwrap();

        // Rebuilt with a fresh counter and numbered against itself, it would give the missing
        // backup, raised again, the cleared number 1.
        let mut rebuilt = fresh();
        rebuilt.alert(clock.clone());
        rebuilt.alert(missing.clone());
        rebuilt.number_alerts(&rebuilt.clone());
        assert_eq!(rebuilt.alerts.numbers(), [0, 1]);
        save(&mut owned, &mut rebuilt, None).await.unwrap();
        // Written, the clock alert keeps 0, and the missing backup is a new occurrence.
        assert_eq!(rebuilt.alerts.numbers()[0], 0);
        assert!(
            rebuilt.alerts.numbers()[1] >= 2,
            "{:?}",
            rebuilt.alerts.numbers()
        );
        assert!(rebuilt.alerts.next_number() > rebuilt.alerts.numbers()[1]);

        // Another install's records give no numbers.
        let mut other = SignerState::new([1; 32], [3; 16]);
        other.alert(missing);
        other.number_alerts(&SignerState::new([1; 32], [3; 16]));
        save(&mut owned, &mut other, None).await.unwrap();
        assert_eq!(other.alerts.numbers(), [0]);
    }

    /// Every write drops the claim of an app the records cut off, one a recovery holds apart
    /// from the tombstones included, and keeps the claim of an app they don't.
    #[tokio::test]
    async fn test_state_save_drops_the_claim_of_a_removal_held_apart() {
        use pubky_dispatch_client::store::{MemoryStore, StoreHandle};
        let store = StoreHandle::new(std::sync::Arc::new(MemoryStore::new()));
        let mut owned = store.acquire(&signer_namespace(&[1; 32])).await.unwrap();
        let claim = |app_id: [u8; 16]| PendingClaim {
            request: [app_id[0]; 32],
            app_id,
            cert: [7; 32],
            caps: String::new(),
            plaintext: Vec::new(),
        };
        let (held_apart, kept) = ([4; 16], [5; 16]);
        let mut state = SignerState::new([1; 32], [2; 16]);
        state.revocation.withheld_removals.push(held_apart);
        state.claims = vec![claim(held_apart), claim(kept)];
        assert!(state.cut_off(&held_apart));
        save(&mut owned, &mut state, None).await.unwrap();
        assert_eq!(state.claims, [claim(kept)]);
    }

    /// What a renewal asked is told by the names as signed, one a later version gave included,
    /// so it is judged as `met_by` judges it (Dispatch wire 3.8 "Reductions").
    #[test]
    fn test_state_asked_renewal_compares_the_permission_names_as_signed() {
        use pubky_dispatch_core::{
            keys::{AppKeys, IdentityKey},
            labels::sig,
            records::AppCertBody,
        };
        let key = IdentityKey::from_secret([1; 32]);
        let keys = AppKeys::from_secrets([3; 32], [4; 32]);
        let cert = |permissions: &[&str]| {
            let mut body = AppCertBody::new(
                key.public(),
                keys.signing_public(),
                keys.bundle_public(),
                vec!["notes".into()],
                &[],
                1_000,
                2_000,
            );
            body.permissions = permissions.iter().map(|name| (*name).to_owned()).collect();
            let signed = key.sign_doc(sig::APP_CERT, &[], body.to_json().unwrap());
            AppCert::verify(&signed, &key.public()).unwrap()
        };
        let (plain, later) = (
            cert(&["claims.write"]),
            cert(&["claims.write", "claims.admin"]),
        );
        let app_id = plain.app_id();

        let reduced = AskedRenewal::between(app_id, &later, &plain);
        assert_eq!(reduced.remove_permissions, ["claims.admin"]);
        assert!(reduced.add_permissions.is_empty());
        assert!(reduced.reduction());
        assert!(reduced.met_by(&plain));
        assert!(!reduced.met_by(&later));

        let extended = AskedRenewal::between(app_id, &plain, &later);
        assert_eq!(extended.add_permissions, ["claims.admin"]);
        assert!(!extended.reduction());

        let same = AskedRenewal::between(app_id, &later, &later);
        assert!(same.remove_permissions.is_empty() && same.add_permissions.is_empty());
    }

    #[test]
    fn test_state_ends_an_approval_with_its_own_claim_only() {
        let claim = |request: [u8; 32]| PendingClaim {
            request,
            app_id: [3; 16],
            cert: [7; 32],
            caps: String::new(),
            plaintext: Vec::new(),
        };
        let approval = |request: [u8; 32]| SavedApproval {
            request,
            app_id: [3; 16],
            approved_at: 5,
            step: ApprovalStep::Attempted,
        };
        let mut state = SignerState::new([1; 32], [2; 16]);
        state.approvals = vec![approval([4; 32]), approval([5; 32])];
        // The third was signed for a host that delivers its claims itself.
        state.claims = vec![claim([4; 32]), claim([5; 32]), claim([6; 32])];
        state.end_approvals(|saved| saved.request == [4; 32]);
        assert_eq!(state.approvals, [approval([5; 32])]);
        assert_eq!(state.claims, [claim([5; 32]), claim([6; 32])]);
    }

    #[test]
    fn test_state_round_trips_every_member() {
        let state = SignerState::new([1; 32], [2; 16]);
        assert!(
            !state.ever_published,
            "a new identity's records start unpublished"
        );
        assert_eq!(state.cert_lifetime_ms, DEFAULT_CERT_LIFETIME_MS);
        let read: SignerState = decode(&encode(&state).unwrap(), SignerRecord::State).unwrap();
        assert_eq!(read, state);
    }

    #[test]
    fn test_state_missing_handover_outcome_is_refused() {
        let state = SignerState::new([1; 32], [2; 16]);
        let mut object: serde_json::Value =
            serde_json::from_slice(&encode(&state).unwrap()).unwrap();
        assert!(
            object
                .as_object_mut()
                .unwrap()
                .remove("handover_outcome")
                .is_some()
        );
        let bytes = serde_json::to_vec(&object).unwrap();
        let err = decode::<SignerState>(&bytes, SignerRecord::State).unwrap_err();
        assert!(
            matches!(err, SignerError::Records(RecordsFault::Undecodable { .. })),
            "{err:?}"
        );
    }

    #[test]
    fn test_identity_near_limit_raised_replaced_and_cleared() {
        // The cap a delivery and a move's enrollment share is 256 KiB (Dispatch wire 3.7, 7.1):
        // past three quarters of it the user is told, one alert at a time, with the newest
        // size, and none once the version is smaller again.
        let limit = 256 << 10;
        let near = |bytes: usize| Alert::IdentityNearLimit {
            bytes: bytes as u64,
            limit: limit as u64,
        };
        let mut state = SignerState::new([1; 32], [2; 16]);
        state.note_size(limit * 3 / 4, limit);
        assert!(state.alerts().is_empty());
        state.note_size(limit * 3 / 4 + 1, limit);
        assert_eq!(state.alerts(), [near(limit * 3 / 4 + 1)]);
        state.note_size(limit + 10, limit);
        assert_eq!(state.alerts(), [near(limit + 10)]);
        state.note_size(1_000, limit);
        assert!(state.alerts().is_empty());
    }

    /// A renewal that asked for a permission and a later expiry isn't met by a certificate
    /// that lasts as long but lacks the permission (Dispatch spec 3.2).
    #[test]
    fn test_state_asked_renewal_is_met_only_with_the_permissions_to_add() {
        use pubky_dispatch_core::{
            keys::{AppKeys, IdentityKey},
            labels::sig,
            records::AppCertBody,
        };
        let key = IdentityKey::from_secret([1; 32]);
        let keys = AppKeys::from_secrets([3; 32], [4; 32]);
        let cert = |permissions: &[&str], expires_at: u64| {
            let mut body = AppCertBody::new(
                key.public(),
                keys.signing_public(),
                keys.bundle_public(),
                vec!["notes".into()],
                &[],
                1_000,
                expires_at,
            );
            body.permissions = permissions.iter().map(|name| (*name).to_owned()).collect();
            let signed = key.sign_doc(sig::APP_CERT, &[], body.to_json().unwrap());
            AppCert::verify(&signed, &key.public()).unwrap()
        };
        let (held, wanted) = (cert(&[], 2_000), cert(&["claims.write"], 3_000));
        let asked = AskedRenewal::between(held.app_id(), &held, &wanted);
        assert!(!asked.reduction());
        assert!(!asked.met_by(&cert(&[], 3_000)), "no permission");
        assert!(
            !asked.met_by(&cert(&["claims.write"], 2_500)),
            "expires early"
        );
        assert!(asked.met_by(&wanted));
        // Asked alone, the permission decides.
        let asked = AskedRenewal::between(held.app_id(), &held, &cert(&["claims.write"], 2_000));
        assert!(!asked.met_by(&cert(&[], 3_000)));
        assert!(asked.met_by(&wanted));
    }

    /// Algebra of [`AskedRenewal`]: reductions vs plain renewals, permission-only reductions,
    /// scope hierarchy, and merging contradicting or tightening requests (Dispatch spec 3.2;
    /// wire 3.1, 3.8).
    #[test]
    fn test_state_asked_renewal_algebra() {
        use pubky_dispatch_core::{
            keys::{AppKeys, IdentityKey},
            labels::sig,
            records::AppCertBody,
        };
        let key = IdentityKey::from_secret([1; 32]);
        let keys = AppKeys::from_secrets([3; 32], [4; 32]);
        let cert = |scopes: &[&str], permissions: &[&str], expires_at: u64| {
            let mut body = AppCertBody::new(
                key.public(),
                keys.signing_public(),
                keys.bundle_public(),
                scopes.iter().map(|s| (*s).to_owned()).collect(),
                &[],
                1_000,
                expires_at,
            );
            body.permissions = permissions.iter().map(|name| (*name).to_owned()).collect();
            let signed = key.sign_doc(sig::APP_CERT, &[], body.to_json().unwrap());
            AppCert::verify(&signed, &key.public()).unwrap()
        };

        // Scope reduction stays across a plain expiry extension.
        let held = cert(&["notes", "notes_sync"], &[], 10_000);
        let asked =
            AskedRenewal::between(held.app_id(), &held, &cert(&["notes_sync"], &[], 10_000));
        assert!(asked.reduction());
        assert!(!asked.met_by(&cert(&["notes", "notes_sync"], &[], 20_000)));

        // Scope reduction is judged by the listed certificate: dropping another scope leaves
        // the requested removal unmet until the asked scope is gone.
        let held3 = cert(&["notes", "notes_sync", "notes_tags"], &[], 10_000);
        let asked = AskedRenewal::between(
            held3.app_id(),
            &held3,
            &cert(&["notes_sync", "notes_tags"], &[], 10_000),
        );
        assert!(asked.reduction());
        assert!(!asked.met_by(&cert(&["notes", "notes_sync"], &[], 10_000)));
        assert!(asked.met_by(&cert(&["notes_sync"], &[], 10_000)));

        // Plain scope addition is met only by a certificate holding the added scope.
        let base = cert(&["notes"], &[], 10_000);
        let asked = AskedRenewal::between(
            base.app_id(),
            &base,
            &cert(&["notes", "notes_tags"], &[], 10_000),
        );
        assert!(!asked.reduction());
        assert!(!asked.met_by(&cert(&["notes"], &[], 20_000)));
        assert!(asked.met_by(&cert(&["notes", "notes_tags"], &[], 10_000)));

        // Earlier expiry stays until the certificate expires by then.
        let asked = AskedRenewal::between(base.app_id(), &base, &cert(&["notes"], &[], 3_000));
        assert!(asked.reduction());
        assert!(!asked.met_by(&cert(&["notes"], &[], 6_000)));
        assert!(asked.met_by(&cert(&["notes"], &[], 2_900)));

        // Permission-only removal is a reduction.
        let with_perm = cert(&["notes"], &["claims.read"], 10_000);
        let without_perm = cert(&["notes"], &[], 10_000);
        let asked = AskedRenewal::between(with_perm.app_id(), &with_perm, &without_perm);
        assert!(asked.reduction());
        assert!(!asked.met_by(&with_perm));
        assert!(asked.met_by(&without_perm));

        // Contradicting expiries: the newer request stands.
        let mut asked = AskedRenewal::between(base.app_id(), &base, &cert(&["notes"], &[], 3_000));
        assert!(asked.reduction());
        asked.merge(&AskedRenewal::between(
            base.app_id(),
            &base,
            &cert(&["notes"], &[], 20_000),
        ));
        assert!(!asked.reduction());
        assert!(!asked.met_by(&cert(&["notes"], &[], 15_000)));
        assert!(asked.met_by(&cert(&["notes"], &[], 20_000)));

        // Two earlier expiries add up to the earlier of the two.
        let mut asked = AskedRenewal::between(base.app_id(), &base, &cert(&["notes"], &[], 6_000));
        asked.merge(&AskedRenewal::between(
            base.app_id(),
            &base,
            &cert(&["notes"], &[], 3_000),
        ));
        assert!(asked.reduction());
        assert!(!asked.met_by(&cert(&["notes"], &[], 4_500)));
        assert!(asked.met_by(&cert(&["notes"], &[], 3_000)));

        // Scope hierarchy: a parent name covers its sub-scope, and a sub-scope only itself.
        let sub = cert(&["notes", "notes_sync:work"], &[], 10_000);
        let parent = cert(&["notes", "notes_sync"], &[], 10_000);
        assert!(!AskedRenewal::between(sub.app_id(), &sub, &parent).reduction());
        let drop_parent = AskedRenewal::between(parent.app_id(), &parent, &base);
        assert!(drop_parent.reduction());
        assert!(drop_parent.met_by(&sub));
        let drop_sub = AskedRenewal::between(sub.app_id(), &sub, &base);
        assert!(drop_sub.reduction());
        assert!(!drop_sub.met_by(&parent));
        assert!(drop_sub.met_by(&base));

        // Asking a scope back drops it from `remove` while earlier expiries still tighten.
        let mut asked =
            AskedRenewal::between(held.app_id(), &held, &cert(&["notes_sync"], &[], 3_000));
        let extended = cert(&["notes_sync"], &[], 8_000);
        assert!(!asked.met_by(&extended));
        asked.merge(&AskedRenewal::between(
            held.app_id(),
            &extended,
            &cert(&["notes", "notes_sync"], &[], 2_000),
        ));
        assert!(asked.reduction());
        assert!(!asked.met_by(&cert(&["notes", "notes_sync"], &[], 2_500)));
        assert!(asked.met_by(&cert(&["notes", "notes_sync"], &[], 2_000)));
    }

    #[test]
    fn test_decode_state_single_pass_preserves_header_identity_and_error_precedence() {
        let identity = [1; 32];
        let state = SignerState::new(identity, [2; 16]);
        let valid_bytes = encode(&state).unwrap();
        assert_eq!(decode_state(&valid_bytes, &identity).unwrap(), state);

        // Wrong identity on a valid v1 state -> OtherIdentity.
        let other_id = [9; 32];
        assert!(matches!(
            decode_state(&valid_bytes, &other_id),
            Err(SignerError::Records(RecordsFault::OtherIdentity))
        ));

        // Future schema version with missing fields and non-array identity -> InvalidHeader.
        let mut future: serde_json::Value = serde_json::from_slice(&valid_bytes).unwrap();
        future["v"] = serde_json::json!(SCHEMA_VERSION + 1);
        future["identity"] = serde_json::json!("in another form");
        future.as_object_mut().unwrap().remove("alerts");
        let future_bytes = serde_json::to_vec(&future).unwrap();
        assert!(matches!(
            decode_state(&future_bytes, &identity),
            Err(SignerError::Records(RecordsFault::InvalidHeader))
        ));

        // Future schema version with otherwise valid v1 fields -> InvalidHeader (not OtherIdentity).
        let mut future_valid: serde_json::Value = serde_json::from_slice(&valid_bytes).unwrap();
        future_valid["v"] = serde_json::json!(SCHEMA_VERSION + 1);
        let future_valid_bytes = serde_json::to_vec(&future_valid).unwrap();
        assert!(matches!(
            decode_state(&future_valid_bytes, &other_id),
            Err(SignerError::Records(RecordsFault::InvalidHeader))
        ));

        // Damaged v1 state belonging to another identity -> OtherIdentity (not Undecodable).
        let mut other_damaged: serde_json::Value = serde_json::from_slice(&valid_bytes).unwrap();
        other_damaged.as_object_mut().unwrap().remove("alerts");
        let other_damaged_bytes = serde_json::to_vec(&other_damaged).unwrap();
        assert!(matches!(
            decode_state(&other_damaged_bytes, &other_id),
            Err(SignerError::Records(RecordsFault::OtherIdentity))
        ));

        // Damaged v1 state belonging to this identity -> Undecodable with exact position.
        assert_eq!(
            decode_state(&other_damaged_bytes, &identity).unwrap_err(),
            decode::<SignerState>(&other_damaged_bytes, SignerRecord::State).unwrap_err()
        );

        // Invalid JSON syntax -> Undecodable at the exact syntax error position.
        let bad_syntax = b"{not json";
        assert_eq!(
            decode_state(bad_syntax, &identity).unwrap_err(),
            decode::<StateVersion>(bad_syntax, SignerRecord::State).unwrap_err()
        );

        // Duplicate `v` key -> Undecodable at the exact duplicate-field error position.
        let dup_v = br#"{"v":1,"v":1}"#;
        assert_eq!(
            decode_state(dup_v, &identity).unwrap_err(),
            decode::<StateVersion>(dup_v, SignerRecord::State).unwrap_err()
        );

        // Leading JSON whitespace before a valid object stays on the normal fast path.
        let mut padded_valid = b" \t\r\n".to_vec();
        padded_valid.extend_from_slice(&valid_bytes);
        assert_eq!(decode_state(&padded_valid, &identity).unwrap(), state);

        // Complete positional JSON array (which serde_json accepts for SignerState directly)
        // must still be rejected by the single-member StateVersion header check.
        struct ObjectValuesInOrder(Vec<serde_json::Value>);
        impl<'de> serde::Deserialize<'de> for ObjectValuesInOrder {
            fn deserialize<D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                struct Visitor;
                impl<'de> serde::de::Visitor<'de> for Visitor {
                    type Value = ObjectValuesInOrder;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a JSON object")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> std::result::Result<Self::Value, A::Error> {
                        let mut values = Vec::new();
                        while let Some((_k, v)) =
                            map.next_entry::<serde::de::IgnoredAny, serde_json::Value>()?
                        {
                            values.push(v);
                        }
                        Ok(ObjectValuesInOrder(values))
                    }
                }
                deserializer.deserialize_map(Visitor)
            }
        }
        let values = serde_json::from_slice::<ObjectValuesInOrder>(&valid_bytes)
            .unwrap()
            .0;
        let positional_array = serde_json::to_vec(&values).unwrap();
        assert_eq!(
            serde_json::from_slice::<SignerState>(&positional_array).unwrap(),
            state
        );
        let expected_array_err =
            decode::<StateVersion>(&positional_array, SignerRecord::State).unwrap_err();
        assert_eq!(
            decode_state(&positional_array, &identity).unwrap_err(),
            expected_array_err
        );
        assert!(matches!(
            expected_array_err,
            SignerError::Records(RecordsFault::Undecodable {
                record: SignerRecord::State,
                ..
            })
        ));
        let mut padded_array = b" \n\t".to_vec();
        padded_array.extend_from_slice(&positional_array);
        assert_eq!(
            decode_state(&padded_array, &identity).unwrap_err(),
            decode::<StateVersion>(&padded_array, SignerRecord::State).unwrap_err()
        );

        // Single-element arrays and other non-object inputs preserve header-check precedence.
        assert!(matches!(
            decode_state(b"[99]", &identity),
            Err(SignerError::Records(RecordsFault::InvalidHeader))
        ));
        assert_eq!(
            decode_state(b"[1]", &identity).unwrap_err(),
            decode::<StateIdentity>(b"[1]", SignerRecord::State).unwrap_err()
        );
        for non_object in [b"null".as_slice(), b"123", b"\"str\"", b"[]"] {
            assert_eq!(
                decode_state(non_object, &identity).unwrap_err(),
                decode::<StateVersion>(non_object, SignerRecord::State).unwrap_err()
            );
        }
    }

    #[test]
    fn test_flow_check_state_skips_recovery_base_for_non_recover_flows() {
        let identity = [1; 32];
        let mut damaged_base = SignerState::new(identity, [2; 16]);
        damaged_base.recovery.base = Some(SignedDoc::from_parts(b"bad", &[0; 64]));
        let erase = Flow::Erase {
            account: Service {
                origin: "https://dispatch.example".to_owned(),
                service_key: [3; 32],
                limits: Limits::default(),
                created: 1,
            },
            unpublished: false,
            reminded: Vec::new(),
            unanswered: false,
            first_404_ms: None,
            shown: None,
        };
        assert!(erase.check_state(&damaged_base).is_ok());
    }

    #[test]
    fn test_recovery_enrollment_check_exclusions_checks_missing_base_before_signature() {
        use pubky_dispatch_core::{
            keys::IdentityKey,
            labels::sig,
            records::{IdentityBody, Inbox},
        };
        let key = IdentityKey::from_secret([7; 32]);
        let install = [2; 16];
        let origin = "https://dispatch.example";
        let service_key = [3; 32];
        let body = IdentityBody::first(
            key.public(),
            install,
            Inbox::new(origin, service_key),
            IdentityPolicy::default(),
        );
        let signed = key.sign_doc(sig::IDENTITY, &[], body.to_json().unwrap());
        let mut state = SignerState::new(key.public(), install);
        state.newest = Some(Newest {
            doc: signed,
            account: Some(Service {
                origin: origin.to_owned(),
                service_key,
                limits: Limits::default(),
                created: 1,
            }),
            prev: None,
            published: true,
            delivered_at: Some(1),
        });
        state.recovery.base = None;
        let ready = RecoveryEnrollment::Ready {
            observation: CarriedAccountObservation {
                body: b"bad-obs".to_vec(),
                sig: [0; 64],
                request_timestamp: "1970-01-01T00:00:00Z".to_owned(),
                request_signature: [0; 64],
            },
            enrollment: SignedDoc::from_parts(b"bad-enroll", &[0; 64]),
        };
        let err = ready.check_exclusions(&state, origin).unwrap_err();
        assert!(
            matches!(
                err,
                SignerError::Records(RecordsFault::Invariant("a recovery enrollment has no base"))
            ),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn test_save_checked_with_preverified_matches_full_save_including_recovery_base() {
        use std::sync::Arc;

        use pubky_dispatch_client::store::{MemoryStore, StoreHandle};
        use pubky_dispatch_core::{
            keys::IdentityKey,
            labels::sig,
            records::{IdentityBody, Inbox},
        };
        let key = IdentityKey::from_secret([5; 32]);
        let install = [4; 16];
        let origin = "https://dispatch.example";
        let service_key = [6; 32];
        let service = Service {
            origin: origin.to_owned(),
            service_key,
            limits: Limits::default(),
            created: 10,
        };
        let body = IdentityBody::first(
            key.public(),
            install,
            Inbox::new(origin, service_key),
            IdentityPolicy::default(),
        );
        let signed = key.sign_doc(sig::IDENTITY, &[], body.to_json().unwrap());
        let mut state = SignerState::new(key.public(), install);
        state.service = Some(service.clone());
        state.newest = Some(Newest {
            doc: signed.clone(),
            account: Some(service),
            prev: None,
            published: true,
            delivered_at: Some(10),
        });
        state.recovery.base = Some(signed);

        let mut baseline = state.clone();
        let verified = state.prune_unreferenced_verified().unwrap();

        // Preverified copy checks reject any drift in newest or recovery_base bytes.
        let mut drifted_newest = state.clone();
        drifted_newest.newest.as_mut().unwrap().doc = SignedDoc::from_parts(b"tampered", &[0; 64]);
        assert!(matches!(
            drifted_newest.check_copies_with(Some(&verified), false),
            Err(SignerError::Records(RecordsFault::Invariant(
                "missing verified newest copy"
            )))
        ));
        let mut drifted_base = state.clone();
        drifted_base.recovery.base = Some(SignedDoc::from_parts(b"tampered", &[0; 64]));
        assert!(matches!(
            drifted_base.check_copies_with(Some(&verified), false),
            Err(SignerError::Records(RecordsFault::Invariant(
                "missing verified recovery base"
            )))
        ));

        let ns = signer_namespace(&key.public());
        let store_fast = StoreHandle::new(Arc::new(MemoryStore::new()));
        let mut owned_fast = store_fast.acquire(&ns).await.unwrap();
        save_checked(&mut owned_fast, &mut state, None, Some(&verified))
            .await
            .unwrap();

        let store_full = StoreHandle::new(Arc::new(MemoryStore::new()));
        let mut owned_full = store_full.acquire(&ns).await.unwrap();
        baseline.prune_unreferenced().unwrap();
        save(&mut owned_full, &mut baseline, None).await.unwrap();

        assert_eq!(state, baseline);
        assert_eq!(
            owned_fast.get(STATE_KEY).await.unwrap(),
            owned_full.get(STATE_KEY).await.unwrap()
        );
        assert_eq!(
            owned_fast.get(FLOW_KEY).await.unwrap(),
            owned_full.get(FLOW_KEY).await.unwrap()
        );
    }

    #[test]
    fn test_state_wire_json_key_order_is_exact_v1_layout() {
        let mut state = SignerState::new([1; 32], [2; 16]);
        state.alerts.set_for_test(vec![Alert::ClockOff], vec![3], 4);
        state.recovery.recovering = true;
        state.recovery.lost_generation = Some(2);
        state.recovery.homeserver_copy_waived = true;
        state.recovery.origin = Some("https://dispatch.example".into());
        state.recovery.admission_owed = true;
        state.handover.taking_over = true;
        state.handover.publish_after_backup = true;
        state.handover.outcome = true;
        state.handover.conflict = Some([8; 32]);
        state.handover.handed_over_to = Some([9; 16]);
        state.revocation.tombstones.push([5; 16]);
        state.revocation.cleanup.push([6; 16]);
        state.revocation.cleanup.push([11; 16]);
        state.revocation.grant_reminded.push([6; 16]);
        state.revocation.deletion_checks.push([7; 16]);
        state.revocation.withheld_removals.push([10; 16]);

        let bytes = encode(&state).unwrap();
        let raw: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            raw["cleanup"],
            serde_json::to_value([[6u8; 16], [11u8; 16]]).unwrap()
        );
        assert_eq!(
            raw["grant_reminded"],
            serde_json::to_value([[6u8; 16]]).unwrap()
        );
        let round_trip = decode_state(&bytes, &[1; 32]).unwrap();
        assert_eq!(round_trip, state);
        assert_eq!(round_trip.revocation.cleanup, vec![[6; 16], [11; 16]]);
        assert_eq!(round_trip.revocation.grant_reminded, vec![[6; 16]]);
        assert_eq!(encode(&round_trip).unwrap(), bytes);

        // Verify the exact 58 v1 JSON keys in wire order.
        struct KeysInOrder(Vec<String>);
        impl<'de> serde::Deserialize<'de> for KeysInOrder {
            fn deserialize<D: serde::Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                struct Visitor;
                impl<'de> serde::de::Visitor<'de> for Visitor {
                    type Value = KeysInOrder;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a JSON object")
                    }
                    fn visit_map<A: serde::de::MapAccess<'de>>(
                        self,
                        mut map: A,
                    ) -> std::result::Result<Self::Value, A::Error> {
                        let mut keys = Vec::new();
                        while let Some((k, _)) =
                            map.next_entry::<String, serde::de::IgnoredAny>()?
                        {
                            keys.push(k);
                        }
                        Ok(KeysInOrder(keys))
                    }
                }
                deserializer.deserialize_map(Visitor)
            }
        }
        let keys = serde_json::from_slice::<KeysInOrder>(&bytes).unwrap().0;
        let expected = [
            "v",
            "identity",
            "install",
            "service",
            "newest",
            "signed_through",
            "signed_last",
            "tombstones",
            "certs",
            "bundle_parts",
            "clients",
            "managed_by",
            "records_behind",
            "homeserver_other",
            "republish_over",
            "revoking",
            "cleanup",
            "grant_reminded",
            "deletion_checks",
            "backup_owed",
            "backed_up",
            "handing_over",
            "taking_over",
            "publish_after_backup",
            "handover_outcome",
            "handover_conflict",
            "handed_over_to",
            "refused_requests",
            "listed_at",
            "alerts",
            "alert_numbers",
            "next_alert_number",
            "cert_lifetime_ms",
            "untaken_renewals",
            "claims",
            "approvals",
            "dispatch_unconfirmed",
            "epoch_through",
            "rotates_to",
            "time_asked",
            "erased",
            "recovering",
            "recovery_base",
            "lost_generation",
            "homeserver_copy_waived",
            "key_loss",
            "earlier_distrust",
            "generation_seen",
            "user_renewals",
            "asked_renewals",
            "ever_published",
            "recovery_origin",
            "recovery_services",
            "recovery_serving",
            "withheld_removals",
            "due_from",
            "owes_own_version",
            "admission_owed",
        ];
        assert_eq!(keys, expected);
    }

    #[test]
    fn test_asked_renewal_merge_preserves_order_and_resolves_contradictions() {
        let mut base = AskedRenewal {
            app_id: [1; 16],
            remove: vec!["a".into(), "b".into()],
            remove_permissions: vec!["p1".into(), "p2".into()],
            expires_by: Some(1_000),
            add: vec!["c".into()],
            add_permissions: vec!["p3".into()],
            expires_from: None,
        };
        let later = AskedRenewal {
            app_id: [1; 16],
            remove: vec!["b".into(), "c".into(), "d".into()],
            remove_permissions: vec!["p3".into(), "p4".into()],
            expires_by: Some(800),
            add: vec!["a".into(), "e".into()],
            add_permissions: vec!["p1".into(), "p5".into()],
            expires_from: None,
        };
        base.merge(&later);
        assert_eq!(base.remove, ["b", "c", "d"]);
        assert_eq!(base.add, ["a", "e"]);
        assert_eq!(base.remove_permissions, ["p2", "p3", "p4"]);
        assert_eq!(base.add_permissions, ["p1", "p5"]);
        assert_eq!(base.expires_by, Some(800));
        assert_eq!(base.expires_from, None);

        let extend = AskedRenewal {
            app_id: [1; 16],
            remove: Vec::new(),
            remove_permissions: Vec::new(),
            expires_by: None,
            add: Vec::new(),
            add_permissions: Vec::new(),
            expires_from: Some(2_000),
        };
        base.merge(&extend);
        assert_eq!(base.expires_by, None);
        assert_eq!(base.expires_from, Some(2_000));
    }
}
