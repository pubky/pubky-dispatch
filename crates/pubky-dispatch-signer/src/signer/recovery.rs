//! A provider loss (Dispatch spec 12.6 steps 1 and 2; Dispatch wire 3.3, 3.7, 7.4.2, 7.4.14): the
//! signer enrolls at a service, the lost one's operator or another, and delivers there the
//! next generation's `identity.json`, which declares the generation it served lost.
//!
//! [`Signer::declare_provider_loss`] checks the copies, commits the declaration as a flow,
//! then:
//!
//! 1. enrolls at the service, naming every App ID it revoked or saw depart that the version
//!    it delivers doesn't list, so the service refuses them from the start although no
//!    export reaches it;
//! 2. signs the version, built on the newest this install signed, one in flight to the lost
//!    service included: the next generation, `recovery_from` the lost one, naming the
//!    service and the key its enrollment answered, at a higher version, with the same
//!    `data_epoch`, every `service_keys` entry of a lost generation left out, and every
//!    reduction whose closing is owed closed at the time it signs, plus the clock tolerance,
//!    since the lost service can't take the closing; cooperative renewals stay open;
//! 3. delivers it with `prev` `null`, as a new account's first document, which a recovery in
//!    place takes too, whatever version the service holds; writes its backup before, and
//!    publishes it after, as every version;
//! 4. completes there every revocation that version still lists the app of, a removal with
//!    its own rotation, as at any service;
//! 5. when none of the apps it lists holds `lists.manage`, ends the staged admission the
//!    recovery started (`POST /recovery/admission`), since no upload could, and reads
//!    `GET /apps` back to see it ended. An app whose certificate this install doesn't hold
//!    may hold it, so then the wait stays, for the user to end
//!    ([`Signer::end_staged_admission`]).
//!
//! Each step is resumed after a failure or a crash, the enrollment and the version sent again
//! with their bytes. Until the service takes the version, the user may declare the loss
//! again, at that service or another: the new declaration replaces the one in progress, and
//! its version is higher. The declaration is allowed while an alarm is held, at an erased
//! account, and during an erasure, which it ends, the lost account counting as erased: a
//! provider loss is the way out of each. It is refused while the records are behind, while
//! another install signs, and during a hand-over or a take-over.

use pubky_dispatch_core::enc::random_bytes;
use pubky_dispatch_core::records::{
    AccountAssociation, AccountObservation, CLOCK_TOLERANCE_MS, Enrollment, EnrollmentBody,
    IDENTITY_PATH, IdentityBody, IdentityDoc, IdentityPolicy, Inbox,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;

use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::client::answers::AppsAnswer;

use super::clients::{RequestClient, Target};
use super::erasure::withdraw_reminders;
use super::key_recovery::unavailable;
use super::revocation::UserConfirmed;
use super::{Signer, Verdict, answers_binding, check_discovered_key, gate, restore};
use crate::alert::{Alert, Source};
use crate::error::{KeyRecoveryStop, RecordsFault, Refusal, Result, SignerError};
use crate::state::{self, DeliverStep, Flow, RecoveryEnrollment, Service, SignerState};

/// How many times in all a run sends a recovery's enrollment, the same bytes each time,
/// before its failure is shown (Dispatch wire 7.4.1).
const ENROLL_TRIES: u32 = 3;

impl Signer {
    /// Declare the service the identity is enrolled at lost, and recover at the service at
    /// `origin`: the same operator's or another's (Dispatch spec 12.6 step 1). Shown and
    /// confirmed by the user, since apps then rebuild their state there. Returns the version
    /// that starts the new generation, once delivered and published.
    ///
    /// Declaring it again before the service takes that version, at the same service or
    /// another, replaces the recovery in progress: for an origin that never answers, or a
    /// service that refused the version ([`crate::SignerStatus::RecoveryRefused`]). Its
    /// enrollment also refuses the unlisted App IDs a backup read during the recovery shows
    /// removed, unless the enrollment or the version can't fit their caps with them: then it
    /// goes ahead without any of them, as a declaration that read no backup (Dispatch wire
    /// 3.13).
    ///
    /// # Errors
    ///
    /// [`Refusal::NotSetUp`] before the first version; [`SignerError::NotNamed`],
    /// [`Refusal::RecordsBehind`], [`Refusal::HandingOver`] and [`Refusal::TakingOver`], as
    /// the spec's "who may declare it" asks, also when the signer backup or the Homeserver's
    /// `identity.json` shows one of them; [`Refusal::FlowInProgress`] during a first
    /// enrollment or a take-over, and until a delivery of the version naming this install that
    /// a restore owes has won or been refused for good, outside a recovery it restored, which [`Signer::resume`] signs
    /// or delivers first ([`Signer::declare_provider_loss_with_key`] stays open), unless that version is signed and
    /// the version in force names this install, when the recovery is built on it; [`Refusal::IdentityTooLarge`] for a version naming
    /// `origin`, or its enrollment, that the cap can't take with the records alone; an origin that isn't a Dispatch origin; otherwise as
    /// [`Signer::resume`], with the recovery kept and resumed there. Declared again at the
    /// service its version is in flight to, the recovery goes on there, as
    /// [`Signer::resume`] would. [`Refusal::HomeserverCopyMissing`] or
    /// [`Refusal::HomeserverCopyUnreadable`] when the Homeserver's `identity.json` is
    /// missing, where the records don't explain it, or doesn't verify:
    /// [`Signer::declare_provider_loss_confirming_records`] is the way past either.
    pub async fn declare_provider_loss(
        &mut self,
        origin: &str,
        _confirmed: UserConfirmed,
    ) -> Result<IdentityDoc> {
        self.declare_loss(origin, false).await
    }

    /// [`Signer::declare_provider_loss`], once the user has also confirmed that no other
    /// install signs for the identity, when the Homeserver's `identity.json` is missing or
    /// doesn't verify ([`Refusal::HomeserverCopyMissing`],
    /// [`Refusal::HomeserverCopyUnreadable`]): that copy is what names the signer while the
    /// lost service can't be asked (Dispatch spec 12.6 step 1, 4.3), so without it the user's
    /// word stands in. A copy that verifies is judged as for every declaration.
    ///
    /// # Errors
    ///
    /// As [`Signer::declare_provider_loss`], but for those two refusals.
    pub async fn declare_provider_loss_confirming_records(
        &mut self,
        origin: &str,
        _confirmed: UserConfirmed,
    ) -> Result<IdentityDoc> {
        self.declare_loss(origin, true).await
    }

    /// The declaration (the module's doc), `records_confirmed` when the user confirmed this
    /// install's records stand without the Homeserver's copy.
    async fn declare_loss(&mut self, origin: &str, records_confirmed: bool) -> Result<IdentityDoc> {
        self.refresh().await?;
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        // Who may declare it: the recovery's gate, before anything is read or signed. A
        // restore's own version, signed and in flight, is what the recovery is built on.
        let own_version_signed = match &self.flow {
            Some(Flow::Deliver { doc, .. }) => {
                let in_flight = state::stored_identity(doc, &self.state.identity)?;
                in_flight.body().signer == self.state.install
                    && in_flight.generation() == newest.generation()
                    && in_flight.version() > newest.version()
            }
            _ => false,
        };
        let step = gate::Step::DeclaresLoss { own_version_signed };
        if let Some(refused) = gate::recovery_refusal(&self.state, step)? {
            return Err(refused);
        }
        if matches!(
            self.flow,
            Some(Flow::Enroll { .. } | Flow::TakingOver { .. })
        ) {
            return Err(Refusal::FlowInProgress.into());
        }
        // A recovery version already in flight to this origin continues unchanged. Only an
        // enrollment-only continuation may be ended by this explicit authorization while
        // its remote outcome remains unknown (Dispatch account binding 3).
        // Declared again at a service an earlier declaration enrolled at: one that took that
        // version serves it, so it is read first under the key it was answered with.
        // The backup is judged first: an install that took over shows there, and its version
        // must never be superseded by an earlier one the pre-read would take.
        let goes_to = self.recovery_goes_to(origin);
        // What a backup read here adds is kept at once, but an App ID an enrollment in
        // progress can't refuse is held apart, for the enrollment this declaration starts
        // ([`Signer::keep_removals`]; Dispatch spec 12.6 step 1, 12.8). Nothing is sent: the
        // service here may be the one declared lost.
        // Every read's is kept: a later read lacking what an earlier one showed takes
        // nothing away (Dispatch wire 3.13).
        let mut kept = Vec::new();
        if !goes_to && let Some(read) = self.read_backup_copy().await? {
            self.keep_removals(read.clone()).await?;
            kept.push(read);
        }
        let held_apart = !self.state.withheld_removals.is_empty();
        if goes_to || self.taken_under_an_earlier_key(origin, false).await? {
            // A recovery delivered under an earlier key ends the enrollment that couldn't
            // refuse what a read here, or an earlier one, held apart: the records keep it
            // apart, and the backup written with that version is written again to revoke it
            // (Dispatch spec 12.8; wire 3.13).
            if held_apart
                && !self.state.backup_owed
                && !matches!(self.flow, Some(Flow::Recover { .. }))
            {
                let mut state = self.state.clone();
                state.backup_owed = true;
                self.commit(state, self.flow.clone()).await?;
            }
            self.resume().await?;
            self.complete_listed_revocations().await?;
            return self
                .state
                .newest_doc()?
                .ok_or(SignerError::Records(RecordsFault::Invariant(
                    "the recovery's version is gone",
                )));
        }
        // Taken before the checks below, which may end a flow in progress.
        let base = self.recovery_base()?.ok_or(Refusal::NotSetUp)?;
        // The copies the lost service can't be asked about: the backup and the Homeserver's
        // `identity.json` show another install that took over, or records behind (Dispatch
        // spec 4.3). Another body there at the mark is an alarm, which the recovery passes,
        // and its version waits for the user to clear it before it is published.
        if let Some(read) = self.read_backup_copy().await? {
            self.keep_removals(read.clone()).await?;
            kept.push(read);
        }
        let waived = self
            .check_homeserver_copy(&newest, records_confirmed)
            .await?;
        // A version the cap can't take is refused before anything is sent: the origin is in
        // it, and the service's key is as long whatever it is. What the backup reads added
        // goes into the records committed with the enrollment, which refuses those App IDs
        // too, when the enrollment and the version still fit with them. When they don't, the
        // declaration goes ahead without them, as one that read no backup: refusing it would
        // leave a holder whose service is gone unable to move. Only records that don't fit
        // by themselves are refused. The state measured is the state committed (Dispatch
        // spec 12.6 step 1; wire 3.7).
        let lost = self.lost_generation(Some(&base))?;
        let until = self.env.clock.now_ms().saturating_add(CLOCK_TOLERANCE_MS);
        let mut merged = self.state.clone();
        for read in kept {
            read.keep_in(&mut merged)?;
        }
        // With those an earlier read held apart, all or none (Dispatch spec 12.6 step 1).
        let withheld = std::mem::take(&mut merged.withheld_removals);
        restore::keep_found_removals(&mut merged, &newest, &withheld, &[]);
        let mut state =
            match self.recovery_body_in(&merged, Some(&base), lost, origin, [0; 32], until) {
                Ok(_) => merged,
                Err(SignerError::Refused(Refusal::IdentityTooLarge { .. }))
                    if merged != self.state =>
                {
                    self.recovery_body_in(&self.state, Some(&base), lost, origin, [0; 32], until)?;
                    self.state.clone()
                }
                Err(error) => return Err(error),
            };
        // The App IDs to refuse from the start, but those the version still lists: a
        // revocation not signed into a version yet is completed at the service once it
        // took the recovery's version, which can't also rotate (Dispatch spec 12.6 step 1).
        let mut revoked: Vec<[u8; 16]> = state
            .tombstones
            .iter()
            .copied()
            .filter(|app| base.listed_cert(app).is_none())
            .collect();
        revoked.sort_unstable();
        revoked.dedup();
        if !pubky_dispatch_core::records::is_origin(origin) {
            return Err(SignerError::InvalidData(
                pubky_dispatch_core::Error::Invalid(
                    "Dispatch wire 3.7: invalid recovery origin".into(),
                ),
            ));
        }
        let enrollment = RecoveryEnrollment::Preparing {
            nonce: random_bytes()?,
            policy: newest.body().policy,
            revoked_apps: revoked,
        };
        // An erasure ends: the account at the lost service counts as gone, and its reminders
        // for apps still listed are withdrawn (Dispatch spec 12.7). So are those of an erased
        // account's, enrolled again with those apps (Dispatch spec 12.7 step 4).
        self.end_erasure_in(&mut state)?;
        if state.erased {
            let reminded = state.grant_reminded.clone();
            withdraw_reminders(&mut state, &reminded)?;
        }
        state.erased = false;
        state.recovering = true;
        state.recovery_base = Some(base.signed().clone());
        state.lost_generation = Some(lost);
        state.homeserver_copy_waived = waived;
        state.recovery_origin = Some(origin.to_owned());
        let flow = Flow::Recover {
            origin: origin.to_owned(),
            enrollment,
        };
        self.commit(state, Some(flow)).await?;
        self.resume().await?;
        self.complete_listed_revocations().await?;
        self.state
            .newest_doc()?
            .ok_or(SignerError::Records(RecordsFault::Invariant(
                "the recovery's version is gone",
            )))
    }

    /// End the staged admission a recovery started at the service (Dispatch spec 12.6 step 2;
    /// wire 7.4.14), on the user's word: for example once the app that manages kept peers is
    /// gone for good. Owed until `GET /apps` shows the wait ended, and sent again at every
    /// run; `GET /apps` is read first, so a wait that isn't staged, or no recovery, changes
    /// nothing and sends nothing.
    ///
    /// # Errors
    ///
    /// [`Refusal::FlowInProgress`] while a flow is in progress; [`Refusal::Recovering`]
    /// before the recovery's version is delivered; a Dispatch error, the call kept owed for the
    /// next run.
    pub async fn end_staged_admission(&mut self) -> Result<()> {
        self.refresh().await?;
        self.check_named()?;
        if self.flow.is_some() {
            return Err(Refusal::FlowInProgress.into());
        }
        if self.state.recovering {
            return Err(Refusal::Recovering.into());
        }
        let mut state = self.state.clone();
        state.admission_owed = true;
        self.commit(state, None).await?;
        self.end_owed_admission().await
    }

    /// Whether the recovery's already signed version is in flight to `origin`.
    fn recovery_goes_to(&self, origin: &str) -> bool {
        if !self.state.recovering {
            return false;
        }
        match &self.flow {
            Some(Flow::Deliver { .. }) => self
                .state
                .service
                .as_ref()
                .is_some_and(|service| service.origin == origin),
            _ => false,
        }
    }

    /// Whether a service at `origin` an earlier declaration of this recovery enrolled at holds
    /// a version of it, read under each key it answered, but the one pinned now when
    /// `skip_pinned` (Dispatch wire 3.7, 7.4.12): then that is the recovery delivered, under
    /// that key, and the run goes on from there. A read that fails shows nothing, and the
    /// caller goes on as if none was taken.
    pub(super) async fn taken_under_an_earlier_key(
        &mut self,
        origin: &str,
        skip_pinned: bool,
    ) -> Result<bool> {
        if !self.state.recovering {
            return Ok(false);
        }
        let pinned = self
            .state
            .service
            .as_ref()
            .map(|s| s.service_key)
            .filter(|_| skip_pinned);
        let earlier: Vec<Service> = self
            .state
            .recovery_services
            .iter()
            .filter(|s| s.origin == origin && Some(s.service_key) != pinned)
            .cloned()
            .collect();
        let identity = self.state.identity;
        for service in earlier {
            let target = Target {
                origin,
                pinned: Some(service.service_key),
                created: Some(service.created),
                identity,
            };
            let Ok(answer) = RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
                .apps()
                .await
            else {
                continue;
            };
            let copy = answer
                .identity
                .as_ref()
                .and_then(|signed| IdentityDoc::verify(signed, &identity).ok());
            if let Some(copy) = copy.filter(|copy| self.own_recovery_version(copy)) {
                let mut state = self.state.clone();
                state.service = Some(service);
                state.recovery_origin = Some(origin.to_owned());
                self.commit(state, self.flow.clone()).await?;
                self.own_recovery_held(copy).await?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Judge the Homeserver's `identity.json` before a recovery is signed (Dispatch spec 12.6
    /// step 1, 4.3): a copy that verifies, as [`Signer::judge_homeserver`] does, an alarm
    /// passing. One that is missing passes when the records explain it: an erasure, done or
    /// in progress, deleted it, or no version was ever published. An unpublished newest
    /// version explains nothing, since an earlier one was. Otherwise, and for one that
    /// doesn't verify, only with the user's confirmation `records_confirmed`. Returns whether
    /// the copy was waived so.
    async fn check_homeserver_copy(
        &mut self,
        newest: &IdentityDoc,
        records_confirmed: bool,
    ) -> Result<bool> {
        let held = self
            .env
            .homeserver
            .get(IDENTITY_PATH)
            .await
            .map_err(SignerError::Homeserver)?;
        let Some(bytes) = held else {
            let explained = self.state.erased
                || matches!(self.flow, Some(Flow::Erase { .. }))
                || !self.state.ever_published;
            if explained || records_confirmed {
                return Ok(true);
            }
            return Err(Refusal::HomeserverCopyMissing.into());
        };
        let verifies = serde_json::from_slice::<SignedDoc>(&bytes)
            .ok()
            .is_some_and(|signed| IdentityDoc::verify(&signed, &self.state.identity).is_ok());
        if !verifies {
            if records_confirmed {
                return Ok(true);
            }
            return Err(Refusal::HomeserverCopyUnreadable.into());
        }
        match self.judge_homeserver(newest).await {
            Ok(_) | Err(SignerError::Alarm(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The document the recovery builds on: the one kept for a recovery declared already,
    /// else the newest this install signed, the version of a delivery or a renewal in flight
    /// to the lost service included, since that service may have taken it and apps seen it.
    /// `None` for a recovery with the key alone that found no copy anywhere (Dispatch spec
    /// 12.8), and before the first version.
    pub(super) fn recovery_base(&self) -> Result<Option<IdentityDoc>> {
        let identity = self.state.identity;
        if self.state.recovering
            && let Some(base) = &self.state.recovery_base
        {
            return state::stored_identity(base, &identity).map(Some);
        }
        let Some(newest) = self.state.newest_doc()? else {
            return Ok(None);
        };
        let in_flight = match &self.flow {
            Some(Flow::Deliver { doc, .. } | Flow::Renew { doc, .. }) => {
                Some(state::stored_identity(doc, &identity)?)
            }
            _ => None,
        };
        Ok(Some(
            in_flight
                .filter(|doc| {
                    doc.generation() == newest.generation() && doc.version() > newest.version()
                })
                .unwrap_or(newest),
        ))
    }

    /// The generation the recovery declares lost: the one kept for a recovery declared
    /// already, else `base`'s.
    fn lost_generation(&self, base: Option<&IdentityDoc>) -> Result<u64> {
        self.state
            .lost_generation
            .filter(|_| self.state.recovering)
            .or_else(|| base.map(IdentityDoc::generation))
            .ok_or_else(|| RecordsFault::Invariant("a recovery declares no generation lost").into())
    }

    /// The body of the recovery's version on `base`, declaring generation `lost` lost and
    /// naming the service at `origin` and its key `service_key`, with owed reductions closed
    /// at `until` (the module's doc, step 2), measured against the cap. Nothing is signed.
    /// With no `base`, after a recovery with the key alone that found no copy anywhere, it is
    /// a first document in a provider loss's shape (Dispatch spec 12.8, wire 3.3): no app, at
    /// the generation after `lost` and above every version the records spent.
    pub(super) fn recovery_body(
        &self,
        base: Option<&IdentityDoc>,
        lost: u64,
        origin: &str,
        service_key: [u8; 32],
        until: u64,
    ) -> Result<IdentityBody> {
        self.recovery_body_in(&self.state, base, lost, origin, service_key, until)
    }

    /// [`Signer::recovery_body`], built and measured from the records `state`: those about
    /// to be committed with the enrollment that delivers it, whose exclusions it is measured
    /// with (Dispatch spec 12.6 step 1; wire 3.7).
    pub(super) fn recovery_body_in(
        &self,
        state: &SignerState,
        base: Option<&IdentityDoc>,
        lost: u64,
        origin: &str,
        service_key: [u8; 32],
        until: u64,
    ) -> Result<IdentityBody> {
        let generation =
            lost.checked_add(1)
                .ok_or(SignerError::Records(RecordsFault::Invariant(
                    "the generation can't go higher",
                )))?;
        let Some(base) = base else {
            let mut body = IdentityBody::first(
                state.identity,
                state.install,
                Inbox::new(origin, service_key),
                IdentityPolicy::default(),
            );
            body.version = state
                .signed_through
                .checked_add(1)
                .ok_or(SignerError::Records(RecordsFault::Invariant(
                    "the version can't go higher",
                )))?;
            body.generation = generation;
            body.recovery_from = Some(lost);
            return Self::measured_recovery(state, body);
        };
        let owed = self.owed_in(base)?;
        let version = base
            .version()
            .max(state.signed_through)
            .checked_add(1)
            .ok_or(SignerError::Records(RecordsFault::Invariant(
                "the version can't go higher",
            )))?;
        let mut body = base.next_base()?;
        body.version = version;
        body.signer = state.install;
        body.generation = generation;
        body.recovery_from = Some(lost);
        body.inbox = Inbox::new(origin, service_key);
        // Every lost generation's key is left out (wire 3.3): nothing resolves it.
        body.service_keys.retain(|entry| entry.generation > lost);
        for app in &owed {
            body.close_renewals(app, until);
        }
        Self::apply_earlier_distrust(state, &mut body);
        Self::measured_recovery(state, body)
    }

    /// Continue only this recovery's preparation or its signed enrollment. One the service
    /// answers as expired is renewed for the same account, once in a call, so no answer keeps
    /// this one signing ([`Signer::renew_expired_recovery`]).
    pub(super) async fn recover(
        &mut self,
        origin: &str,
        enrollment: &RecoveryEnrollment,
    ) -> Result<()> {
        let RecoveryEnrollment::Ready {
            observation,
            enrollment,
        } = enrollment
        else {
            return self.observe_recovery_account(origin, enrollment).await;
        };
        let observed = observation
            .verify(&self.state.identity, origin)
            .map_err(SignerError::StoredData)?;
        let service_key = observed.body().service_key;
        let mut sent = self
            .enroll_for_recovery(origin, enrollment, service_key)
            .await;
        if matches!(&sent, Err(SignerError::Dispatch(error)) if answers_binding(error, "expired"))
            && let Some(renewed) = self
                .renew_expired_recovery(origin, &observed, enrollment)
                .await?
        {
            sent = self
                .enroll_for_recovery(origin, &renewed, service_key)
                .await;
        }
        let answer = sent?;
        // The enrollment's answer names the key the service signs with from then on: only the
        // one its account discovery showed, which the user confirmed, is followed. Another
        // fails the step, and the recovery is declared again (Dispatch spec 12.6, 12.8).
        check_discovered_key(&answer, service_key)?;
        let base = self.recovery_base()?;
        let lost = self.lost_generation(base.as_ref())?;
        let until = self.env.clock.now_ms().saturating_add(CLOCK_TOLERANCE_MS);
        // The enrollment names no App ID this version lists: both come from `base`.
        let body = self.recovery_body(base.as_ref(), lost, origin, answer.service_key, until)?;
        let key = gate::recovery_key(&self.keyring, &self.state, &self.store)?;
        let doc = IdentityDoc::sign(&key, body)?;
        drop(key);
        let mut state = self.state.clone();
        // An answer naming another key than the one pinned for this service is taken only
        // within a step the user started, this declaration among them, and the new key is
        // shown, never followed silently: the key an enrollment answer names is trusted on
        // first use (Dispatch wire 7.4.1 "Which key signs", spec 12.5).
        if let Some(pinned) = self
            .pinned_for(origin)
            .filter(|pinned| *pinned != answer.service_key)
        {
            state.alert(Alert::ServiceKeyTaken {
                origin: origin.to_owned(),
                pinned,
                service_key: answer.service_key,
            });
        }
        let service = Service {
            origin: origin.to_owned(),
            service_key: answer.service_key,
            limits: answer.limits,
            created: answer.created,
        };
        if !state.recovery_services.contains(&service) {
            state.recovery_services.push(service.clone());
        }
        // In place, the service keeps the one key it served the lost generation with, which
        // its enrollment answers name again (Dispatch wire 3.7, 7.4.1), and the signer checks
        // every answer with that key, the delivery's and its refusal's alike (Dispatch wire
        // 7.4.2 "Which key signs the answer", spec 12.6 step 1). Only where the service
        // changed its key since (Dispatch spec 12.5) does it still serve the lost generation
        // under the key it had, until it takes the version: that key is then kept, read as
        // below. A key kept from an earlier declaration or a restore stays, for whichever
        // origin it was kept for, since only the service at that origin is read under it.
        // Otherwise it is taken from a signed copy of the lost generation naming this origin:
        // the version the recovery builds on, or, when that is a restored recovery's own
        // version, the Homeserver's copy, as the restore takes it (Dispatch wire 3.13). A
        // delivery whose answer shows that key no longer serves drops it.
        state.recovery_serving = match self.state.recovery_serving.clone() {
            Some(kept) => Some(kept),
            None => {
                let earlier = match &base {
                    None => None,
                    Some(base) if base.generation() == lost => {
                        (base.inbox().url == origin).then(|| base.inbox().service_key)
                    }
                    Some(base) => {
                        self.lost_generations_key_on_homeserver(origin, lost, base.version())
                            .await?
                    }
                };
                earlier
                    .filter(|earlier| *earlier != answer.service_key)
                    .map(|service_key| Service {
                        origin: origin.to_owned(),
                        service_key,
                        limits: answer.limits,
                        created: answer.created,
                    })
            }
        };
        state.service = Some(service.clone());
        state.signed_through = state.signed_through.max(doc.version());
        // After a recovery with the key alone the version may name a certificate this install
        // doesn't hold, and no backup of it can be sealed: it is written once the delivery
        // has won, as a racing delivery's is, by the version that drops those certificates
        // (Dispatch spec 12.8). So is one built on a copy another install signed, or on none:
        // it races whatever install signed that copy, and a backup that install wrote is
        // below its version only once it has won.
        let unheld = self.names_unheld(&doc)?
            || base
                .as_ref()
                .is_none_or(|base| base.body().signer != self.state.install);
        state.backup_owed |= unheld;
        let flow = Flow::Deliver {
            account: service,
            doc: doc.signed().clone(),
            prev: None,
            backup: None,
            step: if unheld {
                DeliverStep::BackupWritten
            } else {
                DeliverStep::Signed
            },
        };
        self.commit(state, Some(flow)).await
    }

    /// Select once under the user's recovery authorization, then commit before sending.
    async fn observe_recovery_account(
        &mut self,
        origin: &str,
        enrollment: &RecoveryEnrollment,
    ) -> Result<()> {
        let RecoveryEnrollment::Preparing {
            nonce,
            policy,
            revoked_apps,
        } = enrollment
        else {
            return Err(RecordsFault::Invariant("the recovery was already signed").into());
        };
        enrollment.check_exclusions(&self.state, origin)?;
        let target = Target {
            origin,
            // The explicit recovery permits the selected HTTPS origin's current key
            // (Dispatch spec 12.5-12.6); it never repins an older pending action.
            pinned: None,
            created: None,
            identity: self.state.identity,
        };
        let observation = RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
            .observe_account()
            .await?;
        self.check_found_account(origin, &observation).await?;
        self.keep_recovery_enrollment(origin, *nonce, *policy, revoked_apps.clone(), &observation)
            .await?;
        Ok(())
    }

    /// Before the recovery is signed for the account `observation` shows at `origin`: one these
    /// records don't name may be another install's, which started the lost account again since
    /// the loss was declared. The version it holds and the Homeserver's copies tell, and one
    /// that shows this install's records behind stops the recovery (Dispatch spec 12.6 step 1,
    /// 12.8). Where the discovery shows no account, or one the records name, nothing is asked.
    async fn check_found_account(
        &mut self,
        origin: &str,
        observation: &AccountObservation,
    ) -> Result<()> {
        let found = observation.body();
        let mut named = self
            .state
            .service
            .iter()
            .chain(&self.state.recovery_services);
        if found.association != AccountAssociation::Account
            || named.any(|s| s.origin == origin && Some(s.created) == found.created)
        {
            return Ok(());
        }
        let served = match self.apps_of(origin, observation).await? {
            Ok((_, answer)) => verified_copy(&answer, &self.state.identity),
            // Whose account it is can't be told for now, so nothing is signed for it.
            Err(error) if unavailable(&error) => return Err(error.into()),
            Err(_) => None,
        };
        if self.restores_next {
            return self.check_shown(served.as_ref()).await;
        }
        self.check_recovery_copies().await?;
        match served {
            Some(copy) if self.is_past(&copy)? => self.confirm_copy(Some(copy.signed())).await,
            _ => Ok(()),
        }
    }

    /// Read the Homeserver's copies again, as at the declaration, before the recovery signs
    /// for what its service showed since ([`Signer::check_homeserver_copy`]). A removal the
    /// backup shows is held apart: the enrollment refuses the App IDs the declaration named
    /// (Dispatch account binding 3).
    async fn check_recovery_copies(&mut self) -> Result<()> {
        if let Some(read) = self.read_backup_copy().await? {
            self.keep_removals(read).await?;
        }
        if !self.state.homeserver_copy_waived {
            let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
            self.check_homeserver_copy(&newest, false).await?;
        }
        Ok(())
    }

    /// Before a provider loss that has nothing left to send is handed back by a restore or a
    /// take-over, as after its service refused the version for good: the Homeserver's copies
    /// and the service these records name are asked whether this install still signs (Dispatch
    /// spec 12.8). It changes nothing, and a service that doesn't answer shows nothing.
    pub(super) async fn check_refused_recovery(&self) -> Result<()> {
        let served = match &self.state.service {
            Some(service) => match self.account_client(service)?.apps().await {
                Ok(answer) => verified_copy(&answer, &self.state.identity),
                Err(error) if error.is_creation_conflict() => return Err(error.into()),
                Err(_) => None,
            },
            None => None,
        };
        self.check_shown(served.as_ref()).await
    }

    /// Whether the Homeserver's copies, or `served`, the service's, show this install's records
    /// behind: then [`KeyRecoveryStop::SurveyChanged`], on which the restore or the take-over
    /// that comes next settles who signs. It reads, and writes nothing.
    async fn check_shown(&self, served: Option<&IdentityDoc>) -> Result<()> {
        let held = self.read_published().await?;
        let backup = held.opened.flatten().map(|view| view.identity_doc);
        for copy in backup.iter().chain(&held.published).chain(served) {
            if self.is_past(copy)? {
                return Err(Refusal::KeyRecovery(KeyRecoveryStop::SurveyChanged).into());
            }
        }
        Ok(())
    }

    /// Whether `copy`, which the identity key signed, shows this install's records behind:
    /// another install's version past their mark, or another body at it, or a version of this
    /// install's own above every one they signed.
    fn is_past(&self, copy: &IdentityDoc) -> Result<bool> {
        if copy.body().signer == self.state.install {
            return Ok(copy.version() > self.state.signed_through);
        }
        Ok(matches!(
            self.judge_copy(Some(copy))?,
            Ok(Verdict::Newer) | Err(Alert::Equivocation { .. })
        ))
    }

    /// Sign the recovery's enrollment for the account `observation` shows, and keep both
    /// before anything is sent (Dispatch account binding 3).
    async fn keep_recovery_enrollment(
        &mut self,
        origin: &str,
        nonce: [u8; 16],
        policy: IdentityPolicy,
        revoked_apps: Vec<[u8; 16]>,
        observation: &AccountObservation,
    ) -> Result<SignedDoc> {
        let key = gate::recovery_key(&self.keyring, &self.state, &self.store)?;
        let signed = Enrollment::sign(
            &key,
            EnrollmentBody {
                identity: self.state.identity,
                origin: origin.to_owned(),
                nonce,
                intent: observation.enrollment_intent()?,
                policy,
                identity_doc: None,
                revoked_apps: Some(revoked_apps),
            },
        )?;
        drop(key);
        let flow = Flow::Recover {
            origin: origin.to_owned(),
            enrollment: RecoveryEnrollment::Ready {
                observation: observation.carried().clone(),
                enrollment: signed.signed().clone(),
            },
        };
        self.commit(self.state.clone(), Some(flow)).await?;
        Ok(signed.signed().clone())
    }

    /// Replace the recovery's enrollment `signed`, which its service just answered as
    /// expired, by a new one for the same account, kept before it is sent (Dispatch account
    /// binding 3). Only one that carries an observation expires, a creation or the takeover of
    /// a mark: one for an existing account can still be applied, whatever the answer says.
    /// Only a fresh observation of what the user's declaration selected allows it, `old`:
    /// under the same key and store, with the same association and creation and no erasure
    /// completed since, at a service time that shows the old one expired. The old enrollment
    /// was then never applied and can't be any more. `None` where the observation shows
    /// anything else: the enrollment stays as it is, and the user declares the loss again.
    ///
    /// # Errors
    ///
    /// The signer backup is read again, as at the declaration: one that shows another install
    /// that took over or records behind, or that a later version wrote, stops it, and nothing
    /// is signed. Where the declaration went by the Homeserver's `identity.json`, that copy
    /// must still allow it ([`Signer::check_homeserver_copy`]): it is gone once another install
    /// erased the identity, and nothing is signed for it then.
    async fn renew_expired_recovery(
        &mut self,
        origin: &str,
        old: &AccountObservation,
        signed: &SignedDoc,
    ) -> Result<Option<SignedDoc>> {
        let expired = Enrollment::verify(signed, &self.state.identity, origin)
            .map_err(SignerError::StoredData)?;
        if expired.observation().is_none() {
            return Ok(None);
        }
        let old = old.body();
        let observation = self.discovery(origin, Some(old.service_key)).await??;
        let now = observation.body();
        // The service forgets an erasure after a while, so none is no later one.
        let same = now.store_id == old.store_id
            && now.association == old.association
            && now.created == old.created
            && now.erased_at.is_none_or(|at| Some(at) == old.erased_at);
        if !same || now.observed_at < old.expires_at {
            return Ok(None);
        }
        self.check_recovery_copies().await?;
        let policy = expired.body().policy;
        let revoked_apps = expired.revoked_apps().to_vec();
        self.keep_recovery_enrollment(origin, random_bytes()?, policy, revoked_apps, &observation)
            .await
            .map(Some)
    }

    /// The key the service at `origin` served generation `lost` with, as the Homeserver's
    /// copy of `identity.json` names it: a copy the identity key signed, at that generation,
    /// naming that origin, below version `below` (Dispatch wire 3.13). No other copy gives one.
    pub(super) async fn lost_generations_key_on_homeserver(
        &self,
        origin: &str,
        lost: u64,
        below: u64,
    ) -> Result<Option<[u8; 32]>> {
        let published = self.published_identity().await?;
        Ok(lost_generations_key(
            published.as_ref(),
            origin,
            lost,
            below,
        ))
    }

    /// The Homeserver's copy of `identity.json`, when the identity key signed it.
    pub(super) async fn published_identity(&self) -> Result<Option<IdentityDoc>> {
        let identity = self.state.identity;
        Ok(self
            .env
            .homeserver
            .get(IDENTITY_PATH)
            .await
            .map_err(SignerError::Homeserver)?
            .and_then(|bytes| serde_json::from_slice::<SignedDoc>(&bytes).ok())
            .and_then(|signed| IdentityDoc::verify(&signed, &identity).ok()))
    }

    /// The key this install pinned for the service at `origin`: the enrolled service's, else
    /// the one an earlier declaration's enrollment there answered, the newest first; `None`
    /// for a service it never enrolled at (Dispatch wire 7.4.1).
    fn pinned_for(&self, origin: &str) -> Option<[u8; 32]> {
        self.state
            .service
            .iter()
            .chain(self.state.recovery_services.iter().rev())
            .find(|service| service.origin == origin)
            .map(|service| service.service_key)
    }

    /// Retry with the observed key and the signed body as kept. A bounded run stops on its
    /// error without retiring the continuation (Dispatch account binding 3).
    async fn enroll_for_recovery(
        &mut self,
        origin: &str,
        signed: &SignedDoc,
        service_key: [u8; 32],
    ) -> Result<pubky_dispatch_core::records::EnrollmentAnswer> {
        let identity = self.state.identity;
        let enrollment =
            Enrollment::verify(signed, &identity, origin).map_err(SignerError::StoredData)?;
        let target = Target {
            origin,
            pinned: Some(service_key),
            created: enrollment.body().intent.created(),
            identity,
        };
        let mut sends = 0;
        loop {
            sends += 1;
            let answer = RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
                .enroll(&enrollment)
                .await;
            let error = match self.answered(answer).await? {
                Ok(answer) => return Ok(answer),
                Err(error) => error,
            };
            let refused = matches!(
                error,
                ClientError::BadServiceSignature { status: 400 }
                    | ClientError::Dispatch { status: 400, .. }
            );
            if !refused {
                return Err(error.into());
            }
            if sends >= ENROLL_TRIES {
                return Err(error.into());
            }
        }
    }

    /// Complete at the new service every revocation the recovery's version still lists the
    /// app of (the module's doc, step 4). One that fails stays pending with its alert, and is
    /// completed as any pending revocation is: the recovery itself is done. Only a creation
    /// conflict, or another install it shows, is the error ([`Signer::answered`]).
    pub(super) async fn complete_listed_revocations(&mut self) -> Result<()> {
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        let pending: Vec<[u8; 16]> = self
            .state
            .revoking
            .iter()
            .map(|r| r.app_id)
            .filter(|app| newest.listed_cert(app).is_some())
            .collect();
        if pending.is_empty() {
            return Ok(());
        }
        match self.complete_removals().await {
            Ok(_) => return Ok(()),
            Err(error)
                if error.is_creation_conflict()
                    || matches!(error, SignerError::NotNamed { .. }) =>
            {
                return Err(error);
            }
            Err(_) => {}
        }
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        let mut state = self.state.clone();
        for app_id in pending {
            if newest.listed_cert(&app_id).is_some() {
                let at_dispatch = state.revocation_taken(&app_id);
                state.alert(Alert::RevocationPending {
                    app_id,
                    at_dispatch,
                });
            }
        }
        self.commit(state, self.flow.clone()).await
    }

    /// Whether an app `doc` lists may hold `lists.manage`: its certificate grants it, or
    /// this install doesn't hold its certificate, so it can't tell.
    pub(super) fn listed_may_manage_lists(&self, doc: &IdentityDoc) -> Result<bool> {
        let certs = self.held_certs()?;
        Ok(doc.body().apps.iter().any(|listed| {
            certs
                .iter()
                .find(|cert| cert.hash() == listed.cert)
                .is_none_or(|cert| cert.has_permission(Permission::ListsManage))
        }))
    }

    /// A restore finds `doc`, its backup's version, in force: a recovery's version naming this
    /// install, whether the service took the restore's replay or held it already. That settles
    /// what the restore owes (Dispatch wire 3.13): nothing more is signed, but the backup is
    /// written again before `doc` is published, with the removals and times the restore kept,
    /// so a failed write leaves the older public copy in place. While the records hold an
    /// earlier time to distrust an app `doc` already removes, the version naming this install
    /// stays owed and is signed next with it: the public copy shows that time only then.
    pub(super) fn own_recovery_in_force(state: &mut SignerState, doc: &IdentityDoc) {
        state.backup_owed = true;
        state.publish_after_backup = true;
        state.owes_own_version = !super::revocation::earlier_picks(state, doc).is_empty();
    }

    /// The recovery's version `doc` is delivered (Dispatch spec 12.6 step 1): the account
    /// served from here is the new service's, and what the lost one held against this install
    /// goes, its alarms, an unconfirmed Dispatch and the revocations it took among them, which
    /// are sent to the new service again. An alert for a revocation `doc` completed goes.
    pub(super) fn recovered_in(state: &mut SignerState, doc: &IdentityDoc) {
        state.recovering = false;
        state.recovery_base = None;
        state.lost_generation = None;
        state.homeserver_copy_waived = false;
        state.recovery_origin = None;
        state.recovery_services.clear();
        state.recovery_serving = None;
        // A version naming another install, a restore's from a backup written mid-recovery,
        // leaves the version naming this one owed; `delivered` settles it once that has won.
        if doc.body().signer != state.install {
            state.owes_own_version = true;
        }
        state.dispatch_unconfirmed = false;
        state.alerts.retain(|alert| match alert {
            Alert::Rollback {
                source: Source::Dispatch,
                ..
            }
            | Alert::Equivocation {
                source: Source::Dispatch,
                ..
            }
            | Alert::AccountNotHosted
            | Alert::ServiceHoldsNoAccount => false,
            Alert::RevocationPending { app_id, .. } | Alert::RevocationUnconfirmed { app_id } => {
                doc.listed_cert(app_id).is_some()
            }
            _ => true,
        });
    }

    /// End staged admission, owed after a recovery or asked for by the user, and read it back
    /// (the module's doc, step 5). `GET /apps` is read first, so a wait that ended or a
    /// service with no recovery sends nothing and owes nothing more.
    pub(super) async fn end_owed_admission(&mut self) -> Result<()> {
        let staged = |read: &super::DispatchRead| {
            read.answer
                .recovery
                .as_ref()
                .is_some_and(|r| r.admission_staged)
        };
        if !staged(&self.read_apps().await?) {
            return Ok(());
        }
        let ended = self.service_client()?.recovery_admission().await;
        self.answered(ended).await??;
        if staged(&self.read_apps().await?) {
            return Err(SignerError::InvalidData(
                pubky_dispatch_core::Error::Invalid(
                    "Dispatch wire 7.4.14: admission is still staged after its end".into(),
                ),
            ));
        }
        Ok(())
    }
}

/// The `identity.json` the service's `answer` shows, where the key of `identity` signed it.
fn verified_copy(answer: &AppsAnswer, identity: &[u8; 32]) -> Option<IdentityDoc> {
    let signed = answer.identity.as_ref()?;
    IdentityDoc::verify(signed, identity).ok()
}

/// The key the service at `origin` served generation `lost` with, as `published`, the
/// Homeserver's verified copy, names it: at that generation, naming that origin, below
/// version `below` (Dispatch wire 3.13).
pub(super) fn lost_generations_key(
    published: Option<&IdentityDoc>,
    origin: &str,
    lost: u64,
    below: u64,
) -> Option<[u8; 32]> {
    published
        .filter(|copy| {
            copy.generation() == lost && copy.version() < below && copy.inbox().url == origin
        })
        .map(|copy| copy.inbox().service_key)
}
