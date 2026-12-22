//! Revocations, departures, data-epoch rotations and full-bundle requests (Dispatch spec 3.5,
//! 12.2, 12.3; Dispatch wire 3.3, 3.5, 7.4.11, 7.4.12).
//!
//! A revocation runs in this order, each step one idempotent call:
//!
//! 1. The App ID becomes a tombstone, kept for good, and the revocation is recorded as asked
//!    for, in one commit, before anything is sent.
//! 2. The signer revokes the app at the Dispatch (`POST /apps/{app_id}/revoke`), which stops
//!    serving it at once.
//! 3. It stores, for every other current app, its bundle through the next data epoch, with
//!    its own scopes' keys, completing first an epoch a given-up rotation sent keys for.
//! 4. It delivers and publishes the version that moves the app from `apps` to `removed`, with
//!    `distrust_from` the Dispatch's revocation time or an earlier time the user picked, drops
//!    its open renewals, keeps the closed entries that fit, and raises `data_epoch` by one.
//! 5. It deletes the app's Homeserver record. The signer doesn't revoke the app's Pubky
//!    grants: [`Alert::GrantRevocationOwed`] asks the host to, through the Pubky SDK's grant
//!    manager.
//!
//! A departure, an app's own `leave`, is completed by the same steps 3 to 5 once the signer
//! sees it in `GET /apps`, with the departure time as `distrust_from` (Dispatch spec 12.3); its
//! App ID becomes a tombstone too. So is a revocation the Dispatch shows that this signer didn't
//! ask for, such as one a crash interrupted. One version removes every such app.
//!
//! A full-bundle request (`POST /apps/{app_id}/keys`) is answered with the parts the app
//! lacks for its listed certificate, from epoch 1 to the current one, with `cert.put` first
//! when the app's record carries another certificate; the backup is written again after
//! them, at the same version, so it lists the parts (Dispatch wire 3.5 "Full bundles on
//! request").

use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::client::answers::AppStatus;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{
    IdentityBody, IdentityDoc, ListedApp, RemovedApp, SIGNER_BACKUP_PATH, app_record_path,
    seal_bundle_parts,
};
use pubky_dispatch_core::sig::SignedDoc;

use super::Signer;
use super::clients::Named;
use super::renewal::{Op, keyed, push_parts};
use crate::alert::Alert;
use crate::error::{RecordsFault, Refusal, Result, SignerError};
use crate::state::{self, Flow, RefusedRequest, RenewBatch, Revoking, SignerState, TakenAt};

/// The host's word that it showed the user what a step does and the user confirmed it: a
/// revocation cuts an app off for good (design note, section 5). For a restore, the user's
/// own action that starts it stands for that, with no separate question
/// ([`UserConfirmed::by_own_action`], Dispatch spec 12.8).
#[derive(Clone, Copy, Debug)]
pub struct UserConfirmed(());

impl UserConfirmed {
    /// Made by the host only once the user has seen the consequence and confirmed it, or,
    /// for [`Signer::restore_new`] and [`Signer::restore`], has started that restore.
    #[must_use]
    pub fn shown_and_confirmed() -> Self {
        Self(())
    }

    /// Made by the host for [`Signer::restore_own`], once the user restored the app or signed
    /// in to the identity in it, or over this install's own records that don't read or verify,
    /// and for [`Signer::take_over_signing`], once the user started it. No separate question
    /// is asked for what the call does, a recovery with the key alone and the replacement of
    /// such records included (Dispatch spec 12.8).
    #[must_use]
    pub fn by_own_action() -> Self {
        Self(())
    }
}

impl Signer {
    /// Revoke the listed app `app_id` (Dispatch spec 12.2): at the Dispatch first, then the
    /// rotation and the version that removes it, delivered and published, then its
    /// Homeserver record. `distrust_from`, when given, is an earlier time than the
    /// revocation from which the app's messages are distrusted, after a compromise; a later
    /// one counts as the revocation time. Returns the version that removes it.
    ///
    /// The App ID is kept for good: it is never approved or listed again.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotListed`] for an app the newest `identity.json` doesn't list;
    /// [`Refusal::HandingOver`] or [`Refusal::TakingOver`] while a hand-over or a take-over is
    /// in progress; [`Refusal::FlowInProgress`] while an erasure is, with nothing kept or sent
    /// (Dispatch spec 12.7 step 5); [`Refusal::Recovering`] during a recovery, with the
    /// revocation kept and [`Alert::RevocationPending`] raised: nothing goes to the lost
    /// service, and the new one is sent the revocation once it takes the recovery's version
    /// (Dispatch spec 12.6 step 1); otherwise as [`Signer::resume`]. A revocation cut short goes
    /// on at [`Signer::run_due`]. While an alarm holds signing back, the app is still revoked
    /// at the Dispatch, and the error is the alarm's: the version that removes it waits until the
    /// alarm is cleared.
    ///
    /// A revocation asked for during a recovery, once the recovery's backup was written, is
    /// kept only in this install's records until the recovery completes: a new install
    /// restored from that backup doesn't have it, while a restore in place keeps it, and so
    /// does the backup of a later declaration. The backup isn't written again for it, since
    /// the recovery's delivery sends again, byte for byte, the backup it sealed.
    ///
    /// Before the revocation goes, a backup or a Dispatch's copy that is read and shows a
    /// take-over or records behind stops it. A backup that can't be read, is missing or
    /// doesn't open, and a Dispatch's copy that can't be read or doesn't verify for the
    /// identity, add nothing. With neither copy read, this install goes on with its records
    /// alone (Dispatch spec 12.2), so an install another one took over from can still send a
    /// revocation the user confirmed on it. The Dispatch takes it, since it is a
    /// request of the identity key; the version that removes the app is then the signer's,
    /// dated by the Dispatch's revocation time, and the `distrust_from` picked here isn't used.
    pub async fn revoke(
        &mut self,
        app_id: [u8; 16],
        distrust_from: Option<u64>,
        _confirmed: UserConfirmed,
    ) -> Result<IdentityDoc> {
        self.refresh().await?;
        self.check_named()?;
        // The hand-over was sealed before this revocation: one the Dispatch hadn't taken when it
        // took effect would be lost with these records. The user aborts first, then revokes
        // (Dispatch wire 3.12).
        if let Some(handing) = &self.state.handing_over {
            return Err(Refusal::HandingOver {
                to_app: handing.to_app,
            }
            .into());
        }
        // Nor while taking over: a revocation at the Dispatch can't be undone, and this install
        // isn't the signer until its first delivery has won (Dispatch wire 3.12).
        if self.state.taking_over {
            return Err(Refusal::TakingOver.into());
        }
        // Nor during an erasure, which signs nothing else: an app to cut off meanwhile is the
        // user's to deal with by aborting the erasure, or once it is resolved (Dispatch spec 12.7
        // step 5).
        if matches!(self.flow, Some(Flow::Erase { .. })) {
            return Err(Refusal::FlowInProgress.into());
        }
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        if newest.listed_cert(&app_id).is_none() {
            return Err(Refusal::NotListed.into());
        }
        let mut state = self.state.clone();
        if !state.revoked().any(|kept| *kept == app_id) {
            state.tombstones.push(app_id);
        }
        let held = state.revoking.iter().find(|r| r.app_id == app_id);
        let (revoked_at, taken_at) = (
            held.and_then(|r| r.revoked_at),
            held.and_then(|r| r.taken_at.clone()),
        );
        let distrust_from = match (held.and_then(|r| r.distrust_from), distrust_from) {
            (Some(earlier), Some(retry)) => Some(earlier.min(retry)),
            (earlier, retry) => earlier.or(retry),
        };
        state.revoking.retain(|r| r.app_id != app_id);
        state.revoking.push(Revoking {
            app_id,
            distrust_from,
            revoked_at,
            taken_at,
        });
        // During a recovery it is kept for the new service, which is sent it once it takes the
        // recovery's version; nothing goes to the lost one (Dispatch spec 12.6 step 1). Its alert
        // goes in the same commit, so it is never kept without one.
        if state.recovering {
            state.alert(Alert::RevocationPending {
                app_id,
                at_dispatch: false,
            });
            self.commit(state, self.flow.clone()).await?;
            return Err(Refusal::Recovering.into());
        }
        self.commit(state, self.flow.clone()).await?;
        let completed = self.remove_now().await;
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        if newest.listed_cert(&app_id).is_none() {
            return Ok(newest);
        }
        // Never reported done while a version still lists the app: the user is told it is
        // pending, and whether the Dispatch serves it no more.
        let (failures, error) = match completed {
            Ok((_, failures)) => (failures, None),
            Err(error) => (Vec::new(), Some(error)),
        };
        let own = failures.into_iter().find(|(app, _)| *app == app_id);
        // At the Dispatch only once its answer said so.
        let at_dispatch = self.state.revocation_taken(&app_id);
        let mut state = self.state.clone();
        state.alert(Alert::RevocationPending {
            app_id,
            at_dispatch,
        });
        self.commit(state, self.flow.clone()).await?;
        Err(match (own, error) {
            (Some((_, failed)), _) => failed,
            (None, Some(error)) => error,
            (None, None) => SignerError::InvalidData(pubky_dispatch_core::Error::Invalid(
                "Dispatch wire 7.4.12: the Dispatch took the revocation but gave no time for it"
                    .into(),
            )),
        })
    }

    /// Remove every app that is revoked or departed and still listed, in one version with a
    /// rotation (Dispatch spec 12.2 steps 2 to 4, 12.3). The revocations asked for are sent to
    /// the Dispatch first, also while an alarm holds signing back, since they sign nothing new.
    /// Returns whether a version was delivered.
    ///
    /// # Errors
    ///
    /// As [`Signer::resume`].
    ///
    /// A revocation the Dispatch can't be reached for, or refuses, stays pending with
    /// [`Alert::RevocationPending`]; it doesn't hold back the other removals, nor the rest of
    /// [`Signer::run_due`].
    pub async fn complete_removals(&mut self) -> Result<bool> {
        Ok(self.remove_now().await?.0)
    }

    /// [`Signer::complete_removals`], with the revocations the Dispatch didn't take and why.
    async fn remove_now(&mut self) -> Result<(bool, Vec<([u8; 16], SignerError)>)> {
        self.refresh().await?;
        self.check_named()?;
        let failures = self.revoke_at_dispatch().await?;
        let read = self
            .ready_at_dispatch_for(super::gate::Step::MakesRoom)
            .await?;
        let (mut statuses, mut answered_at) = (read.answer.apps, read.answer.server_time);
        self.note_revoked_open_attempts(&statuses).await?;
        let mut newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        let found = Self::removals(&self.state, &newest, &statuses, answered_at);
        if !found.unconfirmed.is_empty() {
            let mut state = self.state.clone();
            for app_id in &found.unconfirmed {
                state.alert(Alert::RevocationUnconfirmed { app_id: *app_id });
            }
            self.commit(state, None).await?;
        }
        if found.apps.is_empty() {
            // An earlier time the user picked once the version removing the app was signed
            // goes into the next version, after that one (Dispatch spec 12.2).
            let owed = !earlier_picks(&self.state, &newest).is_empty();
            if owed {
                self.removal_version(&newest, &statuses, answered_at, found)
                    .await?;
            }
            self.drop_revoked_requests().await?;
            return Ok((owed, failures));
        }
        // A rotation goes to the epoch after the newest version's, completing first an
        // epoch a given-up rotation sent keys for (Dispatch spec 3.2, 3.5).
        if self.state.epoch_through > newest.data_epoch() {
            self.complete_epoch(&statuses, answered_at).await?;
            newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
            (statuses, answered_at) = self.dispatch_apps_at().await?;
        }
        let found = Self::removals(&self.state, &newest, &statuses, answered_at);
        self.removal_version(&newest, &statuses, answered_at, found)
            .await?;
        Ok((true, failures))
    }

    /// The apps the newest version lists with a certificate this install doesn't hold: those a
    /// recovery with the key alone found no copy of, until the version after it removes them.
    pub(super) fn unheld_apps(&self) -> Result<Vec<[u8; 16]>> {
        let Some(newest) = self.state.newest_doc()? else {
            return Ok(Vec::new());
        };
        let held = self.held_certs()?;
        Ok(newest
            .body()
            .apps
            .iter()
            .filter(|listed| !held.iter().any(|cert| cert.hash() == listed.cert))
            .map(|listed| listed.app_id)
            .collect())
    }

    /// The version after a recovery with the key alone that drops every certificate this
    /// install doesn't hold (Dispatch spec 12.8): the apps listed with one are revoked at the
    /// Dispatch, as the recovery asked, and removed with the rotation every removal makes, with
    /// any other removal due. A `renewed` entry naming an unheld certificate goes.
    /// No backup of a version naming such a certificate can be
    /// sealed, so this comes before every other version, closings included. Where a given-up
    /// rotation sent keys of the next epoch, the removed apps may hold them: the version
    /// removes them at that epoch, and one more rotation follows.
    pub(super) async fn remove_unheld(&mut self) -> Result<()> {
        let failures = self.revoke_at_dispatch().await?;
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        let unheld = self.unheld_apps()?;
        if let Some((_, error)) = failures.into_iter().find(|(app, _)| unheld.contains(app)) {
            return Err(error);
        }
        let (statuses, answered_at) = self.dispatch_apps_at().await?;
        let found = Self::removals(&self.state, &newest, &statuses, answered_at);
        if unheld
            .iter()
            .any(|app| !found.apps.iter().any(|removed| removed.app_id == *app))
        {
            return Err(SignerError::InvalidData(
                pubky_dispatch_core::Error::Invalid(
                    "Dispatch wire 7.4.12: the Dispatch took the revocation but gave no time for it"
                        .into(),
                ),
            ));
        }
        let completing = !found.apps.is_empty() && self.state.epoch_through > newest.data_epoch();
        self.removal_version(&newest, &statuses, answered_at, found)
            .await?;
        if completing {
            let (statuses, answered_at) = self.dispatch_apps_at().await?;
            let next = self
                .state
                .newest_doc()?
                .ok_or(Refusal::NotSetUp)?
                .data_epoch();
            self.rotate_through(&statuses, answered_at, next.saturating_add(1))
                .await?;
        }
        Ok(())
    }

    /// Sign, commit and deliver the version on `newest` that removes the apps of `found`,
    /// with a rotation to the next data epoch when there are any, and drops every `renewed`
    /// entry naming a certificate this install doesn't hold (Dispatch spec 12.2, 12.8), the
    /// bundles that rotation needs stored first.
    async fn removal_version(
        &mut self,
        newest: &IdentityDoc,
        statuses: &[AppStatus],
        answered_at: u64,
        found: Removals,
    ) -> Result<()> {
        let removing = found.apps;
        let last = if removing.is_empty() {
            newest.data_epoch()
        } else {
            newest
                .data_epoch()
                .checked_add(1)
                .ok_or(SignerError::Records(RecordsFault::Invariant(
                    "the data epoch can't go higher",
                )))?
        };
        let held: Vec<[u8; 32]> = self.held_certs()?.iter().map(|cert| cert.hash()).collect();
        let key = self.signing_key_for(super::gate::Step::MakesRoom)?;
        // The apps removed get no part, whatever the Dispatch shows of them.
        let cut: Vec<[u8; 16]> = removing.iter().map(|r| r.app_id).collect();
        let (ops, mut alerts) = if removing.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            self.catch_up(&key, newest, statuses, answered_at, &cut, last)?
        };
        alerts.extend(found.alerts);
        let batches = self.sign_batches(&key, newest.generation(), ops)?;
        let mut before_sizing = 0;
        let next = self.next_version_closing(&key, |body| {
            // The earlier times picked go in as every version takes them
            // ([`Signer::apply_earlier_distrust`]).
            remove_from_document(body, &removing);
            body.renewed.retain(|r| held.contains(&r.cert));
            before_sizing = body.renewed.len();
            body.data_epoch = last;
        });
        drop(key);
        if let Err(SignerError::Refused(Refusal::IdentityTooLarge { bytes, limit, .. })) = &next
            && !removing.is_empty()
        {
            let mut state = self.state.clone();
            state.warn_size(*bytes, *limit);
            self.commit(state, self.flow.clone()).await?;
        }
        let (doc, flow) = next?;
        let mut state = self.state.clone();
        if let Some(over) = Self::over_limit(&state, doc.body(), super::SizeCheck::Growing)? {
            state.warn_size(over.bytes as u64, over.limit as u64);
        } else if doc.body().renewed.len() < before_sizing {
            let size = super::version_size(&state, doc.signed(), Some(newest.hash()))?;
            state.warn_size(size.bytes as u64, size.limit as u64);
        }
        state.epoch_through = state.epoch_through.max(last);
        state.alerts.retain(|a| {
            !matches!(a, Alert::RevocationUnconfirmed { app_id }
                | Alert::RevocationPending { app_id, .. } if cut.contains(app_id))
        });
        // A removed app is renewed no more: its count and its alert go with it.
        super::renewal::renewals_taken_in(&mut state, &cut);
        for removed in &removing {
            if !state.revoked().any(|kept| *kept == removed.app_id) {
                state.tombstones.push(removed.app_id);
            }
            if !state.cleanup.contains(&removed.app_id) {
                state.cleanup.push(removed.app_id);
            }
        }
        self.commit_batches(state, newest, statuses, alerts, batches, &doc, flow)
            .await?;
        self.resume().await
    }

    /// How many attempts the app `app_id` owns that are open or `unknown`, as `GET /apps` lists
    /// them (Dispatch wire 7.4.12); `0` for an App ID it doesn't list. The host shows the count
    /// before the user confirms a revocation: they remain, the open ones orphaned, for the
    /// identity's other apps or the user to resolve (Dispatch spec 12.2, 10.2). It signs nothing
    /// and holds no revocation back. The read is the records' service's: during a recovery,
    /// the lost one until the new one has answered its enrollment. As every read of `GET
    /// /apps` it may commit what the answer shows, such as `AccountNotHosted` raised or
    /// cleared, or the admission's end owed, and it first finishes deleting the records a
    /// hand-over that took effect left.
    ///
    /// # Errors
    ///
    /// [`SignerError::NotNamed`] when another install signs; [`Refusal::RecordsBehind`];
    /// [`Refusal::Erased`]; [`SignerError::HandedOver`] once a hand-over took effect; the
    /// Dispatch's or the store's error.
    pub async fn open_attempts(&mut self, app_id: [u8; 16]) -> Result<u64> {
        self.refresh().await?;
        self.check_named()?;
        let read = self.read_apps().await?;
        Ok(open_attempts_of(&read.answer.apps, &app_id))
    }

    /// Bring [`Alert::RevokedWithOpenAttempts`] up to date with `statuses`: for each app a
    /// revocation was asked for, and each one whose alert is held, its count of attempts
    /// open or `unknown`, the alert gone at none (Dispatch spec 12.2).
    async fn note_revoked_open_attempts(&mut self, statuses: &[AppStatus]) -> Result<()> {
        let mut apps: Vec<[u8; 16]> = self.state.revoking.iter().map(|r| r.app_id).collect();
        for alert in &self.state.alerts {
            if let Alert::RevokedWithOpenAttempts { app_id, .. } = alert
                && !apps.contains(app_id)
            {
                apps.push(*app_id);
            }
        }
        // A held warning keeps its place, its count brought up to date; new ones go last, and
        // only for an app still listed: once removed, one the user cleared isn't raised again.
        let newest = self.state.newest_doc()?;
        let listed = |app_id: &[u8; 16]| {
            newest
                .as_ref()
                .is_some_and(|n| n.listed_cert(app_id).is_some())
        };
        let mut state = self.state.clone();
        for app_id in apps {
            let count = open_attempts_of(statuses, &app_id);
            let held = state.alerts.iter_mut().find_map(|alert| match alert {
                Alert::RevokedWithOpenAttempts {
                    app_id: held,
                    open_attempts,
                } if *held == app_id => Some(open_attempts),
                _ => None,
            });
            match held {
                Some(open_attempts) => *open_attempts = count,
                None if count > 0 && listed(&app_id) => {
                    state.alert(Alert::RevokedWithOpenAttempts {
                        app_id,
                        open_attempts: count,
                    })
                }
                None => {}
            }
        }
        state.alerts.retain(|alert| {
            !matches!(
                alert,
                Alert::RevokedWithOpenAttempts {
                    open_attempts: 0,
                    ..
                }
            )
        });
        if state != self.state {
            self.commit(state, self.flow.clone()).await?;
        }
        Ok(())
    }

    /// Send the revocations asked for to the Dispatch, as [`Signer::send_revocations`] does, and
    /// raise [`Alert::RevocationPending`] for each it didn't take. [`Signer::run_due`] runs it
    /// also when an alarm stops the rest, since it signs nothing new and cutting an app off is
    /// the safe step.
    pub(super) async fn revoke_at_dispatch(&mut self) -> Result<Vec<([u8; 16], SignerError)>> {
        Box::pin(self.revoke_at_dispatch_steps()).await
    }

    /// The steps of [`Signer::revoke_at_dispatch`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn revoke_at_dispatch_steps(&mut self) -> Result<Vec<([u8; 16], SignerError)>> {
        // An erasure in progress sends nothing else: revocations pending from before it stay
        // pending, and go out if it ends without erasing (Dispatch spec 12.7 step 5).
        if matches!(self.flow, Some(Flow::Erase { .. })) {
            return Ok(Vec::new());
        }
        // Nor does one go out during a recovery: the lost service can't be asked, and the new
        // one is sent each revocation the recovery's version still lists, right after it takes
        // that version (Dispatch spec 12.6 step 1).
        if self.state.recovering {
            return Ok(Vec::new());
        }
        let failures = self.send_revocations().await?;
        if !failures.is_empty() {
            let mut state = self.state.clone();
            for (app_id, _) in &failures {
                state.alert(Alert::RevocationPending {
                    app_id: *app_id,
                    at_dispatch: false,
                });
            }
            self.commit(state, self.flow.clone()).await?;
        }
        Ok(failures)
    }

    /// Check that this install is still the signer before a revocation goes to the Dispatch:
    /// named in the records, and neither the Dispatch's copy nor the backup shows another
    /// install that took over or a newer version of this install's own (Dispatch spec 4.3,
    /// 12.8; Dispatch wire 3.13). A rollback or an equivocation the copy shows doesn't stop
    /// it: a revocation signs nothing new, and goes out while an alarm holds signing back.
    ///
    /// The copy of the version a flow in progress delivers, as after a lost answer, is this
    /// install's own: it is left for [`Signer::resume`], never taken as records behind.
    ///
    /// - A backup or a Dispatch's copy that is read and shows a take-over or records behind
    ///   stops the revocation, alarm or not. A take-over shows at the Dispatch first, as a
    ///   newer copy (Dispatch wire 3.13).
    /// - A backup that can't be read, is missing or doesn't open adds nothing. Nor does a
    ///   Dispatch's copy that can't be read, whatever the Dispatch answered instead, a signed
    ///   error included, or that doesn't verify for the identity. With neither copy read, the
    ///   revocation goes on with the records alone: it is the user's confirmed safety step,
    ///   it may answer a compromise (Dispatch spec 12.2), and it signs nothing new.
    /// - The version that removes the app is signed only after a read of the Dispatch's copy
    ///   that succeeds.
    ///
    /// Returns the app statuses of that read too, when it succeeded.
    async fn named_for_revoking(&mut self) -> Result<(Named, Option<Vec<AppStatus>>)> {
        self.check_named()?;
        let (held, statuses) = match self.read_apps().await {
            Ok(read) => (Some(read.answer.identity), Some(read.answer.apps)),
            Err(SignerError::Dispatch(_)) => (None, None),
            Err(error) => return Err(error),
        };
        let in_flow = match &self.flow {
            Some(Flow::Deliver { doc, .. } | Flow::Renew { doc, .. }) => Some(doc.clone()),
            _ => None,
        };
        // A copy that doesn't verify shows a broken or hostile Dispatch, not who signs.
        let verifies = |copy: &pubky_dispatch_core::sig::SignedDoc| {
            IdentityDoc::verify(copy, &self.state.identity).is_ok()
        };
        if let Some(held) = held
            && held.as_ref().is_none_or(verifies)
            && (held.is_none() || held != in_flow)
        {
            match self.confirm_copy(held.as_ref()).await {
                Ok(()) | Err(SignerError::Alarm(_)) => {}
                Err(error) => return Err(error),
            }
        }
        // The backup a restored install came from names the install it was restored from: a
        // revocation writes nothing over it, so it is no take-over here. What it shows is
        // kept before any revocation's answer is ([`Signer::backup_read_before_signing`]).
        if let Ok(Some(bytes)) = self.env.homeserver.get(SIGNER_BACKUP_PATH).await
            && let Some(found) = self.open_backup(&bytes)?
        {
            self.backup_read_before_signing(found).await?;
        }
        Ok((Named::check(&self.state)?, statuses))
    }

    /// Revoke at the Dispatch every app a revocation was asked for that the newest version
    /// still lists, until the time of its proof is kept (Dispatch spec 12.2 step 1). It is a
    /// request and signs nothing new. With that time the removal needs nothing more from the
    /// Dispatch, and a revocation sent again is answered with no proof (Dispatch wire 7.4.12).
    /// One the Dispatch took without a time kept is sent again: the Dispatch's list may show
    /// the app served still, and nothing else would cut it off. So is one whose app the
    /// verified `GET /apps` shows current again, or whose status it can't read, as from a
    /// Dispatch that lost it.
    async fn send_revocations(&mut self) -> Result<Vec<([u8; 16], SignerError)>> {
        let listed = |state: &crate::state::SignerState| -> Result<Vec<[u8; 16]>> {
            let Some(newest) = state.newest_doc()? else {
                return Ok(Vec::new());
            };
            Ok(state
                .revoking
                .iter()
                .map(|r| r.app_id)
                .filter(|app| newest.listed_cert(app).is_some())
                .collect())
        };
        if listed(&self.state)?.is_empty() {
            return Ok(Vec::new());
        }
        // While a restore owes its own version, the backup read here may add a revocation the
        // records lack ([`Signer::backup_read_before_signing`]): the apps to revoke are taken
        // from the records after it, so a removal it adds is sent in this same call.
        let (named, statuses) = self.named_for_revoking().await?;
        let listed = listed(&self.state)?;
        if listed.is_empty() {
            return Ok(Vec::new());
        }
        let served = |app: &[u8; 16]| {
            statuses
                .as_ref()
                .and_then(|all| all.iter().find(|s| &s.app_id == app))
                .is_none_or(|s| s.current)
        };
        let pending: Vec<[u8; 16]> = listed
            .into_iter()
            .filter(|app| {
                let timed = self
                    .state
                    .revoking
                    .iter()
                    .any(|r| &r.app_id == app && r.revoked_at.is_some());
                !(self.state.revocation_taken(app) && timed) || served(app)
            })
            .collect();
        // What the service answered before for an app it shows served again was cleared by
        // the read itself ([`owe_again_where_served`]).
        self.revoke_each(&named, &pending).await
    }

    /// Send `POST /revoke` for each of `pending`, keeping with each answer the account and
    /// generation it went to and the time of its proof. Returns the requests that failed.
    async fn revoke_each(
        &mut self,
        named: &Named,
        pending: &[[u8; 16]],
    ) -> Result<Vec<([u8; 16], SignerError)>> {
        // The account and generation the requests go to, kept with each answer it takes.
        let service = self.service()?;
        let to = TakenAt {
            origin: service.origin.clone(),
            created: service.created,
            generation: self
                .state
                .newest_doc()?
                .ok_or(Refusal::NotSetUp)?
                .generation(),
        };
        let client = self.account_client(&service)?;
        let mut failures = Vec::new();
        for app_id in pending {
            let answer = match client.revoke(named, app_id).await {
                Ok(answer) => answer,
                Err(error) => {
                    failures.push((*app_id, error.into()));
                    continue;
                }
            };
            let mut state = self.state.clone();
            for revoking in state.revoking.iter_mut().filter(|r| &r.app_id == app_id) {
                revoking.taken_at = Some(to.clone());
            }
            if state.revoking != self.state.revoking {
                self.commit(state, self.flow.clone()).await?;
            }
            // The proof the client verified dates the revocation; one sent again gets none.
            let at = answer
                .proofs
                .first()
                .and_then(|proof| proof.body().chain.open().ok())
                .map(|envelope| envelope.server_time);
            if let Some(at) = at {
                let mut state = self.state.clone();
                for revoking in state.revoking.iter_mut().filter(|r| &r.app_id == app_id) {
                    revoking.revoked_at.get_or_insert(at);
                }
                if state.revoking != self.state.revoking {
                    self.commit(state, self.flow.clone()).await?;
                }
            }
        }
        Ok(failures)
    }

    /// Before `doc` is delivered, revoke at the service each app it removes whose revocation
    /// is pending and was never sent, or whose answer the service no longer shows, as for a
    /// backup's version a restore replays, or a delivery resumed, while the service serves the
    /// app again: the service takes the revocation before the version removing the app
    /// (Dispatch spec 12.2). A revocation that fails stays pending, its alert says so, and the
    /// delivery waits: the first failure is returned. During a recovery nothing goes out
    /// before the new service takes its version (Dispatch spec 12.6 step 1).
    pub(super) async fn revoke_before_removing(&mut self, doc: &SignedDoc) -> Result<()> {
        if self.state.recovering {
            return Ok(());
        }
        let doc = state::stored_identity(doc, &self.state.identity)?;
        let removes = |app: &[u8; 16]| {
            doc.listed_cert(app).is_none()
                && doc
                    .body()
                    .removed
                    .iter()
                    .any(|removed| removed.app_id == *app)
        };
        // What the service answered for an app `doc` removes holds only while it still shows
        // the revocation: one read of its list tells, before the delivery, also when it is
        // resumed after the service forgot the revocation ([`owe_again_where_served`]).
        if self
            .state
            .revoking
            .iter()
            .any(|r| has_receipt(r) && removes(&r.app_id))
        {
            self.read_apps().await?;
        }
        let pending: Vec<[u8; 16]> = self
            .state
            .revoking
            .iter()
            .filter(|r| !has_receipt(r))
            .map(|r| r.app_id)
            .filter(removes)
            .collect();
        if pending.is_empty() {
            return Ok(());
        }
        // The delivery checked who signs; the Dispatch's copy is the one before `doc`, which
        // the delivery's own compare-and-swap judges, so it isn't judged against the mark here.
        let named = Named::check(&self.state)?;
        let mut failures = self.revoke_each(&named, &pending).await?;
        // A service that holds no such app serves it to no one: nothing is left to cut off
        // there, and the delivery goes on, whose own check finds a service set back to before
        // the app joined (Dispatch wire 7.4.12, Dispatch spec 4.3). The revocation stays
        // pending for the service that takes the version.
        failures.retain(|(_, error)| {
            !matches!(error, SignerError::Dispatch(e) if e.code() == Some(ErrorCode::NotFound))
        });
        // As for any revocation sent: a failure raises the alert, which goes once the removal
        // lands.
        let mut state = self.state.clone();
        for (app_id, _) in &failures {
            state.alert(Alert::RevocationPending {
                app_id: *app_id,
                at_dispatch: false,
            });
        }
        if state != self.state {
            self.commit(state, self.flow.clone()).await?;
        }
        match failures.into_iter().next() {
            Some((_, error)) => Err(error),
            None => Ok(()),
        }
    }

    /// The listed apps to remove, each with its `distrust_from`, the alerts that go with
    /// them, and the revocations asked for that have no time yet (Dispatch spec 12.2, 12.3).
    ///
    /// A revocation this signer asked for is dated by its proof, else by the Dispatch's
    /// `revoked_at`. One the Dispatch reports, or a departure, is dated by the earlier of
    /// `revoked_at` and `departed_at`, with [`Alert::RemovedAtDispatch`], bounded on both sides,
    /// with [`Alert::RemovalTimeBounded`]: never before the service time at which the Dispatch
    /// took the first version listing the app, which it can't have left before, and never
    /// after `answered_at`, the service time of the verified answer reporting it, so a faulty
    /// Dispatch can't keep the removed app's later messages counting. The user's earlier
    /// pick, after a compromise, reaches back as far as they chose.
    pub(super) fn removals(
        state: &SignerState,
        newest: &IdentityDoc,
        statuses: &[AppStatus],
        answered_at: u64,
    ) -> Removals {
        let mut found = Removals::default();
        for listed in &newest.body().apps {
            let app_id = listed.app_id;
            let status = statuses.iter().find(|s| s.app_id == app_id);
            let asked = state.revoking.iter().find(|r| r.app_id == app_id);
            let reported = status.and_then(|s| reported_time(s.revoked_at, s.departed_at));
            let at = match (asked.and_then(|r| r.revoked_at), reported) {
                (Some(own), _) => own,
                (None, Some(reported)) => {
                    let first_listed = state
                        .listed_at
                        .iter()
                        .find(|(id, _)| *id == app_id)
                        .map(|(_, at)| *at);
                    let bounded = bounded_time(reported, first_listed, answered_at);
                    if bounded != reported {
                        found.alerts.push(Alert::RemovalTimeBounded {
                            app_id,
                            reported,
                            distrust_from: bounded,
                        });
                    }
                    bounded
                }
                (None, None) => {
                    if asked.is_some() && status.is_some_and(|s| !s.current) {
                        found.unconfirmed.push(app_id);
                    }
                    continue;
                }
            };
            if asked.is_none() {
                found.alerts.push(Alert::RemovedAtDispatch {
                    app_id,
                    left: status.is_some_and(|s| s.revoked_at.is_none()),
                });
            }
            let picked = asked.and_then(|r| r.distrust_from);
            found.apps.push(RemovedApp {
                app_id,
                distrust_from: picked.map_or(at, |picked| picked.min(at)),
            });
        }
        found
    }

    /// Forget the revocations asked for whose app the newest version no longer lists, but for
    /// one whose earlier time picked it doesn't carry yet ([`earlier_picks`]).
    async fn drop_revoked_requests(&mut self) -> Result<()> {
        let Some(newest) = self.state.newest_doc()? else {
            return Ok(());
        };
        let owed = earlier_picks(&self.state, &newest);
        let mut state = self.state.clone();
        state.revoking.retain(|r| {
            newest.listed_cert(&r.app_id).is_some() || owed.iter().any(|e| e.app_id == r.app_id)
        });
        if state.revoking != self.state.revoking {
            self.commit(state, self.flow.clone()).await?;
        }
        Ok(())
    }

    /// Delete the Homeserver record of each app the newest version removed, and ask the
    /// user to revoke its grant (Dispatch spec 12.2 step 4; design note, decision 4).
    pub(super) async fn clean_up_removed(&mut self) -> Result<()> {
        Box::pin(self.clean_up_removed_steps()).await
    }

    /// The steps of [`Signer::clean_up_removed`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn clean_up_removed_steps(&mut self) -> Result<()> {
        // Only the signer writes the identity's Homeserver; an install that took over owes
        // these deletions again from its own records.
        if self.check_named().is_err() || self.state.cleanup.is_empty() {
            return Ok(());
        }
        // A fresh check before deleting: an install that took over since the records were
        // read owes these deletions from its own records. A copy that can't be read postpones
        // them to the next run.
        match self.check_copies().await {
            Ok(_) => {}
            Err(SignerError::Homeserver(_) | SignerError::Dispatch(_)) => return Ok(()),
            Err(error) => return Err(error),
        }
        let Some(newest) = self.state.newest_doc()? else {
            return Ok(());
        };
        let done: Vec<[u8; 16]> = self
            .state
            .cleanup
            .iter()
            .copied()
            // Once no version lists the app: removed, or purged from `removed` since.
            .filter(|app| newest.listed_cert(app).is_none())
            .collect();
        // The grant reminder is raised once for each owed deletion, every one at once, whether
        // or not its record goes in this run.
        let mut state = self.state.clone();
        for app_id in &done {
            if !state.grant_reminded.contains(app_id) {
                state.alert(Alert::GrantRevocationOwed { app_id: *app_id });
                state.grant_reminded.push(*app_id);
            }
        }
        if state != self.state {
            self.commit(state, self.flow.clone()).await?;
        }
        // A bounded number each run, from the run's budget; the rest stay owed for the next.
        let allowed = self.allowance().deletions;
        if done.len() > allowed {
            self.left.deletions_left = true;
        }
        let tried = done.len().min(allowed);
        self.spend(|run| run.deletions = run.deletions.saturating_sub(tried));
        let owed = earlier_picks(&self.state, &newest);
        // A deletion that fails stays owed and goes behind the others, so a record that keeps
        // failing holds back no other app's. A revocation whose earlier time picked the newest
        // version doesn't carry yet stays until a version does.
        for app_id in done.into_iter().take(allowed) {
            let deleted = self
                .env
                .homeserver
                .delete(&app_record_path(&app_id))
                .await
                .is_ok();
            let mut state = self.state.clone();
            state.cleanup.retain(|a| *a != app_id);
            if deleted {
                if !owed.iter().any(|e| e.app_id == app_id) {
                    state.revoking.retain(|r| r.app_id != app_id);
                }
                state.grant_reminded.retain(|a| *a != app_id);
            } else {
                state.cleanup.push(app_id);
            }
            if state != self.state {
                self.commit(state, self.flow.clone()).await?;
            }
        }
        Ok(())
    }

    /// Purge the removed app `app_id` from `removed`, in a new version, once no more
    /// messages carrying its certificate are expected (Dispatch wire 3.3 "Purging"). Its App
    /// ID stays a tombstone, and the Dispatch keeps it too. The app's renewal entries go
    /// with it. Returns that version.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotRemoved`] for an App ID the newest version doesn't list as removed;
    /// otherwise as [`Signer::resume`].
    pub async fn purge_removed(&mut self, app_id: [u8; 16]) -> Result<IdentityDoc> {
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        if !newest.body().removed.iter().any(|r| r.app_id == app_id) {
            return Err(Refusal::NotRemoved.into());
        }
        self.new_version_for(
            |body| {
                body.removed.retain(|r| r.app_id != app_id);
                body.renewed.retain(|r| r.app_id != app_id);
            },
            super::SizeCheck::LeaveRemovalRoom,
            super::gate::Step::MakesRoom,
        )
        .await
    }

    /// Answer every pending full-bundle request of a current app (Dispatch spec 3.5, wire 3.5
    /// "Full bundles on request", 7.4.11): the parts for every epoch from 1 to the current
    /// one, also when the parts stored for its listed certificate cover them already, since
    /// the app that asks may have lost its copy and only a put that completes the range
    /// answers the request; with `cert.put` first when its record carries another
    /// certificate. A request answered only in part, as after a failure, is finished by
    /// [`Signer::resume`], which sends the rest of its batches. Then the backup is written
    /// again, at the same version. Returns the apps answered.
    ///
    /// An app whose certificate holds a scope no registered protocol owns gets nothing, with
    /// [`Alert::RotationSkipped`] (design note, decision 2). At most four requests are
    /// answered in one call, the oldest first; the others at the next run. Outside a run the
    /// call has a budget of its own, which the steps each answer runs again share
    /// ([`Signer::run_due`]).
    ///
    /// # Errors
    ///
    /// As [`Signer::resume`].
    pub async fn serve_full_bundles(&mut self) -> Result<Vec<[u8; 16]>> {
        let _budget = self.budget();
        // Served is judged on the Dispatch's signed time, not the device clock.
        let read = self.ready_at_dispatch().await?;
        let (statuses, now) = (read.answer.apps, read.answer.server_time);
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        let certs = self.held_certs()?;
        let current = newest.data_epoch();
        let protocols = self.env.protocols.clone();
        let keyed = keyed(&protocols);
        let key = self.signing_key()?;
        // One flow for each app, so a refused one doesn't hold back the others. The oldest
        // requests first, and only those the run's budget answers: the rest are answered at
        // the next run, and an app asking again goes behind the others. A request that can't
        // be answered now (an app not served, cut off, refused before or with a scope no
        // protocol owns) takes no place in the budget.
        let allowed = self.allowance().full_bundles;
        let mut requests: Vec<(RefusedRequest, Vec<Op>)> = Vec::new();
        let mut alerts = Vec::new();
        let mut asking: Vec<(&ListedApp, &AppStatus, u64)> = newest
            .body()
            .apps
            .iter()
            .filter_map(|listed| {
                let status = statuses.iter().find(|s| s.app_id == listed.app_id)?;
                Some((listed, status, status.full_bundle_requested?))
            })
            .collect();
        asking.sort_by_key(|(_, _, requested)| *requested);
        for (listed, status, requested) in asking {
            let request = RefusedRequest {
                app_id: listed.app_id,
                requested,
            };
            let served = status.current
                && status.record_cert.is_some()
                && status.cert_expires_at.is_none_or(|at| at > now);
            if !served
                || self.cut_off(&listed.app_id)
                || self.state.refused_requests.contains(&request)
            {
                continue;
            }
            let Some(cert) = certs.iter().find(|c| c.hash() == listed.cert) else {
                return Err(SignerError::Records(RecordsFault::Invariant(
                    "a listed certificate isn't held",
                )));
            };
            let unowned = protocols.unowned(cert.scopes());
            if !unowned.is_empty() {
                alerts.push(Alert::RotationSkipped {
                    app_id: listed.app_id,
                    scopes: unowned,
                });
                continue;
            }
            // One more request to answer than the run's budget answers: the next run does.
            if requests.len() >= allowed {
                self.left.full_bundles_left = true;
                break;
            }
            // Every epoch from 1, whatever the parts stored for its certificate already cover:
            // the app may have lost its copy, and asks again until a put completes the range,
            // which clears the request (Dispatch wire 3.5 "Full bundles on request").
            let missing = [(1, current)];
            let mut ops: Vec<Op> = Vec::new();
            if status.record_cert != Some(listed.cert) {
                ops.push((
                    OpKind::CertPut {
                        target_app_id: listed.app_id,
                        cert: cert.signed().clone(),
                    },
                    None,
                ));
            }
            for (first, last) in missing {
                let sealed = seal_bundle_parts(&key, cert, first, last, &keyed)?;
                push_parts(&mut ops, listed.app_id, listed.cert, sealed);
            }
            requests.push((request, ops));
        }
        let answering = requests.len();
        self.spend(|run| run.full_bundles = run.full_bundles.saturating_sub(answering));
        let signed: Vec<(RefusedRequest, Vec<RenewBatch>)> = requests
            .into_iter()
            .map(|(request, ops)| Ok((request, self.sign_batches(&key, newest.generation(), ops)?)))
            .collect::<Result<_>>()?;
        drop(key);
        let mut state = self.state.clone();
        for alert in alerts {
            state.alert(alert);
        }
        // A refused request is tried again once the app asks anew.
        state.refused_requests.retain(|refused| {
            statuses.iter().any(|s| {
                s.app_id == refused.app_id && s.full_bundle_requested == Some(refused.requested)
            })
        });
        if state != self.state {
            self.commit(state, None).await?;
        }
        let mut answered = Vec::new();
        for (request, batches) in signed {
            let held = self.state.newest.clone().ok_or(Refusal::NotSetUp)?;
            // After the parts, the newest version again: its backup lists them, and its
            // delivery is a retry the Dispatch answers with its proof (Dispatch wire 3.13, 7.4.2).
            let flow = Flow::Renew {
                account: self.newest_account()?,
                batches,
                sent: 0,
                doc: held.doc,
                prev: held.prev,
            };
            self.commit(self.state.clone(), Some(flow)).await?;
            match self.resume().await {
                Ok(()) if !self.cut_off(&request.app_id) => answered.push(request.app_id),
                Ok(()) => {}
                Err(SignerError::Dispatch(ClientError::Dispatch { status, .. }))
                    if (400..500).contains(&status) && status != 408 && status != 429 =>
                {
                    let mut state = self.state.clone();
                    state.refused_requests.push(request);
                    state.alert(Alert::FullBundleRefused {
                        app_id: request.app_id,
                    });
                    self.commit(state, self.flow.clone()).await?;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(answered)
    }
}

/// What [`Signer::removals`] finds.
#[derive(Default)]
pub(super) struct Removals {
    /// The apps to remove.
    pub(super) apps: Vec<RemovedApp>,
    /// The alerts that go with them.
    alerts: Vec<Alert>,
    /// The revocations asked for that the Dispatch took without a time.
    unconfirmed: Vec<[u8; 16]>,
}

/// Apply the observed cutoffs and drop the removed apps' open renewals
/// (Dispatch wire 3.3, spec 12.2, 12.3).
pub(super) fn remove_from_document(body: &mut IdentityBody, removing: &[RemovedApp]) {
    for removed in removing {
        body.apps.retain(|app| app.app_id != removed.app_id);
        body.renewed
            .retain(|r| r.app_id != removed.app_id || r.until.is_some());
        body.removed.push(*removed);
    }
}

/// Whether `revoking` holds anything a service answered for it: a time or the service that
/// took it.
fn has_receipt(revoking: &Revoking) -> bool {
    revoking.revoked_at.is_some() || revoking.taken_at.is_some()
}

/// Whether `apps`, a service's `GET /apps`, shows `app` served: present and current, neither
/// revoked nor departed (Dispatch wire 7.4.12).
pub(super) fn served_in(apps: &[AppStatus], app: &[u8; 16]) -> bool {
    apps.iter().any(|status| {
        &status.app_id == app
            && status.current
            && status.revoked_at.is_none()
            && status.departed_at.is_none()
    })
}

/// Clear what a service answered for each revocation in `state` whose app `apps`, a fresh
/// `GET /apps` of that service, shows served again, as one set back to an earlier copy of its
/// database does: the one place that decides whether a saved answer still stands, for every
/// step that reads the list ([`Signer::read_apps`]). Each is reset as
/// [`Revoking::owed_again_at_service`] says, so no removal counts the time it answered as the
/// service's, a delivery removing the app sends the revocation again first, and that time
/// counts only as the earliest `distrust_from` (Dispatch spec 12.2). Its alert says it is
/// pending, not at the service, when one of `listing` lists the app. A revocation the service
/// never answered is left as it is: its own send raises its alert.
pub(super) fn owe_again_where_served(
    state: &mut SignerState,
    apps: &[AppStatus],
    listing: &[&IdentityDoc],
) {
    let mut owed = Vec::new();
    for revoking in &mut state.revoking {
        if has_receipt(revoking) && served_in(apps, &revoking.app_id) {
            revoking.owed_again_at_service();
            owed.push(revoking.app_id);
        }
    }
    for app in owed {
        state.alerts.retain(
            |alert| !matches!(alert, Alert::RevocationPending { app_id, .. } if *app_id == app),
        );
        if listing.iter().any(|doc| doc.listed_cert(&app).is_some()) {
            state.alert(Alert::RevocationPending {
                app_id: app,
                at_dispatch: false,
            });
        }
    }
}

/// The earlier times to distrust apps from that `newest` removes from a later time, the
/// earliest for each app: a revocation asked for again, with an earlier time, once the version
/// removing the app was signed, and a time a recovery, a provider loss, a restore or a repair
/// found ([`SignerState::earlier_distrust`]). The next version takes them, as
/// [`Signer::apply_earlier_distrust`] reads the same two: it only ever trusts the app less
/// (Dispatch spec 12.2, 12.8). Every check of whether such a time is still owed asks this.
pub(super) fn earlier_picks(state: &SignerState, newest: &IdentityDoc) -> Vec<RemovedApp> {
    let kept = state
        .revoking
        .iter()
        .filter_map(|r| {
            r.distrust_from.map(|distrust_from| RemovedApp {
                app_id: r.app_id,
                distrust_from,
            })
        })
        .chain(state.earlier_distrust.iter().copied());
    let mut owed: Vec<RemovedApp> = Vec::new();
    for time in kept {
        let below = newest.body().removed.iter().any(|removed| {
            removed.app_id == time.app_id && time.distrust_from < removed.distrust_from
        });
        if !below {
            continue;
        }
        match owed.iter_mut().find(|o| o.app_id == time.app_id) {
            Some(o) => o.distrust_from = o.distrust_from.min(time.distrust_from),
            None => owed.push(time),
        }
    }
    owed
}

/// The time a Dispatch reports for a removal: the earlier of a revocation and a departure,
/// should it show both, which an honest service never does, since an app that left can't be
/// revoked again (Dispatch wire 7.4.12).
fn reported_time(revoked_at: Option<u64>, departed_at: Option<u64>) -> Option<u64> {
    match (revoked_at, departed_at) {
        (Some(revoked), Some(left)) => Some(revoked.min(left)),
        (revoked, left) => revoked.or(left),
    }
}

/// A removal time the Dispatch reported, kept between `first_listed`, when it took the first
/// version listing the app, and `answered_at`, when it signed the answer reporting it.
fn bounded_time(reported: u64, first_listed: Option<u64>, answered_at: u64) -> u64 {
    let floor = first_listed.unwrap_or(0);
    reported.max(floor).min(answered_at.max(floor))
}

/// How many attempts `app_id` owns that are open or `unknown`, as `statuses` list them
/// (Dispatch wire 7.4.12).
pub(super) fn open_attempts_of(statuses: &[AppStatus], app_id: &[u8; 16]) -> u64 {
    statuses
        .iter()
        .find(|status| &status.app_id == app_id)
        .map_or(0, |status| {
            u64::try_from(status.open_attempts.len()).unwrap_or(u64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::{bounded_time, reported_time};

    /// The removed writer's retained cutoff still bounds its proved write (Dispatch wire 7.4.14).
    #[test]
    fn test_standing_removal_keeps_the_closed_renewal_cutoff() {
        use super::{IdentityBody, IdentityDoc, ListedApp, RemovedApp, remove_from_document};
        use pubky_dispatch_core::{
            ident::Policy,
            keys::{AppKeys, IdentityKey},
            ops::{BatchRef, OpBody, OpKind, RecordPut, RecordVersion, SignedOp},
            records::{AppCert, AppCertBody, IdentityPolicy, Inbox, RenewedCert, Standing},
            recovery::{CheckedRecord, CheckedUpload, RecordDate},
            sealed::SealedValue,
        };
        let key = IdentityKey::from_secret([3; 32]);
        let mut body = IdentityBody::first(
            key.public(),
            [4; 16],
            Inbox::new("https://dispatch.example", [5; 32]),
            IdentityPolicy::default(),
        );
        let keys = AppKeys::from_secrets([6; 32], [7; 32]);
        let writer = keys.app_id_bytes();
        let cert = AppCert::issue(
            &key,
            AppCertBody::new(
                key.public(),
                keys.signing_public(),
                keys.bundle_public(),
                vec!["edit".into()],
                &[],
                1,
                2_000_000,
            ),
        )
        .unwrap();
        let earlier = cert.hash();
        let until = 500_000;
        let written_at = until + 1;
        let distrust_from = 1_000_000;
        let collection = [11; 32];
        let blinded_key = [12; 32];
        let policy = Policy::new("edit", &["edit"]).with_create_scope("create");
        let record_key = pubky_dispatch_core::ident::record_key_from_blinded(
            &collection,
            &blinded_key,
            &policy.hash().unwrap(),
        );
        let value_sealed = SealedValue::seal(
            &key.scope_key(1, "edit"),
            &key.public(),
            1,
            "edit",
            &record_key,
            b"{}",
        )
        .unwrap();
        let op = SignedOp::sign(
            &keys,
            OpBody {
                identity: key.public(),
                app_id: Some(writer),
                generation: 1,
                batch: BatchRef {
                    id: [10; 16],
                    count: 1,
                },
                conditions: vec![],
                kind: OpKind::RecordPut(RecordPut {
                    key: record_key,
                    collection,
                    policy,
                    expected_version: RecordVersion::new(1, 2),
                    value_sealed,
                    id_inputs: pubky_dispatch_core::ops::IdInputs { blinded_key },
                }),
            },
        )
        .unwrap();
        let write =
            CheckedRecord::from_storage(op.signed().clone(), cert.signed().clone(), None).unwrap();
        let dates = [(
            write.uploaded.op_hash,
            RecordDate {
                version: 3,
                time: written_at,
            },
        )]
        .into();
        let counts = |doc: &IdentityDoc| {
            let checked = CheckedUpload::default()
                .review_records([&write], &dates, &doc.body().removed, &doc.body().renewed)
                .unwrap();
            !checked.records.is_empty() && checked.discard.is_empty()
        };
        body.apps.push(ListedApp {
            app_id: writer,
            cert: [8; 32],
        });
        body.renewed.push(RenewedCert {
            app_id: writer,
            cert: earlier,
            until: Some(until),
        });
        let closed = IdentityDoc::sign(&key, body.clone()).unwrap();
        assert_eq!(
            closed.standing(&writer, &earlier),
            Standing::RenewedClosed { until }
        );
        assert!(!counts(&closed));
        remove_from_document(
            &mut body,
            &[RemovedApp {
                app_id: writer,
                distrust_from,
            }],
        );
        assert_eq!(body.renewed, closed.body().renewed);
        let removed = IdentityDoc::sign(&key, body).unwrap();
        assert_eq!(
            removed.standing(&writer, &earlier),
            Standing::Removed {
                distrust_from,
                until: Some(until)
            }
        );
        assert!(!counts(&removed));
    }

    #[test]
    fn test_bounded_time_stays_between_the_listing_and_the_answer() {
        assert_eq!(bounded_time(5, Some(3), 9), 5);
        assert_eq!(bounded_time(1, Some(3), 9), 3);
        assert_eq!(bounded_time(12, Some(3), 9), 9);
        assert_eq!(bounded_time(1, None, 9), 1);
    }

    #[test]
    fn test_reported_time_is_the_earlier_of_a_revocation_and_a_departure() {
        assert_eq!(reported_time(None, None), None);
        assert_eq!(reported_time(Some(5), None), Some(5));
        assert_eq!(reported_time(None, Some(7)), Some(7));
        assert_eq!(reported_time(Some(9), Some(7)), Some(7));
        assert_eq!(reported_time(Some(3), Some(7)), Some(3));
    }
}
