//! Handing the identity over to another signer, aborting it, and taking it back: the old
//! signer's side (Dispatch spec 12.8; Dispatch wire 3.12, 7.4.17).
//!
//! The new signer's app request asks for the hand-over: it names the one-time key the hand-over
//! is sealed to (Dispatch wire 3.9). On the user's confirmation, the old signer seals its
//! records, the identity secret in them, to that key, never to a key of the app, and stores the
//! hand-over at the Dispatch (`PUT /handover`), again only while the Dispatch still holds the
//! version handed over. The app must be one its newest `identity.json` lists, with exactly the
//! keys the request names, and the Dispatch shows current with a certificate that hasn't
//! expired: an app that isn't listed is approved first, as any app. The old signer
//! hands over only the newest version the Dispatch accepted from it, with no closing delivery
//! owed. From then on it signs nothing for the identity but an abort or a take-back: the
//! signing gate refuses every routine step ([`crate::Refusal::HandingOver`]), the routine run
//! keeps the work it owes for later, and it writes nothing to the Homeserver until its abort
//! or take-back has won, so it never republishes the Dispatch's copy. No revocation is owed
//! when it starts, nor asked for meanwhile: the hand-over carries the records as sealed, not
//! a revocation in progress. The user aborts first, then revokes.
//!
//! How it ends:
//!
//! - **It takes effect.** The new signer delivers the version handed over plus 1, naming its
//!   own install, and once it has won stores the key, writes its backup, then publishes. The
//!   old signer deletes the key, then its records, only on proof that another install holds
//!   the identity:
//!   - the Dispatch's copy, from `GET /apps` or a `409 stale_identity` answering its abort or
//!     take-back, is newer than the version handed over, verifies, names another install, and
//!     is neither its abort nor its take-back;
//!   - the signer backup on the Homeserver opens with the identity's backup key, verifies, and
//!     holds a newer version naming that same install.
//!
//!   Only a holder of the key makes that backup, and the new signer writes it only once its
//!   key is stored, so neither the Dispatch nor the Homeserver, alone or together, can make
//!   both installs delete the key. The deletion is committed first, so a crash between the
//!   key and the records leaves marked records, which the next open deletes and a new set-up
//!   replaces. The number of the highest version this install signed stays for good, so that
//!   nothing it signs once the identity comes back has that number again.
//!
//!   A newer copy without the proof stops this install as one that isn't named
//!   ([`crate::Refusal::SuccessorUnproven`]): it keeps the key and the hand-over, and looks
//!   again at each run. Answers that decide nothing delete nothing.
//! - **It is aborted.** Only while the Dispatch still holds the version handed over, the old
//!   signer signs it again, at its version plus 2 so it never shares a version with the new
//!   signer's first one, built on the same hash, and delivers it. Once it has won, it writes
//!   its backup and publishes, as after a restore (Dispatch wire 3.13 "When it is written").
//! - **It is taken back.** When the Dispatch shows another install's version just after the
//!   one handed over and no proof follows, the new signer lost before it stored the key or
//!   wrote its backup, the user can have the old signer take the identity back
//!   ([`Signer::take_back`]): that copy's content naming this install, built on it, above
//!   every version it signed, its abort included. A new signer still alive that races it
//!   finds itself not named and keeps its key.
//!
//! The old signer's own abort or take-back at the Dispatch means that delivery won, also when
//! its answer was lost. The newer version may come from a third install that restored the new
//! signer's backup: the copy can't tell them apart, so the outcome names the install the copy
//! names.

use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::client::answers::StoredHandover;
use pubky_dispatch_core::records::{
    AppCert, AppRequest, AppRequestStep, IdentityDoc, SIGNER_BACKUP_PATH, abort_body, succeeded,
};
use pubky_dispatch_core::sig::SignedDoc;

use super::revocation::UserConfirmed;
use super::{Signer, gate};
use crate::alert::{Alert, Source};
use crate::error::{RecordsFault, Refusal, Result, SignerError};
use crate::state::{DeliverStep, Flow, HandOverSent, HandingOver, TakeBack};

/// What an abort of a hand-over came to (Dispatch wire 3.12).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbortOutcome {
    /// The abort won: this install signs for the identity again, from this version.
    Aborted {
        /// The abort's version, delivered.
        version: u64,
    },
    /// The hand-over took effect first: the Dispatch holds the version after the one handed
    /// over, naming `install`, so this install deleted the identity key and its records. That
    /// install is the hand-over's target, or one that restored the target's backup meanwhile.
    SucceededBy {
        /// The signer ID the Dispatch's copy names.
        install: [u8; 16],
    },
}

impl Signer {
    /// Hand the identity over to the app whose app request is `request` (Dispatch spec 12.8,
    /// Dispatch wire 3.12): seal the records with the identity secret to the one-time key the
    /// request names, commit the hand-over, and store it at the Dispatch. From then on this
    /// install signs nothing for the identity but the abort ([`Signer::abort_hand_over`]).
    /// [`Signer::resume`] sends it again until the Dispatch answers, and finds when the
    /// hand-over has taken effect.
    ///
    /// The request is the one the user was shown ([`super::AppReview::hand_over_request`]). An
    /// app that isn't listed yet is approved with it first, and joins.
    ///
    /// The user's prompts, before the hand-over and after it, are the host's.
    ///
    /// # Errors
    ///
    /// [`Refusal::AppRequest`] for a request that doesn't verify, at
    /// [`AppRequestStep::Request`], or that names other keys than the app is listed with, at
    /// [`AppRequestStep::ListedKeys`]; [`Refusal::NoHandOverAsked`] for one that names no
    /// one-time key; as [`Signer::set_record_max_age`] before anything is sealed;
    /// [`Refusal::ClosingOwed`]
    /// while a reduction's closing delivery is owed; [`Refusal::RevocationOwed`] while a
    /// revocation's version isn't delivered, or an earlier time the user picked to distrust a
    /// removed app from isn't in a version yet; [`Refusal::NotListed`] when the newest
    /// version doesn't list the app; [`Refusal::TargetNotCurrent`] when the Dispatch doesn't
    /// show it current, or it is being revoked; then the Dispatch's error, the hand-over kept
    /// and sent again by [`Signer::resume`].
    pub async fn hand_over_to(
        &mut self,
        request: &SignedDoc,
        confirmed: UserConfirmed,
    ) -> Result<()> {
        let refused = |step, reason| Refusal::AppRequest { step, reason };
        let request = AppRequest::verify(request)
            .map_err(|error| refused(AppRequestStep::Request, error.to_string()))?;
        if request.body().handover_key.is_none() {
            return Err(Refusal::NoHandOverAsked.into());
        }
        let to_app = request.body().app_id;
        // The apps are judged on the answer whose copy confirmed the Dispatch: no copy is read
        // that isn't judged (Dispatch spec 4.3).
        let answer = self.ready_at_dispatch().await?.answer;
        // A reduction must close before the signer hands its records over.
        if !self.owed()?.is_empty() {
            return Err(Refusal::ClosingOwed.into());
        }
        // A revocation whose version isn't delivered: the app is still listed. So is an earlier
        // time the user picked that no version carries yet: this install signs what it was asked
        // for, and a hand-over carries no pick. One that only owes its record's deletion is in
        // the sealed records as a tombstone, and the new signer owes that deletion again from
        // them (Dispatch spec 12.2, Dispatch wire 3.12).
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        if self
            .state
            .revocation
            .revoking
            .iter()
            .any(|r| newest.listed_cert(&r.app_id).is_some())
            || !super::revocation::earlier_picks(&self.state, &newest).is_empty()
        {
            return Err(Refusal::RevocationOwed.into());
        }
        let identity = self.state.identity;
        // `ready` checked that the Dispatch holds the newest version, and that this install
        // signed it.
        let newest = self.state.newest.clone().ok_or(Refusal::NotSetUp)?;
        let doc = crate::state::stored_identity(&newest.doc, &identity)?;
        if doc.body().signer != self.state.install {
            return Err(SignerError::NotNamed {
                install: doc.body().signer,
            });
        }
        // Check that the handed-over document leaves a removal its room before sealing the offer
        // (Dispatch spec 12.8, 19 question 26; Dispatch wire 3.3). The receiving signer always
        // takes the document so an identity is never stranded.
        Self::measured(
            &self.state,
            doc.body().clone(),
            super::SizeCheck::LeaveRemovalRoom,
        )?;
        let cert_hash = doc.listed_cert(&to_app).ok_or(Refusal::NotListed)?;
        // Current in spec 3.4's sense, and served: its certificate hasn't expired at the
        // Dispatch's signed time.
        let now = answer.server_time;
        let target_current = answer.apps.iter().any(|s| {
            s.app_id == to_app
                && s.current
                && s.revoked_at.is_none()
                && s.departed_at.is_none()
                && s.cert_expires_at.is_none_or(|at| at > now)
        });
        let revoking = self
            .state
            .revocation
            .revoking
            .iter()
            .any(|r| r.app_id == to_app);
        if !target_current || revoking || self.state.revoked().any(|kept| *kept == to_app) {
            return Err(Refusal::TargetNotCurrent.into());
        }
        let issued = self
            .state
            .certs
            .iter()
            .map(|cert| AppCert::verify(cert, &identity).map_err(SignerError::StoredData))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let cert =
            issued
                .iter()
                .find(|cert| cert.hash() == cert_hash)
                .ok_or(SignerError::Records(RecordsFault::Invariant(
                    "the target's certificate isn't held",
                )))?;
        if !request.has_keys_of(cert) {
            return Err(refused(
                AppRequestStep::ListedKeys,
                "Dispatch wire 3.12: the app is listed with other keys than the request's".into(),
            )
            .into());
        }
        let account = self.newest_account()?;
        account.check_document(&doc)?;
        // The new signer signs the version handed over plus 1, and an abort plus 2 (Dispatch
        // wire 3.12). This install may have spent versions above its newest, as when a hand-over
        // conflict alarm counted the version of another install's backup as signed. Once every check above has passed, it
        // first delivers the newest's content again above them, then hands that version over,
        // checked again, so neither offset lands on a version already signed (Dispatch spec
        // 4.3).
        if self.state.signed_through > doc.version() {
            let again = self.new_version_closing(|_| {}).await?;
            // Handed over only once it is the newest, delivered: else the call is made again.
            if self.state.newest_doc()?.map(|n| n.hash()) != Some(again.hash()) {
                return Err(Refusal::FlowInProgress.into());
            }
            return Box::pin(self.hand_over_to(request.signed(), confirmed)).await;
        }
        let limits = account.limits;
        // Every App ID revoked, those a recovery held apart included (Dispatch wire 3.12).
        let revoked: Vec<[u8; 16]> = self.state.revoked().copied().collect();
        let handover = {
            let key = self.signing_key()?;
            key.seal_hand_over(
                doc,
                account.created,
                &revoked,
                &issued,
                limits,
                &self.state.bundle_parts,
                &self.state.clients,
                &request,
                &confirmed,
            )?
        };
        let mut state = self.state.clone();
        state.handover.handing_over = Some(HandingOver {
            to_app,
            account,
            doc: newest.doc,
            handover,
            sent: HandOverSent::Pending,
            abort: None,
            take_back: None,
        });
        self.commit(state, None).await?;
        self.send_hand_over().await
    }

    /// Abort the hand-over in progress (Dispatch wire 3.12, Dispatch spec 12.8): sign the version
    /// handed over again at its version plus 2, built on it, and deliver it. Sent again, the
    /// same bytes, until it is answered; once it has won, the backup is written.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotHandingOver`] when no hand-over is in progress, or a take-back was
    /// signed for it; otherwise as [`Signer::resume`], the abort kept and sent again.
    pub async fn abort_hand_over(&mut self, _confirmed: UserConfirmed) -> Result<AbortOutcome> {
        self.refresh().await?;
        self.check_named()?;
        let Some(handing) = self.state.handover.handing_over.clone() else {
            return Err(Refusal::NotHandingOver.into());
        };
        // Once a take-back is signed, it is what ends this hand-over: an abort at the version
        // handed over plus 2 could be the take-back's own version (Dispatch spec 4.3; wire
        // 3.12).
        if handing.take_back.is_some() {
            return Err(Refusal::NotHandingOver.into());
        }
        // While a hand-over is in progress the only flow is its abort's delivery: one in
        // flight is sent again. Otherwise the abort is signed, and committed with its delivery;
        // signed again, it is the same bytes. It is signed only while the Dispatch still holds
        // the version handed over: once the new signer has moved on, an abort at that version
        // plus 2 would be another body at a version the new signer signed.
        if self.flow.is_none() {
            match self.dispatch_at_mark().await {
                Err(SignerError::HandedOver { install }) => {
                    return Ok(AbortOutcome::SucceededBy { install });
                }
                other => drop(other?),
            }
            let handed = crate::state::stored_identity(&handing.doc, &self.state.identity)?;
            let (body, prev) = abort_body(&handed)?;
            let doc = {
                let key = gate::hand_over_key(&self.keyring, &self.state, &self.store)?;
                IdentityDoc::sign(&key, body)?
            };
            let mut state = self.state.clone();
            state.signed_through = state.signed_through.max(doc.version());
            // It races the new signer, so its backup is written once it has won (Dispatch wire
            // 3.13 "When it is written").
            state.backup_owed = true;
            if let Some(handing) = state.handover.handing_over.as_mut() {
                handing.abort = Some(doc.hash());
            }
            let flow = Flow::Deliver {
                account: handing.account.clone(),
                doc: doc.signed().clone(),
                prev: Some(prev),
                backup: None,
                step: DeliverStep::BackupWritten,
            };
            self.commit(state, Some(flow)).await?;
        }
        let abort = self
            .state
            .handover
            .handing_over
            .as_ref()
            .and_then(|h| h.abort);
        let result = self.resume().await;
        if let Err(error @ SignerError::Alarm(_)) = result {
            return Err(error);
        }
        // Once the abort has won, the hand-over is over, whatever came after it: a backup or a
        // publication that failed is the next run's.
        let newest = if self.state.handover.handing_over.is_none() && abort.is_some() {
            self.state.newest_doc()?
        } else {
            None
        };
        let won = newest.as_ref().map(IdentityDoc::hash) == abort && abort.is_some();
        match result {
            _ if won => Ok(AbortOutcome::Aborted {
                version: newest.as_ref().map_or(0, IdentityDoc::version),
            }),
            Ok(()) => Err(Refusal::HandingOver {
                to_app: handing.to_app,
            }
            .into()),
            Err(SignerError::HandedOver { install }) => Ok(AbortOutcome::SucceededBy { install }),
            Err(error) => Err(error),
        }
    }

    /// The routine step of a hand-over in progress: its `PUT /handover` sent again until it is
    /// answered, unless an abort is signed, then the Dispatch's copy checked, which shows when
    /// the hand-over has taken effect ([`Signer::adopt`]). Nothing routine is signed, and owed
    /// work stays owed.
    pub(super) async fn continue_hand_over(&mut self) -> Result<()> {
        // The Dispatch first: once the hand-over took effect, it isn't stored again.
        self.dispatch_at_mark().await?;
        self.send_hand_over().await
    }

    /// Send the hand-over's `PUT /handover` while it isn't answered and no abort is signed. A
    /// definite refusal is kept with [`Alert::HandOverRefused`]: an earlier send may be
    /// stored, so the hand-over stays in progress until it takes effect or is aborted.
    async fn send_hand_over(&mut self) -> Result<()> {
        let Some(handing) = self.state.handover.handing_over.clone() else {
            return Ok(());
        };
        if handing.sent != HandOverSent::Pending || handing.abort.is_some() {
            return Ok(());
        }
        let stored = StoredHandover {
            app_id: handing.to_app,
            handover: handing.handover.clone(),
        };
        let answer = {
            let key = gate::hand_over_key(&self.keyring, &self.state, &self.store)?;
            super::clients::SigningClient::new(
                &self.env,
                &self.service_target(&handing.account),
                &key,
            )?
            .put_handover(&stored)
            .await
        };
        let answer = self.answered(answer).await?;
        let sent = match &answer {
            Ok(stored) if stored.app_id == handing.to_app => HandOverSent::Stored,
            Ok(_) => {
                return Err(SignerError::InvalidData(
                    pubky_dispatch_core::Error::Invalid(
                        "Dispatch wire 7.4.17: the hand-over is stored for another app".into(),
                    ),
                ));
            }
            Err(error) if refused_for_good(error) => HandOverSent::Refused,
            Err(_) => HandOverSent::Pending,
        };
        if sent != HandOverSent::Pending {
            let mut state = self.state.clone();
            if let Some(held) = state.handover.handing_over.as_mut() {
                held.sent = sent;
            }
            if sent == HandOverSent::Refused {
                state.alert(Alert::HandOverRefused {
                    to_app: handing.to_app,
                });
            }
            self.commit(state, self.flow.clone()).await?;
        }
        answer.map(drop).map_err(SignerError::from)
    }

    /// Whether `copy`, from the Dispatch and verified, is another install's version past the
    /// one handed over: newer than it, at no lower generation, naming another install, and
    /// neither this install's abort nor its take-back, documents compared whole (Dispatch wire
    /// 3.12). Alone it proves nothing; [`Signer::succeeded`] looks for the backup too.
    pub(super) fn succeeded_by(&self, copy: &IdentityDoc) -> Result<bool> {
        let Some(handing) = &self.state.handover.handing_over else {
            return Ok(false);
        };
        let handed = crate::state::stored_identity(&handing.doc, &self.state.identity)?;
        let own: Vec<[u8; 32]> = handing
            .abort
            .into_iter()
            .chain(
                handing
                    .take_back
                    .as_ref()
                    .map(|t| crate::state::stored_identity(&t.doc, &self.state.identity))
                    .transpose()?
                    .map(|doc| doc.hash()),
            )
            .collect();
        Ok(copy.generation() >= handed.generation()
            && copy.body().signer != self.state.install
            && succeeded(&handed, &own, copy.version(), &copy.hash()))
    }

    /// Whether `copy`, from the Dispatch, is this install's own abort or take-back: that
    /// delivery won, its answer lost (Dispatch wire 3.12).
    pub(super) fn own_hand_over_delivery(&self, copy: &IdentityDoc) -> Result<Option<[u8; 32]>> {
        let Some(handing) = &self.state.handover.handing_over else {
            return Ok(None);
        };
        if handing.abort == Some(copy.hash()) {
            return Ok(Some(
                crate::state::stored_identity(&handing.doc, &self.state.identity)?.hash(),
            ));
        }
        Ok(handing
            .take_back
            .as_ref()
            .filter(|t| &t.doc == copy.signed())
            .map(|t| t.prev))
    }

    /// Whether `copy`, from the Dispatch, shows that a take-back this install signed lost: it
    /// names another install and isn't the copy the take-back builds on, so the Dispatch took
    /// another version there first. The user said the new signer was lost, so a take-back that
    /// loses leaves this install stopped, keeping the key, even once the new signer's backup
    /// is there (Dispatch wire 3.12 "Take-back"). Both installs then hold the key, and each
    /// tells the user; this one signs nothing until the user restores here.
    pub(super) fn take_back_lost(&self, copy: &IdentityDoc, source: Source) -> Result<bool> {
        let Some(handing) = &self.state.handover.handing_over else {
            return Ok(false);
        };
        let Some(take_back) = &handing.take_back else {
            return Ok(false);
        };
        let handed = crate::state::stored_identity(&handing.doc, &self.state.identity)?;
        Ok(source == Source::Dispatch
            && copy.body().signer != self.state.install
            && copy.generation() >= handed.generation()
            && copy.version() > handed.version()
            && copy.hash() != take_back.prev)
    }

    /// The Dispatch's `copy` names another install past the version handed over. The key goes
    /// only on proof that it holds the identity: the signer backup on the Homeserver opens
    /// with the identity's backup key, verifies, and holds a newer version than the one handed
    /// over naming that same install (Dispatch wire 3.12). Only a holder of the key makes that
    /// backup, and the new signer writes it only once its key is stored, so neither the Dispatch
    /// nor the Homeserver can make both installs delete the key. Until then this install signs
    /// nothing, as one that isn't named, keeps the key and the hand-over, and looks again at
    /// each run ([`Refusal::SuccessorUnproven`]).
    pub(super) async fn succeeded(&mut self, copy: &IdentityDoc) -> Result<()> {
        let install = copy.body().signer;
        if self.successor_seen(copy).await? {
            return self.handed_over(copy).await;
        }
        let alert = Alert::ManagedByOtherInstall { install };
        if !self.alerts().contains(&alert) {
            let mut state = self.state.clone();
            state.alert(alert);
            self.commit(state, self.flow.clone()).await?;
        }
        Err(Refusal::SuccessorUnproven { install }.into())
    }

    /// The Dispatch's verified `copy` names another install past the version handed over.
    /// Returns whether the signer backup on the Homeserver proves that install holds the
    /// identity: it opens with the identity's backup key, verifies, and holds a newer version
    /// than the one handed over naming it. That proof ends the hand-over, and
    /// [`Signer::handed_over`] commits its end in one write. Without it, a Dispatch past the
    /// version handed over went neither back nor sideways: once no alarm is held, it is
    /// confirmed, and a delivery of the version handed over again, which it can only refuse,
    /// ends, so an alarm the user cleared never holds a take-back back (Dispatch spec 12.8).
    async fn successor_seen(&mut self, copy: &IdentityDoc) -> Result<bool> {
        let Some(handing) = &self.state.handover.handing_over else {
            return Ok(false);
        };
        let handed = crate::state::stored_identity(&handing.doc, &self.state.identity)?;
        let found = match self
            .env
            .homeserver
            .get(SIGNER_BACKUP_PATH)
            .await
            .map_err(SignerError::Homeserver)?
        {
            Some(bytes) => self.open_backup(&bytes)?,
            None => None,
        };
        if found.is_some_and(|found| {
            found.identity_doc.version() > handed.version()
                && found.identity_doc.body().signer == copy.body().signer
        }) {
            return Ok(true);
        }
        let mut state = self.state.clone();
        if gate::held_alarm(&state).is_none() {
            state.dispatch_unconfirmed = false;
        }
        let mark = Some(&handing.doc);
        let flow = self
            .flow
            .clone()
            .filter(|flow| !matches!(flow, Flow::Deliver { doc, .. } if Some(doc) == mark));
        if state != self.state || flow != self.flow {
            self.commit(state, flow).await?;
        }
        Ok(false)
    }

    /// Take the identity back from a new signer that is lost, on the user's confirmation
    /// (Dispatch wire 3.12, spec 12.8): when the Dispatch's copy, verified, is at the version
    /// handed over plus 1 and names another install, and no proof follows. It delivers that
    /// copy's content naming this install, built on it, at a version above that copy's and
    /// above every version this install signed, its abort included; once it has won, it
    /// writes its backup and publishes, and this install is the signer again. Sent again, the
    /// same bytes, after a lost answer. Returns that version.
    ///
    /// A new signer still alive that races it finds itself not named and stops, keeping its
    /// key; [`Alert::TakenBack`] tells the user both installs then hold it.
    ///
    /// # Errors
    ///
    /// [`Refusal::NothingToTakeBack`] when there is nothing to take back;
    /// [`SignerError::HandedOver`] when the proof is there after all before a take-back is
    /// signed, and the key is deleted;
    /// [`SignerError::NotNamed`] once it has lost to the new signer's later version, the key
    /// and records kept (Dispatch wire 3.12); otherwise as [`Signer::resume`], the take-back
    /// kept and sent again.
    pub async fn take_back(&mut self, _confirmed: UserConfirmed) -> Result<IdentityDoc> {
        self.refresh().await?;
        self.check_named()?;
        let Some(handing) = self.state.handover.handing_over.clone() else {
            return Err(Refusal::NothingToTakeBack.into());
        };
        if handing.take_back.is_none() || self.flow.is_none() {
            let handed = crate::state::stored_identity(&handing.doc, &self.state.identity)?;
            let held = self.service_client()?.apps().await?.identity;
            let copy = held
                .map(|signed| IdentityDoc::verify(&signed, &self.state.identity))
                .transpose()?;
            // Judged against the mark as every read of the Dispatch's copy is: an older one, or
            // none, is a rollback, and another body at the mark equivocation (Dispatch wire 3.3
            // "Never back").
            if let Err(alert) = self.judge_copy(copy.as_ref())? {
                let shown = super::restore::VerifiedCopies::of(copy);
                return Err(self.alarm(self.state.clone(), alert, shown).await?);
            }
            let copy = copy.ok_or(Refusal::NothingToTakeBack)?;
            let open = copy.version() == handed.version().saturating_add(1)
                && copy.generation() == handed.generation()
                && copy.body().signer != self.state.install
                && handing.abort != Some(copy.hash());
            // The take-back this install signed lost to the new signer's later version: it
            // stops as one that isn't named, keeping the key (Dispatch wire 3.12).
            if self.take_back_lost(&copy, Source::Dispatch)? {
                self.named_elsewhere(&copy, Source::Dispatch).await?;
            }
            if !open {
                return Err(Refusal::NothingToTakeBack.into());
            }
            let from = copy.body().signer;
            if self.successor_seen(&copy).await? {
                self.handed_over(&copy).await?;
            }
            let take_back = match handing.take_back.clone().filter(|t| t.prev == copy.hash()) {
                // Signed already: the same bytes again.
                Some(take_back) => take_back,
                None => {
                    let mut body = copy.next_base()?;
                    body.version = self.state.next_version(Some(&copy))?;
                    body.signer = self.state.install;
                    let doc = {
                        let key = gate::hand_over_key(&self.keyring, &self.state, &self.store)?;
                        IdentityDoc::sign(&key, body)?
                    };
                    TakeBack {
                        doc: doc.signed().clone(),
                        prev: copy.hash(),
                        from,
                    }
                }
            };
            let version =
                crate::state::stored_identity(&take_back.doc, &self.state.identity)?.version();
            let mut state = self.state.clone();
            state.signed_through = state.signed_through.max(version);
            // It races the new signer, so its backup is written once it has won (Dispatch wire
            // 3.13 "When it is written").
            state.backup_owed = true;
            let flow = Flow::Deliver {
                account: handing.account.clone(),
                doc: take_back.doc.clone(),
                prev: Some(take_back.prev),
                backup: None,
                step: DeliverStep::BackupWritten,
            };
            if let Some(held) = state.handover.handing_over.as_mut() {
                held.take_back = Some(take_back);
            }
            self.commit(state, Some(flow)).await?;
        }
        let signed = self
            .state
            .handover
            .handing_over
            .as_ref()
            .and_then(|h| h.take_back.as_ref())
            .map(|t| t.doc.clone());
        let result = self.resume().await;
        let won = signed
            .as_ref()
            .filter(|_| self.state.handover.handing_over.is_none())
            .filter(|doc| self.state.newest.as_ref().is_some_and(|n| &n.doc == *doc));
        match (won, result) {
            (Some(doc), _) => Ok(crate::state::stored_identity(doc, &self.state.identity)?),
            (None, Err(error)) => Err(error),
            (None, Ok(())) => Err(Refusal::NothingToTakeBack.into()),
        }
    }

    /// The hand-over took effect with `copy`, the Dispatch's version naming the install that
    /// proved it holds the identity: commit that, then delete the identity key, then the
    /// records and the flow (Dispatch spec 12.8). A deletion that fails, or a crash, leaves
    /// the marked records, which the next call or open deletes before anything else, and which
    /// count as none for a new set-up. The commit that marks them keeps every version this
    /// install signed as spent ([`crate::state::save`]), such as an abort that lost, which the
    /// install that signs now may never have seen.
    ///
    /// This is the one place a hand-over deletes the key, and it does so only for a take-over
    /// the user never took back. Once this install has signed a take-back, the user has said
    /// the new signer is lost, so proof that it runs after all ends the take-back as lost: this
    /// install stops as one that isn't named, keeping its key and records, and the user can
    /// restore here (Dispatch wire 3.12 "a take-back that loses leaves it stopped, keeping the
    /// key").
    async fn handed_over(&mut self, copy: &IdentityDoc) -> Result<()> {
        if self
            .state
            .handover
            .handing_over
            .as_ref()
            .is_some_and(|handing| handing.take_back.is_some())
        {
            return self.named_elsewhere(copy, Source::Dispatch).await;
        }
        let install = copy.body().signer;
        let mut state = self.state.clone();
        state.handover.handed_over_to = Some(install);
        state.managed_by = Some(install);
        state.handover.handing_over = None;
        self.commit(state, None).await?;
        self.delete_handed_over(install).await
    }

    /// Delete what is left once the hand-over to `install` took effect: the key, then the
    /// records. Both deletions are idempotent.
    pub(super) async fn delete_handed_over(&mut self, install: [u8; 16]) -> Result<()> {
        self.keyring.destroy()?;
        self.delete_records().await?;
        self.flow = None;
        Err(SignerError::HandedOver { install })
    }
}

/// Whether a refusal of `PUT /handover` is for good: the same bytes would be refused again.
/// Final only when the answer binds the request as sent, its body included, or for a body
/// over its call's cap, which the client refuses before sending it (Dispatch wire 7.1).
/// Refusals of the caller, rate limits and server errors aren't, nor is an answer given
/// before the body was read.
fn refused_for_good(error: &ClientError) -> bool {
    match error {
        ClientError::Dispatch { status, .. } => matches!(status, 400 | 404 | 409 | 410 | 413 | 422),
        ClientError::BodyOverCap { .. } => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pubky_dispatch_core::http::ErrorCode;

    #[test]
    fn test_hand_over_refused_for_good_takes_only_what_binds_the_bytes() {
        let dispatch = |status: u16, code: ErrorCode| ClientError::Dispatch {
            status,
            code,
            message: String::new(),
            current: serde_json::Value::Null,
            known_version: None,
            retry_after: None,
            head_present: false,
        };
        for error in [
            dispatch(400, ErrorCode::BadRequest),
            dispatch(409, ErrorCode::Conflict),
            dispatch(413, ErrorCode::TooLarge),
            ClientError::BodyOverCap { cap: 1 },
        ] {
            assert!(refused_for_good(&error), "{error:?}");
        }
        for error in [
            ClientError::BodyUnread {
                status: 413,
                code: ErrorCode::TooLarge,
                retry_after: None,
            },
            dispatch(401, ErrorCode::BadSignature),
            dispatch(429, ErrorCode::RateLimited),
            dispatch(503, ErrorCode::Unavailable),
        ] {
            assert!(!refused_for_good(&error), "{error:?}");
        }
    }
}
