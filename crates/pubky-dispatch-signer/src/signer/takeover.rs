//! Taking the identity over from a hand-over: the new signer's side (Dispatch spec 12.8;
//! Dispatch wire 3.12, 7.4.17).
//!
//! The app taking over makes a one-time key ([`crate::new_handover_key`]) and names it in the
//! app request the user shows the old signer. It fetches the hand-over with its own credentials
//! (`GET /handover`), and checks it as wire 3.12 says:
//!
//! 1. the count and the signature over its App ID, and every envelope opens with its one-time
//!    key into records whose secret is the identity's;
//! 2. `identity_doc` verifies, lists this app, and every certificate it references is held;
//! 3. the Dispatch holds `identity_doc` itself, and the Homeserver nothing newer nor another
//!    document at its version. An older Dispatch copy, or none, fails it too: the Dispatch went
//!    back, and a delivery built on the version handed over would be refused. Nothing has been
//!    sent then, so nothing received is kept, and the hand-over is still at the Dispatch.
//!
//! It commits a take-over flow holding the hand-over as received, sealed to its one-time key,
//! never the opened secret. The secret is opened in memory, from that flow only, to sign and to
//! send ([`crate::IdentityKeyring`]'s received form), at the start and on each resume
//! ([`Signer::resume_take_over`]). Its first delivery is the version handed over plus 1, naming
//! this install, built on it, signed once and sent again with the same bytes:
//!
//! - **It won**, a `2xx`, or a `409 stale_identity` whose copy is that delivery itself, or a
//!   later version naming this install, as after a lost answer or a resend of stale bytes.
//!   The secret goes into the vault, is read back and checked, and only then is the one-time
//!   key deleted and the flow, with the hand-over, dropped. A vault that fails keeps the flow
//!   with [`crate::Alert::KeyNotInstalled`], and nothing is sent again. The backup is written next,
//!   and the version is published only once it is: the old signer's deletion relies on that
//!   order (Dispatch wire 3.12). Once it has won, nothing cancels the take-over, and once the
//!   vault holds the secret no other hand-over replaces it.
//! - **It lost**, a `409 stale_identity` whose copy verifies for the identity, is at or above
//!   the delivery's version, and names another install: an abort, or another signer, got
//!   ahead. The one-time key, the records and the flow are deleted, and the secret, never in
//!   the vault, goes with the keyring. The records say first that the take-over ended, so that
//!   [`Signer::resume_take_over`] finishes a deletion that was cut short, and answers the same.
//!   A take-over that check 3 refused, before anything was sent, ends in the same way. Only
//!   the number of the highest version this install signed stays, so that nothing it signs
//!   later, from another hand-over or with the identity key, has that number again.
//! - Anything else decides nothing and deletes nothing: a refusal of the caller, a rate limit,
//!   a server error, or a `409` whose copy is missing, older or doesn't verify. The delivery
//!   is sent again. A refusal for good, a `400`, a `403` or a `409 conflict`, also raises
//!   [`crate::Alert::TakeOverRefused`]; the old signer's abort is the way out.
//!
//! A refusal or a cancellation deletes only what that hand-over brought, never a key the
//! install held before: an install that signs for the identity refuses another take-over
//! (`AlreadySetUp`), and a vault already holding the key keeps it.
//!
//! Only [`Signer::resume_take_over`] goes on with a take-over in the store, since it alone takes
//! the vault of the one-time key: a signer opened with the identity's vault refuses each step
//! ([`Refusal::TakingOver`]), so no take-over ends while its one-time key is left behind.
//!
//! A take-over whose one-time key is lost, or was replaced by a new start's, can't go on: no
//! other key opens its hand-over. Either of these replaces it, and none signs a version twice:
//!
//! - the next hand-over, asked for with a new key: the old signer hands over again only after
//!   its abort or a take-back, both above every version the earlier take-over could have signed,
//!   and a hand-over that isn't above it, as from records that went back, is refused;
//! - whoever holds the identity key, with [`Signer::restore_own`] or
//!   [`Signer::take_over_signing`], which sign above the version the take-over signed.
//!
//! It takes the records as a restore does: the tombstones those of the hand-over, its
//! `identity_doc`'s `removed` and the Dispatch's revoked or departed apps; the epoch floor; and
//! the removed apps' records left for the routine run to check.

use std::sync::Arc;

use pubky_dispatch_client::ClientError;
use pubky_dispatch_core::enc::random_bytes;
use pubky_dispatch_core::http::{ErrorCode, IdentityDelivery};
use pubky_dispatch_core::keys::{AppKeys, HandoverKey};
use pubky_dispatch_core::records::{
    AppCert, IDENTITY_PATH, IdentityDoc, SignerHandover, SignerRecords, check_handover_copies,
    revoked_after, take_over_body,
};
use pubky_dispatch_core::sig::SignedDoc;
use serde_json::Value;

use super::clients::{AppClient, Target};
use super::restore::removed_at_dispatch;
use super::{Signer, SignerEnv, gate};
use crate::alert::Alert;
use crate::error::{RecordsFault, Refusal, Result, SignerError};
use crate::handover_key::HandoverKeyVault;
use crate::key::{BackupView, IdentityKeyring, KeyError, SecretVault};
use crate::state::{self, Flow, Newest, Service, SignerState, TakeOverDelivery};

/// The app taking the identity over: its keys and certificate, and the Dispatch it reaches the
/// identity's account at.
pub struct ReceivingApp {
    /// The app's signing and bundle keys, for its calls to the Dispatch.
    pub keys: AppKeys,
    /// The app's certificate, which the newest `identity.json` lists.
    pub cert: AppCert,
    /// The Dispatch's origin, as `identity.json` names it.
    pub origin: String,
    /// The account's service key, as `identity.json` names it.
    pub service_key: [u8; 32],
}

impl std::fmt::Debug for ReceivingApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceivingApp")
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

/// What a `409 stale_identity` answering the take-over's delivery shows.
enum Answer409 {
    /// The copy is the delivery itself: it won, and the answer was lost.
    Won,
    /// A verified copy at or above the delivery's version naming another install: the
    /// take-over lost.
    Lost {
        /// The signer ID the copy names.
        install: [u8; 16],
    },
    /// Nothing decided.
    Unsure,
}

impl Signer {
    /// Take the identity over from the hand-over the Dispatch holds for `app` (Dispatch spec
    /// 12.8, Dispatch wire 3.12), on an install whose store holds no records for it, with the
    /// one-time key of the app request the old signer was shown, in `handover_vault`, and the
    /// host's `vault` for the identity secret, which must be empty. Checks 1 to 3, then the
    /// first delivery; the secret goes into `vault` once it has won, and the one-time key is
    /// deleted then, or when the take-over is refused or cancelled.
    ///
    /// The user's prompts, before the take-over and after it, are the host's.
    ///
    /// # Errors
    ///
    /// [`SignerError::HandoverKey`] when `handover_vault` holds no key, or fails;
    /// [`Refusal::AlreadySetUp`] when the store holds records for the identity, except those
    /// of a take-over whose hand-over that key doesn't open, which this one replaces unless it
    /// has won and `vault` holds the identity key: [`Signer::resume_take_over`] ends that one;
    /// [`crate::KeyError::Occupied`] when `vault` holds another identity's secret;
    /// [`Refusal::WrittenByLaterVersion`] for a hand-over a later version of the signer sealed;
    /// [`SignerError::InvalidData`] for one that fails check 1 or 2, or names another
    /// Dispatch; [`Refusal::StaleHandOver`] when check 3 fails, or, with nothing changed, when
    /// this install signed a version at the first delivery's number or above it already, for a
    /// take-over that this one replaces or that ended here, or before it handed the identity
    /// over. The old signer then calls the hand-over off, which signs a version above, and
    /// hands over again: again while that one is refused too. Where only the generation is
    /// lower than that of a delivery this one would replace, no hand-over of that signer gets
    /// past it, and whoever holds the identity key signs here with
    /// [`Signer::take_over_signing`];
    /// [`Refusal::TakeOverCancelled`] when the delivery lost; otherwise the Dispatch's, the
    /// store's or the vault's error, the take-over kept for [`Signer::resume_take_over`]. So
    /// does an error from the backup or the publication, once the take-over has won and ended;
    /// [`Signer::open`] with the vault's keyring goes on from there too.
    pub async fn receive_hand_over(
        env: SignerEnv,
        app: &ReceivingApp,
        handover_vault: Arc<dyn HandoverKeyVault>,
        vault: Arc<dyn SecretVault>,
    ) -> Result<Self> {
        let handover_key = load_handover_key(handover_vault.as_ref())?
            .ok_or(SignerError::HandoverKey(KeyError::Missing))?;
        let identity = app.cert.identity();
        let mut store = env
            .store
            .acquire(&state::signer_namespace(&identity))
            .await?;
        let app_id = app.cert.app_id();
        let mut state = SignerState::new(identity, random_bytes()?);
        // What this install signed for a take-over that ended, or before it handed the identity
        // over, and below, for one that this one replaces: that version stays spent.
        state.signed_through = state::spent(&store).await?;
        let mut replaced = None;
        match state::load(&store, &identity).await? {
            Some((
                kept,
                Some(Flow::TakingOver {
                    handover, delivery, ..
                }),
            )) if !handover.is_sealed_to(&handover_key)
                && won_and_stored(delivery.as_ref(), vault.as_ref(), &identity)?.is_none() =>
            {
                state.signed_through = state.signed_through.max(kept.signed_through);
                replaced = delivery
                    .map(|delivery| state::stored_identity(&delivery.doc, &identity))
                    .transpose()?;
            }
            Some((kept, _)) if kept.handed_over_to.is_none() => {
                return Err(Refusal::AlreadySetUp.into());
            }
            _ => {}
        }
        // A vault that holds another secret could never take this one: found before anything
        // is sent, not once the delivery has won.
        IdentityKeyring::vault_holds(vault.as_ref(), &identity)?;
        let target = Target {
            origin: &app.origin,
            pinned: Some(app.service_key),
            created: None,
            identity,
        };
        let stored = AppClient::new(&env, &target, &app.keys, &app.cert)?
            .get_handover()
            .await?;
        if stored.app_id != app_id {
            return Err(invalid("the Dispatch serves a hand-over for another app"));
        }
        // Checks 1 and 2 before anything is kept.
        let (limits, account_created) = {
            let records = stored.handover.open(&identity, &app_id, &handover_key)?;
            let handed = records.identity_doc();
            if !first_delivery_unspent(&state, replaced.as_ref(), handed)? {
                return Err(Refusal::StaleHandOver.into());
            }
            let inbox = handed.inbox();
            if inbox.url != app.origin || inbox.service_key != app.service_key {
                return Err(invalid(
                    "the handed-over identity.json names another Dispatch than the one asked",
                ));
            }
            (*records.limits(), records.account_created())
        };
        state.taking_over = true;
        state.service = Some(Service {
            origin: app.origin.clone(),
            service_key: app.service_key,
            limits,
            created: account_created,
        });
        let flow = Flow::TakingOver {
            handover: stored.handover,
            app_id,
            delivery: None,
        };
        state::save(&mut store, &mut state, Some(&flow)).await?;
        let (mut signer, records) =
            Self::taking_over(env, store, state, flow, vault, handover_key, handover_vault)?;
        signer.prepare_take_over(records).await?;
        signer.resume().await?;
        Ok(signer)
    }

    /// The signer of a take-over the store holds in progress for `identity`, the identity
    /// secret opened again from the hand-over it holds with the one-time key in
    /// `handover_vault`, and its next step taken (Dispatch wire 3.12). A take-over that has won,
    /// whose secret is in `vault`, needs that key no more: it is deleted if `handover_vault`
    /// still holds it, and the take-over ends with the vault's keyring. Nor does one that check
    /// 3 refused, or that lost, whose deletion a stop or a failure cut short: the deletion is
    /// finished, and the refusal that ended it returned.
    ///
    /// Where the take-over has ended already, this opens and resumes the signer, as
    /// [`Signer::open`] and [`Signer::resume`] would. A key in `handover_vault` that isn't the
    /// one the hand-over in the store is sealed to, such as that of a request the old signer
    /// hasn't answered yet, is never deleted.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotSetUp`] when the store holds no records for the identity;
    /// [`Refusal::NotTakingOver`] when its records name a take-over it doesn't hold, or a
    /// hand-over of its own took effect; [`SignerError::HandoverKey`] with
    /// [`KeyError::Missing`] or [`KeyError::Mismatch`] when the key its hand-over is sealed to
    /// is gone, and it can't go on: the user starts again with a new request, and
    /// [`Signer::receive_hand_over`] replaces it, or signs here with the identity key
    /// ([`Signer::take_over_signing`]); otherwise as [`Signer::receive_hand_over`].
    pub async fn resume_take_over(
        env: SignerEnv,
        identity: [u8; 32],
        handover_vault: Arc<dyn HandoverKeyVault>,
        vault: Arc<dyn SecretVault>,
    ) -> Result<Self> {
        let mut store = env
            .store
            .acquire(&state::signer_namespace(&identity))
            .await?;
        let (state, flow) = state::load(&store, &identity)
            .await?
            .ok_or(Refusal::NotSetUp)?;
        let flow = match flow {
            Some(flow @ Flow::TakingOver { .. }) => flow,
            _ if state.taking_over || state.handed_over_to.is_some() => {
                return Err(Refusal::NotTakingOver.into());
            }
            _ => {
                let keyring = IdentityKeyring::open(vault)?;
                let mut signer = Self::open_owned(env, keyring, store).await?;
                signer.resume().await?;
                return Ok(signer);
            }
        };
        let handover_key = load_handover_key(handover_vault.as_ref())?;
        if let Flow::TakingOver {
            handover, delivery, ..
        } = &flow
            && let Some(delivery) = won_and_stored(delivery.as_ref(), vault.as_ref(), &identity)?
        {
            delete_own_key(handover_vault.as_ref(), handover_key.as_ref(), handover)?;
            let keyring = IdentityKeyring::open(vault)?;
            let mut signer = Self::open_owned(env, keyring, store).await?;
            signer.end_take_over(delivery.clone(), None).await?;
            signer.resume().await?;
            return Ok(signer);
        }
        if let Some(refusal) = ended_unwon(&state, &flow) {
            if let Flow::TakingOver { handover, .. } = &flow {
                delete_own_key(handover_vault.as_ref(), handover_key.as_ref(), handover)?;
            }
            state::delete(&mut store, &identity).await?;
            return Err(refusal.into());
        }
        let handover_key = handover_key.ok_or(SignerError::HandoverKey(KeyError::Missing))?;
        let (mut signer, records) =
            Self::taking_over(env, store, state, flow, vault, handover_key, handover_vault)?;
        let unsigned = matches!(signer.flow, Some(Flow::TakingOver { delivery: None, .. }));
        if unsigned {
            signer.prepare_take_over(records).await?;
        } else {
            drop(records);
        }
        signer.resume().await?;
        Ok(signer)
    }

    /// The signer of the take-over `flow`, with the received keyring opened from its
    /// hand-over with `handover_key`, held in `handover_vault`, and the records it carries.
    fn taking_over(
        env: SignerEnv,
        store: pubky_dispatch_client::store::OwnedStoreHandle,
        state: SignerState,
        flow: Flow,
        vault: Arc<dyn SecretVault>,
        handover_key: HandoverKey,
        handover_vault: Arc<dyn HandoverKeyVault>,
    ) -> Result<(Self, SignerRecords)> {
        let Flow::TakingOver {
            handover, app_id, ..
        } = &flow
        else {
            return Err(Refusal::NotTakingOver.into());
        };
        if !handover.is_sealed_to(&handover_key) {
            return Err(SignerError::HandoverKey(KeyError::Mismatch));
        }
        let (keyring, records) = IdentityKeyring::received(
            vault,
            handover,
            &state.identity,
            app_id,
            handover_key,
            handover_vault,
        )?;
        let account = state.service.as_ref().ok_or(RecordsFault::Invariant(
            "the hand-over has no original account",
        ))?;
        account.check_document(records.identity_doc())?;
        if account.created != records.account_created() {
            return Err(RecordsFault::Invariant("the hand-over names another creation").into());
        }
        let signer = Self {
            store,
            env,
            keyring,
            state,
            flow: Some(flow),
            unsure: false,
            restores_next: false,
            conflict_judged: false,
            left: super::RunDue::default(),
            run: std::sync::Arc::default(),
        };
        Ok((signer, records))
    }

    /// Check 3, then take the records and sign the first delivery with the received key,
    /// committed with the flow. Check 3 failing deletes what was received.
    async fn prepare_take_over(&mut self, records: SignerRecords) -> Result<()> {
        let identity = self.state.identity;
        let handed = records.identity_doc().clone();
        let answer = self.service_client()?.apps().await?;
        let dispatch_copy = answer
            .identity
            .as_ref()
            .map(|signed| IdentityDoc::verify(signed, &identity))
            .transpose()?;
        let homeserver_copy = self
            .env
            .homeserver
            .get(IDENTITY_PATH)
            .await
            .map_err(SignerError::Homeserver)?
            .and_then(|bytes| serde_json::from_slice::<SignedDoc>(&bytes).ok())
            .and_then(|signed| IdentityDoc::verify(&signed, &identity).ok());
        let at_handed = dispatch_copy
            .as_ref()
            .is_some_and(|copy| copy.signed() == handed.signed());
        let copies: Vec<&IdentityDoc> =
            dispatch_copy.iter().chain(homeserver_copy.iter()).collect();
        if !at_handed || check_handover_copies(&records, &copies).is_err() {
            // Nothing was sent: the old signer still holds the identity.
            drop(records);
            let signs = dispatch_copy.as_ref().unwrap_or(&handed).body().signer;
            self.end_unwon(signs).await?;
            return Err(Refusal::StaleHandOver.into());
        }
        let dispatch_removed: Vec<[u8; 16]> = removed_at_dispatch(&answer, &handed).collect();
        let tombstones = revoked_after(&records, &dispatch_removed);
        let view = BackupView::of(&records);
        let mut state = self.taken_records(&view, &answer, self.service()?, tombstones, Vec::new());
        state.taking_over = true;
        // The old signer's version, published already: this install's own replaces it.
        state.newest = Some(Newest {
            account: Some(self.service()?),
            doc: handed.signed().clone(),
            prev: None,
            published: true,
            delivered_at: None,
        });
        let (body, prev) = take_over_body(&records, self.state.install)?;
        drop(records);
        let doc = {
            let key = gate::taking_over_key(&self.keyring, &state, &self.store)?;
            IdentityDoc::sign(&key, body)?
        };
        state.signed_through = state.signed_through.max(doc.version());
        let Some(Flow::TakingOver {
            handover, app_id, ..
        }) = self.flow.clone()
        else {
            return Err(Refusal::NotTakingOver.into());
        };
        let flow = Flow::TakingOver {
            handover,
            app_id,
            delivery: Some(TakeOverDelivery {
                doc: doc.signed().clone(),
                prev,
                won: false,
            }),
        };
        self.commit(state, Some(flow)).await
    }

    /// The take-over flow's next step: its first delivery sent until it is decided, then,
    /// once it won, the secret put in the vault and the flow dropped. Only the received form
    /// takes it, which deletes the one-time key before the flow goes.
    pub(super) async fn take_over(&mut self, delivery: Option<TakeOverDelivery>) -> Result<()> {
        let Some(delivery) = delivery.filter(|_| self.keyring.is_received()) else {
            return Err(Refusal::TakingOver.into());
        };
        let mut delivered_at = None;
        if !delivery.won {
            let sent = IdentityDelivery {
                identity: delivery.doc.clone(),
                prev: Some(delivery.prev),
            };
            match self.service_client()?.put_identity(&sent).await {
                Ok(answer) => {
                    delivered_at = answer
                        .proofs
                        .first()
                        .and_then(|proof| proof.body().chain.open().ok())
                        .map(|envelope| envelope.server_time);
                }
                Err(ClientError::Dispatch {
                    code: ErrorCode::StaleIdentity,
                    current,
                    ..
                }) => match self.read_409(&current, &delivery.doc)? {
                    Answer409::Won => {}
                    Answer409::Lost { install } => {
                        self.end_unwon(install).await?;
                        return Err(Refusal::TakeOverCancelled.into());
                    }
                    Answer409::Unsure => {
                        return Err(invalid(
                            "Dispatch wire 7.4.2: stale_identity without a copy that decides the take-over",
                        ));
                    }
                },
                Err(error) => {
                    // A refusal for good decides nothing either; the user is told.
                    if let ClientError::Dispatch {
                        status: 400 | 403 | 409,
                        ..
                    } = &error
                        && !self.state.alerts.contains(&Alert::TakeOverRefused)
                    {
                        let mut state = self.state.clone();
                        state.alert(Alert::TakeOverRefused);
                        self.commit(state, self.flow.clone()).await?;
                    }
                    return Err(error.into());
                }
            }
            let mut flow = self.flow.clone();
            if let Some(Flow::TakingOver {
                delivery: Some(held),
                ..
            }) = flow.as_mut()
            {
                held.won = true;
            }
            self.commit(self.state.clone(), flow).await?;
        }
        // Into the vault, read back and checked, then the one-time key deleted, and only then
        // the hand-over dropped.
        if let Err(error) = self.keyring.install_held() {
            if matches!(error, SignerError::Key(_)) {
                let mut state = self.state.clone();
                state.alert(Alert::KeyNotInstalled);
                self.commit(state, self.flow.clone()).await?;
            }
            return Err(error);
        }
        self.end_take_over(delivery, delivered_at).await
    }

    /// Drop the flow of the take-over whose `delivery` won, at `delivered_at` where the answer
    /// said, once the vault holds the identity key and the one-time key is deleted.
    async fn end_take_over(
        &mut self,
        delivery: TakeOverDelivery,
        delivered_at: Option<u64>,
    ) -> Result<()> {
        let mut state = self.state.clone();
        state.taking_over = false;
        state.alerts.retain(|a| *a != Alert::KeyNotInstalled);
        // An identity taken over near or past its room is told at once (Dispatch spec 12.8;
        // Dispatch wire 3.3, 3.7, 7.1). Only an alert: the receiving signer always takes the
        // document so an identity is never stranded, and refuses growth until room exists.
        if let Ok(nearest) = super::version_size(&state, &delivery.doc, Some(delivery.prev)) {
            state.note_size(nearest.bytes, nearest.limit);
        }
        // The Dispatch took it: a revocation it carries out is done (Dispatch spec 12.2).
        let taken = crate::state::stored_identity(&delivery.doc, &state.identity)?;
        state.revocations_done_in(&taken);
        state.newest = Some(Newest {
            account: Some(self.service()?),
            doc: delivery.doc,
            prev: Some(delivery.prev),
            published: false,
            delivered_at,
        });
        state.dispatch_unconfirmed = false;
        // It raced the old signer, so its backup is written and read back now it has won
        // (Dispatch spec 12.8; wire 3.12, 3.13), and publication and further signing wait for it.
        state.backup_owed = true;
        state.publish_after_backup = true;
        state.handover_outcome = true;
        state.alerts.retain(|a| *a != Alert::TakeOverRefused);
        self.commit(state, None).await
    }

    /// Judge the `current` of a `409 stale_identity` answering the delivery `own`.
    fn read_409(&self, current: &Value, own: &SignedDoc) -> Result<Answer409> {
        let delivery = state::stored_identity(own, &self.state.identity)?;
        let Some(copy) = current
            .get("identity")
            .and_then(|doc| serde_json::from_value::<SignedDoc>(doc.clone()).ok())
            .and_then(|signed| IdentityDoc::verify(&signed, &self.state.identity).ok())
        else {
            return Ok(Answer409::Unsure);
        };
        if copy.signed() == own {
            return Ok(Answer409::Won);
        }
        // Older than the delivery, as neither goes back on an account (Dispatch wire 3.3).
        if copy.version() < delivery.version() || copy.generation() < delivery.generation() {
            return Ok(Answer409::Unsure);
        }
        // Another install's, at the delivery's version or above, got ahead.
        if copy.body().signer != self.state.install {
            return Ok(Answer409::Lost {
                install: copy.body().signer,
            });
        }
        // Above it, this install's own means its delivery won earlier and it signed on, as
        // after a resend of stale bytes. At its version, another document isn't the delivery.
        Ok(if copy.version() > delivery.version() {
            Answer409::Won
        } else {
            Answer409::Unsure
        })
    }

    /// End a take-over that check 3 refused, or that lost, where `install` signs: delete the
    /// one-time key, drop the received secret, never in the vault, and delete the records and
    /// the flow, with the hand-over, but for the version spent. The records say first that it
    /// ended ([`ended_unwon`]), so a stop or a failure on the way leaves the rest to
    /// [`Signer::resume_take_over`], which needs no key for it.
    async fn end_unwon(&mut self, install: [u8; 16]) -> Result<()> {
        let mut state = self.state.clone();
        state.managed_by = Some(install);
        self.commit(state, self.flow.clone()).await?;
        self.keyring.forget_held()?;
        self.delete_records().await?;
        self.flow = None;
        self.state.taking_over = false;
        Ok(())
    }
}

/// Whether this install, with the new records `state`, may sign the first delivery of a
/// hand-over of `handed`, always the version after it (Dispatch wire 3.12). An old signer that
/// keeps to it hands over again only from above every version signed here. From any other
/// hand-over, such as one of an old signer whose records went back, this install would sign
/// another document at a version it signed already (Dispatch spec 4.3). So does one of a signer
/// that never saw what this install signed last, such as its abort that lost. `replaced`, the
/// first delivery that a take-over this one replaces signed, isn't followed by one of a lower
/// generation either. Any other, also one that the take-over this one replaces had replaced
/// itself, is known by its number alone, which is enough ([`state::spent`]).
fn first_delivery_unspent(
    state: &SignerState,
    replaced: Option<&IdentityDoc>,
    handed: &IdentityDoc,
) -> Result<bool> {
    let first = handed.version().saturating_add(1);
    Ok(state.next_version(Some(handed))? == first
        && replaced.is_none_or(|replaced| replaced.generation() <= handed.generation()))
}

/// The refusal that ended the take-over of `flow`, where the records `state` say that it ended
/// without winning: they name the install that signs, and only the deletion of what was
/// received is left.
fn ended_unwon(state: &SignerState, flow: &Flow) -> Option<Refusal> {
    if !state.ended_take_over() || !flow.is_undecided_take_over() {
        return None;
    }
    Some(match flow.signed() {
        None => Refusal::StaleHandOver,
        Some(_) => Refusal::TakeOverCancelled,
    })
}

/// Delete `held`, the one-time key `vault` holds, if `handover` is sealed to it. Any other
/// key, such as that of a request still waiting, stays.
fn delete_own_key(
    vault: &dyn HandoverKeyVault,
    held: Option<&HandoverKey>,
    handover: &SignerHandover,
) -> Result<()> {
    match held {
        Some(key) if handover.is_sealed_to(key) => vault
            .delete(key)
            .map_err(|error| SignerError::HandoverKey(error.into())),
        _ => Ok(()),
    }
}

/// `delivery`, if it has won and `vault` holds the secret of `identity`: nothing of the
/// take-over is left but to end it.
fn won_and_stored<'a>(
    delivery: Option<&'a TakeOverDelivery>,
    vault: &dyn SecretVault,
    identity: &[u8; 32],
) -> Result<Option<&'a TakeOverDelivery>> {
    match delivery {
        Some(won) if won.won && IdentityKeyring::vault_holds(vault, identity)? => Ok(Some(won)),
        _ => Ok(None),
    }
}

/// The one-time key `vault` holds, if any.
fn load_handover_key(vault: &dyn HandoverKeyVault) -> Result<Option<HandoverKey>> {
    vault
        .load()
        .map_err(|error| SignerError::HandoverKey(error.into()))
}

fn invalid(why: &str) -> SignerError {
    SignerError::InvalidData(pubky_dispatch_core::Error::Invalid(format!(
        "Dispatch wire 3.12: {why}"
    )))
}

#[cfg(test)]
mod tests {
    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::records::{IdentityBody, IdentityPolicy, Inbox};

    use super::*;

    #[test]
    fn test_take_over_first_delivery_is_above_the_one_it_replaces() {
        let key = IdentityKey::from_secret([3; 32]);
        let at = |generation: u64, version| {
            let inbox = Inbox {
                url: "https://dispatch.example".into(),
                service_key: [5; 32],
            };
            let policy = IdentityPolicy::default();
            let mut body = IdentityBody::first(key.public(), [4; 16], inbox, policy);
            body.version = version;
            body.generation = generation;
            body.recovery_from = (generation > 1).then(|| generation - 1);
            IdentityDoc::sign(&key, body).unwrap()
        };
        let replaced = at(2, 6);
        let mut state = SignerState::new(key.public(), [4; 16]);
        assert!(first_delivery_unspent(&state, None, &at(1, 1)).unwrap());
        state.signed_through = 6;
        // With the delivery it replaces, and with only its number, as once that is deleted.
        for (generation, version, above_replaced, above_number) in [
            (2, 4, false, false),
            (2, 5, false, false),
            (2, 6, true, true),
            (2, 7, true, true),
            (3, 2, false, false),
            (3, 5, false, false),
            (3, 6, true, true),
            (1, 9, false, true),
        ] {
            let handed = at(generation, version);
            let label = format!("version {version} of generation {generation}");
            let unspent = |replaced| first_delivery_unspent(&state, replaced, &handed).unwrap();
            assert_eq!(unspent(Some(&replaced)), above_replaced, "{label}");
            assert_eq!(unspent(None), above_number, "{label}");
        }
    }
}
