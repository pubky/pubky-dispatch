//! Renewals and reductions (Dispatch spec 3.2, 12.2; Dispatch wire 3.5, 3.8).
//!
//! A renewal gives a listed app a new certificate with the same App ID, signing key and
//! bundle key, and a later `issued_at`; its scopes, Dispatch permissions and expiry may change.
//! [`Signer::renew`] signs, sign once, and commits together:
//!
//! 1. the new certificate, stored with `cert.put` in the batch of the first part of a full key
//!    bundle made for it (Dispatch wire 3.8 step 1);
//! 2. when the new certificate lacks a scope with keys, the rotation to the next data epoch:
//!    the full bundle runs through it, and every other current app gets its bundle for it,
//!    holding its own scopes' keys (Dispatch wire 3.8 "A removed scope's keys rotate");
//! 3. the renewing `identity.json`, listing the new certificate's hash, the earlier one in
//!    `renewed` with `until: null`, and the raised `data_epoch` of a rotation (step 2).
//!
//! It sends the batches in order, recording the parts each stores once the Dispatch took it, then
//! delivers and publishes the version.
//!
//! A rotation goes to the epoch after the newest version's `data_epoch`. When a rotation that was
//! given up had sent keys of a later epoch, that epoch is completed first, in a version of its
//! own: every current app holding each keyed scope gets its keys through it, the app whose
//! reduction was given up included, and the version raises `data_epoch` to it. So no app holds
//! the new epoch's keys early, and no epoch is skipped (Dispatch spec 3.2, 3.5).
//!
//! A scope no registered protocol owns may be removed, never kept, and removing one rotates. A
//! rotation gives an app whose certificate holds one no part, with [`Alert::RotationSkipped`]
//! (design note, decision 2).
//!
//! A renewal that removes a scope or a Dispatch permission, or expires earlier, is a reduction.
//! It closes at once: the next version sets `until` of the app's open renewals to the service
//! time at which the Dispatch took the renewing version, plus the clock tolerance. That closing
//! delivery comes before any other, also when a crash came between the two (Dispatch wire 3.8
//! "A closing delivery owed"). If the exact retry gives no proof, an authenticated account
//! read confirming the same document and generation can supply its last committed service
//! time. A cooperative renewal closes once the Dispatch holds the app's record carrying the
//! new certificate ([`Signer::complete_renewals`]).
//!
//! The signer writes only `key_bundle.put` and `cert.put` (Dispatch spec 13.5).

use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::client::answers::AppStatus;

use pubky_dispatch_core::ops::{KeyBundlePut, OpKind};
use pubky_dispatch_core::records::{
    AppCert, AppCertBody, AppRequest, Approval, ApprovalClaim, AuthRequest, BundlePart,
    CLOCK_TOLERANCE_MS, IdentityDoc, ListedApp, MAX_CERT_LIFETIME_MS, RenewedCert, StoredPart,
    incremental_first_epoch, is_reduction, owed_closings, reduction_rotates, seal_bundle_parts,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;

use super::Signer;
use crate::alert::{Alert, RenewalSkip};
use crate::error::{RecordsFault, Refusal, Result, SignerError};
use crate::key::SigningKey;
use crate::protocol::Protocols;
use crate::state::{
    AskedRenewal, Bytes, DeliverStep, Flow, PendingClaim, RenewBatch, Service, SignerState,
};

/// The most signed operations in one batch (Dispatch wire 6.4).
const MAX_OPS: usize = 8;

/// What a renewal changes. What it leaves `None` stays as it is, but the expiry, which a
/// renewal always sets: by default, the certificate lifetime from now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertChange {
    /// The new scopes; their Dispatch permissions come from the registered protocols' tables.
    pub scopes: Option<Vec<String>>,
    /// The new expiry, in Unix milliseconds.
    pub expires_at: Option<u64>,
}

/// How many automatic renewals in a row no record of an app may leave untaken before the
/// signer stops renewing it by itself (Dispatch spec 3.1).
const RENEWALS_LEFT_UNTAKEN: usize = 2;

/// Who a renewal is for, which sets its expiry and what it does to the count of untaken
/// automatic renewals, committed with the renewing version itself (Dispatch spec 3.1).
#[derive(Clone, Copy)]
pub(super) enum RenewedBy {
    /// The user's renewal, or an approval's: the expiry is the change's, and the count starts
    /// again.
    User,
    /// An automatic renewal, keeping `lifetime` from its `issued_at`: one more in the count.
    Automatic {
        /// The lifetime the certificate has, its `expires_at` less its `issued_at`.
        lifetime: u64,
    },
}

impl Signer {
    /// Renew the certificate of the listed app `app_id` with `change` (Dispatch spec 3.2,
    /// Dispatch wire 3.8), then deliver and publish the renewing version. A reduction's
    /// closing version follows at once. Returns the renewing version.
    ///
    /// The new scopes must all be owned by registered protocols, so a scope none owns can be
    /// removed but never kept; removing one rotates, as its keys can't be judged (design
    /// note, decision 2).
    ///
    /// # Errors
    ///
    /// [`Refusal::NotListed`] for an app the newest `identity.json` doesn't list; the scope
    /// refusals of [`crate::Protocols::terms`] for new scopes;
    /// [`Refusal::WrittenByLaterVersion`] for an app whose certificate names a Dispatch
    /// permission this version doesn't know or holds `suite_keys`, whatever the change; [`Refusal::ScopeTaken`] for a
    /// new scope only one app at a time may hold that another listed app holds, never for one
    /// this app holds already; [`SignerError::InvalidData`] for an expiry the certificate
    /// rules refuse; otherwise as [`Signer::resume`].
    ///
    /// When the Dispatch refuses the renewal for good, at a batch or at the delivery, the error
    /// is its refusal and [`Alert::RenewalRefused`] is raised with it: the renewal didn't
    /// happen, and for a reduction the access was not reduced. A later [`Signer::resume`] or
    /// [`Signer::run_due`] that meets the refusal, after this call was cut off, raises the same
    /// alert, so the host tells the user the same way whichever call met it (Dispatch spec 3.2).
    /// A rotating renewal first completes an epoch a given-up rotation sent keys for; when that
    /// completion is cut off, this renewal is never signed, no later call makes it, and the
    /// alert is raised with this call's error.
    pub async fn renew(&mut self, app_id: [u8; 16], change: CertChange) -> Result<IdentityDoc> {
        self.ready().await?;
        self.renew_listed(app_id, change, None, RenewedBy::User)
            .await
    }

    /// [`Signer::renew`], once the signer is ready: with `answering`, the renewal answers that
    /// app request, and its approval's companion claim is committed with the renewing version,
    /// released once the Dispatch has taken it (Dispatch wire 3.9 step 5, 3.10). `by` sets the
    /// expiry and the count of untaken renewals, which change in the commit of the renewing
    /// version, so a renewal whose delivery or publication fails after it is counted all the
    /// same.
    pub(super) async fn renew_listed(
        &mut self,
        app_id: [u8; 16],
        change: CertChange,
        answering: Option<&Answering<'_>>,
        by: RenewedBy,
    ) -> Result<IdentityDoc> {
        Box::pin(self.renew_listed_steps(app_id, change, answering, by)).await
    }

    /// The steps of [`Signer::renew_listed`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    async fn renew_listed_steps(
        &mut self,
        app_id: [u8; 16],
        change: CertChange,
        answering: Option<&Answering<'_>>,
        by: RenewedBy,
    ) -> Result<IdentityDoc> {
        // A revoked or departing app gets no new certificate, expiry or key (Dispatch spec 12.2).
        if self.cut_off(&app_id) {
            return Err(Refusal::CutOff.into());
        }
        let identity = self.state.identity;
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        let listed = newest.listed_cert(&app_id).ok_or(Refusal::NotListed)?;
        let certs = self.held_certs()?;
        let old = certs
            .iter()
            .find(|cert| cert.hash() == listed)
            .cloned()
            .ok_or(SignerError::Records(RecordsFault::Invariant(
                "the listed certificate isn't held",
            )))?;
        check_renewable(&old)?;
        let scopes = change.scopes.unwrap_or_else(|| old.scopes().to_vec());
        let terms = self.env.protocols.terms(&scopes)?;
        self.env
            .protocols
            .check_one_app(&newest, &certs, &app_id, &scopes)?;
        let now = self.env.clock.now_ms();
        let issued = now.max(old.issued_at().saturating_add(1));
        let expires = match by {
            // The lifetime from the time it is issued at, exactly (Dispatch spec 3.1).
            RenewedBy::Automatic { lifetime } => issued.saturating_add(lifetime),
            RenewedBy::User => change
                .expires_at
                .unwrap_or_else(|| issued.saturating_add(self.state.cert_lifetime_ms)),
        }
        .min(issued.saturating_add(MAX_CERT_LIFETIME_MS));
        // The Dispatch's view, read before anything is signed: this install still signs, the
        // app has joined, and the device clock the certificate is stamped with agrees with
        // the Dispatch's time.
        let (statuses, dispatch_time) = self.dispatch_apps_at().await?;
        clock_agrees(now, dispatch_time)?;
        let joined = statuses
            .iter()
            .any(|s| s.app_id == app_id && s.record_cert.is_some());
        if !joined {
            return Err(Refusal::NotJoined.into());
        }

        let key = self.signing_key()?;
        let new = AppCert::issue(
            &key,
            AppCertBody::new(
                identity,
                old.signing_key(),
                old.bundle_key(),
                scopes,
                &terms.permissions,
                issued,
                expires,
            ),
        )?;
        drop(key);
        let protocols = self.env.protocols.clone();
        let keyed = keyed(&protocols);
        let rotates = reduction_rotates(&old, &new, &keyed);
        // A rotation goes to the epoch after the newest version's. When a rotation that was
        // given up sent keys above that one, the epoch it sent is completed first, so no app
        // holds the new epoch's keys early and no epoch is skipped (Dispatch spec 3.2, 3.5).
        let (newest, statuses, dispatch_time) =
            if rotates && self.state.epoch_through > newest.data_epoch() {
                // The renewal is signed only once the completion is delivered: cut off there,
                // no later call makes it, so the user is told now (Dispatch spec 3.2).
                if let Err(error) = self.complete_epoch(&statuses, dispatch_time).await {
                    if matches!(by, RenewedBy::User) {
                        let mut state = self.state.clone();
                        let asked = AskedRenewal::between(app_id, &old, &new);
                        refused_in(&mut state, app_id, Some(asked));
                        self.commit(state, self.flow.clone()).await?;
                    }
                    return Err(error);
                }
                let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
                if newest.listed_cert(&app_id) != Some(listed) {
                    return Err(Refusal::Superseded {
                        version: newest.version(),
                    }
                    .into());
                }
                let (statuses, dispatch_time) = self.dispatch_apps_at().await?;
                (newest, statuses, dispatch_time)
            } else {
                (newest, statuses, dispatch_time)
            };
        let current = newest.data_epoch();
        let last = if rotates {
            current
                .checked_add(1)
                .ok_or(SignerError::Records(RecordsFault::Invariant(
                    "the data epoch can't go higher",
                )))?
        } else {
            current
        };

        let key = self.signing_key()?;
        // The full bundle for the new certificate, the cert.put in its first batch.
        let mut ops = vec![(
            OpKind::CertPut {
                target_app_id: app_id,
                cert: new.signed().clone(),
            },
            None,
        )];
        let full = seal_bundle_parts(&key, &new, 1, last, &keyed)?;
        push_parts(&mut ops, app_id, new.hash(), full);
        // A rotation: every other current app's bundle through the new epoch.
        let mut left_out = LeftOut::default();
        if rotates {
            let (more, skipped) =
                self.catch_up(&key, &newest, &statuses, dispatch_time, &[app_id], last)?;
            ops.extend(more);
            left_out = skipped;
        }
        let batches = self.sign_batches(&key, newest.generation(), ops)?;
        let (doc, flow) = self.next_version(&key, |body| {
            if let Some(listed) = body.apps.iter_mut().find(|a| a.app_id == app_id) {
                listed.cert = new.hash();
            }
            body.renewed.push(RenewedCert {
                app_id,
                cert: old.hash(),
                until: None,
            });
            body.data_epoch = last;
        })?;
        let claim = answering
            .map(|answering| {
                let has_keys = |scope: &str| protocols.has_keys(scope);
                let approval =
                    Approval::issue(&key, answering.request, new.clone(), doc.clone(), &has_keys)?;
                let claim = ApprovalClaim::sign(&key, answering.auth, &approval)?;
                Ok::<_, SignerError>(PendingClaim {
                    request: answering.request.hash(),
                    app_id,
                    cert: new.hash(),
                    caps: answering.caps.to_owned(),
                    plaintext: claim.plaintext(),
                })
            })
            .transpose()?;
        drop(key);
        let mut state = self.state.clone();
        state.certs.push(new.signed().clone());
        if let Some(answering) = answering {
            state.note_client(app_id, &answering.auth.client_id);
        }
        if let Some(claim) = claim {
            state.claims.retain(|held| held.request != claim.request);
            state.claims.push(claim);
        }
        state.epoch_through = state.epoch_through.max(last);
        match by {
            RenewedBy::Automatic { .. } => state.untaken_renewals.push((app_id, new.hash())),
            RenewedBy::User => {
                renewals_taken_in(&mut state, &[app_id]);
                state.user_renewals.retain(|(app, _)| *app != app_id);
                state.user_renewals.push((app_id, new.hash()));
            }
        }
        self.commit_batches(state, &newest, &statuses, left_out, batches, &doc, flow)
            .await?;
        self.resume().await?;
        Ok(doc)
    }

    /// Complete the epoch `epoch_through`, above the newest version's `data_epoch`: give every
    /// current app holding each keyed scope its keys through it, the app of a given-up
    /// reduction included, as it still holds its scopes, then deliver a version raising
    /// `data_epoch` to it (Dispatch spec 3.2, 3.5; Dispatch wire 3.8). `statuses` is the Dispatch's
    /// view, read once its copy was confirmed, and `dispatch_time` the time it is signed at.
    pub(super) async fn complete_epoch(
        &mut self,
        statuses: &[AppStatus],
        dispatch_time: u64,
    ) -> Result<()> {
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        let next = newest.data_epoch().saturating_add(1);
        self.rotate_through(statuses, dispatch_time, next).await?;
        self.rotate_up_to(self.state.epoch_through).await
    }

    /// Rotate until the newest version's epoch is `through`, by one epoch at a time: an app
    /// takes no key past the epoch after the one it knows (Dispatch spec 3.5).
    pub(super) async fn rotate_up_to(&mut self, through: u64) -> Result<()> {
        loop {
            let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
            if newest.data_epoch() >= through {
                return Ok(());
            }
            let (statuses, answered_at) = self.dispatch_apps_at().await?;
            let next = newest.data_epoch().saturating_add(1);
            self.rotate_through(&statuses, answered_at, next).await?;
        }
    }

    /// Bring every current app the newest version lists through epoch `through`, and deliver
    /// the version that raises `data_epoch` to it (Dispatch spec 3.5): an epoch's completion,
    /// or one more rotation after a removal at an epoch the removed apps may hold the keys of
    /// ([`Signer::remove_unheld`]).
    pub(super) async fn rotate_through(
        &mut self,
        statuses: &[AppStatus],
        dispatch_time: u64,
        through: u64,
    ) -> Result<()> {
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        let key = self.signing_key()?;
        let (ops, left_out) =
            self.catch_up(&key, &newest, statuses, dispatch_time, &[], through)?;
        let batches = self.sign_batches(&key, newest.generation(), ops)?;
        let (doc, flow) = self.next_version_closing(&key, |body| body.data_epoch = through)?;
        drop(key);
        let mut state = self.state.clone();
        state.epoch_through = state.epoch_through.max(through);
        self.commit_batches(state, &newest, statuses, left_out, batches, &doc, flow)
            .await?;
        self.resume().await
    }

    /// The bundles that bring every current app the newest version lists, but `except`,
    /// through epoch `last`, each with its own scopes' keys for the epochs it lacks, and the
    /// apps left out on purpose (Dispatch wire 3.5, 3.8).
    ///
    /// The signer's own records decide who is cut off, never the Dispatch's status alone: an
    /// App ID that is a tombstone or has a revocation asked for gets no part, whatever the
    /// Dispatch shows (Dispatch spec 12.2: a removed app reads nothing written later).
    ///
    /// An app that hasn't joined yet gets its part like any other: the approval it joins with
    /// holds the epochs up to that approval only (Dispatch spec 12.2 step 2), and the Dispatch
    /// takes a part for every app the newest version lists (Dispatch wire 6.2).
    ///
    /// An app not current, or expired at `dispatch_time`, the Dispatch's signed time of
    /// `statuses`, gets no part, nor does one whose certificate holds a scope no registered
    /// protocol owns, with [`Alert::RotationSkipped`]. Either gets the epochs it lacks from its
    /// next bundle, which starts after `keys_through`.
    pub(super) fn catch_up(
        &self,
        key: &SigningKey,
        newest: &IdentityDoc,
        statuses: &[AppStatus],
        dispatch_time: u64,
        except: &[[u8; 16]],
        last: u64,
    ) -> Result<(Vec<Op>, LeftOut)> {
        let certs = self.held_certs()?;
        let keyed = keyed(&self.env.protocols);
        let mut ops = Vec::new();
        let mut left_out = LeftOut::default();
        for listed in &newest.body().apps {
            if except.contains(&listed.app_id) || self.cut_off(&listed.app_id) {
                continue;
            }
            let Some(status) = statuses.iter().find(|s| s.app_id == listed.app_id) else {
                continue;
            };
            if !status.current {
                continue;
            }
            let cert = certs.iter().find(|c| c.hash() == listed.cert);
            if let Some(reason) = no_part(&self.env.protocols, cert, status, dispatch_time) {
                left_out.apps.push(listed.app_id);
                if let NoPart::Unowned(scopes) = reason {
                    left_out.alerts.push(Alert::RotationSkipped {
                        app_id: listed.app_id,
                        scopes,
                    });
                }
                continue;
            }
            let Some(cert) = cert else {
                return Err(SignerError::Records(RecordsFault::Invariant(
                    "a listed certificate isn't held",
                )));
            };
            let (held, stored) = listed_bundle_ranges(&self.state.bundle_parts, listed, status);
            let first =
                incremental_first_epoch(held, &stored, status.full_bundle_requested.is_some());
            if first > last {
                continue;
            }
            let sealed = seal_bundle_parts(key, cert, first, last, &keyed)?;
            push_parts(&mut ops, listed.app_id, listed.cert, sealed);
        }
        Ok((ops, left_out))
    }

    /// Sign `ops` in batches at `generation`, each with the parts it stores.
    pub(super) fn sign_batches(
        &self,
        key: &SigningKey,
        generation: u64,
        ops: Vec<Op>,
    ) -> Result<Vec<RenewBatch>> {
        let client = self.signing_client(key)?;
        ops.chunks(MAX_OPS)
            .map(|chunk| {
                let entries = chunk
                    .iter()
                    .map(|(op, _)| (Vec::new(), op.clone()))
                    .collect();
                let batch = client.sign_batch(generation, entries, None)?;
                Ok(RenewBatch {
                    bytes: Bytes(batch.body().to_vec()),
                    parts: chunk.iter().filter_map(|(_, part)| *part).collect(),
                })
            })
            .collect()
    }

    /// Commit `state` with the flow that sends `batches` and then delivers `doc`, the
    /// version `flow` delivers, built on `newest`; the alerts of `left_out` are added. Parts
    /// the Dispatch no longer keeps go: those of apps `newest` doesn't list, and those made for
    /// the listed certificate that an app has passed, which the Dispatch may drop (Dispatch wire
    /// 3.5, 7.4.12).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn commit_batches(
        &mut self,
        state: SignerState,
        newest: &IdentityDoc,
        statuses: &[AppStatus],
        left_out: LeftOut,
        batches: Vec<RenewBatch>,
        doc: &IdentityDoc,
        flow: Flow,
    ) -> Result<()> {
        Box::pin(self.commit_batches_steps(state, newest, statuses, left_out, batches, doc, flow))
            .await
    }

    /// The steps of [`Signer::commit_batches`], which boxes them.
    /// It is awaited in many flows: a small future keeps their stack frames small.
    #[allow(clippy::too_many_arguments)]
    async fn commit_batches_steps(
        &mut self,
        mut state: SignerState,
        newest: &IdentityDoc,
        statuses: &[AppStatus],
        left_out: LeftOut,
        batches: Vec<RenewBatch>,
        doc: &IdentityDoc,
        flow: Flow,
    ) -> Result<()> {
        let Flow::Deliver { account, prev, .. } = flow else {
            return Err(SignerError::Records(RecordsFault::Invariant(
                "a version without its delivery",
            )));
        };
        state.signed_through = state.signed_through.max(doc.version());
        for alert in left_out.alerts {
            state.alert(alert);
        }
        state.bundle_parts.retain(|held| {
            let Some(listed) = newest.listed_cert(&held.app_id) else {
                return false;
            };
            // A part made for another certificate stays until a part for the listed one
            // replaces it: the app skipped it, so `keys_through`, which counts the parts the
            // app's cursor passed, says nothing of the keys it holds (Dispatch wire 3.5).
            held.cert != listed
                || statuses
                    .iter()
                    .find(|s| s.app_id == held.app_id)
                    .and_then(|s| s.keys_through)
                    .is_none_or(|through| held.last_epoch > through)
        });
        let flow = Flow::Renew {
            account,
            batches,
            sent: 0,
            doc: doc.signed().clone(),
            prev,
            left_out: left_out.apps,
        };
        self.commit(state, Some(flow)).await
    }

    /// The Dispatch's apps, once its copy is confirmed as this install's mark, and the service
    /// time the answer is signed at.
    pub(super) async fn dispatch_apps_at(&mut self) -> Result<(Vec<AppStatus>, u64)> {
        let answer = self.read_apps().await?.answer;
        self.confirm_copy(answer.identity.as_ref()).await?;
        Ok((answer.apps, answer.server_time))
    }

    /// Send a renewal's or an epoch completion's batches from `sent` on, each with its signed
    /// bytes, recording the parts each stores once the Dispatch took it, then go on to the
    /// version's delivery. Before each batch it sends, a resumed one included, it checks that
    /// this install still signs: the Dispatch's copy is its mark, and no other install's backup
    /// took over (Dispatch spec 4.3, 12.8). It also checks local revocations before each batch
    /// and before delivering the version, giving the renewal up if any app the batch targets or
    /// the version renews was revoked locally (Dispatch spec 3.2, 12.2).
    pub(super) async fn send_renewal(
        &mut self,
        account: Service,
        batches: &[RenewBatch],
        sent: usize,
        doc: SignedDoc,
        prev: Option<[u8; 32]>,
        left_out: Vec<[u8; 16]>,
    ) -> Result<()> {
        let client = self.account_client(&account)?;
        for (index, batch) in batches.iter().enumerate().skip(sent) {
            // Before each batch, not once: another install may take over between two.
            self.ensure_signer().await?;
            let signed = batch.read(&self.state.identity)?;
            // Before each batch, check local revocations so a resumed renewal never sends
            // a new certificate or key parts for an app revoked locally before the service
            // recorded the cut-off (Dispatch spec 3.2, 12.2).
            if self.batch_targets_cut_off(batch, &signed) || self.renewal_doc_cut_off(&doc)? {
                let mut state = self.state.clone();
                self.note_refused_renewals(&mut state, &doc)?;
                self.commit(state, None).await?;
                return Ok(());
            }
            let answer = client.submit(&signed).await;
            match self.answered(answer).await? {
                Ok(_) => {
                    // Each stored part replaces those whose range it overlaps (Dispatch wire
                    // 6.2 `key_bundle.put`).
                    let mut state = self.state.clone();
                    for part in &batch.parts {
                        state.bundle_parts.retain(|held| {
                            held.app_id != part.app_id
                                || held.last_epoch < part.first_epoch
                                || part.last_epoch < held.first_epoch
                        });
                        state.bundle_parts.push(*part);
                    }
                    let flow = Flow::Renew {
                        account: account.clone(),
                        batches: batches.to_vec(),
                        sent: index.saturating_add(1),
                        doc: doc.clone(),
                        prev,
                        left_out: left_out.clone(),
                    };
                    self.commit(state, Some(flow)).await?;
                }
                Err(error @ ClientError::Dispatch { status, .. })
                    if (400..500).contains(&status) && status != 408 && status != 429 =>
                {
                    // A definite refusal: the flow ends, its version and its epochs stay
                    // spent, and the parts already stored stay recorded. A renewal it carried
                    // didn't happen, and the user is told in the same commit.
                    let mut state = self.state.clone();
                    self.note_refused_renewals(&mut state, &doc)?;
                    self.commit(state, None).await?;
                    return Err(error.into());
                }
                Err(error) => return Err(error.into()),
            }
        }
        if self.renewal_doc_cut_off(&doc)? {
            let mut state = self.state.clone();
            self.note_refused_renewals(&mut state, &doc)?;
            self.commit(state, None).await?;
            return Ok(());
        }
        let deliver = Flow::Deliver {
            account,
            doc,
            prev,
            backup: None,
            step: DeliverStep::Signed,
        };
        self.commit(self.state.clone(), Some(deliver)).await
    }

    /// Whether any operation or recorded key-bundle part in `batch` targets an app cut off
    /// locally (Dispatch spec 3.2, 12.2).
    fn batch_targets_cut_off(
        &self,
        batch: &RenewBatch,
        signed: &pubky_dispatch_client::client::Batch,
    ) -> bool {
        batch.parts.iter().any(|part| self.cut_off(&part.app_id))
            || signed.ops().iter().any(|op| match &op.body().kind {
                OpKind::CertPut { target_app_id, .. } => self.cut_off(target_app_id),
                OpKind::KeyBundlePut(put) => self.cut_off(&put.target_app_id),
                _ => false,
            })
    }

    /// Whether `doc` renews an app that has been cut off locally (Dispatch spec 3.2, 12.2). A
    /// recovery's version, of the next generation, is none: it carries what its base listed,
    /// is delivered as signed, and the revocations asked for meanwhile complete at the
    /// service once it lands (Dispatch spec 12.6 step 1).
    pub(super) fn renewal_doc_cut_off(&self, doc: &SignedDoc) -> Result<bool> {
        let pending = crate::state::stored_identity(doc, &self.state.identity)?;
        let Some(newest) = self.state.newest_doc()? else {
            return Ok(false);
        };
        if self.state.recovery.recovering || pending.generation() != newest.generation() {
            return Ok(false);
        }
        Ok(pending.body().apps.iter().any(|app| {
            newest.listed_cert(&app.app_id) != Some(app.cert) && self.cut_off(&app.app_id)
        }))
    }

    /// Raise [`Alert::RenewalRefused`] in `state` for each app whose listed certificate `doc`,
    /// a version the Dispatch refused for good, would have renewed (Dispatch spec 3.2): one that
    /// lists another certificate for it than the newest version does. A version that renews
    /// no app, such as a removal's or an epoch's completion, raises none.
    pub(super) fn note_refused_renewals(
        &self,
        state: &mut SignerState,
        doc: &SignedDoc,
    ) -> Result<()> {
        let refused = crate::state::stored_identity(doc, &state.identity)?;
        let Some(newest) = state.newest_doc()? else {
            return Ok(());
        };
        // The flow ends: no renewal the user asked for is in progress any more.
        let asked = std::mem::take(&mut state.user_renewals);
        let certs = self.held_certs()?;
        let held = |hash: [u8; 32]| certs.iter().find(|cert| cert.hash() == hash);
        for app in &refused.body().apps {
            let Some(listed) = newest.listed_cert(&app.app_id) else {
                continue;
            };
            // An app cut off meanwhile, revoked or to be, is told of by its removal.
            if listed == app.cert || state.cut_off(&app.app_id) {
                continue;
            }
            // What the user asked, judged from the two certificates; an automatic renewal's
            // asks nothing of the user's.
            let by_user = asked.contains(&(app.app_id, app.cert)).then(|| {
                match (held(listed), held(app.cert)) {
                    (Some(old), Some(new)) => AskedRenewal::between(app.app_id, old, new),
                    _ => AskedRenewal {
                        app_id: app.app_id,
                        remove: Vec::new(),
                        remove_permissions: Vec::new(),
                        expires_by: None,
                        add: Vec::new(),
                        add_permissions: Vec::new(),
                        expires_from: None,
                    },
                }
            });
            refused_in(state, app.app_id, by_user);
        }
        Ok(())
    }

    /// Whether the records cut `app_id` off: revoked for good, or a revocation asked for. Such
    /// an app gets no key bundle part (Dispatch spec 12.2).
    pub(super) fn cut_off(&self, app_id: &[u8; 16]) -> bool {
        self.state.cut_off(app_id)
    }

    /// Every certificate the signer holds, verified.
    pub(super) fn held_certs(&self) -> Result<Vec<AppCert>> {
        let identity = self.state.identity;
        self.state
            .certs
            .iter()
            .map(|cert| AppCert::verify(cert, &identity).map_err(SignerError::StoredData))
            .collect::<std::result::Result<Vec<_>, _>>()
    }

    /// The apps whose closing delivery the signer owes: open renewals in the newest version
    /// that were reductions (Dispatch wire 3.8). An app cut off locally is owed its closing
    /// too: its removal drops open renewals and keeps closed ones (Dispatch wire 3.3), so
    /// only the closing keeps the reduction's cutoff once the app is removed.
    pub(super) fn owed(&self) -> Result<Vec<[u8; 16]>> {
        match self.state.newest_doc()? {
            Some(doc) => self.owed_in(&doc),
            None => Ok(Vec::new()),
        }
    }

    /// The apps whose closing `doc` owes: its open renewals that were reductions.
    pub(super) fn owed_in(&self, doc: &IdentityDoc) -> Result<Vec<[u8; 16]>> {
        let certs = self.held_certs()?;
        Ok(owed_closings(doc, |hash| {
            certs.iter().find(|cert| &cert.hash() == hash)
        }))
    }

    /// Whether a closing delivery is owed and can be made now: the signing gate lets it
    /// through ([`super::gate::refusal`]).
    pub(super) fn owes_closing(&self) -> Result<bool> {
        Ok(super::gate::refusal(&self.state).is_none() && !self.owed()?.is_empty())
    }

    /// Queue the signed closure before another delivery (Dispatch wire 3.8). Prefer the
    /// renewing delivery's original proof. After its bounded exact retry, a verified
    /// account read of that same document can supply a conservative cutoff instead.
    /// The signing gate and all copy checks apply to either source.
    pub(super) async fn queue_owed_closing(&mut self) -> Result<bool> {
        // Nothing is signed while another install signs or the records are behind.
        if self.flow.is_some() || self.check_named().is_err() {
            return Ok(false);
        }
        let owed = self.owed()?;
        // The version that drops certificates this install doesn't hold comes first: no
        // backup of a closing that still names them can be sealed (Dispatch spec 12.8).
        let stalled = super::gate::refusal(&self.state).is_some() || self.unheld_references()?;
        let mark = self.high_water()?;
        let awaiting_read = self
            .state
            .newest
            .as_ref()
            .is_some_and(|n| n.delivered_at.is_none())
            && mark.is_some_and(|m| self.state.time_asked == Some(m.version));
        let mut state = self.state.clone();
        state.note_open_reductions(&owed, stalled || awaiting_read);
        if state.alerts() != self.alerts() {
            self.commit(state, None).await?;
        }
        if owed.is_empty() || stalled {
            return Ok(false);
        }
        let Some(newest) = self.state.newest.clone() else {
            return Ok(false);
        };
        if newest.delivered_at.is_none() && !awaiting_read {
            let mut state = self.state.clone();
            state.time_asked = mark.map(|m| m.version);
            let again = Flow::Deliver {
                account: self.newest_account()?,
                doc: newest.doc,
                prev: newest.prev,
                backup: None,
                step: DeliverStep::BackupWritten,
            };
            self.commit(state, Some(again)).await?;
            return Ok(true);
        }
        let read = self.check_copies().await?;
        if self.flow.is_some() || super::gate::refusal(&self.state).is_some() {
            return Ok(false);
        }
        let accepted = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        if accepted.signed() != &newest.doc {
            return Err(Refusal::Superseded {
                version: accepted.version(),
            }
            .into());
        }
        let owed = self.owed_in(&accepted)?;
        if owed.is_empty() {
            return Ok(false);
        }
        let at = match newest.delivered_at {
            Some(original) => original,
            None => {
                let service = self.service()?;
                let target = self.service_target(&service);
                let account = self.newest_account()?;
                let time = read
                    .filter(|_| {
                        target.origin == account.origin
                            && target.created == Some(account.created)
                            && target.pinned == Some(account.service_key)
                    })
                    .and_then(|read| read.cutoff_for(&accepted));
                time.ok_or_else(|| {
                    SignerError::InvalidData(pubky_dispatch_core::Error::Invalid(
                        "Dispatch wire 3.8: the account read did not confirm the reducing document"
                            .into(),
                    ))
                })?
            }
        };
        let until = at.saturating_add(CLOCK_TOLERANCE_MS);
        let key = self.signing_key()?;
        let (doc, flow) = self.next_version_closing(&key, |body| {
            for app in &owed {
                body.close_renewals(app, until);
            }
        })?;
        drop(key);
        let mut state = self.state.clone();
        state.signed_through = doc.version();
        self.commit(state, Some(flow)).await?;
        Ok(true)
    }

    /// Close every cooperative renewal whose app the Dispatch now holds a record of carrying
    /// the new certificate: `until` is the time the Dispatch took that record plus the clock
    /// tolerance (Dispatch spec 3.2 step 4, Dispatch wire 3.8 step 4). Returns the apps closed.
    ///
    /// While no renewal is open, nothing is checked or read: it returns none, whatever the
    /// state, an erased account, another install named, records behind or a flow in
    /// progress included.
    ///
    /// # Errors
    ///
    /// With a renewal open, as [`Signer::resume`].
    pub async fn complete_renewals(&mut self) -> Result<Vec<[u8; 16]>> {
        // With no renewal open, nothing is read: the step is a no-op (design note, section
        // 4.5).
        self.refresh().await?;
        if self.open_renewals()?.is_empty() {
            return Ok(Vec::new());
        }
        let statuses = self.ready_at_dispatch().await?.answer.apps;
        let Some(doc) = self.state.newest_doc()? else {
            return Ok(Vec::new());
        };
        let open = self.open_renewals()?;
        let mut closing: Vec<([u8; 16], u64)> = Vec::new();
        for app in open {
            let status = statuses.iter().find(|s| s.app_id == app);
            let carries = status.is_some_and(|s| s.record_cert == doc.listed_cert(&app));
            if let (true, Some(at)) = (carries, status.and_then(|s| s.record_at))
                && !closing.iter().any(|(id, _)| *id == app)
            {
                closing.push((app, at.saturating_add(CLOCK_TOLERANCE_MS)));
            }
        }
        if closing.is_empty() {
            return Ok(Vec::new());
        }
        let key = self.signing_key()?;
        let (next, flow) = self.next_version_closing(&key, |body| {
            for (app, until) in &closing {
                body.close_renewals(app, *until);
            }
        })?;
        drop(key);
        let mut state = self.state.clone();
        state.signed_through = next.version();
        self.commit(state, Some(flow)).await?;
        self.resume().await?;
        Ok(closing.into_iter().map(|(app, _)| app).collect())
    }

    /// The apps whose cooperative renewal in the newest version is still open: not a
    /// reduction, which closes on its own, and not a cut-off app's, which goes with it.
    fn open_renewals(&self) -> Result<Vec<[u8; 16]>> {
        let Some(doc) = self.state.newest_doc()? else {
            return Ok(Vec::new());
        };
        let certs = self.held_certs()?;
        Ok(doc
            .body()
            .renewed
            .iter()
            .filter(|entry| entry.until.is_none())
            // Removal drops the app's open renewals (Dispatch wire 3.3).
            .filter(|entry| !self.cut_off(&entry.app_id))
            .filter(|entry| {
                // Reductions close on their own.
                let old = certs.iter().find(|c| c.hash() == entry.cert);
                let new = doc
                    .listed_cert(&entry.app_id)
                    .and_then(|h| certs.iter().find(|c| c.hash() == h));
                matches!((old, new), (Some(old), Some(new)) if !is_reduction(old, new))
            })
            .map(|entry| entry.app_id)
            .collect())
    }

    /// Run at startup and periodically. If [`RunDue::more_due`] is true, a limit left work
    /// for another run. Schedule it soon, for example in a minute.
    ///
    /// Resume pending work and deliver owed closings (Dispatch wire 3.8), then remove revoked
    /// or departed apps (Dispatch spec 12.2 and 12.3). Four later steps rotate. Close
    /// cooperative renewals whose apps took the new certificate, answer full-bundle requests
    /// (wire 3.5), [renew certificates past half their lifetime](Signer::renew_expiring), and
    /// repair a missing, older or unreadable Homeserver publication (wire 3.3).
    ///
    /// # Errors
    ///
    /// During hand-over or take-over, only [`Signer::resume`] runs after the store refresh.
    /// A run that completes erasure returns the resume result. If resume fails with a pending
    /// flow or any error other than a Homeserver error, try to send pending revocations and
    /// return the resume error. Otherwise, continue the routine steps within their limits.
    /// Store refresh and cursor-save errors return immediately. So does the service's answer
    /// that it holds another account of the identity, a pending revocation's included, or what
    /// a copy then shows, such as another install that signs (Dispatch spec 12.8). Otherwise
    /// return the first routine error, or the deferred Homeserver error if the routine steps
    /// succeeded.
    ///
    /// # Limits
    ///
    /// The whole run, including nested calls, shares four renewals, four full-bundle answers,
    /// 32 deletion checks and 32 record deletions. Ineligible apps leave room for others.
    /// Failed deletion checks, failed deletions and refused renewals move behind other work.
    /// The signer raises every owed grant reminder even when a deletion waits. It combines
    /// removals in one version and sends one `POST /revoke` per pending revocation, at most
    /// the number of listed apps. Separate calls to [`Signer::resume`],
    /// [`Signer::renew_expiring`] and [`Signer::serve_full_bundles`] each get a fresh budget.
    ///
    /// After 30 seconds on the device clock, or if it goes backwards, allow the first later
    /// step with work to run. Defer the rest once a later step has done work or failed.
    /// Continue next time from the first deferred step, or after the first failing later
    /// step if it supplied the first routine error. The host sets request timeouts.
    ///
    /// For example, an automatic renewal sends a certificate and its bundle parts in batches
    /// of up to eight operations. With one part each, four renewals send four `POST /ops`
    /// batches. Four completed renewals also make four deliveries and write four backups
    /// and four publications. Account and Homeserver reads add requests, as do other due
    /// steps (design note, section 4.5).
    pub async fn run_due(&mut self) -> Result<RunDue> {
        // One budget for the whole run, however its steps nest: a `resume` inside a step
        // spends from it too. The guard gives it back when the run ends or is dropped.
        self.left = RunDue::default();
        let _budget = self.budget();
        Box::pin(self.run_due_steps()).await
    }

    /// The steps of [`Signer::run_due`], within its budget.
    async fn run_due_steps(&mut self) -> Result<RunDue> {
        let began = self.env.clock.now_ms();
        let _conflict_judged = self.scope_conflict_judged();
        // While a hand-over or a take-over is in progress, only its own step runs: nothing
        // routine is signed, and what is owed stays owed (Dispatch wire 3.12).
        self.refresh().await?;
        if self.state.handover.handing_over.is_some() || self.state.handover.taking_over {
            self.resume().await?;
            return Ok(self.left);
        }
        // A publication that failed doesn't hold back the closings owed at the Dispatch.
        let erased_before = self.state.erased;
        let resumed = self.resume().await;
        // The run that completes an erasure has nothing more to do (Dispatch spec 12.7).
        if self.state.erased && !erased_before {
            return resumed.map(|()| self.left);
        }
        // A failed Homeserver step lets the later steps run, unless a flow is left, or a
        // restore's version naming this install is still owed: every later step waits for
        // that one (Dispatch wire 3.13).
        if let Err(error) = &resumed
            && (self.flow.is_some()
                || super::gate::owed_version_refusal(&self.state).is_some()
                || !matches!(error, SignerError::Homeserver(_)))
        {
            // A pending revocation still goes to the Dispatch: it signs nothing new, and
            // cutting the app off is the safe step. What it can't send stays pending.
            if !self.ends_the_call(error)
                && let Err(error) = self.revoke_at_dispatch().await
                && self.ends_the_call(&error)
            {
                return Err(error);
            }
            return resumed.map(|()| self.left);
        }
        // One step's failure holds back no other: the steps after it run all the same, and the
        // first error is returned once they have. Only what is about the account every step
        // asks for ends the run where it is met ([`Signer::ends_the_call`]).
        let mut failed = match self.complete_removals().await {
            Err(error) if self.ends_the_call(&error) => return Err(error),
            removed => removed.err(),
        };
        // The later steps start only within the run's time, and the next run does the rest,
        // from the step this one didn't start, or from the one after a step that failed, so
        // that one goes last. Past the run's time, a step that had nothing to do passes the
        // turn on, so one that has work always runs: a device clock that jumps, or goes back
        // and so can't be read as time spent, holds none of them back for good.
        let from = usize::from(self.state.due_from) % LATER.len();
        let mut next = 0;
        let mut worked = false;
        for n in 0..LATER.len() {
            let at = (from + n) % LATER.len();
            let now = self.env.clock.now_ms();
            let past = now < began || now - began >= super::RUN_DUE_STEPS_MS;
            if past && worked {
                self.left.steps_left = true;
                next = at;
                break;
            }
            let did = match LATER[at] {
                Later::Closings => self.complete_renewals().await.map(|done| !done.is_empty()),
                Later::FullBundles => self.serve_full_bundles().await.map(|done| !done.is_empty()),
                Later::Renewals => self.renew_expiring().await.map(|done| !done.is_empty()),
                Later::Publication => self.republish().await,
            };
            match did {
                Ok(did) => worked |= did,
                Err(error) if self.ends_the_call(&error) => return Err(error),
                Err(error) => {
                    worked = true;
                    if failed.is_none() {
                        next = (at + 1) % LATER.len();
                        failed = Some(error);
                    }
                }
            }
        }
        if usize::from(self.state.due_from) != next {
            let mut state = self.state.clone();
            state.due_from = u8::try_from(next).unwrap_or(0);
            self.commit(state, self.flow.clone()).await?;
        }
        if let Some(error) = failed {
            return Err(error);
        }
        resumed.map(|()| self.left)
    }

    /// Renew the certificate of every current app once less than half its lifetime remains,
    /// each with the lifetime its certificate has, from now, in a renewing version of its own:
    /// a lifetime the user chose short stays short (Dispatch spec 3.1, 3.2; Dispatch wire 3.8,
    /// Appendix A, A28). Returns the apps renewed.
    ///
    /// - Current is spec 3.4's sense, whatever the certificate's expiry: the newest
    ///   `identity.json` lists the app, and it is neither revoked, being revoked, nor departed.
    ///   An app whose certificate has expired already is renewed too, which is how it comes
    ///   back: the Dispatch takes the signer's renewal for it although its certificate has
    ///   expired (Dispatch wire 3.8 "An expired certificate"). One that hasn't joined is left:
    ///   the Dispatch takes no `cert.put` for it yet (Dispatch wire 6.2).
    /// - An app with a renewal still open is renewed again, once: each renewal adds a
    ///   `renewed` entry, and a newer `cert.put` replaces the one the Dispatch stores (Dispatch
    ///   wire 3.3, 3.8). After two automatic renewals in a row that no record of the app took
    ///   up, it isn't renewed again by itself, with [`Alert::RenewalsStopped`], and lapses at
    ///   its expiry. A renewal the user asks for, or a record carrying the newest certificate,
    ///   starts the count again (Dispatch spec 3.1).
    /// - Half the lifetime is judged on the Dispatch's signed time, from its `GET /apps` answer.
    ///   The certificate is stamped with the device clock, so while that clock and the
    ///   Dispatch's time differ by more than the clock tolerance, nothing is renewed by itself,
    ///   with [`Alert::ClockOff`] (Dispatch spec 10.1).
    /// - A renewal the user didn't ask for never changes what a certificate grants: an app
    ///   whose scopes a registered protocol no longer owns or a scope rule now refuses, or
    ///   which the protocols' tables now give other Dispatch permissions, or whose certificate
    ///   names a permission this version doesn't know (Dispatch wire 3.1), is skipped, with
    ///   [`Alert::RenewalSkipped`] naming why (design note, decision 2). A refusal that
    ///   concerns one app only doesn't hold back the others.
    /// - [`Alert::ClockOff`] clears itself at the first run that finds the clocks agreeing.
    /// - At most four are renewed in one call, the soonest to expire first, an app whose
    ///   renewal the Dispatch refused, automatic or the user's, behind the others; the rest at
    ///   the next run, which half a lifetime leaves ample time for. Outside a run the call
    ///   has a budget of its own, which the steps each renewal runs again share
    ///   ([`Signer::run_due`]).
    ///
    /// # Errors
    ///
    /// As [`Signer::renew`]. A renewal the Dispatch refuses for good holds back none of the
    /// others: the first refusal is returned once they are made. Any other failure of the
    /// Dispatch, the Homeserver or the store stops the call; a renewal it cut short is finished
    /// by [`Signer::resume`], and the apps left are renewed at the next run.
    pub async fn renew_expiring(&mut self) -> Result<Vec<[u8; 16]>> {
        let _budget = self.budget();
        let read = self.ready_at_dispatch().await?;
        let (statuses, dispatch_time) = (read.answer.apps, read.answer.server_time);
        let newest = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        // The device clock when the answer came, not after the reads since.
        if clock_agrees(read.device_ms, dispatch_time).is_err() {
            return self.skip_renewals(vec![Alert::ClockOff]).await;
        }
        // The clocks agree again: the alert has served.
        if self.alerts().contains(&Alert::ClockOff) {
            let mut state = self.state.clone();
            state.retain_alerts(|alert| *alert != Alert::ClockOff);
            self.commit(state, None).await?;
        }
        let certs = self.held_certs()?;
        let mut due = Vec::new();
        let mut skipped = Vec::new();
        // The apps a record shows back, which leave the count of untaken renewals.
        let mut taken = Vec::new();
        for listed in &newest.body().apps {
            let removed = statuses.iter().any(|s| {
                s.app_id == listed.app_id && (s.revoked_at.is_some() || s.departed_at.is_some())
            });
            let Some(cert) = certs.iter().find(|c| c.hash() == listed.cert) else {
                continue;
            };
            let carried = statuses
                .iter()
                .any(|s| s.app_id == listed.app_id && s.record_cert == Some(listed.cert));
            if carried {
                taken.push(listed.app_id);
            }
            // An app that hasn't joined can't be renewed yet (Dispatch wire 6.2), and one being
            // cut off goes: neither takes a place among the renewals a run makes.
            let joined = statuses
                .iter()
                .any(|s| s.app_id == listed.app_id && s.record_cert.is_some());
            if removed
                || !joined
                || self.cut_off(&listed.app_id)
                || !past_half_lifetime(cert, dispatch_time)
            {
                continue;
            }
            // Two automatic renewals in a row untaken: the app stays away, and the user
            // decides (Dispatch spec 3.1).
            if !carried && self.untaken_renewals(&listed.app_id) >= RENEWALS_LEFT_UNTAKEN {
                skipped.push(Alert::RenewalsStopped {
                    app_id: listed.app_id,
                    expires_at: cert.expires_at(),
                });
                continue;
            }
            // A later version's certificate is left as it is (Dispatch spec 12.8).
            if written_by_later_version(cert) {
                let permissions = cert.unknown_permissions().map(str::to_owned).collect();
                skipped.push(Alert::RenewalSkipped {
                    app_id: listed.app_id,
                    reason: RenewalSkip::WrittenByLaterVersion { permissions },
                });
                continue;
            }
            // The certificate as it is: the same scopes, and the permissions it holds.
            let reason = match self.env.protocols.terms(cert.scopes()) {
                Err(SignerError::Refused(Refusal::UnknownScopes { scopes })) => {
                    Some(RenewalSkip::UnownedScopes { scopes })
                }
                Err(SignerError::Refused(Refusal::ProtocolRule { protocol, reason })) => {
                    Some(RenewalSkip::ScopesRefused {
                        protocol: Some(protocol),
                        reason,
                    })
                }
                Err(SignerError::Refused(Refusal::Scopes(reason))) => {
                    Some(RenewalSkip::ScopesRefused {
                        protocol: None,
                        reason,
                    })
                }
                Err(error) => return Err(error),
                Ok(terms) if terms.permissions != cert.permissions() => {
                    let names = |all: &[Permission]| all.iter().map(ToString::to_string).collect();
                    Some(RenewalSkip::PermissionsChanged {
                        held: names(cert.permissions()),
                        now: names(&terms.permissions),
                    })
                }
                Ok(_) => None,
            };
            match reason {
                Some(reason) => skipped.push(Alert::RenewalSkipped {
                    app_id: listed.app_id,
                    reason,
                }),
                // The lifetime it has, from now: a short one the user chose stays short.
                None => due.push((
                    listed.app_id,
                    cert.expires_at().saturating_sub(cert.issued_at()),
                    cert.expires_at(),
                )),
            }
        }
        self.renewals_taken(&taken).await?;
        // A stopped app that owns open or `unknown` attempts: they are its own until its
        // expiry, and orphaned then, so the user is told so beside the stop (Dispatch spec 3.2,
        // 10.2). In the same commit as the stops.
        let lapsing: Vec<([u8; 16], u64, u64)> = skipped
            .iter()
            .filter_map(|alert| match alert {
                Alert::RenewalsStopped { app_id, expires_at } => Some((
                    *app_id,
                    *expires_at,
                    super::revocation::open_attempts_of(&statuses, app_id),
                )),
                _ => None,
            })
            .collect();
        let mut state = self.state.clone();
        for alert in skipped {
            state.alert(alert);
        }
        lapsing_in(&mut state, &lapsing);
        if state != self.state {
            self.commit(state, None).await?;
        }
        // The soonest to expire first, as many as the run's budget renews: the rest are due at
        // the next. Only apps that can be renewed are due, and an app whose renewal the Dispatch
        // refused, automatic or the user's own, goes behind the others, so none holds a place
        // for good.
        let refused = |app: &[u8; 16]| {
            self.alerts()
                .iter()
                .any(|alert| matches!(alert, Alert::RenewalRefused { app_id, .. } if app_id == app))
        };
        due.sort_by_key(|(app_id, _, expires_at)| (refused(app_id), *expires_at));
        let allowed = self.allowance().renewals;
        if due.len() > allowed {
            self.left.renewals_left = true;
            due.truncate(allowed);
        }
        let tried = due.len();
        self.spend(|run| run.renewals = run.renewals.saturating_sub(tried));
        let mut renewed = Vec::new();
        let mut refused_now = None;
        for (app_id, lifetime, _) in due {
            self.ready().await?;
            let by = RenewedBy::Automatic { lifetime };
            match self
                .renew_listed(app_id, CertChange::default(), None, by)
                .await
            {
                Ok(_) => renewed.push(app_id),
                // At the size a delivery may carry: no renewal can be delivered, and the
                // near-limit alert tells the user (design note, section 11).
                Err(SignerError::Refused(Refusal::IdentityTooLarge { .. }))
                    if self.flow.is_none() =>
                {
                    break;
                }
                Err(SignerError::Refused(
                    Refusal::NotJoined
                    | Refusal::NotListed
                    | Refusal::CutOff
                    | Refusal::Superseded { .. }
                    | Refusal::Scopes { .. }
                    | Refusal::UnknownScopes { .. }
                    | Refusal::ProtocolRule { .. },
                )) if self.flow.is_none() => {}
                Err(error) if error.is_creation_conflict() => return Err(error),
                // The Dispatch refused it for good, and its flow has ended with the alert: the
                // next app's renewal goes on, as a refusal for one app doesn't concern another,
                // and the first refusal is returned once the others are made.
                Err(
                    error @ SignerError::Dispatch(ClientError::Dispatch {
                        status: 400..=499, ..
                    }),
                ) if self.flow.is_none() => {
                    refused_now.get_or_insert(error);
                }
                Err(error) => return Err(error),
            }
        }
        match refused_now {
            Some(error) => Err(error),
            None => Ok(renewed),
        }
    }

    /// How many automatic renewals of `app_id` in a row no record has taken up.
    fn untaken_renewals(&self, app_id: &[u8; 16]) -> usize {
        self.state
            .untaken_renewals
            .iter()
            .filter(|(id, _)| id == app_id)
            .count()
    }

    /// The apps in `apps` are back: their count of untaken renewals starts again, and
    /// [`Alert::RenewalsStopped`] goes (Dispatch spec 3.1).
    async fn renewals_taken(&mut self, apps: &[[u8; 16]]) -> Result<()> {
        let mut state = self.state.clone();
        renewals_taken_in(&mut state, apps);
        if state != self.state {
            self.commit(state, self.flow.clone()).await?;
        }
        Ok(())
    }

    /// Raise `alerts` for renewals the signer leaves to the user; renews nothing.
    async fn skip_renewals(&mut self, alerts: Vec<Alert>) -> Result<Vec<[u8; 16]>> {
        let mut state = self.state.clone();
        for alert in alerts {
            state.alert(alert);
        }
        if state != self.state {
            self.commit(state, None).await?;
        }
        Ok(Vec::new())
    }
}

/// The count of untaken renewals of each app in `apps` starts again in `state`, and its
/// [`Alert::RenewalsStopped`] and [`Alert::LapsingWithOpenAttempts`] go: the app is back,
/// the user renewed it, or it is removed (Dispatch spec 3.1).
pub(super) fn renewals_taken_in(state: &mut SignerState, apps: &[[u8; 16]]) {
    state.untaken_renewals.retain(|(id, _)| !apps.contains(id));
    state.retain_alerts(|alert| {
        !matches!(alert, Alert::RenewalsStopped { app_id, .. }
            | Alert::LapsingWithOpenAttempts { app_id, .. } if apps.contains(app_id))
    });
}

/// Bring [`Alert::LapsingWithOpenAttempts`] in `state` up to date with `stopped`, each app
/// whose renewals stopped this run with its expiry and its count of attempts open or
/// `unknown`: a held warning keeps its place with the count and expiry brought up to date,
/// a new one goes last, and one for an app not stopped now, or with none, goes.
fn lapsing_in(state: &mut SignerState, stopped: &[([u8; 16], u64, u64)]) {
    for (app_id, expires_at, count) in stopped {
        state.update_alert(
            Alert::LapsingWithOpenAttempts {
                app_id: *app_id,
                expires_at: *expires_at,
                open_attempts: *count,
            },
            |alert| {
                matches!(alert, Alert::LapsingWithOpenAttempts { app_id: held, .. }
                    if held == app_id)
            },
            || *count > 0,
        );
    }
    state.retain_alerts(|alert| match alert {
        Alert::LapsingWithOpenAttempts {
            app_id,
            open_attempts,
            ..
        } => *open_attempts > 0 && stopped.iter().any(|(id, _, _)| id == app_id),
        _ => true,
    });
}

/// Whether the device clock, `now`, agrees with the Dispatch's signed time within the clock
/// tolerance (Dispatch spec 10.1): a certificate is stamped with the device clock.
pub(super) fn clock_agrees(now: u64, dispatch_time: u64) -> Result<()> {
    if now.abs_diff(dispatch_time) > CLOCK_TOLERANCE_MS {
        return Err(Refusal::ClockOff {
            device_ms: now,
            dispatch_ms: dispatch_time,
        }
        .into());
    }
    Ok(())
}

/// Whether less than half of `cert`'s lifetime remains at `now` (Dispatch spec 3.2).
fn past_half_lifetime(cert: &AppCert, now: u64) -> bool {
    let lifetime = cert.expires_at().saturating_sub(cert.issued_at());
    cert.expires_at().saturating_sub(now).saturating_mul(2) < lifetime
}

/// The app request a renewal answers (Dispatch wire 3.9 step 5): the request, the auth request
/// it travels with, and the capabilities the grant covers.
pub(super) struct Answering<'a> {
    pub(super) request: &'a AppRequest,
    pub(super) auth: &'a AuthRequest,
    pub(super) caps: &'a str,
}

/// A batch operation, with the key bundle part it stores, if any.
pub(super) type Op = (OpKind, Option<StoredPart>);

/// The current apps a rotation gives no part on purpose, and the alerts that come with it.
#[derive(Default)]
pub(super) struct LeftOut {
    /// Their App IDs.
    pub(super) apps: Vec<[u8; 16]>,
    /// The alerts to raise.
    pub(super) alerts: Vec<Alert>,
}

/// Why a rotation gives a current app no part, on purpose.
enum NoPart {
    /// The app's certificate has expired.
    Expired,
    /// These scopes of its certificate have no registered protocol, so their keys can't be
    /// judged (design note, decision 2).
    Unowned(Vec<String>),
}

/// Whether a rotation gives the app of `status` no part, `cert` being the certificate the
/// newest version lists for it and `now` the Dispatch's signed time of `status`.
fn no_part(
    protocols: &Protocols,
    cert: Option<&AppCert>,
    status: &AppStatus,
    now: u64,
) -> Option<NoPart> {
    // The Dispatch shows no expiry for an app without a record: the listed certificate, the
    // one it will join with, says it (Dispatch wire 7.4.12).
    let expires_at = status.cert_expires_at.or(cert.map(AppCert::expires_at));
    if expires_at.is_some_and(|at| at <= now) {
        return Some(NoPart::Expired);
    }
    let unowned = protocols.unowned(cert?.scopes());
    (!unowned.is_empty()).then_some(NoPart::Unowned(unowned))
}

/// Match the signer's parts for the listed certificate with the ranges still at the
/// service. If it stored parts for another certificate of this app, the cursor cannot
/// say which keys the app holds (Dispatch wire 3.5, 7.4.12).
pub(super) fn listed_bundle_ranges(
    parts: &[StoredPart],
    listed: &ListedApp,
    status: &AppStatus,
) -> (Option<u64>, Vec<(u64, u64)>) {
    let mut held = status.keys_through;
    let mut stored = Vec::new();
    for part in parts.iter().filter(|part| part.app_id == listed.app_id) {
        if part.cert != listed.cert {
            held = None;
        } else if status
            .bundle_ranges
            .iter()
            .any(|r| r.first == part.first_epoch && r.last == part.last_epoch)
        {
            stored.push((part.first_epoch, part.last_epoch));
        }
    }
    (held, stored)
}

/// Whether a later version of the signer issued `cert`: it names a Dispatch permission this
/// version doesn't know, or holds `suite_keys`, which this version doesn't write. A certificate
/// signed over it here would drop either (Dispatch spec 12.8; Dispatch wire 3.8).
fn written_by_later_version(cert: &AppCert) -> bool {
    cert.unknown_permissions().next().is_some() || cert.body().suite_keys.is_some()
}

/// Refuse to build on a certificate a later version of the signer issued
/// ([`written_by_later_version`]).
///
/// # Errors
///
/// [`Refusal::WrittenByLaterVersion`].
pub(super) fn check_renewable(cert: &AppCert) -> Result<()> {
    if written_by_later_version(cert) {
        return Err(Refusal::WrittenByLaterVersion.into());
    }
    Ok(())
}

/// Whether a scope has keys, for a rotation: one no registered protocol owns counts as keyed,
/// so removing it rotates, as its keys can't be judged (design note, decision 2).
pub(super) fn keyed(protocols: &Protocols) -> impl Fn(&str) -> bool + '_ {
    |scope| protocols.has_keys(scope) || !protocols.knows_scope(scope)
}

/// Add `sealed`'s parts for `app_id`, made for the certificate `cert`, to the operations.
pub(super) fn push_parts(
    ops: &mut Vec<Op>,
    app_id: [u8; 16],
    cert: [u8; 32],
    sealed: Vec<BundlePart>,
) {
    for part in sealed {
        let stored = StoredPart {
            app_id,
            first_epoch: part.first_epoch,
            last_epoch: part.last_epoch,
            cert,
        };
        ops.push((
            OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: app_id,
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }),
            Some(stored),
        ));
    }
}

/// Raise [`Alert::RenewalRefused`] for `app_id` in `state`, or bring the one held up to date
/// in its place (Dispatch spec 3.2). `asked` is what the user asked of the renewal, `None` for an
/// automatic one. One alert per app, and the user's wins: an automatic renewal's refusal
/// leaves the user's alert and what they asked as they are, while a second renewal the user
/// asked for adds what it asks to the first's.
pub(super) fn refused_in(state: &mut SignerState, app_id: [u8; 16], asked: Option<AskedRenewal>) {
    state.keep_asked_with_alerts();
    let fresh = match asked {
        None if state.asked_renewals.iter().any(|a| a.app_id == app_id) => return,
        None => Alert::RenewalRefused {
            app_id,
            reduction: false,
            by_user: false,
        },
        Some(asked) => {
            let merged = match state.asked_renewals.iter_mut().find(|a| a.app_id == app_id) {
                Some(held) => {
                    held.merge(&asked);
                    held.clone()
                }
                None => {
                    state.asked_renewals.push(asked.clone());
                    asked
                }
            };
            Alert::RenewalRefused {
                app_id,
                reduction: merged.reduction(),
                by_user: true,
            }
        }
    };
    state.update_alert(
        fresh,
        |alert| matches!(alert, Alert::RenewalRefused { app_id: held, .. } if *held == app_id),
        || true,
    );
}

/// The steps of [`Signer::run_due`] after the removals, in their order: past the run's time,
/// one starts only while none before it in the run has had work.
#[derive(Clone, Copy)]
enum Later {
    Closings,
    FullBundles,
    Renewals,
    Publication,
}

/// [`Later`]'s steps in their order, a run starting from the one the last run didn't start.
const LATER: [Later; 4] = [
    Later::Closings,
    Later::FullBundles,
    Later::Renewals,
    Later::Publication,
];

/// What a [`Signer::run_due`] left for the next run because one of its bounds cut it short
/// (design note, section 4.5): a host that sees [`RunDue::more_due`] may run again soon
/// instead of waiting for its schedule, a minute later say, and not at once: a bound can cut
/// run after run short while what it holds back is blocked, such as a device clock that
/// jumps at every run, so `more_due` may stay true. Work owed for another reason, such as a
/// Dispatch that can't be reached, isn't counted: the errors and alerts say that.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RunDue {
    /// More certificates were due for renewal than one run renews.
    pub renewals_left: bool,
    /// More full-bundle requests were pending than one run answers.
    pub full_bundles_left: bool,
    /// More removed apps' records were owed, to check or to delete, than one run handles.
    pub deletions_left: bool,
    /// The run's time passed before all its later steps started.
    pub steps_left: bool,
}

impl RunDue {
    /// Whether any bound cut the run short.
    pub fn more_due(&self) -> bool {
        self.renewals_left || self.full_bundles_left || self.deletions_left || self.steps_left
    }
}
