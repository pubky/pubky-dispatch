//! Provider-loss recovery with the identity key alone (Dispatch spec 12.6, 12.8).

use pubky_dispatch_client::ClientError;
use pubky_dispatch_client::client::answers::AppsAnswer;
use pubky_dispatch_core::enc::{hash, random_bytes};
use pubky_dispatch_core::records::{
    AccountAssociation, AccountObservation, CLOCK_TOLERANCE_MS, Enrollment, EnrollmentBody,
    IdentityDoc, IdentityPolicy, Limits,
};

use super::reconcile::{OtherCopies, copies_of};
use super::survey::{
    AppFate, BackupFound, Carried, KeyRecoveryConfirmed, KeyRecoveryKind, KeyRecoverySurvey,
    MAX_SERVICES, PublishedCopies, digest_of, discovery_of, no_answer_for_now, no_copy_time, stop,
    unavailable,
};
use crate::error::{KeyRecoveryStop, Result, SignerError};
use crate::key::{BackupView, IdentityKeyring};
use crate::signer::clients::{RequestClient, Target};
use crate::signer::restore::{RestoreLocal, no_copy};
use crate::signer::{CAP_HEADROOM, Signer, SignerEnv, enrollment_limit, gate};
use crate::state::{self, Flow, KeyLoss, Newest, RecoveryEnrollment, Service, SignerState};

/// What a store holds for the identity, whatever its state, for a provider loss with the key
/// alone (Dispatch spec 12.8): the records it starts from, what binds them, the copies they
/// hold, and the generation a recovery they declared sent a start for.
struct LossFound {
    kept: SignerState,
    /// A backup a delivery in flight sealed, as the store's flow holds it.
    sealed: Option<Vec<u8>>,
    local: RestoreLocal,
    marks: Vec<IdentityDoc>,
    generations: u64,
}

/// [`LossFound`] from what the store read, `records`: a state that decodes counts whatever it
/// says, and so does a version a flow that decodes signed; nothing else is kept but the
/// version that the new records `fresh` ([`state::fresh`]) sign above. Those are what it
/// starts from when no state decodes.
fn loss_found(records: state::ReadRecords, fresh: &SignerState) -> LossFound {
    let identity = fresh.identity;
    let state = records.state.ok().flatten();
    let flow = records.flow.ok().flatten();
    let mut local = RestoreLocal::from_state(state.clone(), &identity);
    let mut marks = copies_of(&local);
    // A version a flow signed may have reached a service, and spent its version and epoch.
    let signed = flow.as_ref().and_then(Flow::signed);
    // The backup a delivery sealed, and the App IDs a declared recovery's enrollment names
    // revoked, count as the records' own, whether the state decodes or not; so do those the
    // recovery held apart, in a state that decodes.
    let sealed = match &flow {
        Some(Flow::Deliver {
            backup: Some(backup),
            ..
        }) => serde_json::to_vec(backup).ok(),
        _ => None,
    };
    let enrolled_revoked = flow
        .as_ref()
        .map(|flow| flow.enrolled_revoked(&identity))
        .unwrap_or_default();
    if let Some(doc) = signed.and_then(|signed| state::stored_identity(signed, &identity).ok()) {
        local.signed_through = Some(local.signed_through.unwrap_or(0).max(doc.version()));
        local.epoch_through = Some(local.epoch_through.unwrap_or(0).max(doc.data_epoch()));
        marks.push(doc);
    }
    let mut kept = state.unwrap_or_else(|| fresh.clone());
    let withheld = std::mem::take(&mut kept.revocation.withheld_removals);
    for app in enrolled_revoked.into_iter().chain(withheld) {
        if !kept.revocation.tombstones.contains(&app) {
            kept.revocation.tombstones.push(app);
        }
    }
    kept.signed_through = local
        .signed_through
        .unwrap_or(0)
        .max(fresh.signed_through)
        .max(kept.records_behind.unwrap_or(0));
    kept.epoch_through = local.epoch_through.unwrap_or(0);
    // A hand-over in progress lets its target sign the next version, which nothing may show.
    if let Some(handed) = kept
        .handover
        .handing_over
        .as_ref()
        .and_then(|h| state::stored_identity(&h.doc, &identity).ok())
    {
        kept.signed_through = kept.signed_through.max(handed.version().saturating_add(1));
    }
    // A recovery declared already may have sent a start for the generation after the lost
    // one, and the records may have seen a version of their own at a higher one.
    let generations = kept
        .recovery
        .lost_generation
        .filter(|_| kept.recovery.recovering)
        .map_or(0, |lost| lost.saturating_add(1))
        .max(kept.generation_seen);
    LossFound {
        kept,
        sealed,
        local,
        marks,
        generations,
    }
}

/// Of the App IDs `revoked` (ascending), those a move's enrollment carrying `base` could
/// carry within seven eighths of its cap, with the headroom every version keeps (Dispatch wire
/// 3.7, 7.1), so the identity's later versions still fit. Revoked apps `base` lists or removes always stay. When
/// more were found than fit, as when disjoint sources each hold many, the others, revoked
/// apps no version lists or removes any more, go: the same loss as when no source holds
/// them, and no recovery is ever refused for their number (Dispatch spec 12.8).
fn enrollable(base: Option<&IdentityDoc>, revoked: Vec<[u8; 16]>) -> Result<Vec<[u8; 16]>> {
    let Some(limit) = enrollment_limit() else {
        return Ok(revoked);
    };
    let named = |app: &[u8; 16]| {
        base.is_some_and(|base| {
            base.listed_cert(app).is_some() || base.body().removed.iter().any(|r| &r.app_id == app)
        })
    };
    let (kept, rest): (Vec<[u8; 16]>, Vec<[u8; 16]>) = revoked.into_iter().partition(named);
    let policy = base.map_or_else(IdentityPolicy::default, |base| base.body().policy);
    let fits = |taken: usize| -> Result<bool> {
        let ids: Vec<[u8; 16]> = kept.iter().chain(&rest[..taken]).copied().collect();
        let bytes = Enrollment::max_request_len(&policy, base.map(IdentityDoc::signed), &ids)?;
        // An eighth of the cap stays free for the content the identity adds later.
        Ok(bytes.saturating_add(CAP_HEADROOM) <= limit - limit / 8)
    };
    let (mut fitting, mut over) = (0, rest.len());
    if !fits(over)? {
        while over - fitting > 1 {
            let middle = fitting + (over - fitting) / 2;
            if fits(middle)? {
                fitting = middle;
            } else {
                over = middle;
            }
        }
    } else {
        fitting = over;
    }
    let mut taken: Vec<[u8; 16]> = kept
        .into_iter()
        .chain(rest.into_iter().take(fitting))
        .collect();
    taken.sort_unstable();
    Ok(taken)
}

/// The backup on the Homeserver, `found`, and one the store's flow sealed, `sealed`, as one:
/// the revoked App IDs, the certificates and the picked times of both. The Homeserver's
/// document stands, else the sealed one's.
fn merged_views(found: Option<BackupView>, sealed: Option<BackupView>) -> Option<BackupView> {
    match (found, sealed) {
        (Some(mut view), Some(other)) => {
            for app in other.revoked_apps {
                if !view.revoked_apps.contains(&app) {
                    view.revoked_apps.push(app);
                }
            }
            for cert in other.certs {
                if !view.certs.iter().any(|held| held.hash() == cert.hash()) {
                    view.certs.push(cert);
                }
            }
            view.pending_distrust.extend(other.pending_distrust);
            Some(view)
        }
        (view, other) => view.or(other),
    }
}

/// A provider loss's survey, with what it builds on.
#[derive(Clone, Debug)]
pub(super) struct LossPlan {
    survey: KeyRecoverySurvey,
    observation: AccountObservation,
    base: Option<IdentityDoc>,
    lost: u64,
    versions: u64,
    answer: AppsAnswer,
    view: Option<BackupView>,
    /// The hash of the bytes of the backup on the Homeserver, for one that opened.
    backup: Option<[u8; 32]>,
    others: OtherCopies,
}

impl LossPlan {
    /// This plan, its survey carrying it.
    fn carried(mut self) -> Self {
        self.survey.carried = Some(Carried(std::sync::Arc::new(self.clone())));
        self
    }

    /// The plan the declaration acts on: `shown`, the one the user confirmed, with what this
    /// one, read again at the declaration, adds that doesn't change what the user saw. A
    /// source that shows less now, or none, changes nothing. A copy above the one confirmed,
    /// a revocation or an earlier time not shown, or another key or account at the service
    /// picked is new to the user, and refused (Dispatch spec 12.8).
    fn settle(self, shown: &Self) -> Result<Self> {
        let changed = || stop(KeyRecoveryStop::SurveyChanged);
        let (now, then) = (&self.survey, &shown.survey);
        if now.identity != then.identity
            || now.origin != then.origin
            || now.service_key != then.service_key
            || now.discovery != then.discovery
        {
            return Err(changed());
        }
        match (&shown.base, &self.base) {
            (_, None) => {}
            (None, Some(_)) => return Err(changed()),
            (Some(confirmed), Some(read)) => {
                if read.hash() != confirmed.hash()
                    && (read.generation(), read.version())
                        >= (confirmed.generation(), confirmed.version())
                {
                    return Err(changed());
                }
            }
        }
        if now.revoked.iter().any(|app| !then.revoked.contains(app)) {
            return Err(changed());
        }
        let revoked_from = |fate: &AppFate| match fate {
            AppFate::RemovedAtDispatch { distrust_from }
            | AppFate::RevocationPending { distrust_from } => Some(*distrust_from),
            _ => None,
        };
        for (app, fate) in &now.apps {
            let Some(from_now) = revoked_from(fate) else {
                continue;
            };
            let Some((_, confirmed)) = then.apps.iter().find(|(id, _)| id == app) else {
                continue;
            };
            match revoked_from(confirmed) {
                None => return Err(changed()),
                Some(from_then) => {
                    if from_now.is_some_and(|t| from_then.is_none_or(|c| t < c)) {
                        return Err(changed());
                    }
                }
            }
        }
        // Nor did the user see that an app shown to stay will go.
        let stays = |app: &[u8; 16]| then.apps.contains(&(*app, AppFate::Stays));
        if self.others.disputed.iter().any(stays) {
            return Err(changed());
        }
        for earlier in &now.earlier {
            let known = then
                .earlier
                .iter()
                .any(|e| e.app_id == earlier.app_id && e.distrust_from <= earlier.distrust_from);
            if !known {
                return Err(changed());
            }
        }
        let mut settled = shown.clone();
        settled.survey.carried = None;
        settled.observation = self.observation;
        settled.lost = settled.lost.max(self.lost);
        settled.versions = settled.versions.max(self.versions);
        if let (Some(view), Some(read)) = (&mut settled.view, &self.view) {
            for cert in &read.certs {
                if !view.certs.iter().any(|held| held.hash() == cert.hash()) {
                    view.certs.push(cert.clone());
                }
            }
        }
        settled.answer.apps.extend(self.answer.apps);
        settled.others.epochs = settled.others.epochs.max(self.others.epochs);
        settled.others.ends.extend(self.others.ends);
        Ok(settled)
    }
}

/// The copy of the highest generation, then version, of `docs`, the first of equals: the
/// ones a service took come first.
fn highest(docs: &[IdentityDoc]) -> Option<&IdentityDoc> {
    docs.iter()
        .fold(None, |best: Option<&IdentityDoc>, doc| match best {
            Some(best)
                if (best.generation(), best.version()) >= (doc.generation(), doc.version()) =>
            {
                Some(best)
            }
            _ => Some(doc),
        })
}

impl Signer {
    /// Survey a provider loss with the identity key alone, at the service at `origin` the
    /// user picked (Dispatch spec 12.6, 12.8): from whatever the store holds for the identity
    /// but the records of another version of the signer, so from no records, usable ones in any
    /// state, or damaged ones, with no [`Signer`] open for it. It reads, and writes nothing;
    /// [`Signer::declare_provider_loss_with_key`] carries it out.
    ///
    /// It builds on the highest copy of `identity.json` the identity key signed that any
    /// source shows: the Homeserver's, one in a backup that opens, the store's records and
    /// the versions its flows signed, and the copy of every service those name, and of the
    /// one picked, where they serve the account. It declares that copy's
    /// generation lost, or a higher one a recovery the records declared sent a start for.
    ///
    /// Close an open signer for this identity first ([`Signer::close`]): while one owns its
    /// records, this call is refused with `StoreError::InUse`.
    ///
    /// # Errors
    ///
    /// [`crate::Refusal::KeyRecovery`] with [`KeyRecoveryStop::NotServing`] when the service at
    /// `origin` doesn't answer the account discovery (another service is the way on), or
    /// [`crate::Refusal::WrittenByLaterVersion`]; [`crate::RecordsFault::InvalidHeader`] for records of
    /// another version of the signer, which the updated app opens; an `origin` that isn't a
    /// Dispatch origin; the Dispatch's, the Homeserver's or the store's error.
    pub async fn survey_provider_loss_with_key(
        env: SignerEnv,
        keyring: IdentityKeyring,
        origin: &str,
    ) -> Result<KeyRecoverySurvey> {
        let (signer, found) = Self::loss_target(env, keyring).await?;
        Ok(signer.loss_plan(&found, origin, None).await?.survey)
    }

    /// Declare a provider loss with the identity key alone, once the user confirmed its
    /// survey ([`Signer::survey_provider_loss_with_key`]), and recover at the service they
    /// picked (Dispatch spec 12.6, 12.8). Like the survey, it takes whatever the store holds
    /// but the records of another version of the signer, with no [`Signer`] open for the
    /// identity: a hand-over, a take-over, an erasure or a flow in progress, another install
    /// named, records behind, an alarm or a recovery already declared, and damaged records.
    /// Returns the signer, once the recovery's version is delivered and published.
    ///
    /// Before anything is written, everything is read again. A source that shows less now,
    /// or nothing, changes nothing: the declaration acts on the survey confirmed. A copy above
    /// the one confirmed, a revocation or an earlier time it didn't show, or another key or
    /// account at the service picked is refused. The enrollment at that service is signed.
    /// Then the records it rebuilt and the declaration are committed in one write, and the
    /// provider loss goes on as one declared with [`Signer::declare_provider_loss`]: the
    /// enrollment, whose answer must name the key the discovery showed, the version naming
    /// this install at the next generation, under a new signer ID unless the records show
    /// that it signed that copy itself, built on the copy the survey showed, above every
    /// version any source or the survey showed or the records spent, and its delivery. Its
    /// backup is written once that delivery has won, over the very backup the survey read,
    /// whatever that one names.
    ///
    /// Close an open signer for this identity first ([`Signer::close`]): while one owns its
    /// records, this call is refused with `StoreError::InUse`. Once this returns, the host
    /// saves [`Signer::install_id`] in the app's own backup.
    ///
    /// # Errors
    ///
    /// [`KeyRecoveryStop::SurveyChanged`] for something the survey didn't show, or when
    /// `confirmed` isn't a provider loss's: survey again; [`crate::Refusal::IdentityTooLarge`] for
    /// a version the cap can't take; otherwise as [`Signer::survey_provider_loss_with_key`].
    /// With nothing written, the store is as found. Once the declaration is committed, as
    /// [`Signer::resume`]: the recovery in progress is resumed, or declared again with this
    /// entry, at that service or another, or with [`Signer::declare_provider_loss`] where it
    /// built on a copy (with no copy anywhere, this entry only).
    pub async fn declare_provider_loss_with_key(
        env: SignerEnv,
        keyring: IdentityKeyring,
        confirmed: KeyRecoveryConfirmed,
    ) -> Result<Self> {
        let Some(to) = confirmed.to.clone() else {
            return Err(stop(KeyRecoveryStop::SurveyChanged));
        };
        let Some(Carried(shown)) = confirmed.shown.clone() else {
            return Err(stop(KeyRecoveryStop::SurveyChanged));
        };
        let (mut signer, found) = Self::loss_target(env, keyring).await?;
        let plan = Box::pin(signer.loss_plan(&found, &to, Some(&shown)))
            .await?
            .settle(&shown)?;
        let identity = signer.state.identity;
        let state = signer.loss_records(&plan, &found, &to, &confirmed.dropped)?;
        // In memory until the commit below: a refusal before it leaves the store as found.
        signer.state = state;
        let until = signer.env.clock.now_ms().saturating_add(CLOCK_TOLERANCE_MS);
        let base = plan.base.as_ref();
        signer.recovery_body(base, plan.lost, &to, [0; 32], until)?;
        let mut revoked: Vec<[u8; 16]> = signer
            .state
            .revocation
            .tombstones
            .iter()
            .copied()
            .filter(|app| base.is_none_or(|base| base.listed_cert(app).is_none()))
            .collect();
        revoked.sort_unstable();
        revoked.dedup();
        let signed = {
            let key = gate::recovery_key(&signer.keyring, &signer.state, &signer.store)?;
            Enrollment::sign(
                &key,
                EnrollmentBody {
                    identity,
                    origin: to.clone(),
                    nonce: random_bytes()?,
                    intent: plan.observation.enrollment_intent()?,
                    policy: base.map_or_else(IdentityPolicy::default, |base| base.body().policy),
                    identity_doc: None,
                    revoked_apps: Some(revoked),
                },
            )?
        };
        let flow = Flow::Recover {
            origin: to,
            enrollment: RecoveryEnrollment::Ready {
                observation: plan.observation.carried().clone(),
                enrollment: signed.signed().clone(),
            },
        };
        signer.commit(signer.state.clone(), Some(flow)).await?;
        signer.resume().await?;
        Box::pin(signer.complete_listed_revocations()).await?;
        Ok(signer)
    }

    /// The signer of a provider loss with the key alone, on the store it takes over, and
    /// what that store holds ([`loss_found`]). Records of another version of the signer are
    /// refused, as every restore refuses them (Dispatch spec 12.8).
    async fn loss_target(env: SignerEnv, keyring: IdentityKeyring) -> Result<(Self, LossFound)> {
        let identity = keyring.public_key();
        let store = env
            .store
            .acquire(&state::signer_namespace(&identity))
            .await?;
        let records = state::read(&store, &identity).await?;
        records.check_version()?;
        let mut signer = Self::restore_target(env, keyring, store).await?;
        let found = loss_found(records, &signer.state);
        signer.state = found.kept.clone();
        Ok((signer, found))
    }

    /// The account the service at `origin` serves for the identity, its creation and its
    /// `GET /apps` answer; `None` where it serves none or can't be read.
    async fn serving(&self, origin: &str) -> Result<Option<(u64, AppsAnswer)>> {
        if !pubky_dispatch_core::records::is_origin(origin) {
            return Ok(None);
        }
        let Ok(observation) = self.discovery(origin, None).await? else {
            return Ok(None);
        };
        Ok(self.apps_of(origin, &observation).await?.ok())
    }

    /// Read the account the service at `origin` shows for the identity (Dispatch account
    /// binding 2), under the key `pinned`, or the one its answer names. Client construction
    /// can fail in the outer result.
    pub(in crate::signer) async fn discovery(
        &self,
        origin: &str,
        pinned: Option<[u8; 32]>,
    ) -> Result<std::result::Result<AccountObservation, ClientError>> {
        let target = Target {
            origin,
            pinned,
            created: None,
            identity: self.state.identity,
        };
        Ok(
            RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
                .observe_account()
                .await,
        )
    }

    /// What the failure `error` of `GET /apps` at `target` says, under the key the account
    /// discovery just verified with. A server error that key didn't sign may be the refusal of
    /// an account that hasn't followed a service key change, signed with the key it still has
    /// (Dispatch spec 12.5, Dispatch wire 7.3). So the account is read again under each other
    /// key one of `copies` names for the service: a refusal that key signed is the service's
    /// answer. Where none is, a discovery that still verifies under the same key shows that the
    /// service answers, and `error` stands: that answer never verifies here.
    ///
    /// # Errors
    ///
    /// `error` where the discovery doesn't verify so any more: no answer for now.
    pub(super) async fn apps_refused<'a>(
        &self,
        error: ClientError,
        target: &Target<'_>,
        copies: impl Iterator<Item = &'a IdentityDoc>,
    ) -> Result<ClientError> {
        if !matches!(error, ClientError::BadServiceSignature { status: 500.. }) {
            return Ok(error);
        }
        let earlier: std::collections::BTreeSet<[u8; 32]> = copies
            .map(IdentityDoc::inbox)
            .filter(|inbox| inbox.url == target.origin)
            .map(|inbox| inbox.service_key)
            .filter(|key| Some(*key) != target.pinned)
            .collect();
        for key in earlier {
            let target = Target {
                pinned: Some(key),
                ..*target
            };
            let read = RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
                .apps()
                .await;
            match read {
                Ok(_) | Err(ClientError::BadServiceSignature { .. }) => {}
                Err(refused) => return Ok(refused),
            }
        }
        match self.discovery(target.origin, None).await? {
            Ok(now) if Some(now.body().service_key) == target.pinned => Ok(error),
            _ => Err(error.into()),
        }
    }

    /// Read `GET /apps` at `origin` using the observed service key and account creation.
    /// Client construction can fail in the outer result. The inner result holds the creation
    /// time and app list, the request's `ClientError`, or `ClientError::Usage` if the
    /// observation identifies no account.
    async fn apps_of(
        &self,
        origin: &str,
        observation: &AccountObservation,
    ) -> Result<std::result::Result<(u64, AppsAnswer), ClientError>> {
        let body = observation.body();
        let (AccountAssociation::Account, Some(created)) = (body.association, body.created) else {
            return Ok(Err(ClientError::Usage("no account is served".into())));
        };
        let target = Target {
            origin,
            pinned: Some(body.service_key),
            created: Some(created),
            identity: self.state.identity,
        };
        Ok(
            RequestClient::new(&self.env, &target, &self.keyring, &self.store)?
                .apps()
                .await
                .map(|answer| (created, answer)),
        )
    }

    /// Read each service `pending` names that isn't `visited` yet ([`Signer::serving`]),
    /// into `reads`, and the service each copy read names in turn, up to [`MAX_SERVICES`] in
    /// all.
    async fn follow(
        &self,
        pending: &mut std::collections::BTreeSet<String>,
        visited: &mut std::collections::BTreeSet<String>,
        reads: &mut Vec<(u64, AppsAnswer)>,
    ) -> Result<()> {
        let identity = self.state.identity;
        while let Some(origin) = pending.pop_first() {
            if visited.len() > MAX_SERVICES || !visited.insert(origin.clone()) {
                continue;
            }
            if let Some(read) = Box::pin(self.serving(&origin)).await? {
                if let Some(copy) = read
                    .1
                    .identity
                    .as_ref()
                    .and_then(|signed| IdentityDoc::verify(signed, &identity).ok())
                {
                    pending.insert(copy.inbox().url.clone());
                }
                reads.push(read);
            }
        }
        Ok(())
    }

    /// Read a provider loss's survey at `to` (the doc of
    /// [`Signer::survey_provider_loss_with_key`]) over what the store holds, `found`. At the
    /// declaration, the copy of `confirmed`, the plan the user confirmed, counts as read
    /// again, with the certificates found then: what the others show is judged beside it, also
    /// where its source no longer answers.
    async fn loss_plan(
        &self,
        found: &LossFound,
        to: &str,
        confirmed: Option<&LossPlan>,
    ) -> Result<LossPlan> {
        let identity = self.state.identity;
        if !pubky_dispatch_core::records::is_origin(to) {
            return Err(SignerError::InvalidData(
                pubky_dispatch_core::Error::Invalid(
                    "Dispatch wire 3.7: invalid recovery origin".into(),
                ),
            ));
        }
        let PublishedCopies {
            opened,
            backup_hash,
            published,
        } = self.read_published().await?;
        let sealed = match &found.sealed {
            Some(bytes) => self.open_backup(bytes)?,
            None => None,
        };
        let merged = merged_views(opened.clone().flatten(), sealed.clone());
        let backed_up = merged.as_ref();
        let mut held: Vec<IdentityDoc> = published
            .iter()
            .cloned()
            .chain(
                opened
                    .iter()
                    .flatten()
                    .map(|view| view.identity_doc.clone()),
            )
            .chain(sealed.iter().map(|view| view.identity_doc.clone()))
            .chain(found.marks.iter().cloned())
            .chain(confirmed.and_then(|plan| plan.base.clone()))
            .collect();
        let copy_of = |answer: &AppsAnswer| {
            answer
                .identity
                .as_ref()
                .and_then(|signed| IdentityDoc::verify(signed, &identity).ok())
        };
        // Every service a copy names, read where it serves the account, and every service
        // the copies those hold name in turn: the Homeserver can't choose which copy counts
        // as the newest by showing an older one naming another service, and a service's
        // newer copy naming the next one is followed there.
        let mut visited = std::collections::BTreeSet::from([to.to_owned()]);
        let mut pending: std::collections::BTreeSet<String> =
            held.iter().map(|doc| doc.inbox().url.clone()).collect();
        let mut reads = Vec::new();
        Box::pin(self.follow(&mut pending, &mut visited, &mut reads)).await?;
        // The service picked, which the enrollment goes to.
        let observation = match self.discovery(to, None).await? {
            Ok(observation) => observation,
            Err(error) if no_answer_for_now(&error) => return Err(error.into()),
            Err(_) => return Err(stop(KeyRecoveryStop::NotServing)),
        };
        observation.enrollment_intent()?;
        let picked = match self.apps_of(to, &observation).await? {
            Ok(answer) => Some(answer),
            Err(error) => {
                let target = Target {
                    origin: to,
                    pinned: Some(observation.body().service_key),
                    created: observation.body().created,
                    identity,
                };
                let error = self.apps_refused(error, &target, held.iter()).await?;
                if unavailable(&error) {
                    return Err(error.into());
                }
                // The service is there to enroll at. Whatever else it answers, also what the
                // signer can't check, as for an account that hasn't followed a service key
                // change, shows no copy: the loss builds on the others.
                None
            }
        };
        if let Some(copy) = picked.as_ref().and_then(|(_, answer)| copy_of(answer)) {
            pending.insert(copy.inbox().url.clone());
            Box::pin(self.follow(&mut pending, &mut visited, &mut reads)).await?;
        }
        reads.extend(picked);
        // Copies a service took come first among equals.
        let mut seen: Vec<IdentityDoc> = reads
            .iter()
            .filter_map(|(_, answer)| copy_of(answer))
            .collect();
        seen.append(&mut held);
        let base = highest(&seen).cloned();
        let versions = seen
            .iter()
            .map(IdentityDoc::version)
            .fold(found.kept.signed_through, u64::max);
        // The certificates every service shows, not only the one whose answer counts below.
        let mut kept = found.kept.clone();
        let shown = reads.iter().flat_map(|(_, answer)| &answer.apps);
        kept.certs
            .extend(shown.filter_map(|status| status.listed_cert.clone()));
        let confirmed = confirmed.and_then(|plan| plan.view.as_ref());
        kept.certs.extend(
            confirmed
                .iter()
                .flat_map(|view| &view.certs)
                .map(|cert| cert.signed().clone()),
        );
        // The answer of the service holding the base, else of the first that answered, with
        // the revocations and departures every service shows: none of them is dropped.
        let holding = reads
            .iter()
            .position(|(_, answer)| {
                copy_of(answer)
                    .is_some_and(|copy| base.as_ref().is_some_and(|b| b.hash() == copy.hash()))
            })
            .unwrap_or(0);
        let (created, mut answer) = if reads.is_empty() {
            (0, no_copy())
        } else {
            reads.swap_remove(holding)
        };
        for (_, other) in reads {
            answer.apps.extend(
                other
                    .apps
                    .into_iter()
                    .filter(|status| status.revoked_at.is_some() || status.departed_at.is_some()),
            );
        }
        let backup = match &opened {
            None => BackupFound::Missing,
            Some(None) => BackupFound::Unreadable,
            Some(Some(view)) => BackupFound::Stale {
                version: view.identity_doc.version(),
            },
        };
        let Some(base) = base else {
            // No copy anywhere: a first document in a provider loss's shape, at a generation
            // (the seconds) and a version (the milliseconds, times a thousand, plus a random
            // part, so two such recoveries in one millisecond don't sign one version twice)
            // from the time, above any a lost install could have reached (Dispatch spec 12.8).
            let time = no_copy_time(self.env.clock.now_ms(), observation.body().observed_at);
            let spread = u64::from(u16::from_be_bytes(random_bytes()?) % 1_000);
            let floor = time.saturating_mul(1_000).saturating_add(spread);
            let mut revoked: Vec<[u8; 16]> = found.kept.revoked().copied().collect();
            revoked.sort_unstable();
            revoked.dedup();
            let revoked = enrollable(None, revoked)?;
            let mut survey = KeyRecoverySurvey {
                origin: to.to_owned(),
                version: 0,
                generation: 0,
                signer: [0; 16],
                apps: Vec::new(),
                renewals_dropped: Vec::new(),
                revoked,
                backup,
                kind: KeyRecoveryKind::ProviderLoss { lost: None },
                origin_supplied: false,
                service_key: observation.body().service_key,
                identity,
                copy: [0; 32],
                discovery: discovery_of(&observation),
                certs_dropped: Vec::new(),
                earlier: Vec::new(),
                versions: versions.max(floor),
                carried: None,
                matched_backup: None,
                matched_published: None,
                matched_signer: None,
                digest: [0; 32],
            };
            survey.digest = digest_of(&survey);
            return Ok(LossPlan {
                survey,
                observation,
                base: None,
                lost: (time / 1_000).max(found.generations),
                versions: versions.max(floor),
                answer,
                view: None,
                backup: backup_hash,
                others: OtherCopies::default(),
            }
            .carried());
        };
        // Refused before the enrollment, as at the service.
        base.next_base()?;
        let lost = base.generation().max(found.generations);
        let kind = KeyRecoveryKind::ProviderLoss { lost: Some(lost) };
        let docs: Vec<&IdentityDoc> = seen.iter().collect();
        let mut fates = self
            .fates(&base, &docs, backed_up, &kept, &answer, kind)
            .await?;
        fates.removed_elsewhere(&answer);
        fates.revoked = enrollable(Some(&base), fates.revoked)?;
        let survey = KeyRecoverySurvey::of(
            to.to_owned(),
            &base,
            &fates,
            backup,
            kind,
            &observation,
            versions,
        );
        let (created, limits) = backed_up.map_or((created, Limits::default()), |view| {
            (view.account_created, view.limits)
        });
        let view = fates.view(&base, created, limits);
        Ok(LossPlan {
            survey,
            observation,
            base: Some(base),
            lost,
            versions,
            answer,
            view: Some(view),
            backup: backup_hash,
            others: fates.others,
        }
        .carried())
    }

    /// The records a provider loss with the key alone commits from `plan` over what the store
    /// held, `found`, declared to the service at `to`, with the listed apps the user
    /// `dropped` revoked: a recovery in progress, as [`Signer::declare_provider_loss`] leaves
    /// it, built on the plan's copy, which the Homeserver's copy needn't name.
    fn loss_records(
        &self,
        plan: &LossPlan,
        found: &LossFound,
        to: &str,
        dropped: &[[u8; 16]],
    ) -> Result<SignerState> {
        let mut state = match (&plan.base, &plan.view) {
            (Some(base), Some(view)) => {
                let mut view = view.clone();
                for app in dropped {
                    if base.listed_cert(app).is_some() && !view.revoked_apps.contains(app) {
                        view.revoked_apps.push(*app);
                    }
                }
                let service = Service {
                    origin: base.inbox().url.clone(),
                    service_key: base.inbox().service_key,
                    limits: view.limits,
                    created: view.account_created,
                };
                let mut state = self.rebuilt_records(
                    &view,
                    &plan.answer,
                    service.clone(),
                    Some(&found.local),
                    // The new service holds no copy yet, and the one the plan builds on may be
                    // the lost generation's: none settles a revocation (Dispatch spec 12.6).
                    None,
                    false,
                )?;
                state.newest = Some(Newest {
                    account: Some(service),
                    doc: base.signed().clone(),
                    prev: None,
                    published: false,
                    delivered_at: None,
                });
                state.recovery.base = Some(base.signed().clone());
                state
            }
            _ => {
                let kept = &found.kept;
                // With no version to build on, there is none these records show as signed here.
                let mut state = SignerState::new(kept.identity, random_bytes()?);
                state.restore_alerts(kept);
                state.revocation.tombstones.clone_from(&plan.survey.revoked);
                state
                    .revocation
                    .cleanup
                    .clone_from(&kept.revocation.cleanup);
                state.revocation.deletion_checks = state
                    .revocation
                    .tombstones
                    .iter()
                    .copied()
                    .filter(|app| !state.revocation.cleanup.contains(app))
                    .collect();
                state
            }
        };
        // The user confirmed the loss on every copy the survey read, so an alarm held about one
        // ends here. One raised later is new to them, and stays.
        state.end_signing_alarms();
        state.signed_through = state.signed_through.max(plan.versions);
        state.epoch_through = state
            .epoch_through
            .max(found.local.epoch_through.unwrap_or(0))
            .max(plan.others.epochs);
        state.recovery.key_loss = Some(KeyLoss {
            backup: plan.backup,
            ends: plan.others.ends.clone(),
        });
        state
            .revocation
            .earlier_distrust
            .clone_from(&plan.survey.earlier);
        // Only the App IDs the survey kept: the enrollment names them all (Dispatch wire 3.7).
        let listed = |app: &[u8; 16]| {
            plan.base
                .as_ref()
                .is_some_and(|base| base.listed_cert(app).is_some())
        };
        state
            .revocation
            .tombstones
            .retain(|app| listed(app) || plan.survey.revoked.contains(app));
        state.recovery.recovering = true;
        state.recovery.lost_generation = Some(plan.lost);
        state.recovery.origin = Some(to.to_owned());
        // The survey the user confirmed read the Homeserver's copy, and took it as one of the
        // copies to build on: a missing or unreadable one is no reason to stop.
        state.recovery.homeserver_copy_waived = true;
        Ok(state)
    }
}
