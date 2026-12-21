//! `POST /v1/{id}/ops` (Dispatch wire 6.4): an own app's or the signer's batch.
//!
//! The endpoint runs under the account's lock. It authenticates an own app (Dispatch wire 7.2),
//! verifies the batch, answers a retry from its batch record, then loads the state the batch
//! can touch into an [`OpsState`] and applies the core's rules to it ([`apply::apply`]). Only
//! a batch that passes everything is chained: one chain item and one transition proof per
//! signed operation, then every change the batch made, all in the request's transaction.
//!
//! The pure parts, callable without HTTP or PostgreSQL, are [`state::OpsState`] with
//! [`state::Needs`], and [`apply::apply`].

pub mod apply;
pub mod state;

use pubky_dispatch_core::{
    chain::{ItemType, ProofBody},
    enc::{app_id_bytes, unb64_array, zbase32_decode},
    http::{self as wire_http, RequestTarget},
    ops::{
        BatchEffect, BatchRecord, OpKind, OpsRequest, Refusal, RetryCheck, SignedOp, batch_effect,
        check_batch, depends_on_time, ops_hash, retry_check,
    },
    records::{AppCert, AppRecord, IdentityDoc, ReceiveKeyRecord},
    sig::SignedDoc,
};
use serde_json::json;

use self::{
    apply::{Applied, Batch},
    state::{HeldApp, HeldInvite, HeldOrigin, HeldPart, HeldRecord, Needs, OpsState, Totals},
};
use super::{Answer, Service, rules::Claimed, store_error};
use crate::{
    http::{
        DispatchRequest,
        error::{ApiError, ErrorCode},
    },
    keys::ServiceSigner,
    store::{
        AccountTxn, NewChainItem, RecordOrigin, StoreError, StoredApp, StoredBundlePart,
        StoredClaimEntry, StoredInvite, StoredRecord,
    },
};

/// A refusal of the core's rules as the service answers it (Dispatch wire 7.6).
pub fn refused(refusal: Refusal) -> ApiError {
    let mut error = ApiError::new(refusal.code, refusal.reason);
    error.current = refusal.current;
    error
}

/// Why a batch stops: an answer the caller gets, after or before its authentication.
#[derive(Debug)]
pub(super) enum Stop {
    /// Before the caller is authenticated: no head, and a `401` counts as a failed
    /// authentication.
    Unauthenticated(ApiError),
    /// After it.
    Refused(ApiError),
}

impl From<ApiError> for Stop {
    fn from(error: ApiError) -> Self {
        Stop::Refused(error)
    }
}

impl From<Refusal> for Stop {
    fn from(refusal: Refusal) -> Self {
        Stop::Refused(refused(refusal))
    }
}

fn storage(error: &StoreError) -> Stop {
    Stop::Refused(store_error(error))
}

fn temporary() -> ApiError {
    ApiError::unavailable("7.6: a temporary failure")
}

fn bad_signature(why: &str) -> ApiError {
    ApiError::new(ErrorCode::BadSignature, why.to_string())
}

fn not_current(why: &str) -> ApiError {
    ApiError::new(ErrorCode::NotCurrent, why.to_string())
}

/// An own app's batch, verified before the account's lock (Dispatch wire 7.2 Order).
#[derive(Clone, Debug)]
pub(super) struct VerifiedApp {
    /// The calling app.
    app: [u8; 16],
    /// The signing key its request verified with.
    key: [u8; 32],
    /// A `POST /ops` body, parsed.
    parsed: Option<OpsRequest>,
}

impl VerifiedApp {
    /// An app whose request, not a batch, verified with `key`: a read, checked again later
    /// against the state it reads.
    pub(super) fn reading(app: [u8; 16], key: [u8; 32]) -> Self {
        Self {
            app,
            key,
            parsed: None,
        }
    }

    /// The App ID.
    pub(super) fn app_id(&self) -> [u8; 16] {
        self.app
    }
}

/// The checks of an own app whose request verified with `verified.key` (Dispatch wire 7.2 "Own
/// app", 3.8), over what the account holds: `stored`, its row, and `kept`, whether its App ID
/// is kept for good. They come in the order of 7.2: the certificate it is checked against
/// (the first call's record's, or a stored renewed one the newest `identity.json` lists, else
/// its record's), which has the key the request verified with; checks 1 to 3 on it; not
/// revoked or departed, and the certificate listed or in an open renewal (check 5); then
/// check 6 on the record it holds.
///
/// # Errors
///
/// A [`Stop`]: `401 bad_signature` before the app is known to be its key's, or `403
/// not_current` without the head when it holds no record and the call isn't its first;
/// then `403 cert_expired` or `403 not_current`.
pub(super) fn check_own_app(
    identity: &[u8; 32],
    held: Option<&IdentityDoc>,
    stored: Option<&StoredApp>,
    kept: bool,
    verified: &VerifiedApp,
    time_ms: u64,
) -> Result<AppCert, Stop> {
    let app = &verified.app;
    let changed_key = || {
        Stop::Unauthenticated(bad_signature(
            "7.2: the key the request verified with isn't the app's",
        ))
    };
    let first_call = verified
        .parsed
        .as_ref()
        .and_then(|parsed| first_app_put(parsed, app));
    let (cert, record) = match first_call {
        // The first call: the record and its certificate verify.
        Some(record) => {
            let record = AppRecord::verify(&record, identity).map_err(|_| {
                Stop::Unauthenticated(bad_signature("7.2: the first call's app record"))
            })?;
            if record.cert().app_id() != *app {
                return Err(Stop::Unauthenticated(bad_signature(
                    "7.2: the record names another app",
                )));
            }
            (record.cert().clone(), None)
        }
        None => {
            // No record held: the headless `403 not_current` the request gets before the
            // lock without one, also when it read a record there and the app was purged or
            // recovered in place before the lock (Dispatch wire 7.2 "An own app's first call",
            // 9.1).
            let held_app = stored
                .map(|stored| held_app(stored, identity))
                .transpose()
                .map_err(|e| storage(&e))?
                .filter(|a| a.record.is_some())
                .ok_or_else(|| {
                    Stop::Unauthenticated(not_current(
                        "7.2: an own app's first call carries its app.put",
                    ))
                })?;
            let mut state = OpsState::new(*identity, 0, 0, time_ms);
            state.doc = held.cloned();
            state.apps.insert(*app, held_app.clone());
            let cert = state.checked_cert(app).cloned().ok_or_else(changed_key)?;
            (cert, held_app.record)
        }
    };
    if cert.signing_key() != verified.key {
        return Err(changed_key());
    }
    // Checks 1 to 3 on that certificate: it verified for the identity and names the app; it
    // hasn't expired.
    if cert.identity() != *identity || cert.app_id() != *app {
        return Err(Stop::Unauthenticated(bad_signature(
            "3.8: the certificate isn't the caller's",
        )));
    }
    if cert.expired_at(time_ms) {
        return Err(Stop::Refused(ApiError::new(
            ErrorCode::CertExpired,
            "3.8: the certificate has expired",
        )));
    }
    // Not revoked or departed, and the certificate listed or in an open renewal.
    if kept {
        return Err(Stop::Refused(not_current(
            "7.2: the app is revoked or departed",
        )));
    }
    if !held.is_some_and(|doc| doc.current_now(app, &cert.hash())) {
        return Err(Stop::Refused(not_current(
            "3.8: the newest identity.json doesn't list the certificate",
        )));
    }
    // Check 6 on the record the service holds.
    if let Some(record) = record
        && !record.carries(&cert)
    {
        return Err(Stop::Refused(not_current(
            "3.8: the held record doesn't carry the certificate",
        )));
    }
    Ok(cert)
}

/// The app record of an own app's first call (Dispatch wire 7.2): the batch's first `app.put`
/// naming the caller.
fn first_app_put(request: &OpsRequest, app: &[u8; 16]) -> Option<SignedDoc> {
    request
        .signed()
        .filter_map(|doc| SignedOp::peek(doc).ok())
        .find_map(|op| match (&op.body().kind, op.body().app_id) {
            (OpKind::AppPut { record }, Some(id)) if &id == app => Some(record.clone()),
            _ => None,
        })
}

/// An app record's `signing_key`, read before the record is verified (Dispatch wire 7.2).
fn record_signing_key(record: &SignedDoc) -> Option<[u8; 32]> {
    let body: serde_json::Value = serde_json::from_slice(&record.body_bytes().ok()?).ok()?;
    unb64_array::<32>(body.get("signing_key")?.as_str()?).ok()
}

/// Build the state a batch is checked against from what `txn` holds.
async fn load_state(
    txn: &mut AccountTxn,
    held: Option<&IdentityDoc>,
    ops: &[SignedOp],
    writer: Option<&[u8; 16]>,
    cursor: bool,
    due: Option<(u64, u64)>,
    now: u64,
) -> Result<OpsState, StoreError> {
    let head = txn.head().clone();
    let identity = head.identity_key;
    let mut state = OpsState::new(identity, head.generation, head.last_seq, now);
    state.sequence_from = head.sequence_from;
    state.doc = held.cloned();
    // Through the generation a provider loss began, an app's first receive key at this
    // service may carry any `n`: one higher than every `n` it registered (Dispatch spec 3.6,
    // 12.6 step 1; wire 6.2).
    state.recovering = txn.recovery().await?.is_some();
    for app in txn.apps().await? {
        state.apps.insert(app.app_id, held_app(&app, &identity)?);
    }
    state.kept = txn.kept_app_ids().await?.into_iter().collect();
    let needs = Needs::of(ops);
    let named_kids: Vec<[u8; 8]> = needs.kids.iter().copied().collect();
    state.kids = txn
        .registered_kids(&named_kids)
        .await?
        .into_iter()
        .collect();
    if !needs.kids.is_empty()
        && let Some(app) = writer
        && let Some(max_n) = txn.max_receive_key_n(app).await?
    {
        state.highest_receive_n.insert(*app, max_n);
    }
    (state.directory_version, state.apps_version) = txn.directory_versions().await?;
    // A cursor move may drop the moving app's passed key bundle parts (Dispatch wire 6.2), so
    // its parts are read too.
    let mut targets = needs.targets.clone();
    if let (true, Some(app)) = (cursor, writer) {
        targets.insert(*app);
    }
    for target in &targets {
        if let Some(epoch) = txn.listed_epoch(target).await? {
            state.listed_epochs.insert(*target, epoch);
        }
        let parts = txn.bundle_parts(target).await?;
        state.parts.insert(
            *target,
            parts
                .into_iter()
                .map(|part| held_part(&part))
                .collect::<Result<_, _>>()?,
        );
    }
    let record_keys: Vec<[u8; 32]> = needs.records.iter().copied().collect();
    for record in txn.records(&record_keys).await? {
        state
            .records
            .insert(record.state.key, HeldRecord::from(record));
    }
    let claim_keys: Vec<[u8; 32]> = needs.claims.iter().copied().collect();
    state.claims = txn.claims(&claim_keys).await?.into_iter().collect();
    // A claim the batch names that is due goes now, whatever step 4's batch reached
    // (Dispatch wire 7.3 step 4): `due` is the trusted time base and `max_claim_age_ms`.
    if let Some((base, max_age)) = due {
        let gone: Vec<[u8; 32]> = state
            .claims
            .iter()
            .filter(|(_, claim)| claim.deletable(Some(base), max_age))
            .map(|(key, _)| *key)
            .collect();
        for key in gone {
            txn.delete_claim(&key).await?;
            state.claims.remove(&key);
        }
    }
    let pubkys: Vec<[u8; 32]> = needs.pubkys.iter().copied().collect();
    state.peers = txn
        .peer_admissions(&pubkys)
        .await?
        .into_iter()
        .map(|peer| (peer.pubky, peer))
        .collect();
    state.deny = txn.denied_peers(&pubkys).await?.into_iter().collect();
    let hashes: Vec<[u8; 32]> = needs.invites.iter().copied().collect();
    for invite in txn.invites(&hashes).await? {
        state.invites.insert(
            invite.code_hash,
            HeldInvite {
                max_uses: invite.max_uses,
                uses: invite.uses,
                writer: invite.writer,
                expires_at: invite.expires_at_ms,
            },
        );
    }
    let (live_record_keys, record_bytes) = txn.record_totals(&record_keys).await?;
    let (kept, replies) = txn.admission_counts(&pubkys).await?;
    state.totals = Totals {
        live_record_keys,
        record_bytes,
        claims: match writer {
            Some(writer) => txn.claim_tally(writer, &claim_keys).await?,
            None => Default::default(),
        },
        kept,
        replies,
        deny: txn.deny_count(&pubkys).await?,
        live_invites: txn.live_invites(now, &hashes).await?,
    };
    Ok(state)
}

/// The account's apps and the App IDs it keeps, for judging which apps are current (Dispatch
/// spec 3.4) outside a batch.
pub(super) async fn load_apps(
    txn: &mut AccountTxn,
    held: Option<&IdentityDoc>,
    now: u64,
) -> Result<OpsState, StoreError> {
    Ok(load_apps_and_rows(txn, held, now).await?.0)
}

/// Whether clearing the account's registrations changes the reachable directory
/// (Dispatch wire 7.4.10). Only apps in the verified document can be current.
pub(super) async fn had_reachable_apps(
    txn: &mut AccountTxn,
    doc: Option<&IdentityDoc>,
) -> Result<bool, StoreError> {
    let Some(doc) = doc else { return Ok(false) };
    let key = txn.head().identity_key;
    txn.any_listed_receiver(doc, |app| {
        Ok(held_app(app, &key)?.current_in(doc, &app.app_id))
    })
    .await
}

/// As [`load_apps`], with the app rows it read. The loader behind judgments of
/// which apps are current ([`OpsState::is_current`]) or served ([`OpsState::is_served`])
/// outside a batch: the inbox's targets, the entries' release and the directory take
/// current, and the claims' views served; `GET /apps` builds the same state
/// from its own read ([`super::apps`]).
pub(super) async fn load_apps_and_rows(
    txn: &mut AccountTxn,
    held: Option<&IdentityDoc>,
    now: u64,
) -> Result<(OpsState, Vec<StoredApp>), StoreError> {
    let head = txn.head().clone();
    let identity = head.identity_key;
    let mut state = OpsState::new(identity, head.generation, head.last_seq, now);
    state.doc = held.cloned();
    let apps = txn.apps().await?;
    for app in &apps {
        state.apps.insert(app.app_id, held_app(app, &identity)?);
    }
    state.kept = txn.kept_app_ids().await?.into_iter().collect();
    Ok((state, apps))
}

/// A change outside a batch to the directory and to which apps are current: an
/// `identity.json` delivery (`delivered` replacing `held`), and the App IDs it keeps for good
/// from then (`kept`): a revocation's, or those the enrollments held for a key change in
/// place's generation (Dispatch wire 3.7).
/// `directory_version` moves, since the directory's `identity` or apps change with it;
/// `apps_version` moves if the set of reachable apps changed, and an app that became
/// reachable takes the new version (Dispatch wire 7.4.10, [`OpsState::settle_directory`]);
/// the inbox entries every current target has passed go (9.1); and the push registration
/// of an app no longer current goes, its key owed deleting (8.1). Called before `kept` are
/// written, so the state before them is read from the store.
pub(super) async fn settle_change(
    txn: &mut AccountTxn,
    held: Option<&IdentityDoc>,
    delivered: Option<&IdentityDoc>,
    kept: &[[u8; 16]],
    now: u64,
    release: Release,
) -> Result<CurrentApps, StoreError> {
    let mut before = load_apps(txn, held, now).await?;
    (before.directory_version, before.apps_version) = txn.directory_versions().await?;
    let mut after = before.clone();
    if let Some(doc) = delivered {
        after.doc = Some(doc.clone());
        after.cut_off_reduced_receive_keys(&before);
    }
    after.kept.extend(kept.iter().copied());
    after.directory_version = after.directory_version.saturating_add(1);
    after.settle_directory(&before);
    save_apps(txn, &before, &after, release).await?;
    let current = after.current_app_ids();
    let mut was = before.current_app_ids();
    let mut now_current = current.clone();
    was.sort_unstable();
    now_current.sort_unstable();
    // Entries wait for every current target until the marks are judged again for the new
    // set of current apps, in this request ([`Release::departed`]): a mark set for the old
    // shares deletes nothing (Dispatch wire 7.4.4).
    txn.delete_passed_entries(&current, &[]).await?;
    txn.drop_push_registrations(Some(&current)).await?;
    Ok(CurrentApps {
        changed: was != now_current,
        ids: current,
    })
}

/// The current apps after an `identity.json` delivery, a revocation or a leave.
pub(super) struct CurrentApps {
    /// Their App IDs.
    pub ids: Vec<[u8; 16]>,
    /// Whether the request changed the set of current apps, and with it the shares.
    pub changed: bool,
}

/// How a request releases inbox entries (Dispatch wire 7.4.4, 9.1): lagging marks count only
/// with trusted time; an unreadable item counts `overhead`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Release {
    /// The request has trusted time.
    pub trusted: bool,
    /// `entry_overhead_bytes` (9.2).
    pub overhead: u64,
    /// `quota_bytes` (9.2), which the lagging apps' shares divide.
    pub quota: u64,
    /// `mark_lagging` (9.2).
    pub mark_lagging: bool,
}

impl Release {
    /// The apps of `current` marked lagging, which entries don't wait for: none without
    /// trusted time.
    async fn lagging(
        &self,
        txn: &mut AccountTxn,
        current: &[[u8; 16]],
    ) -> Result<Vec<[u8; 16]>, StoreError> {
        if !self.trusted {
            return Ok(Vec::new());
        }
        let marked = txn.lagging_apps().await?;
        Ok(marked
            .into_iter()
            .filter(|app| current.contains(app))
            .collect())
    }

    /// Release what the current apps `current` passed, after a cursor moved.
    pub(super) async fn passed(
        &self,
        txn: &mut AccountTxn,
        current: &[[u8; 16]],
    ) -> Result<(), StoreError> {
        let lagging = self.lagging(txn, current).await?;
        txn.delete_passed_entries(current, &lagging).await?;
        Ok(())
    }

    /// After a departure's chain item, with the apps current after it: each entry left with
    /// no current target becomes an unreadable item, in this request, and a departed app's
    /// mark ends (Dispatch wire 7.4.4). When the set of current apps changed, so did the
    /// shares, and lagging marks are judged again ([`Release::mark`]); a delivery that left
    /// it as it was judges none.
    pub(super) async fn departed(
        &self,
        txn: &mut AccountTxn,
        current: &CurrentApps,
    ) -> Result<(), StoreError> {
        txn.convert_unreadable(&current.ids, self.overhead).await?;
        let gone: Vec<[u8; 16]> = txn
            .lagging_apps()
            .await?
            .into_iter()
            .filter(|app| !current.ids.contains(app))
            .collect();
        txn.set_lagging(&gone, false).await?;
        if current.changed {
            self.mark(txn, &current.ids).await?;
        }
        Ok(())
    }

    /// Set lagging marks, at a request that brings the pressure: an append, before its quota
    /// check, or a change of the current apps `current` (Dispatch wire 7.4.4). With trusted
    /// time only, and with `mark_lagging` on. An app whose unread bytes exceed its share,
    /// `quota` divided among the current apps, is marked, but only while another current app
    /// is reading: unmarked, and within its share. When none is, none is marked, and the
    /// marks set before end, so entries wait and the quota refuses senders (A14); so no state
    /// has every current app marked, and a single current app is never marked. Entries only
    /// marked apps were holding go now, each in its `missed` item.
    pub(super) async fn mark(
        &self,
        txn: &mut AccountTxn,
        current: &[[u8; 16]],
    ) -> Result<(), StoreError> {
        if !self.trusted || !self.mark_lagging || current.is_empty() {
            return Ok(());
        }
        let share = self.quota / u64::try_from(current.len()).unwrap_or(u64::MAX).max(1);
        let unread = txn.unread_bytes(current).await?;
        let over: Vec<[u8; 16]> = unread
            .iter()
            .filter(|(_, bytes)| *bytes > share)
            .map(|(app, _)| *app)
            .collect();
        let marked = txn.lagging_apps().await?;
        let reading = current
            .iter()
            .any(|app| !over.contains(app) && !marked.contains(app));
        if !reading {
            txn.set_lagging(current, false).await?;
            return Ok(());
        }
        txn.set_lagging(&over, true).await?;
        let lagging = self.lagging(txn, current).await?;
        txn.delete_passed_entries(current, &lagging).await?;
        Ok(())
    }
}

pub(crate) fn held_app(app: &StoredApp, identity: &[u8; 32]) -> Result<HeldApp, StoreError> {
    let corrupt = |_| StoreError::Corrupt("a stored app document doesn't verify");
    let record = app
        .record
        .as_ref()
        .map(|record| AppRecord::verify(record, identity))
        .transpose()
        .map_err(corrupt)?;
    let renewed = app
        .renewed_cert
        .as_ref()
        .map(|cert| AppCert::verify(cert, identity))
        .transpose()
        .map_err(corrupt)?;
    // A receive key verifies with the certificate it was registered under, which a renewal
    // keeps the keys of.
    let receive_key = match (&app.receive_key, &record) {
        (Some(key), Some(record)) => Some(
            ReceiveKeyRecord::verify(key, record.cert())
                .or_else(|e| match &renewed {
                    Some(renewed) => ReceiveKeyRecord::verify(key, renewed),
                    None => Err(e),
                })
                .map_err(corrupt)?,
        ),
        (Some(_), None) => return Err(StoreError::Corrupt("a receive key without a record")),
        (None, _) => None,
    };
    Ok(HeldApp {
        record,
        record_at: app.record_at_ms,
        renewed,
        receive_key,
        receive_key_cutoff_n: app.receive_key_cutoff_n,
        cursor: app.cursor,
        reachable_since: app.reachable_since,
        full_requested: app.full_requested_ms,
        full_completed: app.full_completed_seq,
    })
}

fn held_part(part: &StoredBundlePart) -> Result<HeldPart, StoreError> {
    let op = SignedOp::peek(&part.op).map_err(|_| StoreError::Corrupt("a key bundle part"))?;
    let OpKind::KeyBundlePut(put) = &op.body().kind else {
        return Err(StoreError::Corrupt(
            "a key bundle part isn't a key_bundle.put",
        ));
    };
    Ok(HeldPart {
        put: put.clone(),
        seq: part.seq,
        op: part.op.clone(),
    })
}

impl Service {
    /// How a request releases inbox entries, `trusted` when it has trusted time.
    pub(super) fn release(&self, trusted: bool) -> Release {
        Release {
            trusted,
            overhead: self.limits.entry_overhead_bytes,
            quota: self.limits.quota_bytes,
            mark_lagging: self.limits.mark_lagging,
        }
    }

    /// An own app's request before the account's lock (Dispatch wire 7.2 Order): for a `POST
    /// /ops` (`batch`), the body parsed; the key the request is checked with found, and the
    /// request verified with it.
    /// The key is the record's in the batch's first `app.put` naming the caller, for a
    /// first call, else the one of the record the account holds, read without the lock; an
    /// App ID derives from its signing key, so every record of the app has that key.
    ///
    /// # Errors
    ///
    /// `400` or `413` for the body, `401 bad_signature` (a failed authentication), or `403
    /// not_current` for an app without a record whose batch carries no `app.put`, whose
    /// signature can't be checked. A verified app's `403 not_current` or `403 cert_expired`
    /// comes under the lock, with the head.
    pub(super) async fn verify_own_app(
        &self,
        account: &str,
        request: &DispatchRequest,
        claimed: &Claimed,
        app: &str,
        batch: bool,
        base_ms: u64,
    ) -> Result<VerifiedApp, ApiError> {
        let app = zbase32_decode::<16>(app)
            .map_err(|_| ApiError::bad_request("7.1: Dispatch-App isn't an App ID"))?;
        // Step 2 of Dispatch wire 6.4: a batch is parsed before any signature is checked. Only
        // a batch can be an app's first call.
        let parsed = batch
            .then(|| OpsRequest::parse(&request.body).map_err(refused))
            .transpose()?;
        let first_call = parsed
            .as_ref()
            .and_then(|parsed| first_app_put(parsed, &app));
        let key = match &first_call {
            Some(record) => record_signing_key(record)
                .filter(|key| app_id_bytes(key) == app)
                .ok_or_else(|| {
                    bad_signature("7.2: the app.put's record doesn't give the caller's App ID")
                })?,
            None => self
                .store
                .app_row(account, &app)
                .await
                .map_err(|e| store_error(&e))?
                .and_then(|row| row.record)
                .as_ref()
                .and_then(record_signing_key)
                .ok_or_else(|| not_current("7.2: an own app's first call carries its app.put"))?,
        };
        let target = RequestTarget {
            method: &request.method,
            path_and_query: &request.path_and_query,
            body: &request.body,
            origin: &self.origin,
        };
        wire_http::verify_request(&key, &target, &claimed.headers, &claimed.signature)
            .map_err(|_| bad_signature("7.1: the request signature doesn't verify"))?;
        // A first call's record, and the certificate it carries, verify for the identity the
        // path names: a key the identity never certified doesn't reach the lock (Dispatch wire
        // 7.2 "An own app's first call").
        if let Some(record) = &first_call {
            let identity = pubky_dispatch_core::enc::pubky_key(account)
                .map_err(|_| ApiError::not_found("no such account"))?;
            let record = AppRecord::verify(record, &identity)
                .map_err(|_| bad_signature("7.2: the first call's app record"))?;
            if record.cert().app_id() != app {
                return Err(bad_signature("7.2: the record names another app"));
            }
        }
        let verified = VerifiedApp { app, key, parsed };
        // Then the app's checks, in their order, from what the account holds read without
        // the lock. Only a failed authentication is answered here (`401`): a revoked,
        // departed, unlisted or expired app goes on to the lock, where the same checks run
        // again and their refusal carries the head, as every refusal after the request
        // verified does (Dispatch wire 7.1), signed at the service time the refusal commits.
        let identity = pubky_dispatch_core::enc::pubky_key(account)
            .map_err(|_| ApiError::not_found("no such account"))?;
        // One statement, so the document, the row and the kept flag are of one state.
        let (doc, stored, kept) = self
            .store
            .own_app_view(account, &app)
            .await
            .map_err(|e| store_error(&e))?
            .ok_or_else(|| ApiError::not_found("no such account"))?;
        let held = doc.and_then(|doc| IdentityDoc::verify(&doc, &identity).ok());
        if let Err(Stop::Unauthenticated(error)) = check_own_app(
            &identity,
            held.as_ref(),
            stored.as_ref(),
            kept,
            &verified,
            base_ms,
        ) {
            return Err(error);
        }
        Ok(verified)
    }

    /// The caller under the lock (Dispatch wire 7.2, 7.3 step 5), before the staged gate:
    /// `None` for the signer, verified before the lock, or the certificate an own app is
    /// checked against.
    pub(super) async fn own_app_writer(
        &self,
        txn: &mut AccountTxn,
        held: Option<&IdentityDoc>,
        verified: Option<&VerifiedApp>,
        time_ms: u64,
    ) -> Result<Option<AppCert>, Stop> {
        let Some(verified) = verified else {
            return Ok(None);
        };
        let cert = self.authenticate_app(txn, held, verified, time_ms).await?;
        // Step 6 of Dispatch wire 7.3: an authenticated own app's last-seen time, which a
        // refusal of the endpoint doesn't undo.
        txn.note_last_seen(verified.app, time_ms);
        Ok(Some(cert))
    }

    /// `POST /v1/{id}/ops` (Dispatch wire 6.4) for an authenticated writer, under the
    /// account's lock.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn post_ops(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        request: &DispatchRequest,
        held: Option<&IdentityDoc>,
        verified: Option<&VerifiedApp>,
        writer: Option<&AppCert>,
        due: Option<u64>,
        time_ms: u64,
    ) -> Result<Answer, Stop> {
        let identity = txn.head().identity_key;
        // The signer's body is parsed here, so its refusals carry the head like its others.
        let parsed_here;
        let parsed = match verified.and_then(|verified| verified.parsed.as_ref()) {
            Some(parsed) => parsed,
            None => {
                parsed_here = OpsRequest::parse(&request.body)?;
                &parsed_here
            }
        };
        self.run_batch(txn, signer, held, parsed, writer, identity, due, time_ms)
            .await
    }

    /// Authenticate an own app under the lock (Dispatch wire 7.2 "Own app"), after its request
    /// verified before the lock: the certificate its batch is checked against, the checks
    /// on it, and that it has the key the request verified with.
    async fn authenticate_app(
        &self,
        txn: &mut AccountTxn,
        held: Option<&IdentityDoc>,
        verified: &VerifiedApp,
        time_ms: u64,
    ) -> Result<AppCert, Stop> {
        let identity = txn.head().identity_key;
        let stored = txn
            .apps()
            .await
            .map_err(|e| storage(&e))?
            .into_iter()
            .find(|stored| stored.app_id == verified.app);
        let kept = txn
            .kept_app_ids()
            .await
            .map_err(|e| storage(&e))?
            .contains(&verified.app);
        check_own_app(&identity, held, stored.as_ref(), kept, verified, time_ms)
    }

    /// Steps 3 to 11 of a batch whose caller is authenticated.
    #[allow(clippy::too_many_arguments)]
    async fn run_batch(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        held: Option<&IdentityDoc>,
        parsed: &OpsRequest,
        writer: Option<&AppCert>,
        identity: [u8; 32],
        due: Option<u64>,
        time_ms: u64,
    ) -> Result<Answer, Stop> {
        let cert = writer;
        let caller_app = cert.map(AppCert::app_id);
        // Step 3: each operation's signature with the caller's key: an app's with the
        // certificate it is checked against, which binds the operation's `app_id` to it.
        let ops = parsed
            .signed()
            .map(|doc| match cert {
                Some(cert) => SignedOp::verify_with_cert(doc, cert, &identity),
                None => SignedOp::verify(doc, &identity, &identity, None),
            })
            .collect::<Result<Vec<_>, _>>()?;
        // Step 4: the batch rules, the signer's batch carrying no cursor among them.
        parsed.check_caller(cert.is_none())?;
        check_batch(&ops)?;
        // Step 5: a retry gets the original proofs while they are kept.
        let hash = match ops.first() {
            Some(first) => {
                let hash = ops_hash(&ops).map_err(|_| temporary())?;
                let mut record = txn
                    .batch_record(&first.body().batch.id)
                    .await
                    .map_err(|e| storage(&e))?;
                if let Some(record) = record.as_mut()
                    && record.proofs_expired(time_ms, self.limits.batch_proofs_ms)
                {
                    record.proofs = None;
                }
                if let RetryCheck::Retry(proofs) = retry_check(record.as_ref(), &hash)? {
                    return self.write_answer(txn, signer, &proofs).await;
                }
                Some(hash)
            }
            None => None,
        };
        // Step 6.
        let generation = txn.head().generation;
        if ops.iter().any(|op| op.body().generation != generation) {
            return Err(ApiError::new(
                ErrorCode::StaleGeneration,
                "6.4: an operation naming another generation",
            )
            .with_current(json!({ "generation": generation }))
            .into());
        }
        let before = load_state(
            txn,
            held,
            &ops,
            caller_app.as_ref(),
            parsed.cursor().is_some(),
            due.map(|base| (base, self.limits.max_claim_age_ms)),
            time_ms,
        )
        .await
        .map_err(|e| storage(&e))?;
        // Step 7: no-ops, time and rates.
        let effect = batch_effect(&ops, &before, parsed.cursor().is_some());
        if effect == BatchEffect::NoOp {
            return self.write_answer(txn, signer, &[]).await;
        }
        let outcome_depends = |fields: &pubky_dispatch_core::claims::ClaimFields,
                               writer: Option<&[u8; 16]>| {
            let (Ok(entry), Some(writer)) = (fields.check(), writer) else {
                return false;
            };
            pubky_dispatch_core::claims::entry_depends_on_time(
                before.claims.get(&entry.claim_key),
                &entry,
                writer,
                &|app| before.is_current(app),
            )
        };
        if !self.time.read().trusted && depends_on_time(&ops, &outcome_depends) {
            return Err(self
                .refused_without_trusted_time(
                    "ops",
                    "7.3: the batch depends on the service's time, and trusted time is missing",
                )
                .into());
        }
        if let (
            BatchEffect::Apply {
                operation_rate,
                control_rate,
            },
            Some(app),
        ) = (effect, caller_app)
        {
            self.batch_rates(&txn.head().id, &app, operation_rate, control_rate, time_ms)?;
        }
        // Steps 8 to 10, on a copy.
        let mut after = before.clone();
        let applied = apply::apply(
            &mut after,
            &Batch {
                ops: &ops,
                writer: cert,
                cursor: parsed.cursor(),
                first_seq: txn.head().last_seq.saturating_add(1),
                limits: &self.limits.ops_limits(),
            },
        )?;
        // An app record, a receive key or a renewed certificate can make an app reachable
        // or stop it being so (Dispatch wire 7.4.10).
        after.settle_directory(&before);
        let release = self.release(due.is_some());
        if effect == BatchEffect::Unchanged {
            // Not a no-op when it moves the cursor, which may drop parts (Dispatch wire 6.4).
            save_apps(txn, &before, &after, release)
                .await
                .map_err(|e| storage(&e))?;
            save_parts(txn, &before, &after)
                .await
                .map_err(|e| storage(&e))?;
            return self.write_answer(txn, signer, &[]).await;
        }
        // Step 11: the chain items and their proofs, then the state, all at once.
        let first_seq = txn.head().last_seq.saturating_add(1);
        let proofs = self.chain_ops(txn, signer, &ops, &applied, time_ms).await?;
        save(txn, &before, &mut after, &ops, &proofs, release)
            .await
            .map_err(|e| storage(&e))?;
        // A rotation past `max_retired_keys` drops the oldest retired records in the same
        // transaction as the registration, keeping their kids (Dispatch wire 9.1; the limit,
        // 9.2).
        let rotated: std::collections::BTreeSet<[u8; 16]> =
            after.new_receive_keys.iter().map(|(app, _)| *app).collect();
        for app_id in &rotated {
            txn.drop_retired_keys(app_id, self.limits.max_retired_keys)
                .await
                .map_err(|e| storage(&e))?;
        }
        // A removed app whose last open or `unknown` attempt this batch resolved may be
        // purged now (Dispatch wire 9.1).
        let released = super::purge::released_owners(before.claims.values(), after.claims.values());
        if !released.is_empty() {
            super::purge::purge_removed_apps(txn, held, Some(&released))
                .await
                .map_err(|e| storage(&e))?;
        }
        if let (Some(first), Some(ops_hash)) = (ops.first(), hash) {
            txn.put_batch(
                &first.body().batch.id,
                &BatchRecord {
                    ops_hash,
                    proofs: Some(proofs.clone()),
                    at: time_ms,
                    first_seq,
                    last_seq: txn.head().last_seq,
                },
            )
            .await
            .map_err(|e| storage(&e))?;
        }
        self.write_answer(txn, signer, &proofs).await
    }

    /// The operation and control rates of an own app's batch (Dispatch wire 6.4, 9.4).
    fn batch_rates(
        &self,
        account: &str,
        app: &[u8; 16],
        operation: bool,
        control: bool,
        time_ms: u64,
    ) -> Result<(), Stop> {
        let key = (account.to_string(), *app);
        if control
            && let Err(retry_after) =
                self.control_rate
                    .take(key.clone(), self.limits.control_per_min, time_ms)
        {
            return Err(ApiError::rate_limited("6.4: the app's control rate", retry_after).into());
        }
        if operation
            && let Err(retry_after) =
                self.operation_rate
                    .take(key, self.limits.ops_per_min, time_ms)
        {
            return Err(
                ApiError::rate_limited("6.4: the app's operation rate", retry_after).into(),
            );
        }
        Ok(())
    }

    /// Chain each operation and sign its proof (Dispatch wire 6.5, 6.6).
    async fn chain_ops(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        ops: &[SignedOp],
        applied: &[Applied],
        time_ms: u64,
    ) -> Result<Vec<SignedDoc>, Stop> {
        let mut proofs = Vec::with_capacity(ops.len());
        for (op, applied) in ops.iter().zip(applied) {
            let body = op.body();
            let seq = txn.next_seq().map_err(|e| storage(&e))?;
            let item_bytes = op.doc_bytes().map_err(|_| temporary())?;
            let hash = op.item_hash().map_err(|_| temporary())?;
            let (stub, _tip) = txn
                .head()
                .chain_tip()
                .append(seq, time_ms, ItemType::Op, hash, Some(body.batch))
                .map_err(|_| temporary())?;
            let object = body
                .kind
                .proof_object(body.app_id.as_ref())
                .ok_or_else(temporary)?;
            let proof = self
                .sign_proof(
                    txn,
                    signer,
                    ProofBody::new(stub.clone(), object, &applied.state),
                )
                .map_err(|_| temporary())?;
            // The item keeps its proof, which the feed shows with it (Dispatch wire 7.5).
            txn.append_chain_item(&NewChainItem {
                seq,
                item_type: ItemType::Op,
                item_bytes: &item_bytes,
                stub: &stub,
                server_time_ms: time_ms,
                only_for: applied.only_for,
                proof: Some(proof.signed()),
            })
            .await
            .map_err(|e| storage(&e))?;
            proofs.push(proof.signed().clone());
        }
        Ok(proofs)
    }

    /// A batch's answer: `{ "proofs": [...], "head": signed head }` (Dispatch wire 6.4).
    async fn write_answer(
        &self,
        txn: &AccountTxn,
        signer: &ServiceSigner,
        proofs: &[SignedDoc],
    ) -> Result<Answer, Stop> {
        let head = self.head(txn, signer).await.ok_or_else(temporary)?;
        let proofs: Vec<&SignedDoc> = proofs.iter().collect();
        let body = super::identity::write_answer(&proofs, &head.to_json())?;
        Ok(Answer::ok(body).with_head(Some(head)))
    }
}

fn stored_app(app_id: [u8; 16], app: &HeldApp) -> StoredApp {
    StoredApp {
        app_id,
        record: app.record.as_ref().map(|r| r.signed().clone()),
        record_at_ms: app.record_at,
        renewed_cert: app.renewed.as_ref().map(|c| c.signed().clone()),
        receive_key: app.receive_key.as_ref().map(|k| k.signed().clone()),
        receive_key_cutoff_n: app.receive_key_cutoff_n,
        cursor: app.cursor,
        reachable_since: app.reachable_since,
        full_requested_ms: app.full_requested,
        full_completed_seq: app.full_completed,
    }
}

/// Write back the apps a batch changed, and the directory's versions.
async fn save_apps(
    txn: &mut AccountTxn,
    before: &OpsState,
    after: &OpsState,
    release: Release,
) -> Result<(), StoreError> {
    let mut cursor_moved = false;
    for (app_id, app) in &after.apps {
        if before.apps.get(app_id) != Some(app) {
            txn.put_app(&stored_app(*app_id, app)).await?;
            cursor_moved |= before.apps.get(app_id).map(|held| held.cursor) != Some(app.cursor);
        }
    }
    // An entry every current target has passed goes (Dispatch wire 9.1).
    if cursor_moved {
        release.passed(txn, &after.current_app_ids()).await?;
    }
    for (app_id, key) in &after.new_receive_keys {
        txn.add_receive_key(app_id, key.n(), &key.kid(), key.signed())
            .await?;
    }
    if (before.directory_version, before.apps_version)
        != (after.directory_version, after.apps_version)
    {
        txn.set_directory_versions(after.directory_version, after.apps_version)
            .await?;
    }
    Ok(())
}

/// Write back the key bundle parts a batch changed, and where each target's `keys_through`
/// starts, raised as passed parts went: at a chained batch, and at an unchanged one whose
/// cursor move dropped parts (Dispatch wire 6.2, 6.4).
async fn save_parts(
    txn: &mut AccountTxn,
    before: &OpsState,
    after: &OpsState,
) -> Result<(), StoreError> {
    for (target, epoch) in &after.listed_epochs {
        if before.listed_epochs.get(target) != Some(epoch) {
            txn.raise_keys_start(target, *epoch).await?;
        }
    }
    for (target, parts) in &after.parts {
        if before.parts.get(target) != Some(parts) {
            let stored: Vec<StoredBundlePart> = parts
                .iter()
                .map(|part| StoredBundlePart {
                    first_epoch: part.put.first_epoch,
                    last_epoch: part.put.last_epoch,
                    seq: part.seq,
                    op: part.op.clone(),
                })
                .collect();
            txn.set_bundle_parts(target, &stored).await?;
        }
    }
    Ok(())
}

/// Write back everything a chained batch changed, with the proofs its records and claim
/// entries keep.
async fn save(
    txn: &mut AccountTxn,
    before: &OpsState,
    after: &mut OpsState,
    ops: &[SignedOp],
    proofs: &[SignedDoc],
    release: Release,
) -> Result<(), StoreError> {
    // The records and claim entries this batch wrote keep their operation's proof.
    let proof_at = |seq: u64| -> Option<SignedDoc> {
        let first = after.newest_seq.saturating_add(1);
        let index = usize::try_from(seq.checked_sub(first)?).ok()?;
        proofs.get(index).cloned()
    };
    for (op, proof) in ops.iter().zip(proofs) {
        if let OpKind::RecordPut(put) = &op.body().kind
            && let Some(record) = after.records.get_mut(&put.key)
            && let HeldOrigin::Written { proof: signed, .. } = &mut record.origin
        {
            *signed = Some(proof.clone());
        }
    }
    save_apps(txn, before, after, release).await?;
    save_parts(txn, before, after).await?;
    for (key, record) in &after.records {
        if before.records.get(key) != Some(record) {
            let origin = match &record.origin {
                HeldOrigin::Written { proof, upload_base } => RecordOrigin::Written {
                    proof: proof
                        .clone()
                        .ok_or(StoreError::Corrupt("a record write without its proof"))?,
                    upload_base: *upload_base,
                },
                HeldOrigin::Uploaded { seq, exact, parent } => RecordOrigin::Uploaded {
                    seq: *seq,
                    exact: *exact,
                    parent: *parent,
                },
            };
            txn.put_record(&StoredRecord {
                state: record.state.clone(),
                revision: record.revision,
                value_bytes: record.value_bytes,
                writer: record.writer,
                cert: record.cert.clone(),
                op: record.op.clone(),
                origin,
                divergent: record.divergent,
            })
            .await?;
        }
    }
    for (key, claim) in &after.claims {
        if before.claims.get(key) != Some(claim) {
            txn.put_claim(key, claim).await?;
        }
    }
    for entry in &after.new_entries {
        let proof =
            proof_at(entry.seq).ok_or(StoreError::Corrupt("a claim entry without its proof"))?;
        txn.add_claim_entry(
            &entry.claim_key,
            &StoredClaimEntry {
                step: entry.step,
                seq: entry.seq,
                op: entry.op.clone(),
                proof,
            },
        )
        .await?;
    }
    for (key, peer) in &after.peers {
        if before.peers.get(key) != Some(peer) {
            txn.put_admission(peer).await?;
        }
    }
    for key in before
        .peers
        .keys()
        .filter(|key| !after.peers.contains_key(*key))
    {
        txn.delete_admission(key).await?;
    }
    for key in after.deny.difference(&before.deny) {
        txn.put_deny(key).await?;
    }
    for key in before.deny.difference(&after.deny) {
        txn.delete_deny(key).await?;
    }
    for peer in &after.answered_connect {
        txn.delete_connect(peer).await?;
    }
    for (hash, invite) in &after.invites {
        if before.invites.get(hash) != Some(invite) {
            txn.put_invite(&StoredInvite {
                code_hash: *hash,
                max_uses: invite.max_uses,
                uses: invite.uses,
                writer: invite.writer,
                expires_at_ms: invite.expires_at,
            })
            .await?;
        }
    }
    for hash in before
        .invites
        .keys()
        .filter(|h| !after.invites.contains_key(*h))
    {
        txn.delete_invite(hash).await?;
    }
    Ok(())
}
