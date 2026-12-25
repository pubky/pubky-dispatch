//! The scripted Dispatch's batch handler (Dispatch wire 6.4). Every batch goes through it,
//! whether an app submits it with `POST /ops` or a test injects it with
//! [`ScriptedDispatch::app_op`](super::ScriptedDispatch::app_op) or
//! [`ScriptedDispatch::signer_op`](super::ScriptedDispatch::signer_op): the same authentication of
//! the writer, the same checks, the same state changes, proofs and chain items. The rules are
//! the core's; `FAKES.md` lists what it leaves out.

use std::collections::BTreeMap;

use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::chain::{ItemType, ProofState};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ops::{
    AppPutEffect, BatchEffect, BatchRecord, CertPutEffect, CursorMove, Held, KeyBundleEffect,
    KeyBundlePut, OpKind, Position, ReceiveKeyEffect, Refusal, RetryCheck, SignedOp, Writer,
    batch_effect, check_app_put, check_batch, check_cert_put, check_conditions, check_cursor,
    check_key_bundle_put, check_permission, check_receive_key_put_with_floor, check_submission,
    ops_hash, retry_check,
};
use pubky_dispatch_core::records::{AppCert, AppRecord, ReceiveKeyRecord, Standing};
use pubky_dispatch_core::sig::SignedDoc;
use serde_json::json;

use super::shared::{Before, OpContext, Shared, Written};
use super::{Answer, DispatchApp, Inner, Readers, missing};
use crate::testing::ScriptError;

/// Why a batch ends: a refusal the Dispatch answers, or a failure of the script itself.
enum Fail {
    Refused(Refusal),
    Script(ScriptError),
}

impl From<Refusal> for Fail {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl From<ScriptError> for Fail {
    fn from(error: ScriptError) -> Self {
        Self::Script(error)
    }
}

impl From<pubky_dispatch_core::Error> for Fail {
    fn from(error: pubky_dispatch_core::Error) -> Self {
        Self::Script(error.into())
    }
}

/// The error answer of a refusal (Dispatch wire 7.6): `current` only where the rule gives one.
pub(super) fn refused(refusal: &Refusal) -> Answer {
    let mut body = json!({ "code": refusal.code.as_str(), "message": refusal.reason });
    if let Some(current) = &refusal.current {
        body["current"] = current.clone();
    }
    (refusal.status(), body)
}

/// The state a batch changes, applied all or nothing (Dispatch wire 6.4 step 11).
struct Draft {
    apps: BTreeMap<[u8; 16], DispatchApp>,
    bundles: BTreeMap<[u8; 16], Vec<(KeyBundlePut, u64)>>,
    /// Where each app's `keys_through` starts (Dispatch wire 7.4.12).
    listed_at_epoch: BTreeMap<[u8; 16], u64>,
    kids: BTreeMap<[u8; 8], ([u8; 16], u64)>,
    shared: Shared,
    /// The directory's versions (Dispatch wire 7.4.10).
    directory_version: u64,
    apps_version: u64,
    reachable_since: BTreeMap<[u8; 16], u64>,
    /// What each record this batch wrote so far counts against the storage quota.
    record_bytes: BTreeMap<[u8; 32], u64>,
}

/// What the no-op and rate rules compare a batch with, before it (Dispatch wire 6.4 step 7).
struct HeldState<'a>(&'a Inner);

impl Held for HeldState<'_> {
    fn app_record(&self, app_id: &[u8; 16]) -> Option<SignedDoc> {
        self.0.apps.get(app_id)?.record.clone()
    }

    fn receive_key(&self, app_id: &[u8; 16]) -> Option<SignedDoc> {
        self.0.apps.get(app_id)?.receive_key.clone()
    }

    fn renewed_cert(&self, app_id: &[u8; 16]) -> Option<SignedDoc> {
        Some(self.0.apps.get(app_id)?.renewed.as_ref()?.signed().clone())
    }

    fn record_cert(&self, app_id: &[u8; 16]) -> Option<SignedDoc> {
        Some(self.0.apps.get(app_id)?.cert.as_ref()?.signed().clone())
    }

    fn holds_bundle_part(&self, part: &KeyBundlePut) -> bool {
        self.0
            .bundles
            .get(&part.target_app_id)
            .is_some_and(|parts| parts.iter().any(|(held, _)| held == part))
    }

    fn record_live(&self, key: &[u8; 32]) -> bool {
        self.0.shared.record_live(key)
    }

    fn allowed(&self, pubky: &[u8; 32], kind: PeerReason) -> bool {
        self.0.shared.allowed(pubky, kind)
    }

    fn denied(&self, pubky: &[u8; 32]) -> bool {
        self.0.shared.denied(pubky)
    }
}

fn not_current(reason: &str) -> Refusal {
    Refusal::new(
        ErrorCode::NotCurrent,
        format!("Dispatch wire 7.2: {reason}"),
    )
}

impl Inner {
    /// Apply a batch from `caller` (`None` for the signer), as the Dispatch does (Dispatch wire
    /// 6.4 steps 3 to 11), and give its answer.
    ///
    /// # Errors
    ///
    /// Only when the script fails, such as a proof that doesn't sign; a refusal is an error
    /// answer.
    pub(super) fn submit(
        &mut self,
        caller: Option<[u8; 16]>,
        signed: &[SignedDoc],
        cursor: Option<Position>,
    ) -> Result<Answer, ScriptError> {
        match self.batch(caller, signed, cursor) {
            Ok(answer) => Ok(answer),
            Err(Fail::Refused(refusal)) => Ok(refused(&refusal)),
            Err(Fail::Script(error)) => Err(error),
        }
    }

    /// Whether `app` is current in `apps` (Dispatch spec 3.4): neither revoked nor departed,
    /// and its record's certificate, or a renewed one, listed or in an open renewal in the
    /// newest `identity.json` and unexpired.
    pub(super) fn app_current(
        &self,
        apps: &BTreeMap<[u8; 16], DispatchApp>,
        app: &[u8; 16],
    ) -> bool {
        self.app_current_by(apps, app, true)
    }

    /// Whether `app` is current in spec 3.4's sense, listed with its certificate or renewed
    /// and open, not revoked or departed, and, with `expiry`, with a certificate that hasn't
    /// expired, as the service serves it.
    pub(super) fn app_current_by(
        &self,
        apps: &BTreeMap<[u8; 16], DispatchApp>,
        app: &[u8; 16],
        expiry: bool,
    ) -> bool {
        let (Some(held), Some(doc)) = (apps.get(app), &self.doc) else {
            return false;
        };
        let now = self.now();
        !held.departed
            && [held.renewed.as_ref(), held.cert.as_ref()]
                .into_iter()
                .flatten()
                .any(|cert| {
                    matches!(
                        doc.standing(app, &cert.hash()),
                        Standing::Listed | Standing::RenewedOpen
                    ) && !(expiry && cert.expired_at(now))
                })
    }

    fn answer(&self, proofs: &[SignedDoc]) -> Answer {
        (
            200,
            json!({ "proofs": proofs, "head": self.head().to_value() }),
        )
    }

    fn batch(
        &mut self,
        caller: Option<[u8; 16]>,
        signed: &[SignedDoc],
        cursor: Option<Position>,
    ) -> Result<Answer, Fail> {
        let identity = self.identity.public();
        let now = self.now();
        let cert = caller
            .map(|app| self.authenticate(app, signed))
            .transpose()?;
        // Step 3: each operation's signature with the caller's key.
        let key = cert.as_ref().map_or(identity, AppCert::signing_key);
        let ops = signed
            .iter()
            .map(|doc| SignedOp::verify(doc, &key, &identity, caller.as_ref()))
            .collect::<Result<Vec<_>, _>>()?;
        check_batch(&ops)?;
        // Step 5: a retry gets the original proofs while they are kept; the request's sweep
        // dropped those past `BATCH_PROOFS_MS` already.
        let hash = match ops.first() {
            Some(first) => {
                let hash = ops_hash(&ops)?;
                let held = self.batches.get(&first.body().batch.id).cloned();
                if let RetryCheck::Retry(proofs) = retry_check(held.as_ref(), &hash)? {
                    return Ok(self.answer(&proofs));
                }
                Some(hash)
            }
            None => None,
        };
        // Step 6.
        let generation = self.tip.generation;
        if ops.iter().any(|op| op.body().generation != generation) {
            return Err(Refusal::new(
                ErrorCode::StaleGeneration,
                "Dispatch wire 6.4: an operation naming another generation",
            )
            .with_current(json!({ "generation": generation }))
            .into());
        }
        // Step 7: no rates and no trusted time here (FAKES.md).
        let effect = batch_effect(&ops, &HeldState(self), cursor.is_some());
        if effect == BatchEffect::NoOp {
            return Ok(self.answer(&[]));
        }
        // A faulty Dispatch's skipped shape check, for this batch only (`skip_next_shape_check`).
        let skip_shape = std::mem::take(&mut self.skip_shape_once);
        let (mut draft, states) = {
            let is_current = |app: &[u8; 16]| self.app_current(&self.apps, app);
            let cx = OpContext {
                limits: self.ops_limits,
                writer: caller,
                cert: cert.as_ref(),
                apps: &self.apps,
                is_current: &is_current,
                now,
                data_epoch: self.doc.as_ref().map_or(1, |doc| doc.data_epoch()),
            };
            // Step 8: every condition, against the state before the batch.
            let before = Before {
                shared: &self.shared,
                cx: &cx,
            };
            for op in &ops {
                check_conditions(&op.body().conditions, &before)?;
            }
            // Step 9: each operation against the state the earlier ones left.
            let writer = cert.as_ref().map_or(Writer::Signer, Writer::App);
            let mut draft = self.draft();
            let mut states = Vec::with_capacity(ops.len());
            for (seq, op) in (self.seq + 1..).zip(&ops) {
                if skip_shape {
                    check_permission(&op.body().kind, writer)?;
                } else {
                    check_submission(op.body(), writer, now)?;
                }
                states.push(self.apply_op(&mut draft, op, &cx, cert.as_ref(), seq)?);
            }
            (draft, states)
        };
        // Step 10, within the bounds of the sequence (Dispatch wire 6.2).
        let mut cursor_moved = false;
        if let (Some(app), Some(position)) = (caller, cursor) {
            let held = &mut draft.apps.entry(app).or_default().cursor;
            if check_cursor(
                position,
                generation,
                self.sequence_from,
                self.seq,
                Some(*held),
            )? == CursorMove::Moves
            {
                *held = position.seq;
                cursor_moved = true;
                // The parts it now holds the keys of go (Dispatch wire 6.2), unless a
                // full-bundle request is still in force at its new position.
                let full = draft.apps.get(&app).is_some_and(in_force);
                drop_passed_parts(&mut draft, &app, full);
            }
        }
        if effect == BatchEffect::Unchanged {
            self.commit(draft);
            if cursor_moved {
                self.after_cursor_move();
            }
            return Ok(self.answer(&[]));
        }
        // Step 11: the chain items and their proofs, then the state, all at once.
        let first_seq = self.seq + 1;
        let claims_before = self.shared.claims.clone();
        let mut proofs = Vec::with_capacity(ops.len());
        for (op, state) in ops.iter().zip(states) {
            let body = op.body();
            let object = body
                .kind
                .proof_object(body.app_id.as_ref())
                .ok_or_else(|| missing("an operation without a proof object"))?;
            let proof = self.chain_item(
                ItemType::Op,
                op.signed().clone(),
                op.item_hash()?,
                Some(body.batch),
                &object,
                &state,
                Readers::of_op(&body.kind, body.app_id.as_ref()),
            )?;
            let written = Written {
                op,
                proof: &proof,
                writer: caller.unwrap_or_default(),
                cert: cert.as_ref(),
                generation,
                seq: self.seq,
            };
            match &body.kind {
                OpKind::RecordPut(put) => draft.shared.record_written(put, written)?,
                OpKind::Claim(fields) => draft.shared.claim_written(fields, written),
                OpKind::AllowPut {
                    pubky,
                    reason: PeerReason::Kept,
                } => self.show_scripted_kept_peer(pubky),
                _ => {}
            }
            self.applied.push(op.clone());
            proofs.push(proof);
        }
        self.commit(draft);
        // A removed app whose last open attempt the batch resolved goes (Dispatch wire 9.1).
        self.purge_released(&claims_before);
        // An entry every reader it waits for has passed goes (Dispatch wire 9.1).
        if cursor_moved {
            self.after_cursor_move();
        }
        if let (Some(first), Some(ops_hash)) = (ops.first(), hash) {
            self.batches.insert(
                first.body().batch.id,
                BatchRecord {
                    ops_hash,
                    proofs: Some(proofs.clone()),
                    at: now,
                    first_seq,
                    last_seq: self.seq,
                },
            );
        }
        Ok(self.answer(&proofs))
    }

    /// The certificate an own app's batch is checked against (Dispatch wire 7.2): a stored
    /// renewed certificate once the newest `identity.json` lists it, else its record's; for
    /// an app without a record, the record of the batch's first `app.put` naming it. The app
    /// is current with it, and it hasn't expired.
    fn authenticate(&self, app: [u8; 16], signed: &[SignedDoc]) -> Result<AppCert, Fail> {
        let cert = match self.held_cert(&app)? {
            Some(cert) => cert,
            None => self.first_call(app, signed)?,
        };
        Ok(self.current_with(&app, cert)?)
    }

    /// An own app's call other than a batch (Dispatch wire 7.2, 3.8): it must have delivered
    /// its record, and be current, with an unexpired certificate, as for a batch. So an app
    /// whose certificate has expired is refused everything, its feed read included, until
    /// the newest `identity.json` lists a renewed certificate stored for it (Dispatch spec 3.2).
    ///
    /// # Errors
    ///
    /// `403 not_current` or `403 cert_expired`.
    pub(super) fn own_call(&self, app: &[u8; 16]) -> Result<AppCert, Refusal> {
        let cert = self
            .held_cert(app)?
            .ok_or_else(|| not_current("an own app's first call carries its app.put"))?;
        self.current_with(app, cert)
    }

    /// The certificate the Dispatch holds to check `app` against (Dispatch wire 3.8 "Which
    /// certificate"): a stored renewed one once the newest `identity.json` lists it, else
    /// its record's; `None` before its first `app.put`.
    fn held_cert(&self, app: &[u8; 16]) -> Result<Option<AppCert>, Refusal> {
        if self.apps.get(app).is_some_and(|a| a.departed) {
            return Err(not_current("the app is revoked or departed"));
        }
        Ok(self.checked_cert(app))
    }

    /// The certificate the Dispatch checks `app` against, whatever its standing (Dispatch wire
    /// 3.8 "Which certificate", 7.4.12 `cert_expires_at`): a stored renewed one once the
    /// newest `identity.json` lists it, else its record's; `None` before its first `app.put`.
    pub(super) fn checked_cert(&self, app: &[u8; 16]) -> Option<AppCert> {
        let held = self.apps.get(app)?;
        let record_cert = held.cert.clone()?;
        Some(match held.renewed.clone() {
            Some(renewed) if self.standing(app, &renewed) == Some(Standing::Listed) => renewed,
            _ => record_cert,
        })
    }

    fn standing(&self, app: &[u8; 16], cert: &AppCert) -> Option<Standing> {
        self.doc.as_ref().map(|doc| doc.standing(app, &cert.hash()))
    }

    /// Checks 5 and 3 of Dispatch wire 3.8 on the certificate `app` is checked against.
    fn current_with(&self, app: &[u8; 16], cert: AppCert) -> Result<AppCert, Refusal> {
        if !matches!(
            self.standing(app, &cert),
            Some(Standing::Listed | Standing::RenewedOpen)
        ) {
            return Err(not_current("the app isn't listed with its certificate"));
        }
        if cert.expired_at(self.now()) {
            return Err(Refusal::new(
                ErrorCode::CertExpired,
                "Dispatch wire 7.2: the certificate has expired",
            ));
        }
        Ok(cert)
    }

    /// An own app's first call (Dispatch wire 7.2): the batch's first `app.put` naming the
    /// caller, whose record verifies and whose signing key gives the caller's App ID. None from
    /// an app an enrollment named, although a provider loss's document may list it (Dispatch
    /// wire 3.3).
    fn first_call(&self, app: [u8; 16], signed: &[SignedDoc]) -> Result<AppCert, Fail> {
        if self.kept_app_ids.contains(&app) {
            return Err(not_current("the account keeps the App ID for good").into());
        }
        let record = signed
            .iter()
            .filter_map(|doc| SignedOp::peek(doc).ok())
            .find_map(|op| match (&op.body().kind, op.body().app_id) {
                (OpKind::AppPut { record }, Some(id)) if id == app => Some(record.clone()),
                _ => None,
            })
            .ok_or_else(|| not_current("an own app's first call carries its app.put"))?;
        let bad_signature = |why: &str| Refusal::new(ErrorCode::BadSignature, why);
        let record = AppRecord::verify(&record, &self.identity.public())
            .map_err(|_| bad_signature("Dispatch wire 7.2: the first call's app record"))?;
        if record.cert().app_id() != app {
            return Err(bad_signature("Dispatch wire 7.2: the record names another app").into());
        }
        Ok(record.cert().clone())
    }

    fn draft(&self) -> Draft {
        Draft {
            apps: self.apps.clone(),
            bundles: self.bundles.clone(),
            listed_at_epoch: self.listed_at_epoch.clone(),
            kids: self.kids.clone(),
            shared: self.shared.clone(),
            directory_version: self.directory_version,
            apps_version: self.apps_version,
            reachable_since: self.reachable_since.clone(),
            record_bytes: BTreeMap::new(),
        }
    }

    fn commit(&mut self, draft: Draft) {
        self.apps = draft.apps;
        self.bundles = draft.bundles;
        self.listed_at_epoch = draft.listed_at_epoch;
        self.kids = draft.kids;
        self.shared = draft.shared;
        self.directory_version = draft.directory_version;
        self.apps_version = draft.apps_version;
        self.reachable_since = draft.reachable_since;
    }

    /// One operation's own rules (Dispatch wire 6.2, 6.8), against `draft`, which it changes:
    /// the proof's state.
    fn apply_op(
        &self,
        draft: &mut Draft,
        op: &SignedOp,
        cx: &OpContext<'_>,
        cert: Option<&AppCert>,
        seq: u64,
    ) -> Result<ProofState, Fail> {
        let body = op.body();
        let generation = self.tip.generation;
        // `check_permission` let only an app write its own record and receive key.
        let own = || {
            body.app_id
                .zip(cert)
                .ok_or_else(|| Refusal::bad_request("Dispatch wire 6.2: for an app only"))
        };
        let state = match &body.kind {
            OpKind::RecordPut(_) => {
                let written = &mut draft.record_bytes;
                draft.shared.record_put(op, cx, generation, seq, written)?
            }
            OpKind::Claim(fields) => draft.shared.claim(fields, cx)?,
            OpKind::AllowPut { pubky, reason } => draft.shared.allow_put(pubky, *reason, cx)?,
            OpKind::AllowDelete { pubky, reason } => draft.shared.allow_delete(pubky, *reason),
            OpKind::DenyPut { pubky } => draft.shared.deny(pubky, true, cx)?,
            OpKind::DenyDelete { pubky } => draft.shared.deny(pubky, false, cx)?,
            OpKind::InviteCodePut(put) => draft.shared.invite_code_put(put, cx)?,
            OpKind::InviteCodeDelete { code_hash } => draft.shared.invite_code_delete(code_hash)?,
            OpKind::AppPut { record } => self.app_put(draft, own()?.0, record)?,
            OpKind::ReceiveKeyPut { record } => {
                let (app, cert) = own()?;
                self.receive_key_put(draft, app, cert, record)?
            }
            OpKind::KeyBundlePut(put) => {
                let state = self.key_bundle_put(draft, put, seq)?;
                return Ok(state);
            }
            OpKind::CertPut {
                target_app_id,
                cert,
            } => self.cert_put(draft, target_app_id, cert)?,
        };
        Ok(state)
    }

    /// `app.put`, by [`check_app_put`]; a stored record changes the directory (Dispatch wire
    /// 7.4.10), and drops a renewed certificate it now carries (Dispatch wire 3.8).
    fn app_put(
        &self,
        draft: &mut Draft,
        app: [u8; 16],
        record: &SignedDoc,
    ) -> Result<ProofState, Fail> {
        let identity = self.identity.public();
        let new = AppRecord::verify(record, &identity).map_err(Refusal::from)?;
        let held = draft
            .apps
            .get(&app)
            .and_then(|a| a.record.as_ref())
            .map(|r| AppRecord::verify(r, &identity))
            .transpose()?;
        let listed = self.doc.as_ref().and_then(|doc| doc.listed_cert(&app));
        if check_app_put(&app, &new, listed, held.as_ref())? != AppPutEffect::Unchanged {
            let entry = draft.apps.entry(app).or_default();
            // A record that carries the stored renewed certificate drops it (Dispatch wire 3.8).
            if entry
                .renewed
                .as_ref()
                .is_some_and(|renewed| renewed.signed() == new.cert().signed())
            {
                entry.renewed = None;
            }
            entry.record = Some(record.clone());
            entry.record_at = Some(self.now());
            entry.cert = Some(new.cert().clone());
            draft.directory_version += 1;
        }
        Ok(ProofState::App { app_id: app })
    }

    /// `receive_key.put`, by [`check_receive_key_put`]; an unchanged one's proof shows the
    /// current `n` and kid (Dispatch wire 6.4 "No-ops"). A stored key changes the directory,
    /// and an app's first makes it reachable, which moves `apps_version` (Dispatch wire
    /// 7.4.10).
    fn receive_key_put(
        &self,
        draft: &mut Draft,
        app: [u8; 16],
        cert: &AppCert,
        record: &SignedDoc,
    ) -> Result<ProofState, Fail> {
        let new = ReceiveKeyRecord::verify(record, cert).map_err(Refusal::from)?;
        let entry = draft.apps.entry(app).or_default();
        let current = entry
            .receive_key
            .as_ref()
            .map(|r| ReceiveKeyRecord::verify(r, cert))
            .transpose()?;
        let highest_n = current
            .as_ref()
            .map(ReceiveKeyRecord::n)
            .or(entry.receive_n);
        let record_is_listed = entry
            .cert
            .as_ref()
            .zip(self.doc.as_ref())
            .is_some_and(|(rec_cert, doc)| doc.listed_cert(&app) == Some(rec_cert.hash()));
        let effect = check_receive_key_put_with_floor(
            &new,
            current.as_ref(),
            highest_n,
            entry.record.is_some(),
            record_is_listed,
            self.any_first_n,
            draft.kids.contains_key(&new.kid()),
        )?;
        let shown = match (effect, current) {
            (ReceiveKeyEffect::Unchanged, Some(current)) => current,
            _ => {
                let first = entry.receive_key.is_none() && !entry.departed;
                entry.receive_key = Some(record.clone());
                entry.receive_n = Some(new.n());
                draft.kids.insert(new.kid(), (app, new.n()));
                draft.directory_version += 1;
                if first {
                    draft.apps_version += 1;
                    draft.reachable_since.insert(app, draft.apps_version);
                }
                new
            }
        };
        Ok(ProofState::ReceiveKey {
            n: shown.n(),
            kid: shown.kid(),
        })
    }

    /// `key_bundle.put`, by [`check_key_bundle_put`], for an app the newest `identity.json`
    /// lists, whatever its certificate's expiry. A pending full-bundle request ends once the
    /// stored parts cover every data epoch from 1 to the current one (Dispatch wire 6.2).
    fn key_bundle_put(
        &self,
        draft: &mut Draft,
        put: &KeyBundlePut,
        seq: u64,
    ) -> Result<ProofState, Fail> {
        let target = put.target_app_id;
        let withdrawn = draft.apps.get(&target).is_some_and(|app| app.departed);
        let parts = draft.bundles.entry(target).or_default();
        let stored: Vec<KeyBundlePut> = parts.iter().map(|(part, _)| part.clone()).collect();
        // A full-bundle request in force is judged as it was before this part (Dispatch wire
        // 6.2).
        let full = draft.apps.get(&target).is_some_and(in_force);
        let parts = draft.bundles.entry(target).or_default();
        let bundle_seq = match check_key_bundle_put(put, self.doc.as_ref(), withdrawn, &stored)? {
            KeyBundleEffect::Unchanged => parts
                .iter()
                .find(|(part, _)| part == put)
                .map_or(seq, |(_, at)| *at),
            KeyBundleEffect::Stores { replaces } => {
                let replaced: Vec<u64> = parts
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| replaces.contains(index))
                    .map(|(_, (_, at))| *at)
                    .collect();
                let mut index = 0;
                parts.retain(|_| {
                    let keep = !replaces.contains(&index);
                    index += 1;
                    keep
                });
                parts.push((put.clone(), seq));
                parts.sort_by_key(|(part, _)| part.first_epoch);
                let epoch = self.doc.as_ref().map_or(1, |doc| doc.data_epoch());
                if covers(parts, epoch)
                    && let Some(app) = draft.apps.get_mut(&target)
                    && app.full_requested.is_some()
                {
                    app.full_requested = None;
                    app.full_completed = Some(seq);
                }
                // A part replacing the one that completed a request in force carries the
                // force on (Dispatch wire 6.2).
                if full
                    && let Some(app) = draft.apps.get_mut(&target)
                    && app
                        .full_completed
                        .is_some_and(|done| replaced.contains(&done))
                {
                    app.full_completed = Some(seq);
                }
                // No other part is dropped here: the part just stored is past every cursor,
                // and what a cursor has passed and `keys_through` covers went at the move that
                // passed it, or at the move that ended a request's force ([`Inner::submit`]).
                seq
            }
        };
        Ok(ProofState::KeyBundle { bundle_seq })
    }

    /// `cert.put`, by [`check_cert_put`], for an app the newest `identity.json` lists,
    /// whatever its certificate's expiry.
    fn cert_put(
        &self,
        draft: &mut Draft,
        target: &[u8; 16],
        cert: &SignedDoc,
    ) -> Result<ProofState, Fail> {
        let renewed = AppCert::verify(cert, &self.identity.public()).map_err(Refusal::from)?;
        let held = draft.apps.entry(*target).or_default();
        let record_cert = held.cert.as_ref().filter(|_| held.record.is_some());
        if check_cert_put(
            &renewed,
            record_cert,
            self.doc.as_ref(),
            held.departed,
            held.renewed.as_ref(),
        )? == CertPutEffect::Stores
        {
            held.renewed = Some(renewed);
        }
        Ok(ProofState::Cert {
            cert: cert.doc_hash()?,
        })
    }

    /// A scripted `GET /allow`, for a faulty service, shows the kept peers added since.
    fn show_scripted_kept_peer(&mut self, pubky: &[u8; 32]) {
        let Some(peers) = self
            .allow
            .as_mut()
            .and_then(|allow| allow["peers"].as_array_mut())
        else {
            return;
        };
        let id = pubky_dispatch_core::enc::pubky_id(pubky);
        match peers.binary_search_by(|peer| peer["pubky"].as_str().cmp(&Some(id.as_str()))) {
            Ok(index) => peers[index]["kept"] = json!(true),
            Err(index) => peers.insert(index, json!({"pubky": id, "kept": true, "reply": null})),
        }
    }
}

impl Inner {
    /// Move `app`'s cursor forward to `seq` as another instance of the app moving it would,
    /// outside a batch: by a move's rules, its passed parts dropped and what it releases
    /// released (Dispatch wire 6.2, spec 8.3). A position at or behind the cursor changes
    /// nothing.
    pub(in crate::testing) fn move_held_cursor(&mut self, app: [u8; 16], seq: u64) {
        let mut draft = self.draft();
        let held = &mut draft.apps.entry(app).or_default().cursor;
        if seq <= *held {
            return;
        }
        *held = seq;
        let full = draft.apps.get(&app).is_some_and(in_force);
        drop_passed_parts(&mut draft, &app, full);
        self.commit(draft);
        self.after_cursor_move();
    }
}

/// Whether `app`'s full-bundle request is in force for dropping its parts (Dispatch wire 6.2):
/// from the `POST /keys` until its cursor has passed the part that completed it, or the part
/// that replaced that one.
fn in_force(app: &DispatchApp) -> bool {
    app.full_requested.is_some() || app.full_completed.is_some_and(|done| app.cursor < done)
}

/// Drop `target`'s key bundle parts its cursor has passed and its `keys_through` covers,
/// unless `full`, a full bundle requested, by the core's rule (Dispatch wire 6.2): at a
/// `cursor.set`, as the service does, the one writer that moves a cursor, passes a part or
/// ends a request's force. Where its `keys_through` starts rises to the height the dropped
/// parts gave, so it keeps it.
fn drop_passed_parts(draft: &mut Draft, target: &[u8; 16], full: bool) {
    let Some(parts) = draft.bundles.get(target) else {
        return;
    };
    let spans: Vec<pubky_dispatch_core::ops::StoredPart> = parts
        .iter()
        .map(|(part, seq)| pubky_dispatch_core::ops::StoredPart {
            first_epoch: part.first_epoch,
            last_epoch: part.last_epoch,
            seq: *seq,
        })
        .collect();
    let cursor = draft.apps.get(target).map_or(0, |app| app.cursor);
    let through = pubky_dispatch_core::ops::keys_through(
        draft.listed_at_epoch.get(target).copied(),
        &spans,
        cursor,
    );
    let gone = pubky_dispatch_core::ops::parts_to_drop(&spans, cursor, through, full);
    if gone.is_empty() {
        return;
    }
    if let Some(through) = through {
        let start = draft.listed_at_epoch.entry(*target).or_insert(through);
        *start = (*start).max(through);
    }
    if let Some(parts) = draft.bundles.get_mut(target) {
        let mut index = 0;
        parts.retain(|_| {
            let keep = !gone.contains(&index);
            index += 1;
            keep
        });
    }
}

/// Whether parts sorted by their first epoch cover every data epoch from 1 to `epoch`.
fn covers(parts: &[(KeyBundlePut, u64)], epoch: u64) -> bool {
    let mut next = 1u64;
    for (part, _) in parts {
        if part.first_epoch > next {
            break;
        }
        next = next.max(part.last_epoch.saturating_add(1));
    }
    next > epoch
}
