//! `PUT /v1/{id}/identity` and the public `GET /v1/{id}/identity` (Dispatch wire 7.4.2,
//! 7.4.15).

use pubky_dispatch_core::{
    chain::{ItemType, ProofBody, ProofState, ServiceTransition, SignedHead, item_hash},
    enc::b64,
    http::IdentityDelivery,
    records::{
        AccountView, Delivery, DeliveryRefusal, GenerationChange, IdentityDoc, KeptProofs,
        check_delivery, recovery_apps_version,
    },
    sig::SignedDoc,
};
use serde_json::{Value, json};

use super::{Answer, PublicKeyBytes as _, Service, marking::Judged, store_error, verdict};
use crate::{
    http::{
        DispatchRequest,
        error::{ApiError, ErrorCode},
    },
    keys::ServiceSigner,
    store::{AccountTxn, HeldIdentity, KeptReason, NewChainItem},
};

/// The copy a `409 stale_identity` to the signer carries: `{ "version", "generation",
/// "hash", "identity" }`, or `null` when the account holds none (Dispatch wire 7.6).
pub fn stale_identity_current(held: Option<&IdentityDoc>) -> Value {
    match held {
        Some(doc) => json!({
            "version": doc.version(),
            "generation": doc.generation(),
            "hash": b64(&doc.hash()),
            "identity": doc.signed(),
        }),
        None => Value::Null,
    }
}

/// A write answer's body: `{ "proofs": [...], "head": signed head }` (Dispatch wire 7.1).
pub(super) fn write_answer(proofs: &[&SignedDoc], head: &[u8]) -> Result<Vec<u8>, ApiError> {
    let mut body = b"{\"proofs\":[".to_vec();
    for (index, proof) in proofs.iter().enumerate() {
        if index > 0 {
            body.push(b',');
        }
        let encoded = serde_json::to_vec(proof)
            .map_err(|_| ApiError::unavailable("7.6: a temporary failure"))?;
        body.extend_from_slice(&encoded);
    }
    body.extend_from_slice(b"],\"head\":");
    body.extend_from_slice(head);
    body.push(b'}');
    Ok(body)
}

/// A version [`Service::chain_delivery`] takes: `doc`, replacing `previous`, and `joining`, the
/// App IDs the enrollments held that are kept for good from it, those of a key change in
/// place's generation (Dispatch wire 3.7), none for every other delivery.
struct Delivered<'a> {
    previous: Option<&'a IdentityDoc>,
    doc: &'a IdentityDoc,
    joining: &'a [[u8; 16]],
}

impl<'a> Delivered<'a> {
    /// `doc`, replacing `previous`, with no App ID joining.
    fn new(previous: Option<&'a IdentityDoc>, doc: &'a IdentityDoc) -> Self {
        Self {
            previous,
            doc,
            joining: &[],
        }
    }
}

/// The proof and head produced when a new identity document is chained (Dispatch wire 7.4.2).
struct AppliedIdentity {
    proof: SignedDoc,
    head: SignedHead,
}

impl AppliedIdentity {
    fn into_answer(self) -> Result<Answer, ApiError> {
        let body = write_answer(&[&self.proof], &self.head.to_json())?;
        Ok(Answer::ok(body).with_head(Some(self.head)))
    }

    /// The answer to a delivery that starts a generation, signed with the key `doc` names,
    /// which the mark takes (Dispatch wire 7.3, Table 3; 7.4.2).
    fn into_recovery_answer(self, doc: &IdentityDoc) -> Result<Answer, ApiError> {
        let mut answer = self.into_answer()?;
        answer.key = Some(doc.inbox().service_key);
        answer.starts_generation = true;
        Ok(answer)
    }
}

/// The App IDs that `doc` may list only where `held`, the version held, does (Dispatch wire
/// 3.3): those the account keeps for good. The start of a provider loss may list one that only
/// an enrollment named: a signer that lost its records builds it on a copy from before the
/// removal, and `GET /apps` shows it the revocation only from that start on. The App ID stays
/// kept, so the app is never current.
async fn refused_app_ids(
    txn: &mut AccountTxn,
    held: Option<&IdentityDoc>,
    doc: &IdentityDoc,
) -> Result<Vec<[u8; 16]>, ApiError> {
    let starts_loss = doc.generation() > held.map_or(0, IdentityDoc::generation)
        && doc.body().recovery_from.and_then(|g| g.checked_add(1)) == Some(doc.generation());
    Ok(txn
        .kept_entries()
        .await
        .map_err(|e| store_error(&e))?
        .into_iter()
        .filter(|kept| !(starts_loss && kept.reason == KeptReason::Enrolled))
        .map(|kept| kept.app_id)
        .collect())
}

/// Whether the provider loss that `doc` starts stages admission: `doc` lists an app that is
/// current from that start, one whose App ID the account neither keeps for good nor holds for
/// the generation (Dispatch spec 12.6 step 2; Dispatch wire 7.4.14). The service can't see the
/// apps' permissions yet.
async fn stages_admission(txn: &mut AccountTxn, doc: &IdentityDoc) -> Result<bool, ApiError> {
    let mut kept_out = txn.kept_app_ids().await.map_err(|e| store_error(&e))?;
    kept_out.extend(txn.held_revoked_apps().await.map_err(|e| store_error(&e))?);
    let mut apps = doc.body().apps.iter();
    Ok(apps.any(|app| !kept_out.contains(&app.app_id)))
}

impl Service {
    /// `PUT /v1/{id}/identity`, from the signer (Dispatch wire 7.4.2), under the verdict
    /// `judged`; `afresh` where it is the start a failing or bounded account takes (Dispatch
    /// wire 7.3, Table 2).
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn put_identity(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        request: &DispatchRequest,
        held: Option<&IdentityDoc>,
        judged: &Judged,
        afresh: bool,
        time_ms: u64,
    ) -> Result<Answer, ApiError> {
        let identity_key = txn.head().identity_key;
        let delivery = IdentityDelivery::parse(&request.body)
            .map_err(|_| ApiError::bad_request("7.4.2: the body isn't a delivery"))?;
        let doc = IdentityDoc::verify(&delivery.identity, &identity_key).map_err(|_| {
            ApiError::bad_request("3.3: the identity.json doesn't verify for this identity")
        })?;
        if afresh {
            return self
                .start_afresh(txn, held, judged, &doc, time_ms)
                .await?
                .into_recovery_answer(&doc);
        }
        let service_key = super::PublicKeyBytes::public_key_bytes(signer);
        let staged = !super::rules::names_this_service(held, &self.origin, &service_key);
        // The next generation in place names the key the service's enrollments answer, its
        // current key (Dispatch wire 3.3, 3.7).
        let next_key = self.current_key();
        let kept_app_ids = refused_app_ids(txn, held, &doc).await?;
        let app_limit = txn
            .announced_limits()
            .await
            .map_err(|e| store_error(&e))?
            .app_limit;
        // The kept proofs of the generation the account serves are its key's. Those of an
        // earlier generation of its sequence, which only a key change in place keeps, are the
        // key the version held gives that generation: each version was taken only once it
        // gave the key every kept proof of it verifies with, and no proof of an earlier
        // generation is kept after it ends (Dispatch spec 12.5; Dispatch wire 3.3).
        let (record_generations, entry_generations) = txn
            .kept_proof_generations()
            .await
            .map_err(|e| store_error(&e))?;
        let head = txn.head().clone();
        let keyed = |generations: Vec<u64>| -> Result<Vec<(u64, [u8; 32])>, ApiError> {
            generations
                .into_iter()
                .map(|g| {
                    if g == head.generation {
                        return Ok((g, service_key));
                    }
                    match held.and_then(|held| held.service_key_of(g)) {
                        Some(key) if head.in_sequence(g) => Ok((g, key)),
                        _ => {
                            tracing::error!(generation = g, "a kept proof of no known key");
                            Err(ApiError::unavailable("7.6: a temporary failure"))
                        }
                    }
                })
                .collect()
        };
        let records = keyed(record_generations)?;
        let claim_entries = keyed(entry_generations)?;
        let view = AccountView {
            held,
            app_limit,
            staged,
            origin: &self.origin,
            enrollment_key: Some(next_key),
            kept_app_ids: &kept_app_ids,
            kept_proofs: KeptProofs {
                records: &records,
                claim_entries: &claim_entries,
            },
        };
        match check_delivery(&view, &doc, delivery.prev.as_ref()) {
            Err(DeliveryRefusal::BadRequest(why)) => Err(ApiError::bad_request(why)),
            Err(DeliveryRefusal::StaleIdentity(why)) => {
                Err(ApiError::new(ErrorCode::StaleIdentity, why)
                    .with_current(stale_identity_current(held)))
            }
            Err(DeliveryRefusal::Conflict { proof_generations }) => Err(ApiError::new(
                ErrorCode::Conflict,
                "3.3: a needed service key is left out",
            )
            .with_current(json!({ "proof_generations": proof_generations }))),
            Ok(Delivery::Retry) => {
                // The same bytes again: no new chain item, the original delivery's proof.
                let proof = txn
                    .held_identity()
                    .await
                    .map_err(|e| store_error(&e))?
                    .and_then(|held| held.proof);
                let head = self
                    .head(txn, signer)
                    .await
                    .ok_or_else(|| ApiError::unavailable("7.6: a temporary failure"))?;
                let proofs: Vec<_> = proof.iter().collect();
                let body = write_answer(&proofs, &head.to_json())?;
                Ok(Answer::ok(body).with_head(Some(head)))
            }
            // A provider loss at this service: the account starts afresh (Dispatch wire 3.3,
            // 7.4.2).
            Ok(Delivery::New(Some(GenerationChange::ProviderLoss))) => self
                .recover_in_place(txn, held, &doc, time_ms)
                .await?
                .into_recovery_answer(&doc),
            // A key change to the key the service changed to: the sequence and chain continue
            // under the next generation (Dispatch spec 12.5; Dispatch wire 3.3).
            Ok(Delivery::New(Some(GenerationChange::KeyRotation))) => self
                .change_key(txn, held, &doc, time_ms)
                .await?
                .into_recovery_answer(&doc),
            // The move to a staged account isn't served.
            Ok(Delivery::New(Some(GenerationChange::Staged))) => Err(ApiError::unavailable(
                "7.4.2: a generation change isn't served yet",
            )),
            // A first document that starts a recovery: the account takes its generation, and
            // its chain starts with the `recovery` transition (Dispatch wire 3.3, 7.4.2).
            Ok(Delivery::New(None)) if held.is_none() && doc.body().recovery_from.is_some() => {
                // It names this service: its origin and the account's key (wire 7.4.2).
                if doc.inbox().url != self.origin || doc.inbox().service_key != service_key {
                    return Err(ApiError::bad_request(
                        "7.4.2: a recovery's first document names this service",
                    ));
                }
                let recovery_from = doc.body().recovery_from.unwrap_or_default();
                let stages = stages_admission(txn, &doc).await?;
                txn.start_recovery(doc.generation(), recovery_from, time_ms, stages)
                    .await
                    .map_err(|e| store_error(&e))?;
                self.chain_recovery(txn, signer, recovery_from, time_ms)
                    .await?;
                let mut answer = self
                    .chain_delivery(txn, signer, Delivered::new(None, &doc), time_ms)
                    .await?
                    .into_answer()?;
                answer.starts_generation = true;
                Ok(answer)
            }
            // A first document naming this service names the key the account is answered with,
            // the one in its mark, which the signer pinned from its enrollment answer: one
            // naming another would be taken under one key and served under the other (Dispatch
            // wire 3.3, 7.4.1). One naming another origin stays staged.
            Ok(Delivery::New(None))
                if held.is_none()
                    && doc.inbox().url == self.origin
                    && doc.inbox().service_key != service_key =>
            {
                Err(ApiError::bad_request(
                    "3.3: a first document naming this service names the account's key",
                ))
            }
            // A first document at another generation than the account's, an account enrolled
            // with a document: not taken without a recovery.
            Ok(Delivery::New(None))
                if held.is_none() && doc.generation() != txn.head().generation =>
            {
                Err(ApiError::unavailable(
                    "7.4.2: a generation change isn't served yet",
                ))
            }
            Ok(Delivery::New(None)) => {
                // A further version adds a document to the chain, so it counts against the
                // signer's control rate. One that starts a generation doesn't: it comes once
                // for each, and a recovery is never held up (Dispatch wire 7.4.2, 9.4).
                if held.is_some()
                    && let Err(retry_after) = self.control_rate.take(
                        (txn.head().id.clone(), None),
                        self.limits.control_per_min,
                        time_ms,
                    )
                {
                    return Err(ApiError::rate_limited(
                        "7.4.2: the signer's control rate",
                        retry_after,
                    ));
                }
                let mut answer = self
                    .chain_delivery(txn, signer, Delivered::new(held, &doc), time_ms)
                    .await?
                    .into_answer()?;
                // An account's first document starts its first generation (Dispatch wire 7.3,
                // Table 3).
                answer.starts_generation = held.is_none();
                Ok(answer)
            }
        }
    }

    /// The start a failing or bounded account takes (Dispatch wire 3.3, 7.3 Table 2): `doc`,
    /// at a generation above both the held document's and the mark's with `recovery_from`
    /// its generation less one, which the verdict checked, naming this origin and the key the
    /// service's enrollments answer, at a higher version than the one held. The account starts afresh,
    /// without the compare-and-swap of `prev`: its chain begins with the `recovery`
    /// transition, and `doc` is taken as its first document.
    /// Answered as the account stands after the commit, with the key `doc` names.
    async fn start_afresh(
        &self,
        txn: &mut AccountTxn,
        held: Option<&IdentityDoc>,
        judged: &Judged,
        doc: &IdentityDoc,
        time_ms: u64,
    ) -> Result<AppliedIdentity, ApiError> {
        let refused = || match judged.judgement.decision.verdict {
            verdict::Verdict::Failing { notice, .. } | verdict::Verdict::Bounded { notice, .. } => {
                self.notice(&txn.head().id, notice)
            }
            _ => ApiError::unavailable("7.6: a temporary failure"),
        };
        let floor = judged
            .judgement
            .decision
            .recovery_floor
            .max(held.map_or(0, IdentityDoc::generation));
        if !verdict::recovery_starts_above(floor, doc.generation(), doc.body().recovery_from) {
            return Err(refused());
        }
        // Exempt from the compare-and-swap of `prev` only: it still needs a higher version
        // than the one held, else `409 stale_identity` with that copy (Dispatch wire 3.3).
        if let Some(held) = held
            && doc.version() <= held.version()
        {
            return Err(ApiError::new(
                ErrorCode::StaleIdentity,
                "3.3: not a higher version than the one held",
            )
            .with_current(stale_identity_current(Some(held))));
        }
        if doc.inbox().url != self.origin {
            return Err(ApiError::bad_request(
                "7.4.2: a recovery's document names this service",
            ));
        }
        // The key it names is the one enrollments answer, the current key: an outgoing key,
        // which the store still holds for the accounts that haven't followed, starts nothing
        // (Dispatch wire 3.3, 7.3 Table 2).
        let new_signer = self.keys.current();
        if doc.inbox().service_key != new_signer.public_key_bytes() {
            return Err(ApiError::bad_request(
                "7.4.2: a recovery's document names the key this service's enrollments answer",
            ));
        }
        let app_limit = txn
            .announced_limits()
            .await
            .map_err(|e| store_error(&e))?
            .app_limit;
        if u64::try_from(doc.body().apps.len()).unwrap_or(u64::MAX) > app_limit {
            return Err(ApiError::bad_request("3.3: more apps than the app limit"));
        }
        // The version held may be one the account keeps of the lifetime it replaced (Dispatch
        // account binding 3.1).
        let kept = refused_app_ids(txn, held, doc).await?;
        let listed = |app: &[u8; 16]| held.is_some_and(|held| held.listed_cert(app).is_some());
        if doc.body().apps.iter().any(|app| {
            (kept.contains(&app.app_id) && !listed(&app.app_id))
                || held.is_some_and(|held| held.lists_removed(&app.app_id))
        }) {
            return Err(ApiError::bad_request(
                "3.3: apps lists an App ID the service revoked or saw depart",
            ));
        }
        self.start_recovered_generation(txn, held, doc, &new_signer, time_ms)
            .await
    }

    /// A service key change in place (Dispatch spec 12.5; Dispatch wire 3.3, 7.4.2): `doc`, at
    /// the next generation exactly, without a recovery of the one that ends, names this
    /// origin and the key the service's enrollments answer, its current key, as the
    /// delivery's rules checked at a serving account. Nothing is exported and nothing
    /// starts afresh: the account keeps its creation, state, sequence and chain, its cursors
    /// and the App IDs it keeps for good, which those the enrollments since the generation
    /// began named join, also one `doc` still lists; one that `doc` lists and `held` doesn't
    /// refuses it (Dispatch wire 3.3, 3.7). The sequence continues under the new generation,
    /// whose items, proofs and heads are the new key's: the delivery's own, and the checkpoint
    /// every page carries, signed again with the new key at the generation of its own stub, so
    /// an app continuing from it verifies the kept stubs after it (Dispatch wire 7.4.4, 10.5).
    /// The proofs kept from before stay, signed with the outgoing key, which the version names
    /// for their generations.
    async fn change_key(
        &self,
        txn: &mut AccountTxn,
        held: Option<&IdentityDoc>,
        doc: &IdentityDoc,
        time_ms: u64,
    ) -> Result<AppliedIdentity, ApiError> {
        let temporary = || ApiError::unavailable("7.6: a temporary failure");
        let current = self.keys.current();
        if held.is_none()
            || doc.body().recovery_from == Some(txn.head().generation)
            || doc.inbox().service_key != current.public_key_bytes()
        {
            return Err(temporary());
        }
        let held_revoked = txn.held_revoked_apps().await.map_err(|e| store_error(&e))?;
        if crate::store::newly_listed(held, doc)
            .iter()
            .any(|app| held_revoked.contains(app))
        {
            return Err(ApiError::bad_request(
                "3.3: apps lists an App ID the service revoked or saw depart",
            ));
        }
        txn.continue_sequence(doc.generation())
            .await
            .map_err(|e| store_error(&e))?;
        let retained = txn.chain_retention().await.map_err(|e| store_error(&e))?;
        if let Some(kept) = retained.checkpoint {
            let at = pubky_dispatch_core::chain::ChainTip {
                generation: kept.generation,
                seq: kept.seq,
                chain_hash: kept.chain_hash,
            };
            let signed = self.checkpoint(txn, &current, &at).ok_or_else(temporary)?;
            txn.keep_checkpoint(&signed)
                .await
                .map_err(|e| store_error(&e))?;
        }
        let delivered = Delivered {
            joining: &held_revoked,
            ..Delivered::new(held, doc)
        };
        self.chain_delivery(txn, &current, delivered, time_ms).await
    }

    /// A provider loss at this service (Dispatch wire 3.3, 3.7, 7.4.2): `doc`, at the next
    /// generation, names the service's current key and `recovery_from` the generation that
    /// ends. The account starts afresh ([`AccountTxn::start_afresh`]), the App IDs held for
    /// the next generation joining its tombstones, its chain begins with the `recovery`
    /// transition, and `doc` is taken as its first document. The answer is the key's `doc`
    /// names.
    async fn recover_in_place(
        &self,
        txn: &mut AccountTxn,
        held: Option<&IdentityDoc>,
        doc: &IdentityDoc,
        time_ms: u64,
    ) -> Result<AppliedIdentity, ApiError> {
        let temporary = || ApiError::unavailable("7.6: a temporary failure");
        let generation = txn.head().generation;
        // The generation after the one it ends, the account's (wire 3.3): checked by the
        // delivery's rules, and again here, where the account's generation changes.
        if doc.body().recovery_from != Some(generation)
            || generation.checked_add(1) != Some(doc.generation())
        {
            return Err(temporary());
        }
        let new_signer = self
            .keys
            .signer_for(&doc.inbox().service_key)
            .ok_or_else(temporary)?;
        self.start_recovered_generation(txn, held, doc, &new_signer, time_ms)
            .await
    }

    /// Clear the ending generation and chain the recovery and its first document
    /// together (Dispatch wire 3.3, 7.4.2, 7.4.10).
    async fn start_recovered_generation(
        &self,
        txn: &mut AccountTxn,
        held: Option<&IdentityDoc>,
        doc: &IdentityDoc,
        signer: &ServiceSigner,
        time_ms: u64,
    ) -> Result<AppliedIdentity, ApiError> {
        let temporary = || ApiError::unavailable("7.6: a temporary failure");
        let recovery_from = doc.body().recovery_from.ok_or_else(temporary)?;
        // Read reachability before the reset deletes the app records and receive keys.
        let had_reachable = super::batch::had_reachable_apps(txn, held)
            .await
            .map_err(|e| store_error(&e))?;
        let (directory, old_version) = txn
            .directory_versions()
            .await
            .map_err(|e| store_error(&e))?;
        let version =
            recovery_apps_version(directory, old_version, had_reachable).ok_or_else(temporary)?;
        if version != old_version {
            txn.set_directory_versions(directory, version)
                .await
                .map_err(|e| store_error(&e))?;
        }
        let stages = stages_admission(txn, doc).await?;
        txn.start_afresh(doc.generation(), recovery_from, time_ms, stages)
            .await
            .map_err(|e| store_error(&e))?;
        self.chain_recovery(txn, signer, recovery_from, time_ms)
            .await?;
        self.chain_delivery(txn, signer, Delivered::new(None, doc), time_ms)
            .await
    }

    /// The `recovery` transition, the first chain item of the generation a provider loss
    /// starts (Dispatch wire 6.5, 7.4.2), signed with that generation's key, `signer`.
    async fn chain_recovery(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        recovery_from: u64,
        time_ms: u64,
    ) -> Result<(), ApiError> {
        let transition = ServiceTransition::Recovery {
            recovery_from,
            at: time_ms,
        };
        self.append_service_transition(txn, signer, &transition, None, time_ms)
            .await?;
        Ok(())
    }

    /// Chain a new `identity.json` version and return its proof and the new head.
    async fn chain_delivery(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        delivered: Delivered<'_>,
        time_ms: u64,
    ) -> Result<AppliedIdentity, ApiError> {
        let Delivered {
            previous,
            doc,
            joining,
        } = delivered;
        let failure = |_| ApiError::unavailable("7.6: a temporary failure");
        let seq = txn.next_seq().map_err(|e| store_error(&e))?;
        let item_bytes = doc.signed().doc_bytes().map_err(failure)?;
        let hash = item_hash(ItemType::Identity, &item_bytes);
        let (stub, _tip) = txn
            .head()
            .chain_tip()
            .append(seq, time_ms, ItemType::Identity, hash, None)
            .map_err(failure)?;
        txn.append_chain_item(&NewChainItem {
            seq,
            item_type: ItemType::Identity,
            item_bytes: &item_bytes,
            stub: &stub,
            server_time_ms: time_ms,
            only_for: None,
            proof: None,
        })
        .await
        .map_err(|e| store_error(&e))?;
        let state = ProofState::Identity {
            version: doc.version(),
            generation: doc.generation(),
            data_epoch: doc.data_epoch(),
        };
        let proof = self
            .sign_proof(txn, signer, ProofBody::new(stub, "identity".into(), &state))?
            .into_signed();
        // An app it no longer makes current stops holding entries at once (Dispatch wire
        // 7.4.2, 9.1). Read the old app set before retaining the new document's exclusions.
        let release = self.release();
        // The App IDs `joining`, those the enrollments held for the generation a key change
        // in place begins, are kept for good from the delivery: the old app set is read
        // before they join, so `apps_version` and the shares move for an app they make
        // unreachable (Dispatch wire 3.7, 7.4.10); they join before the document's own
        // exclusions, so each keeps the enrollment as its reason, and their invite codes
        // go as a removal's do; and the purge below sees them.
        let current =
            super::batch::settle_change(txn, previous, Some(doc), joining, time_ms, release)
                .await
                .map_err(|e| store_error(&e))?;
        if !joining.is_empty() {
            txn.join_held_revoked_apps(time_ms)
                .await
                .map_err(|e| store_error(&e))?;
        }
        txn.set_identity(&HeldIdentity {
            doc: doc.signed().clone(),
            proof: Some(proof.clone()),
        })
        .await
        .map_err(|e| store_error(&e))?;
        // After its chain item: an app it no longer makes current departs at it, its unread
        // entries no current app can open becoming unreadable items, and the shares change
        // (Dispatch wire 7.4.4).
        release
            .departed(txn, &current)
            .await
            .map_err(|e| store_error(&e))?;
        // Where the keys_through of each app it lists for the first time starts (Dispatch
        // wire 7.4.12).
        let listed = crate::store::newly_listed(previous, doc);
        txn.note_listings(&listed, doc.data_epoch())
            .await
            .map_err(|e| store_error(&e))?;
        // The departures whose rotation this version makes.
        let removed: Vec<[u8; 16]> = doc.body().removed.iter().map(|app| app.app_id).collect();
        txn.note_rotations(&removed, doc.data_epoch())
            .await
            .map_err(|e| store_error(&e))?;
        // Then the removed apps it leaves in neither list, rotated and owning no open or
        // `unknown` attempt, are purged down to their App IDs (Dispatch wire 9.1).
        super::purge::purge_removed_apps(txn, Some(doc), None)
            .await
            .map_err(|e| store_error(&e))?;
        let head = self
            .head(txn, signer)
            .await
            .ok_or_else(|| ApiError::unavailable("7.6: a temporary failure"))?;
        Ok(AppliedIdentity { proof, head })
    }

    /// The public read of the newest `identity.json` (Dispatch wire 7.4.15): its limits are
    /// checked before the account's lock.
    pub(super) fn public_identity(
        &self,
        held: Option<&IdentityDoc>,
        serving: bool,
    ) -> Result<Answer, ApiError> {
        let Some(doc) = held else {
            return Err(ApiError::not_found("7.4.15: no identity.json held"));
        };
        super::rules::staged_gate(&crate::http::route::Call::GetIdentity, !serving)?;
        let mut body = b"{\"identity\":".to_vec();
        body.extend_from_slice(
            &serde_json::to_vec(doc.signed())
                .map_err(|_| ApiError::unavailable("7.6: a temporary failure"))?,
        );
        body.push(b'}');
        let mut answer = Answer::ok(body);
        answer.cacheable = true;
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity_stale_current_without_a_copy_is_null() {
        assert_eq!(stale_identity_current(None), Value::Null);
    }

    #[test]
    fn test_identity_write_answer_shape() {
        let body = write_answer(&[], b"{\"seq\":0}").expect("body");
        assert_eq!(body, b"{\"proofs\":[],\"head\":{\"seq\":0}}");
    }
}
