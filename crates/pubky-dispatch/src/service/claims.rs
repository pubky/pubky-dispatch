//! Claim reads (Dispatch wire 7.4.8), app revocation and voluntary departure (7.4.12).

use pubky_dispatch_core::{
    chain::{ProofBody, ProofState, ServiceTransition},
    enc::{unb64_array, zbase32_decode},
    records::{AppCert, IdentityDoc},
    scopes::Permission,
};
use serde_json::json;

use super::{AccountOutcome, Answer, PageRead, Service, batch, store_error};
use crate::{
    http::error::{ApiError, ErrorCode},
    keys::ServiceSigner,
    store::{AccountTxn, KeptReason},
};

/// A `GET /claims` read taken under the lock, whose entries are read after it.
#[derive(Debug)]
pub(super) struct ClaimRead {
    account: String,
    /// The account's generation when its view and head were committed.
    generation: u64,
    /// The account's creation time when its view and head were committed.
    created_at_ms: u64,
    claim_key: [u8; 32],
    view: serde_json::Value,
    /// The claim's step, 0 for a tombstone: its entries are before it.
    steps: u64,
    /// How many entries it holds: one at each step, except on a claim rebuilt from uploads,
    /// whose upload changes are no entries (Dispatch wire 7.4.8).
    entries: u64,
    /// The `seq` of its last entry, which only this claim holds within its generation: entries
    /// read after the lock are this claim's, not those of one made again at its key since.
    last_seq: Option<u64>,
}

fn temporary() -> ApiError {
    ApiError::unavailable("7.6: a temporary failure")
}

impl Service {
    /// `GET /v1/{id}/claims/{claim_key}`, from an own app holding `claims.read` (Dispatch wire
    /// 7.4.8): the claim view at the service time, under the lock. Its entries, none for a
    /// tombstone, are read once the lock is gone ([`ClaimRead`]), at the account generation and
    /// creation time captured under the lock.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn get_claim(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        held: Option<&IdentityDoc>,
        writer: Option<&AppCert>,
        claim_key: &str,
        due: Option<u64>,
        time_ms: u64,
    ) -> Result<AccountOutcome, ApiError> {
        if !writer.is_some_and(|cert| cert.has_permission(Permission::ClaimsRead)) {
            return Err(ApiError::new(
                ErrorCode::PermissionMissing,
                "7.4.8: reading claims needs claims.read",
            ));
        }
        let claim_key = unb64_array::<32>(claim_key)
            .map_err(|_| ApiError::bad_request("7.4.8: a claim key is b64(32)"))?;
        let not_found = || ApiError::not_found("7.4.8: no such claim");
        let Some((_, claim)) = txn
            .claims(&[claim_key])
            .await
            .map_err(|e| store_error(&e))?
            .into_iter()
            .next()
        else {
            return Err(not_found());
        };
        // A claim that is due is gone, whatever step 4's batch reached (Dispatch wire 7.3).
        if due.is_some_and(|base| claim.deletable(Some(base), self.limits.max_claim_age_ms)) {
            txn.delete_claim(&claim_key)
                .await
                .map_err(|e| store_error(&e))?;
            return Err(not_found());
        }
        let apps = batch::load_apps(txn, held, time_ms)
            .await
            .map_err(|e| store_error(&e))?;
        let current = |app: &[u8; 16]| apps.is_served(app);
        let view = claim.view(&claim_key, time_ms, &current).to_value();
        let steps = if claim.tombstone { 0 } else { claim.step };
        let (entries, last_seq) = txn
            .claim_entry_tally(&claim_key, steps)
            .await
            .map_err(|e| store_error(&e))?;
        if entries != steps && !claim.rebuilt {
            return Err(temporary());
        }
        let head = self.head(txn, signer).await.ok_or_else(temporary)?;
        Ok(AccountOutcome::page(
            PageRead::Claim(ClaimRead {
                account: txn.head().id.clone(),
                generation: txn.head().generation,
                created_at_ms: txn.head().created_at_ms,
                claim_key,
                view,
                steps,
                entries,
                last_seq,
            }),
            head,
        ))
    }

    /// The body of a `GET /claims` answer, once the account's lock is gone: the view, and
    /// the entries of the claim at the read.
    ///
    /// # Errors
    ///
    /// `503 unavailable` if they can't be read, the account's lifetime changed, or the claim
    /// lost entries since, as a deletion would.
    pub(super) async fn claim_body(&self, read: &ClaimRead) -> Result<Vec<u8>, ApiError> {
        let entries = self
            .store
            .claim_entries_before_at_generation(
                &read.account,
                &read.claim_key,
                read.steps,
                read.generation,
                read.created_at_ms,
            )
            .await
            .map_err(|e| store_error(&e))?
            .ok_or_else(temporary)?;
        // The claim lost entries since, or another claim took its key: a temporary failure,
        // never a view with entries of another claim.
        if u64::try_from(entries.len()).ok() != Some(read.entries)
            || entries.last().map(|e| e.seq) != read.last_seq
        {
            return Err(temporary());
        }
        let entries: Vec<_> = entries
            .into_iter()
            .map(|e| json!({ "step": e.step, "seq": e.seq, "op": e.op, "proof": e.proof }))
            .collect();
        serde_json::to_vec(&json!({ "claim": read.view, "entries": entries }))
            .map_err(|_| temporary())
    }

    /// `POST /v1/{id}/apps/{app_id}/revoke`, from the signer (Dispatch wire 7.4.12, Dispatch spec
    /// 12.2 step 1): the app is kept as revoked for good, its invite codes are withdrawn and
    /// it leaves the directory, and a `revoke` transition is chained. An app revoked already
    /// gets `{ "proofs": [], "head" }`.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn revoke(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        held: Option<&IdentityDoc>,
        app_id: &str,
        body: &[u8],
        trusted: bool,
        time_ms: u64,
    ) -> Result<Answer, ApiError> {
        if !body.is_empty() {
            return Err(ApiError::bad_request(
                "7.4.12: a revocation has an empty body",
            ));
        }
        let unknown =
            || ApiError::not_found("7.4.12: an app the service and identity.json don't know");
        let app = zbase32_decode::<16>(app_id).map_err(|_| unknown())?;
        let kept = txn.kept_app_ids().await.map_err(|e| store_error(&e))?;
        let stored = txn.apps().await.map_err(|e| store_error(&e))?;
        let stored_app = stored.iter().find(|a| a.app_id == app);
        let listed =
            held.is_some_and(|doc| doc.listed_cert(&app).is_some() || doc.lists_removed(&app));
        if kept.contains(&app) {
            // Revoked already, departed, or named by an enrollment: never current again.
            let head = self.head(txn, signer).await.ok_or_else(temporary)?;
            let body = super::identity::write_answer(&[], &head.to_json())?;
            return Ok(Answer::ok(body).with_head(Some(head)));
        }
        if stored_app.is_none() && !listed {
            return Err(unknown());
        }
        let transition = ServiceTransition::Revoke {
            app_id: app,
            at: time_ms,
        };
        self.remove_app(txn, signer, held, transition, trusted, time_ms)
            .await
    }

    /// `POST /v1/{id}/apps/{app_id}/leave` from `caller`, the own app that verified, whose
    /// App ID must be the path's (Dispatch wire 7.4.12, Dispatch spec 12.3): treated exactly as a
    /// revocation, recorded as a departure flagged for its rotation, and answered with the
    /// `leave` transition's proof. A departed app is never current again, so a repeat is
    /// refused when it authenticates (7.2).
    ///
    /// # Errors
    ///
    /// `403 permission_missing` for another app's path; `400` for a body; `503` for a store
    /// failure.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn leave(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        held: Option<&IdentityDoc>,
        caller: &AppCert,
        app_id: &str,
        body: &[u8],
        trusted: bool,
        time_ms: u64,
    ) -> Result<Answer, ApiError> {
        let app = caller.app_id();
        if zbase32_decode::<16>(app_id).ok() != Some(app) {
            return Err(ApiError::new(
                ErrorCode::PermissionMissing,
                "7.4.12: only the app itself leaves",
            ));
        }
        if !body.is_empty() {
            return Err(ApiError::bad_request("7.4.12: a leave has an empty body"));
        }
        let transition = ServiceTransition::Leave {
            app_id: app,
            at: time_ms,
        };
        self.remove_app(txn, signer, held, transition, trusted, time_ms)
            .await
    }

    /// Remove the app `transition` names, a revocation or a leave, at `time_ms` (Dispatch spec
    /// 12.2, 12.3; Dispatch wire 7.4.12): settle what the removal changes, keep the App ID for
    /// good, chain the transition and answer with its proof.
    async fn remove_app(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        held: Option<&IdentityDoc>,
        transition: ServiceTransition,
        trusted: bool,
        time_ms: u64,
    ) -> Result<Answer, ApiError> {
        let (ServiceTransition::Revoke { app_id: app, .. }
        | ServiceTransition::Leave { app_id: app, .. }) = transition
        else {
            return Err(temporary());
        };
        // The data epoch its rotation goes above (Dispatch wire 7.4.12 awaiting_rotation).
        let data_epoch = held.map_or(1, IdentityDoc::data_epoch);
        // It leaves the directory, a reachable app no longer counts among the reachable
        // ones (Dispatch wire 7.4.10), and entries no longer wait for it (9.1): settled from
        // the state before the removal, then the removal written.
        let release = self.release(trusted);
        let current = batch::settle_change(txn, held, None, Some(app), time_ms, release)
            .await
            .map_err(|e| store_error(&e))?;
        let reason = if matches!(transition, ServiceTransition::Leave { .. }) {
            KeptReason::Departed
        } else {
            KeptReason::Revoked
        };
        let kept = txn.keep_removed(&app, reason, time_ms, data_epoch).await;
        kept.map_err(|e| store_error(&e))?;
        let stub = self
            .append_service_transition(txn, signer, &transition, None, time_ms)
            .await?;
        // After its chain item: the entries it leaves no current app to read become
        // unreadable items, and the current apps' shares change (Dispatch wire 7.4.4).
        release
            .departed(txn, &current)
            .await
            .map_err(|e| store_error(&e))?;
        // A revoked app the newest document lists in neither `apps` nor `removed`, owning no
        // open or `unknown` attempt, is purged at once (Dispatch wire 9.1); a listed one waits
        // for the delivery that leaves it out.
        super::purge::purge_removed_apps(txn, held, Some(&[app]))
            .await
            .map_err(|e| store_error(&e))?;
        let object = transition.proof_object().ok_or_else(temporary)?;
        let proof = self.sign_proof(
            txn,
            signer,
            ProofBody::new(stub, object, &ProofState::Service(transition.to_value())),
        )?;
        let head = self.head(txn, signer).await.ok_or_else(temporary)?;
        let body = super::identity::write_answer(&[proof.signed()], &head.to_json())?;
        Ok(Answer::ok(body).with_head(Some(head)))
    }
}
