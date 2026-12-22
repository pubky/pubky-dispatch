//! `GET /v1/{id}/directory` (Dispatch wire 7.4.10): the account's newest `identity.json` and
//! its current apps, each with its app record and receive key record, for own apps and for
//! apps of other identities that admission lets in (Dispatch spec 7).

use pubky_dispatch_core::records::{AppCert, IdentityDoc};
use serde_json::{Value, json};

use super::{
    Answer, Service,
    admission::{Admitted, NOT_ADMITTED, admit},
    store_error,
};
use crate::{
    http::error::{ApiError, ErrorCode},
    keys::ServiceSigner,
    store::AccountTxn,
};

/// Who reads the directory.
pub(super) enum Reader<'a> {
    /// An own app that verified.
    OwnApp,
    /// An app of another identity, verified with the certificate it sent.
    OtherApp(&'a AppCert),
}

fn temporary() -> ApiError {
    ApiError::unavailable("7.6: a temporary failure")
}

impl Service {
    /// `GET /v1/{id}/directory` (Dispatch wire 7.4.10) under the lock, for `reader`, with the
    /// account's newest `identity.json` `held`.
    ///
    /// An app of another identity is admitted as at the inbox: a kept peer or one with a
    /// reply grant that isn't denied, or a live invite code, which isn't used. A code-admitted
    /// read counts against the code's rate, shared with `PUT /peers`. No stranger reads
    /// the directory, connect requests or not. An app that the held copy of its identity
    /// lists in `removed` counts only a code (7.2); that is read from its own column, so a
    /// refusal costs the same whether a copy is held or not.
    pub(super) async fn directory(
        &self,
        txn: &mut AccountTxn,
        signer: &ServiceSigner,
        held: Option<&IdentityDoc>,
        reader: Reader<'_>,
        invite_code: Option<&str>,
        time_ms: u64,
    ) -> Result<Answer, ApiError> {
        let account = txn.head().clone();
        let mut known = None;
        if let Reader::OtherApp(cert) = reader {
            let sender = cert.identity();
            let removed = txn
                .peer_lists_removed(&sender, &cert.app_id())
                .await
                .map_err(|e| store_error(&e))?;
            let standing = self.standing(txn, &sender).await?;
            let invite = if standing.denied || standing.listed(removed) {
                None
            } else {
                self.live_invite(txn, invite_code, time_ms).await?
            };
            // While admission is staged after a provider loss, a reader it can't otherwise
            // admit, a denied one included, gets `503 staged` and retries, as at the inbox and
            // `PUT /peers` (Dispatch spec 12.6 step 2; wire 7.4.10).
            let staged = txn.admission_staged().await.map_err(|e| store_error(&e))?;
            let refused = || {
                if staged {
                    super::recovery::staged_admission()
                } else {
                    ApiError::new(ErrorCode::NotAdmitted, NOT_ADMITTED)
                }
            };
            match admit(standing, removed, invite, false).ok_or_else(refused)? {
                Admitted::Listed => {}
                Admitted::InviteCode(hash) => {
                    self.invite_rate
                        .take(
                            (account.id.clone(), hash),
                            self.limits.invite_reads_per_min,
                            time_ms,
                        )
                        .map_err(|retry_after| {
                            ApiError::rate_limited("9.4: reads with this invite code", retry_after)
                        })?;
                }
                Admitted::ConnectRequests => {
                    return Err(ApiError::new(ErrorCode::NotAdmitted, NOT_ADMITTED));
                }
            }
            // A removed app gets `null`, as a stranger would (Dispatch wire 7.1).
            if !removed {
                known = Some(
                    txn.peer_copy(&sender)
                        .await
                        .map_err(|e| store_error(&e))?
                        .map(|copy| copy.version),
                );
            } else {
                known = Some(None);
            }
        }
        let Some(doc) = held else {
            return Err(ApiError::not_found(
                "7.4.10: the account holds no identity.json yet",
            ));
        };

        // The account's apps, from the loader every judgment of currency uses.
        let (state, apps) = super::batch::load_apps_and_rows(txn, Some(doc), time_ms)
            .await
            .map_err(|e| store_error(&e))?;
        // The current apps, in the order the newest identity.json lists them: each once,
        // since a document naming an App ID twice doesn't verify (Dispatch wire 3.3).
        let mut listed: Vec<Value> = Vec::new();
        for entry in &doc.body().apps {
            let Some(app) = apps.iter().find(|app| app.app_id == entry.app_id) else {
                continue;
            };
            let Some(record) = &app.record else {
                continue;
            };
            // Current, not served (Dispatch wire 7.4.10 "the current apps", spec 3.4): an app
            // whose certificate has lapsed stays listed. A sender checks the certificate's
            // expiry itself (wire 3.8 check 3 at its clock), and the inbox takes an envelope
            // wrapped to it and holds the entry for it (7.4.3 check 5 takes current apps
            // too). So the directory changes only with its versions, never as a clock passes
            // an expiry.
            if !state.is_current(&app.app_id) {
                continue;
            }
            listed.push(json!({
                "app_id": pubky_dispatch_core::enc::zbase32_encode(&app.app_id),
                "record": record,
                "receive_key": app.receive_key,
            }));
        }
        let (directory_version, apps_version) = txn
            .directory_versions()
            .await
            .map_err(|e| store_error(&e))?;
        // Members sorted, the order of `http.json`'s directory, which serde_json's map keeps.
        let mut body = json!({
            "identity": doc.signed(),
            "apps": listed,
            "directory_version": directory_version,
            "apps_version": apps_version,
        });
        match known {
            Some(known) => {
                body["known_version"] = json!(known);
                let bytes = serde_json::to_vec(&body).map_err(|_| temporary())?;
                Ok(Answer::ok(bytes))
            }
            None => {
                let bytes = serde_json::to_vec(&body).map_err(|_| temporary())?;
                let head = self.head(txn, signer).await.ok_or_else(temporary)?;
                Ok(Answer::ok(bytes).with_head(Some(head)))
            }
        }
    }
}
