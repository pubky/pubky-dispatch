//! `POST /v1/enroll` (Dispatch wire 3.7, 7.4.1).

use pubky_dispatch_core::{
    Error as CoreError,
    enc::pubky_key,
    http::{self as wire_http, RequestTarget, Uncompared, header},
    records::{
        AccountActivation, AccountAssociation, Enrollment, EnrollmentAnswer, EnrollmentIntent,
        IdentityDoc, Limits as AnnouncedLimits, ObservationValidity,
    },
    sig::SignedDoc,
};

use super::{
    Answer, Service,
    account::{binding_changed, creation_conflict},
    rules::{Caller, decode_claim},
    signed::{AnswerTime, Asked, sign_answer},
    store_error,
    verdict::{self, RequestClass, Route, Verdict},
};
use crate::{
    http::{
        DispatchRequest, DispatchResponse,
        error::{ApiError, ErrorCode},
        source::NetworkSource,
    },
    limits::{Limits, fixed},
    marks::{AccountMark, MarkWrite},
    store::NewAccount,
};

/// The limits an enrollment answer announces (Dispatch wire 3.7).
pub(crate) fn announced_limits(limits: &Limits) -> AnnouncedLimits {
    AnnouncedLimits {
        app_limit: u64::from(limits.app_limit),
        max_envelope: fixed::MAX_ENVELOPE,
        max_sealed_value: fixed::MAX_SEALED_VALUE,
        quota_bytes: limits.quota_bytes,
        max_batch: fixed::MAX_BATCH,
        record_quota_bytes: limits.record_quota_bytes,
        max_import_bytes: limits.max_import_bytes,
    }
}

/// Read and check the enrollment a request carries: `{ "enrollment": signed<Enrollment> }`,
/// for `identity` at `origin` (Dispatch wire 3.7, 7.4.1).
pub fn read_enrollment(
    body: &[u8],
    identity: &[u8; 32],
    origin: &str,
) -> Result<Enrollment, ApiError> {
    let value: serde_json::Value = pubky_dispatch_core::json::parse_json(body)
        .map_err(|_| ApiError::bad_request("7.4.1: the body isn't strict JSON"))?;
    let signed: SignedDoc = value
        .get("enrollment")
        .cloned()
        .and_then(|enrollment| serde_json::from_value(enrollment).ok())
        .ok_or_else(|| ApiError::bad_request("7.4.1: the body carries no enrollment"))?;
    Enrollment::verify(&signed, identity, origin).map_err(|error| match error {
        CoreError::Signature(_) => ApiError::new(
            ErrorCode::BadSignature,
            "3.7: the identity didn't sign the enrollment",
        ),
        _ => ApiError::bad_request("3.7: the enrollment breaks a rule"),
    })
}

/// Whether `enrollment` creates an account where the service holds neither an account nor a
/// mark of the identity: the creations the limit on new accounts counts (Dispatch wire 9.4).
/// One that takes over a mark, a lost account's or an older one's, isn't.
fn creates_new(enrollment: &Enrollment, judged: &super::marking::Judged) -> bool {
    matches!(enrollment.body().intent, EnrollmentIntent::Create { .. })
        && judged.account.is_none()
        && matches!(judged.mark, verdict::MarkInput::Missing)
}

/// The refusal of a new account past its network source's limit (Dispatch wire 9.4).
fn too_many_new_accounts(retry_after: u64) -> ApiError {
    ApiError::rate_limited(
        "9.4: too many new accounts from this network source",
        retry_after,
    )
}

/// What an enrollment's answer names, and the service time it is answered at.
struct Enrolled {
    time_ms: u64,
    limits: AnnouncedLimits,
    /// The account's creation time (Dispatch wire 3.7).
    created: u64,
    /// The key the account is answered with, where it was judged healthy: its mark then
    /// moves to the account's committed position before the answer goes out, whether this
    /// enrollment or an earlier one with the same receipt moved its count (Dispatch wire 7.3,
    /// "Moving it"). Never the enrollment's own signing key: the mark keeps its key until a
    /// generation start names another (Table 3).
    mark_key: Option<[u8; 32]>,
    /// The prior mark whose facts may be carried by a healthy commit.
    prior: Option<Box<AccountMark>>,
    /// The mark, as read under the lock, that takes the key the answer names, the current
    /// one, as the last step before the commit: at a staged account at its (0, 0) mark that
    /// no document naming this service serves, or one that requires recovery activation;
    /// only a mark of the account's own creation (Dispatch wire 3.7, 7.3 Table 3; account
    /// binding 3.2).
    takes_key: Option<AccountMark>,
}

impl Service {
    /// `POST /v1/enroll`, from the signer (Dispatch wire 3.7, 7.4.1): the answer, and every
    /// error, signed with the service's current key, the one the answer names, without a
    /// head.
    pub(super) async fn enroll(
        &self,
        request: &DispatchRequest,
        base_ms: u64,
        signature: Asked<'_>,
    ) -> DispatchResponse {
        let current = self.keys.current();
        // No answer to an enrollment shows an account's state: each counts in no comparison
        // of service times, and one given before the identity is looked up carries the time
        // base (Dispatch wire 7.1 Timestamp).
        let at_base = AnswerTime::TimeBase(base_ms, Uncompared::Enrollment);
        let refuse = |error: &ApiError| Self::signed_error(&current, signature, at_base, error);
        let (enrollment, identity_text) = match self.check_enrollment(request, base_ms) {
            Ok(checked) => checked,
            Err(error) => return refuse(&error),
        };
        match self
            .answer_enrollment(&enrollment, &identity_text, request.source, base_ms)
            .await
        {
            Ok(Enrolled {
                time_ms,
                limits,
                created,
                ..
            }) => {
                // The one place the answer is built (Dispatch wire 3.7).
                let answer = EnrollmentAnswer::new(
                    &enrollment,
                    super::PublicKeyBytes::public_key_bytes(&current),
                    limits,
                    created,
                );
                match answer.to_json() {
                    Ok(body) => sign_answer(
                        &current,
                        signature,
                        AnswerTime::Account(time_ms),
                        Answer::ok(body),
                    ),
                    Err(_) => refuse(&ApiError::unavailable("7.6: a temporary failure")),
                }
            }
            // At the last time the service committed for the identity, since the refusal
            // commits nothing, or the time base for an identity without an account (Dispatch
            // wire 7.1 Timestamp).
            Err((error, at)) => Self::signed_error(&current, signature, at, &error),
        }
    }

    /// The request's checks: the signer of its own identity, then the enrollment.
    fn check_enrollment(
        &self,
        request: &DispatchRequest,
        base_ms: u64,
    ) -> Result<(Enrollment, String), ApiError> {
        let headers = request.signed_headers();
        let identity_text = headers
            .text(header::IDENTITY)
            .ok_or_else(|| ApiError::bad_request("7.1: Dispatch-Identity is missing"))?
            .to_string();
        let identity = pubky_key(&identity_text)
            .map_err(|_| ApiError::bad_request("7.1: Dispatch-Identity isn't a Pubky ID"))?;
        let claimed = decode_claim(&identity, &headers, base_ms)?;
        if claimed.caller != Caller::Signer {
            return Err(ApiError::new(
                ErrorCode::PermissionMissing,
                "7.4.1: only the signer enrolls",
            ));
        }
        let target = RequestTarget {
            method: &request.method,
            path_and_query: &request.path_and_query,
            body: &request.body,
            origin: &self.origin,
        };
        wire_http::verify_request(&identity, &target, &claimed.headers, &claimed.signature)
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::BadSignature,
                    "7.1: the request signature doesn't verify",
                )
            })?;
        let enrollment = read_enrollment(&request.body, &identity, &self.origin)?;
        let created = claimed
            .headers
            .created
            .as_deref()
            .map(wire_http::parse_created)
            .transpose()
            .map_err(|_| ApiError::bad_request("account binding: invalid creation"))?;
        if created != enrollment.body().intent.created() {
            return Err(ApiError::bad_request(
                "account binding: header and enrollment intent differ",
            ));
        }
        Ok((enrollment, identity_text))
    }

    /// What the enrollment's answer names, under the verdict of the identity's account and
    /// mark (Dispatch wire 3.7, 7.3 Tables 2 and 3): a new account's, or an existing one's. A
    /// refusal comes with the time it is answered at: the last time the service committed
    /// for the identity, or the time base for an identity without an account (Dispatch wire
    /// 7.1 Timestamp).
    async fn answer_enrollment(
        &self,
        enrollment: &Enrollment,
        identity_text: &str,
        source: Option<NetworkSource>,
        base_ms: u64,
    ) -> Result<Enrolled, (ApiError, AnswerTime)> {
        let unavailable = || ApiError::unavailable("7.6: a temporary failure");
        let at_base = AnswerTime::TimeBase(base_ms, Uncompared::Enrollment);
        // Before the look-up: read after it, the limit could be full of the very account that
        // the look-up came too early to see.
        let full = source.and_then(|source| {
            self.rates
                .new_accounts
                .check(
                    &source,
                    self.limits.new_accounts_per_source_per_min,
                    base_ms,
                )
                .err()
        });
        // An account that the first row of Table 1 erases again goes first, so the enrollment
        // makes a new account and answers nothing from the old one; a leftover mark goes too.
        let (found, judged) = self
            .judge_at_step_two(identity_text)
            .await
            .map_err(|error| (error, at_base))?;
        // The last time the service committed for the identity, or the time base where it
        // holds no account (Dispatch wire 7.1 Timestamp).
        let committed = found.as_ref().map_or(at_base, |found| {
            AnswerTime::Account(found.committed_ms(self.run, judged.time_floor_ms()))
        });
        let at = |error: ApiError| (error, committed);
        let enrollment_hash = enrollment
            .signed()
            .doc_hash()
            .map_err(|_| at(unavailable()))?;
        let routed = verdict::answer(&judged.judgement, &RequestClass::Enroll, self.current_key());
        match routed.route {
            Route::CreateAccount | Route::TakeOverMark => {
                // Refused before the lock too, so a flood past the limit takes none.
                if let Some(retry_after) = full
                    && creates_new(enrollment, &judged)
                {
                    return Err(at(too_many_new_accounts(retry_after)));
                }
                if let Some(created) = self
                    .create_account(enrollment, identity_text, enrollment_hash, source)
                    .await
                    .inspect(|_| self.erasure_settlement.clear(identity_text))
                    .map_err(at)?
                {
                    return Ok(created);
                }
                // Read the committed opening receipt under the lock. Another enrollment
                // may also have created the account while this request waited.
            }
            Route::Proceed { head: false } => {}
            // While the mark store can't be read no mark is created (Dispatch wire 7.4.1).
            Route::Unavailable => {
                return Err(at(ApiError::unavailable(
                    "7.4.1: the mark store can't be read",
                )));
            }
            _ => return Err(at(unavailable())),
        }
        let mark_floor_ms = judged.time_floor_ms();
        self.enroll_at_account(
            enrollment,
            identity_text,
            enrollment_hash,
            base_ms,
            mark_floor_ms,
        )
        .await
        .map_err(|(error, under_lock)| (error, under_lock.map_or(committed, AnswerTime::Account)))
    }

    /// Create the identity's account (Dispatch wire 7.3, Table 3), all under the identity's
    /// lock, which every erasure and every other enrollment of the identity takes too: the
    /// identity judged again, and the creation time read, there; the mark first, (0, 0)
    /// durably with the current key and the creation time, then the account, at that same
    /// time. A (0, 0) mark without an account, left by a crash between the two or a restore,
    /// is taken, and so is a lost account's mark, whose head and retirements stay: the
    /// account is then staged and bounded. An erasure's leftover mark is deleted first.
    /// `None` when the caller must read the committed receipt at the selected account.
    async fn create_account(
        &self,
        enrollment: &Enrollment,
        identity_text: &str,
        enrollment_hash: [u8; 32],
        network: Option<NetworkSource>,
    ) -> Result<Option<Enrolled>, ApiError> {
        let unavailable = || ApiError::unavailable("7.6: a temporary failure");
        let mark_failure = |failure: crate::marks::MarkStoreError, what: &'static str| {
            tracing::error!(%failure, what);
            unavailable()
        };
        let mut lock = self
            .store
            .lock_identity(identity_text)
            .await
            .map_err(|e| store_error(&e))?;
        enum Source {
            Empty(crate::store::IdentityLock),
            Account(Box<crate::store::AccountTxn>),
        }
        let mut source = if lock.has_account().await.map_err(|e| store_error(&e))? {
            Source::Account(Box::new(
                lock.account()
                    .await
                    .map_err(|e| store_error(&e))?
                    .ok_or_else(unavailable)?,
            ))
        } else {
            Source::Empty(lock)
        };
        let (account_input, baseline) = match &mut source {
            Source::Empty(_) => (None, None),
            Source::Account(txn) => {
                let baseline = txn
                    .held_identity()
                    .await
                    .map_err(|e| store_error(&e))?
                    .map(|held| IdentityDoc::verify(&held.doc, &enrollment.body().identity))
                    .transpose()
                    .map_err(|_| unavailable())?;
                let head = txn.head();
                (
                    Some(self.account_input(
                        head.generation,
                        head.chain,
                        head.count(),
                        head.created_at_ms,
                        baseline.as_ref().map(IdentityDoc::body),
                        head.activation,
                    )),
                    baseline,
                )
            }
        };
        let inputs = self.mark_inputs(identity_text).await;
        if inputs.store_id().is_none() {
            return Err(unavailable());
        }
        let reader = match &mut source {
            Source::Empty(lock) => lock.conn(),
            Source::Account(txn) => txn.conn(),
        };
        let judged = self
            .judge_with(reader, identity_text, account_input, inputs)
            .await;
        let store_id = judged.store_id.ok_or_else(unavailable)?;
        let routed = verdict::answer(&judged.judgement, &RequestClass::Enroll, self.current_key());
        if judged
            .account_binding()
            .map_err(|_| unavailable())?
            .association()
            == AccountAssociation::Account
        {
            return Ok(None);
        }
        match routed.route {
            Route::CreateAccount | Route::TakeOverMark => {}
            Route::Unavailable => {
                return Err(ApiError::unavailable("7.4.1: the mark store can't be read"));
            }
            _ => return Err(unavailable()),
        }
        if matches!(enrollment.body().intent, EnrollmentIntent::Existing { .. }) {
            return Err(self.ordinary_verdict_error(identity_text, &judged.judgement));
        }
        let (now, base_ms) = self.authorize_creation(enrollment, &judged, store_id)?;
        if self.marks.identity().await.map_err(|_| unavailable())? != store_id {
            return Err(unavailable());
        }
        let key = self.current_key();
        // Created after every erasure's record of the identity, so it is never taken for one
        // a restored database brought back, and after the creation of any mark it takes over,
        // so an erasure that named the earlier time never reaches it (Dispatch wire 7.3, Table 1
        // and "The mark"). Read under the lock, so no record or mark changes before the
        // account commits.
        let older_head = match &source {
            Source::Empty(_) => None,
            Source::Account(txn) => Some(txn.head()),
        };
        let floor = [
            judged.erasure_at_ms,
            judged.mark().map(|mark| mark.created_at_ms),
            older_head.map(|head| head.created_at_ms),
        ]
        .into_iter()
        .flatten()
        .try_fold(0, |at: u64, earlier| {
            earlier.checked_add(1).map(|after| at.max(after))
        })
        .ok_or_else(unavailable)?
        .max(older_head.map_or(0, |head| {
            head.committed_ms(self.run, judged.time_floor_ms())
        }));
        if now < floor {
            return Err(unavailable());
        }
        let created_at_ms = now;
        // Past every check that can refuse the creation, and before anything is written. By
        // the time read under the lock: the request may have waited for it into another minute.
        if creates_new(enrollment, &judged)
            && let Some(network) = network
        {
            self.rates
                .new_accounts
                .take(
                    network,
                    self.limits.new_accounts_per_source_per_min,
                    base_ms,
                )
                .map_err(too_many_new_accounts)?;
        }
        if let Some(held) = judged.mark() {
            let marked = self
                .marks
                .take(identity_text, *held, key, created_at_ms)
                .await
                .map_err(|failure| mark_failure(failure, "taking a mark over"))?;
            if !matches!(marked, MarkWrite::Written(_)) {
                return Err(unavailable());
            }
        }
        let limits = announced_limits(&self.limits);
        if self.marks.identity().await.map_err(|_| unavailable())? != store_id {
            return Err(unavailable());
        }
        let enrollment_store_id = store_id;
        let replacing = older_head.is_some();
        let generation = if let Some(head) = older_head {
            head.generation
                .max(baseline.as_ref().map_or(0, IdentityDoc::generation))
                .max(judged.mark().map_or(0, |mark| mark.generation))
        } else {
            enrollment.identity_doc().map_or(1, IdentityDoc::generation)
        };
        let account = NewAccount {
            activation: if replacing {
                AccountActivation::Recovery
            } else {
                AccountActivation::Ordinary
            },
            id: identity_text.to_string(),
            identity_key: enrollment.body().identity,
            generation,
            created_at_ms,
            limits,
            identity_doc: if replacing {
                baseline.as_ref()
            } else {
                enrollment.identity_doc()
            }
            .map(|doc| doc.signed().clone()),
            revoked_apps: enrollment.revoked_apps().to_vec(),
            enrollment_hash,
            enrollment_store_id,
            // A mark taken over keeps the time floor of the lifetime before, whose answers
            // showed times up to it: the account's first stamp is not before it (Dispatch
            // wire 7.3, "Trusted time").
            stamped_time_ms: created_at_ms.max(judged.mark().map_or(0, |mark| mark.time_floor_ms)),
            stamped_by: self.run.id(),
        };
        let creation = match source {
            Source::Empty(lock) => lock
                .create(&account)
                .await
                .map_err(|e| store_error(&e))?
                .ok_or_else(unavailable)?,
            Source::Account(txn) => (*txn)
                .replace_for_recovery(&account)
                .await
                .map_err(|e| store_error(&e))?,
        };
        if matches!(enrollment.body().intent, EnrollmentIntent::Create { .. }) {
            let (tx, opening) = creation
                .prepare_fresh()
                .await
                .map_err(|e| store_error(&e))?;
            let bound = self
                .marks
                .create_anchored(
                    identity_text,
                    store_id,
                    key,
                    created_at_ms,
                    opening.anchor,
                    opening.recovery,
                )
                .await
                .map_err(|failure| mark_failure(failure, "binding fresh enrollment contents"))?;
            if !matches!(bound, MarkWrite::Written(_)) {
                return Err(unavailable());
            }
            tx.commit()
                .await
                .map_err(|e| store_error(&crate::store::StoreError::from_db(e)))?;
            // A mark reserved before SQL committed cannot establish that a creation
            // happened. The caller confirms it from committed state before success.
            return Ok(None);
        }
        creation.commit().await.map_err(|e| store_error(&e))?;
        // Answered at the time it first stamped, which may be past `base_ms`.
        Ok(Some(Enrolled {
            time_ms: account.stamped_time_ms,
            limits,
            created: created_at_ms,
            mark_key: None,
            prior: None,
            // A new account's mark is written with the current key.
            takes_key: None,
        }))
    }

    /// Fresh creation authority uses the service's trusted time and the same locked
    /// store/erasure/creation tuple as discovery (Dispatch account binding 2.2 and 3). The
    /// trusted time the account is created at, and the time base of the same reading.
    fn authorize_creation(
        &self,
        enrollment: &Enrollment,
        judged: &super::marking::Judged,
        store_id: [u8; 16],
    ) -> Result<(u64, u64), ApiError> {
        let unavailable = || {
            ApiError::unavailable("account binding: current state or trusted time is unavailable")
        };
        let observation = enrollment.observation().ok_or_else(binding_changed)?;
        let time = self.time.read();
        let now = time.trusted_ms.ok_or_else(unavailable)?;
        match observation.validity(now) {
            ObservationValidity::Future => return Err(unavailable()),
            ObservationValidity::Expired => {
                return Err(
                    ApiError::new(ErrorCode::Conflict, "account binding: expired")
                        .with_current(serde_json::json!({ "binding": "expired" })),
                );
            }
            ObservationValidity::Current => {}
        }
        let body = observation.body();
        let binding = judged.account_binding().map_err(|_| unavailable())?;
        if body.service_key != self.current_key()
            || body.store_id != store_id
            || body.erased_at != judged.erasure_at_ms
            || body.created != binding.created()
            || body.association != binding.association()
        {
            return Err(binding_changed());
        }
        if judged
            .erasure_at_ms
            .into_iter()
            .chain(binding.created())
            .any(|at| at > now)
        {
            return Err(unavailable());
        }
        if judged.judgement.decision.erase_account_again
            || matches!(
                judged.judgement.decision.verdict,
                Verdict::Unknown | Verdict::NotHosted { delete_mark: true }
            )
        {
            return Err(unavailable());
        }
        let allowed = match enrollment.body().intent {
            EnrollmentIntent::Create { .. } => creates_new(enrollment, judged),
            EnrollmentIntent::Takeover { created, .. } => {
                binding.association() == AccountAssociation::Mark
                    && judged
                        .mark()
                        .is_some_and(|mark| mark.created_at_ms == created)
            }
            EnrollmentIntent::Existing { .. } => false,
        };
        if !allowed {
            return Err(binding_changed());
        }
        Ok((now, time.base_ms))
    }

    /// An enrollment at an account that exists (Dispatch wire 3.7, 7.3 Table 3), under the
    /// identity's lock and the account's: it changes nothing by itself, but at an account
    /// whose next generation comes by a start its `revoked_apps` are held for it, and at a
    /// staged account at its (0, 0) mark that no document names yet, or one requiring
    /// recovery activation, the mark's key becomes the key the answer names, under the lock,
    /// durably, as the last step before the commit. At a healthy account the mark moves to
    /// the count it commits before the answer is released (Dispatch wire 7.3, "Moving it").
    /// A refusal comes with the time the account last committed, read under its lock under
    /// the time floor `mark_floor_ms` of the mark read before it (Dispatch wire 7.3, "Trusted
    /// time"), or `None` where it came before the lock.
    async fn enroll_at_account(
        &self,
        enrollment: &Enrollment,
        identity_text: &str,
        enrollment_hash: [u8; 32],
        base_ms: u64,
        mark_floor_ms: Option<u64>,
    ) -> Result<Enrolled, (ApiError, Option<u64>)> {
        let unavailable = || ApiError::unavailable("7.6: a temporary failure");
        let mut txn = self
            .store
            .begin(identity_text)
            .await
            .map_err(|e| (store_error(&e), None))?
            .ok_or_else(|| (unavailable(), None))?;
        let committed_ms = txn.head().committed_ms(self.run, mark_floor_ms);
        let refused = |error: ApiError| (error, Some(committed_ms));
        let mut enrolled = self
            .enroll_under_lock(
                &mut txn,
                enrollment,
                identity_text,
                enrollment_hash,
                base_ms,
            )
            .await
            .map_err(refused)?;
        // A commit that may move a mark waits for no stale instance lock (Dispatch spec 6.5).
        if (enrolled.mark_key.is_some() || enrolled.takes_key.is_some()) && !self.lock_is_fresh() {
            return Err(refused(unavailable()));
        }
        // The mark takes the key the answer names after every check that can refuse the
        // enrollment, and before the commit, under the lock: no delivery reads the mark's key
        // between the two, so the first document the signer delivers names the key the mark
        // holds (Dispatch wire 3.3, 7.3 Table 3). Only the mark read under the lock changes;
        // one that moved since is refused. A commit that then fails leaves the mark on the key
        // no answer named yet: only the signer, which got none, is answered under it at such
        // an account, and the enrollment it sends again is answered with that key.
        if let Some(read) = enrolled.takes_key
            && read.key != self.current_key()
        {
            #[cfg(any(test, feature = "test-util"))]
            self.wait_before_mark_move().await;
            match self
                .marks
                .set_key(identity_text, read, self.current_key())
                .await
            {
                Ok(crate::marks::MarkWrite::Written(_)) => {}
                Ok(crate::marks::MarkWrite::Unchanged(_)) => {
                    return Err(refused(unavailable()));
                }
                Err(failure) => {
                    tracing::error!(%failure, "a mark taking the current key");
                    return Err(refused(unavailable()));
                }
            }
        }
        let coverage = if enrolled.mark_key.is_some() {
            crate::store::MarkCoverage::ServingPosition
        } else {
            crate::store::MarkCoverage::None
        };
        let refresh = !enrollment.revoked_apps().is_empty()
            && matches!(enrollment.body().intent, EnrollmentIntent::Existing { .. });
        let (committed, update) = Self::commit_marked(
            &self.marks,
            txn,
            coverage,
            enrolled.prior.take().map(|mark| *mark),
            refresh,
        )
        .await
        .map_err(refused)?;
        // At a healthy account the mark covers the committed position before any answer,
        // a retry's included: the first answer may have failed after the commit, before its
        // mark moved (Dispatch wire 7.3, "Moving it").
        if let Some(key) = enrolled.mark_key
            && let Some(target) = committed.mark_target
        {
            let created_at_ms = committed.head().created_at_ms;
            if self
                .move_mark_with_source(identity_text, target, key, created_at_ms, false, update)
                .await
                != super::marking::MarkMove::Done
            {
                return Err((unavailable(), Some(enrolled.time_ms)));
            }
        }
        Ok(enrolled)
    }

    /// [`Service::enroll_at_account`] under the account's lock, `txn`, which the caller
    /// commits.
    async fn enroll_under_lock(
        &self,
        txn: &mut crate::store::AccountTxn,
        enrollment: &Enrollment,
        identity_text: &str,
        enrollment_hash: [u8; 32],
        base_ms: u64,
    ) -> Result<Enrolled, ApiError> {
        let unavailable = || ApiError::unavailable("7.6: a temporary failure");
        let inputs = self.mark_inputs(identity_text).await;
        if inputs.store_id().is_none() {
            return Err(unavailable());
        }
        let held = txn
            .held_identity()
            .await
            .map_err(|e| store_error(&e))?
            .map(|held| IdentityDoc::verify(&held.doc, &enrollment.body().identity))
            .transpose()
            .map_err(|_| unavailable())?;
        // The account and its erasure authority may have changed while enrollment waited
        // for the identity lock. Rejudge before stamping or keeping an enrollment answer
        // (Dispatch wire 7.3 step 2, Tables 1-3).
        let head = txn.head();
        let account = self.account_input(
            head.generation,
            head.chain,
            head.count(),
            head.created_at_ms,
            held.as_ref().map(IdentityDoc::body),
            head.activation,
        );
        let judged = self
            .judge_with(txn.conn(), identity_text, Some(account), inputs)
            .await;
        txn.retain_from_mark(judged.mark());
        let routed = verdict::answer(&judged.judgement, &RequestClass::Enroll, self.current_key());
        if judged.judgement.decision.erase_account_again {
            return Err(unavailable());
        }
        let binding = judged.account_binding().map_err(|_| unavailable())?;
        if binding.association() != AccountAssociation::Account {
            if matches!(enrollment.body().intent, EnrollmentIntent::Create { .. }) {
                return Err(binding_changed());
            }
            if let EnrollmentIntent::Existing { created } = enrollment.body().intent
                && let Some(current) = binding.created()
                && created != current
            {
                return Err(creation_conflict(current));
            }
            return Err(self.ordinary_verdict_error(identity_text, &judged.judgement));
        }
        if routed.route != (Route::Proceed { head: false }) {
            return Err(unavailable());
        }
        let store_id = judged.store_id.ok_or_else(unavailable)?;
        let limits = txn.announced_limits().await.map_err(|e| store_error(&e))?;
        // The selected SQL creation, read under the lock (Dispatch account binding 1.1).
        let created = binding.created().ok_or_else(unavailable)?;
        let healthy = matches!(judged.judgement.decision.verdict, verdict::Verdict::Healthy);
        let recovering = txn.head().activation == AccountActivation::Recovery;
        // Whether the newest document names this service. One naming a key the key store
        // lacks never gets here: the verdict is unknown (Dispatch wire 7.3, Table 1).
        let named = held
            .as_ref()
            .is_some_and(|doc| doc.inbox().url == self.origin);
        let starts_next = matches!(
            judged.judgement.decision.verdict,
            verdict::Verdict::Bounded { .. } | verdict::Verdict::Failing { .. }
        );
        // An enrollment holds App IDs for the next generation at a serving account, at one
        // that requires recovery activation, and at one that is bounded or fails stop: each
        // goes on to its next generation by a start, which keeps them (Dispatch wire 3.7).
        let serving = recovering || named || starts_next;
        // At a staged account at its (0, 0) mark that no document names yet, and at one that
        // requires recovery activation, the mark takes the key the answer names, the current
        // one, a retry's answer included: the signer pins the key from it, the service may
        // have changed its key since the first answer, and the mark's key signs every later
        // answer there. A mark that records a head keeps the key its clients pinned until a
        // start names another (Dispatch wire 3.7, 7.3 Tables 2 and 3). Only the account's own
        // mark: an older unassociated one beside it, from an earlier lifetime and perhaps an
        // earlier key, keeps its key (Dispatch account binding 3.2).
        let takes_key = (recovering
            || (!named && matches!(judged.judgement.decision.verdict, verdict::Verdict::Staged)))
        .then(|| judged.mark().copied())
        .flatten()
        .filter(|mark| mark.created_at_ms == created);
        // Read-only receipt recovery precedes freshness and never applies the intent again
        // (Dispatch account binding 3). Missing or evicted receipts prove no non-application.
        let time_ms = if let Some(receipt) = txn
            .enrollment_answer(&enrollment_hash)
            .await
            .map_err(|e| store_error(&e))?
        {
            if receipt.created_at_ms != txn.head().created_at_ms
                || receipt.created_at_ms != created
                || receipt.store_id != store_id
            {
                return Err(binding_changed());
            }
            if self.marks.identity().await.map_err(|_| unavailable())? != store_id {
                return Err(unavailable());
            }
            if matches!(enrollment.body().intent, EnrollmentIntent::Create { .. }) {
                let mark = judged.mark().ok_or_else(unavailable)?;
                if !matches!(
                    judged.judgement.decision.verdict,
                    verdict::Verdict::Healthy | verdict::Verdict::Staged
                ) || !txn
                    .covers_opening_receipt(store_id, enrollment_hash, &limits, mark)
                    .await
                    .map_err(|e| store_error(&e))?
                    || !self
                        .marks
                        .confirm_creation(identity_text, store_id, *mark)
                        .await
                        .map_err(|_| unavailable())?
                {
                    return Err(unavailable());
                }
            }
            txn.head().committed_ms(self.run, judged.time_floor_ms())
        } else {
            match enrollment.body().intent {
                EnrollmentIntent::Existing { created: expected } if expected == created => {}
                EnrollmentIntent::Existing { .. } => return Err(creation_conflict(created)),
                _ => return Err(binding_changed()),
            }
            if self.marks.identity().await.map_err(|_| unavailable())? != store_id {
                return Err(unavailable());
            }
            // Step 3, under the mark's time floor, which rises first where the stamp passes it
            // (Dispatch wire 7.3, "Trusted time").
            let time_ms = self.stamp_under_lock(txn, base_ms, judged.mark()).await?;
            if serving {
                txn.hold_revoked_apps(enrollment.revoked_apps())
                    .await
                    .map_err(|e| store_error(&e))?;
            }
            txn.keep_enrollment_answer(
                &enrollment_hash,
                time_ms,
                self.limits.max_enrollments,
                store_id,
            )
            .await
            .map_err(|e| store_error(&e))?;
            time_ms
        };
        Ok(Enrolled {
            time_ms,
            limits,
            created,
            mark_key: healthy.then_some(judged.judgement.key),
            prior: judged.mark().filter(|_| healthy).copied().map(Box::new),
            takes_key,
        })
    }

    fn ordinary_verdict_error(
        &self,
        identity_text: &str,
        judgement: &verdict::Judgement,
    ) -> ApiError {
        match verdict::answer(judgement, &RequestClass::Ordinary, self.current_key()).route {
            Route::NotHosted => super::marking::not_hosted(),
            Route::Notice(notice) => self.notice(identity_text, notice),
            Route::CreateAccount
            | Route::TakeOverMark
            | Route::Proceed { .. }
            | Route::StartAfresh
            | Route::Conflict
            | Route::JudgeActivation
            | Route::Erase { .. }
            | Route::EraseLost
            | Route::Unavailable => ApiError::unavailable("7.6: a temporary failure"),
        }
    }
}
