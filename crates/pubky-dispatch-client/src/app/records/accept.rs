//! Read-only record write acceptance, evidence dating, predecessor/regression evaluation,
//! and repair verification (Dispatch wire 6.2; Dispatch spec 8.2, 10.3).
//!
//! Every entry point in this module is strictly read-only: it never mutates `Tx`,
//! `DeletionHolds`, or `AppState`, never stages duties or events, and never invokes
//! mutating protocol callbacks.

use pubky_dispatch_core::chain::TransitionProof;
use pubky_dispatch_core::ident::NamingKey;
use pubky_dispatch_core::keys::ScopeKeys;
use pubky_dispatch_core::ops::{
    Condition, OpKind, RecordPut, RecordVersion, SignedOp, check_permanent,
};
use pubky_dispatch_core::records::{AppCert, IdentityDoc, Standing};
use pubky_dispatch_core::sealed::RecordValue;
use pubky_dispatch_core::shared::date_write;

use super::evidence::{
    DeleteState, FollowedWrite, Order, Placement, SignedDelete, place_write, position, proof_at,
};
use super::grants::{self, HistoryDelete, StandingDecision, holds_write_role, judge_standing};
use super::holds::DeletionHolds;
use super::store::RecordStore;
use super::{
    Accepted, Collection, DeleteBase, Evidence, ExpectedRecord, FailedCheck, HeldRecord, KeptOp,
    ObservationSource, RecordContent, Refused, RefusedVersion, SeenMark, UnconfirmedWrite,
    Unopened, WriteDate, WriteGrant, WriterCerts, WriterCheck, absence_is_rollback, applied_at,
    store_corrupt, unconfirmed_key,
};
use crate::app::AppError;
use crate::app::MAX_SEEN_MARK_BYTES;
use crate::app::chain::ChainView;
use crate::app::deletion;
use crate::app::protocol::{RecordRepair, WriteBase};
use crate::app::protocols::ProtocolSet;
use crate::app::state::{Meta, Tx};
use crate::error::ClientError;

/// Step 3's checks that need no state: the policy is one the collection fixes (its fixed
/// policy, or a member of its family), the collection ID is the name's, the sealed value's
/// scope is the read scope, and the signed address verifies (Dispatch wire 1.5, 6.2).
pub(in crate::app) fn check_record_address(
    put: &RecordPut,
    collection: &Collection,
    identity: &[u8; 32],
    naming: &NamingKey,
    natural_key: Option<&[u8]>,
) -> Option<&'static str> {
    if !collection.admits(&put.policy) || put.collection != collection.id(identity, naming) {
        return Some("Dispatch wire 6.2 step 3: not the collection's fixed policy");
    }
    if put.value_sealed.scope != put.policy.read_scope {
        return Some("Dispatch wire 6.2 step 3: the sealed value's scope isn't the read scope");
    }
    if natural_key.is_some_and(|natural| {
        naming.record_blind(&put.collection, natural) != put.id_inputs.blinded_key
    }) {
        return Some("Dispatch wire 6.2 step 3: the blind differs from the natural key's");
    }
    if put.check_address().is_err() {
        return Some("Dispatch wire 6.2 step 3: the key doesn't derive from its id_inputs");
    }
    None
}

/// Open `put`'s sealed value with held scope keys; `KeyNotHeld` if the epoch/scope key is
/// missing, `None` if opening fails (Dispatch wire 6.2 step 7).
fn open_value(
    scope_keys: &ScopeKeys,
    identity: &[u8; 32],
    put: &RecordPut,
) -> Option<RecordContent> {
    let sealed = &put.value_sealed;
    if scope_keys.get(sealed.data_epoch, &sealed.scope).is_none() {
        return Some(RecordContent::Unreadable(Unopened::KeyNotHeld {
            data_epoch: sealed.data_epoch,
        }));
    }
    match sealed.open_with(scope_keys, identity, &put.key) {
        Ok(RecordValue::Delete) => Some(RecordContent::Deleted),
        Ok(RecordValue::Json(json)) => Some(RecordContent::Value(json)),
        Err(_) => None,
    }
}

/// Step 2 of Dispatch wire 6.2: derive the write's time and authenticated version from its
/// transition proof and/or verified feed stub.
pub(super) fn date_write_evidence<'a>(
    evidence: &Evidence<'a>,
    op: &SignedOp,
    item_hash: [u8; 32],
    own_doc: &IdentityDoc,
    meta: &Meta,
    chain: Option<&ChainView>,
) -> Result<WriteDate<'a>, String> {
    let dated = match evidence.proof {
        Some(proof) => {
            let current_key = own_doc.inbox().service_key;
            // Checked with the current key only for a proof of the newest own `identity.json`'s
            // generation: after a provider loss at the same service a lost generation's proofs
            // verify with that key too, and date nothing (Dispatch wire 3.3, 6.2 step 2).
            if let Ok(checked) = TransitionProof::verify(proof, &current_key, &meta.identity)
                && checked.envelope().generation == own_doc.generation()
            {
                let env = checked.envelope();
                if let Some(chain) = chain
                    && env.generation == meta.generation
                    && let Some(hash) = chain.hash_at(env.seq)
                    && hash != checked.body().chain.chain_hash
                {
                    return Err(
                        "Dispatch wire 6.2 step 2: a proof contradicts the verified chain".into(),
                    );
                }
                Some(date_write(proof, op, own_doc).map_err(|e| e.to_string())?)
            } else {
                // A listed earlier key can date this operation without authenticating its position.
                date_write(proof, op, own_doc).ok()
            }
        }
        None => None,
    };
    let mut date = WriteDate {
        time: dated.map(|d| d.time),
        proven: dated.and_then(|d| d.version),
        proof: evidence.proof.filter(|_| dated.is_some()),
    };
    if let Some(env) = evidence.stub {
        if env.item_hash != item_hash {
            return Err("Dispatch wire 6.6: a feed item doesn't match its stub".into());
        }
        let version = RecordVersion::new(env.generation, env.seq);
        date.proof = date.proof.filter(|p| proof_at(p, version));
        date.proven = Some(version);
        date.time = Some(env.server_time);
    }
    Ok(date)
}

/// Resolved writer certificate, standing in `own_doc`, grant classification, and whether the
/// own `identity.json` standing check was confirmed from the Homeserver.
pub(super) type ResolvedWriter = (AppCert, Standing, WriteGrant, bool);

/// Unverified write envelope fields peeked before writer certificate lookup.
pub(super) struct WriteTarget<'a> {
    pub(super) generation: u64,
    pub(super) writer: [u8; 16],
    pub(super) put: RecordPut,
    pub(super) collection: Collection,
    pub(super) natural_key: Option<&'a [u8]>,
}

/// Intermediate state between pre-resolution checks (steps 2-3, including `has_history`) and
/// post-resolution standing/opening checks (steps 4-7).
pub(super) struct PreparedAcceptance {
    writer: [u8; 16],
    put: RecordPut,
    collection: Collection,
    item_hash: [u8; 32],
    own: bool,
    time: Option<u64>,
    proven: Option<RecordVersion>,
    held: Option<HeldRecord>,
    checked: Option<(FollowedWrite, Placement)>,
    is_delete: bool,
    has_history: bool,
}

impl PreparedAcceptance {
    /// Hash of the verified write operation.
    pub(super) fn item_hash(&self) -> [u8; 32] {
        self.item_hash
    }

    /// Build the [`WriterCheck`] passed to directory/standing resolution.
    pub(super) fn writer_check(&self) -> WriterCheck<'_> {
        WriterCheck {
            writer: self.writer,
            put: &self.put,
            time: self.time,
            own: self.own,
        }
    }
}

/// Peek `evidence.op` and locate its registered collection before fetching writer certificates.
pub(super) fn peek_write_target<'a>(
    records: &RecordStore<'_>,
    evidence: &Evidence<'_>,
    expect: Option<ExpectedRecord<'a>>,
) -> Option<WriteTarget<'a>> {
    let peeked = SignedOp::peek(evidence.op).ok()?;
    let body = peeked.body();
    let OpKind::RecordPut(put) = &body.kind else {
        return None;
    };
    let writer = body.app_id?;
    let (collection, natural_key) = match expect {
        Some(target) => {
            if put.key != *target.key
                || records
                    .protocols
                    .of_collection(&target.collection.name)
                    .is_none()
            {
                return None;
            }
            (target.collection.clone(), target.natural_key)
        }
        None => (records.collection_of(put)?, None),
    };
    Some(WriteTarget {
        generation: body.generation,
        writer,
        put: put.clone(),
        collection,
        natural_key,
    })
}

/// Classify missing writer certificates when no verifying certificate could be found.
pub(super) fn missing_writer_certs(
    own_doc: &IdentityDoc,
    target: &WriteTarget<'_>,
    evidence: &Evidence<'_>,
) -> Refused {
    if evidence.cert.is_none()
        && (own_doc.listed_cert(&target.writer).is_some() || own_doc.lists_removed(&target.writer))
    {
        Refused::Unheld(Collection::new(
            &target.collection.name,
            target.put.policy.clone(),
        ))
    } else {
        Refused::Ignored
    }
}

/// Dispatch wire 6.2 ("Accepting a write") steps 2-3: own check, revision binding, dating, held
/// lookup, placement, address/policy validation, permanent rules, and `has_history` (strictly
/// before writer standing resolution). Also reports whether the held record before this write
/// may carry an `unconf/<key>` mark.
pub(super) async fn prepare_write_acceptance(
    records: &RecordStore<'_>,
    signing_public: &[u8; 32],
    chain: Option<&ChainView>,
    target: WriteTarget<'_>,
    certs: &WriterCerts,
    evidence: &Evidence<'_>,
    tx: &Tx,
) -> Result<(Result<PreparedAcceptance, Refused>, bool), AppError> {
    let item_hash = certs.op.item_hash()?;
    if evidence
        .view_revision
        .is_some_and(|revision| revision.item_hash != item_hash)
    {
        return Err(ClientError::InvalidResponse(
            "Dispatch wire 6.3: the record revision names a different operation".into(),
        )
        .into());
    }
    let own = target.writer == records.meta.app_id
        && SignedOp::verify(
            evidence.op,
            signing_public,
            &records.meta.identity,
            Some(&target.writer),
        )
        .is_ok();
    let date = match date_write_evidence(
        evidence,
        &certs.op,
        item_hash,
        records.own_doc,
        records.meta,
        chain,
    ) {
        Ok(dated) => dated,
        Err(reason) => return Ok((Err(Refused::Misbehaviour(reason)), false)),
    };
    let held = records.held_in(&target.put.key, tx).await?;
    let may_have_unconfirmed = held.as_ref().is_some_and(HeldRecord::may_have_unconfirmed);
    let mut time = date.time;
    let proven = date.proven;
    let checked = if let Some(mut write) =
        FollowedWrite::from_evidence(evidence, &date, &target.put, target.generation, item_hash)
    {
        if let Some(held) = &held {
            write.retain_held(item_hash, held, &certs.op, records.own_doc);
            time = write.written_at_ms;
        }
        let placement = match place_write(records, &write, target.writer, evidence, held.as_ref()) {
            Ok(placement) => placement,
            Err(reason) => return Ok((Err(Refused::Misbehaviour(reason)), false)),
        };
        Some((write, placement))
    } else {
        None
    };
    let address_error = check_record_address(
        &target.put,
        &target.collection,
        &records.meta.identity,
        records.naming,
        target.natural_key,
    );
    let collection = Collection::new(&target.collection.name, target.put.policy.clone());
    let registered = address_error.is_none() && records.collection_of_name(&collection);
    if let Some(reason) = address_error.or_else(|| {
        (!registered).then_some(
            "Dispatch wire 6.2 step 3: the protocol does not register this collection and policy",
        )
    }) {
        return Ok((
            Err(if own {
                Refused::Ignored
            } else {
                Refused::invalid(
                    target.writer,
                    item_hash,
                    reason,
                    FailedCheck::Shape,
                    checked.map(|checked| RefusedVersion::follow(checked, true)),
                )
            }),
            may_have_unconfirmed,
        ));
    }
    if let Err(refused) = check_permanent(&target.put, target.generation) {
        return Ok((
            Err(if proven.is_some() {
                Refused::Misbehaviour(refused.reason)
            } else {
                Refused::Ignored
            }),
            may_have_unconfirmed,
        ));
    }
    let authenticated_current_newer = checked.as_ref().is_some_and(|(write, placement)| {
        write.version.authenticated
            && placement.content == Order::Newer
            && placement.historical.is_none()
    });
    // A proved new create means the service let the held live record go
    // (Dispatch spec 10.3.1). The writer's grant cannot excuse that application.
    if authenticated_current_newer
        && target.put.expected_version.is_none()
        && let Some(h) = held.as_ref()
        && h.content != RecordContent::Deleted
        && absence_is_rollback(
            &h.policy,
            h.live_in,
            records.meta.generation,
            records.own_doc.body().recovery_from,
        )
    {
        return Ok((
            Err(Refused::Misbehaviour(
                "Dispatch spec 10.3.1: a create over a permanent record seen live".into(),
            )),
            may_have_unconfirmed,
        ));
    }
    let is_delete = target.put.value_sealed.looks_like_delete();
    let has_history = records
        .protocols
        .has_history(&collection.name, &target.put.policy);
    Ok((
        Ok(PreparedAcceptance {
            writer: target.writer,
            put: target.put,
            collection,
            item_hash,
            own,
            time,
            proven,
            held,
            checked,
            is_delete,
            has_history,
        }),
        may_have_unconfirmed,
    ))
}

/// Dispatch wire 6.2 ("Accepting a write") steps 4-7 after writer standing resolution: exits early
/// on `Unheld` before opening, runs lazy `delete_forbidden`, judges standing/roles, opens sealed
/// content, and builds [`Accepted`].
#[allow(clippy::too_many_arguments)]
pub(super) async fn finalize_write_acceptance(
    records: &RecordStore<'_>,
    scope_keys: &ScopeKeys,
    holds: &DeletionHolds,
    prep: PreparedAcceptance,
    certs: &WriterCerts,
    resolved: ResolvedWriter,
    evidence: &Evidence<'_>,
    tx: &Tx,
) -> Result<Result<Accepted, Refused>, AppError> {
    let uniform_own = prep.writer_check().uniform_own();
    let (cert, standing, grant, confirmed) = resolved;
    let (held, checked) = (prep.held, prep.checked);
    let held_unconfirmed = held
        .as_ref()
        .is_some_and(|h| h.content == RecordContent::Unreadable(Unopened::Unconfirmed));
    let may_have_unconfirmed = held.as_ref().is_some_and(HeldRecord::may_have_unconfirmed);

    // Unheld early exit strictly BEFORE opening and lazy `delete_forbidden`.
    if grant == WriteGrant::Unheld && evidence.cert.is_none() && prep.time.is_some() {
        return Ok(Err(Refused::Unheld(prep.collection)));
    }
    let content = open_value(scope_keys, &records.meta.identity, &prep.put);
    let delete_forbidden = prep.is_delete
        && !prep.has_history
        && records.protocols.delete_forbidden(&prep.collection.name);
    let read = match &content {
        Some(RecordContent::Deleted) => Some(DeleteState::Taken),
        Some(RecordContent::Unreadable(_)) if prep.is_delete => Some(DeleteState::Unopened),
        Some(RecordContent::Value(_) | RecordContent::Unreadable(_)) | None => None,
    };
    let doc = records.own_doc;
    let listed = doc
        .listed_cert(&prep.writer)
        .and_then(|hash| certs.known.iter().find(|k| k.hash() == hash));

    if (delete_forbidden || (prep.is_delete && prep.has_history))
        && grant == WriteGrant::Denied
        && prep.proven.is_some()
        && !uniform_own
        && !certs.excuses_delete(doc, &prep.writer, &prep.put, prep.time, listed)
    {
        return Ok(Err(Refused::Misbehaviour(
            "Dispatch spec 10.3: proved delete without the required scopes".into(),
        )));
    }

    let has_copy = held.as_ref().is_some_and(HeldRecord::holds_copy);
    let same_held_item = held.as_ref().is_some_and(|h| h.item_hash == prep.item_hash);
    let has_role = holds_write_role(&cert, &prep.put, prep.time);
    let expired = prep.time.is_some_and(|t| cert.expired_at(t));
    let granted = prep.has_history && has_role && !expired;
    let history_delete = match read {
        Some(DeleteState::Taken | DeleteState::Unopened | DeleteState::NotTaken)
            if granted && has_copy =>
        {
            HistoryDelete::KeepCopy {
                newer_than_listed: listed
                    .is_some_and(|listed| cert.issued_at() > listed.issued_at()),
            }
        }
        Some(DeleteState::Taken) if granted => HistoryDelete::Take,
        Some(DeleteState::Taken | DeleteState::Unopened | DeleteState::NotTaken) | None => {
            HistoryDelete::None
        }
    };
    let decision = judge_standing(
        standing,
        prep.time,
        prep.own && (uniform_own || prep.time.is_none()),
        history_delete,
    )
    .check_role(uniform_own, expired, has_role);
    let decision = match decision {
        StandingDecision::Accept | StandingDecision::Doubtful
            if checked.is_some() && delete_forbidden =>
        {
            StandingDecision::Invalid(
                "Dispatch spec 10.3: protocol forbids deleting records in this collection",
            )
        }
        other => other,
    };

    let make_first_or_follow = |(mut write, placement): (FollowedWrite, Placement),
                                why: Unopened,
                                doubtful,
                                named: bool| {
        let replaces_unconfirmed = held_unconfirmed
            && (held.as_ref().is_some_and(|h| {
                h.follow
                    .as_ref()
                    .is_none_or(|f| f.applied.item_hash == prep.item_hash)
            }) || (placement.selects_base && placement.base == Order::Newer));
        let Some(observed) = placement
            .at
            .filter(|_| placement.historical.is_none() && (held.is_none() || replaces_unconfirmed))
        else {
            return RefusedVersion::follow(
                (write, placement),
                named && (!prep.own || why == Unopened::DoesNotOpen),
            );
        };
        write.named = named;
        RefusedVersion::First(Box::new(HeldRecord {
            blinded_key: prep.put.id_inputs.blinded_key,
            collection: prep.collection.name.clone(),
            policy: prep.put.policy.clone(),
            op: evidence.op.clone(),
            cert: cert.signed().clone(),
            proof: write.proof.clone(),
            version: write.version.version,
            authenticated: write.version.authenticated,
            expected: write.version.expected_version,
            written_at_ms: prep.time,
            writer: prep.writer,
            item_hash: prep.item_hash,
            content: RecordContent::Unreadable(why),
            doubtful,
            applied: write.applied,
            follow: Some(write),
            upload_version: placement.upload_version,
            observed,
            gone: false,
            live_in: None,
        }))
    };
    let followed = |mut checked: (FollowedWrite, Placement), delete: Option<DeleteState>| {
        checked.0.delete = delete.map(|state| SignedDelete {
            op: evidence.op.clone(),
            cert: cert.signed().clone(),
            state,
        });
        RefusedVersion::follow(checked, false)
    };

    // Only the writer's standing speaks against this write, and the `identity.json` held isn't
    // confirmed: a later read looks again and judges it then (Dispatch spec 10.3).
    if !confirmed
        && grant != WriteGrant::Unheld
        && !delete_forbidden
        && !prep.own
        && standing == Standing::None
        && records.cert.holds_scope(&prep.put.policy.read_scope)
    {
        // The delete of a record held from a history stays beside the copy (Dispatch spec 8.2).
        let delete = grants::unnamed_delete(read, prep.has_history, has_role).filter(|_| has_copy);
        let already_marked = may_have_unconfirmed
            && records
                .reader
                .get_in_tx::<UnconfirmedWrite>(&unconfirmed_key(&prep.put.key), tx)
                .await?
                .is_some_and(|u| u.item_hash == prep.item_hash);
        let waits = already_marked
            || checked.as_ref().is_some_and(|(w, p)| {
                p.at.is_some()
                    && p.historical.is_none()
                    && (held.is_none()
                        || held.as_ref().is_some_and(|h| {
                            h.follow
                                .as_ref()
                                .is_some_and(|f| f.applied.item_hash == w.applied.item_hash)
                        })
                        || (p.selects_base && p.base != Order::Equal))
            });
        let first = !already_marked && (held.is_none() || held_unconfirmed);
        let refused = if waits {
            Refused::Unconfirmed {
                item_hash: prep.item_hash,
                checked: checked.map(|write| {
                    if first {
                        make_first_or_follow(write, Unopened::Unconfirmed, false, false)
                    } else {
                        followed(write, delete)
                    }
                }),
            }
        } else {
            checked.map_or(Refused::Ignored, |write| {
                Refused::Unnamed(followed(write, delete))
            })
        };
        return Ok(Err(refused));
    }

    let doubtful = match decision {
        StandingDecision::Accept => false,
        StandingDecision::Doubtful => true,
        StandingDecision::Invalid(reason) if grant != WriteGrant::Unheld => {
            let retires_provisional = prep.time.is_some() && same_held_item;
            if prep.own && !retires_provisional {
                return Ok(Err(Refused::Ignored));
            }
            return Ok(Err(Refused::invalid(
                prep.writer,
                prep.item_hash,
                reason,
                FailedCheck::Grant,
                checked.map(|w| make_first_or_follow(w, Unopened::Refused, false, true)),
            )));
        }
        StandingDecision::Unnamed | StandingDecision::Invalid(_) => {
            let delete = grants::unnamed_delete(read, prep.has_history, has_role);
            return Ok(Err(checked.map_or(Refused::Ignored, |w| {
                Refused::Unnamed(followed(w, delete))
            })));
        }
    };

    let Some((write, placement)) = checked else {
        return Ok(Err(Refused::Ignored));
    };

    // Step 7: the content.
    let Some(content) = content else {
        return Ok(Err(Refused::invalid(
            prep.writer,
            prep.item_hash,
            "Dispatch wire 6.2 step 7: the value doesn't open",
            FailedCheck::Opening,
            Some(make_first_or_follow(
                (write, placement),
                Unopened::DoesNotOpen,
                doubtful,
                true,
            )),
        )));
    };

    if prep.is_delete && prep.has_history && !evidence.settles_own() && has_copy {
        return Ok(Err(if content == RecordContent::Deleted {
            Refused::KeptCopy(followed((write, placement), read))
        } else {
            Refused::Unnamed(followed((write, placement), read))
        }));
    }

    let covers_uploads = match evidence.observation {
        ObservationSource::View { at, .. } => at.is_some(),
        ObservationSource::Applied if holds.put_backs_at_key(&prep.put.key).next().is_some() => {
            records
                .record_source_current(
                    &prep.put.key,
                    &prep.collection.name,
                    evidence.observation,
                    write.applied,
                    position(write.applied.generation, write.applied.seq),
                    tx,
                )
                .await?
        }
        ObservationSource::Applied | ObservationSource::Reopened => false,
    };
    Ok(Ok(Accepted {
        blinded_key: prep.put.id_inputs.blinded_key,
        key: prep.put.key,
        collection: prep.collection,
        op: evidence.op.clone(),
        cert,
        write,
        placement,
        time: prep.time,
        writer: prep.writer,
        current_at: evidence.current_at,
        observation: evidence.observation,
        covers_uploads,
        content,
        doubtful,
    }))
}

/// Qualified seen-mark state computed for an accepted write before regression evaluation.
#[derive(Default)]
pub(super) enum QualifiedMark {
    /// The collection owner did not request a qualified mark for this write.
    #[default]
    None,
    /// The collection owner requested a qualified mark, but the write evidence is not current
    /// and authenticated without divergence.
    Unqualified,
    /// The collection owner's qualified mark result under current, authenticated evidence.
    Mark(Result<Vec<u8>, String>),
}

impl QualifiedMark {
    /// Combine `qualify_record_mark`'s optional answer with whether the write is qualifiable.
    pub(super) fn from_outcome(
        outcome: Option<Result<Vec<u8>, String>>,
        qualifiable: bool,
    ) -> Self {
        match outcome {
            None => Self::None,
            Some(_) if !qualifiable => Self::Unqualified,
            Some(result) => Self::Mark(result),
        }
    }

    /// Whether the collection owner requested qualification for this write.
    pub(super) fn is_requested(&self) -> bool {
        match self {
            Self::None => false,
            Self::Unqualified | Self::Mark(_) => true,
        }
    }

    /// Whether this mark allows put-back publication checks to run on the write.
    pub(super) fn valid_for_put_back(&self) -> bool {
        match self {
            Self::None => true,
            Self::Unqualified => false,
            Self::Mark(result) => result
                .as_ref()
                .is_ok_and(|mark| mark.len() <= MAX_SEEN_MARK_BYTES),
        }
    }
}

/// Pure synchronous outcome of predecessor matching, regression evaluation, and foreign-deletion
/// observation assembly for an accepted write.
pub(super) struct PredecessorVerdict {
    /// Qualified mark produced by `qualify_record_mark`, if accepted.
    pub(super) marked_value: Option<Vec<u8>>,
    /// Regression or qualification refusal reason, if the write must be refused and followed.
    pub(super) regression: Option<String>,
    /// Whether refusing this write flags its writer (`flag/<key>/<write>`).
    pub(super) name_writer: bool,
    /// Foreign non-history deletion observation to hand off to the collection owner, if any.
    pub(super) deletion_observation: Option<deletion::Observation>,
    /// Whether this write is treated as the app's own (`settling_own || writer == meta.app_id`).
    pub(super) own: bool,
}

/// Pure synchronous predecessor selection, regression check, and foreign-deletion observation
/// assembly for an accepted write (Dispatch spec 8.2, 10.3).
///
/// Operates purely on borrowed inputs without touching `App`, storage, transactions,
/// `DeletionHolds`, or commits.
#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_predecessor_and_regression(
    protocols: &ProtocolSet,
    meta: &Meta,
    recovery_from: Option<u64>,
    accepted: &Accepted,
    held: Option<&HeldRecord>,
    seen: Option<&SeenMark>,
    qualified: QualifiedMark,
    repair: Option<RecordRepair>,
    settling_own: bool,
    page_time_ms: Option<u64>,
) -> PredecessorVerdict {
    let key = accepted.key;
    let new_value = accepted.content.value();
    let expected_version = accepted.write.version.expected_version;
    let conditions = SignedOp::peek(&accepted.op)
        .map(|op| op.body().conditions.clone())
        .unwrap_or_default();
    let write_gen = accepted.write.version.version.generation;
    let mut current_conditions = conditions
        .iter()
        .filter(|c| matches!(c, Condition::RecordCurrent { key: k, .. } if *k == key));
    let named_current = current_conditions.next();
    let same_current = current_conditions.all(|c| Some(c) == named_current);
    let names_held = |h: &HeldRecord| {
        same_current
            && named_current.is_none_or(|c| {
                matches!(
                    c,
                    Condition::RecordCurrent {
                        revision,
                        deleted,
                        ..
                    } if h.matches_application(*revision, *deleted, write_gen, recovery_from)
                )
            })
    };
    let exact_predecessor = held.is_some_and(|h| {
        let (version, named) = h.version_and_condition(&key, recovery_from);
        let installed_base = named
            .as_ref()
            .and_then(|_| h.installed_version(Some((meta.generation, recovery_from))))
            .unwrap_or(version);
        installed_base == expected_version
            && h.follow.is_none()
            && !h.gone
            && (named.is_none() || named_current.is_some())
            && names_held(h)
    });
    let held_matches = match held {
        Some(h) if expected_version.is_none() => h.content == RecordContent::Deleted,
        Some(h) if h.applied.generation > h.version.generation => exact_predecessor,
        Some(h) => h.version == expected_version && names_held(h),
        None => expected_version.is_none(),
    };
    let own = settling_own || accepted.writer == meta.app_id;
    let moved = accepted.content == RecordContent::Deleted
        && protocols.has_history(&accepted.collection.name, &accepted.collection.policy);
    let prior_mark = seen.map(|m| m.mark.as_slice());
    let (marked_value, regression, name_writer) = match qualified {
        QualifiedMark::Unqualified => (
            None,
            Some("record evidence is not current and qualified".to_owned()),
            false,
        ),
        QualifiedMark::Mark(Ok(mark)) if mark.len() > MAX_SEEN_MARK_BYTES => (
            None,
            Some("the qualified record mark exceeds the client limit".to_owned()),
            false,
        ),
        QualifiedMark::Mark(Ok(mark)) => (Some(mark), None, false),
        QualifiedMark::Mark(Err(reason)) => (None, Some(reason), !own),
        QualifiedMark::None => (
            None,
            (!own && !moved)
                .then(|| {
                    protocols.record_regression(
                        &accepted.collection.name,
                        prior_mark,
                        new_value,
                        WriteBase {
                            repair,
                            expected_version,
                            held: held_matches,
                            conditions,
                            written_at_ms: accepted.time,
                        },
                    )
                })
                .flatten(),
            true,
        ),
    };
    let deletion_observation = if !own && !moved && accepted.content == RecordContent::Deleted {
        protocols
            .of_collection(&accepted.collection.name)
            .and_then(|owner| {
                let already_observed = held.is_some_and(|h| {
                    h.content == RecordContent::Deleted
                        && h.item_hash == accepted.write.applied.item_hash
                });
                if already_observed {
                    return None;
                }
                let predecessor = held
                    .filter(|h| {
                        h.authenticated
                            && h.policy == accepted.collection.policy
                            && h.content.value().is_some()
                    })
                    .map(|h| deletion::Predecessor {
                        source: KeptOp {
                            op: h.op.clone(),
                            cert: h.cert.clone(),
                            proof: h.proof.clone(),
                        },
                        dated_at_expected: !h.doubtful && h.version == expected_version,
                        written_at_ms: h.written_at_ms,
                        exact: exact_predecessor,
                    });
                Some(deletion::Observation {
                    key,
                    owner: owner.name.clone(),
                    collection: accepted.collection.name.clone(),
                    delete: DeleteBase {
                        version: accepted.write.version.version,
                        item_hash: accepted.write.applied.item_hash,
                    },
                    operation: accepted.op.clone(),
                    cert: accepted.cert.signed().clone(),
                    authenticated: accepted.write.version.authenticated && !accepted.doubtful,
                    proof: accepted.write.proof.clone(),
                    generation: accepted.write.applied.generation,
                    seq: accepted.write.applied.seq,
                    page_time_ms,
                    seen: seen.cloned(),
                    held: held_matches,
                    written_at_ms: accepted.time,
                    time_proved: accepted.time.is_some(),
                    predecessor,
                })
            })
    } else {
        None
    };
    PredecessorVerdict {
        marked_value,
        regression,
        name_writer,
        deletion_observation,
        own,
    }
}

/// A repair may refer to an earlier complete value only when this reader can verify
/// the two exact record applications in its own collection (Dispatch spec 8.2).
pub(super) fn record_repair(
    records: &RecordStore<'_>,
    holds: &DeletionHolds,
    scope_keys: &ScopeKeys,
    candidate: &Accepted,
    held: Option<&HeldRecord>,
) -> Result<Option<RecordRepair>, AppError> {
    let key = candidate.key;
    let generation = records.meta.generation;
    let Some(held) = held.filter(|h| {
        h.authenticated
            && !h.doubtful
            && !h.gone
            && h.follow
                .as_ref()
                .is_none_or(|followed| followed.applied == candidate.write.applied)
            && h.content.value().is_some()
            && h.applied == applied_at(h.version, h.item_hash)
            && h.version.generation == generation
            && h.policy == candidate.collection.policy
    }) else {
        return Ok(None);
    };
    if holds.put_backs_at_key(&key).next().is_none()
        || !candidate.write.version.authenticated
        || candidate.doubtful
        || candidate.content.value().is_none()
        || candidate.write.version.expected_version != held.version
        || candidate.write.applied
            != applied_at(
                candidate.write.version.version,
                candidate.write.applied.item_hash,
            )
        || candidate.write.applied.generation != generation
        || candidate.write.applied.seq <= held.applied.seq
        || !records.cert.holds_scope(&held.policy.read_scope)
    {
        return Ok(None);
    }
    let proposed = SignedOp::peek(&candidate.op).map_err(|_| store_corrupt())?;
    if proposed.body().generation != generation
        || !proposed
            .body()
            .conditions
            .contains(&Condition::RecordCurrent {
                key,
                revision: held.applied,
                deleted: false,
            })
    {
        return Ok(None);
    }
    let identity = &records.meta.identity;
    let previous = held.signed_write(identity, records.checked)?;
    let OpKind::RecordPut(put) = &previous.body().kind else {
        return Err(store_corrupt());
    };
    if held
        .check_put(
            put,
            &key,
            &candidate.collection,
            identity,
            records.naming,
            None,
        )
        .is_err()
        || previous.body().generation != generation
    {
        return Ok(None);
    }
    let Some(deletion) = previous.body().conditions.iter().find_map(|c| match c {
        Condition::RecordCurrent {
            key: k,
            revision,
            deleted: true,
        } if *k == key
            && revision.generation == generation
            && put.expected_version == RecordVersion::new(generation, revision.seq) =>
        {
            Some(*revision)
        }
        _ => None,
    }) else {
        return Ok(None);
    };
    let id = (key, put.expected_version, deletion.item_hash);
    let Some(hold) = holds
        .put_back(&id)
        .filter(|h| !h.observing && h.observation.revision() == deletion)
    else {
        return Ok(None);
    };
    let obs = &hold.observation;
    if records.protocols.of_collection(&obs.collection).is_none() {
        return Err(store_corrupt());
    }
    let original = SignedOp::peek(&obs.operation).map_err(|_| store_corrupt())?;
    let (opened, policy, _, expected_version) =
        deletion::build_deletion_callback_data(records, scope_keys, obs, &original)?;
    let original_in_current = obs.authenticated
        && obs.generation == generation
        && original.body().generation == generation
        && obs.delete.version == RecordVersion::new(generation, obs.seq);
    let exact_dated = obs
        .predecessor
        .as_ref()
        .is_some_and(|prior| prior.exact && prior.dated_at_expected);
    let Some(prior) = opened.filter(|_| {
        original_in_current
            && exact_dated
            && expected_version.generation == generation
            && policy == held.policy
    }) else {
        return Ok(None);
    };
    let Ok(RecordValue::Json(value)) = put.value_sealed.open_with(scope_keys, identity, &key)
    else {
        return Ok(None);
    };
    Ok(
        (held.content.value() == Some(&value)).then(|| RecordRepair {
            key,
            deletion,
            policy: held.policy.clone(),
            prior_value: prior,
            held_value: value,
        }),
    )
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use pubky_dispatch_core::chain::{
        CHAIN_VERSION, ChainEnvelope, ItemType, ProofBody, ProofState, Stub,
    };
    use pubky_dispatch_core::enc::b64;
    use pubky_dispatch_core::ident::Policy;
    use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
    use pubky_dispatch_core::message::Message;
    use pubky_dispatch_core::ops::{BatchRef, IdInputs, OpBody};
    use pubky_dispatch_core::records::{
        AppCertBody, IdentityBody, IdentityPolicy, Inbox, ListedApp, RemovedApp, ServiceKeyEntry,
    };
    use pubky_dispatch_core::sealed::SealedValue;
    use pubky_dispatch_core::shared::{ApplicationRef, WriteVersion};

    use super::*;
    use crate::app::checked::CheckedWrites;
    use crate::app::protocol::{
        LocalWrite, MissedEntries, Protocol, ReceivedMessage, ResendNeeded, StoreFailure,
    };
    use crate::app::records::CurrentAt;
    use crate::app::state::Reader;
    use crate::store::{MemoryStore, StoreHandle};

    struct DecisionProtocol {
        collection: Collection,
        history: bool,
        regress_always: bool,
        seen_bases: Arc<Mutex<Vec<WriteBase>>>,
    }

    impl DecisionProtocol {
        fn simple(collection: Collection) -> Self {
            Self {
                collection,
                history: false,
                regress_always: false,
                seen_bases: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl Protocol for DecisionProtocol {
        fn name(&self) -> String {
            "sample".into()
        }
        fn has_keys(&self, _scope: &str) -> bool {
            true
        }
        fn sent_between_own_apps(&self, _kind: &str) -> bool {
            false
        }
        fn check_scopes(&self, _: &Message, _: &AppCert, _: &AppCert) -> Result<(), String> {
            Ok(())
        }
        fn accepts(&self, _: &AppCert) -> Vec<String> {
            Vec::new()
        }
        fn check_body(&self, _: &ReceivedMessage) -> Result<(), String> {
            Ok(())
        }
        fn resend_needed(&self, _: &ResendNeeded) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
        fn missed(&self, _: &MissedEntries) -> Result<Vec<LocalWrite>, StoreFailure> {
            Ok(Vec::new())
        }
        fn collections(&self) -> Vec<Collection> {
            vec![self.collection.clone()]
        }
        fn history_of(&self, _collection: &str, policy: &Policy) -> Option<crate::app::History> {
            self.history.then(|| crate::app::History {
                record: crate::app::RecordTarget {
                    collection: Collection::new("sample-history", policy.clone().permanent(None)),
                    natural_key: b"hist".to_vec(),
                },
                folder: "/pub/sample-history/".into(),
            })
        }
        fn record_regression(
            &self,
            _collection: &str,
            _seen: Option<&[u8]>,
            _new: Option<&[u8]>,
            base: WriteBase,
        ) -> Option<String> {
            self.seen_bases.lock().unwrap().push(base);
            self.regress_always.then(|| "regressed".into())
        }
    }

    #[test]
    fn test_date_write_evidence_open_value_and_target_peeking_without_app() {
        let id_key = IdentityKey::from_secret([51; 32]);
        let current_service = IdentityKey::from_secret([52; 32]);
        let earlier_service = IdentityKey::from_secret([53; 32]);
        let own_keys = AppKeys::from_secrets([54; 32], [55; 32]);
        let other_keys = AppKeys::from_secrets([56; 32], [57; 32]);
        let removed_keys = AppKeys::from_secrets([58; 32], [59; 32]);
        let unlisted_keys = AppKeys::from_secrets([60; 32], [61; 32]);

        let own_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                own_keys.signing_public(),
                own_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let other_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                other_keys.signing_public(),
                other_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let removed_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                removed_keys.signing_public(),
                removed_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();

        let mut body = IdentityBody::first(
            id_key.public(),
            [0; 16],
            Inbox::new("https://dispatch.example", current_service.public()),
            IdentityPolicy::default(),
        );
        body.version = 2;
        body.generation = 2;
        body.service_keys.push(ServiceKeyEntry {
            generation: 1,
            key: earlier_service.public(),
        });
        body.apps.push(ListedApp {
            app_id: own_cert.app_id(),
            cert: own_cert.hash(),
        });
        body.apps.push(ListedApp {
            app_id: other_cert.app_id(),
            cert: other_cert.hash(),
        });
        body.removed.push(RemovedApp {
            app_id: removed_cert.app_id(),
            distrust_from: 500,
        });
        let own_doc = IdentityDoc::sign(&id_key, body).unwrap();
        let meta = Meta {
            identity: id_key.public(),
            app_id: own_cert.app_id(),
            origin: "https://dispatch.example".into(),
            service_key: current_service.public(),
            generation: 2,
        };

        let naming = id_key.naming_key();
        let policy = Policy::new("sample", &["sample"]);
        let collection = Collection::new("sample", policy.clone());
        let coll_id = collection.id(&id_key.public(), &naming);
        let key = naming.record_key(&coll_id, b"k", &policy).unwrap();
        let blind = naming.record_blind(&coll_id, b"k");
        let scope_key = id_key.scope_key(1, &policy.read_scope);
        let wrong_key = id_key.scope_key(2, &policy.read_scope);

        let seal_put = |raw: &[u8], sk: &[u8; 32], epoch: u64| RecordPut {
            key,
            collection: coll_id,
            policy: policy.clone(),
            expected_version: RecordVersion::NONE,
            value_sealed: SealedValue::seal(
                sk,
                &id_key.public(),
                epoch,
                &policy.read_scope,
                &key,
                raw,
            )
            .unwrap(),
            id_inputs: IdInputs { blinded_key: blind },
        };

        // 1. `open_value` covers KeyNotHeld, Value, Deleted, and wrong-key decryption failure.
        let empty_keys = ScopeKeys::default();
        let put_val = seal_put(br#"{"ok":1}"#, &scope_key, 1);
        assert_eq!(
            open_value(&empty_keys, &id_key.public(), &put_val),
            Some(RecordContent::Unreadable(Unopened::KeyNotHeld {
                data_epoch: 1
            }))
        );
        let scope_keys = ScopeKeys::derive_range(&id_key, &["sample".into()], 1, 1);
        assert_eq!(
            open_value(&scope_keys, &id_key.public(), &put_val),
            Some(RecordContent::Value(br#"{"ok":1}"#.to_vec()))
        );
        let put_del = seal_put(b"", &scope_key, 1);
        assert_eq!(
            open_value(&scope_keys, &id_key.public(), &put_del),
            Some(RecordContent::Deleted)
        );
        let put_bad_ct = seal_put(br#"{"bad":1}"#, &wrong_key, 1);
        assert_eq!(open_value(&scope_keys, &id_key.public(), &put_bad_ct), None);

        // 2. `date_write_evidence`: current-key proof, chain contradiction, earlier-key proof,
        // stub item_hash mismatch, and stub overriding proof version/time.
        let sign_op = |generation: u64| {
            SignedOp::sign(
                &other_keys,
                OpBody {
                    identity: id_key.public(),
                    app_id: Some(other_keys.app_id_bytes()),
                    generation,
                    batch: BatchRef {
                        id: [3; 16],
                        count: 1,
                    },
                    conditions: Vec::new(),
                    kind: OpKind::RecordPut(put_val.clone()),
                },
            )
            .unwrap()
        };
        let signed_op = sign_op(2);
        let item_hash = signed_op.item_hash().unwrap();

        let make_proof =
            |signer: &IdentityKey, generation: u64, seq: u64, time: u64, hash: [u8; 32]| {
                let env = ChainEnvelope {
                    chain_version: CHAIN_VERSION,
                    generation,
                    seq,
                    prev_chain_hash: [0; 32],
                    server_time: time,
                    item_type: ItemType::Op,
                    item_hash: hash,
                    batch: Some(BatchRef {
                        id: [3; 16],
                        count: 1,
                    }),
                };
                let stub = Stub::of(&env);
                let proof_body = ProofBody::new(
                    stub,
                    b64(&key),
                    &ProofState::Record {
                        version: RecordVersion::new(generation, seq),
                        deleted: false,
                        revision: ApplicationRef {
                            generation,
                            seq,
                            item_hash: hash,
                        },
                    },
                );
                TransitionProof::sign(signer, &id_key.public(), proof_body).unwrap()
            };
        let proof_curr = make_proof(&current_service, 2, 5, 1_500, item_hash);
        let base_evidence = Evidence {
            op: signed_op.signed(),
            cert: None,
            proof: Some(proof_curr.signed()),
            stub: None,
            view_version: None,
            view_revision: None,
            current_at: CurrentAt::Local,
            observation: ObservationSource::Applied,
        };
        let dated =
            date_write_evidence(&base_evidence, &signed_op, item_hash, &own_doc, &meta, None)
                .unwrap();
        assert_eq!(dated.time, Some(1_500));
        assert_eq!(dated.proven, Some(RecordVersion::new(2, 5)));
        assert!(dated.proof.is_some());

        let chain = ChainView::anchored(2, 5, [0xEE; 32]);
        assert!(
            date_write_evidence(
                &base_evidence,
                &signed_op,
                item_hash,
                &own_doc,
                &meta,
                Some(&chain),
            )
            .is_err()
        );

        let op_gen1 = sign_op(1);
        let hash_gen1 = op_gen1.item_hash().unwrap();
        let proof_earlier = make_proof(&earlier_service, 1, 5, 1_200, hash_gen1);
        let earlier_ev = Evidence {
            op: op_gen1.signed(),
            proof: Some(proof_earlier.signed()),
            ..base_evidence
        };
        let dated_earlier =
            date_write_evidence(&earlier_ev, &op_gen1, hash_gen1, &own_doc, &meta, None).unwrap();
        assert_eq!(dated_earlier.time, Some(1_200));
        assert_eq!(dated_earlier.proven, None);
        assert!(dated_earlier.proof.is_some());

        let bad_stub = ChainEnvelope {
            chain_version: CHAIN_VERSION,
            generation: 2,
            seq: 6,
            prev_chain_hash: [0; 32],
            server_time: 1_900,
            item_type: ItemType::Op,
            item_hash: [0x99; 32],
            batch: Some(BatchRef {
                id: [3; 16],
                count: 1,
            }),
        };
        assert!(
            date_write_evidence(
                &Evidence {
                    stub: Some(&bad_stub),
                    ..base_evidence
                },
                &signed_op,
                item_hash,
                &own_doc,
                &meta,
                None,
            )
            .is_err()
        );

        let good_stub = ChainEnvelope {
            item_hash,
            ..bad_stub
        };
        let stub_dated = date_write_evidence(
            &Evidence {
                stub: Some(&good_stub),
                ..base_evidence
            },
            &signed_op,
            item_hash,
            &own_doc,
            &meta,
            None,
        )
        .unwrap();
        assert_eq!(stub_dated.time, Some(1_900));
        assert_eq!(stub_dated.proven, Some(RecordVersion::new(2, 6)));
        assert!(stub_dated.proof.is_none());

        // 3. `peek_write_target` and `missing_writer_certs` classification.
        let store = StoreHandle::inline(Arc::new(MemoryStore::new()));
        let reader = Reader::new("client/accept-test", store);
        let checked = CheckedWrites::default();
        let protocols =
            ProtocolSet::new(vec![Arc::new(DecisionProtocol::simple(collection.clone()))]).unwrap();
        let records = RecordStore::new(
            &reader, &meta, &own_doc, &naming, &own_cert, &checked, &protocols,
        );
        let target = peek_write_target(
            &records,
            &base_evidence,
            Some(ExpectedRecord {
                key: &key,
                collection: &collection,
                natural_key: Some(b"k"),
                unconfirmed_identity: None,
            }),
        )
        .unwrap();
        assert_eq!(target.writer, other_cert.app_id());
        assert_eq!(target.natural_key, Some(b"k".as_slice()));

        let wrong_key_bytes = [0xAA; 32];
        assert!(
            peek_write_target(
                &records,
                &base_evidence,
                Some(ExpectedRecord::at(&wrong_key_bytes, &collection)),
            )
            .is_none()
        );

        // Listed or removed writer without a view cert -> `Unheld`; with a view cert or unlisted
        // writer -> `Ignored`.
        assert!(matches!(
            missing_writer_certs(&own_doc, &target, &base_evidence),
            Refused::Unheld(_)
        ));
        assert!(matches!(
            missing_writer_certs(
                &own_doc,
                &target,
                &Evidence {
                    cert: Some(other_cert.signed()),
                    ..base_evidence
                },
            ),
            Refused::Ignored
        ));
        let removed_target = WriteTarget {
            writer: removed_cert.app_id(),
            ..target
        };
        assert!(matches!(
            missing_writer_certs(&own_doc, &removed_target, &base_evidence),
            Refused::Unheld(_)
        ));
        let unlisted_target = WriteTarget {
            writer: unlisted_keys.app_id_bytes(),
            ..removed_target
        };
        assert!(matches!(
            missing_writer_certs(&own_doc, &unlisted_target, &base_evidence),
            Refused::Ignored
        ));
    }

    #[test]
    fn test_evaluate_predecessor_and_regression_without_app_or_host_callbacks() {
        let id_key = IdentityKey::from_secret([31; 32]);
        let own_keys = AppKeys::from_secrets([32; 32], [33; 32]);
        let other_keys = AppKeys::from_secrets([34; 32], [35; 32]);
        let own_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                own_keys.signing_public(),
                own_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let other_cert = AppCert::issue(
            &id_key,
            AppCertBody::new(
                id_key.public(),
                other_keys.signing_public(),
                other_keys.bundle_public(),
                vec!["sample".into()],
                &[],
                100,
                10_000,
            ),
        )
        .unwrap();
        let naming = id_key.naming_key();
        let policy = Policy::new("sample", &["sample"]);
        let collection = Collection::new("sample", policy.clone());
        let coll_id = collection.id(&id_key.public(), &naming);
        let blind = naming.record_blind(&coll_id, b"pred-key");
        let key = naming.record_key(&coll_id, b"pred-key", &policy).unwrap();
        let scope_key = id_key.scope_key(1, &policy.read_scope);
        let meta_gen1 = Meta {
            identity: id_key.public(),
            app_id: own_cert.app_id(),
            origin: "https://dispatch.example".into(),
            service_key: [9; 32],
            generation: 1,
        };
        let meta_gen2 = Meta {
            generation: 2,
            ..meta_gen1.clone()
        };

        let make_accepted = |writer_keys: &AppKeys,
                             writer_cert: &AppCert,
                             op_gen: u64,
                             seq: u64,
                             expected_version: RecordVersion,
                             json: &[u8],
                             conditions: Vec<Condition>,
                             content: RecordContent| {
            let value_sealed = SealedValue::seal(
                &scope_key,
                &id_key.public(),
                1,
                &policy.read_scope,
                &key,
                json,
            )
            .unwrap();
            let put = RecordPut {
                key,
                collection: coll_id,
                policy: policy.clone(),
                expected_version,
                value_sealed,
                id_inputs: IdInputs { blinded_key: blind },
            };
            let op = SignedOp::sign(
                writer_keys,
                OpBody {
                    identity: id_key.public(),
                    app_id: Some(writer_keys.app_id_bytes()),
                    generation: op_gen,
                    batch: BatchRef {
                        id: [7; 16],
                        count: 1,
                    },
                    conditions,
                    kind: OpKind::RecordPut(put),
                },
            )
            .unwrap();
            let item_hash = op.item_hash().unwrap();
            let version = RecordVersion::new(op_gen, seq);
            let applied = ApplicationRef {
                generation: op_gen,
                seq,
                item_hash,
            };
            Accepted {
                blinded_key: blind,
                key,
                collection: collection.clone(),
                op: op.signed().clone(),
                cert: writer_cert.clone(),
                write: FollowedWrite {
                    version: WriteVersion {
                        version,
                        authenticated: true,
                        expected_version,
                    },
                    applied,
                    proof: None,
                    written_at_ms: Some(500),
                    named: false,
                    deleted: json.is_empty(),
                    delete: None,
                },
                placement: Placement {
                    content: Order::Newer,
                    base: Order::Newer,
                    selects_base: true,
                    at: Some(position(op_gen, seq)),
                    historical: None,
                    upload_version: None,
                },
                time: Some(500),
                writer: writer_cert.app_id(),
                current_at: CurrentAt::Answer(version),
                observation: ObservationSource::Applied,
                covers_uploads: true,
                content,
                doubtful: false,
            }
        };

        let proto = DecisionProtocol::simple(collection.clone());
        let seen_bases = Arc::clone(&proto.seen_bases);
        let protocols = ProtocolSet::new(vec![Arc::new(proto)]).unwrap();

        let base_acc = make_accepted(
            &other_keys,
            &other_cert,
            1,
            5,
            RecordVersion::NONE,
            br#"{"v":1}"#,
            Vec::new(),
            RecordContent::Value(br#"{"v":1}"#.to_vec()),
        );
        let held_live = base_acc.into_held(position(1, 5), None);

        // 1. Exact predecessor match vs mismatched RecordCurrent vs conflicting RecordCurrents.
        let matching_cond = Condition::RecordCurrent {
            key,
            revision: held_live.applied,
            deleted: false,
        };
        let wrong_cond = Condition::RecordCurrent {
            key,
            revision: ApplicationRef {
                generation: 1,
                seq: 5,
                item_hash: [0xAB; 32],
            },
            deleted: false,
        };
        let acc_exact = make_accepted(
            &other_keys,
            &other_cert,
            1,
            6,
            RecordVersion::new(1, 5),
            br#"{"v":2}"#,
            vec![matching_cond],
            RecordContent::Value(br#"{"v":2}"#.to_vec()),
        );
        let v = evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_exact,
            Some(&held_live),
            None,
            QualifiedMark::None,
            None,
            false,
            None,
        );
        assert!(v.regression.is_none());
        assert!(seen_bases.lock().unwrap().pop().unwrap().held);

        let acc_mismatch = make_accepted(
            &other_keys,
            &other_cert,
            1,
            6,
            RecordVersion::new(1, 5),
            br#"{"v":2}"#,
            vec![wrong_cond],
            RecordContent::Value(br#"{"v":2}"#.to_vec()),
        );
        evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_mismatch,
            Some(&held_live),
            None,
            QualifiedMark::None,
            None,
            false,
            None,
        );
        assert!(!seen_bases.lock().unwrap().pop().unwrap().held);

        let acc_conflicting = make_accepted(
            &other_keys,
            &other_cert,
            1,
            6,
            RecordVersion::new(1, 5),
            br#"{"v":2}"#,
            vec![matching_cond, wrong_cond],
            RecordContent::Value(br#"{"v":2}"#.to_vec()),
        );
        evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_conflicting,
            Some(&held_live),
            None,
            QualifiedMark::None,
            None,
            false,
            None,
        );
        assert!(!seen_bases.lock().unwrap().pop().unwrap().held);

        // 2. Cross-generation upload (`applied.generation > version.generation`) requires exact
        // predecessor with matching `RecordCurrent`.
        let mut held_cross = held_live.clone();
        held_cross.applied = ApplicationRef {
            generation: 2,
            seq: 3,
            item_hash: held_cross.item_hash,
        };
        let acc_cross_no_cond = make_accepted(
            &other_keys,
            &other_cert,
            2,
            4,
            RecordVersion::new(1, 5),
            br#"{"v":3}"#,
            Vec::new(),
            RecordContent::Value(br#"{"v":3}"#.to_vec()),
        );
        evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen2,
            Some(1),
            &acc_cross_no_cond,
            Some(&held_cross),
            None,
            QualifiedMark::None,
            None,
            false,
            None,
        );
        assert!(!seen_bases.lock().unwrap().pop().unwrap().held);

        let acc_cross_exact = make_accepted(
            &other_keys,
            &other_cert,
            2,
            4,
            RecordVersion::new(1, 5),
            br#"{"v":3}"#,
            vec![Condition::RecordCurrent {
                key,
                revision: held_cross.applied,
                deleted: false,
            }],
            RecordContent::Value(br#"{"v":3}"#.to_vec()),
        );
        evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen2,
            Some(1),
            &acc_cross_exact,
            Some(&held_cross),
            None,
            QualifiedMark::None,
            None,
            false,
            None,
        );
        assert!(seen_bases.lock().unwrap().pop().unwrap().held);

        // 3. `expected_version.is_none()` matches deleted or absent held record, rejects live held.
        let acc_create = make_accepted(
            &other_keys,
            &other_cert,
            1,
            7,
            RecordVersion::NONE,
            br#"{"v":4}"#,
            Vec::new(),
            RecordContent::Value(br#"{"v":4}"#.to_vec()),
        );
        evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_create,
            Some(&held_live),
            None,
            QualifiedMark::None,
            None,
            false,
            None,
        );
        assert!(!seen_bases.lock().unwrap().pop().unwrap().held);

        let mut held_deleted = held_live.clone();
        held_deleted.content = RecordContent::Deleted;
        evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_create,
            Some(&held_deleted),
            None,
            QualifiedMark::None,
            None,
            false,
            None,
        );
        assert!(seen_bases.lock().unwrap().pop().unwrap().held);

        evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_create,
            None,
            None,
            QualifiedMark::None,
            None,
            false,
            None,
        );
        assert!(seen_bases.lock().unwrap().pop().unwrap().held);

        // 4. Qualification branches: accepted mark, Unqualified, oversized mark, Err(reason).
        let q_ok = evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_exact,
            Some(&held_live),
            None,
            QualifiedMark::from_outcome(Some(Ok(b"mark-1".to_vec())), true),
            None,
            false,
            None,
        );
        assert_eq!(q_ok.marked_value.as_deref(), Some(b"mark-1".as_slice()));
        assert!(q_ok.regression.is_none());
        assert!(!q_ok.name_writer);

        let q_unqualifiable = evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_exact,
            Some(&held_live),
            None,
            QualifiedMark::from_outcome(Some(Ok(b"mark-1".to_vec())), false),
            None,
            false,
            None,
        );
        assert!(q_unqualifiable.marked_value.is_none());
        assert!(q_unqualifiable.regression.is_some());
        assert!(!q_unqualifiable.name_writer);

        let q_oversized = evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_exact,
            Some(&held_live),
            None,
            QualifiedMark::Mark(Ok(vec![b'm'; MAX_SEEN_MARK_BYTES + 1])),
            None,
            false,
            None,
        );
        assert!(q_oversized.marked_value.is_none());
        assert!(q_oversized.regression.is_some());
        assert!(!q_oversized.name_writer);

        let q_err_foreign = evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_exact,
            Some(&held_live),
            None,
            QualifiedMark::Mark(Err("bad mark".into())),
            None,
            false,
            None,
        );
        assert_eq!(q_err_foreign.regression.as_deref(), Some("bad mark"));
        assert!(q_err_foreign.name_writer);

        let acc_own = make_accepted(
            &own_keys,
            &own_cert,
            1,
            8,
            RecordVersion::new(1, 5),
            br#"{"v":5}"#,
            Vec::new(),
            RecordContent::Value(br#"{"v":5}"#.to_vec()),
        );
        let q_err_own = evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_own,
            Some(&held_live),
            None,
            QualifiedMark::Mark(Err("bad own mark".into())),
            None,
            false,
            None,
        );
        assert_eq!(q_err_own.regression.as_deref(), Some("bad own mark"));
        assert!(!q_err_own.name_writer);

        // 5. `own` and history `moved` bypass regression and produce no deletion observation.
        let mut strict_proto = DecisionProtocol::simple(collection.clone());
        strict_proto.regress_always = true;
        strict_proto.history = true;
        let strict_protocols = ProtocolSet::new(vec![Arc::new(strict_proto)]).unwrap();

        let own_bypass = evaluate_predecessor_and_regression(
            &strict_protocols,
            &meta_gen1,
            None,
            &acc_own,
            Some(&held_live),
            None,
            QualifiedMark::None,
            None,
            false,
            None,
        );
        assert!(own_bypass.own);
        assert!(own_bypass.regression.is_none());
        assert!(own_bypass.deletion_observation.is_none());

        let acc_hist_del = make_accepted(
            &other_keys,
            &other_cert,
            1,
            9,
            RecordVersion::new(1, 5),
            b"",
            vec![matching_cond],
            RecordContent::Deleted,
        );
        let moved_bypass = evaluate_predecessor_and_regression(
            &strict_protocols,
            &meta_gen1,
            None,
            &acc_hist_del,
            Some(&held_live),
            None,
            QualifiedMark::None,
            None,
            false,
            Some(999),
        );
        assert!(!moved_bypass.own);
        assert!(moved_bypass.regression.is_none());
        assert!(moved_bypass.deletion_observation.is_none());

        // 6. Repair evidence propagates into `WriteBase`, and foreign non-history deletes select
        // exact vs non-exact predecessors while skipping already-observed identical deletes.
        let repair = RecordRepair {
            key,
            deletion: ApplicationRef {
                generation: 1,
                seq: 4,
                item_hash: [0x44; 32],
            },
            policy: policy.clone(),
            prior_value: br#"{"prior":true}"#.to_vec(),
            held_value: br#"{"v":1}"#.to_vec(),
        };
        evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_exact,
            Some(&held_live),
            None,
            QualifiedMark::None,
            Some(repair.clone()),
            false,
            None,
        );
        assert_eq!(
            seen_bases.lock().unwrap().pop().unwrap().repair,
            Some(repair)
        );

        let del_exact = evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_hist_del,
            Some(&held_live),
            None,
            QualifiedMark::None,
            None,
            false,
            Some(999),
        );
        let obs_exact = del_exact.deletion_observation.unwrap();
        assert!(obs_exact.held);
        assert_eq!(obs_exact.page_time_ms, Some(999));
        let pred_exact = obs_exact.predecessor.unwrap();
        assert!(pred_exact.exact);
        assert!(pred_exact.dated_at_expected);

        let acc_del_stale_base = make_accepted(
            &other_keys,
            &other_cert,
            1,
            10,
            RecordVersion::new(1, 2),
            b"",
            Vec::new(),
            RecordContent::Deleted,
        );
        let del_non_exact = evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_del_stale_base,
            Some(&held_live),
            None,
            QualifiedMark::None,
            None,
            false,
            None,
        );
        let obs_non_exact = del_non_exact.deletion_observation.unwrap();
        assert!(!obs_non_exact.held);
        let pred_non_exact = obs_non_exact.predecessor.unwrap();
        assert!(!pred_non_exact.exact);
        assert!(!pred_non_exact.dated_at_expected);

        let already_deleted = acc_hist_del.clone().into_held(position(1, 9), None);
        let del_dup = evaluate_predecessor_and_regression(
            &protocols,
            &meta_gen1,
            None,
            &acc_hist_del,
            Some(&already_deleted),
            None,
            QualifiedMark::None,
            None,
            false,
            Some(999),
        );
        assert!(del_dup.deletion_observation.is_none());
    }
}
