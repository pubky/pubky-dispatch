//! The body of a recovery upload after a provider loss, and the checks of each uploaded item
//! (Dispatch wire 7.4.14): what the service and the scripted Dispatch both merge.
//!
//! [`UploadBody::parse`] reads the body (`400` for one that doesn't read), and
//! [`UploadBody::check_permissions`] the caller's list permissions (`403` for the whole
//! upload). [`check_upload`] then judges every item, refusing none: an item that fails a
//! check is counted and left out, and what counted is returned for the merge.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::Value;

use super::{EntryProof, UploadVersion, UploadedEntry, UploadedRecord, removed_app_counts};
use crate::chain::{ItemType, SignedHead, TransitionProof};
use crate::claims::{ClaimStatus, ClaimView};
use crate::http::ErrorCode;
use crate::ops::{
    MAX_DENY, OpKind, RecordPut, RecordVersion, Refusal, SignedOp, Writer, check_permission,
    check_shape,
};
use crate::records::{AppCert, IdentityDoc, RemovedApp, RenewedCert};
use crate::scopes::Permission;
use crate::sig::SignedDoc;

/// An uploaded operation (Dispatch wire 7.4.14): the signed operation, its writer's
/// certificate, and the lost service's transition proof when the app kept it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UploadedOp {
    /// The signed operation, with its sealed value.
    pub op: SignedDoc,
    /// Its writer's certificate.
    pub cert: SignedDoc,
    /// The lost service's transition proof of it.
    pub proof: Option<SignedDoc>,
}

/// The `lists` of an upload. A member the body leaves out is `None`: `kept`, an empty
/// array included, ends staged admission (Dispatch spec 12.6 step 2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UploadLists {
    /// Explicitly kept peers.
    pub kept: Option<Vec<[u8; 32]>>,
    /// Deny entries.
    pub deny: Option<Vec<[u8; 32]>>,
}

/// The body of `POST /recovery/upload` after a provider loss (Dispatch wire 7.4.14). A
/// missing member counts as empty, and `lists` as absent.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UploadBody {
    /// An `identity.json` of the lost generation.
    pub lost_identity: Option<SignedDoc>,
    /// `record.put` operations.
    pub records: Vec<UploadedOp>,
    /// Claim entries.
    pub claims: Vec<UploadedOp>,
    /// The lost service's heads.
    pub heads: Vec<SignedHead>,
    /// The lost service's transition proofs.
    pub proofs: Vec<SignedDoc>,
    /// The admission lists.
    pub lists: Option<UploadLists>,
}

fn malformed(why: &str) -> Refusal {
    Refusal::bad_request(format!("Dispatch wire 7.4.14: {why}"))
}

fn array<'a>(body: &'a Value, member: &str) -> Result<&'a [Value], Refusal> {
    match body.get(member) {
        None => Ok(&[]),
        Some(Value::Array(items)) => Ok(items),
        Some(_) => Err(malformed("a member isn't an array")),
    }
}

fn signed(value: &Value) -> Result<SignedDoc, Refusal> {
    SignedDoc::from_strict_value(value).map_err(|_| malformed("a signed document doesn't read"))
}

fn uploaded_op(value: &Value) -> Result<UploadedOp, Refusal> {
    crate::json::reject_unknown_members(value, &["op", "cert", "proof"], "an uploaded op")
        .map_err(|_| malformed("an uploaded op has another member"))?;
    let member = |name: &str| {
        value
            .get(name)
            .ok_or_else(|| malformed("an uploaded op lacks op or cert"))
    };
    Ok(UploadedOp {
        op: signed(member("op")?)?,
        cert: signed(member("cert")?)?,
        proof: value.get("proof").map(signed).transpose()?,
    })
}

fn pubkys(lists: &Value, member: &str) -> Result<Option<Vec<[u8; 32]>>, Refusal> {
    let Some(items) = lists.get(member) else {
        return Ok(None);
    };
    let Value::Array(items) = items else {
        return Err(malformed("a list isn't an array"));
    };
    items
        .iter()
        .map(|item| {
            item.as_str()
                .and_then(|id| crate::enc::pubky_key(id).ok())
                .ok_or_else(|| malformed("a list entry isn't a Pubky ID"))
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

impl UploadBody {
    /// Read the body (Dispatch wire 7.4.14): every member optional, none other allowed.
    ///
    /// # Errors
    ///
    /// `400 bad_request` for a body that doesn't read as the table of Dispatch wire 7.4.14.
    pub fn parse(bytes: &[u8]) -> Result<Self, Refusal> {
        let body: Value =
            crate::json::parse_json(bytes).map_err(|_| malformed("the body isn't JSON"))?;
        if !body.is_object() {
            return Err(malformed("the body isn't an object"));
        }
        let members = [
            "lost_identity",
            "records",
            "claims",
            "heads",
            "proofs",
            "lists",
        ];
        crate::json::reject_unknown_members(&body, &members, "an upload")
            .map_err(|_| malformed("the body has another member"))?;
        let lists = match body.get("lists") {
            None => None,
            Some(lists) => {
                crate::json::reject_unknown_members(lists, &["kept", "deny"], "lists")
                    .map_err(|_| malformed("lists has another member"))?;
                Some(UploadLists {
                    kept: pubkys(lists, "kept")?,
                    deny: pubkys(lists, "deny")?,
                })
            }
        };
        Ok(Self {
            lost_identity: body.get("lost_identity").map(signed).transpose()?,
            records: array(&body, "records")?
                .iter()
                .map(uploaded_op)
                .collect::<Result<_, _>>()?,
            claims: array(&body, "claims")?
                .iter()
                .map(uploaded_op)
                .collect::<Result<_, _>>()?,
            heads: array(&body, "heads")?
                .iter()
                .map(|head| {
                    SignedHead::from_value(head).map_err(|_| malformed("a head doesn't read"))
                })
                .collect::<Result<_, _>>()?,
            proofs: array(&body, "proofs")?
                .iter()
                .map(signed)
                .collect::<Result<_, _>>()?,
            lists,
        })
    }

    /// The caller's permission for its `lists` (Dispatch wire 7.4.14): `kept` needs
    /// `lists.manage`, `deny` `lists.read` or `lists.manage`. The permission is the caller's,
    /// not an item's, so nothing of the upload merges without it.
    ///
    /// # Errors
    ///
    /// `403 permission_missing` for the whole upload.
    pub fn check_permissions(&self, caller: &AppCert) -> Result<(), Refusal> {
        let Some(lists) = &self.lists else {
            return Ok(());
        };
        let manage = caller.has_permission(Permission::ListsManage);
        let read = caller.has_permission(Permission::ListsRead);
        if lists.kept.is_some() && !manage {
            return Err(Refusal::new(
                ErrorCode::PermissionMissing,
                "Dispatch wire 7.4.14: the kept list needs lists.manage",
            ));
        }
        if lists.deny.is_some() && !(manage || read) {
            return Err(Refusal::new(
                ErrorCode::PermissionMissing,
                "Dispatch wire 7.4.14: deny entries need lists.read or lists.manage",
            ));
        }
        Ok(())
    }

    /// Whether the upload ends staged admission once it is accepted: it carries `kept`,
    /// an empty array included, from `caller`, which holds `lists.manage` (Dispatch spec 12.6
    /// step 2). A deny-only upload doesn't.
    pub fn ends_staged_admission(&self, caller: &AppCert) -> bool {
        self.lists.as_ref().is_some_and(|l| l.kept.is_some())
            && caller.has_permission(Permission::ListsManage)
    }
}

/// Whether an upload's deny entries fit the deny list (Dispatch wire 7.4.14 "Lists"). `held` is
/// how many entries the account holds, `uploaded` the upload's deny entries, repeats
/// included, and `is_held` whether the account holds one. A deny entry is never dropped,
/// since a dropped one could admit a peer the uploader's copy denies, so an upload that
/// doesn't fit is refused whole. With H the entries held and U the distinct uploaded
/// entries not held, `over` is H + U - [`MAX_DENY`]. The limit is the same at every service,
/// so an upload within it fits an empty list, and past it the account holds at least `over`
/// entries the upload doesn't carry.
///
/// # Errors
///
/// `400 bad_request` for more than [`MAX_DENY`] distinct uploaded entries, which no list
/// holds; `429 quota_exceeded` with `current` `{ "limit": "deny", "over" }` when H + U is
/// past [`MAX_DENY`].
pub fn check_deny_room(
    held: u64,
    uploaded: &[[u8; 32]],
    is_held: impl Fn(&[u8; 32]) -> bool,
) -> Result<(), Refusal> {
    let distinct: std::collections::BTreeSet<&[u8; 32]> = uploaded.iter().collect();
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    if count(distinct.len()) > MAX_DENY {
        return Err(Refusal::bad_request(
            "Dispatch wire 7.4.14: more distinct deny entries than max_deny",
        ));
    }
    let new = count(distinct.into_iter().filter(|peer| !is_held(peer)).count());
    let over = held.saturating_add(new).saturating_sub(MAX_DENY);
    if over == 0 {
        return Ok(());
    }
    Err(Refusal::new(
        ErrorCode::QuotaExceeded,
        "Dispatch wire 7.4.14: the upload's deny entries don't fit the deny list",
    )
    .with_current(serde_json::json!({ "limit": "deny", "over": over })))
}

/// The number of deny entries that didn't fit, read from the `current` of a recovery
/// upload's `429 quota_exceeded` (Dispatch wire 7.4.14): `None` for any other `current`.
pub fn deny_over(current: &Value) -> Option<u64> {
    if current.get("limit")?.as_str()? != "deny" {
        return None;
    }
    current.get("over")?.as_u64().filter(|over| *over > 0)
}

/// What the account knows that an upload is checked against.
#[derive(Clone, Copy, Debug)]
pub struct UploadContext<'a> {
    /// The account's identity key.
    pub identity: &'a [u8; 32],
    /// The generation declared lost, the `recovery` transition's `recovery_from`.
    pub recovery_from: u64,
    /// The apps the account's newest `identity.json` lists as removed.
    pub removed: &'a [RemovedApp],
    /// The renewal cutoffs in the account's newest identity document (Dispatch wire 7.4.14).
    pub renewed: &'a [RenewedCert],
}

/// An uploaded `record.put` that counted.
#[derive(Clone, Debug, PartialEq)]
pub struct CheckedRecord {
    /// Its members.
    pub put: RecordPut,
    /// The signed operation.
    pub op: SignedDoc,
    /// The writer's certificate it came with.
    pub cert: SignedDoc,
    /// The App ID that signed it.
    pub writer: [u8; 16],
    /// How the merge compares it.
    pub uploaded: UploadedRecord,
}

impl CheckedRecord {
    /// Verify a retained parent's signed documents against the account, key, and
    /// predecessor hash before using the copy for reinstatement (Dispatch wire 7.4.14).
    pub fn verified_parent(
        op: SignedDoc,
        cert: SignedDoc,
        identity: &[u8; 32],
        key: &[u8; 32],
        version: RecordVersion,
        hash: [u8; 32],
    ) -> Option<Self> {
        let writer = AppCert::verify(&cert, identity).ok()?;
        SignedOp::verify_with_cert(&op, &writer, identity).ok()?;
        let parent = Self::from_storage(op, cert, Some(version.version)).ok()?;
        (parent.put.key == *key
            && parent.uploaded.op_hash == hash
            && parent.uploaded.version.version == version)
            .then_some(parent)
    }

    /// Read an operation and certificate already checked on admission, with the exact
    /// version the service established then, if any.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid record address, a missing app writer, or a stored
    /// version that cannot follow the signed base (Dispatch wire 1.5, 7.4.14).
    pub fn from_storage(op: SignedDoc, cert: SignedDoc, exact: Option<u64>) -> crate::Result<Self> {
        let invalid = || crate::Error::Invalid("invalid stored record upload".into());
        let signed = SignedOp::peek(&op).map_err(|_| invalid())?;
        let body = signed.body();
        let OpKind::RecordPut(put) = &body.kind else {
            return Err(invalid());
        };
        put.check_address()?;
        let writer = body.app_id.ok_or_else(invalid)?;
        let bound =
            UploadVersion::bound(body.generation, put.expected_version).ok_or_else(invalid)?;
        let version = match exact {
            Some(n) if n >= bound.version.version => {
                UploadVersion::proved(RecordVersion::new(body.generation, n))
            }
            Some(_) => return Err(invalid()),
            None => bound,
        };
        Ok(Self {
            uploaded: UploadedRecord {
                op_hash: op.doc_hash()?,
                built_on: put.expected_version,
                version,
            },
            put: put.clone(),
            op,
            cert,
            writer,
        })
    }
}

/// The original version and service time established by a matching lost-service receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordDate {
    /// The write's exact source sequence number.
    pub version: u64,
    /// The write's authenticated service time.
    pub time: u64,
}

/// Record changes after matching the upload's evidence against previously admitted writes.
#[derive(Default)]
pub struct ReviewedRecords {
    /// Previously held writes newly dated, then eligible incoming writes in upload order.
    pub records: Vec<CheckedRecord>,
    /// Stored operations whose attached certificate did not authorize their application.
    pub discard: BTreeSet<[u8; 32]>,
    /// Established dates by signed document hash for subsequent uploads.
    pub record_dates: BTreeMap<[u8; 32], RecordDate>,
    /// The upload's unverified count, including newly disqualified writes.
    pub unverified: u64,
    /// The upload's distrusted count, including newly disqualified removed writers.
    pub distrusted: u64,
}

enum RecordRefusal {
    Unverified,
    Distrusted,
}

fn record_grant(
    put: &RecordPut,
    cert: &AppCert,
    time: Option<u64>,
    removed: &[RemovedApp],
    renewed: &[RenewedCert],
) -> Result<(), RecordRefusal> {
    let scoped = put.policy.has_operation_scopes();
    if let Some(app) = removed.iter().find(|app| app.app_id == cert.app_id()) {
        let Some(at) =
            time.filter(|&at| app.standing(&cert.hash(), renewed).counts_for_write_at(at))
        else {
            return Err(RecordRefusal::Distrusted);
        };
        if scoped && !cert.valid_at(at) {
            return Err(RecordRefusal::Unverified);
        }
    } else if scoped && time.is_some_and(|at| !cert.granted_at(at, renewed)) {
        return Err(RecordRefusal::Unverified);
    }
    if !put.allows_writer(cert) {
        return Err(RecordRefusal::Unverified);
    }
    Ok(())
}

/// What counted in an upload, and the counts of what didn't (Dispatch wire 7.4.14 "Answer").
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CheckedUpload {
    /// The record operations that counted, in upload order.
    pub records: Vec<CheckedRecord>,
    /// Writes whose preliminary refusal can change at a previously established time.
    /// Each index counts the admitted writes preceding it.
    pub awaiting_dates: Vec<(usize, CheckedRecord)>,
    /// Preliminary grant-interval failures among the writes awaiting a stored date.
    pub awaiting_unverified: u64,
    /// Verified record receipts for this request only, by record key and signed item hash.
    pub record_proofs: BTreeMap<[u8; 32], HashMap<[u8; 32], TransitionProof>>,
    /// Proven dates for incoming writes refused at their original time.
    pub rejected_dates: BTreeMap<[u8; 32], RecordDate>,
    /// The claim entries that counted, by claim key.
    pub claims: BTreeMap<[u8; 32], Vec<UploadedEntry>>,
    /// The SETTLED claim views among the verified `proofs`, by claim key, the one at the
    /// highest step for each, with its proof's service time: each rebuilds the tombstone of
    /// an obligation the service holds nothing for.
    pub settled: BTreeMap<[u8; 32], (ClaimView, u64)>,
    /// Uploaded items that count for nothing.
    pub unverified: u64,
    /// Removed apps' operations without a proof meeting their cutoffs (Dispatch wire 7.4.14).
    pub distrusted: u64,
    /// The heads that verified.
    pub heads: u64,
    /// The `proofs` entries that verified: the transition's `proofs`.
    pub proofs: u64,
}

impl CheckedUpload {
    /// Incoming writes whose eligibility can change with a stored date, in upload order.
    pub fn record_candidates(&self) -> impl Iterator<Item = &CheckedRecord> {
        let mut admitted = self.records.iter().enumerate().peekable();
        let mut awaiting = self.awaiting_dates.iter().peekable();
        std::iter::from_fn(move || {
            if let Some((before, _)) = awaiting.peek()
                && admitted.peek().is_none_or(|(index, _)| index >= before)
            {
                return awaiting.next().map(|(_, record)| record);
            }
            admitted.next().map(|(_, record)| record)
        })
    }

    fn record_date(&self, op: &SignedOp, put: &RecordPut) -> Option<(RecordVersion, u64)> {
        let proof = self
            .record_proofs
            .get(&put.key)?
            .get(&op.item_hash().ok()?)?;
        proof.check_binds(op).ok()?;
        let version = proved_version(proof, op.body().generation, put.expected_version)?;
        Some((version, proof.envelope().server_time))
    }

    fn dated_grant(
        &self,
        record: &CheckedRecord,
        remembered: &BTreeMap<[u8; 32], RecordDate>,
        removed: &[RemovedApp],
        renewed: &[RenewedCert],
    ) -> crate::Result<Option<(RecordDate, Result<(), RecordRefusal>)>> {
        let hash = &record.uploaded.op_hash;
        let op = SignedOp::peek(&record.op)
            .map_err(|_| crate::Error::Invalid("invalid stored write".into()))?;
        let date = remembered
            .get(hash)
            .or_else(|| self.rejected_dates.get(hash))
            .copied()
            .or_else(|| {
                self.record_date(&op, &record.put)
                    .map(|(v, time)| RecordDate {
                        version: v.version,
                        time,
                    })
            });
        let Some(date) = date else { return Ok(None) };
        let cert = AppCert::verify(&record.cert, &op.body().identity)?;
        Ok(Some((
            date,
            record_grant(&record.put, &cert, Some(date.time), removed, renewed),
        )))
    }

    /// The operation hashes of provisional children whose parent copy is still needed. A receipt can
    /// qualify the child under its held certificate or an incoming copy's certificate.
    /// In either case the proved child supersedes its parent (Dispatch wire 7.4.14).
    ///
    /// # Errors
    ///
    /// Returns an error when a previously admitted child's operation or certificate cannot be read.
    pub fn needed_parents<'a>(
        &self,
        children: impl IntoIterator<Item = &'a CheckedRecord>,
        remembered: &BTreeMap<[u8; 32], RecordDate>,
        removed: &[RemovedApp],
        renewed: &[RenewedCert],
    ) -> crate::Result<BTreeSet<[u8; 32]>> {
        let children: Vec<_> = children.into_iter().collect();
        let mut needed: BTreeSet<_> = children.iter().map(|r| r.uploaded.op_hash).collect();
        for record in children.into_iter().chain(self.record_candidates()) {
            if needed.contains(&record.uploaded.op_hash)
                && matches!(
                    self.dated_grant(record, remembered, removed, renewed)?,
                    Some((_, Ok(())))
                )
            {
                needed.remove(&record.uploaded.op_hash);
            }
        }
        Ok(needed)
    }

    /// Resolve receipts against held writes before comparing any uploads (Dispatch wire 7.4.14).
    /// A receipt can withdraw a provisional write as well as establish its version. A repeat
    /// with another certificate is judged at the same original time.
    ///
    /// # Errors
    ///
    /// Returns an error if an admitted write's stored certificate cannot be verified.
    pub fn review_records<'a>(
        &self,
        held: impl IntoIterator<Item = &'a CheckedRecord>,
        remembered: &BTreeMap<[u8; 32], RecordDate>,
        removed: &[RemovedApp],
        renewed: &[RenewedCert],
    ) -> crate::Result<ReviewedRecords> {
        self.review_available_records(held, remembered, removed, renewed, &BTreeSet::new(), &[])
    }

    /// Judge the upload, omitting inputs whose key needed an unreadable parent.
    /// Their original dates and any proved withdrawal still count (Dispatch wire 7.4.14).
    ///
    /// # Errors
    ///
    /// Returns an error if an admitted write's stored certificate cannot be verified.
    pub fn review_available_records<'a>(
        &self,
        held: impl IntoIterator<Item = &'a CheckedRecord>,
        remembered: &BTreeMap<[u8; 32], RecordDate>,
        removed: &[RemovedApp],
        renewed: &[RenewedCert],
        missing_parents: &BTreeSet<[u8; 32]>,
        uploaded: &[UploadedOp],
    ) -> crate::Result<ReviewedRecords> {
        let mut counted = ReviewedRecords {
            unverified: self.unverified.saturating_sub(self.awaiting_unverified),
            distrusted: self.distrusted.saturating_sub(
                (self.awaiting_dates.len() as u64).saturating_sub(self.awaiting_unverified),
            ),
            record_dates: self.rejected_dates.clone(),
            ..ReviewedRecords::default()
        };
        // Only receipts without an uploaded copy need a separate count (Dispatch wire 7.4.14).
        let mut proof_only: BTreeSet<_> = missing_parents
            .iter()
            .filter_map(|key| self.record_proofs.get(key))
            .flat_map(|proofs| proofs.keys().copied())
            .collect();
        let item_hash = |op: &SignedDoc| SignedOp::peek(op).ok()?.item_hash().ok();
        if !proof_only.is_empty() {
            for item in uploaded.iter().filter_map(|r| item_hash(&r.op)) {
                proof_only.remove(&item);
            }
        }
        // A refused incoming copy supplies the count for the same held operation.
        let mut held_refusals = BTreeMap::new();
        for (record, stored) in held
            .into_iter()
            .map(|r| (r, true))
            .chain(self.record_candidates().map(|r| (r, false)))
        {
            let hash = record.uploaded.op_hash;
            let grant = self.dated_grant(record, remembered, removed, renewed)?;
            if let Some((date, _)) = grant {
                counted.record_dates.insert(hash, date);
            }
            let unavailable = missing_parents.contains(&record.put.key);
            let Some((date, grant)) = grant else {
                if !stored {
                    if distrust_from(removed, &record.writer).is_some() {
                        counted.distrusted += 1;
                    } else if unavailable {
                        counted.unverified += 1;
                    } else {
                        // Taken: an operation installed is counted nowhere else.
                        held_refusals.remove(&hash);
                        counted.records.push(record.clone());
                    }
                }
                continue;
            };
            if let Err(reason) = grant {
                if stored {
                    counted.discard.insert(hash);
                    if let Some(item) = item_hash(&record.op) {
                        proof_only.remove(&item);
                    }
                    if self.rejected_dates.contains_key(&hash) {
                        continue;
                    }
                    held_refusals.insert(hash, reason);
                    continue;
                }
                held_refusals.remove(&hash);
                match reason {
                    RecordRefusal::Unverified => counted.unverified += 1,
                    RecordRefusal::Distrusted => counted.distrusted += 1,
                }
                continue;
            }
            if unavailable {
                if !stored {
                    held_refusals.remove(&hash);
                    counted.unverified += 1;
                }
            } else if !stored || !record.uploaded.version.exact {
                // Taken under a certificate that qualifies: an operation installed is counted
                // nowhere else, whatever a held copy under another certificate failed
                // (Dispatch wire 7.4.14).
                held_refusals.remove(&hash);
                let mut dated = record.clone();
                dated.uploaded.version = UploadVersion::proved(RecordVersion::new(
                    record.uploaded.version.version.generation,
                    date.version,
                ));
                counted.records.push(dated);
            }
        }
        for reason in held_refusals.into_values() {
            match reason {
                RecordRefusal::Unverified => counted.unverified += 1,
                RecordRefusal::Distrusted => counted.distrusted += 1,
            }
        }
        counted.unverified += proof_only.len() as u64;
        Ok(counted)
    }
}

/// The lost generation's service key: the `inbox.service_key` of `lost_identity`, when it
/// verifies for the identity and is of the lost generation (Dispatch wire 7.4.14 "Members by
/// stage").
fn lost_key(body: &UploadBody, cx: &UploadContext<'_>) -> Option<[u8; 32]> {
    let doc = IdentityDoc::verify(body.lost_identity.as_ref()?, cx.identity).ok()?;
    (doc.body().generation == cx.recovery_from).then_some(doc.body().inbox.service_key)
}

/// The version a record proof gives `put`, an operation of `op_generation`: only one of the
/// operation's own generation and above its `expected_version`, as every service applies a
/// write (Dispatch wire 6.2 step 6). Any other counts as no proof.
pub fn proved_version(
    proof: &TransitionProof,
    op_generation: u64,
    built_on: RecordVersion,
) -> Option<RecordVersion> {
    proof.record_revision().ok()?;
    let state = &proof.body().state;
    let version = RecordVersion::new(
        state.get("generation")?.as_u64()?,
        state.get("version")?.as_u64()?,
    );
    (version.generation == op_generation && version > built_on).then_some(version)
}

/// The writer's `distrust_from`, for an app `removed` lists.
fn distrust_from(removed: &[RemovedApp], writer: &[u8; 16]) -> Option<u64> {
    removed
        .iter()
        .find(|r| &r.app_id == writer)
        .map(|r| r.distrust_from)
}

/// An uploaded operation that verified for the identity, with its certificate (Dispatch wire
/// 7.4.14 `unverified`): its certificate verifies, the operation verifies with it, has a
/// shape every service takes (6.4 step 9), and it
/// is of the lost generation or an earlier one. The caller checks its type.
fn verified_op(uploaded: &UploadedOp, cx: &UploadContext<'_>) -> Option<(SignedOp, AppCert)> {
    let cert = AppCert::verify(&uploaded.cert, cx.identity).ok()?;
    let op = SignedOp::verify_with_cert(&uploaded.op, &cert, cx.identity).ok()?;
    let body = op.body();
    let counts = check_shape(body).is_ok() && body.generation <= cx.recovery_from;
    counts.then_some((op, cert))
}

/// A proof signed for the generation the account lost, including when generations share a key.
fn lost_proof(
    signed: &SignedDoc,
    key: &[u8; 32],
    cx: &UploadContext<'_>,
) -> Option<TransitionProof> {
    let proof = TransitionProof::verify(signed, key, cx.identity).ok()?;
    (proof.envelope().generation == cx.recovery_from).then_some(proof)
}

/// A lost-generation proof that binds the uploaded operation.
fn bound_proof(
    signed: &SignedDoc,
    key: &[u8; 32],
    cx: &UploadContext<'_>,
    op: &SignedOp,
) -> Option<TransitionProof> {
    let proof = lost_proof(signed, key, cx)?;
    proof.check_binds(op).is_ok().then_some(proof)
}

/// Judge every item of `body` (Dispatch wire 7.4.14): what counted for the merge, and the
/// counts of what didn't. Nothing here is refused.
pub fn check_upload(body: &UploadBody, cx: &UploadContext<'_>) -> CheckedUpload {
    let mut out = CheckedUpload::default();
    let key = lost_key(body, cx);
    // Heads and `proofs` entries count only with the lost generation's key.
    for head in &body.heads {
        if head.generation == cx.recovery_from
            && key.is_some_and(|key| head.verify(&key, cx.identity).is_ok())
        {
            out.heads += 1;
        } else {
            out.unverified += 1;
        }
    }
    for signed in &body.proofs {
        let Some(proof) = key.and_then(|key| lost_proof(signed, &key, cx)) else {
            out.unverified += 1;
            continue;
        };
        out.proofs += 1;
        if proof.envelope().item_type != ItemType::Op {
            continue;
        }
        if let Ok(view) = ClaimView::from_value(&proof.body().state)
            && view.status == ClaimStatus::Settled
        {
            let at = proof.envelope().server_time;
            let newer = out
                .settled
                .get(&view.claim_key)
                .is_none_or(|(held, _)| view.step > held.step);
            if newer {
                out.settled.insert(view.claim_key, (view, at));
            }
        }
        if proof.record_revision().is_ok()
            && let Ok(key) = crate::enc::unb64_array(&proof.body().object)
        {
            out.record_proofs
                .entry(key)
                .or_default()
                .insert(proof.envelope().item_hash, proof);
        }
    }

    // A receipt dates the signed operation independently of the certificate on this
    // copy. Index the receipts before judging any certificate (Dispatch wire 7.4.14).
    if let Some(key) = key {
        for uploaded in &body.records {
            let Some(signed) = &uploaded.proof else {
                continue;
            };
            let Ok(op) = SignedOp::peek(&uploaded.op) else {
                continue;
            };
            if let OpKind::RecordPut(put) = &op.body().kind
                && let Some(receipt) = bound_proof(signed, &key, cx, &op)
                && proved_version(&receipt, op.body().generation, put.expected_version).is_some()
            {
                out.record_proofs
                    .entry(put.key)
                    .or_default()
                    .insert(receipt.envelope().item_hash, receipt);
            }
        }
    }

    for uploaded in &body.records {
        let Some((op, cert)) = verified_op(uploaded, cx) else {
            if let Ok(op) = SignedOp::peek(&uploaded.op)
                && let OpKind::RecordPut(put) = &op.body().kind
                && let Some((version, time)) = out.record_date(&op, put)
                && let Ok(hash) = uploaded.op.doc_hash()
            {
                out.rejected_dates.insert(
                    hash,
                    RecordDate {
                        version: version.version,
                        time,
                    },
                );
            }
            out.unverified += 1;
            continue;
        };
        let OpKind::RecordPut(put) = &op.body().kind else {
            out.unverified += 1;
            continue;
        };
        let generation = op.body().generation;
        // An operation built on a later generation than its own no service applies.
        let (Some(bound), Ok(op_hash)) = (
            UploadVersion::bound(generation, put.expected_version),
            uploaded.op.doc_hash(),
        ) else {
            out.unverified += 1;
            continue;
        };
        let proof = out.record_date(&op, put);
        let refusal =
            record_grant(put, &cert, proof.map(|(_, at)| at), cx.removed, cx.renewed).err();
        // A refusal a remembered date can still change: under a certificate that grants
        // the write, or a removed writer's write nothing dates here, whose date decides
        // between `distrusted` and `unverified` (Dispatch wire 7.4.14).
        let awaiting_date = refusal.is_some()
            && (put.allows_writer(&cert)
                || (proof.is_none() && distrust_from(cx.removed, &cert.app_id()).is_some()));
        if let Some(reason) = refusal {
            if let Some((version, time)) = proof {
                out.rejected_dates.insert(
                    op_hash,
                    RecordDate {
                        version: version.version,
                        time,
                    },
                );
            }
            match reason {
                RecordRefusal::Unverified => {
                    out.unverified += 1;
                    out.awaiting_unverified += u64::from(awaiting_date);
                }
                RecordRefusal::Distrusted => out.distrusted += 1,
            }
            if !awaiting_date {
                continue;
            }
        }
        let writer = cert.app_id();
        let record = CheckedRecord {
            put: put.clone(),
            op: uploaded.op.clone(),
            cert: uploaded.cert.clone(),
            writer,
            uploaded: UploadedRecord {
                op_hash,
                built_on: put.expected_version,
                version: proof.map_or(bound, |(version, _)| UploadVersion::proved(version)),
            },
        };
        if awaiting_date {
            out.awaiting_dates.push((out.records.len(), record));
        } else {
            out.records.push(record);
        }
    }

    for uploaded in &body.claims {
        let Some((op, cert)) = verified_op(uploaded, cx) else {
            out.unverified += 1;
            continue;
        };
        let OpKind::Claim(fields) = &op.body().kind else {
            out.unverified += 1;
            continue;
        };
        if check_permission(&op.body().kind, Writer::App(&cert)).is_err() {
            out.unverified += 1;
            continue;
        }
        let Ok(entry) = fields.check() else {
            out.unverified += 1;
            continue;
        };
        let proof = key
            .zip(uploaded.proof.as_ref())
            .and_then(|(key, signed)| bound_proof(signed, &key, cx, &op))
            .and_then(|proof| {
                Some(EntryProof {
                    at: proof.envelope().server_time,
                    view: ClaimView::from_value(&proof.body().state).ok()?,
                })
            });
        let writer = cert.app_id();
        if let Some(from) = distrust_from(cx.removed, &writer)
            && !removed_app_counts(proof.as_ref().map(|p| p.at), from)
        {
            out.distrusted += 1;
            continue;
        }
        out.claims
            .entry(entry.claim_key)
            .or_default()
            .push(UploadedEntry {
                entry,
                writer,
                proof,
            });
    }
    out
}

#[cfg(test)]
mod tests;
