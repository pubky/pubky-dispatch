//! The activation (Dispatch wire 10.5): every check the next service makes on an export before
//! it makes it live, in the order the wire format lists them, and the state it then imports.
//!
//! The old service may be faulty or hostile, so the activation takes nothing on its word that
//! the chain or a signature can vouch for: the chain verifies under the old service's key up
//! to the freeze transition; apps' records and receive keys are those the chain holds; every
//! shared record is derived from its signed operation, verified with a certificate of the
//! writer it names, and carries the transition proof of that write; every live claim is
//! replayed from its entries ([`apply_entry`]), each verified the same way, with a proof of
//! its own generation; and the heads and evidence apps uploaded must hold on the import.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value;

use super::manifest::Manifest;
use super::order::check_part_order;
use super::part::{
    AppPart, AttemptState, BatchPart, ChainPart, ClaimEntryPart, ClaimPart, ClaimState,
    ConnectPart, EntryPart, FlagPart, InviteCodePart, KeyBundlePart, Part, PeerFloorPart,
    RecordEntry, TombstoneState,
};
use super::{bad, bad_signature, conflict, conflict_of, doc_refusal, reason};
use crate::admission::PeerEntry;
use crate::chain::{
    ChainEnvelope, ItemType, ServiceTransition, SignedHead, TransitionProof, Verifier, item_hash,
};
use crate::claims::{
    Attempt, Claim, ClaimEntry, ClaimLimits, ClaimStatus, ClaimTally, ClaimType, ClaimView,
    EntryContext, EntryKind, MAX_CLAIM_AGE_MS, Outcome, Pin, RECONCILIATION_MS, apply_entry,
};
use crate::enc::{b64, unb64_array, zbase32_encode};
use crate::http::ErrorCode;
use crate::ops::{OpKind, RecordVersion, Refusal, SignedOp};
use crate::records::{
    AppCert, AppRecord, CLOCK_TOLERANCE_MS, Freeze, IdentityDoc, MAX_CERT_BODY_BYTES,
    ReceiveKeyRecord, check_part_order as check_bundle_ranges, needed_generations,
};
use crate::scopes::Permission;
use crate::shared::RecordState;
use crate::sig::SignedDoc;

/// A head an app uploaded to the next service before the activation, checked with the old
/// service's key at the upload (Dispatch wire 7.4.14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadedHead {
    /// The uploading app.
    pub app_id: [u8; 16],
    /// Its newest signed head.
    pub head: SignedHead,
}

/// A transition proof an app uploaded to the next service as evidence before the activation,
/// checked with the old service's key at the upload (Dispatch wire 7.4.14).
#[derive(Clone, Debug, PartialEq)]
pub struct UploadedProof {
    /// The uploading app.
    pub app_id: [u8; 16],
    /// The proof.
    pub proof: TransitionProof,
}

/// What apps uploaded to the next service before the activation (Dispatch wire 7.4.14, 10.5).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Uploads {
    /// The newest heads apps hold.
    pub heads: Vec<UploadedHead>,
    /// The evidence apps hold.
    pub proofs: Vec<UploadedProof>,
}

/// What the activation compares an export with (Dispatch wire 10.5).
#[derive(Clone, Copy, Debug)]
pub struct Activation<'a> {
    /// The manifest of the import, verified at its start (Dispatch wire 10.4).
    pub manifest: &'a Manifest,
    /// The freeze the import is bound to.
    pub freeze: &'a Freeze,
    /// The `identity.json` the next service was enrolled with; its service key is the old
    /// service's.
    pub enrolled: &'a IdentityDoc,
    /// The next service's trusted time, `None` without it (Dispatch spec 10.1).
    pub now: Option<u64>,
    /// What apps uploaded.
    pub uploads: &'a Uploads,
    /// The App IDs the enrollment named in `revoked_apps` (Dispatch wire 3.7), which stay
    /// tombstones whatever the export carries for them.
    pub revoked_apps: &'a [[u8; 16]],
}

/// An imported app (Dispatch wire 10.3, 10.5): its part, what it carries verified, its stored
/// key bundle parts, and the flags the chain adds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedApp {
    /// The part as read.
    pub part: AppPart,
    /// The verified app record.
    pub record: Option<AppRecord>,
    /// The verified receive key records with their `seq`s, oldest first.
    pub receive_keys: Vec<(ReceiveKeyRecord, u64)>,
    /// The verified renewed certificate and its `seq`.
    pub renewed_cert: Option<(AppCert, u64)>,
    /// The stored key bundle parts, in `first_epoch` order.
    pub key_bundles: Vec<KeyBundlePart>,
    /// Revoked: by its part, a `revoke` transition in the chain, or the enrollment.
    pub revoked: bool,
    /// Departed: by its part or a `leave` transition in the chain.
    pub departed: bool,
}

impl ImportedApp {
    /// Whether the app is a tombstone: a purged app's, or one the enrollment named revoked.
    pub fn is_tombstone(&self) -> bool {
        self.record.is_none() && self.receive_keys.is_empty()
    }
}

/// An imported claim, live or a tombstone (Dispatch wire 10.3, 10.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedClaim {
    /// The claim key.
    pub claim_key: [u8; 32],
    /// The claim: a live claim replayed from its entries, or, rebuilt from uploads, as its
    /// part gives it once each attempt is checked against its entries; a tombstone as its
    /// part gives it.
    pub claim: Claim,
    /// A live claim's entries with their proofs; none for a tombstone.
    pub entries: Vec<ClaimEntryPart>,
}

/// An imported shared record (Dispatch wire 10.3, 10.5): derived from its signed operation.
#[derive(Clone, Debug, PartialEq)]
pub struct ImportedRecord {
    /// The part as read.
    pub part: RecordEntry,
    /// The record's state, from the operation.
    pub state: RecordState,
    /// The verified `record.put` of the current write.
    pub op: SignedOp,
}

/// The state the next service swaps in at the activation (Dispatch wire 10.5 step 4).
#[derive(Clone, Debug, PartialEq)]
pub struct Import {
    /// The manifest hash.
    pub manifest_hash: [u8; 32],
    /// The imported `identity.json`.
    pub identity: IdentityDoc,
    /// The generation g.
    pub generation: u64,
    /// The last `seq` given out, the head's.
    pub seq: u64,
    /// The directory version.
    pub directory_version: u64,
    /// The apps version.
    pub apps_version: u64,
    /// The apps reachable at the import, current with a receive key (Dispatch wire 7.4.10).
    pub reachable: Vec<[u8; 16]>,
    /// `app_added_at` for the reachable apps only, as the meta part gives it: the service
    /// keeps no entry for an app that isn't reachable (Dispatch wire 10.3).
    pub app_added_at: Vec<([u8; 16], u64)>,
    /// The old service's head the import ends at.
    pub head: SignedHead,
    /// The checkpoint the chain parts start after, which the next service signs again with
    /// its own key.
    pub checkpoint: Option<SignedHead>,
    /// The manifest's `last_time`, which the next service's time continues from.
    pub last_time: u64,
    /// The freeze transition's `at`.
    pub freeze_at: u64,
    /// The chain parts, in `seq` order.
    pub chain: Vec<ChainPart>,
    /// The pending inbox entries.
    pub entries: Vec<EntryPart>,
    /// The apps, by App ID.
    pub apps: Vec<ImportedApp>,
    /// The live claims.
    pub claims: Vec<ImportedClaim>,
    /// The tombstones.
    pub tombstones: Vec<ImportedClaim>,
    /// The shared records.
    pub records: Vec<ImportedRecord>,
    /// The batch records, without proofs.
    pub batches: Vec<BatchPart>,
    /// One admission row per peer, including each surviving reason.
    pub admissions: Vec<PeerEntry>,
    /// The deny list.
    pub deny: Vec<[u8; 32]>,
    /// The invite codes.
    pub invite_codes: Vec<InviteCodePart>,
    /// The connect requests, oldest first.
    pub connect: Vec<ConnectPart>,
    /// The flagged senders.
    pub flags: Vec<FlagPart>,
    /// The peers' verified `identity.json` copies.
    pub peers: Vec<IdentityDoc>,
    /// The floors dropped peer copies left.
    pub peer_floors: Vec<PeerFloorPart>,
    /// Each record's divergent uploads, in `index` order.
    pub divergent: Vec<([u8; 32], Vec<SignedDoc>)>,
    /// The generations the imported kept proofs name, the records' and the live claims'
    /// entries', less those the imported `identity.json` declares lost, ascending: the
    /// `proof_generations` the next service derives once it has imported them (Dispatch wire
    /// 3.3, 7.4.12).
    pub proof_generations: Vec<u64>,
}

/// One `chain` part, as the checks keep it.
struct Chained<'a> {
    part: &'a ChainPart,
    envelope: ChainEnvelope,
}

impl Chained<'_> {
    /// The operation the item carries, while its document is kept.
    fn op(&self) -> std::result::Result<Option<SignedOp>, Refusal> {
        match (&self.part.doc, self.part.item_type) {
            (Some(doc), ItemType::Op) => SignedOp::peek(doc).map(Some).map_err(|e| {
                conflict(format!(
                    "Dispatch wire 10.5: the operation at seq {} doesn't read: {}",
                    self.part.seq, e.reason
                ))
            }),
            _ => Ok(None),
        }
    }

    /// The service transition the item carries, while its document is kept.
    fn transition(&self) -> std::result::Result<Option<ServiceTransition>, Refusal> {
        match (&self.part.doc, self.part.item_type) {
            (Some(doc), ItemType::Service) => doc
                .peek::<Value>()
                .and_then(|v| ServiceTransition::from_value(&v))
                .map(Some)
                .map_err(|e| {
                    conflict_of(
                        &format!(
                            "Dispatch wire 10.5: the transition at seq {} doesn't read",
                            self.part.seq
                        ),
                        e,
                    )
                }),
            _ => Ok(None),
        }
    }
}

/// The parts, gathered as the parts of Dispatch wire 10.3 hold them (Dispatch wire 10.5 step 3).
#[derive(Default)]
struct Gathered<'a> {
    chain: Vec<&'a ChainPart>,
    entries: Vec<&'a EntryPart>,
    apps: Vec<(&'a AppPart, Vec<KeyBundlePart>)>,
    claims: Vec<(&'a ClaimPart, Vec<ClaimEntryPart>)>,
    tombstones: Vec<(&'a [u8; 32], &'a TombstoneState)>,
    records: Vec<&'a RecordEntry>,
    batches: Vec<BatchPart>,
    admissions: Vec<PeerEntry>,
    deny: Vec<[u8; 32]>,
    invite_codes: Vec<InviteCodePart>,
    connect: Vec<ConnectPart>,
    flags: Vec<FlagPart>,
    peers: Vec<&'a SignedDoc>,
    peer_floors: Vec<PeerFloorPart>,
    divergent: Vec<([u8; 32], Vec<SignedDoc>)>,
}

fn gather(parts: &[Part]) -> std::result::Result<Gathered<'_>, Refusal> {
    let mut g = Gathered::default();
    for part in parts.iter().skip(1) {
        match part {
            Part::Meta(_) => return Err(bad("Dispatch wire 10.5: a second meta part")),
            Part::Chain(p) => g.chain.push(p),
            Part::Entry(p) => g.entries.push(p),
            Part::App(p) => g.apps.push((p, Vec::new())),
            Part::KeyBundle(p) => match g.apps.last_mut() {
                Some((app, bundles)) if app.app_id == p.app_id => bundles.push(p.clone()),
                _ => {
                    return Err(bad(
                        "Dispatch wire 10.3: a key_bundle part doesn't follow its app's part",
                    ));
                }
            },
            Part::Claim(p) => g.claims.push((p, Vec::new())),
            Part::ClaimEntry(p) => match g.claims.last_mut() {
                Some((claim, entries)) if claim.claim_key == p.claim_key => entries.push(p.clone()),
                _ => {
                    return Err(bad(
                        "Dispatch wire 10.3: a claim_entry part doesn't follow its claim's part",
                    ));
                }
            },
            Part::Tombstone(p) => g.tombstones.push((&p.claim_key, &p.tombstone)),
            Part::Record(p) => g.records.push(p),
            Part::Batch(p) => g.batches.push(*p),
            Part::Admission(p) => g.admissions.push(*p),
            Part::Deny(p) => {
                // Every service holds the same deny limit, so a list over it can't be imported
                // (Dispatch wire 10.3, 9.2).
                if u64::try_from(g.deny.len()).unwrap_or(u64::MAX) >= crate::ops::MAX_DENY {
                    return Err(bad("Dispatch wire 10.3: more deny parts than max_deny"));
                }
                g.deny.push(*p);
            }
            Part::InviteCode(p) => g.invite_codes.push(p.clone()),
            Part::Connect(p) => g.connect.push(*p),
            Part::Flag(p) => g.flags.push(*p),
            Part::Peer(p) => g.peers.push(&p.doc),
            Part::PeerFloor(p) => g.peer_floors.push(*p),
            Part::Divergent(p) => match g.divergent.last_mut() {
                Some((key, uploads)) if *key == p.key => uploads.push(p.upload.clone()),
                _ => g.divergent.push((p.key, vec![p.upload.clone()])),
            },
        }
    }
    for (_, bundles) in &g.apps {
        check_bundle_ranges(bundles.iter().map(|b| (b.first_epoch, b.last_epoch))).map_err(
            |e| {
                bad(format!(
                    "Dispatch wire 10.5: an app's key_bundle parts: {}",
                    reason(e)
                ))
            },
        )?;
    }
    Ok(g)
}

/// The facts of the chain parts the later checks read.
struct ChainFacts<'a> {
    /// The chain parts by `seq`.
    at: BTreeMap<u64, Chained<'a>>,
    /// The verifier after the last part.
    verifier: Verifier,
}

/// Run the activation's checks on an export (Dispatch wire 10.5 steps 2 and 3), in the order the
/// wire format lists them, answering with the first that fails. `parts` are every part of the
/// export, in manifest order ([`Manifest::read_parts`]). Returns the state to swap in.
///
/// # Errors
///
/// `503 unavailable` without trusted time; `400 bad_request`, `401 bad_signature` or `409
/// conflict` by the check that fails, its reason naming the rule.
pub fn activate(cx: &Activation<'_>, parts: &[Part]) -> std::result::Result<Import, Refusal> {
    let Some(now) = cx.now else {
        return Err(Refusal::new(
            ErrorCode::Unavailable,
            "Dispatch wire 10.5 step 2: no trusted time",
        ));
    };
    let m = cx.manifest.body();
    let identity = m.identity;
    let g = m.generation;
    let o_key = cx.enrolled.inbox().service_key;
    if u64::try_from(parts.len()).ok() != Some(m.parts) {
        return Err(bad(
            "Dispatch wire 10.5: the number of parts isn't the manifest's",
        ));
    }
    // The order of Dispatch wire 10.3, meta first and only first.
    check_part_order(parts)?;
    let Some(Part::Meta(meta)) = parts.first() else {
        return Err(bad("Dispatch wire 10.5: the first part isn't meta"));
    };
    let gathered = gather(parts)?;
    // The meta part's identity.json verifies for the identity.
    let doc = IdentityDoc::verify(&meta.identity, &identity).map_err(doc_refusal)?;
    // It has generation g and at least the enrolled version, and is that very document at
    // that version.
    let enrolled = cx.enrolled;
    if doc.generation() != g
        || doc.version() < enrolled.version()
        || (doc.version() == enrolled.version() && doc.hash() != enrolled.hash())
    {
        return Err(conflict(
            "Dispatch wire 10.5: the imported identity.json goes back on the enrolled one",
        ));
    }
    // The head and the checkpoint are the old service's.
    m.head
        .verify(&o_key, &identity)
        .map_err(|e| bad_signature(format!("Dispatch wire 10.5: the head: {}", reason(e))))?;
    if let Some(checkpoint) = &m.checkpoint {
        checkpoint.verify(&o_key, &identity).map_err(|e| {
            bad_signature(format!("Dispatch wire 10.5: the checkpoint: {}", reason(e)))
        })?;
        if checkpoint.generation > g || checkpoint.seq >= m.head.seq {
            return Err(conflict(
                "Dispatch wire 10.5: the checkpoint isn't in generation g or earlier, before the head",
            ));
        }
    }
    if meta.generation != g || meta.seq != m.head.seq {
        return Err(conflict(
            "Dispatch wire 10.5: the meta part's generation or seq isn't the head's",
        ));
    }
    let floor = m.checkpoint.map_or(0, |c| c.seq);
    let facts = check_chain(cx.manifest, &gathered.chain)?;
    let freeze_at = check_freeze_head(cx, &facts, &identity, &o_key)?;
    // The meta part's identity.json is the newest identity item of the chain parts.
    if let Some(newest) = facts
        .at
        .values()
        .rev()
        .find(|c| c.envelope.item_type == ItemType::Identity)
    {
        let bytes = meta.identity.doc_bytes().map_err(doc_refusal)?;
        if newest.envelope.item_hash != item_hash(ItemType::Identity, &bytes) {
            return Err(conflict(
                "Dispatch wire 10.5: the meta part's identity.json isn't the newest identity item",
            ));
        }
    }
    if m.last_time < freeze_at {
        return Err(conflict(
            "Dispatch wire 10.5: last_time is before the freeze transition's at",
        ));
    }
    let ahead = now.saturating_add(CLOCK_TOLERANCE_MS);
    if m.last_time > ahead || freeze_at > ahead {
        return Err(conflict(
            "Dispatch wire 10.5: last_time or the freeze's at is ahead of this service's time",
        ));
    }
    for uploaded in &cx.uploads.heads {
        let h = uploaded.head;
        if h.seq < floor {
            continue;
        }
        if h.seq > m.head.seq || facts.verifier.chain_hash_at(h.seq) != Some(h.chain_hash) {
            return Err(conflict(format!(
                "Dispatch wire 10.5: the head app {} uploaded at seq {} isn't on the imported chain",
                zbase32_encode(&uploaded.app_id),
                h.seq
            )));
        }
    }
    let mut apps = check_apps(&gathered, &facts, &doc, &identity, floor)?;
    let records = check_records(&gathered, &facts, &doc, &apps, cx, floor)?;
    let (claims, tombstones) = check_claims(
        &gathered,
        &ClaimCheck {
            facts: &facts,
            doc: &doc,
            apps: &apps,
            identity,
            o_key,
            generation: g,
            floor,
        },
    )?;
    for entry in &gathered.entries {
        if entry.cert.body_bytes().map_err(doc_refusal)?.len() > MAX_CERT_BODY_BYTES {
            return Err(bad(format!(
                "Dispatch wire 10.5: the inbox entry at seq {} carries a certificate body over {MAX_CERT_BODY_BYTES} bytes",
                entry.seq
            )));
        }
        if entry.seq > meta.seq || facts.at.contains_key(&entry.seq) {
            return Err(conflict(format!(
                "Dispatch wire 10.5: the inbox entry at seq {} isn't at a seq the old service gave an entry",
                entry.seq
            )));
        }
    }
    let batch_ids: HashSet<[u8; 16]> = gathered.batches.iter().map(|b| b.id).collect();
    for chained in facts.at.values() {
        if let Some(batch) = chained.envelope.batch
            && !batch_ids.contains(&batch.id)
        {
            return Err(conflict(format!(
                "Dispatch wire 10.5: the stub at seq {} names a batch without its batch part",
                chained.part.seq
            )));
        }
    }
    check_evidence(cx, &claims, &tombstones, &records)?;
    let peers = gathered
        .peers
        .iter()
        .map(|d| IdentityDoc::verify_named(d).map_err(doc_refusal))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let peer_ids: HashSet<[u8; 32]> = peers.iter().map(IdentityDoc::identity).collect();
    if gathered
        .peer_floors
        .iter()
        .any(|f| peer_ids.contains(&f.identity))
    {
        return Err(bad(
            "Dispatch wire 10.3: a peer_floor beside a peer part of the same identity",
        ));
    }
    // The enrollment's revoked apps stay tombstones (Dispatch wire 10.5 step 4).
    for revoked in cx.revoked_apps {
        match apps.iter_mut().find(|a| &a.part.app_id == revoked) {
            Some(app) => {
                app.record = None;
                app.receive_keys.clear();
                app.renewed_cert = None;
                app.key_bundles.clear();
                app.revoked = true;
            }
            None => apps.push(tombstone_app(*revoked)),
        }
    }
    let proof_generations = kept_generations(&records, &claims, &doc);
    apps.sort_by_key(|a| zbase32_encode(&a.part.app_id));
    let reachable: Vec<[u8; 16]> = apps
        .iter()
        .filter(|a| is_reachable(a, &doc, now))
        .map(|a| a.part.app_id)
        .collect();
    let app_added_at = meta
        .app_added_at
        .iter()
        .filter(|(id, _)| reachable.contains(id))
        .copied()
        .collect();
    Ok(Import {
        manifest_hash: cx.manifest.hash(),
        identity: doc,
        generation: g,
        seq: meta.seq,
        directory_version: meta.directory_version,
        apps_version: meta.apps_version,
        reachable,
        app_added_at,
        head: m.head,
        checkpoint: m.checkpoint,
        last_time: m.last_time,
        freeze_at,
        chain: gathered.chain.iter().map(|c| (*c).clone()).collect(),
        entries: gathered.entries.iter().map(|e| (*e).clone()).collect(),
        apps,
        claims,
        tombstones,
        records,
        batches: gathered.batches,
        admissions: gathered.admissions,
        deny: gathered.deny,
        invite_codes: gathered.invite_codes,
        connect: gathered.connect,
        flags: gathered.flags,
        peers,
        peer_floors: gathered.peer_floors,
        divergent: gathered.divergent,
        proof_generations,
    })
}

/// The generations the kept proofs of an import name (Dispatch wire 3.3, 7.4.12): each record's
/// proof and each live claim's entry proof, less those `doc` declares lost.
fn kept_generations(
    records: &[ImportedRecord],
    claims: &[ImportedClaim],
    doc: &IdentityDoc,
) -> Vec<u64> {
    let generation = |signed: &SignedDoc| {
        TransitionProof::peek(signed)
            .ok()
            .map(|p| p.envelope().generation)
    };
    let of_records: Vec<u64> = records
        .iter()
        .filter_map(|r| r.part.proof.as_ref().and_then(generation))
        .collect();
    let of_entries: Vec<u64> = claims
        .iter()
        .flat_map(|c| &c.entries)
        .filter_map(|e| generation(&e.proof))
        .collect();
    needed_generations(&of_records, &of_entries, doc.body().recovery_from)
}

/// The chain parts (Dispatch wire 10.5): each passes every check an app makes on a stub, from
/// the checkpoint's chain hash or 32 zero bytes, with no previous time right after the
/// checkpoint; its `seq` and item type are its stub's; a part with its document matches its
/// stub; and the chain ends at the head, of generation g.
fn check_chain<'a>(
    manifest: &Manifest,
    chain: &[&'a ChainPart],
) -> std::result::Result<ChainFacts<'a>, Refusal> {
    let m = manifest.body();
    let mut verifier = match &m.checkpoint {
        Some(checkpoint) => Verifier::from_checkpoint(checkpoint),
        None => Verifier::new(1),
    };
    let mut at = BTreeMap::new();
    for part in chain {
        let fail = |why: String| {
            conflict(format!(
                "Dispatch wire 10.5: the chain part at seq {}: {why}",
                part.seq
            ))
        };
        let envelope = verifier.push(&part.stub).map_err(|e| fail(e.to_string()))?;
        if envelope.seq != part.seq || envelope.item_type != part.item_type {
            return Err(fail("its seq or item type isn't its stub's".into()));
        }
        if let Some(doc) = &part.doc {
            let bytes = doc.doc_bytes().map_err(doc_refusal)?;
            Verifier::check_item(&envelope, part.item_type, &bytes)
                .map_err(|e| fail(e.to_string()))?;
        }
        at.insert(part.seq, Chained { part, envelope });
    }
    verifier
        .end_of_feed()
        .map_err(|e| conflict(format!("Dispatch wire 10.5: {e}")))?;
    let (last_seq, last_hash) = verifier.last();
    let ends_in_g = at
        .values()
        .next_back()
        .is_some_and(|c| c.envelope.generation == m.generation);
    if last_seq != m.head.seq
        || last_hash != m.head.chain_hash
        || m.head.generation != m.generation
        || !ends_in_g
    {
        return Err(conflict(
            "Dispatch wire 10.5: the chain doesn't end at the manifest's head, in generation g",
        ));
    }
    Ok(ChainFacts { at, verifier })
}

/// The head is the freeze transition (Dispatch wire 10.5): the last chain part, at the head's
/// `seq`, is a `service` item with its document, a `freeze` transition that verifies with the
/// old service's key and names the manifest's freeze. Returns its `at`.
fn check_freeze_head(
    cx: &Activation<'_>,
    facts: &ChainFacts<'_>,
    identity: &[u8; 32],
    o_key: &[u8; 32],
) -> std::result::Result<u64, Refusal> {
    let fail = |why: &str| {
        Err(conflict(format!(
            "Dispatch wire 10.5: the head isn't the freeze transition: {why}"
        )))
    };
    let m = cx.manifest.body();
    let Some(last) = facts.at.values().next_back() else {
        return fail("no chain part");
    };
    if last.part.seq != m.head.seq || last.part.item_type != ItemType::Service {
        return fail("the last chain part isn't a service item at the head");
    }
    let Some(doc) = &last.part.doc else {
        return fail("its document was dropped");
    };
    let Ok(transition) = ServiceTransition::verify(doc, o_key, identity) else {
        return fail("it doesn't verify with the old service's key");
    };
    match transition {
        ServiceTransition::Freeze {
            freeze_hash, at, ..
        } if freeze_hash == m.freeze_hash && freeze_hash == cx.freeze.hash() => Ok(at),
        ServiceTransition::Freeze { .. } => fail("it names another freeze"),
        _ => fail("it isn't a freeze transition"),
    }
}

/// The apps (Dispatch wire 10.5).
fn check_apps(
    g: &Gathered<'_>,
    facts: &ChainFacts<'_>,
    doc: &IdentityDoc,
    identity: &[u8; 32],
    floor: u64,
) -> std::result::Result<Vec<ImportedApp>, Refusal> {
    let missing = |app: &[u8; 16]| {
        conflict(format!(
            "Dispatch wire 10.5: no app part for app {}",
            zbase32_encode(app)
        ))
    };
    // Indexed once: the parts come from the old service, so lookups stay linear in them.
    let app_parts: HashSet<[u8; 16]> = g.apps.iter().map(|(p, _)| p.app_id).collect();
    let has_part = |app: &[u8; 16]| app_parts.contains(app);
    for listed in &doc.body().apps {
        if !has_part(&listed.app_id) {
            return Err(missing(&listed.app_id));
        }
    }
    // The newest `receive_key.put` the chain parts hold for each app, and the apps whose
    // `leave` or `revoke` the chain holds.
    let mut newest_key: HashMap<[u8; 16], u64> = HashMap::new();
    let mut revoked: HashSet<[u8; 16]> = HashSet::new();
    let mut departed: HashSet<[u8; 16]> = HashSet::new();
    for chained in facts.at.values() {
        if let Some(op) = chained.op()? {
            let body = op.body();
            if let (OpKind::AppPut { .. } | OpKind::ReceiveKeyPut { .. }, Some(app)) =
                (&body.kind, body.app_id)
            {
                if !has_part(&app) {
                    return Err(missing(&app));
                }
                if matches!(body.kind, OpKind::ReceiveKeyPut { .. }) {
                    newest_key.insert(app, chained.part.seq);
                }
            }
        }
        match chained.transition()? {
            Some(ServiceTransition::Revoke { app_id, .. }) => {
                revoked.insert(app_id);
            }
            Some(ServiceTransition::Leave { app_id, .. }) => {
                departed.insert(app_id);
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    for (part, bundles) in &g.apps {
        let app = part.app_id;
        let record = part
            .record
            .as_ref()
            .map(|d| AppRecord::verify(d, identity).map_err(doc_refusal))
            .transpose()?;
        if record.as_ref().is_some_and(|r| r.cert().app_id() != app) {
            return Err(bad(
                "Dispatch wire 10.5: an app part's record is another app's",
            ));
        }
        let mut keys = Vec::new();
        let mut previous: Option<(u64, u64)> = None;
        for (signed, seq) in &part.receive_keys {
            let Some(record) = &record else {
                return Err(bad(
                    "Dispatch wire 10.5: an app part holds receive keys without a record",
                ));
            };
            let key = ReceiveKeyRecord::verify(signed, record.cert()).map_err(doc_refusal)?;
            if previous.is_some_and(|(n, s)| key.n() <= n || *seq <= s) {
                return Err(conflict(
                    "Dispatch wire 10.5: an app's receive keys aren't in increasing n and seq",
                ));
            }
            previous = Some((key.n(), *seq));
            if *seq > floor {
                let chained = facts.at.get(seq).map(Chained::op).transpose()?.flatten();
                let is_item = chained.is_some_and(|op| {
                    op.body().app_id == Some(app)
                        && matches!(&op.body().kind, OpKind::ReceiveKeyPut { record } if record == signed)
                });
                if !is_item {
                    return Err(conflict(format!(
                        "Dispatch wire 10.5: the receive key at seq {seq} isn't that chain item"
                    )));
                }
            }
            keys.push((key, *seq));
        }
        let purged = record.is_none() && doc.listed_cert(&app).is_none();
        if let Some(newest) = newest_key.get(&app)
            && !purged
            && keys.last().map(|(_, seq)| seq) != Some(newest)
        {
            return Err(conflict(
                "Dispatch wire 10.5: an app's last receive key isn't the chain's newest",
            ));
        }
        let renewed_cert = part
            .renewed_cert
            .as_ref()
            .map(|(signed, seq)| {
                let cert = AppCert::verify(signed, identity).map_err(doc_refusal)?;
                if cert.app_id() != app {
                    return Err(bad(
                        "Dispatch wire 10.5: an app part's renewed certificate is another app's",
                    ));
                }
                Ok((cert, *seq))
            })
            .transpose()?;
        for bundle in bundles {
            bundle.bundle.verify(identity, &app).map_err(|e| {
                bad_signature(format!(
                    "Dispatch wire 10.5: a key bundle part: {}",
                    reason(e)
                ))
            })?;
        }
        out.push(ImportedApp {
            part: (*part).clone(),
            record,
            receive_keys: keys,
            renewed_cert,
            key_bundles: bundles.clone(),
            revoked: part.revoked_at_ms.is_some() || revoked.contains(&app),
            departed: part.departed_at_ms.is_some() || departed.contains(&app),
        });
    }
    Ok(out)
}

/// The shared records (Dispatch wire 10.5): each derived from its signed operation, with the
/// proof of its current write.
fn check_records(
    g: &Gathered<'_>,
    facts: &ChainFacts<'_>,
    doc: &IdentityDoc,
    apps: &[ImportedApp],
    cx: &Activation<'_>,
    floor: u64,
) -> std::result::Result<Vec<ImportedRecord>, Refusal> {
    let m = cx.manifest.body();
    let identity = m.identity;
    let invalid_address = || conflict("Dispatch wire 10.5: a shared record has an invalid address");
    let mut divergent_ops = Vec::with_capacity(g.divergent.len());
    let mut wanted_stubs = HashSet::new();
    for (key, uploads) in &g.divergent {
        let mut ops = Vec::with_capacity(uploads.len());
        for upload in uploads {
            let op = SignedOp::peek(upload).map_err(|_| invalid_address())?;
            let OpKind::RecordPut(put) = &op.body().kind else {
                return Err(invalid_address());
            };
            if put.key != *key || put.check_address().is_err() {
                return Err(invalid_address());
            }
            let item = op.item_hash().map_err(|_| {
                bad_signature(
                    "Dispatch wire 10.5: a divergent record.put isn't its writer's: its signature doesn't decode",
                )
            })?;
            let lookup = (item, op.body().generation, op.body().batch);
            wanted_stubs.insert(lookup);
            ops.push((op.body().app_id, lookup));
        }
        divergent_ops.push(ops);
    }
    // Every `record.put` the chain parts hold with its document, by key: its `seq`s. When
    // divergent writes exist, index operation stubs by the identity of their signed operation.
    let mut puts: HashMap<[u8; 32], Vec<u64>> = HashMap::new();
    let mut operation_stubs = HashMap::new();
    for chained in facts.at.values() {
        if chained.envelope.item_type == ItemType::Op
            && let Some(batch) = chained.envelope.batch
        {
            let lookup = (
                chained.envelope.item_hash,
                chained.envelope.generation,
                batch,
            );
            if wanted_stubs.contains(&lookup) {
                operation_stubs
                    .entry(lookup)
                    .or_insert_with(Vec::new)
                    .push(chained);
            }
        }
        if let Some(op) = chained.op()?
            && let OpKind::RecordPut(put) = &op.body().kind
        {
            put.check_address().map_err(|_| invalid_address())?;
            puts.entry(put.key).or_default().push(chained.part.seq);
        }
    }
    // Uploads have already verified their receipts. Index them by the record and
    // signed operation they name so each write examines only its own evidence.
    let mut receipts = HashMap::new();
    for uploaded in &cx.uploads.proofs {
        let proof = &uploaded.proof;
        if let Ok(key) = unb64_array::<32>(&proof.body().object) {
            receipts
                .entry((key, proof.envelope().item_hash))
                .or_insert_with(Vec::new)
                .push(proof);
        }
    }
    let app_certs: HashMap<[u8; 16], &AppCert> = apps
        .iter()
        .filter_map(|app| {
            app.record
                .as_ref()
                .map(|record| (app.part.app_id, record.cert()))
        })
        .collect();
    let mut grants = HashMap::new();
    // A divergent part carries no certificate: use the verified record in the writer's app
    // part, and date the write only with evidence bound to that signed operation.
    for ((key, uploads), ops) in g.divergent.iter().zip(divergent_ops) {
        for (upload, (writer, lookup)) in uploads.iter().zip(ops) {
            let fail =
                |why: &str| conflict(format!("Dispatch wire 10.5: a divergent record.put: {why}"));
            let writer = writer.ok_or_else(|| fail("its operation has no app writer"))?;
            let cert = app_certs
                .get(&writer)
                .copied()
                .ok_or_else(|| fail("no certificate in the writer's app part"))?;
            let not_its_writers = |why: &str| {
                bad_signature(format!(
                    "Dispatch wire 10.5: a divergent record.put isn't its writer's: {why}"
                ))
            };
            let op =
                SignedOp::verify_with_cert(upload, cert, &identity).map_err(|e| match e.code {
                    ErrorCode::BadSignature => {
                        not_its_writers("it doesn't verify with its writer's certificate")
                    }
                    _ => fail(&format!("its operation doesn't verify: {}", e.reason)),
                })?;
            let OpKind::RecordPut(put) = &op.body().kind else {
                return Err(fail("its operation isn't a record.put"));
            };
            if op.body().generation >= m.generation {
                return Err(fail(
                    "its operation is of the manifest generation or a later generation",
                ));
            }
            crate::ops::check_shape(op.body()).map_err(|r| fail(&r.reason))?;
            if crate::recovery::UploadVersion::bound(op.body().generation, put.expected_version)
                .is_none()
            {
                return Err(fail("its operation has no admissible upload version"));
            }
            if !put.allows_writer(cert) {
                return Err(fail(
                    "the writer's certificate lacks the required record scope",
                ));
            }
            let item = lookup.0;
            let stubs: &[&Chained<'_>] = operation_stubs.get(&lookup).map_or(&[], Vec::as_slice);
            let date = divergent_record_time(
                &op,
                put.expected_version,
                item,
                stubs,
                facts,
                floor,
                receipts.get(&(*key, item)).map_or(&[], Vec::as_slice),
            )?;
            let grant = cached_grant(&mut grants, doc, &writer, cert);
            if !divergent_grant_holds(grant, cert, put.policy.has_operation_scopes(), date) {
                return Err(fail(
                    "the writer's certificate was not in force at the write",
                ));
            }
        }
    }
    let lost = |generation: u64| {
        doc.body()
            .recovery_from
            .is_some_and(|lost| generation <= lost)
    };
    let mut out = Vec::new();
    for r in &g.records {
        let fail = |why: &str| conflict(format!("Dispatch wire 10.5: a shared record: {why}"));
        let chained = facts.at.get(&r.seq);
        let in_chain = match chained {
            Some(c) if c.part.item_type == ItemType::Op => c.part.doc.as_ref(),
            _ => None,
        };
        let op_doc = match (&r.op, in_chain) {
            (Some(carried), Some(chain)) if carried != chain => {
                return Err(fail("its op isn't the chain item at its seq"));
            }
            (Some(carried), _) => carried,
            (None, Some(chain)) => chain,
            (None, None) => {
                return Err(fail("op is null and no chain part at its seq carries it"));
            }
        };
        let named = SignedOp::peek(op_doc)
            .map_err(|e| fail(&format!("its operation doesn't read: {}", e.reason)))?;
        let OpKind::RecordPut(put) = &named.body().kind else {
            return Err(fail("its op isn't a record.put"));
        };
        if put.key != r.key {
            return Err(fail("a member isn't its operation's: invalid address"));
        }
        if in_chain.is_none() {
            put.check_address().map_err(|_| invalid_address())?;
        }
        let cert = match &r.cert {
            Some(signed) => AppCert::verify(signed, &identity).map_err(doc_refusal)?,
            None => apps
                .iter()
                .find(|a| a.part.app_id == r.writer)
                .and_then(|a| a.record.as_ref())
                .map(|rec| rec.cert().clone())
                .ok_or_else(|| fail("no certificate: cert is null and the writer has no record"))?,
        };
        // The operation verifies with a certificate of the app it names, and that app is the
        // part's writer: the writer comes from the operation, so the certificate binds it.
        let not_its_writers = |why: &str| {
            bad_signature(format!(
                "Dispatch wire 10.5: a shared record: its operation isn't its writer's: {why}"
            ))
        };
        if named.body().app_id.is_some_and(|app| app != cert.app_id()) {
            return Err(not_its_writers("its certificate is another app's"));
        }
        let op =
            SignedOp::verify_with_cert(op_doc, &cert, &identity).map_err(|e| match e.code {
                ErrorCode::BadSignature => {
                    not_its_writers("it doesn't verify with its writer's certificate")
                }
                _ => fail(&format!("its operation doesn't verify: {}", e.reason)),
            })?;
        if op.body().app_id != Some(r.writer) {
            return Err(fail("a member isn't its operation's: its writer"));
        }
        // A write at a permanent policy keeps its rule, by its own generation (Dispatch wire
        // 6.2, 10.5): an O that applied a delete it must refuse can't pass it on.
        crate::ops::check_permanent(put, op.body().generation).map_err(|r| fail(&r.reason))?;
        let deleted = put.value_sealed.looks_like_delete();
        if !put.allows_writer(&cert) {
            return Err(fail(
                "the writer's certificate lacks the required record scope",
            ));
        }
        let size = if deleted {
            0
        } else {
            u64::try_from(put.value_sealed.ct.len()).unwrap_or(u64::MAX)
        };
        let generation = op.body().generation;
        if r.collection != put.collection
            || r.read_scope != put.policy.read_scope
            || r.write_scopes != put.policy.write_scopes
            || r.deleted != deleted
            || r.size != size
            || r.generation != generation
            || generation > m.generation
        {
            return Err(fail("a member isn't its operation's"));
        }
        if RecordVersion::new(r.generation, r.version) <= put.expected_version {
            return Err(fail("its version is not above the signed base"));
        }
        let key_puts = puts.get(&r.key).map(Vec::as_slice).unwrap_or_default();
        if r.from_upload {
            if generation >= m.generation {
                return Err(fail(
                    "a record from an upload isn't of an earlier generation",
                ));
            }
            match chained {
                Some(c) => {
                    let listed = match c.transition()? {
                        Some(ServiceTransition::Upload { changes, .. }) => changes
                            .get("records")
                            .and_then(Value::as_array)
                            .is_some_and(|keys| {
                                keys.iter().any(|k| k.as_str() == Some(&b64(&r.key)))
                            }),
                        // The transition's document was dropped: the stub alone vouches.
                        None => c.part.doc.is_none() && c.part.item_type == ItemType::Service,
                        Some(_) => false,
                    };
                    if !listed {
                        return Err(fail("the upload transition at its seq doesn't list it"));
                    }
                }
                None if r.seq > floor => {
                    return Err(fail("no upload transition at its seq"));
                }
                None => {}
            }
        } else if m.checkpoint.is_some() && r.seq <= floor {
            if r.version > floor || !key_puts.is_empty() {
                return Err(fail(
                    "a write at or behind the checkpoint isn't one no chain part covers",
                ));
            }
        } else {
            let in_g = chained.is_some_and(|c| c.envelope.generation == generation);
            if in_chain != Some(op_doc)
                || !in_g
                || r.version != r.seq
                || key_puts.iter().any(|s| *s > r.seq)
            {
                return Err(fail(
                    "a write after the checkpoint isn't the full chain item at its seq, the newest",
                ));
            }
        }
        let scoped = put.policy.has_operation_scopes();
        let proof = check_record_proof(
            r,
            &op,
            cx,
            doc,
            lost(generation),
            facts.verifier.chain_hash_at(r.seq),
        )?;
        let item = op.item_hash().map_err(doc_refusal)?;
        let date = proved_record_time(
            r,
            &op,
            item,
            facts,
            floor,
            proof.as_ref(),
            receipts.get(&(r.key, item)).map_or(&[], Vec::as_slice),
        )?;
        if scoped
            && date.is_some()
            && !record_grant_holds(
                cached_grant(&mut grants, doc, &r.writer, &cert),
                &cert,
                scoped,
                date,
            )
        {
            return Err(fail(
                "the writer's certificate was not in force at the write",
            ));
        }
        out.push(ImportedRecord {
            part: (*r).clone(),
            state: RecordState::after(put, r.generation, r.version),
            op,
        });
    }
    // Every `record.put` the chain parts hold with its document is its key's current write.
    let current_writes: HashMap<[u8; 32], u64> = g.records.iter().map(|r| (r.key, r.seq)).collect();
    for (key, seqs) in &puts {
        let current = current_writes.get(key).copied();
        if seqs.iter().any(|s| Some(*s) != current) {
            return Err(conflict(
                "Dispatch wire 10.5: a record.put the chain parts hold isn't its key's current write",
            ));
        }
    }
    Ok(out)
}

#[derive(Clone, Copy)]
struct GrantFacts {
    standing: crate::records::Standing,
    closed_until: Option<u64>,
}

fn cached_grant(
    cache: &mut HashMap<([u8; 16], [u8; 32]), GrantFacts>,
    doc: &IdentityDoc,
    writer: &[u8; 16],
    cert: &AppCert,
) -> GrantFacts {
    *cache
        .entry((*writer, cert.hash()))
        .or_insert_with(|| GrantFacts {
            standing: doc.standing(writer, &cert.hash()),
            closed_until: crate::records::RenewedCert::closed_until(
                &doc.body().renewed,
                writer,
                &cert.hash(),
            ),
        })
}

/// Whether the writer's certificate grant covers an operation-specific write when its date is
/// authenticated (Dispatch wire 6.2, 7.4.14, 10.5). An undated write still needs its scopes.
fn record_grant_holds(grant: GrantFacts, cert: &AppCert, scoped: bool, date: Option<u64>) -> bool {
    !scoped
        || date.is_none_or(|at| match grant.standing {
            removed @ crate::records::Standing::Removed { .. } => {
                cert.valid_at(at) && removed.counts_for_write_at(at)
            }
            _ => {
                cert.valid_at(at)
                    && grant.closed_until.is_none_or(|until| {
                        crate::records::Standing::RenewedClosed { until }.counts_for_write_at(at)
                    })
            }
        })
}

/// Recovery uploads of a removed writer need an authenticated date under every policy (Dispatch
/// wire 7.4.14). Certificate validity additionally bounds operation-specific writes.
fn divergent_grant_holds(
    grant: GrantFacts,
    cert: &AppCert,
    scoped: bool,
    date: Option<u64>,
) -> bool {
    if let removed @ crate::records::Standing::Removed { .. } = grant.standing {
        return date
            .is_some_and(|at| removed.counts_for_write_at(at) && (!scoped || cert.valid_at(at)));
    }
    record_grant_holds(grant, cert, scoped, date)
}

/// The original write's time across the import and the evidence uploaded before
/// activation (Dispatch wire 10.5). The later upload transition never dates its contents.
fn proved_record_time(
    record: &RecordEntry,
    op: &SignedOp,
    item: [u8; 32],
    facts: &ChainFacts<'_>,
    floor: u64,
    receipt: Option<&TransitionProof>,
    uploaded: &[&TransitionProof],
) -> std::result::Result<Option<u64>, Refusal> {
    let OpKind::RecordPut(put) = &op.body().kind else {
        return Err(conflict(
            "Dispatch wire 10.5: a shared record's operation isn't a record.put",
        ));
    };
    if let Some(receipt) = receipt
        && crate::recovery::proved_version(receipt, op.body().generation, put.expected_version)
            .is_none()
    {
        return Err(conflict(format!(
            "Dispatch wire 10.5: record.proof at seq {} is not above the signed base",
            receipt.envelope().seq
        )));
    }
    let time = facts
        .at
        .get(&record.version)
        .filter(|c| {
            c.envelope.item_type == ItemType::Op
                && c.envelope.generation == record.generation
                && c.envelope.item_hash == item
        })
        .map(|c| c.envelope.server_time)
        .or_else(|| receipt.map(|p| p.envelope().server_time));
    uploaded_record_time(op, put.expected_version, item, facts, floor, time, uploaded)
}

/// A divergent write's original time from matching imported operation stubs and uploaded
/// receipts. Every application must follow its signed base, and repeated stubs must agree on
/// its date (Dispatch wire 6.2, 10.5).
fn divergent_record_time(
    op: &SignedOp,
    built_on: RecordVersion,
    item: [u8; 32],
    stubs: &[&Chained<'_>],
    facts: &ChainFacts<'_>,
    floor: u64,
    uploaded: &[&TransitionProof],
) -> std::result::Result<Option<u64>, Refusal> {
    let mut time = None;
    for chained in stubs {
        if RecordVersion::new(op.body().generation, chained.part.seq) <= built_on {
            return Err(conflict(format!(
                "Dispatch wire 10.5: record evidence at seq {} is not above the signed base",
                chained.part.seq
            )));
        }
        if time.is_some_and(|at| at != chained.envelope.server_time) {
            return Err(off_chain_record(chained.part.seq));
        }
        time = Some(chained.envelope.server_time);
    }
    uploaded_record_time(op, built_on, item, facts, floor, time, uploaded)
}

/// The time established by uploaded evidence of one signed operation, with every receipt bound
/// to that operation and to the imported chain (Dispatch wire 10.5).
fn uploaded_record_time(
    op: &SignedOp,
    built_on: RecordVersion,
    item: [u8; 32],
    facts: &ChainFacts<'_>,
    floor: u64,
    mut time: Option<u64>,
    uploaded: &[&TransitionProof],
) -> std::result::Result<Option<u64>, Refusal> {
    for proof in uploaded {
        check_uploaded_binds(proof, op, item)?;
        if crate::recovery::proved_version(proof, op.body().generation, built_on).is_none() {
            return Err(conflict(format!(
                "Dispatch wire 10.5: record.proof at seq {} is not above the signed base",
                proof.envelope().seq
            )));
        }
        let env = proof.envelope();
        if (env.seq >= floor
            && facts.verifier.chain_hash_at(env.seq) != Some(proof.body().chain.chain_hash))
            || time.is_some_and(|at| at != env.server_time)
        {
            return Err(off_chain_record(env.seq));
        }
        time = Some(env.server_time);
    }
    Ok(time)
}

/// `TransitionProof::check_binds` with the operation's item hash already computed.
fn check_uploaded_binds(
    proof: &TransitionProof,
    op: &SignedOp,
    item: [u8; 32],
) -> std::result::Result<(), Refusal> {
    let body = op.body();
    let env = proof.envelope();
    if env.item_type != ItemType::Op || env.item_hash != item {
        return Err(conflict(
            "Dispatch wire 10.5: Dispatch wire 6.5: the proof's stub isn't the operation's",
        ));
    }
    if env.batch != Some(body.batch) || env.generation != body.generation {
        return Err(conflict(
            "Dispatch wire 10.5: Dispatch wire 6.6: the proof's stub isn't in the operation's batch",
        ));
    }
    if body.kind.proof_object(body.app_id.as_ref()).as_deref() != Some(proof.body().object.as_str())
    {
        return Err(conflict(
            "Dispatch wire 10.5: Dispatch wire 6.5: the proof names another object",
        ));
    }
    if let OpKind::RecordPut(put) = &body.kind {
        proof
            .record_revision()
            .map_err(|e| conflict(format!("Dispatch wire 10.5: {e}")))?;
        if proof.body().state.get("deleted").and_then(Value::as_bool)
            != Some(put.value_sealed.looks_like_delete())
        {
            return Err(conflict(
                "Dispatch wire 10.5: Dispatch wire 6.5: the record state doesn't describe its write",
            ));
        }
    }
    Ok(())
}

fn off_chain_record(seq: u64) -> Refusal {
    conflict(format!(
        "Dispatch wire 10.5: record.proof at seq {seq} is not on the imported chain"
    ))
}

/// A record's proof (Dispatch wire 10.5): every part but one from a recovery upload carries the
/// proof of its current write, and an upload's carries none; the proof names that write and
/// verifies with that generation's service key, the old service's for g, else the one the
/// imported `identity.json` lists. A generation that document declares lost dates nothing,
/// so its supplied receipt can be carried without using it to date the write.
fn check_record_proof(
    r: &RecordEntry,
    op: &SignedOp,
    cx: &Activation<'_>,
    doc: &IdentityDoc,
    lost: bool,
    chain_hash: Option<[u8; 32]>,
) -> std::result::Result<Option<TransitionProof>, Refusal> {
    let m = cx.manifest.body();
    let fail = |why: &str| conflict(format!("Dispatch wire 10.5: a shared record: {why}"));
    let signed = match (r.from_upload, &r.proof) {
        (true, Some(_)) => {
            return Err(fail(
                "a record taken from a recovery upload carries a proof",
            ));
        }
        (true, None) => return Ok(None),
        (false, None) if lost => return Ok(None),
        (false, None) => return Err(fail("no proof of its current write")),
        (false, Some(signed)) => signed,
    };
    let proof = TransitionProof::peek(signed)
        .map_err(|e| fail(&format!("its proof doesn't read: {}", reason(e))))?;
    let env = proof.envelope();
    let state = &proof.body().state;
    let shows = |member: &str| state.get(member).and_then(Value::as_u64);
    let item = op.item_hash().map_err(doc_refusal)?;
    if env.item_type != ItemType::Op
        || env.item_hash != item
        || env.seq != r.seq
        || env.generation != op.body().generation
        || proof.body().object != b64(&r.key)
        || shows("generation") != Some(r.generation)
        || shows("version") != Some(r.version)
    {
        return Err(fail("its proof isn't the proof of its current write"));
    }
    proof
        .check_binds(op)
        .map_err(|_| fail("its proof doesn't bind the current application"))?;
    if chain_hash.is_some_and(|hash| hash != proof.body().chain.chain_hash) {
        return Err(off_chain_record(env.seq));
    }
    let key = if env.generation == m.generation {
        Some(cx.enrolled.inbox().service_key)
    } else {
        doc.service_key_of(env.generation)
    };
    match key {
        Some(key) => TransitionProof::verify(signed, &key, &m.identity)
            .map(Some)
            .map_err(|_| {
                fail(&format!(
                    "its proof doesn't verify with generation {}'s service key",
                    env.generation
                ))
            }),
        None if lost => Ok(None),
        None => Err(fail(&format!(
            "its proof names generation {}, which the identity.json doesn't list",
            env.generation
        ))),
    }
}

/// The replay context: what an entry was applied against isn't known at the import, so no
/// limit refuses and no owner counts as current. The proofs the old service signed show the
/// state each entry gave, which the replay is compared with.
fn replay_context<'a>(
    writer: [u8; 16],
    now: u64,
    nobody: &'a dyn Fn(&[u8; 16]) -> bool,
) -> EntryContext<'a> {
    EntryContext {
        writer,
        now,
        can_read: false,
        is_current: nobody,
        limits: ClaimLimits {
            max_claims: u64::MAX,
            max_attempts_per_claim: u64::MAX,
            open_attempts_per_app: u64::MAX,
            claim_share_percent: 100,
        },
        tally: ClaimTally::default(),
    }
}

fn to_attempt(a: &AttemptState) -> Attempt {
    Attempt {
        attempt_id: a.attempt_id,
        owner: a.owner,
        outcome: a.outcome,
        opened_at: a.opened_at_ms,
        orphan_after: a.orphan_after_s,
        possibly_duplicate: a.possibly_duplicate,
        duplicate: a.duplicate,
        resolved_by: a.resolved_by,
        from_upload: a.from_upload,
    }
}

/// A live claim's part as a [`Claim`].
fn claim_of(c: &ClaimState) -> std::result::Result<Claim, Refusal> {
    let attempts: Vec<Attempt> = c.attempts.iter().map(to_attempt).collect();
    let current = match c.current {
        None => None,
        Some(id) => Some(
            attempts
                .iter()
                .position(|a| a.attempt_id == id)
                .ok_or_else(|| {
                    conflict(
                        "Dispatch wire 10.5: a claim's current attempt isn't one of its attempts",
                    )
                })?,
        ),
    };
    Ok(Claim {
        step: c.step,
        attempts,
        current,
        settled: c.settled,
        tombstone: false,
        pin: c.pinned_deadline,
        divergent: c.divergent,
        rebuilt: c.rebuilt,
        creator: c.creator,
        last_entry: c.last_entry_ms,
    })
}

/// A view without what depends on when it is read (Dispatch wire 10.5).
fn timeless(mut view: ClaimView) -> ClaimView {
    view.next_possibly_duplicate = false;
    for attempt in &mut view.attempts {
        attempt.orphaned = false;
    }
    view
}

/// What the live claims are checked against (Dispatch wire 10.5).
struct ClaimCheck<'a> {
    /// The chain parts.
    facts: &'a ChainFacts<'a>,
    /// The imported `identity.json`, whose `service_keys` give earlier generations' keys.
    doc: &'a IdentityDoc,
    /// The imported apps, whose records carry the writers' certificates.
    apps: &'a [ImportedApp],
    /// The identity.
    identity: [u8; 32],
    /// The old service's key, generation g's.
    o_key: [u8; 32],
    /// The generation g.
    generation: u64,
    /// The checkpoint's `seq`, 0 without one.
    floor: u64,
}

impl ClaimCheck<'_> {
    /// The certificate an entry's writer was checked against: the part's `cert`, or else the
    /// one the record in the writer's `app` part carries.
    fn writer_cert(
        &self,
        entry: &ClaimEntryPart,
        writer: &[u8; 16],
    ) -> std::result::Result<AppCert, Refusal> {
        match &entry.cert {
            Some(signed) => AppCert::verify(signed, &self.identity).map_err(doc_refusal),
            None => self
                .apps
                .iter()
                .find(|a| &a.part.app_id == writer)
                .and_then(|a| a.record.as_ref())
                .map(|rec| rec.cert().clone())
                .ok_or_else(|| {
                    claim_conflict(
                        "no certificate for an entry's writer: cert is null and the writer's \
                         app part carries no record",
                    )
                }),
        }
    }

    /// An entry's proof, of the generation its signed operation names (`generation`), and
    /// verified with the service key of that generation: the old service's for g, else the
    /// one the imported `identity.json` lists in `service_keys`. A service applies only
    /// operations of its own generation (Dispatch wire 6.4 step 6), so a proof of another
    /// generation is no proof of the entry, whichever key signed it.
    fn entry_proof(
        &self,
        signed: &SignedDoc,
        generation: u64,
    ) -> std::result::Result<TransitionProof, Refusal> {
        let peeked = TransitionProof::peek(signed).map_err(|e| {
            claim_conflict(&format!("an entry's proof doesn't read: {}", reason(e)))
        })?;
        let at = peeked.envelope().generation;
        if at != generation {
            return Err(claim_conflict(&format!(
                "an entry's proof is of generation {at}, not of its operation's generation {generation}"
            )));
        }
        let key = if at == self.generation {
            Some(self.o_key)
        } else if at < self.generation {
            self.doc.service_key_of(at)
        } else {
            None
        };
        let Some(key) = key else {
            return Err(claim_conflict(&format!(
                "an entry's proof names generation {at}, which the identity.json doesn't list"
            )));
        };
        TransitionProof::verify(signed, &key, &self.identity).map_err(|_| {
            claim_conflict(&format!(
                "an entry's proof doesn't verify with generation {at}'s service key"
            ))
        })
    }

    /// One entry of a live claim (Dispatch wire 10.5): its operation is a `claim` of this
    /// identity for this claim at the entry's step, verified with a certificate whose App ID
    /// is the operation's writer and that holds `claims.write`; its proof is of the
    /// operation's generation, verifies with that generation's service key and is that
    /// entry's; after the checkpoint, it is the chain item at its `seq`. Returns the entry,
    /// checked, with its writer and proof.
    fn entry(
        &self,
        key: &[u8; 32],
        entry: &ClaimEntryPart,
    ) -> std::result::Result<(ClaimEntry, [u8; 16], TransitionProof), Refusal> {
        let fail = |why: &str| claim_conflict(why);
        let peeked = SignedOp::peek(&entry.op)
            .map_err(|e| fail(&format!("an entry doesn't read: {}", e.reason)))?;
        let writer = peeked
            .body()
            .app_id
            .ok_or_else(|| fail("an entry without an app"))?;
        let cert = self.writer_cert(entry, &writer)?;
        // The certificate is one of the app the operation names: a certificate in the part
        // is O's word, and the writer comes from the operation itself.
        let not_its_writers = |why: &str| {
            bad_signature(format!(
                "Dispatch wire 10.5: a live claim: an entry's operation isn't its writer's: {why}"
            ))
        };
        if cert.app_id() != writer {
            return Err(not_its_writers("its certificate is another app's"));
        }
        let op =
            SignedOp::verify_with_cert(&entry.op, &cert, &self.identity).map_err(|e| {
                match e.code {
                    ErrorCode::BadSignature => {
                        not_its_writers("it doesn't verify with its writer's certificate")
                    }
                    _ => fail(&format!(
                        "an entry isn't a claim of this identity: {}",
                        e.reason
                    )),
                }
            })?;
        let OpKind::Claim(fields) = &op.body().kind else {
            return Err(fail("an entry isn't a claim entry"));
        };
        if fields.claim_key.as_slice() != key.as_slice() || fields.expected_step != entry.step {
            return Err(fail(
                "an entry isn't a claim of this claim at the entry's step",
            ));
        }
        if op.body().generation > self.generation {
            return Err(fail("an entry of a later generation"));
        }
        if !cert.has_permission(Permission::ClaimsWrite) {
            return Err(fail(
                "an entry's writer's certificate doesn't hold claims.write",
            ));
        }
        let checked = fields
            .check()
            .map_err(|e| fail(&format!("an entry doesn't read: {}", e.reason)))?;
        let proof = self.entry_proof(&entry.proof, op.body().generation)?;
        let env = proof.envelope();
        let item = op.item_hash().map_err(doc_refusal)?;
        if proof.body().object != b64(key)
            || env.item_type != ItemType::Op
            || env.item_hash != item
            || env.seq != entry.seq
            || proof.body().step != entry.step.checked_add(1)
        {
            return Err(fail("an entry's proof isn't that entry's"));
        }
        if entry.seq > self.floor {
            let on_chain = self.facts.at.get(&entry.seq).is_some_and(|c| {
                c.part.stub.chain_hash == proof.body().chain.chain_hash
                    && c.part.doc.as_ref().is_none_or(|d| d == &entry.op)
            });
            if !on_chain {
                return Err(fail("an entry isn't the chain item at its seq"));
            }
        }
        Ok((checked, writer, proof))
    }
}

/// A `409 conflict` naming a live claim's rule of Dispatch wire 10.5.
fn claim_conflict(why: &str) -> Refusal {
    conflict(format!("Dispatch wire 10.5: a live claim: {why}"))
}

/// One live claim's entries, each checked ([`ClaimCheck::entry`]), in order.
type CheckedEntries = Vec<(ClaimEntry, [u8; 16], TransitionProof)>;

/// The live claims and tombstones (Dispatch wire 10.5). Every live claim is replayed from its
/// entries, each checked ([`ClaimCheck::entry`]) and applied in order by the rows of Dispatch
/// wire 6.8 at the time its proof's stub carries: from nothing, the state after each being
/// the state its proof shows ([`replay_live`]); a claim rebuilt from uploads after a
/// provider loss is checked attempt by attempt instead ([`check_rebuilt`]).
fn check_claims(
    g: &Gathered<'_>,
    cx: &ClaimCheck<'_>,
) -> std::result::Result<(Vec<ImportedClaim>, Vec<ImportedClaim>), Refusal> {
    let mut claims = Vec::new();
    for (part, entries) in &g.claims {
        let fail = |why: &str| claim_conflict(why);
        let key = part.claim_key;
        let state = &part.claim;
        // Only a provider loss rebuilds a claim from uploads (Dispatch spec 12.6), and the
        // identity.json keeps the generation it lost from then on.
        if state.rebuilt && cx.doc.body().recovery_from.is_none() {
            return Err(fail(
                "rebuilt from uploads, but the identity.json declares no provider loss",
            ));
        }
        let mut checked: CheckedEntries = Vec::new();
        for entry in entries {
            if checked
                .last()
                .is_some_and(|(last, _, _)| entry.step <= last.expected_step)
            {
                return Err(fail("its entries' steps don't increase"));
            }
            checked.push(cx.entry(&key, entry)?);
        }
        if state.creator != state.attempts.first().map(|a| a.owner) {
            return Err(fail("its creator isn't the owner of its first attempt"));
        }
        let claim = if state.rebuilt {
            check_rebuilt(state, &checked)?
        } else {
            replay_live(&key, state, &checked)?
        };
        claims.push(ImportedClaim {
            claim_key: key,
            claim,
            entries: entries.clone(),
        });
    }
    // Every entry of a live claim that the chain parts hold with its document, from the
    // claim's first entry on, is one of the claim's `claim_entry` parts: O can't leave out an
    // entry, such as the newest, to roll the claim back.
    let live: HashMap<[u8; 32], (Option<u64>, HashSet<u64>)> = claims
        .iter()
        .map(|c| {
            let seqs: HashSet<u64> = c.entries.iter().map(|e| e.seq).collect();
            (c.claim_key, (seqs.iter().min().copied(), seqs))
        })
        .collect();
    for chained in cx.facts.at.values() {
        let Some(op) = chained.op()? else {
            continue;
        };
        let OpKind::Claim(fields) = &op.body().kind else {
            continue;
        };
        let Ok(key) = <[u8; 32]>::try_from(fields.claim_key.as_slice()) else {
            continue;
        };
        let seq = chained.part.seq;
        if let Some((first, seqs)) = live.get(&key)
            && first.is_none_or(|first| seq >= first)
            && !seqs.contains(&seq)
        {
            return Err(claim_conflict(&format!(
                "the claim entry at seq {seq}, which the chain parts hold, isn't one of its claim's entries"
            )));
        }
    }
    let mut tombstones = Vec::new();
    for (key, t) in &g.tombstones {
        if t.creator != t.attempts.first().map(|a| a.owner) {
            return Err(conflict(
                "Dispatch wire 10.5: a tombstone's creator isn't the owner of its first attempt",
            ));
        }
        // Compaction requires a settled claim whose attempts are all final (Dispatch wire 6.8).
        if !t.attempts.iter().any(|a| a.outcome == Outcome::Done) {
            return Err(conflict(
                "Dispatch wire 10.5: a tombstone must hold a done attempt",
            ));
        }
        if !t
            .attempts
            .iter()
            .all(|a| matches!(a.outcome, Outcome::Done | Outcome::Failed))
        {
            return Err(conflict(
                "Dispatch wire 10.5: a tombstone's attempts must all be done or failed",
            ));
        }
        tombstones.push(ImportedClaim {
            claim_key: **key,
            claim: Claim {
                step: t.step,
                attempts: t.attempts.iter().map(to_attempt).collect(),
                current: None,
                settled: true,
                tombstone: true,
                pin: t.deadline_ms.map_or(Pin::NoDeadline, Pin::At),
                divergent: false,
                rebuilt: false,
                creator: t.creator,
                last_entry: t.last_entry_ms,
            },
            entries: Vec::new(),
        });
    }
    Ok((claims, tombstones))
}

/// A claim not rebuilt (Dispatch wire 10.5): replayed from nothing, the state after each entry
/// being the state its proof shows, leaving out what depends on when it is read; its `step`
/// one after its last entry, its `last_entry_ms` that entry's time, and every member the
/// replay's.
fn replay_live(
    key: &[u8; 32],
    state: &ClaimState,
    checked: &CheckedEntries,
) -> std::result::Result<Claim, Refusal> {
    let fail = |why: &str| claim_conflict(why);
    let nobody = |_: &[u8; 16]| false;
    let mut replayed: Option<Claim> = None;
    for (entry, writer, proof) in checked {
        let at = proof.envelope().server_time;
        let rc = replay_context(*writer, at, &nobody);
        let next = apply_entry(replayed.as_ref(), entry, &rc)
            .map_err(|e| fail(&format!("an entry doesn't apply: {}", e.reason)))?;
        let shown = ClaimView::from_value(&proof.body().state)
            .map_err(|_| fail("an entry's proof shows no claim view"))?;
        if timeless(next.view(key, at, &nobody)) != timeless(shown) {
            return Err(fail(
                "an entry's proof doesn't show the state its entry leads to",
            ));
        }
        replayed = Some(next);
    }
    let (Some(claim), Some((last, _, proof))) = (replayed, checked.last()) else {
        return Err(fail("a live claim without entries"));
    };
    if Some(state.step) != last.expected_step.checked_add(1) {
        return Err(fail("its step isn't one after its last entry"));
    }
    if state.creator != claim.creator {
        return Err(fail("its creator isn't the owner of its first attempt"));
    }
    if state.last_entry_ms != Some(proof.envelope().server_time) {
        return Err(fail("its last_entry_ms isn't its last entry's time"));
    }
    same_state(state, &claim)?;
    Ok(claim)
}

/// A claim rebuilt from uploads after a provider loss (Dispatch wire 10.5, Dispatch spec 12.6),
/// checked attempt by attempt, so that where uploads fell between its entries doesn't
/// matter. The export carries no uploads, which merge per attempt and only add attempts or
/// settle; so every attempt the part holds is exactly one of: marked `from_upload`; the one
/// an `attempt` entry of the claim wrote, with the members that entry gives; or kept from a
/// tombstone an upload reopened ([`kept_from_tombstone`]). Each attempt's outcome is the one
/// the latest entry naming it gives (`open` for its `attempt` entry), or, for an attempt
/// marked `from_upload`, `done`, since an uploaded `done` settles an attempt whatever its
/// outcome. An uploaded attempt no entry names keeps its outcome as written, which the
/// uploaded evidence checks. What only uploads change is taken as written (`divergent`,
/// `last_entry_ms`, the pin, `possibly_duplicate`, `duplicate`, and the entries' proof
/// states), within the bounds that hold whatever the order of the uploads: SETTLED exactly
/// when an attempt is `done`, `current` an open attempt the claim holds, and two open
/// attempts divergent.
fn check_rebuilt(
    state: &ClaimState,
    checked: &CheckedEntries,
) -> std::result::Result<Claim, Refusal> {
    let fail = |why: &str| claim_conflict(why);
    if let Some((last, _, _)) = checked.last()
        && state.step <= last.expected_step
    {
        return Err(fail("its step isn't after its last entry"));
    }
    // Each attempt an `attempt` entry wrote, with its writer and time; and the outcome the
    // latest entry naming each attempt gives, with its writer.
    let mut opened: HashMap<[u8; 16], (&ClaimEntry, [u8; 16], u64)> = HashMap::new();
    let mut latest: HashMap<[u8; 16], (Outcome, Option<[u8; 16]>)> = HashMap::new();
    for (entry, writer, proof) in checked {
        let id = entry.attempt_id;
        let outcome = match entry.kind {
            EntryKind::Attempt { .. } => {
                if opened
                    .insert(id, (entry, *writer, proof.envelope().server_time))
                    .is_some()
                {
                    return Err(fail("two attempt entries for one attempt"));
                }
                (Outcome::Open, None)
            }
            EntryKind::Done { .. } => (Outcome::Done, Some(*writer)),
            EntryKind::Failed => (Outcome::Failed, Some(*writer)),
            EntryKind::Unknown => (Outcome::Unknown, Some(*writer)),
        };
        latest.insert(id, outcome);
    }
    if latest
        .keys()
        .any(|id| !state.attempts.iter().any(|a| &a.attempt_id == id))
    {
        return Err(fail("an entry names an attempt the claim doesn't hold"));
    }
    for a in &state.attempts {
        match opened.get(&a.attempt_id) {
            Some((entry, writer, at)) => {
                let EntryKind::Attempt {
                    orphan_after,
                    deadline,
                } = entry.kind
                else {
                    return Err(fail("its state isn't the state its entries give"));
                };
                if a.from_upload
                    || a.owner != *writer
                    || a.opened_at_ms != *at
                    || a.orphan_after_s != orphan_after
                    || a.deadline_ms != deadline
                {
                    return Err(fail(
                        "an attempt isn't the one its attempt entry wrote, marked from_upload or with other members",
                    ));
                }
            }
            None if !a.from_upload => {
                // Kept from a tombstone an upload reopened: compaction removed its entries,
                // so the tombstone's members are taken as written, as a tombstone's are.
                // A tombstone holds only `done` and `failed` attempts and is SETTLED, and the
                // reopened claim stays SETTLED, so what such an attempt holds frees nothing.
                if !kept_from_tombstone(state, a) {
                    return Err(fail(
                        "an attempt neither marked from_upload nor written by an attempt entry, nor kept from a reopened tombstone: not done or failed, or on a claim not SETTLED",
                    ));
                }
                // Compaction removed every entry before the reopening, and the reopened claim,
                // SETTLED, refuses every `attempt` (Dispatch wire 6.8 row 7).
                if !opened.is_empty() {
                    return Err(fail(
                        "an attempt kept from a reopened tombstone beside an attempt entry",
                    ));
                }
            }
            None => {}
        }
        if let Some((outcome, by)) = latest.get(&a.attempt_id) {
            let as_entries = a.outcome == *outcome && a.resolved_by == *by;
            let settled_by_upload = a.from_upload && a.outcome == Outcome::Done;
            if !as_entries && !settled_by_upload {
                return Err(fail(
                    "an attempt's outcome isn't the one its latest entry gives",
                ));
            }
        }
    }
    let done = state.attempts.iter().any(|a| a.outcome == Outcome::Done);
    if state.settled != done {
        return Err(fail("SETTLED isn't the same as an attempt being done"));
    }
    if let Some(id) = state.current
        && !state
            .attempts
            .iter()
            .any(|a| a.attempt_id == id && a.outcome == Outcome::Open)
    {
        return Err(fail("its current attempt isn't an open attempt it holds"));
    }
    let open = state
        .attempts
        .iter()
        .filter(|a| a.outcome == Outcome::Open)
        .count();
    if open > 1 && !state.divergent {
        return Err(fail("two open attempts, but not divergent"));
    }
    claim_of(state)
}

/// Whether an attempt of a rebuilt claim, neither marked `from_upload` nor written by an
/// `attempt` entry, may be one kept from a tombstone an upload reopened (Dispatch wire 10.5,
/// Dispatch spec 12.6 step 3): a tombstone holds only `done` and `failed` attempts and is
/// SETTLED, and nothing makes a SETTLED claim unsettled or a final outcome open again. Such
/// a claim holds no `attempt` entry: compaction removed the entries before the reopening,
/// and a SETTLED claim refuses every `attempt` after it (Dispatch wire 6.8 row 7).
fn kept_from_tombstone(state: &ClaimState, attempt: &AttemptState) -> bool {
    state.settled
        && !attempt.from_upload
        && matches!(attempt.outcome, Outcome::Done | Outcome::Failed)
}

/// The part's claim is the replayed one, member for member, those no claim view shows
/// included, such as each attempt's `deadline_ms`, the pinned deadline, and `from_upload`.
fn same_state(state: &ClaimState, claim: &Claim) -> std::result::Result<(), Refusal> {
    let pinned = claim.pin.deadline();
    if claim.tombstone
        || claim_of(state)? != *claim
        || state.attempts.iter().any(|a| a.deadline_ms != pinned)
    {
        return Err(claim_conflict("its state isn't the state its entries give"));
    }
    Ok(())
}

/// The uploaded evidence (Dispatch wire 10.5, Dispatch spec 12.5 step 3), compared by what the
/// operations signed: a claim a proof shows SETTLED is SETTLED here, live or as a tombstone,
/// unless the old service may have deleted it by `last_time`; a claim a proof shows with an
/// attempt is held with that attempt, at that step or later; a live claim holds each attempt
/// a proof shows of the app that uploaded it with the outcome it shows, unless one of the
/// claim's verified entries after that proof wrote another ([`resolved_after`]), or, for an
/// uploaded attempt of a rebuilt claim, an upload settled it `done`, or the attempt is one a
/// reopened tombstone kept ([`kept_attempt`]), on a claim that stays SETTLED; a record a proof shows at a version is that
/// very write, or one whose signed `expected_version` is that version or later, or a create
/// at a later version, made after the service forgot the record's delete, or absent when
/// that version deletes.
fn check_evidence(
    cx: &Activation<'_>,
    claims: &[ImportedClaim],
    tombstones: &[ImportedClaim],
    records: &[ImportedRecord],
) -> std::result::Result<(), Refusal> {
    let last_time = cx.manifest.body().last_time;
    // Indexed once, so the work stays linear in the uploads and the import.
    let live_claims: HashMap<[u8; 32], &ImportedClaim> =
        claims.iter().map(|c| (c.claim_key, c)).collect();
    let tombstone_claims: HashMap<[u8; 32], &ImportedClaim> =
        tombstones.iter().map(|c| (c.claim_key, c)).collect();
    let held_records: HashMap<[u8; 32], &ImportedRecord> =
        records.iter().map(|r| (r.part.key, r)).collect();
    for uploaded in &cx.uploads.proofs {
        let fail = |what: &str| {
            Err(conflict(format!(
                "Dispatch wire 10.5: the evidence app {} uploaded shows {what}",
                zbase32_encode(&uploaded.app_id)
            )))
        };
        let body = uploaded.proof.body();
        let state = &body.state;
        if let Ok(view) = ClaimView::from_value(state) {
            let live = live_claims.get(&view.claim_key).copied();
            let tomb = tombstone_claims.get(&view.claim_key).copied();
            match (view.status, view.attempt_id) {
                (ClaimStatus::Settled, _) => {
                    let gone = match view.deadline {
                        Some(deadline) => deadline.saturating_add(RECONCILIATION_MS) <= last_time,
                        None => {
                            uploaded
                                .proof
                                .envelope()
                                .server_time
                                .saturating_add(MAX_CLAIM_AGE_MS)
                                <= last_time
                        }
                    };
                    if !gone && !live.is_some_and(|c| c.claim.settled) && tomb.is_none() {
                        return fail("a claim SETTLED that the import doesn't hold settled");
                    }
                }
                (ClaimStatus::Attempting, Some(attempt)) => {
                    let holds = |c: &ImportedClaim| {
                        c.claim.step >= view.step
                            && c.claim.attempts.iter().any(|a| a.attempt_id == attempt)
                    };
                    if !live.is_some_and(holds) && !tomb.is_some_and(holds) {
                        return fail("a claim with an attempt the import doesn't hold");
                    }
                }
                _ => {}
            }
            // An attempt's state, not only its presence: a rebuilt claim takes its uploaded
            // attempts as written, so an outcome the evidence of the attempt's own owner
            // contradicts must come from an entry, or be an upload's `done`, which settles an
            // uploaded attempt whatever its outcome. A tombstone keeps no entries; it is
            // SETTLED, so it frees nothing; and so does an attempt a reopened tombstone kept,
            // whose entries compaction removed, on a claim that stays SETTLED.
            if let Some(c) = live.filter(|c| c.claim.step >= view.step) {
                for shown in view.attempts.iter().filter(|a| a.owner == uploaded.app_id) {
                    let changed = c.claim.attempts.iter().any(|a| {
                        a.attempt_id == shown.attempt_id
                            && a.outcome != shown.outcome
                            && !(c.claim.rebuilt && a.from_upload && a.outcome == Outcome::Done)
                            && !kept_attempt(c, a)
                    });
                    if changed && !resolved_after(c, &shown.attempt_id, view.step) {
                        return fail(
                            "an attempt with another outcome than the import's, which no entry after it wrote",
                        );
                    }
                }
            }
        } else if let (Some(deleted), Some(generation), Some(version)) = (
            state.get("deleted").and_then(Value::as_bool),
            state.get("generation").and_then(Value::as_u64),
            state.get("version").and_then(Value::as_u64),
        ) {
            uploaded
                .proof
                .record_revision()
                .map_err(|e| conflict(format!("Dispatch wire 10.3: {e}")))?;
            let shown = RecordVersion::new(generation, version);
            let held = unb64_array::<32>(&body.object)
                .ok()
                .and_then(|key| held_records.get(&key).copied());
            let holds = match held {
                None => deleted,
                Some(r) => {
                    let by_item =
                        r.op.item_hash()
                            .is_ok_and(|h| h == uploaded.proof.envelope().item_hash);
                    // A record created again at a key whose delete the old service forgot
                    // builds on `{0, 0}`, which holds only where the service held nothing
                    // (Dispatch spec 10.3): its version, which the verified chain binds,
                    // shows it after what an app uploaded.
                    let by_expected = matches!(
                        &r.op.body().kind,
                        OpKind::RecordPut(put) if put.expected_version >= shown
                            || (put.expected_version.is_none() && r.state.version > shown)
                    );
                    by_item || by_expected
                }
            };
            if !holds {
                return fail("a record at a version the import doesn't hold");
            }
        }
    }
    Ok(())
}

/// Whether an imported claim's attempt is one kept from a tombstone an upload reopened: on a
/// rebuilt claim that is SETTLED, `done` or `failed`, not marked `from_upload`, and written
/// by none of the claim's `attempt` entries ([`check_rebuilt`] accepted it as such, and such
/// a claim holds none).
fn kept_attempt(claim: &ImportedClaim, attempt: &Attempt) -> bool {
    claim.claim.rebuilt
        && claim.claim.settled
        && !attempt.from_upload
        && matches!(attempt.outcome, Outcome::Done | Outcome::Failed)
        && !claim.entries.iter().any(|e| {
            SignedOp::peek(&e.op).is_ok_and(|op| match &op.body().kind {
                OpKind::Claim(fields) => {
                    fields.kind == ClaimType::Attempt
                        && fields.attempt_id.as_slice() == attempt.attempt_id
                }
                _ => false,
            })
        })
}

/// Whether one of a live claim's entries at `step` or later, all verified, writes an outcome
/// of `attempt`: a `done`, `failed` or `unknown` naming it.
fn resolved_after(claim: &ImportedClaim, attempt: &[u8; 16], step: u64) -> bool {
    claim.entries.iter().filter(|e| e.step >= step).any(|e| {
        SignedOp::peek(&e.op).is_ok_and(|op| match &op.body().kind {
            OpKind::Claim(fields) => {
                fields.kind != ClaimType::Attempt && fields.attempt_id.as_slice() == attempt
            }
            _ => false,
        })
    })
}

/// The tombstone of an app the enrollment named revoked, which the export doesn't carry.
fn tombstone_app(app_id: [u8; 16]) -> ImportedApp {
    ImportedApp {
        part: AppPart {
            app_id,
            record: None,
            record_seq: None,
            record_at_ms: None,
            receive_keys: Vec::new(),
            cursor: 0,
            last_seen_ms: None,
            revoked_at_ms: None,
            departed_at_ms: None,
            departure_epoch: None,
            rotated: false,
            renewed_cert: None,
            lagging: false,
            keys_through: None,
            full_bundle_requested_ms: None,
        },
        record: None,
        receive_keys: Vec::new(),
        renewed_cert: None,
        key_bundles: Vec::new(),
        revoked: true,
        departed: false,
    }
}

/// Whether an app is reachable (Dispatch wire 7.4.10): current, that is listed with the
/// certificate its record carries, unexpired, neither revoked nor departed, and with a
/// receive key.
fn is_reachable(app: &ImportedApp, doc: &IdentityDoc, now: u64) -> bool {
    let Some(record) = &app.record else {
        return false;
    };
    let cert = record.cert();
    !app.revoked
        && !app.departed
        && !app.receive_keys.is_empty()
        && !cert.expired_at(now)
        && doc.current_now(&app.part.app_id, &cert.hash())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_activation_refuses_more_deny_parts_than_the_limit() {
        // The first part stands in for `meta`, which `gather` skips.
        let deny = |n: u64| {
            let mut key = [5u8; 32];
            key[24..].copy_from_slice(&n.to_be_bytes());
            Part::Deny(key)
        };
        let mut parts: Vec<Part> = (0..=crate::ops::MAX_DENY).map(deny).collect();
        assert!(gather(&parts).is_ok(), "a full list fits");
        parts.push(deny(crate::ops::MAX_DENY + 1));
        assert!(gather(&parts).is_err(), "one more is refused");
    }
}
