//! Unit tests of the export formats and checks, on a small account built here: an identity
//! with one app, its record and receive key, one shared record and one live claim, frozen
//! for a move to a next service.

use ed25519_dalek::SigningKey;
use serde_json::{Value, json};

use super::*;
use crate::admission::{PeerEntry, ReplyGrant, ReplyOrigin};
use crate::chain::{
    ChainTip, ItemType, ProofBody, ProofState, ServiceTransition, SignedHead, Stub,
    TransitionProof, item_hash,
};
use crate::claims::{
    Attempt, Basis, Claim, ClaimFields, ClaimLimits, ClaimTally, ClaimType, EntryContext, Outcome,
    Pin, apply_entry,
};
use crate::enc::{b64, pubky_id, zbase32_encode};
use crate::http::ErrorCode;
use crate::ident::{NamingKey, Policy, collection_id, record_key_from_blinded};
use crate::keys::{AppKeys, IdentityKey, ReceiveKey};
use crate::ops::{BatchRef, OpBody, OpKind, RecordPut, RecordVersion, Refusal, SignedOp};
use crate::records::{
    AppCert, AppCertBody, AppRecord, AppRecordBody, ExportTransfer, ExportTransferBody, Freeze,
    FreezeBody, IdentityBody, IdentityDoc, IdentityPolicy, Inbox, KeyBundle, ListedApp,
    ReceiveKeyBody, ReceiveKeyRecord, ServiceKeyEntry, Unfreeze,
};
use crate::scopes::Permission;
use crate::sealed::SealedValue;
use crate::sig::SignedDoc;

const START: u64 = 1_767_225_600_000;
const DAY: u64 = 86_400_000;
const OLD: &str = "https://old.example";
const NEXT: &str = "https://next.example";
const SCOPE: &str = "scope-a";
const CLAIM_KEY: [u8; 32] = [20; 32];
const ATTEMPT: [u8; 16] = [21; 16];

fn identity() -> IdentityKey {
    IdentityKey::from_secret([1; 32])
}

fn app() -> AppKeys {
    AppKeys::from_secrets([2; 32], [3; 32])
}

fn other_app() -> AppKeys {
    AppKeys::from_secrets([12; 32], [13; 32])
}

fn old_key() -> SigningKey {
    SigningKey::from_bytes(&[5; 32])
}

fn next_key() -> SigningKey {
    SigningKey::from_bytes(&[6; 32])
}

fn cert_of(keys: &AppKeys) -> AppCert {
    let body = AppCertBody::new(
        identity().public(),
        keys.signing_public(),
        keys.bundle_public(),
        vec![SCOPE.to_owned()],
        &[Permission::ClaimsWrite],
        START - DAY,
        START + 365 * DAY,
    );
    AppCert::issue(&identity(), body).unwrap()
}

fn batch(id: u8, count: u64) -> BatchRef {
    BatchRef {
        id: [id; 16],
        count,
    }
}

fn op(kind: OpKind, batch: BatchRef) -> SignedOp {
    SignedOp::sign(
        &app(),
        OpBody {
            identity: identity().public(),
            app_id: Some(app().app_id_bytes()),
            generation: 1,
            batch,
            conditions: Vec::new(),
            kind,
        },
    )
    .unwrap()
}

/// An operation naming the fixture's app as its writer, signed by `signer`: the app itself,
/// or another app forging it.
fn op_by(signer: &AppKeys, kind: OpKind, batch: BatchRef) -> SignedOp {
    let body = OpBody {
        identity: identity().public(),
        app_id: Some(app().app_id_bytes()),
        generation: 1,
        batch,
        conditions: Vec::new(),
        kind,
    };
    let bytes = body.to_json().unwrap();
    let sig = crate::signing::Signs::sign_fields(
        signer,
        crate::labels::sig::OP,
        &[&body.identity, &bytes],
    );
    SignedOp::peek(&SignedDoc::from_parts(&bytes, &sig)).unwrap()
}

fn record_put() -> RecordPut {
    record_at_policy(Policy::new(SCOPE, &[SCOPE]))
}

fn permanent_record_put(generation: u64) -> RecordPut {
    let mut put = record_put();
    put.policy = put.policy.permanent(Some(generation));
    put.key = record_key_from_blinded(
        &put.collection,
        &put.id_inputs.blinded_key,
        &put.policy.hash().unwrap(),
    );
    put.value_sealed = SealedValue::seal(
        &identity().scope_key(1, SCOPE),
        &identity().public(),
        1,
        SCOPE,
        &put.key,
        b"{}",
    )
    .unwrap();
    put
}

fn record_at_policy(policy: Policy) -> RecordPut {
    let id = identity();
    let naming = NamingKey::from_root(&id.dispatch_root());
    let collection = collection_id(&id.public(), &naming, "sample.collection");
    let blinded = naming.record_blind(&collection, b"natural");
    let key = record_key_from_blinded(&collection, &blinded, &policy.hash().unwrap());
    let scope = policy.read_scope.as_str();
    let sealed =
        SealedValue::seal(&id.scope_key(1, scope), &id.public(), 1, scope, &key, b"{}").unwrap();
    RecordPut {
        key,
        collection,
        policy,
        expected_version: RecordVersion::NONE,
        value_sealed: sealed,
        id_inputs: crate::ops::IdInputs {
            blinded_key: blinded,
        },
    }
}

fn attempt_fields() -> ClaimFields {
    ClaimFields {
        claim_key: CLAIM_KEY.to_vec(),
        kind: ClaimType::Attempt,
        expected_step: 0,
        attempt_id: ATTEMPT.to_vec(),
        orphan_after: Some(86_400),
        deadline: Some(START + 2 * DAY),
        basis: None,
        evidence_ref: None,
    }
}

/// The account, its export and what the next service compares it with.
#[derive(Clone)]
struct Fixture {
    id: [u8; 32],
    cert: AppCert,
    doc: IdentityDoc,
    freeze: Freeze,
    parts: Vec<Part>,
    manifest: Manifest,
    chunks: Vec<(ChunkRef, Vec<u8>)>,
    stubs: Vec<Stub>,
    record_proof: SignedDoc,
    claim_proof: TransitionProof,
    uploads: Uploads,
    now: u64,
}

fn fixture() -> Fixture {
    fixture_signed_by(&app(), &app())
}

/// The fixture, its shared record's write and its claim's attempt signed by these keys: the
/// app's own, or another app's naming the app as their writer.
fn fixture_signed_by(write_signer: &AppKeys, attempt_signer: &AppKeys) -> Fixture {
    fixture_of(write_signer, attempt_signer, record_put())
}

/// [`fixture_signed_by`], its shared record's write being `put`.
fn fixture_of(write_signer: &AppKeys, attempt_signer: &AppKeys, put: RecordPut) -> Fixture {
    let ik = identity();
    let id = ik.public();
    let keys = app();
    let app_id = keys.app_id_bytes();
    let cert = cert_of(&keys);
    let old_public = old_key().verifying_key().to_bytes();
    let mut body = IdentityBody::first(
        id,
        [9; 16],
        Inbox::new(OLD, old_public),
        IdentityPolicy::default(),
    );
    body.apps = vec![ListedApp {
        app_id,
        cert: cert.hash(),
    }];
    let doc = IdentityDoc::sign(&ik, body).unwrap();
    let record = AppRecord::sign(&keys, AppRecordBody::new(&cert, Vec::new(), START)).unwrap();
    let rk = ReceiveKey::from_secret(0, [8; 32]);
    let rk_record = ReceiveKeyRecord::sign(&keys, &cert, ReceiveKeyBody::new(&cert, &rk)).unwrap();
    let freeze = Freeze::sign(
        &ik,
        FreezeBody {
            identity: id,
            inbox: Inbox::new(NEXT, next_key().verifying_key().to_bytes()),
            next_generation: 2,
            issued_at: START + 3_500,
            nonce: [4; 16],
        },
    )
    .unwrap();
    let app_put = op(
        OpKind::AppPut {
            record: record.signed().clone(),
        },
        batch(10, 2),
    );
    let key_put = op(
        OpKind::ReceiveKeyPut {
            record: rk_record.signed().clone(),
        },
        batch(10, 2),
    );
    let write = op_by(write_signer, OpKind::RecordPut(put.clone()), batch(11, 1));
    let attempt = op_by(
        attempt_signer,
        OpKind::Claim(attempt_fields()),
        batch(12, 1),
    );
    let freeze_at = START + 4_000;
    let transition = ServiceTransition::Freeze {
        freeze_hash: freeze.hash(),
        next_generation: 2,
        inbox: freeze.next().clone(),
        at: freeze_at,
    }
    .sign(&old_key(), &id)
    .unwrap();
    // The chain: seq 1 the identity.json, 2 and 3 the app's batch, 4 the write, 6 the
    // attempt, 7 the freeze transition; seq 5 went to an inbox entry, read and deleted.
    let items: Vec<(ItemType, SignedDoc, Option<BatchRef>, u64)> = vec![
        (ItemType::Identity, doc.signed().clone(), None, START),
        (
            ItemType::Op,
            app_put.signed().clone(),
            Some(batch(10, 2)),
            START + 1_000,
        ),
        (
            ItemType::Op,
            key_put.signed().clone(),
            Some(batch(10, 2)),
            START + 1_000,
        ),
        (
            ItemType::Op,
            write.signed().clone(),
            Some(batch(11, 1)),
            START + 2_000,
        ),
        (
            ItemType::Op,
            attempt.signed().clone(),
            Some(batch(12, 1)),
            START + 3_000,
        ),
        (ItemType::Service, transition, None, freeze_at),
    ];
    let mut tip = ChainTip {
        generation: 1,
        seq: 0,
        chain_hash: [0; 32],
    };
    let mut stubs = Vec::new();
    let mut parts = Vec::new();
    for ((item_type, signed, batch, time), seq) in items.iter().zip([1, 2, 3, 4, 6, 7]) {
        let hash = item_hash(*item_type, &signed.doc_bytes().unwrap());
        let (stub, next) = tip.append(seq, *time, *item_type, hash, *batch).unwrap();
        tip = next;
        stubs.push(stub.clone());
        parts.push(Part::Chain(ChainPart {
            seq,
            stub,
            item_type: *item_type,
            doc: Some(signed.clone()),
        }));
    }
    let head = SignedHead::sign(&old_key(), &id, &tip);
    let deleted = put.value_sealed.looks_like_delete();
    let record_proof = TransitionProof::sign(
        &old_key(),
        &id,
        ProofBody::new(
            stubs[3].clone(),
            b64(&put.key),
            &ProofState::Record {
                version: RecordVersion::new(1, 4),
                deleted,
                revision: record_revision(&stubs[3]),
            },
        ),
    )
    .unwrap();
    let nobody = |_: &[u8; 16]| true;
    let cx = EntryContext {
        writer: app_id,
        now: START + 3_000,
        can_read: true,
        is_current: &nobody,
        limits: ClaimLimits::default(),
        tally: ClaimTally::default(),
    };
    let entry = attempt_fields().check().unwrap();
    let claim = apply_entry(None, &entry, &cx).unwrap();
    let view = claim.view(&CLAIM_KEY, START + 3_000, &nobody);
    let claim_proof = TransitionProof::sign(
        &old_key(),
        &id,
        ProofBody::new(
            stubs[4].clone(),
            b64(&CLAIM_KEY),
            &ProofState::Claim(view.to_value()),
        ),
    )
    .unwrap();
    let mut all = vec![Part::Meta(MetaPart {
        identity: doc.signed().clone(),
        generation: 1,
        seq: 7,
        directory_version: 3,
        apps_version: 1,
        app_added_at: vec![(app_id, 1)],
    })];
    all.extend(parts);
    all.push(Part::App(AppPart {
        app_id,
        record: Some(record.signed().clone()),
        record_seq: Some(2),
        record_at_ms: Some(START + 1_000),
        receive_keys: vec![(rk_record.signed().clone(), 3)],
        cursor: 7,
        last_seen_ms: Some(START + 3_000),
        revoked_at_ms: None,
        departed_at_ms: None,
        departure_epoch: None,
        rotated: false,
        renewed_cert: None,
        lagging: false,
        keys_through: Some(1),
        full_bundle_requested_ms: None,
    }));
    all.push(Part::Claim(ClaimPart {
        claim_key: CLAIM_KEY,
        claim: ClaimState {
            step: 1,
            attempts: vec![AttemptState {
                attempt_id: ATTEMPT,
                owner: app_id,
                outcome: Outcome::Open,
                opened_at_ms: START + 3_000,
                orphan_after_s: 86_400,
                possibly_duplicate: false,
                duplicate: false,
                deadline_ms: Some(START + 2 * DAY),
                from_upload: false,
                resolved_by: None,
            }],
            current: Some(ATTEMPT),
            settled: false,
            divergent: false,
            pinned_deadline: Pin::At(START + 2 * DAY),
            rebuilt: false,
            creator: Some(app_id),
            last_entry_ms: Some(START + 3_000),
        },
    }));
    all.push(Part::ClaimEntry(ClaimEntryPart {
        claim_key: CLAIM_KEY,
        step: 0,
        seq: 6,
        op: attempt.signed().clone(),
        proof: claim_proof.signed().clone(),
        cert: None,
    }));
    all.push(Part::Record(RecordEntry {
        key: put.key,
        collection: put.collection,
        read_scope: put.policy.read_scope.clone(),
        write_scopes: put.policy.write_scopes.clone(),
        generation: 1,
        version: 4,
        op: None,
        seq: 4,
        deleted,
        writer: app_id,
        from_upload: false,
        upload_base: None,
        size: if deleted {
            0
        } else {
            put.value_sealed.ct.len() as u64
        },
        cert: None,
        proof: Some(record_proof.signed().clone()),
    }));
    let mut batches = vec![
        (10, START + 1_000, vec![app_put, key_put]),
        (11, START + 2_000, vec![write]),
        (12, START + 3_000, vec![attempt]),
    ];
    batches.sort_by_key(|(id, _, _)| b64(&[*id; 16]));
    for (bid, at, ops) in batches {
        all.push(Part::Batch(BatchPart {
            id: [bid; 16],
            ops_hash: crate::ops::ops_hash(&ops).unwrap(),
            at_ms: at,
        }));
    }
    let chunks = pack(&all, DEFAULT_CHUNK_TARGET).unwrap();
    let manifest = Manifest::sign(
        &old_key(),
        ManifestBody::new(
            id,
            freeze.hash(),
            1,
            freeze_at,
            head,
            None,
            chunks.iter().map(|(r, _)| r.clone()).collect(),
        )
        .unwrap(),
    )
    .unwrap();
    Fixture {
        id,
        cert,
        doc,
        freeze,
        parts: all,
        manifest,
        chunks,
        stubs,
        record_proof: record_proof.signed().clone(),
        claim_proof,
        uploads: Uploads::default(),
        now: freeze_at,
    }
}

impl Fixture {
    fn run(&self) -> Result<Import, Refusal> {
        self.run_with(&self.parts)
    }

    /// Activate `parts`, under the manifest signed again with their count.
    fn run_with(&self, parts: &[Part]) -> Result<Import, Refusal> {
        let manifest = self.resign(|b| b.parts = parts.len() as u64);
        self.run_manifest(&manifest, parts)
    }

    fn run_manifest(&self, manifest: &Manifest, parts: &[Part]) -> Result<Import, Refusal> {
        activate(
            &Activation {
                manifest,
                freeze: &self.freeze,
                enrolled: &self.doc,
                now: Some(self.now),
                uploads: &self.uploads,
                revoked_apps: &[],
            },
            parts,
        )
    }

    fn resign(&self, change: impl FnOnce(&mut ManifestBody)) -> Manifest {
        let mut body = self.manifest.body().clone();
        change(&mut body);
        Manifest::sign(&old_key(), body).unwrap()
    }

    fn index(&self, kind: &str) -> usize {
        self.parts.iter().position(|p| p.kind() == kind).unwrap()
    }

    fn with(&self, change: impl FnOnce(&mut Vec<Part>)) -> Vec<Part> {
        let mut parts = self.parts.clone();
        change(&mut parts);
        parts
    }
}

fn refused(result: Result<Import, Refusal>, code: ErrorCode, rule: &str) {
    let error = result.expect_err(rule);
    assert_eq!(error.code, code, "{rule}: {error}");
    assert!(error.reason.contains(rule), "{rule}: {error}");
}

fn chain_mut(parts: &mut [Part], seq: u64) -> &mut ChainPart {
    parts
        .iter_mut()
        .find_map(|p| match p {
            Part::Chain(c) if c.seq == seq => Some(c),
            _ => None,
        })
        .unwrap()
}

fn record_mut(parts: &mut [Part]) -> &mut RecordEntry {
    parts
        .iter_mut()
        .find_map(|p| match p {
            Part::Record(r) => Some(r),
            _ => None,
        })
        .unwrap()
}

fn app_mut(parts: &mut [Part]) -> &mut AppPart {
    parts
        .iter_mut()
        .find_map(|p| match p {
            Part::App(a) => Some(a),
            _ => None,
        })
        .unwrap()
}

fn claim_mut(parts: &mut [Part]) -> &mut ClaimState {
    parts
        .iter_mut()
        .find_map(|p| match p {
            Part::Claim(c) => Some(&mut c.claim),
            _ => None,
        })
        .unwrap()
}

/// Put parts in the order of Dispatch wire 10.3, for cases that add parts.
fn sorted(mut parts: Vec<Part>) -> Vec<Part> {
    let rank = |p: &Part| {
        [
            "meta",
            "chain",
            "entry",
            "app",
            "claim",
            "tombstone",
            "record",
            "batch",
            "admission",
            "deny",
            "invite_code",
            "connect",
            "flag",
            "peer",
            "peer_floor",
            "divergent",
        ]
        .iter()
        .position(|k| {
            *k == match p.kind() {
                "key_bundle" => "app",
                "claim_entry" => "claim",
                other => other,
            }
        })
        .unwrap()
    };
    parts.sort_by_key(rank);
    parts
}

// ---- The manifest ----

#[test]
fn test_manifest_signs_reads_and_hashes() {
    let f = fixture();
    let read = Manifest::verify(
        f.manifest.signed(),
        &old_key().verifying_key().to_bytes(),
        &f.id,
    )
    .unwrap();
    assert_eq!(read, f.manifest);
    assert_eq!(read.hash(), f.manifest.signed().doc_hash().unwrap());
    let body = f.manifest.body().to_json();
    let text = String::from_utf8(body).unwrap();
    assert!(text.starts_with(r#"{"v":1,"kind":"pubky-dispatch.export_manifest","identity":""#));
    assert!(text.contains(r#""checkpoint":null,"parts":"#));
}

#[test]
fn test_manifest_refuses_another_key_identity_or_kind() {
    let f = fixture();
    let next = next_key().verifying_key().to_bytes();
    assert!(matches!(
        Manifest::verify(f.manifest.signed(), &next, &f.id),
        Err(crate::Error::Signature(_))
    ));
    let other = IdentityKey::from_secret([7; 32]).public();
    assert!(
        Manifest::verify(
            f.manifest.signed(),
            &old_key().verifying_key().to_bytes(),
            &other
        )
        .is_err()
    );
    let mut v: Value = serde_json::from_slice(&f.manifest.body().to_json()).unwrap();
    v["kind"] = json!("pubky-dispatch.export_chunk");
    let bytes = serde_json::to_vec(&v).unwrap();
    let signed = SignedDoc::sign_bytes(
        &old_key(),
        crate::labels::sig::EXPORT_MANIFEST,
        &[&f.id],
        bytes,
    );
    assert!(Manifest::verify(&signed, &old_key().verifying_key().to_bytes(), &f.id).is_err());
    v["kind"] = json!(MANIFEST_KIND);
    v.as_object_mut().unwrap().remove("checkpoint");
    let bytes = serde_json::to_vec(&v).unwrap();
    let signed = SignedDoc::sign_bytes(
        &old_key(),
        crate::labels::sig::EXPORT_MANIFEST,
        &[&f.id],
        bytes,
    );
    assert!(
        Manifest::verify(&signed, &old_key().verifying_key().to_bytes(), &f.id).is_err(),
        "checkpoint is always written"
    );
}

#[test]
fn test_manifest_binding() {
    let f = fixture();
    f.manifest.check_binding(&f.id, &f.freeze, &f.doc).unwrap();
    for (what, m) in [
        ("identity", f.resign(|b| b.identity = [3; 32])),
        ("freeze_hash", f.resign(|b| b.freeze_hash = [3; 32])),
        ("generation", f.resign(|b| b.generation = 2)),
        ("next_generation", f.resign(|b| b.next_generation = 3)),
    ] {
        let error = m.check_binding(&f.id, &f.freeze, &f.doc).unwrap_err();
        assert_eq!(error.status(), 400, "{what}");
        assert!(error.reason.contains(what), "{what}: {error}");
    }
}

#[test]
fn test_manifest_chunk_list() {
    let f = fixture();
    f.manifest.check_chunks(MAX_IMPORT_BYTES).unwrap();
    let chunk = f.manifest.body().chunks[0].clone();
    let two = |second: ChunkRef| {
        f.resign(|b| {
            b.chunks.push(second.clone());
            b.parts = second.last + 1;
            b.bytes += second.len;
        })
    };
    let next = ChunkRef {
        id: "00001".into(),
        len: 10,
        hash: [0; 32],
        first: chunk.last + 1,
        last: chunk.last + 1,
    };
    two(next.clone()).check_chunks(MAX_IMPORT_BYTES).unwrap();
    let cases = [
        (
            "the same ID twice",
            two(ChunkRef {
                id: chunk.id.clone(),
                ..next.clone()
            }),
            400,
        ),
        (
            "a gap",
            two(ChunkRef {
                first: chunk.last + 2,
                last: chunk.last + 2,
                ..next.clone()
            }),
            400,
        ),
        ("bytes", f.resign(|b| b.bytes += 1), 400),
        ("parts", f.resign(|b| b.parts += 1), 400),
        ("none", f.resign(|b| b.chunks.clear()), 400),
        (
            "over 1 MiB",
            two(ChunkRef {
                len: MAX_CHUNK_BYTES as u64 + 1,
                ..next.clone()
            }),
            413,
        ),
    ];
    for (what, m, status) in cases {
        assert_eq!(
            m.check_chunks(MAX_IMPORT_BYTES).unwrap_err().status(),
            status,
            "{what}"
        );
    }
    assert_eq!(
        f.manifest.check_chunks(10).unwrap_err().status(),
        413,
        "the import limit"
    );
}

#[test]
fn test_manifest_chunk_checks() {
    let f = fixture();
    let (r, bytes) = &f.chunks[0];
    f.manifest.check_chunk(&r.id, bytes).unwrap();
    assert_eq!(f.manifest.check_fetched(&r.id, bytes).unwrap(), 0);
    assert_eq!(
        f.manifest.check_chunk("other", bytes).unwrap_err().status(),
        404
    );
    let mut changed = bytes.clone();
    changed[30] ^= 1;
    let error = f.manifest.check_chunk(&r.id, &changed).unwrap_err();
    assert_eq!(error.status(), 409);
    assert_eq!(error.current.unwrap()["chunk"]["len"], r.len);
    let big = vec![b' '; MAX_CHUNK_BYTES + 1];
    assert_eq!(
        f.manifest.check_chunk(&r.id, &big).unwrap_err().status(),
        413
    );
    // A chunk of the right hash but out of place: index 1 where the manifest puts 0.
    let moved = Chunk {
        index: 1,
        first: 0,
        parts: f.parts.clone(),
    }
    .to_json()
    .unwrap();
    let m = f.resign(|b| {
        b.chunks[0].len = moved.len() as u64;
        b.chunks[0].hash = crate::enc::hash(&moved);
        b.bytes = moved.len() as u64;
    });
    assert_eq!(m.check_chunk(&r.id, &moved).unwrap_err().status(), 400);
    // Reading every part from the chunks.
    assert_eq!(f.manifest.read_parts(&[bytes]).unwrap(), f.parts);
    assert_eq!(f.manifest.read_parts(&[]).unwrap_err().status(), 400);
    let fewer = f.resign(|b| b.parts -= 1);
    assert_eq!(fewer.read_parts(&[bytes]).unwrap_err().status(), 400);
}

// ---- Chunks and packing ----

#[test]
fn test_chunk_round_trips_and_frames() {
    let f = fixture();
    let (r, bytes) = &f.chunks[0];
    let chunk = Chunk::parse(bytes).unwrap();
    assert_eq!(chunk.to_json().unwrap(), *bytes);
    assert_eq!(Chunk::read_frame(bytes).unwrap(), (0, 0, f.parts.len()));
    assert_eq!(r.id, chunk_id(0));
    assert_eq!(chunk_id(12), "00012");
    assert_eq!(
        chunk_overhead(0, 0),
        r#"{"v":1,"kind":"pubky-dispatch.export_chunk","index":0,"first":0,"parts":[]}"#.len()
    );
    assert_eq!(
        chunk_overhead(crate::json::MAX_INT, crate::json::MAX_INT),
        MAX_CHUNK_OVERHEAD
    );
}

#[test]
fn test_chunk_refuses_other_forms() {
    for bad in [
        &br#"{"v":2,"kind":"pubky-dispatch.export_chunk","index":0,"first":0,"parts":[]}"#[..],
        br#"{"v":1,"kind":"other","index":0,"first":0,"parts":[]}"#,
        br#"{"v":1,"kind":"pubky-dispatch.export_chunk","index":-1,"first":0,"parts":[]}"#,
        br#"{"v":1,"kind":"pubky-dispatch.export_chunk","index":0,"first":0,"parts":{}}"#,
        br#"{"v":1,"kind":"pubky-dispatch.export_chunk","index":0,"first":0,"parts":[{"part":"future"}]}"#,
        br#"{"v":1,"kind":"pubky-dispatch.export_chunk","index":0,"index":0,"first":0,"parts":[]}"#,
    ] {
        assert_eq!(Chunk::parse(bad).unwrap_err().status(), 400);
    }
    let ok = br#"{"v":1,"kind":"pubky-dispatch.export_chunk","index":0,"first":0,"parts":[{"part":"admission","pubky":"PK","kept":true,"reply":null}]}"#;
    let text = String::from_utf8(ok.to_vec())
        .unwrap()
        .replace("PK", &pubky_id(&identity().public()));
    Chunk::parse(text.as_bytes()).unwrap();
    assert!(Chunk::parse(text.replace(r#""index":0"#, r#""index":0.5"#).as_bytes()).is_err());
}

#[test]
fn test_pack_splits_at_the_target_and_refuses_oversized_parts() {
    let f = fixture();
    let one = pack(&f.parts, DEFAULT_CHUNK_TARGET).unwrap();
    assert_eq!(one.len(), 1);
    let many = pack(&f.parts, 1).unwrap();
    assert_eq!(
        many.len(),
        f.parts.len(),
        "a part per chunk below the smallest part"
    );
    for (i, (r, bytes)) in many.iter().enumerate() {
        assert_eq!((r.first, r.last), (i as u64, i as u64));
        assert!(r.matches(bytes));
    }
    let huge = Part::Chain(ChainPart {
        doc: Some(SignedDoc::from_parts(&vec![0; MAX_CHUNK_BYTES], &[0; 64])),
        ..match &f.parts[1] {
            Part::Chain(c) => c.clone(),
            _ => unreachable!(),
        }
    });
    assert_eq!(
        pack(&[huge], DEFAULT_CHUNK_TARGET).unwrap_err().status(),
        413
    );
}

// ---- Parts ----

fn other_parts() -> Vec<Value> {
    let f = fixture();
    let pk = pubky_id(&f.id);
    let app = zbase32_encode(&app().app_id_bytes());
    let k = b64(&[1; 32]);
    let t = "2026-01-01T00:00:00.000Z";
    vec![
        json!({ "part": "entry", "seq": 9, "sender": pk, "cert": f.cert.signed(), "accepted_at_ms": 1,
            "invite_code_hash": null, "envelope": "", "targets": [app],
            "result": { "entry_id": b64(&[2; 16]), "accepted_at": t, "directory_version": 3 },
            "unreadable": true, "missed": { "entries": 2, "from_ms": 1, "until_ms": 2 } }),
        json!({ "part": "key_bundle", "app_id": app, "bundle": { "envelope": "AQID", "sig": b64(&[1; 64]) },
            "seq": 7, "first_epoch": 1, "last_epoch": 2 }),
        json!({ "part": "tombstone", "claim_key": k, "tombstone": { "step": 2, "attempts": [{
            "attempt_id": b64(&[3; 16]), "owner": app, "outcome": "done", "opened_at_ms": 1,
            "orphan_after_s": 60, "possibly_duplicate": false, "duplicate": false,
            "deadline_ms": null, "from_upload": false, "resolved_by": app }],
            "deadline_ms": null, "creator": app, "last_entry_ms": 5 } }),
        json!({ "part": "admission", "pubky": pk, "kept": true, "reply": null }),
        json!({ "part": "admission", "pubky": pk, "kept": true,
            "reply": { "written_by": "service", "code_hash": k, "at": t, "last_used": t }}),
        json!({ "part": "admission", "pubky": pk, "kept": false,
            "reply": { "written_by": app, "at": t }}),
        json!({ "part": "deny", "pubky": pk }),
        json!({ "part": "invite_code", "code_hash": k, "expires_at": t, "expires_at_ms": 1767225600000u64,
            "max_uses": 1, "uses": 0, "written_by": app }),
        json!({ "part": "connect", "pubky": pk, "at": t }),
        json!({ "part": "flag", "pubky": pk, "hits": 3 }),
        json!({ "part": "peer", "doc": f.doc.signed() }),
        json!({ "part": "peer_floor", "identity": pk, "version": 3, "generation": 1, "body_hash": k }),
        json!({ "part": "divergent", "key": k, "index": 0, "upload": f.record_proof }),
    ]
}

#[test]
fn test_part_every_kind_round_trips() {
    let f = fixture();
    for part in &f.parts {
        let bytes = part.to_json().unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(Part::read(&value).unwrap(), *part, "{}", part.kind());
    }
    for value in other_parts() {
        let part = Part::read(&value).unwrap_or_else(|e| panic!("{}: {e}", value["part"]));
        let again: Value = serde_json::from_slice(&part.to_json().unwrap()).unwrap();
        assert_eq!(again, value, "{}", part.kind());
    }
}

#[test]
fn test_entry_part_requires_a_nullable_invite_hash() {
    let mut value = other_parts()
        .into_iter()
        .find(|p| p["part"] == "entry")
        .unwrap();
    value["unreadable"] = false.into();
    value.as_object_mut().unwrap().remove("missed");
    value["envelope"] = b64(&[7, 8]).into();
    for hash in [Some([1; 32]), None] {
        value["invite_code_hash"] = json!(hash.as_ref().map(|h| b64(h)));
        let part = Part::read(&value).unwrap();
        let Part::Entry(entry) = &part else {
            unreachable!()
        };
        assert_eq!(entry.invite_code_hash, hash);
        assert_eq!(
            serde_json::from_slice::<Value>(&part.to_json().unwrap()).unwrap(),
            value
        );
    }
    value.as_object_mut().unwrap().remove("invite_code_hash");
    assert_eq!(Part::read(&value).unwrap_err().status(), 400);
    for invalid in [json!(false), json!(b64(&[1; 31])), json!("invalid=")] {
        value["invite_code_hash"] = invalid;
        assert_eq!(Part::read(&value).unwrap_err().status(), 400);
    }

    let mut notice = other_parts()
        .into_iter()
        .find(|p| p["part"] == "entry")
        .unwrap();
    let missed = notice.as_object_mut().unwrap().remove("missed").unwrap();
    for (unreadable, counts) in [(true, Value::Null), (false, missed)] {
        notice["unreadable"] = unreadable.into();
        notice["missed"] = counts;
        notice["invite_code_hash"] = Value::Null;
        let Part::Entry(mut entry) = Part::read(&notice).unwrap() else {
            unreachable!()
        };
        entry.invite_code_hash = Some([1; 32]);
        assert!(Part::Entry(entry).to_json().is_err());
        notice["invite_code_hash"] = b64(&[1; 32]).into();
        assert_eq!(Part::read(&notice).unwrap_err().status(), 400);
    }
}

#[test]
fn test_part_reading_rules() {
    let f = fixture();
    let app = serde_json::from_slice::<Value>(&f.parts[f.index("app")].to_json().unwrap()).unwrap();
    // "Or null" members may be absent; unknown members are ignored.
    let mut absent = app.clone();
    for k in [
        "record",
        "record_seq",
        "last_seen_ms",
        "renewed_cert",
        "keys_through",
    ] {
        absent.as_object_mut().unwrap().remove(k);
    }
    absent["future"] = json!(1);
    Part::read(&absent).unwrap();
    // Listed members are present.
    for k in ["cursor", "rotated", "lagging", "receive_keys", "app_id"] {
        let mut v = app.clone();
        v.as_object_mut().unwrap().remove(k);
        assert_eq!(Part::read(&v).unwrap_err().status(), 400, "{k}");
    }
    let mut b: Value =
        serde_json::from_slice(&f.parts[f.index("batch")].to_json().unwrap()).unwrap();
    b["record"]["proofs"] = json!([f.record_proof]);
    assert_eq!(
        Part::read(&b).unwrap_err().status(),
        400,
        "a batch's proofs"
    );
    let others = other_parts();
    let find = |kind: &str| others.iter().find(|p| p["part"] == kind).unwrap().clone();
    for (what, v) in [
        ("unknown kind", json!({ "part": "future" })),
        ("no kind", json!({ "pubky": "x" })),
        ("connect.at a number", {
            let mut v = find("connect");
            v["at"] = json!(5);
            v
        }),
        ("invite_code by the service", {
            let mut v = find("invite_code");
            v["written_by"] = json!("service");
            v
        }),
        ("key_bundle from epoch 0", {
            let mut v = find("key_bundle");
            v["first_epoch"] = json!(0);
            v
        }),
        ("key_bundle first above last", {
            let mut v = find("key_bundle");
            v["first_epoch"] = json!(3);
            v
        }),
        ("key_bundle not an object", {
            let mut v = find("key_bundle");
            v["bundle"] = json!("x");
            v
        }),
        ("an attempt's outcome", {
            let mut v = find("tombstone");
            v["tombstone"]["attempts"][0]["outcome"] = json!("lost");
            v
        }),
        ("entry without envelope", {
            let mut v = find("entry");
            v.as_object_mut().unwrap().remove("envelope");
            v
        }),
        ("admission without a reason", {
            let mut v = find("admission");
            v["kept"] = false.into();
            v
        }),
        ("peer_floor body hash", {
            let mut v = find("peer_floor");
            v["body_hash"] = json!("AA");
            v
        }),
        ("a signed document", {
            let mut v = find("peer");
            v["doc"]["sig"] = json!("AA");
            v
        }),
    ] {
        assert_eq!(Part::read(&v).unwrap_err().status(), 400, "{what}");
    }
    // A claim entry's cert is always written: null, or the certificate, which round-trips.
    let entry = &f.parts[f.index("claim_entry")];
    let mut e: Value = serde_json::from_slice(&entry.to_json().unwrap()).unwrap();
    assert!(e["cert"].is_null());
    e.as_object_mut().unwrap().remove("cert");
    assert_eq!(Part::read(&e).unwrap_err().status(), 400, "no cert");
    e["cert"] = serde_json::to_value(f.cert.signed()).unwrap();
    let with_cert = Part::read(&e).unwrap();
    assert!(matches!(&with_cert, Part::ClaimEntry(c) if c.cert.as_ref() == Some(f.cert.signed())));
    let again: Value = serde_json::from_slice(&with_cert.to_json().unwrap()).unwrap();
    assert_eq!(again, e);
    e["cert"] = json!("x");
    assert_eq!(
        Part::read(&e).unwrap_err().status(),
        400,
        "a cert that isn't a document"
    );
    // The pin: absent before any attempt, null for "none".
    let mut c: Value =
        serde_json::from_slice(&f.parts[f.index("claim")].to_json().unwrap()).unwrap();
    let pin = |c: &Value| match Part::read(c).unwrap() {
        Part::Claim(p) => p.claim.pinned_deadline,
        _ => unreachable!(),
    };
    assert_eq!(pin(&c), Pin::At(START + 2 * DAY));
    c["claim"]["pinned_deadline"] = Value::Null;
    assert_eq!(pin(&c), Pin::NoDeadline);
    c["claim"]
        .as_object_mut()
        .unwrap()
        .remove("pinned_deadline");
    assert_eq!(pin(&c), Pin::Unpinned);
}

// ---- The part order ----

#[test]
fn test_part_order() {
    let f = fixture();
    check_part_order(&f.parts).unwrap();
    let mut all = f.parts.clone();
    // Each kind once. The admission rows exercise different grants for the same peer.
    let mut seen = Vec::new();
    for part in other_parts().iter().map(|v| Part::read(v).unwrap()) {
        if !matches!(part.kind(), "key_bundle" | "entry") && !seen.contains(&part.kind()) {
            seen.push(part.kind());
            all.push(part);
        }
    }
    let all = sorted(all);
    check_part_order(&all).unwrap();
    let pk = |seed: u8| IdentityKey::from_secret([seed; 32]).public();
    let (low, high) = {
        let (a, b) = (pk(30), pk(31));
        if pubky_id(&a) < pubky_id(&b) {
            (a, b)
        } else {
            (b, a)
        }
    };
    let meta = f.parts[0].clone();
    let kept = |pubky| {
        Part::Admission(PeerEntry {
            pubky,
            kept: true,
            reply: None,
        })
    };
    let ok = |rest: Vec<Part>| check_part_order(&[vec![meta.clone()], rest].concat());
    ok(vec![kept(low), kept(high), Part::Deny(low)]).unwrap();
    // Keys by their text: "-" sorts before "A" as text, after it as bytes.
    let dash = [0xfb; 32];
    let a = [0x00; 32];
    assert!(b64(&dash).starts_with('-') && b64(&a).starts_with('A'));
    let tomb = |key: [u8; 32]| {
        Part::Tombstone(TombstonePart {
            claim_key: key,
            tombstone: TombstoneState {
                step: 1,
                attempts: Vec::new(),
                deadline_ms: None,
                creator: None,
                last_entry_ms: None,
            },
        })
    };
    ok(vec![tomb(dash), tomb(a)]).unwrap();
    let connect = |at: u64| Part::Connect(ConnectPart { pubky: low, at });
    ok(vec![connect(5), connect(5), connect(6)]).unwrap();
    let div = |key: [u8; 32], index: u64| {
        Part::Divergent(DivergentPart {
            key,
            index,
            upload: f.record_proof.clone(),
        })
    };
    ok(vec![div(dash, 0), div(dash, 1), div(a, 0)]).unwrap();
    ok((0..8).map(|i| div(a, i)).collect()).unwrap();
    for (what, rest) in [
        ("keys by text", vec![tomb(a), tomb(dash)]),
        ("a key once", vec![kept(low), kept(low)]),
        ("groups in order", vec![Part::Deny(low), kept(high)]),
        ("connect oldest first", vec![connect(6), connect(5)]),
        ("a second meta", vec![meta.clone()]),
        ("divergent from 1", vec![div(a, 1)]),
        ("divergent with a gap", vec![div(a, 0), div(a, 2)]),
        ("nine divergent", (0..9).map(|i| div(a, i)).collect()),
        (
            "another record's in between",
            vec![div(dash, 0), div(a, 0), div(dash, 1)],
        ),
    ] {
        assert_eq!(ok(rest).unwrap_err().status(), 400, "{what}");
    }
    // A chain part out of seq order; a claim_entry or key_bundle part away from its parent.
    let mut swapped = f.parts.clone();
    swapped.swap(2, 3);
    assert!(check_part_order(&swapped).is_err());
    let ci = f.index("claim");
    let mut moved = f.parts.clone();
    moved.swap(ci, ci + 1);
    assert!(
        check_part_order(&moved)
            .unwrap_err()
            .reason
            .contains("doesn't follow")
    );
    let mut twice = f.parts.clone();
    twice.insert(ci + 2, f.parts[ci + 1].clone());
    assert!(
        check_part_order(&twice)
            .unwrap_err()
            .reason
            .contains("ascend")
    );
    let bundle = |first: u64| {
        Part::KeyBundle(KeyBundlePart {
            app_id: app().app_id_bytes(),
            bundle: KeyBundle::from_parts(vec![1], [1; 64]),
            seq: 7,
            first_epoch: first,
            last_epoch: first,
        })
    };
    let ai = f.index("app");
    let mut bundles = f.parts.clone();
    bundles.insert(ai + 1, bundle(1));
    bundles.insert(ai + 2, bundle(2));
    check_part_order(&bundles).unwrap();
    bundles.swap(ai + 1, ai + 2);
    assert!(check_part_order(&bundles).is_err());
    let mut before = f.parts.clone();
    before.insert(ai, bundle(1));
    assert!(check_part_order(&before).is_err());
}

// ---- The calls ----

#[test]
fn test_export_read_checks() {
    let f = fixture();
    let old = old_key().verifying_key().to_bytes();
    let transfer = ExportTransfer::sign(
        &identity(),
        ExportTransferBody {
            identity: f.id,
            freeze_hash: f.freeze.hash(),
            manifest_hash: f.manifest.hash(),
            from: Inbox::new(OLD, old),
            to: f.freeze.next().clone(),
            issued_at: START + 4_500,
        },
    )
    .unwrap();
    let read = |caller, frozen: bool, has_identity: bool| ExportRead {
        caller,
        frozen_with: frozen.then_some(&f.freeze),
        has_identity,
        origin: OLD,
        service_key: &old,
    };
    read(ExportCaller::Signer, true, true)
        .check_manifest()
        .unwrap();
    let status = |r: Result<(), Refusal>| r.unwrap_err().status();
    assert_eq!(
        status(read(ExportCaller::Other, true, true).check_manifest()),
        403
    );
    assert_eq!(
        status(read(ExportCaller::NextService(&transfer), true, true).check_manifest()),
        403
    );
    assert_eq!(
        status(read(ExportCaller::Signer, false, true).check_manifest()),
        409
    );
    assert_eq!(
        status(read(ExportCaller::Signer, true, false).check_manifest()),
        404
    );
    let id = f.chunks[0].0.id.clone();
    read(ExportCaller::Signer, true, true)
        .check_chunk(&f.manifest, &id)
        .unwrap();
    read(ExportCaller::NextService(&transfer), true, true)
        .check_chunk(&f.manifest, &id)
        .unwrap();
    let chunk_status =
        |r: ExportRead<'_>, id: &str| r.check_chunk(&f.manifest, id).unwrap_err().status();
    assert_eq!(
        chunk_status(read(ExportCaller::Other, true, true), &id),
        403
    );
    assert_eq!(
        chunk_status(read(ExportCaller::Signer, true, true), "other"),
        404
    );
    let other_manifest = f.resign(|b| b.last_time += 1);
    let refused = read(ExportCaller::NextService(&transfer), true, true)
        .check_chunk(&other_manifest, &id)
        .unwrap_err();
    assert_eq!(
        (refused.status(), refused.code),
        (403, ErrorCode::NotAdmitted)
    );
}

#[test]
fn test_chunk_answer_and_bodies_round_trip() {
    let answer = ChunkAnswer {
        id: "00000".into(),
        data: b"{}".to_vec(),
    };
    assert_eq!(answer.to_json(), br#"{"id":"00000","data":"e30"}"#);
    assert_eq!(ChunkAnswer::parse(&answer.to_json()).unwrap(), answer);
    assert!(ChunkAnswer::parse(br#"{"id":"00000"}"#).is_err());
    let status = ImportStatus {
        manifest: [1; 32],
        chunks: 2,
        missing: vec!["00001".into()],
        activated: false,
        pulled: 1,
        pull_error: Some("chunk 00001: unreachable".into()),
    };
    assert_eq!(ImportStatus::parse(&status.to_json()).unwrap(), status);
    let quiet = ImportStatus {
        pull_error: None,
        ..status.clone()
    };
    assert!(
        !String::from_utf8(quiet.to_json())
            .unwrap()
            .contains("pull_error")
    );
    assert!(ImportStatus::parse(br#"{"manifest":"x"}"#).is_err());
    let activate_request = ActivateRequest { manifest: [2; 32] };
    assert_eq!(
        ActivateRequest::parse(&activate_request.to_json()).unwrap(),
        activate_request
    );
    activate_request.check(Some(&[2; 32])).unwrap();
    assert_eq!(
        activate_request.check(Some(&[3; 32])).unwrap_err().status(),
        409
    );
    assert_eq!(activate_request.check(None).unwrap_err().status(), 409);
    let f = fixture();
    let answer = ActivateAnswer {
        activated: f.manifest.hash(),
        imported: 7,
        head: f.manifest.body().head,
    };
    assert_eq!(ActivateAnswer::parse(&answer.to_json()).unwrap(), answer);
}

#[test]
fn test_import_start_checks_in_order() {
    let f = fixture();
    let n_key = next_key().verifying_key().to_bytes();
    let old = old_key().verifying_key().to_bytes();
    let transfer = ExportTransfer::sign(
        &identity(),
        ExportTransferBody {
            identity: f.id,
            freeze_hash: f.freeze.hash(),
            manifest_hash: f.manifest.hash(),
            from: Inbox::new(OLD, old),
            to: Inbox::new(NEXT, n_key),
            issued_at: START + 4_500,
        },
    )
    .unwrap();
    let start = ImportStart {
        manifest: f.manifest.signed().clone(),
        freeze: f.freeze.signed().clone(),
        transfer: Some(transfer.signed().clone()),
    };
    assert_eq!(ImportStart::parse(&start.to_json()).unwrap(), start);
    assert!(ImportStart::parse(br#"{"manifest":null}"#).is_err());
    let none = |_: &[u8; 32]| false;
    let cx = |current| StartChecks {
        identity: &f.id,
        held: Some(&f.doc),
        origin: NEXT,
        service_key: &n_key,
        cancelled: &none,
        max_import_bytes: MAX_IMPORT_BYTES,
        current,
    };
    match start.check(&cx(None)).unwrap() {
        StartDecision::Begin(started) => {
            assert_eq!(started.manifest, f.manifest);
            assert_eq!(started.transfer.as_ref(), Some(&transfer));
        }
        other => panic!("{other:?}"),
    }
    let same = CurrentImport {
        manifest_hash: f.manifest.hash(),
        activated: false,
        freeze_issued_at: 0,
    };
    assert!(matches!(
        start.check(&cx(Some(same))).unwrap(),
        StartDecision::Status(Some(_))
    ));
    let other = CurrentImport {
        manifest_hash: [9; 32],
        ..same
    };
    assert!(
        matches!(
            start.check(&cx(Some(other))).unwrap(),
            StartDecision::Begin(_)
        ),
        "a newer freeze replaces"
    );
    let newer = CurrentImport {
        freeze_issued_at: START + 3_500,
        ..other
    };
    assert_eq!(start.check(&cx(Some(newer))).unwrap_err().status(), 409);
    let activated = CurrentImport {
        activated: true,
        ..other
    };
    assert_eq!(start.check(&cx(Some(activated))).unwrap_err().status(), 409);
    // Step 2: the freeze verifies (401) and names this service (400); not cancelled (409).
    let mut forged = start.clone();
    forged.freeze.sig = b64(&[0; 64]);
    assert_eq!(forged.check(&cx(None)).unwrap_err().status(), 401);
    let elsewhere = StartChecks {
        origin: "https://else.example",
        ..cx(None)
    };
    assert_eq!(start.check(&elsewhere).unwrap_err().status(), 400);
    let all = |_: &[u8; 32]| true;
    let cancelled = StartChecks {
        cancelled: &all,
        ..cx(None)
    };
    assert_eq!(start.check(&cancelled).unwrap_err().status(), 409);
    // Step 3: the manifest verifies with the held identity.json's key (401), or 409 without one.
    let unheld = StartChecks {
        held: None,
        ..cx(None)
    };
    assert_eq!(start.check(&unheld).unwrap_err().status(), 409);
    let mut resigned = start.clone();
    resigned.manifest = Manifest::sign(&next_key(), f.manifest.body().clone())
        .unwrap()
        .signed()
        .clone();
    assert_eq!(resigned.check(&cx(None)).unwrap_err().status(), 401);
    // Steps 5 and 6.
    let mut unbound = start.clone();
    unbound.manifest = f.resign(|b| b.next_generation = 3).signed().clone();
    unbound.transfer = None;
    assert_eq!(unbound.check(&cx(None)).unwrap_err().status(), 400);
    let small = StartChecks {
        max_import_bytes: 1,
        ..cx(None)
    };
    assert_eq!(start.check(&small).unwrap_err().status(), 413);
    // Step 7: a transfer for another manifest.
    let mut stale = start.clone();
    stale.manifest = f.resign(|b| b.last_time += 1).signed().clone();
    assert_eq!(stale.check(&cx(None)).unwrap_err().status(), 400);
    let mut bad_transfer = start.clone();
    bad_transfer.transfer = Some(SignedDoc::from_parts(b"{}", &[0; 64]));
    assert_eq!(bad_transfer.check(&cx(None)).unwrap_err().status(), 401);
}

#[test]
fn test_decide_start() {
    let current = CurrentImport {
        manifest_hash: [1; 32],
        activated: false,
        freeze_issued_at: 10,
    };
    assert!(decide_start(None, &[1; 32], 10).unwrap());
    assert!(!decide_start(Some(current), &[1; 32], 0).unwrap());
    assert!(decide_start(Some(current), &[2; 32], 11).unwrap());
    assert!(decide_start(Some(current), &[2; 32], 10).is_err());
    let activated = CurrentImport {
        activated: true,
        ..current
    };
    assert!(decide_start(Some(activated), &[2; 32], 11).is_err());
}

#[test]
fn test_abort_at_next() {
    let f = fixture();
    let unfreeze = Unfreeze::sign(&identity(), &f.freeze.hash());
    assert_eq!(
        check_abort_at_next(&unfreeze, &f.id, false, None).unwrap(),
        f.freeze.hash()
    );
    assert_eq!(
        check_abort_at_next(&unfreeze, &f.id, false, Some(&f.freeze.hash())).unwrap(),
        f.freeze.hash()
    );
    let status = |r: Result<[u8; 32], Refusal>| r.unwrap_err().status();
    assert_eq!(
        status(check_abort_at_next(&unfreeze, &f.id, true, None)),
        409
    );
    assert_eq!(
        status(check_abort_at_next(&unfreeze, &f.id, false, Some(&[3; 32]))),
        409
    );
    let other = IdentityKey::from_secret([7; 32]).public();
    assert_eq!(
        status(check_abort_at_next(&unfreeze, &other, false, None)),
        401
    );
    let answer = crate::records::DiscardAnswer::sign(&next_key(), &f.id, &f.freeze.hash());
    let carrying = unfreeze.clone().with_discarded(answer);
    assert_eq!(
        status(check_abort_at_next(&carrying, &f.id, false, None)),
        400
    );
}

// ---- The activation ----

#[test]
fn test_activation_imports_the_account() {
    let f = fixture();
    let import = f.run().unwrap();
    let app_id = app().app_id_bytes();
    assert_eq!(
        (import.seq, import.generation, import.last_time),
        (7, 1, f.now)
    );
    assert_eq!(import.chain.len(), 6);
    assert_eq!(import.reachable, [app_id]);
    assert_eq!(import.app_added_at, [(app_id, 1)]);
    assert_eq!(import.records[0].state.version, RecordVersion::new(1, 4));
    let claim: &Claim = &import.claims[0].claim;
    assert_eq!(
        (claim.step, claim.creator, claim.last_entry),
        (1, Some(app_id), Some(START + 3_000))
    );
    assert_eq!(import.batches.len(), 3);
    // Without trusted time, it waits.
    let waits = activate(
        &Activation {
            manifest: &f.manifest,
            freeze: &f.freeze,
            enrolled: &f.doc,
            now: None,
            uploads: &f.uploads,
            revoked_apps: &[],
        },
        &f.parts,
    );
    refused(waits, ErrorCode::Unavailable, "trusted time");
    // The enrollment's revoked apps stay tombstones; one the export lacks is added.
    let revoked = [app_id, other_app().app_id_bytes()];
    let held = activate(
        &Activation {
            manifest: &f.manifest,
            freeze: &f.freeze,
            enrolled: &f.doc,
            now: Some(f.now),
            uploads: &f.uploads,
            revoked_apps: &revoked,
        },
        &f.parts,
    )
    .unwrap();
    assert_eq!(held.apps.len(), 2);
    assert!(held.apps.iter().all(|a| a.revoked && a.is_tombstone()));
    assert!(held.reachable.is_empty() && held.app_added_at.is_empty());
}

#[test]
fn test_activation_reads_and_orders_the_parts() {
    let f = fixture();
    let manifest = f.resign(|b| b.parts += 1);
    refused(
        f.run_manifest(&manifest, &f.parts),
        ErrorCode::BadRequest,
        "number of parts",
    );
    let swapped = f.with(|p| p.swap(2, 3));
    refused(f.run_with(&swapped), ErrorCode::BadRequest, "out of order");
    let overlapping = f.with(|p| {
        let ai = p.iter().position(|x| x.kind() == "app").unwrap();
        for (i, (first, last)) in [(1, 2), (2, 3)].into_iter().enumerate() {
            p.insert(
                ai + 1 + i,
                Part::KeyBundle(KeyBundlePart {
                    app_id: app().app_id_bytes(),
                    bundle: KeyBundle::from_parts(vec![1], [1; 64]),
                    seq: 2,
                    first_epoch: first,
                    last_epoch: last,
                }),
            );
        }
    });
    refused(
        f.run_with(&overlapping),
        ErrorCode::BadRequest,
        "key_bundle parts",
    );
}

#[test]
fn test_activation_identity_and_heads() {
    let f = fixture();
    let mut bad_sig = f.parts.clone();
    if let Part::Meta(m) = &mut bad_sig[0] {
        m.identity.sig = b64(&[0; 64]);
    }
    refused(f.run_with(&bad_sig), ErrorCode::BadSignature, "");
    // Enrolled with a later version, the export's is behind it.
    let mut later = f.doc.body().clone();
    later.version = 2;
    let enrolled = IdentityDoc::sign(&identity(), later.clone()).unwrap();
    let behind = activate(
        &Activation {
            manifest: &f.manifest,
            freeze: &f.freeze,
            enrolled: &enrolled,
            now: Some(f.now),
            uploads: &f.uploads,
            revoked_apps: &[],
        },
        &f.parts,
    );
    refused(behind, ErrorCode::Conflict, "goes back on the enrolled one");
    // The same version, other bytes.
    let mut same = f.doc.body().clone();
    same.data_epoch = 1;
    same.signer = [8; 16];
    let other = IdentityDoc::sign(&identity(), same).unwrap();
    let differs = activate(
        &Activation {
            manifest: &f.manifest,
            freeze: &f.freeze,
            enrolled: &other,
            now: Some(f.now),
            uploads: &f.uploads,
            revoked_apps: &[],
        },
        &f.parts,
    );
    assert!(differs.is_err());
    // The head and the checkpoint are the old service's, the checkpoint before the head.
    let mut head = f.manifest.body().head;
    head.sig = [0; 64];
    refused(
        f.run_manifest(&f.resign(|b| b.head = head), &f.parts),
        ErrorCode::BadSignature,
        "the head",
    );
    let tip = |index: usize, seq: u64, generation: u64| ChainTip {
        generation,
        seq,
        chain_hash: f.stubs[index].chain_hash,
    };
    let mut cp = SignedHead::sign(&old_key(), &f.id, &tip(1, 2, 1));
    cp.sig = [0; 64];
    refused(
        f.run_manifest(&f.resign(|b| b.checkpoint = Some(cp)), &f.parts),
        ErrorCode::BadSignature,
        "the checkpoint",
    );
    // At the head, or of a later generation.
    for c in [tip(5, 7, 1), tip(1, 2, 2)] {
        let cp = SignedHead::sign(&old_key(), &f.id, &c);
        let m = f.resign(|b| b.checkpoint = Some(cp));
        refused(
            f.run_manifest(&m, &f.parts),
            ErrorCode::Conflict,
            "the checkpoint isn't",
        );
    }
    // The meta part's generation and seq are the head's.
    let mut parts = f.parts.clone();
    if let Part::Meta(m) = &mut parts[0] {
        m.seq = 5;
    }
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "the meta part's generation or seq",
    );
}

#[test]
fn test_activation_chain_rules() {
    let f = fixture();
    // A document that isn't its stub's.
    let parts = f.with(|p| {
        let doc = chain_mut(p, 3).doc.clone();
        chain_mut(p, 2).doc = doc;
    });
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "the chain part at seq 2",
    );
    // A stub missing from the chain: the link breaks.
    let parts = f.with(|p| p.retain(|x| !matches!(x, Part::Chain(c) if c.seq == 4)));
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "the chain part at seq 6",
    );
    // A chain that doesn't end at the head.
    let tip = ChainTip {
        generation: 1,
        seq: 6,
        chain_hash: f.stubs[4].chain_hash,
    };
    let early = f.resign(|b| b.head = SignedHead::sign(&old_key(), &f.id, &tip));
    refused(
        f.run_manifest(&early, &f.parts),
        ErrorCode::Conflict,
        "the meta part's generation or seq",
    );
    let parts = f.with(|p| {
        if let Part::Meta(m) = &mut p[0] {
            m.seq = 6;
        }
    });
    refused(
        f.run_manifest(
            &f.resign(|b| {
                b.head = SignedHead::sign(&old_key(), &f.id, &tip);
                b.parts = parts.len() as u64
            }),
            &parts,
        ),
        ErrorCode::Conflict,
        "doesn't end at the manifest's head",
    );
    // The freeze transition's document dropped, or the manifest naming another freeze.
    let parts = f.with(|p| chain_mut(p, 7).doc = None);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "its document was dropped",
    );
    let other = f.resign(|b| b.freeze_hash = [3; 32]);
    refused(
        f.run_manifest(&other, &f.parts),
        ErrorCode::Conflict,
        "names another freeze",
    );
    // `last_time` before the transition's `at`, or ahead of this service's time.
    let early = f.resign(|b| b.last_time -= 1);
    refused(
        f.run_manifest(&early, &f.parts),
        ErrorCode::Conflict,
        "last_time is before",
    );
    let mut late = f.clone();
    late.now = f.now - crate::records::CLOCK_TOLERANCE_MS;
    late.run().unwrap();
    late.now -= 1;
    refused(
        late.run(),
        ErrorCode::Conflict,
        "ahead of this service's time",
    );
}

#[test]
fn test_activation_newest_identity_item() {
    let f = fixture();
    let mut v2 = f.doc.body().clone();
    v2.version = 2;
    let newer = IdentityDoc::sign(&identity(), v2).unwrap();
    let parts = f.with(|p| {
        if let Part::Meta(m) = &mut p[0] {
            m.identity = newer.signed().clone();
        }
    });
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "newest identity item",
    );
}

#[test]
fn test_activation_uploaded_heads() {
    let mut f = fixture();
    let app_id = app().app_id_bytes();
    let head_at = |seq: u64, hash: [u8; 32]| UploadedHead {
        app_id,
        head: SignedHead::sign(
            &old_key(),
            &f.id,
            &ChainTip {
                generation: 1,
                seq,
                chain_hash: hash,
            },
        ),
    };
    f.uploads.heads = vec![
        head_at(3, f.stubs[2].chain_hash),
        head_at(7, f.stubs[5].chain_hash),
    ];
    f.run().unwrap();
    f.uploads.heads = vec![head_at(3, [7; 32])];
    refused(f.run(), ErrorCode::Conflict, "isn't on the imported chain");
    f.uploads.heads = vec![head_at(8, [7; 32])];
    refused(f.run(), ErrorCode::Conflict, "isn't on the imported chain");
    // With a checkpoint at 3, a head before it is ignored, one at it is checked.
    let checkpoint = SignedHead::sign(
        &old_key(),
        &f.id,
        &ChainTip {
            generation: 1,
            seq: 3,
            chain_hash: f.stubs[2].chain_hash,
        },
    );
    let mut after: Vec<Part> = f.parts.clone();
    after.retain(|p| !matches!(p, Part::Chain(c) if c.seq <= 3));
    let m = f.resign(|b| {
        b.checkpoint = Some(checkpoint);
        b.parts = after.len() as u64
    });
    f.uploads.heads = vec![head_at(1, [7; 32])];
    f.run_manifest(&m, &after).unwrap();
    f.uploads.heads = vec![head_at(3, [7; 32])];
    refused(
        f.run_manifest(&m, &after),
        ErrorCode::Conflict,
        "isn't on the imported chain",
    );
    f.uploads.heads = vec![head_at(3, f.stubs[2].chain_hash)];
    f.run_manifest(&m, &after).unwrap();
    // The chain parts must start right after the checkpoint.
    let mut gap = after.clone();
    gap.retain(|p| !matches!(p, Part::Chain(c) if c.seq == 4));
    let mg = f.resign(|b| {
        b.checkpoint = Some(checkpoint);
        b.parts = gap.len() as u64
    });
    f.uploads.heads.clear();
    refused(
        f.run_manifest(&mg, &gap),
        ErrorCode::Conflict,
        "the chain part at seq 6",
    );
}

#[test]
fn test_activation_apps() {
    let f = fixture();
    // Every listed app has a part.
    let parts = f.with(|p| p.retain(|x| x.kind() != "app"));
    refused(f.run_with(&parts), ErrorCode::Conflict, "no app part");
    // A record of another app.
    let other = other_app();
    let other_record = AppRecord::sign(
        &other,
        AppRecordBody::new(&cert_of(&other), Vec::new(), START),
    )
    .unwrap();
    let parts = f.with(|p| app_mut(p).record = Some(other_record.signed().clone()));
    refused(f.run_with(&parts), ErrorCode::BadRequest, "another app's");
    // Receive keys out of order, not the chain item, or not the chain's newest.
    let parts = f.with(|p| {
        let a = app_mut(p);
        let k = a.receive_keys[0].clone();
        a.receive_keys.push(k);
    });
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "increasing n and seq",
    );
    let parts = f.with(|p| app_mut(p).receive_keys[0].1 = 4);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "isn't that chain item",
    );
    let parts = f.with(|p| app_mut(p).receive_keys.clear());
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "isn't the chain's newest",
    );
    let parts = f.with(|p| app_mut(p).record = None);
    refused(
        f.run_with(&parts),
        ErrorCode::BadRequest,
        "without a record",
    );
    // A key bundle part without the identity's signature.
    let parts = f.with(|p| {
        let ai = p.iter().position(|x| x.kind() == "app").unwrap();
        p.insert(
            ai + 1,
            Part::KeyBundle(KeyBundlePart {
                app_id: app().app_id_bytes(),
                bundle: KeyBundle::from_parts(vec![1], [1; 64]),
                seq: 2,
                first_epoch: 1,
                last_epoch: 1,
            }),
        );
    });
    refused(
        f.run_with(&parts),
        ErrorCode::BadSignature,
        "a key bundle part",
    );
    // A renewed certificate of another app.
    let parts = f.with(|p| app_mut(p).renewed_cert = Some((cert_of(&other).signed().clone(), 4)));
    refused(
        f.run_with(&parts),
        ErrorCode::BadRequest,
        "renewed certificate",
    );
}

#[test]
fn test_activation_revoke_in_chain_marks_the_app() {
    // A revoke transition before the freeze makes the app revoked, whatever its part says.
    let f = fixture();
    let import = f.run().unwrap();
    assert!(!import.apps[0].revoked);
    let mut part = f.parts[f.index("app")].clone();
    if let Part::App(a) = &mut part {
        a.revoked_at_ms = Some(START);
    }
    let parts = f.with(|p| {
        let ai = p.iter().position(|x| x.kind() == "app").unwrap();
        p[ai] = part;
    });
    let import = f.run_with(&parts).unwrap();
    assert!(import.apps[0].revoked);
    assert!(import.reachable.is_empty());
}

#[test]
fn test_activation_record_addresses_bind_inline_chain_and_divergent_writes() {
    let mut forged = record_put();
    forged.expected_version = RecordVersion::new(1, 2);
    forged.id_inputs.blinded_key[0] ^= 1;
    let f = fixture_of(&app(), &app(), forged.clone());
    refused(f.run(), ErrorCode::Conflict, "invalid address");
    let mut parts = f.parts.clone();
    let carried = chain_mut(&mut parts, 4).doc.take();
    record_mut(&mut parts).op = carried;
    refused(f.run_with(&parts), ErrorCode::Conflict, "invalid address");

    let f = divergent_fixture();
    let valid = record_put();
    for (put, key, accepted) in [
        (valid.clone(), valid.key, true),
        (valid.clone(), [0; 32], false),
        (forged, valid.key, false),
    ] {
        let mut parts = f.parts.clone();
        let signed = op(OpKind::RecordPut(put), batch(8, 1));
        parts.push(Part::Divergent(DivergentPart {
            key,
            index: 0,
            upload: signed.signed().clone(),
        }));
        if accepted {
            f.run_with(&parts).unwrap();
        } else {
            refused(f.run_with(&parts), ErrorCode::Conflict, "invalid address");
        }
    }
}

fn divergent_parts(f: &Fixture, write: &SignedOp) -> Vec<Part> {
    let OpKind::RecordPut(put) = &write.body().kind else {
        unreachable!()
    };
    f.with(|parts| {
        parts.push(Part::Divergent(DivergentPart {
            key: put.key,
            index: 0,
            upload: write.signed().clone(),
        }));
    })
}

fn divergent_fixture() -> Fixture {
    second_generation(vec![ServiceKeyEntry {
        generation: 1,
        key: old_key().verifying_key().to_bytes(),
    }])
}

fn unscoped_source_and_write() -> (Fixture, SignedOp) {
    let put = record_put();
    let write = op(OpKind::RecordPut(put.clone()), batch(11, 1));
    (fixture_of(&app(), &app(), put), write)
}

fn divergent_scoped_source_and_write() -> (Fixture, SignedOp) {
    let (source, write) = scoped_source_and_write();
    (
        generation_two(
            source,
            vec![ServiceKeyEntry {
                generation: 1,
                key: old_key().verifying_key().to_bytes(),
            }],
            |_| {},
        ),
        write,
    )
}

#[test]
fn test_activation_divergent_rejects_zeroed_signature() {
    let f = divergent_fixture();
    let mut forged = op(OpKind::RecordPut(record_put()), batch(13, 1))
        .signed()
        .clone();
    forged.sig = b64(&[0; 64]);
    let forged = SignedOp::peek(&forged).unwrap();
    let parts = divergent_parts(&f, &forged);
    refused(f.run_with(&parts), ErrorCode::BadSignature, "divergent");
}

#[test]
fn test_activation_divergent_rejects_non_base64_signature() {
    let f = divergent_fixture();
    let mut forged = op(OpKind::RecordPut(record_put()), batch(13, 1))
        .signed()
        .clone();
    forged.sig = "not-base64!".into();
    let forged = SignedOp::peek(&forged).unwrap();
    let parts = divergent_parts(&f, &forged);
    refused(f.run_with(&parts), ErrorCode::BadSignature, "divergent");
}

#[test]
fn test_activation_divergent_rejects_wrong_length_signature() {
    let f = divergent_fixture();
    let mut forged = op(OpKind::RecordPut(record_put()), batch(13, 1))
        .signed()
        .clone();
    forged.sig = b64(&[0; 63]);
    let forged = SignedOp::peek(&forged).unwrap();
    let parts = divergent_parts(&f, &forged);
    refused(f.run_with(&parts), ErrorCode::BadSignature, "divergent");
}

#[test]
fn test_activation_divergent_rejects_impersonated_writer() {
    let f = divergent_fixture();
    let impersonated = op_by(&other_app(), OpKind::RecordPut(record_put()), batch(13, 1));
    let parts = divergent_parts(&f, &impersonated);
    refused(f.run_with(&parts), ErrorCode::BadSignature, "divergent");
}

#[test]
fn test_activation_divergent_requires_record_scope() {
    let f = divergent_fixture();
    let unauthorized = op(
        OpKind::RecordPut(record_at_policy(Policy::new(SCOPE, &["scope-b"]))),
        batch(13, 1),
    );
    let parts = divergent_parts(&f, &unauthorized);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "required record scope",
    );
}

#[test]
fn test_activation_divergent_retains_valid_write() {
    let f = divergent_fixture();
    let put = record_put();
    let key = put.key;
    let valid = op(OpKind::RecordPut(put), batch(13, 1));
    let upload = valid.signed().clone();
    let parts = divergent_parts(&f, &valid);
    let import = f.run_with(&parts).unwrap();
    assert_eq!(import.divergent, [(key, vec![upload])]);
}

#[test]
fn test_activation_divergent_requires_app_id() {
    let f = divergent_fixture();
    let without_writer = SignedOp::sign(
        &identity(),
        OpBody {
            identity: identity().public(),
            app_id: None,
            generation: 1,
            batch: batch(13, 1),
            conditions: Vec::new(),
            kind: OpKind::RecordPut(record_put()),
        },
    )
    .unwrap();
    let parts = divergent_parts(&f, &without_writer);
    refused(f.run_with(&parts), ErrorCode::Conflict, "no app writer");
}

#[test]
fn test_activation_divergent_requires_verified_writer_certificate() {
    let f = divergent_fixture();
    let other = other_app();
    let foreign = SignedOp::sign(
        &other,
        OpBody {
            identity: identity().public(),
            app_id: Some(other.app_id_bytes()),
            generation: 1,
            batch: batch(13, 1),
            conditions: Vec::new(),
            kind: OpKind::RecordPut(record_put()),
        },
    )
    .unwrap();
    let parts = divergent_parts(&f, &foreign);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "no certificate in the writer's app part",
    );
}

#[test]
fn test_activation_divergent_retains_app_certificate_refusal() {
    let f = divergent_fixture();
    let valid = op(OpKind::RecordPut(record_put()), batch(13, 1));
    let mut parts = divergent_parts(&f, &valid);
    let mut body = AppRecordBody::new(&f.cert, Vec::new(), START);
    body.cert.body = b64(b"not json");
    let bytes = body.to_json().unwrap();
    let sig = crate::signing::Signs::sign_fields(&app(), crate::labels::sig::APP_RECORD, &[&bytes]);
    app_mut(&mut parts).record = Some(SignedDoc::from_parts(&bytes, &sig));
    refused(f.run_with(&parts), ErrorCode::BadSignature, "app-cert");
}

#[test]
fn test_activation_divergent_enforces_generation_and_permanent_policy() {
    let f = divergent_fixture();
    let run = |put| {
        let write = op(OpKind::RecordPut(put), batch(13, 1));
        let parts = divergent_parts(&f, &write);
        f.run_with(&parts)
    };

    let mut body = op(OpKind::RecordPut(record_put()), batch(13, 1))
        .body()
        .clone();
    body.generation = 2;
    let equal = SignedOp::sign(&app(), body.clone()).unwrap();
    let parts = divergent_parts(&f, &equal);
    refused(f.run_with(&parts), ErrorCode::Conflict, "later generation");
    body.generation = 3;
    let later = SignedOp::sign(&app(), body).unwrap();
    let parts = divergent_parts(&f, &later);
    refused(f.run_with(&parts), ErrorCode::Conflict, "later generation");

    refused(
        run(permanent_record_put(2)),
        ErrorCode::Conflict,
        "permanent policy",
    );
    run(permanent_record_put(1)).unwrap();
}

#[test]
fn test_activation_divergent_receipts_bind_and_agree_on_date() {
    // The current write also carried as divergent: its authenticated receipt is a valid date.
    let (mut f, current) = divergent_scoped_source_and_write();
    let parts = divergent_parts(&f, &current);
    f.uploads.proofs = vec![record_upload(&f)];
    f.run_with(&parts).unwrap();

    // The same receipt does not bind another signed operation. With the divergent writer's
    // grant expired but the current record's own grant valid, only a missing date allows this.
    let (mut f, current) = divergent_scoped_source_and_write();
    let OpKind::RecordPut(put) = &current.body().kind else {
        unreachable!()
    };
    let other = op(OpKind::RecordPut(put.clone()), batch(13, 1));
    let mut parts = divergent_parts(&f, &other);
    expire_divergent_grant(&mut parts);
    record_mut(&mut parts).cert = Some(f.cert.signed().clone());
    f.uploads.proofs = vec![record_upload(&f)];
    f.run_with(&parts).unwrap();

    // A bound receipt whose stub is not the imported chain's at its seq is no date either.
    let (mut f, current) = divergent_scoped_source_and_write();
    let original = TransitionProof::peek(&f.record_proof).unwrap();
    let env = original.envelope();
    let (stub, _) = ChainTip {
        generation: 1,
        seq: 3,
        chain_hash: f.stubs[2].chain_hash,
    }
    .append(
        4,
        env.server_time - 1,
        ItemType::Op,
        env.item_hash,
        Some(batch(11, 1)),
    )
    .unwrap();
    let mut body = original.body().clone();
    body.chain = stub;
    let off_chain = TransitionProof::sign(&old_key(), &f.id, body).unwrap();
    f.uploads.proofs = vec![UploadedProof {
        app_id: app().app_id_bytes(),
        proof: off_chain,
    }];
    let parts = divergent_parts(&f, &current);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "not on the imported chain",
    );

    // Behind a checkpoint the chain hashes are unavailable, but two bound receipts still
    // cannot establish different write times.
    let key2 = SigningKey::from_bytes(&[15; 32]);
    let (source, current) = scoped_source_and_write();
    let mut f = generation_two(
        source,
        vec![ServiceKeyEntry {
            generation: 1,
            key: old_key().verifying_key().to_bytes(),
        }],
        |_| {},
    );
    let original = TransitionProof::peek(&f.record_proof).unwrap();
    let env = original.envelope();
    let (stub, _) = ChainTip {
        generation: 1,
        seq: 4,
        chain_hash: f.stubs[3].chain_hash,
    }
    .append(
        5,
        env.server_time + 1,
        ItemType::Op,
        env.item_hash,
        Some(batch(11, 1)),
    )
    .unwrap();
    let mut body = original.body().clone();
    body.chain = stub;
    body.version = Some(5);
    body.state["version"] = json!(5);
    body.state["revision"]["seq"] = json!(5);
    let conflicting = TransitionProof::sign(&old_key(), &f.id, body).unwrap();
    f.uploads.proofs = vec![
        record_upload(&f),
        UploadedProof {
            app_id: app().app_id_bytes(),
            proof: conflicting,
        },
    ];
    let parts = divergent_parts(&f, &current);
    refused(
        f.run_signed(&key2, &parts),
        ErrorCode::Conflict,
        "not on the imported chain",
    );
}

#[test]
fn test_activation_divergent_checks_scoped_grant_expiry_and_renewal() {
    let key2 = SigningKey::from_bytes(&[15; 32]);
    let service_key = || ServiceKeyEntry {
        generation: 1,
        key: old_key().verifying_key().to_bytes(),
    };
    let (source, current) = scoped_source_and_write();
    let mut f = generation_two(source, vec![service_key()], |_| {});
    let mut parts = divergent_parts(&f, &current);
    expire_divergent_grant(&mut parts);
    record_mut(&mut parts).cert = Some(f.cert.signed().clone());
    f.uploads.proofs = vec![record_upload(&f)];
    refused(
        f.run_signed(&key2, &parts),
        ErrorCode::Conflict,
        "not in force at the write",
    );

    let write_at = START + 2_000;
    for (until, accepted) in [
        (None, true),
        (Some(write_at + 1), true),
        (Some(write_at), false),
    ] {
        let cert = cert_of(&app());
        let (source, current) = scoped_source_and_write();
        let mut f = generation_two(source, vec![service_key()], |b| {
            b.apps[0].cert = [9; 32];
            b.renewed.push(crate::records::RenewedCert {
                app_id: cert.app_id(),
                cert: cert.hash(),
                until,
            });
        });
        f.uploads.proofs = vec![record_upload(&f)];
        let parts = divergent_parts(&f, &current);
        let result = f.run_signed(&key2, &parts);
        if accepted {
            result.unwrap();
        } else {
            refused(result, ErrorCode::Conflict, "not in force at the write");
        }
    }
}

#[test]
fn test_activation_divergent_checks_removed_writer_cutoff() {
    let key2 = SigningKey::from_bytes(&[15; 32]);
    let write_at = START + 2_000;
    for (distrust_from, accepted) in [
        (write_at - 1, false),
        (write_at, true),
        (write_at + 1, true),
    ] {
        let (source, current) = scoped_source_and_write();
        let mut f = generation_two(
            source,
            vec![ServiceKeyEntry {
                generation: 1,
                key: old_key().verifying_key().to_bytes(),
            }],
            |b| {
                b.apps.clear();
                b.removed.push(crate::records::RemovedApp {
                    app_id: app().app_id_bytes(),
                    distrust_from,
                });
            },
        );
        f.uploads.proofs = vec![record_upload(&f)];
        let parts = divergent_parts(&f, &current);
        let result = f.run_signed(&key2, &parts);
        if accepted {
            result.unwrap();
        } else {
            refused(result, ErrorCode::Conflict, "not in force at the write");
        }
    }
}

fn run_divergent_with_original_stub(expired: bool, base: RecordVersion) -> Result<Import, Refusal> {
    let (old, current) = scoped_source_and_write_with_base(base);
    let key = SigningKey::from_bytes(&[15; 32]);
    let f = generation_two(
        old.clone(),
        vec![ServiceKeyEntry {
            generation: 1,
            key: old_key().verifying_key().to_bytes(),
        }],
        |_| {},
    );
    let mut parts = f.parts.clone();
    let earlier: Vec<_> = old
        .parts
        .iter()
        .filter_map(|part| match part {
            Part::Chain(c) if (4..=6).contains(&c.seq) => Some(part.clone()),
            _ => None,
        })
        .collect();
    parts.splice(1..1, earlier);
    parts.extend(
        old.parts
            .iter()
            .filter(|p| matches!(p, Part::Batch(_)))
            .cloned(),
    );
    if expired {
        expire_divergent_grant(&mut parts);
        record_mut(&mut parts).cert = Some(f.cert.signed().clone());
    }
    let OpKind::RecordPut(put) = &current.body().kind else {
        unreachable!()
    };
    parts.push(Part::Divergent(DivergentPart {
        key: put.key,
        index: 0,
        upload: current.signed().clone(),
    }));
    let mut body = f.manifest.body().clone();
    body.parts = parts.len() as u64;
    body.checkpoint = Some(SignedHead::sign(
        &key,
        &f.id,
        &ChainTip {
            generation: 1,
            seq: 3,
            chain_hash: old.stubs[2].chain_hash,
        },
    ));
    f.run_manifest(&Manifest::sign(&key, body).unwrap(), &parts)
}

#[test]
fn test_activation_divergent_uses_original_chain_date() {
    run_divergent_with_original_stub(false, RecordVersion::NONE).unwrap();
    refused(
        run_divergent_with_original_stub(true, RecordVersion::NONE),
        ErrorCode::Conflict,
        "not in force at the write",
    );
}

#[test]
fn test_activation_divergent_chain_evidence_is_above_signed_base() {
    for base in [4, 5] {
        refused(
            run_divergent_with_original_stub(false, RecordVersion::new(1, base)),
            ErrorCode::Conflict,
            "above the signed base",
        );
    }
    run_divergent_with_original_stub(false, RecordVersion::new(1, 3)).unwrap();
    run_divergent_with_original_stub(false, RecordVersion::new(1, 1)).unwrap();
}

fn run_divergent_receipt_with_base(base: RecordVersion) -> Result<Import, Refusal> {
    let (source, current) = scoped_source_and_write_with_base(base);
    let mut f = generation_two(
        source,
        vec![ServiceKeyEntry {
            generation: 1,
            key: old_key().verifying_key().to_bytes(),
        }],
        |_| {},
    );
    f.uploads.proofs = vec![record_upload(&f)];
    let parts = divergent_parts(&f, &current);
    f.run_with(&parts)
}

#[test]
fn test_activation_divergent_receipt_evidence_is_above_signed_base() {
    for base in [4, 5] {
        refused(
            run_divergent_receipt_with_base(RecordVersion::new(1, base)),
            ErrorCode::Conflict,
            "above the signed base",
        );
    }
    run_divergent_receipt_with_base(RecordVersion::new(1, 3)).unwrap();
    run_divergent_receipt_with_base(RecordVersion::new(1, 1)).unwrap();
}

fn removed_divergent(source: Fixture, distrust_from: u64, until: Option<u64>) -> Fixture {
    generation_two(
        source,
        vec![ServiceKeyEntry {
            generation: 1,
            key: old_key().verifying_key().to_bytes(),
        }],
        |b| {
            b.apps.clear();
            b.removed.push(crate::records::RemovedApp {
                app_id: app().app_id_bytes(),
                distrust_from,
            });
            if let Some(until) = until {
                let cert = cert_of(&app());
                b.renewed.push(crate::records::RenewedCert {
                    app_id: cert.app_id(),
                    cert: cert.hash(),
                    until: Some(until),
                });
            }
        },
    )
}

#[test]
fn test_activation_divergent_removed_requires_date_for_every_policy() {
    let write_at = START + 2_000;
    let (source, current) = unscoped_source_and_write();
    let f = removed_divergent(source, write_at + 1, None);
    let parts = divergent_parts(&f, &current);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "not in force at the write",
    );

    let (source, current) = scoped_source_and_write();
    let f = removed_divergent(source, write_at + 1, None);
    let parts = divergent_parts(&f, &current);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "not in force at the write",
    );

    for (distrust_from, accepted) in [(write_at - 1, false), (write_at, true)] {
        let (source, current) = unscoped_source_and_write();
        let mut f = removed_divergent(source, distrust_from, None);
        f.uploads.proofs = vec![record_upload(&f)];
        let parts = divergent_parts(&f, &current);
        let result = f.run_with(&parts);
        if accepted {
            result.unwrap();
        } else {
            refused(result, ErrorCode::Conflict, "not in force at the write");
        }
    }
}

#[test]
fn test_activation_divergent_removed_closed_renewal_covers_both_policy_kinds() {
    let write_at = START + 2_000;
    for (until, accepted) in [(write_at, false), (write_at + 1, true)] {
        let (source, current) = unscoped_source_and_write();
        let mut unscoped = removed_divergent(source, write_at + 1, Some(until));
        unscoped.uploads.proofs = vec![record_upload(&unscoped)];
        let parts = divergent_parts(&unscoped, &current);
        let result = unscoped.run_with(&parts);
        if accepted {
            result.unwrap();
        } else {
            refused(result, ErrorCode::Conflict, "not in force at the write");
        }

        let (source, current) = scoped_source_and_write();
        let mut scoped = removed_divergent(source, write_at + 1, Some(until));
        scoped.uploads.proofs = vec![record_upload(&scoped)];
        let parts = divergent_parts(&scoped, &current);
        let result = scoped.run_with(&parts);
        if accepted {
            result.unwrap();
        } else {
            refused(result, ErrorCode::Conflict, "not in force at the write");
        }
    }
}

#[test]
fn test_activation_divergent_checks_shape_and_upload_base() {
    let f = divergent_fixture();
    let run = |put| {
        let write = op(OpKind::RecordPut(put), batch(13, 1));
        let parts = divergent_parts(&f, &write);
        f.run_with(&parts)
    };

    let mut wrong_scope = record_put();
    wrong_scope.value_sealed.scope = "scope-b".into();
    refused(
        run(wrong_scope),
        ErrorCode::Conflict,
        "sealed value's scope",
    );
    refused(
        run(record_at_policy(Policy::new(SCOPE, &["not a scope"]))),
        ErrorCode::Conflict,
        "write_scopes entry",
    );
    let mut bad_ciphertext = record_put();
    bad_ciphertext.value_sealed.ct = vec![0; 17];
    refused(
        run(bad_ciphertext),
        ErrorCode::Conflict,
        "sealed value whose length",
    );

    let mut later_base = record_put();
    later_base.expected_version = RecordVersion::new(2, 1);
    refused(run(later_base), ErrorCode::Conflict, "upload version");
    let mut overflow = record_put();
    overflow.expected_version = RecordVersion::new(1, crate::json::MAX_INT);
    refused(run(overflow), ErrorCode::Conflict, "upload version");
    let mut past_wire_integer = record_put();
    past_wire_integer.expected_version = RecordVersion::new(1, crate::json::MAX_INT + 1);
    let mut body = op(OpKind::RecordPut(record_put()), batch(13, 1))
        .body()
        .clone();
    body.kind = OpKind::RecordPut(past_wire_integer.clone());
    let bytes = body.to_json().unwrap();
    let sig = crate::signing::Signs::sign_fields(
        &app(),
        crate::labels::sig::OP,
        &[&body.identity, &bytes],
    );
    let mut parts = f.parts.clone();
    parts.push(Part::Divergent(DivergentPart {
        key: past_wire_integer.key,
        index: 0,
        upload: SignedDoc::from_parts(&bytes, &sig),
    }));
    refused(f.run_with(&parts), ErrorCode::Conflict, "invalid address");

    let mut successor = record_put();
    successor.expected_version = RecordVersion::new(1, 1);
    run(successor).unwrap();
}

#[test]
fn test_activation_records() {
    let f = fixture();
    // The op carried as well, the same bytes, imports; other bytes don't.
    let op4 = match &f.parts[4] {
        Part::Chain(c) => c.doc.clone(),
        _ => unreachable!(),
    };
    let parts = f.with(|p| record_mut(p).op = op4.clone());
    f.run_with(&parts).unwrap();
    let op5 = match &f.parts[5] {
        Part::Chain(c) => c.doc.clone(),
        _ => unreachable!(),
    };
    let parts = f.with(|p| record_mut(p).op = op5);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "its op isn't the chain item at its seq",
    );
    let parts = f.with(|p| chain_mut(p, 4).doc = None);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "op is null and no chain part",
    );
    // The writer's certificate: named, or the app part's; another app's doesn't verify.
    let parts = f.with(|p| record_mut(p).cert = Some(f.cert.signed().clone()));
    f.run_with(&parts).unwrap();
    let parts = f.with(|p| record_mut(p).cert = Some(cert_of(&other_app()).signed().clone()));
    refused(f.run_with(&parts), ErrorCode::BadSignature, "");
    // Members that aren't the operation's.
    for change in [
        (|r: &mut RecordEntry| r.size += 1) as fn(&mut RecordEntry),
        |r| r.deleted = true,
        |r| r.read_scope = "scope-b".into(),
        |r| r.collection = [3; 32],
        |r| r.generation = 2,
    ] {
        let parts = f.with(|p| change(record_mut(p)));
        refused(
            f.run_with(&parts),
            ErrorCode::Conflict,
            "isn't its operation's",
        );
    }
    let parts = f.with(|p| record_mut(p).version = 5);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "the full chain item at its seq",
    );
    // The proof: missing, another write's, or signed by another key.
    let parts = f.with(|p| record_mut(p).proof = None);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "no proof of its current write",
    );
    let parts = f.with(|p| record_mut(p).proof = Some(f.claim_proof.signed().clone()));
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "isn't the proof of its current write",
    );
    let mut forged = f.record_proof.clone();
    forged.sig = f.claim_proof.signed().sig.clone();
    let parts = f.with(|p| record_mut(p).proof = Some(forged));
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "doesn't verify with generation 1's",
    );
    // From an upload, a record of this generation, or one carrying a proof.
    let parts = f.with(|p| record_mut(p).from_upload = true);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "isn't of an earlier generation",
    );
    // A record.put the chain holds with its document that isn't current: the record part gone.
    let parts = f.with(|p| p.retain(|x| x.kind() != "record"));
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "isn't its key's current write",
    );
}

#[test]
fn test_activation_current_inline_and_full_chain_require_above_base() {
    let run = |f: &Fixture, inline: bool| {
        if inline {
            let parts = f.with(|parts| {
                let op = chain_mut(parts, 4).doc.clone();
                record_mut(parts).op = op;
            });
            f.run_with(&parts)
        } else {
            f.run()
        }
    };
    for inline in [false, true] {
        for base in [4, 5] {
            let (f, _) = scoped_source_and_write_with_base(RecordVersion::new(1, base));
            refused(
                run(&f, inline),
                ErrorCode::Conflict,
                "above the signed base",
            );
        }
        let (f, _) = scoped_source_and_write_with_base(RecordVersion::new(1, 3));
        run(&f, inline).unwrap();
    }
}

#[test]
fn test_activation_current_attached_proof_requires_above_base() {
    let (f, _) = scoped_source_and_write_with_base(RecordVersion::new(1, 4));
    let parts = f.with(|parts| {
        expire_record_grant(parts);
    });
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "above the signed base",
    );
}

#[test]
fn test_activation_records_require_the_original_operation_scopes() {
    let update = RecordVersion::new(1, 1);
    let none = RecordVersion::NONE;
    for (base, read, create, write, delete_scope, delete, accepted) in [
        (none, SCOPE, SCOPE, "scope-b", SCOPE, false, true),
        (none, SCOPE, "scope-b", SCOPE, SCOPE, false, false),
        (none, "scope-b", SCOPE, SCOPE, SCOPE, false, false),
        (update, SCOPE, "scope-b", SCOPE, SCOPE, false, true),
        (update, SCOPE, SCOPE, "scope-b", SCOPE, false, false),
        (update, "scope-b", SCOPE, SCOPE, SCOPE, false, false),
        (update, SCOPE, SCOPE, "scope-b", SCOPE, true, false),
        (update, SCOPE, SCOPE, SCOPE, "scope-b", true, false),
        (update, "scope-b", SCOPE, SCOPE, SCOPE, true, false),
        (update, SCOPE, SCOPE, SCOPE, SCOPE, true, true),
        (none, SCOPE, SCOPE, SCOPE, SCOPE, true, false),
    ] {
        let mut put = record_at_policy(
            Policy::new(read, &[write])
                .with_create_scope(create)
                .with_delete_scope(delete_scope),
        );
        put.expected_version = base;
        if delete {
            let id = identity();
            put.value_sealed =
                SealedValue::seal(&id.scope_key(1, read), &id.public(), 1, read, &put.key, b"")
                    .unwrap();
        }
        let result = fixture_of(&app(), &app(), put).run();
        if accepted {
            result.unwrap();
        } else {
            refused(
                result,
                ErrorCode::Conflict,
                if base.is_none() && delete {
                    "nonzero expected version"
                } else {
                    "required record scope"
                },
            );
        }
    }
}

#[test]
fn test_activation_scoped_record_checks_the_grant_at_its_application() {
    let put = record_at_policy(Policy::new(SCOPE, &[SCOPE]).with_create_scope(SCOPE));
    let f = fixture_of(&app(), &app(), put);
    let mut grant = f.cert.body().clone();
    grant.expires_at = START + 2_000;
    let expired = AppCert::issue(&identity(), grant).unwrap();
    let parts = f.with(|p| record_mut(p).cert = Some(expired.signed().clone()));
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "not in force at the write",
    );
}

#[test]
fn test_activation_scoped_record_receipt_matches_the_imported_chain() {
    let put = record_at_policy(Policy::new(SCOPE, &[SCOPE]).with_create_scope(SCOPE));
    let f = fixture_of(&app(), &app(), put);
    let original = TransitionProof::peek(&f.record_proof).unwrap();
    let env = original.envelope();
    let tip = ChainTip {
        generation: 1,
        seq: 3,
        chain_hash: f.stubs[2].chain_hash,
    };
    let (other, _) = tip
        .append(
            4,
            env.server_time - 1,
            ItemType::Op,
            env.item_hash,
            Some(batch(11, 1)),
        )
        .unwrap();
    let mut body = original.body().clone();
    body.chain = other;
    let receipt = TransitionProof::sign(&old_key(), &f.id, body).unwrap();
    let mut unsigned = f.record_proof.clone();
    unsigned.sig = f.claim_proof.signed().sig.clone();
    let mut wrong_generation = *env;
    wrong_generation.generation += 1;
    let mut body = original.body().clone();
    body.chain = crate::chain::Stub::of(&wrong_generation);
    let generation = TransitionProof::sign(&old_key(), &f.id, body).unwrap();
    let mut body = original.body().clone();
    body.state["version"] = json!(env.seq + 1);
    let version = TransitionProof::sign(&old_key(), &f.id, body).unwrap();
    for floor in [3, 4] {
        let tip = ChainTip {
            seq: floor,
            chain_hash: f.stubs[floor as usize - 1].chain_hash,
            ..tip
        };
        let checkpoint = SignedHead::sign(&old_key(), &f.id, &tip);
        for proof in [
            Some(receipt.signed().clone()),
            None,
            Some(unsigned.clone()),
            Some(version.signed().clone()),
            Some(generation.signed().clone()),
            Some(f.claim_proof.signed().clone()),
        ] {
            let off_chain = proof.as_ref() == Some(receipt.signed());
            let parts = f.with(|p| {
                let op = p.iter().find_map(|part| match part {
                    Part::Chain(c) if c.seq == 4 => c.doc.clone(),
                    _ => None,
                });
                record_mut(p).op = op;
                record_mut(p).proof = proof;
                p.retain(|part| !matches!(part, Part::Chain(c) if c.seq <= floor));
            });
            let manifest = f.resign(|m| {
                m.checkpoint = Some(checkpoint);
                m.parts = parts.len() as u64;
            });
            let error = f.run_manifest(&manifest, &parts).unwrap_err();
            assert_eq!(error.code, ErrorCode::Conflict);
            if off_chain {
                assert_eq!(
                    error.reason,
                    "Dispatch wire 10.5: record.proof at seq 4 is not on the imported chain"
                );
            }
        }
    }
}

fn scoped_source() -> Fixture {
    scoped_source_and_write().0
}

fn scoped_source_and_write() -> (Fixture, SignedOp) {
    scoped_source_and_write_with_base(RecordVersion::NONE)
}

fn scoped_source_and_write_with_base(base: RecordVersion) -> (Fixture, SignedOp) {
    let mut put = record_at_policy(Policy::new(SCOPE, &[SCOPE]).with_create_scope(SCOPE));
    put.expected_version = base;
    let write = op(OpKind::RecordPut(put.clone()), batch(11, 1));
    (fixture_of(&app(), &app(), put), write)
}

fn record_upload(f: &Fixture) -> UploadedProof {
    UploadedProof {
        app_id: app().app_id_bytes(),
        proof: TransitionProof::verify(
            &f.record_proof,
            &old_key().verifying_key().to_bytes(),
            &f.id,
        )
        .unwrap(),
    }
}

fn lost_scoped_import(source: Fixture) -> Fixture {
    let mut f = generation_two(source, vec![], |b| b.recovery_from = Some(1));
    // Only the record is carried forward. The live claim would require its old service key.
    f.parts
        .retain(|p| !matches!(p, Part::Claim(_) | Part::ClaimEntry(_)));
    record_mut(&mut f.parts).proof = None;
    f
}

#[test]
fn test_rule_import_behind_checkpoint_undated() {
    let f = lost_scoped_import(scoped_source());
    let key = SigningKey::from_bytes(&[15; 32]);
    let import = f.run_signed(&key, &f.parts).unwrap();
    assert_eq!(import.records.len(), 1);
    assert!(import.records[0].part.proof.is_none());
    // The lost key cannot authenticate this receipt. Its bytes still travel with the write.
    let parts = f.with(|p| {
        record_mut(p).proof = Some(f.record_proof.clone());
        expire_record_grant(p);
    });
    let import = f.run_signed(&key, &parts).unwrap();
    assert_eq!(import.records[0].part.proof.as_ref(), Some(&f.record_proof));
    let parts = f.with(|p| record_mut(p).proof = Some(f.claim_proof.signed().clone()));
    assert_eq!(
        f.run_signed(&key, &parts).unwrap_err().code,
        ErrorCode::Conflict
    );
}

#[test]
fn test_rule_import_at_checkpoint_undated() {
    let mut f = lost_scoped_import(scoped_source());
    let key = SigningKey::from_bytes(&[15; 32]);
    let parts = f.with(|p| {
        let r = record_mut(p);
        r.seq = 6;
        r.from_upload = true;
    });
    let import = f.run_signed(&key, &parts).unwrap();
    assert_eq!(import.records.len(), 1);
    assert!(import.records[0].part.from_upload && import.records[0].part.proof.is_none());
    // Only the omission check has uploaded evidence. The admission above is fully undated.
    f.uploads.proofs.push(UploadedProof {
        app_id: app().app_id_bytes(),
        proof: TransitionProof::peek(&f.record_proof).unwrap(),
    });
    let without: Vec<_> = parts
        .into_iter()
        .filter(|part| !matches!(part, Part::Record(_)))
        .collect();
    refused(
        f.run_signed(&key, &without),
        ErrorCode::Conflict,
        "a record at a version the import doesn't hold",
    );
}

fn expire_record_grant(parts: &mut [Part]) -> AppCert {
    let mut grant = cert_of(&app()).body().clone();
    grant.expires_at = START + 2_000;
    let grant = AppCert::issue(&identity(), grant).unwrap();
    record_mut(parts).cert = Some(grant.signed().clone());
    grant
}

fn expire_divergent_grant(parts: &mut [Part]) {
    let grant = expire_record_grant(parts);
    app_mut(parts).record = Some(
        AppRecord::sign(&app(), AppRecordBody::new(&grant, Vec::new(), START))
            .unwrap()
            .signed()
            .clone(),
    );
}

fn import_with_original_stub(expired: bool) -> Result<Import, Refusal> {
    import_with_original_stub_at_base(expired, RecordVersion::NONE)
}

fn import_with_original_stub_at_base(
    expired: bool,
    base: RecordVersion,
) -> Result<Import, Refusal> {
    let (old, _) = scoped_source_and_write_with_base(base);
    let f = lost_scoped_import(old.clone());
    let key = SigningKey::from_bytes(&[15; 32]);
    let mut parts = f.parts.clone();
    let earlier: Vec<_> = old
        .parts
        .iter()
        .filter_map(|part| match part {
            Part::Chain(c) if (4..=6).contains(&c.seq) => Some(part.clone()),
            _ => None,
        })
        .collect();
    parts.splice(1..1, earlier);
    parts.extend(
        old.parts
            .iter()
            .filter(|p| matches!(p, Part::Batch(_)))
            .cloned(),
    );
    if expired {
        expire_record_grant(&mut parts);
    }
    let mut m = f.manifest.body().clone();
    m.parts = parts.len() as u64;
    m.checkpoint = Some(SignedHead::sign(
        &key,
        &f.id,
        &ChainTip {
            generation: 1,
            seq: 3,
            chain_hash: old.stubs[2].chain_hash,
        },
    ));
    f.run_manifest(&Manifest::sign(&key, m).unwrap(), &parts)
}

#[test]
fn test_rule_import_after_checkpoint_dated_only_by_original_stub() {
    let import = import_with_original_stub(false).unwrap();
    assert_eq!(import.records.len(), 1);
    assert!(import.records[0].part.proof.is_none());
    refused(
        import_with_original_stub(true),
        ErrorCode::Conflict,
        "not in force at the write",
    );
}

#[test]
fn test_activation_current_retained_stub_requires_above_base() {
    refused(
        import_with_original_stub_at_base(true, RecordVersion::new(1, 4)),
        ErrorCode::Conflict,
        "above the signed base",
    );
    import_with_original_stub_at_base(false, RecordVersion::new(1, 3)).unwrap();
}

#[test]
fn test_rule_import_behind_checkpoint_dated_only_by_uploaded_receipt() {
    let mut f = lost_scoped_import(scoped_source());
    let key = SigningKey::from_bytes(&[15; 32]);
    let parts = f.with(|p| {
        expire_record_grant(p);
    });
    // The original write is seq 4, behind checkpoint 6. No part receipt or original stub.
    assert_eq!(f.run_signed(&key, &parts).unwrap().records.len(), 1);
    f.uploads.proofs.push(record_upload(&f));
    assert_eq!(f.run_signed(&key, &f.parts).unwrap().records.len(), 1);
    refused(
        f.run_signed(&key, &parts),
        ErrorCode::Conflict,
        "not in force at the write",
    );
}

#[test]
fn test_import_refuses_bound_record_receipt_beyond_manifest_head() {
    let mut f = lost_scoped_import(scoped_source());
    let seq = f.manifest.body().head.seq + 1;
    let original = TransitionProof::peek(&f.record_proof).unwrap();
    let mut env = *original.envelope();
    env.seq = seq;
    let mut body = original.body().clone();
    body.version = Some(seq);
    body.chain = crate::chain::Stub::of(&env);
    body.state["version"] = json!(seq);
    body.state["revision"]["seq"] = json!(seq);
    let receipt = TransitionProof::sign(&old_key(), &f.id, body).unwrap();
    f.uploads.proofs.push(UploadedProof {
        app_id: app().app_id_bytes(),
        proof: receipt,
    });
    let error = f
        .run_signed(&SigningKey::from_bytes(&[15; 32]), &f.parts)
        .unwrap_err();
    assert_eq!(error.status(), 409);
    assert_eq!(
        error.reason,
        format!("Dispatch wire 10.5: record.proof at seq {seq} is not on the imported chain")
    );
}

#[test]
fn test_import_refuses_write_after_removal_cutoff() {
    let put = record_at_policy(Policy::new(SCOPE, &[SCOPE]).with_create_scope(SCOPE));
    let key = ServiceKeyEntry {
        generation: 1,
        key: old_key().verifying_key().to_bytes(),
    };
    let f = generation_two(fixture_of(&app(), &app(), put), vec![key], |b| {
        b.apps.clear();
        b.removed.push(crate::records::RemovedApp {
            app_id: app().app_id_bytes(),
            distrust_from: START + 1_999,
        });
    });
    refused(
        f.run_signed(&SigningKey::from_bytes(&[15; 32]), &f.parts),
        ErrorCode::Conflict,
        "not in force at the write",
    );
}

#[test]
fn test_import_removed_writer_checks_its_retained_certificate_at_the_write() {
    let cert = cert_of(&app());
    let write = START + 2_000;
    for (until, distrust_from, valid) in [
        (write + 1, START + 3_000, true),
        (write, START + 3_000, false),
        (write + 1, write, true),
        (write + 1, write - 1, false),
    ] {
        let policy = Policy::new(SCOPE, &[SCOPE])
            .with_create_scope(SCOPE)
            .with_delete_scope(SCOPE);
        let key = ServiceKeyEntry {
            generation: 1,
            key: old_key().verifying_key().to_bytes(),
        };
        let f = generation_two(
            fixture_of(&app(), &app(), record_at_policy(policy)),
            vec![key],
            |b| {
                b.apps.clear();
                b.removed.push(crate::records::RemovedApp {
                    app_id: cert.app_id(),
                    distrust_from,
                });
                b.renewed.push(crate::records::RenewedCert {
                    app_id: cert.app_id(),
                    cert: cert.hash(),
                    until: Some(until),
                });
            },
        );
        let result = f.run_signed(&SigningKey::from_bytes(&[15; 32]), &f.parts);
        if valid {
            assert_eq!(result.unwrap().records.len(), 1);
        } else {
            refused(result, ErrorCode::Conflict, "not in force at the write");
        }
    }
}

#[test]
fn test_activation_records_permanent_rule() {
    // The fixture's record is created in generation 1: at a policy naming generation 1 it
    // imports; at one naming generation 2 its create breaks the rule (Dispatch wire 6.2, 10.5).
    let at = |generation: u64| fixture_of(&app(), &app(), permanent_record_put(generation));
    at(1).run().unwrap();
    refused(
        at(2).run(),
        ErrorCode::Conflict,
        "a create at a permanent policy",
    );
}

#[test]
fn test_activation_claims() {
    let f = fixture();
    let app_id = app().app_id_bytes();
    let other = other_app().app_id_bytes();
    for (rule, change) in [
        (
            "its creator",
            (|c: &mut ClaimState| c.creator = Some([9; 16])) as fn(&mut ClaimState),
        ),
        ("its creator", |c| c.creator = None),
        ("its last_entry_ms", |c| {
            c.last_entry_ms = Some(START + 2_999)
        }),
        ("its last_entry_ms", |c| c.last_entry_ms = None),
        ("its step", |c| c.step = 2),
        ("its state isn't the state its entries give", |c| {
            c.current = None
        }),
        ("its state isn't the state its entries give", |c| {
            c.attempts[0].outcome = Outcome::Failed
        }),
        ("its state isn't the state its entries give", |c| {
            c.settled = true
        }),
        ("its state isn't the state its entries give", |c| {
            c.attempts[0].deadline_ms = None
        }),
        ("its state isn't the state its entries give", |c| {
            c.pinned_deadline = Pin::NoDeadline
        }),
    ] {
        let parts = f.with(|p| change(claim_mut(p)));
        refused(f.run_with(&parts), ErrorCode::Conflict, rule);
    }
    // No entries, unless rebuilt; a rebuilt claim counts for its first attempt's owner.
    let ci = f.index("claim");
    let parts = f.with(|p| {
        p.remove(ci + 1);
    });
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "a live claim without entries",
    );
    // Marked rebuilt from uploads, which would skip the replay from nothing: the open
    // attempt failed and its claim freed, on an account that had no provider loss.
    for drop_entry in [false, true] {
        let parts = f.with(|p| {
            if drop_entry {
                p.remove(ci + 1);
            }
            let c = claim_mut(p);
            c.rebuilt = true;
            c.attempts[0].outcome = Outcome::Failed;
            c.attempts[0].resolved_by = Some(app_id);
            c.current = None;
        });
        refused(
            f.run_with(&parts),
            ErrorCode::Conflict,
            "rebuilt from uploads, but the identity.json declares no provider loss",
        );
    }
    let parts = f.with(|p| claim_mut(p).rebuilt = true);
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "declares no provider loss",
    );
    let _ = other;
    // An entry's proof: forged, another entry's, or not the chain item.
    let parts = f.with(|p| {
        if let Part::ClaimEntry(e) = &mut p[ci + 1] {
            e.proof.sig = b64(&[0; 64]);
        }
    });
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "doesn't verify with generation 1's service key",
    );
    let parts = f.with(|p| {
        if let Part::ClaimEntry(e) = &mut p[ci + 1] {
            e.proof = f.record_proof.clone();
        }
    });
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "isn't that entry's",
    );
    let parts = f.with(|p| {
        if let Part::ClaimEntry(e) = &mut p[ci + 1] {
            e.step = 1;
        }
    });
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "isn't a claim of this claim at the entry's step",
    );
    let _ = app_id;
}

/// The claim entry part.
fn entry_mut(parts: &mut [Part]) -> &mut ClaimEntryPart {
    parts
        .iter_mut()
        .find_map(|p| match p {
            Part::ClaimEntry(e) => Some(e),
            _ => None,
        })
        .unwrap()
}

/// The fixture's certificate for `keys`, with `permissions` in place of `claims.write`.
fn cert_with(keys: &AppKeys, permissions: &[Permission]) -> AppCert {
    let body = AppCertBody::new(
        identity().public(),
        keys.signing_public(),
        keys.bundle_public(),
        vec![SCOPE.to_owned()],
        permissions,
        START - DAY,
        START + 365 * DAY,
    );
    AppCert::issue(&identity(), body).unwrap()
}

#[test]
fn test_activation_claim_entry_certificate() {
    let f = fixture();
    // The writer's certificate carried in the part imports, as the app part's does.
    let parts = f.with(|p| entry_mut(p).cert = Some(f.cert.signed().clone()));
    let import = f.run_with(&parts).unwrap();
    assert_eq!(
        import.claims[0].entries[0].cert,
        Some(f.cert.signed().clone())
    );
    // A certificate without claims.write: the entry is refused.
    let reader = cert_with(&app(), &[Permission::ClaimsRead]);
    let parts = f.with(|p| entry_mut(p).cert = Some(reader.signed().clone()));
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "doesn't hold claims.write",
    );
    // Another app's certificate doesn't verify the writer's signature (401).
    let parts = f.with(|p| entry_mut(p).cert = Some(cert_of(&other_app()).signed().clone()));
    refused(
        f.run_with(&parts),
        ErrorCode::BadSignature,
        "an entry's operation isn't its writer's",
    );
    // An entry written by an app without an app part: no certificate in either place.
    let foreign = SignedOp::sign(
        &other_app(),
        OpBody {
            identity: identity().public(),
            app_id: Some(other_app().app_id_bytes()),
            generation: 1,
            batch: batch(12, 1),
            conditions: Vec::new(),
            kind: OpKind::Claim(attempt_fields()),
        },
    )
    .unwrap();
    let parts = f.with(|p| entry_mut(p).op = foreign.signed().clone());
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "no certificate for an entry's writer",
    );
    // With its certificate in the part, it passes that check and fails at its proof, which
    // names the wallet's entry.
    let parts = f.with(|p| {
        let e = entry_mut(p);
        e.op = foreign.signed().clone();
        e.cert = Some(cert_of(&other_app()).signed().clone());
    });
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "an entry's proof isn't that entry's",
    );
    // An entry of another claim, or at another step than its part's.
    let mut fields = attempt_fields();
    fields.claim_key = vec![7; 32];
    let other_claim = op(OpKind::Claim(fields), batch(12, 1));
    let parts = f.with(|p| entry_mut(p).op = other_claim.signed().clone());
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "isn't a claim of this claim at the entry's step",
    );
}

#[test]
fn test_activation_claim_entry_proof_state() {
    let f = fixture();
    // The proof shows the state the replay of its entry gives.
    f.run().unwrap();
    // A proof signed again by the old service to show the attempt failed is refused at the
    // entry, before the claim's own members are compared.
    let mut state = f.claim_proof.body().state.clone();
    state["attempts"][0]["outcome"] = json!("failed");
    state["state"] = json!("FREE");
    let resigned = TransitionProof::sign(
        &old_key(),
        &f.id,
        ProofBody::new(
            f.stubs[4].clone(),
            b64(&CLAIM_KEY),
            &ProofState::Claim(state),
        ),
    )
    .unwrap();
    let parts = f.with(|p| {
        entry_mut(p).proof = resigned.signed().clone();
        let c = claim_mut(p);
        c.attempts[0].outcome = Outcome::Failed;
        c.current = None;
    });
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "an entry's proof doesn't show the state its entry leads to",
    );
    // What depends on when the view is read isn't compared.
    let mut state = f.claim_proof.body().state.clone();
    state["attempts"][0]["orphaned"] = json!(true);
    state["next_possibly_duplicate"] = json!(true);
    let timed = TransitionProof::sign(
        &old_key(),
        &f.id,
        ProofBody::new(
            f.stubs[4].clone(),
            b64(&CLAIM_KEY),
            &ProofState::Claim(state),
        ),
    )
    .unwrap();
    let parts = f.with(|p| entry_mut(p).proof = timed.signed().clone());
    f.run_with(&parts).unwrap();
}

/// The fixture's account one generation on, its export at generation 2: the old service
/// changed its key in place after seq 6, so the record's and the claim entry's proofs are
/// generation 1's, behind a checkpoint at seq 6. `service_keys` is what the generation 2
/// `identity.json` lists. Returns the fixture with its manifest, freeze and document.
fn second_generation(service_keys: Vec<ServiceKeyEntry>) -> Fixture {
    generation_two(fixture(), service_keys, |_| {})
}

fn generation_two(
    f: Fixture,
    service_keys: Vec<ServiceKeyEntry>,
    change: impl FnOnce(&mut IdentityBody),
) -> Fixture {
    let ik = identity();
    let key2 = SigningKey::from_bytes(&[15; 32]);
    let mut body = f.doc.body().clone();
    body.version = 2;
    body.generation = 2;
    body.inbox = Inbox::new(OLD, key2.verifying_key().to_bytes());
    body.service_keys = service_keys;
    change(&mut body);
    let doc = IdentityDoc::sign(&ik, body).unwrap();
    let freeze = Freeze::sign(
        &ik,
        FreezeBody {
            identity: f.id,
            inbox: Inbox::new(NEXT, next_key().verifying_key().to_bytes()),
            next_generation: 3,
            issued_at: START + 3_500,
            nonce: [4; 16],
        },
    )
    .unwrap();
    let freeze_at = START + 4_000;
    let transition = ServiceTransition::Freeze {
        freeze_hash: freeze.hash(),
        next_generation: 3,
        inbox: freeze.next().clone(),
        at: freeze_at,
    }
    .sign(&key2, &f.id)
    .unwrap();
    let at6 = f.stubs[4].chain_hash;
    let checkpoint = SignedHead::sign(
        &key2,
        &f.id,
        &ChainTip {
            generation: 1,
            seq: 6,
            chain_hash: at6,
        },
    );
    let mut tip = ChainTip {
        generation: 2,
        seq: 6,
        chain_hash: at6,
    };
    let mut chain = Vec::new();
    for (seq, item_type, signed, time) in [
        (7, ItemType::Identity, doc.signed().clone(), START + 3_200),
        (8, ItemType::Service, transition, freeze_at),
    ] {
        let hash = item_hash(item_type, &signed.doc_bytes().unwrap());
        let (stub, next) = tip.append(seq, time, item_type, hash, None).unwrap();
        tip = next;
        chain.push(Part::Chain(ChainPart {
            seq,
            stub,
            item_type,
            doc: Some(signed),
        }));
    }
    let head = SignedHead::sign(&key2, &f.id, &tip);
    let mut parts = vec![Part::Meta(MetaPart {
        identity: doc.signed().clone(),
        generation: 2,
        seq: 8,
        directory_version: 3,
        apps_version: 1,
        app_added_at: vec![(app().app_id_bytes(), 1)],
    })];
    parts.extend(chain);
    parts.extend(
        f.parts
            .iter()
            .filter(|p| matches!(p.kind(), "app" | "claim" | "claim_entry" | "record"))
            .cloned(),
    );
    // Behind the checkpoint, no chain part carries the record's write: its part does.
    let write = match &f.parts[4] {
        Part::Chain(c) => c.doc.clone(),
        _ => unreachable!(),
    };
    record_mut(&mut parts).op = write;
    let chunks = pack(&parts, DEFAULT_CHUNK_TARGET).unwrap();
    let manifest = Manifest::sign(
        &key2,
        ManifestBody::new(
            f.id,
            freeze.hash(),
            2,
            freeze_at,
            head,
            Some(checkpoint),
            chunks.iter().map(|(r, _)| r.clone()).collect(),
        )
        .unwrap(),
    )
    .unwrap();
    Fixture {
        doc,
        freeze,
        parts,
        manifest,
        chunks,
        now: freeze_at,
        ..f
    }
}

impl Fixture {
    /// Activate `parts` under the manifest signed again with their count by `key`.
    fn run_signed(&self, key: &SigningKey, parts: &[Part]) -> Result<Import, Refusal> {
        let mut body = self.manifest.body().clone();
        body.parts = parts.len() as u64;
        let manifest = Manifest::sign(key, body).unwrap();
        self.run_manifest(&manifest, parts)
    }
}

#[test]
fn test_activation_claim_entry_of_an_earlier_generation() {
    let key2 = SigningKey::from_bytes(&[15; 32]);
    let generation1 = ServiceKeyEntry {
        generation: 1,
        key: old_key().verifying_key().to_bytes(),
    };
    let f = second_generation(vec![generation1]);
    // Generation 1's proofs, the record's and the claim entry's, verify with the key
    // service_keys lists for it, behind the checkpoint.
    let import = f.run().unwrap();
    assert_eq!(import.generation, 2);
    assert_eq!(import.claims.len(), 1);
    assert_eq!(import.proof_generations, [1]);
    // Without the record, the live claim's entry alone keeps generation 1 reported.
    let no_record = f.with(|p| p.retain(|x| x.kind() != "record"));
    let import = f.run_signed(&key2, &no_record).unwrap();
    assert!(import.records.is_empty());
    assert_eq!(import.proof_generations, [1]);
    // A service_keys that doesn't name generation 1 refuses the entry's proof.
    let f = second_generation(Vec::new());
    let no_record = f.with(|p| p.retain(|x| x.kind() != "record"));
    refused(
        f.run_signed(&key2, &no_record),
        ErrorCode::Conflict,
        "an entry's proof names generation 1, which the identity.json doesn't list",
    );
    // One that names it with another key: the proof doesn't verify.
    let f = second_generation(vec![ServiceKeyEntry {
        generation: 1,
        key: next_key().verifying_key().to_bytes(),
    }]);
    let no_record = f.with(|p| p.retain(|x| x.kind() != "record"));
    refused(
        f.run_signed(&key2, &no_record),
        ErrorCode::Conflict,
        "an entry's proof doesn't verify with generation 1's service key",
    );
}

#[test]
fn test_activation_entry_writer_is_its_certificates_app() {
    // The executor-like other app holds claims.write and signs an attempt naming the app as
    // its writer; the old service carries the other app's certificate with it, and signs
    // the chain and the proof over that operation.
    let other = cert_of(&other_app());
    let f = fixture_signed_by(&app(), &other_app());
    let parts = f.with(|p| entry_mut(p).cert = Some(other.signed().clone()));
    refused(
        f.run_with(&parts),
        ErrorCode::BadSignature,
        "an entry's operation isn't its writer's: its certificate is another app's",
    );
    // With the app's own certificate the signature doesn't verify.
    refused(
        f.run(),
        ErrorCode::BadSignature,
        "an entry's operation isn't its writer's",
    );
    // A shared record's write, the same way.
    let f = fixture_signed_by(&other_app(), &app());
    let parts = f.with(|p| record_mut(p).cert = Some(other.signed().clone()));
    refused(
        f.run_with(&parts),
        ErrorCode::BadSignature,
        "a shared record: its operation isn't its writer's: its certificate is another app's",
    );
    // The part's writer is the operation's.
    let f = fixture();
    let parts = f.with(|p| {
        let r = record_mut(p);
        r.writer = other_app().app_id_bytes();
        r.cert = Some(f.cert.signed().clone());
    });
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "a member isn't its operation's: its writer",
    );
}

#[test]
fn test_activation_entry_proof_of_its_operations_generation() {
    // Behind the checkpoint, the generation 1 attempt with a proof the generation 2 service
    // signed, and no generation 1 key in the identity.json.
    let key2 = SigningKey::from_bytes(&[15; 32]);
    let f = second_generation(Vec::new());
    let f = Fixture {
        parts: f.with(|p| p.retain(|x| x.kind() != "record")),
        ..f
    };
    let attempt = match &f.parts.iter().find(|p| p.kind() == "claim_entry") {
        Some(Part::ClaimEntry(e)) => e.op.clone(),
        _ => unreachable!(),
    };
    let item = item_hash(ItemType::Op, &attempt.doc_bytes().unwrap());
    let (stub, _) = ChainTip {
        generation: 2,
        seq: 5,
        chain_hash: f.stubs[3].chain_hash,
    }
    .append(6, START + 3_000, ItemType::Op, item, Some(batch(12, 1)))
    .unwrap();
    let later = TransitionProof::sign(
        &key2,
        &f.id,
        ProofBody::new(
            stub,
            b64(&CLAIM_KEY),
            &ProofState::Claim(f.claim_proof.body().state.clone()),
        ),
    )
    .unwrap();
    let parts = f.with(|p| entry_mut(p).proof = later.signed().clone());
    refused(
        f.run_signed(&key2, &parts),
        ErrorCode::Conflict,
        "an entry's proof is of generation 2, not of its operation's generation 1",
    );
    // A record's proof, the same way: the generation 1 write with a generation 2 proof.
    let f = second_generation(vec![ServiceKeyEntry {
        generation: 1,
        key: old_key().verifying_key().to_bytes(),
    }]);
    let write = record_mut(&mut f.parts.clone()).op.clone().unwrap();
    let item = item_hash(ItemType::Op, &write.doc_bytes().unwrap());
    let (stub, _) = ChainTip {
        generation: 2,
        seq: 3,
        chain_hash: f.stubs[2].chain_hash,
    }
    .append(4, START + 2_000, ItemType::Op, item, Some(batch(11, 1)))
    .unwrap();
    let key = record_mut(&mut f.parts.clone()).key;
    let later = TransitionProof::sign(
        &key2,
        &f.id,
        ProofBody::new(
            stub.clone(),
            b64(&key),
            &ProofState::Record {
                version: RecordVersion::new(1, 4),
                deleted: false,
                revision: record_revision(&stub),
            },
        ),
    )
    .unwrap();
    let parts = f.with(|p| record_mut(p).proof = Some(later.signed().clone()));
    refused(
        f.run_signed(&key2, &parts),
        ErrorCode::Conflict,
        "isn't the proof of its current write",
    );
}

const UPLOADED: [u8; 16] = [40; 16];
const SECOND: [u8; 16] = [41; 16];
const DEADLINE: u64 = START + 2 * DAY;

/// The time of the recovered account's entry at `seq`.
fn entry_time(seq: u64) -> u64 {
    START + seq * 1_000
}

/// A claim entry of the recovered account's claim by the app.
fn claim_fields(kind: ClaimType, expected_step: u64, attempt_id: [u8; 16]) -> ClaimFields {
    ClaimFields {
        claim_key: CLAIM_KEY.to_vec(),
        kind,
        expected_step,
        attempt_id: attempt_id.to_vec(),
        orphan_after: (kind == ClaimType::Attempt).then_some(86_400),
        deadline: (kind == ClaimType::Attempt).then_some(DEADLINE),
        basis: None,
        evidence_ref: None,
    }
}

/// An attempt of the recovered account's claim, owned by the app.
fn attempt_state(
    attempt_id: [u8; 16],
    outcome: Outcome,
    opened_at_ms: u64,
    from_upload: bool,
) -> AttemptState {
    AttemptState {
        attempt_id,
        owner: app().app_id_bytes(),
        outcome,
        opened_at_ms,
        orphan_after_s: 86_400,
        possibly_duplicate: false,
        duplicate: false,
        deadline_ms: Some(DEADLINE),
        from_upload,
        resolved_by: (outcome != Outcome::Open).then(|| app().app_id_bytes()),
    }
}

/// An account after a provider loss of generation 1 (Dispatch spec 12.6), frozen for a move:
/// generation 2 starts afresh at seq 1, its `identity.json` with `recovery_from` 1 naming
/// the old service's key, then the app's record and receive key at seqs 2 and 3, then the
/// app's `entries` of the claim at seqs 4 on, each its own batch, then the freeze. The claim
/// was rebuilt from uploads, which added `UPLOADED`; its part is `claim`. The chain parts at
/// `stub_only` drop their documents, and the claim carries the entries at seqs `carried`.
/// Returns the fixture and the chain's stubs, the one at seq n at index n - 1.
fn recovered(
    entries: &[ClaimFields],
    claim: ClaimState,
    stub_only: &[u64],
    carried: &[u64],
) -> (Fixture, Vec<Stub>) {
    let f = fixture();
    let ik = identity();
    let keys = app();
    let app_id = keys.app_id_bytes();
    let mut body = f.doc.body().clone();
    body.version = 2;
    body.generation = 2;
    body.recovery_from = Some(1);
    let doc = IdentityDoc::sign(&ik, body).unwrap();
    let freeze = Freeze::sign(
        &ik,
        FreezeBody {
            identity: f.id,
            inbox: Inbox::new(NEXT, next_key().verifying_key().to_bytes()),
            next_generation: 3,
            issued_at: START + 30_000,
            nonce: [4; 16],
        },
    )
    .unwrap();
    let op2 = |kind: OpKind, batch: BatchRef| {
        SignedOp::sign(
            &keys,
            OpBody {
                identity: f.id,
                app_id: Some(app_id),
                generation: 2,
                batch,
                conditions: Vec::new(),
                kind,
            },
        )
        .unwrap()
    };
    let record = AppRecord::sign(&keys, AppRecordBody::new(&f.cert, Vec::new(), START)).unwrap();
    let rk = ReceiveKey::from_secret(0, [8; 32]);
    let rk_record =
        ReceiveKeyRecord::sign(&keys, &f.cert, ReceiveKeyBody::new(&f.cert, &rk)).unwrap();
    let app_put = op2(
        OpKind::AppPut {
            record: record.signed().clone(),
        },
        batch(10, 2),
    );
    let key_put = op2(
        OpKind::ReceiveKeyPut {
            record: rk_record.signed().clone(),
        },
        batch(10, 2),
    );
    let mut items: Vec<(ItemType, SignedDoc, Option<BatchRef>, u64)> = vec![
        (ItemType::Identity, doc.signed().clone(), None, START),
        (
            ItemType::Op,
            app_put.signed().clone(),
            Some(batch(10, 2)),
            START + 1_000,
        ),
        (
            ItemType::Op,
            key_put.signed().clone(),
            Some(batch(10, 2)),
            START + 1_000,
        ),
    ];
    let mut batches = vec![(10, START + 1_000, vec![app_put, key_put])];
    let mut entry_ops = Vec::new();
    for (i, fields) in entries.iter().enumerate() {
        let seq = 4 + i as u64;
        let id = 20 + i as u8;
        let entry = op2(OpKind::Claim(fields.clone()), batch(id, 1));
        items.push((
            ItemType::Op,
            entry.signed().clone(),
            Some(batch(id, 1)),
            entry_time(seq),
        ));
        batches.push((id, entry_time(seq), vec![entry.clone()]));
        entry_ops.push((seq, fields.expected_step, entry));
    }
    let freeze_at = START + 40_000;
    let transition = ServiceTransition::Freeze {
        freeze_hash: freeze.hash(),
        next_generation: 3,
        inbox: freeze.next().clone(),
        at: freeze_at,
    }
    .sign(&old_key(), &f.id)
    .unwrap();
    items.push((ItemType::Service, transition, None, freeze_at));
    let mut tip = ChainTip {
        generation: 2,
        seq: 0,
        chain_hash: [0; 32],
    };
    let mut stubs = Vec::new();
    let mut chain = Vec::new();
    for (i, (item_type, signed, batch, time)) in items.iter().enumerate() {
        let seq = 1 + i as u64;
        let hash = item_hash(*item_type, &signed.doc_bytes().unwrap());
        let (stub, next) = tip.append(seq, *time, *item_type, hash, *batch).unwrap();
        tip = next;
        stubs.push(stub.clone());
        chain.push(Part::Chain(ChainPart {
            seq,
            stub,
            item_type: *item_type,
            doc: (!stub_only.contains(&seq)).then(|| signed.clone()),
        }));
    }
    let head = SignedHead::sign(&old_key(), &f.id, &tip);
    let mut parts = vec![Part::Meta(MetaPart {
        identity: doc.signed().clone(),
        generation: 2,
        seq: tip.seq,
        directory_version: 1,
        apps_version: 1,
        app_added_at: vec![(app_id, 1)],
    })];
    parts.extend(chain);
    parts.push(Part::App(AppPart {
        app_id,
        record: Some(record.signed().clone()),
        record_seq: Some(2),
        record_at_ms: Some(START + 1_000),
        receive_keys: vec![(rk_record.signed().clone(), 3)],
        cursor: tip.seq,
        last_seen_ms: Some(START + 1_000),
        revoked_at_ms: None,
        departed_at_ms: None,
        departure_epoch: None,
        rotated: false,
        renewed_cert: None,
        lagging: false,
        keys_through: Some(1),
        full_bundle_requested_ms: None,
    }));
    // A claim not rebuilt has proofs showing its replay; a rebuilt one's aren't compared.
    let rebuilt = claim.rebuilt;
    let nobody = |_: &[u8; 16]| false;
    let mut replayed: Option<Claim> = None;
    let mut shown_at = Vec::new();
    for (seq, step, entry) in &entry_ops {
        let at = entry_time(*seq);
        let shown = if rebuilt {
            Claim {
                step: step + 1,
                ..Claim::default()
            }
        } else {
            let OpKind::Claim(fields) = &entry.body().kind else {
                unreachable!()
            };
            let cx = EntryContext {
                writer: app_id,
                now: at,
                can_read: false,
                is_current: &nobody,
                limits: ClaimLimits::default(),
                tally: ClaimTally::default(),
            };
            let next = apply_entry(replayed.as_ref(), &fields.check().unwrap(), &cx).unwrap();
            replayed = Some(next.clone());
            next
        };
        shown_at.push(shown.view(&CLAIM_KEY, at, &nobody));
    }
    parts.push(Part::Claim(ClaimPart {
        claim_key: CLAIM_KEY,
        claim,
    }));
    for ((seq, step, entry), shown) in entry_ops.iter().zip(shown_at) {
        if !carried.contains(seq) {
            continue;
        }
        let proof = TransitionProof::sign(
            &old_key(),
            &f.id,
            ProofBody::new(
                stubs[*seq as usize - 1].clone(),
                b64(&CLAIM_KEY),
                &ProofState::Claim(shown.to_value()),
            ),
        )
        .unwrap();
        parts.push(Part::ClaimEntry(ClaimEntryPart {
            claim_key: CLAIM_KEY,
            step: *step,
            seq: *seq,
            op: entry.signed().clone(),
            proof: proof.signed().clone(),
            cert: None,
        }));
    }
    batches.sort_by_key(|(id, _, _)| b64(&[*id; 16]));
    for (id, at, ops) in batches {
        parts.push(Part::Batch(BatchPart {
            id: [id; 16],
            ops_hash: crate::ops::ops_hash(&ops).unwrap(),
            at_ms: at,
        }));
    }
    let chunks = pack(&parts, DEFAULT_CHUNK_TARGET).unwrap();
    let manifest = Manifest::sign(
        &old_key(),
        ManifestBody::new(
            f.id,
            freeze.hash(),
            2,
            freeze_at,
            head,
            None,
            chunks.iter().map(|(r, _)| r.clone()).collect(),
        )
        .unwrap(),
    )
    .unwrap();
    let fixture = Fixture {
        doc,
        freeze,
        parts,
        manifest,
        chunks,
        stubs: stubs.clone(),
        now: freeze_at,
        ..f
    };
    (fixture, stubs)
}

/// The rebuilt claim the recovered account's honest export carries after its app failed the
/// uploaded attempt (seq 4, step 1, the upload having taken step 0) and opened `SECOND`
/// (seq 5, step 2).
fn rebuilt_claim() -> ClaimState {
    ClaimState {
        step: 3,
        attempts: vec![
            attempt_state(UPLOADED, Outcome::Failed, START - DAY, true),
            attempt_state(SECOND, Outcome::Open, entry_time(5), false),
        ],
        current: Some(SECOND),
        settled: false,
        divergent: false,
        pinned_deadline: Pin::At(DEADLINE),
        rebuilt: true,
        creator: Some(app().app_id_bytes()),
        last_entry_ms: Some(entry_time(5)),
    }
}

fn rebuilt_entries() -> Vec<ClaimFields> {
    vec![
        claim_fields(ClaimType::Failed, 1, UPLOADED),
        claim_fields(ClaimType::Attempt, 2, SECOND),
    ]
}

/// A claim view of the recovered account's claim at `step`, its attempts as given.
fn rebuilt_view(
    step: u64,
    attempts: &[AttemptState],
    current: Option<usize>,
) -> crate::claims::ClaimView {
    Claim {
        step,
        attempts: attempts
            .iter()
            .map(|a| crate::claims::Attempt {
                attempt_id: a.attempt_id,
                owner: a.owner,
                outcome: a.outcome,
                opened_at: a.opened_at_ms,
                orphan_after: a.orphan_after_s,
                possibly_duplicate: a.possibly_duplicate,
                duplicate: a.duplicate,
                resolved_by: a.resolved_by,
                from_upload: a.from_upload,
            })
            .collect(),
        current,
        pin: Pin::At(DEADLINE),
        rebuilt: true,
        creator: Some(app().app_id_bytes()),
        ..Claim::default()
    }
    .view(&CLAIM_KEY, START, &|_| true)
}

#[test]
fn test_activation_rebuilt_claim_checks_each_attempt() {
    // The honest export imports: the uploaded attempt failed by an entry, the second
    // attempt opened by one.
    let (f, _) = recovered(&rebuilt_entries(), rebuilt_claim(), &[], &[4, 5]);
    let import = f.run().unwrap();
    assert_eq!(import.claims.len(), 1);
    assert!(import.claims[0].claim.rebuilt);
    assert_eq!(import.proof_generations, [2]);
    let refused_with = |change: fn(&mut ClaimState), rule: &str| {
        let mut claim = rebuilt_claim();
        change(&mut claim);
        let (f, _) = recovered(&rebuilt_entries(), claim, &[], &[4, 5]);
        refused(f.run(), ErrorCode::Conflict, rule);
    };
    // The members an attempt entry gives, and the outcome its latest entry gives.
    refused_with(
        |c| c.attempts[1].deadline_ms = None,
        "an attempt isn't the one its attempt entry wrote",
    );
    refused_with(
        |c| c.attempts[1].owner = other_app().app_id_bytes(),
        "an attempt isn't the one its attempt entry wrote",
    );
    refused_with(
        |c| c.attempts[1].opened_at_ms += 1,
        "an attempt isn't the one its attempt entry wrote",
    );
    refused_with(
        |c| c.attempts[0].outcome = Outcome::Open,
        "an attempt's outcome isn't the one its latest entry gives",
    );
    refused_with(
        |c| c.attempts[0].resolved_by = Some(other_app().app_id_bytes()),
        "an attempt's outcome isn't the one its latest entry gives",
    );
    // An attempt neither uploaded nor written by an entry, or both.
    refused_with(
        |c| {
            c.attempts
                .push(attempt_state([42; 16], Outcome::Failed, START, false));
        },
        "an attempt neither marked from_upload nor written by an attempt entry",
    );
    refused_with(
        |c| c.attempts[1].from_upload = true,
        "an attempt isn't the one its attempt entry wrote, marked from_upload",
    );
    let entries = vec![
        claim_fields(ClaimType::Failed, 1, UPLOADED),
        claim_fields(ClaimType::Attempt, 2, UPLOADED),
    ];
    let (f, _) = recovered(&entries, rebuilt_claim(), &[], &[4, 5]);
    refused(f.run(), ErrorCode::Conflict, "marked from_upload");
    // An entry naming an attempt the claim doesn't hold.
    refused_with(
        |c| {
            c.attempts.remove(0);
        },
        "an entry names an attempt the claim doesn't hold",
    );
    // The bounds that hold whatever the uploads' order.
    refused_with(
        |c| c.settled = true,
        "SETTLED isn't the same as an attempt being done",
    );
    refused_with(
        |c| c.current = Some(UPLOADED),
        "its current attempt isn't an open attempt it holds",
    );
    // What only uploads change is taken as written.
    for change in [
        (|c: &mut ClaimState| c.current = None) as fn(&mut ClaimState),
        |c| c.attempts[1].possibly_duplicate = true,
        |c| c.divergent = true,
        |c| c.last_entry_ms = Some(START),
        |c| c.step = 5,
    ] {
        let mut claim = rebuilt_claim();
        change(&mut claim);
        recovered(&rebuilt_entries(), claim, &[], &[4, 5])
            .0
            .run()
            .unwrap();
    }
    // An uploaded `done` settles an uploaded attempt whatever its outcome, after an entry
    // too; it settles the claim.
    let mut claim = rebuilt_claim();
    claim.attempts[0].outcome = Outcome::Done;
    claim.attempts[0].resolved_by = Some(other_app().app_id_bytes());
    claim.settled = true;
    recovered(&rebuilt_entries(), claim, &[], &[4, 5])
        .0
        .run()
        .unwrap();
    // Its step is after its last entry; its creator is its first attempt's owner.
    refused_with(|c| c.step = 2, "its step isn't after its last entry");
    refused_with(
        |c| c.creator = Some(other_app().app_id_bytes()),
        "its creator",
    );
    // Two open attempts are divergent: uploads open a second one only beside an open one.
    let mut claim = rebuilt_claim();
    claim.step = 1;
    claim.attempts = vec![
        attempt_state(UPLOADED, Outcome::Open, START - DAY, true),
        attempt_state(SECOND, Outcome::Open, START - DAY, true),
    ];
    claim.current = Some(UPLOADED);
    let (f, _) = recovered(&[], claim.clone(), &[], &[]);
    refused(
        f.run(),
        ErrorCode::Conflict,
        "two open attempts, but not divergent",
    );
    claim.divergent = true;
    recovered(&[], claim, &[], &[]).0.run().unwrap();
}

#[test]
fn test_activation_rebuilt_claim_takes_a_late_upload_between_entries() {
    // The app opens SECOND at N (seq 4, step 0). An app that was offline uploads its open
    // attempt from the lost generation afterwards, which N records beside the open one,
    // the claim divergent, counting a step. The app then fails SECOND (seq 5, step 2).
    let entries = vec![
        claim_fields(ClaimType::Attempt, 0, SECOND),
        claim_fields(ClaimType::Failed, 2, SECOND),
    ];
    let mut second = attempt_state(SECOND, Outcome::Failed, entry_time(4), false);
    second.resolved_by = Some(app().app_id_bytes());
    let claim = ClaimState {
        step: 3,
        attempts: vec![
            second,
            attempt_state(UPLOADED, Outcome::Open, START - DAY, true),
        ],
        current: None,
        settled: false,
        divergent: true,
        pinned_deadline: Pin::At(DEADLINE),
        rebuilt: true,
        creator: Some(app().app_id_bytes()),
        last_entry_ms: Some(entry_time(5)),
    };
    let (f, _) = recovered(&entries, claim, &[], &[4, 5]);
    let import = f.run().unwrap();
    assert_eq!(import.claims[0].claim.attempts.len(), 2);
}

#[test]
fn test_activation_rebuilt_claim_pins_what_entries_wrote() {
    // O flips the outcome of the attempt the app opened at N, which no entry resolved:
    // failed or unknown frees the claim, done settles it; each is refused.
    for (outcome, by) in [
        (Outcome::Failed, app().app_id_bytes()),
        (Outcome::Unknown, other_app().app_id_bytes()),
        (Outcome::Done, other_app().app_id_bytes()),
    ] {
        let mut claim = rebuilt_claim();
        claim.attempts[1].outcome = outcome;
        claim.attempts[1].resolved_by = Some(by);
        claim.current = None;
        claim.settled = outcome == Outcome::Done;
        let (f, _) = recovered(&rebuilt_entries(), claim, &[], &[4, 5]);
        refused(
            f.run(),
            ErrorCode::Conflict,
            "an attempt's outcome isn't the one its latest entry gives",
        );
    }
    // Or marks it as an upload's to take it as written, its entry left out: the chain
    // holds the entry, so that is refused too.
    let mut claim = rebuilt_claim();
    claim.attempts[1].from_upload = true;
    claim.attempts[1].outcome = Outcome::Failed;
    claim.attempts[1].resolved_by = Some(app().app_id_bytes());
    claim.current = None;
    let (f, _) = recovered(&rebuilt_entries(), claim, &[], &[4]);
    refused(
        f.run(),
        ErrorCode::Conflict,
        "isn't one of its claim's entries",
    );
}

#[test]
fn test_activation_rebuilt_claim_keeps_every_entry_the_chain_holds() {
    // The second attempt marked as an upload's, its entry left out while the chain holds it.
    let mut claim = rebuilt_claim();
    claim.attempts[1].from_upload = true;
    let (f, _) = recovered(&rebuilt_entries(), claim.clone(), &[], &[4]);
    refused(
        f.run(),
        ErrorCode::Conflict,
        "the claim entry at seq 5, which the chain parts hold, isn't one of its claim's entries",
    );
    // Its newest entry left out, the claim as it was before it.
    let mut claim = rebuilt_claim();
    claim.step = 2;
    claim.attempts.truncate(1);
    claim.current = None;
    claim.last_entry_ms = Some(entry_time(4));
    let (f, _) = recovered(&rebuilt_entries(), claim.clone(), &[], &[4]);
    refused(
        f.run(),
        ErrorCode::Conflict,
        "isn't one of its claim's entries",
    );
    // With the chain's document of it dropped too, nothing shows it.
    recovered(&rebuilt_entries(), claim, &[5], &[4])
        .0
        .run()
        .unwrap();
    // A claim not rebuilt, the same way: its `failed` left out, the attempt still open.
    let entries = vec![
        claim_fields(ClaimType::Attempt, 0, SECOND),
        claim_fields(ClaimType::Failed, 1, SECOND),
    ];
    let open = ClaimState {
        step: 1,
        attempts: vec![attempt_state(SECOND, Outcome::Open, entry_time(4), false)],
        current: Some(SECOND),
        settled: false,
        divergent: false,
        pinned_deadline: Pin::At(DEADLINE),
        rebuilt: false,
        creator: Some(app().app_id_bytes()),
        last_entry_ms: Some(entry_time(4)),
    };
    let (f, _) = recovered(&entries, open.clone(), &[], &[4]);
    refused(
        f.run(),
        ErrorCode::Conflict,
        "the claim entry at seq 5, which the chain parts hold, isn't one of its claim's entries",
    );
    let mut failed = open;
    failed.step = 2;
    failed.attempts[0].outcome = Outcome::Failed;
    failed.attempts[0].resolved_by = Some(app().app_id_bytes());
    failed.current = None;
    failed.last_entry_ms = Some(entry_time(5));
    recovered(&entries, failed, &[], &[4, 5]).0.run().unwrap();
}

#[test]
fn test_activation_rebuilt_claim_evidence_compares_attempt_state() {
    // The second attempt marked as an upload's and failed, its entry and the chain's
    // document of it left out: the uploads' attempts are taken as written, so only the
    // evidence shows it.
    let mut claim = rebuilt_claim();
    claim.attempts[1].from_upload = true;
    claim.attempts[1].outcome = Outcome::Failed;
    claim.attempts[1].resolved_by = Some(app().app_id_bytes());
    claim.current = None;
    let (mut f, stubs) = recovered(&rebuilt_entries(), claim, &[5], &[4]);
    f.run().unwrap();
    // The app's proof of its attempt shows it open, at step 3.
    let shown = rebuilt_view(
        3,
        &[
            attempt_state(UPLOADED, Outcome::Failed, START - DAY, true),
            attempt_state(SECOND, Outcome::Open, entry_time(5), false),
        ],
        Some(1),
    );
    let proof = TransitionProof::sign(
        &old_key(),
        &f.id,
        ProofBody::new(
            stubs[4].clone(),
            b64(&CLAIM_KEY),
            &ProofState::Claim(shown.to_value()),
        ),
    )
    .unwrap();
    f.uploads.proofs = vec![UploadedProof {
        app_id: app().app_id_bytes(),
        proof: proof.clone(),
    }];
    refused(
        f.run(),
        ErrorCode::Conflict,
        "an attempt with another outcome than the import's, which no entry after it wrote",
    );
    // The honest export, where a later entry failed it, holds against the same proof.
    let mut entries = rebuilt_entries();
    entries.push(claim_fields(ClaimType::Failed, 3, SECOND));
    let mut claim = rebuilt_claim();
    claim.step = 4;
    claim.attempts[1].outcome = Outcome::Failed;
    claim.attempts[1].resolved_by = Some(app().app_id_bytes());
    claim.current = None;
    claim.last_entry_ms = Some(entry_time(6));
    let (mut f, _) = recovered(&entries, claim, &[], &[4, 5, 6]);
    f.uploads.proofs = vec![UploadedProof {
        app_id: app().app_id_bytes(),
        proof: proof.clone(),
    }];
    f.run().unwrap();
    // A late upload's `done` settles an uploaded attempt whatever its outcome: the app's
    // proof shows UPLOADED open, and the import holds it done, which no entry wrote.
    let mut uploaded_open = rebuilt_claim();
    uploaded_open.attempts[0] = attempt_state(UPLOADED, Outcome::Open, START - DAY, true);
    let shown = rebuilt_view(3, &uploaded_open.attempts, Some(1));
    let open_proof = TransitionProof::sign(
        &old_key(),
        &f.id,
        ProofBody::new(
            stubs[4].clone(),
            b64(&CLAIM_KEY),
            &ProofState::Claim(shown.to_value()),
        ),
    )
    .unwrap();
    let mut settled = rebuilt_claim();
    settled.attempts[0].outcome = Outcome::Done;
    settled.attempts[0].resolved_by = Some(other_app().app_id_bytes());
    settled.settled = true;
    let (mut f, _) = recovered(&rebuilt_entries(), settled, &[], &[4, 5]);
    f.uploads.proofs = vec![UploadedProof {
        app_id: app().app_id_bytes(),
        proof: open_proof.clone(),
    }];
    f.run().unwrap();
    // Another app's proof shows the app's attempts, which it doesn't vouch for: only an
    // attempt's own owner's evidence pins its outcome.
    let mut claim = rebuilt_claim();
    claim.attempts[1].from_upload = true;
    claim.attempts[1].outcome = Outcome::Failed;
    claim.attempts[1].resolved_by = Some(app().app_id_bytes());
    claim.current = None;
    let (mut f, _) = recovered(&rebuilt_entries(), claim, &[5], &[4]);
    f.uploads.proofs = vec![UploadedProof {
        app_id: other_app().app_id_bytes(),
        proof,
    }];
    f.run().unwrap();
}

#[test]
fn test_activation_checkpoint_never_inside_a_batch() {
    let f = fixture();
    // The chain parts from a checkpoint at `seq`, dropping the stubs at and before it.
    let from = |seq: u64| {
        let checkpoint = SignedHead::sign(
            &old_key(),
            &f.id,
            &ChainTip {
                generation: 1,
                seq,
                chain_hash: f.stubs[seq as usize - 1].chain_hash,
            },
        );
        let parts = f.with(|p| p.retain(|x| !matches!(x, Part::Chain(c) if c.seq <= seq)));
        let manifest = f.resign(|b| {
            b.checkpoint = Some(checkpoint);
            b.parts = parts.len() as u64;
        });
        f.run_manifest(&manifest, &parts)
    };
    // Seq 2 is the first of the app's batch of two: the stubs kept would begin inside it.
    refused(from(2), ErrorCode::Conflict, "the chain part at seq 4");
    // At the batch's last item, the export activates.
    from(3).unwrap();
}

const KEPT_FAILED: [u8; 16] = [42; 16];
const KEPT_DONE: [u8; 16] = [43; 16];

/// A claim's entries at the recovered account before compaction: the app opens and fails
/// `KEPT_FAILED` (seqs 4 and 5, steps 0 and 1), then opens and settles `KEPT_DONE` (seqs 6
/// and 7, steps 2 and 3). Every attempt is then `done` or `failed`, so the claim is
/// compacted to a tombstone at step 4, which keeps its attempts and drops its entries.
fn compacted_entries() -> Vec<ClaimFields> {
    let mut done = claim_fields(ClaimType::Done, 3, KEPT_DONE);
    done.basis = Some(Basis::Owner);
    vec![
        claim_fields(ClaimType::Attempt, 0, KEPT_FAILED),
        claim_fields(ClaimType::Failed, 1, KEPT_FAILED),
        claim_fields(ClaimType::Attempt, 2, KEPT_DONE),
        done,
    ]
}

/// The claim after an upload reopened that tombstone with the uploading app's open attempt
/// `UPLOADED` (step 4): rebuilt from uploads, SETTLED, its kept attempts with the members
/// the tombstone kept, at step 5.
fn reopened_claim() -> ClaimState {
    ClaimState {
        step: 5,
        attempts: vec![
            attempt_state(KEPT_FAILED, Outcome::Failed, entry_time(4), false),
            attempt_state(KEPT_DONE, Outcome::Done, entry_time(6), false),
            attempt_state(UPLOADED, Outcome::Open, START - DAY, true),
        ],
        current: None,
        settled: true,
        divergent: false,
        pinned_deadline: Pin::At(DEADLINE),
        rebuilt: true,
        creator: Some(app().app_id_bytes()),
        last_entry_ms: Some(entry_time(7)),
    }
}

#[test]
fn test_activation_reopened_tombstone_activates_with_its_kept_attempts() {
    // The compacted entries' chain items are stubs, and the claim carries none of them.
    let (f, _) = recovered(&compacted_entries(), reopened_claim(), &[4, 5, 6, 7], &[]);
    let import = f.run().unwrap();
    assert_eq!(import.claims.len(), 1);
    let claim = &import.claims[0].claim;
    assert!(claim.rebuilt && claim.settled);
    assert_eq!(claim.attempts.len(), 3);
    // After the reopening, the owner reports `done` on its failed kept attempt (Dispatch wire
    // 6.8 row 2, on a rebuilt claim; seq 8, step 5): its outcome is that entry's.
    let mut entries = compacted_entries();
    let mut done = claim_fields(ClaimType::Done, 5, KEPT_FAILED);
    done.basis = Some(Basis::Owner);
    entries.push(done);
    let mut claim = reopened_claim();
    claim.step = 6;
    claim.attempts[0].outcome = Outcome::Done;
    claim.attempts[0].duplicate = true;
    claim.last_entry_ms = Some(entry_time(8));
    recovered(&entries, claim.clone(), &[4, 5, 6, 7], &[8])
        .0
        .run()
        .unwrap();
    // That entry's outcome, not another.
    claim.attempts[0].resolved_by = Some(other_app().app_id_bytes());
    refused(
        recovered(&entries, claim, &[4, 5, 6, 7], &[8]).0.run(),
        ErrorCode::Conflict,
        "an attempt's outcome isn't the one its latest entry gives",
    );
}

#[test]
fn test_activation_reopened_tombstone_refuses_what_no_tombstone_kept() {
    let refused_with = |change: fn(&mut ClaimState), rule: &str| {
        let mut claim = reopened_claim();
        change(&mut claim);
        let (f, _) = recovered(&compacted_entries(), claim, &[4, 5, 6, 7], &[]);
        refused(f.run(), ErrorCode::Conflict, rule);
    };
    // A tombstone holds no open or unknown attempt.
    for outcome in [Outcome::Open, Outcome::Unknown] {
        let mut claim = reopened_claim();
        claim.attempts[0].outcome = outcome;
        if outcome == Outcome::Open {
            claim.attempts[0].resolved_by = None;
            claim.divergent = true;
        }
        let (f, _) = recovered(&compacted_entries(), claim, &[4, 5, 6, 7], &[]);
        refused(
            f.run(),
            ErrorCode::Conflict,
            "nor kept from a reopened tombstone",
        );
    }
    // A tombstone is SETTLED, and the claim it reopens stays SETTLED: an attempt O calls kept
    // can't free the obligation.
    refused_with(
        |c| {
            c.attempts[1].outcome = Outcome::Failed;
            c.settled = false;
        },
        "nor kept from a reopened tombstone",
    );
    // Kept attempts are never beside an attempt entry: compaction removed every entry before
    // the reopening, and a SETTLED claim refuses every attempt after it.
    let mut entries = compacted_entries();
    entries.push(claim_fields(ClaimType::Attempt, 5, SECOND));
    let mut claim = reopened_claim();
    claim.step = 6;
    claim
        .attempts
        .push(attempt_state(SECOND, Outcome::Open, entry_time(8), false));
    claim.divergent = true;
    claim.last_entry_ms = Some(entry_time(8));
    refused(
        recovered(&entries, claim, &[4, 5, 6, 7], &[8]).0.run(),
        ErrorCode::Conflict,
        "an attempt kept from a reopened tombstone beside an attempt entry",
    );
    // Only a rebuilt claim holds kept attempts: one not rebuilt is replayed from its entries.
    let mut claim = reopened_claim();
    claim.rebuilt = false;
    claim.attempts.truncate(2);
    refused(
        recovered(&compacted_entries(), claim, &[4, 5, 6, 7], &[])
            .0
            .run(),
        ErrorCode::Conflict,
        "a live claim without entries",
    );
}

#[test]
fn test_activation_reopened_tombstone_evidence_of_a_kept_attempt() {
    // The app's proof of its attempt `KEPT_FAILED` open, from before it was failed and the
    // claim compacted: the reopened claim keeps it `failed`, which no entry it carries wrote,
    // as a tombstone would. The claim stays SETTLED, so that frees nothing.
    let (mut f, stubs) = recovered(&compacted_entries(), reopened_claim(), &[4, 5, 6, 7], &[]);
    let shown = rebuilt_view(
        1,
        &[attempt_state(
            KEPT_FAILED,
            Outcome::Open,
            entry_time(4),
            false,
        )],
        Some(0),
    );
    let proof = TransitionProof::sign(
        &old_key(),
        &f.id,
        ProofBody::new(
            stubs[3].clone(),
            b64(&CLAIM_KEY),
            &ProofState::Claim(shown.to_value()),
        ),
    )
    .unwrap();
    f.uploads.proofs = vec![UploadedProof {
        app_id: app().app_id_bytes(),
        proof,
    }];
    f.run().unwrap();
    // The uploading app's own uploaded attempt is still compared: shown open, held failed.
    let shown = rebuilt_view(5, &reopened_claim().attempts, None);
    let proof = TransitionProof::sign(
        &old_key(),
        &f.id,
        ProofBody::new(
            stubs[6].clone(),
            b64(&CLAIM_KEY),
            &ProofState::Claim(shown.to_value()),
        ),
    )
    .unwrap();
    let mut claim = reopened_claim();
    claim.attempts[2].outcome = Outcome::Failed;
    claim.attempts[2].resolved_by = Some(app().app_id_bytes());
    let (mut f, _) = recovered(&compacted_entries(), claim, &[4, 5, 6, 7], &[]);
    f.uploads.proofs = vec![UploadedProof {
        app_id: app().app_id_bytes(),
        proof,
    }];
    refused(
        f.run(),
        ErrorCode::Conflict,
        "an attempt with another outcome than the import's",
    );
}

#[test]
fn test_activation_keeps_the_pending_entry_invite_hash() {
    use crate::envelope::{Recipient, seal};
    use crate::message::{Message, Sender};

    let f = fixture();
    let peer = IdentityKey::from_secret([19; 32]);
    let sender = other_app();
    let cert = AppCert::issue(
        &peer,
        AppCertBody::new(
            peer.public(),
            sender.signing_public(),
            sender.bundle_public(),
            vec![SCOPE.into()],
            &[],
            START - DAY,
            START + DAY,
        ),
    )
    .unwrap();
    let message = Message::new(
        "sample.reply",
        Sender {
            identity: peer.public(),
            app_id: sender.app_id_bytes(),
        },
        f.id,
        START,
        vec![],
        Default::default(),
    )
    .unwrap()
    .sign(&sender)
    .unwrap();
    let receive_key = ReceiveKey::from_secret(0, [8; 32]);
    let envelope = seal(
        &f.id,
        &[Recipient::new(receive_key.public)],
        &message.encode(),
        false,
    )
    .unwrap();
    let entry = EntryPart {
        seq: 5,
        sender: peer.public(),
        cert: cert.signed().clone(),
        accepted_at_ms: START,
        invite_code_hash: Some([4; 32]),
        envelope,
        targets: vec![app().app_id_bytes()],
        result: EntryResult {
            entry_id: [2; 16],
            accepted_at: START,
            directory_version: 1,
        },
        unreadable: false,
        missed: None,
    };
    let admission = PeerEntry {
        pubky: peer.public(),
        kept: true,
        reply: Some(ReplyGrant {
            origin: ReplyOrigin::Invite([3; 32]),
            at: START - 1,
            last_used: Some(START),
        }),
    };
    let parts = sorted(f.with(|parts| {
        parts.push(Part::Entry(entry.clone()));
        parts.push(Part::Admission(admission));
    }));
    let chunks = pack(&parts, DEFAULT_CHUNK_TARGET).unwrap();
    let manifest = f.resign(|b| {
        b.parts = parts.len() as u64;
        b.bytes = chunks.iter().map(|(r, _)| r.len).sum();
        b.chunks = chunks.iter().map(|(r, _)| r.clone()).collect();
    });
    let verified = Manifest::verify(
        manifest.signed(),
        &old_key().verifying_key().to_bytes(),
        &f.id,
    )
    .unwrap();
    let bytes: Vec<_> = chunks.iter().map(|(_, data)| data.as_slice()).collect();
    let decoded = verified.read_parts(&bytes).unwrap();
    let import = f.run_manifest(&verified, &decoded).unwrap();
    assert_eq!(import.entries, [entry]);
    assert_eq!(import.admissions, [admission]);

    let mut altered = decoded;
    let Part::Entry(pending) = altered
        .iter_mut()
        .find(|p| matches!(p, Part::Entry(_)))
        .unwrap()
    else {
        unreachable!()
    };
    pending.invite_code_hash = Some([5; 32]);
    let chunks = pack(&altered, DEFAULT_CHUNK_TARGET).unwrap();
    let bytes: Vec<_> = chunks.iter().map(|(_, data)| data.as_slice()).collect();
    assert_eq!(verified.read_parts(&bytes).unwrap_err().status(), 409);
}

fn run_tombstone(f: &Fixture, attempts: Vec<AttemptState>) -> Result<Import, Refusal> {
    let creator = attempts.first().map(|a| a.owner);
    let step = 2 * attempts.len() as u64;
    let parts = f.with(|parts| {
        parts.push(Part::Tombstone(TombstonePart {
            claim_key: [30; 32],
            tombstone: TombstoneState {
                step,
                attempts,
                deadline_ms: Some(DEADLINE),
                creator,
                last_entry_ms: Some(START + 1),
            },
        }));
    });
    f.run_with(&sorted(parts))
}

#[test]
fn test_activation_tombstone_rejects_empty_attempts() {
    refused(
        run_tombstone(&fixture(), Vec::new()),
        ErrorCode::Conflict,
        "a tombstone must hold a done attempt",
    );
}

#[test]
fn test_activation_tombstone_rejects_failed_only_attempts() {
    let attempts = vec![attempt_state([31; 16], Outcome::Failed, START, false)];
    refused(
        run_tombstone(&fixture(), attempts),
        ErrorCode::Conflict,
        "a tombstone must hold a done attempt",
    );
}

#[test]
fn test_activation_tombstone_rejects_open_only_attempts() {
    let attempts = vec![attempt_state([31; 16], Outcome::Open, START, false)];
    refused(
        run_tombstone(&fixture(), attempts),
        ErrorCode::Conflict,
        "a tombstone must hold a done attempt",
    );
}

#[test]
fn test_activation_tombstone_rejects_unknown_only_attempts() {
    let attempts = vec![attempt_state([31; 16], Outcome::Unknown, START, false)];
    refused(
        run_tombstone(&fixture(), attempts),
        ErrorCode::Conflict,
        "a tombstone must hold a done attempt",
    );
}

#[test]
fn test_activation_tombstone_rejects_done_and_open_attempts() {
    let attempts = vec![
        attempt_state([31; 16], Outcome::Done, START, false),
        attempt_state([32; 16], Outcome::Open, START, false),
    ];
    refused(
        run_tombstone(&fixture(), attempts),
        ErrorCode::Conflict,
        "a tombstone's attempts must all be done or failed",
    );
}

#[test]
fn test_activation_tombstone_rejects_done_and_unknown_attempts() {
    let attempts = vec![
        attempt_state([31; 16], Outcome::Done, START, false),
        attempt_state([32; 16], Outcome::Unknown, START, false),
    ];
    refused(
        run_tombstone(&fixture(), attempts),
        ErrorCode::Conflict,
        "a tombstone's attempts must all be done or failed",
    );
}

#[test]
fn test_activation_tombstone_accepts_done_and_failed_attempts() {
    let attempts = vec![
        attempt_state([31; 16], Outcome::Done, START, false),
        attempt_state([32; 16], Outcome::Failed, START, false),
    ];
    let import = run_tombstone(&fixture(), attempts.clone()).unwrap();
    assert_eq!(import.tombstones.len(), 1);
    let claim = &import.tombstones[0].claim;
    assert!(claim.settled && claim.tombstone);
    let expected: Vec<Attempt> = attempts
        .iter()
        .map(|a| Attempt {
            attempt_id: a.attempt_id,
            owner: a.owner,
            outcome: a.outcome,
            opened_at: a.opened_at_ms,
            orphan_after: a.orphan_after_s,
            possibly_duplicate: a.possibly_duplicate,
            duplicate: a.duplicate,
            resolved_by: a.resolved_by,
            from_upload: a.from_upload,
        })
        .collect();
    assert_eq!(claim.attempts, expected);
}

#[test]
fn test_activation_tombstone_accepts_failed_then_done_attempts() {
    // A failed attempt first and a later one done: the claim settled on the second
    // (Dispatch spec 10.2, Dispatch wire 6.8).
    let attempts = vec![
        attempt_state([31; 16], Outcome::Failed, START, false),
        attempt_state([32; 16], Outcome::Done, START, false),
    ];
    let import = run_tombstone(&fixture(), attempts).unwrap();
    assert_eq!(import.tombstones.len(), 1);
    let claim = &import.tombstones[0].claim;
    assert!(claim.settled && claim.tombstone);
    let outcomes: Vec<Outcome> = claim.attempts.iter().map(|a| a.outcome).collect();
    assert_eq!(outcomes, vec![Outcome::Failed, Outcome::Done]);
}

#[test]
fn test_activation_tombstones_entries_and_batches() {
    let f = fixture();
    let app_id = app().app_id_bytes();
    let tomb = |creator| {
        Part::Tombstone(TombstonePart {
            claim_key: [30; 32],
            tombstone: TombstoneState {
                step: 2,
                attempts: vec![AttemptState {
                    attempt_id: [31; 16],
                    owner: app_id,
                    outcome: Outcome::Done,
                    opened_at_ms: START,
                    orphan_after_s: 60,
                    possibly_duplicate: false,
                    duplicate: false,
                    deadline_ms: None,
                    from_upload: false,
                    resolved_by: Some(app_id),
                }],
                deadline_ms: None,
                creator,
                last_entry_ms: Some(START + 1),
            },
        })
    };
    let mut parts = f.parts.clone();
    parts.push(tomb(Some(app_id)));
    let import = f.run_with(&sorted(parts)).unwrap();
    assert_eq!(import.tombstones.len(), 1);
    assert!(import.tombstones[0].claim.tombstone);
    let mut parts = f.parts.clone();
    parts.push(tomb(Some([9; 16])));
    refused(
        f.run_with(&sorted(parts)),
        ErrorCode::Conflict,
        "a tombstone's creator",
    );
    // Inbox entries: at a seq the old service gave an entry, not a chain item's or later.
    let entry = |seq| {
        Part::Entry(EntryPart {
            seq,
            sender: f.id,
            cert: f.cert.signed().clone(),
            accepted_at_ms: START,
            invite_code_hash: None,
            envelope: Vec::new(),
            targets: vec![app_id],
            result: EntryResult {
                entry_id: [2; 16],
                accepted_at: START,
                directory_version: 1,
            },
            unreadable: true,
            missed: None,
        })
    };
    let mut parts = f.parts.clone();
    parts.push(entry(5));
    let import = f.run_with(&sorted(parts)).unwrap();
    assert_eq!(import.entries.len(), 1);
    for seq in [6, 8] {
        let mut parts = f.parts.clone();
        parts.push(entry(seq));
        refused(
            f.run_with(&sorted(parts)),
            ErrorCode::Conflict,
            "isn't at a seq",
        );
    }
    // Every batch a kept stub names has its part.
    let parts = f.with(|p| p.retain(|x| x.kind() != "batch"));
    refused(
        f.run_with(&parts),
        ErrorCode::Conflict,
        "without its batch part",
    );
}

#[test]
fn test_activation_evidence() {
    let mut f = fixture();
    let app_id = app().app_id_bytes();
    let upload = |proof: TransitionProof| UploadedProof { app_id, proof };
    // The record's and the attempt's own proofs hold.
    let record_proof = TransitionProof::peek(&f.record_proof).unwrap();
    f.uploads.proofs = vec![upload(record_proof.clone()), upload(f.claim_proof.clone())];
    f.run().unwrap();
    // Without the claim, the attempt's evidence fails; without the record, so does its.
    let no_claim: Vec<Part> = f
        .parts
        .iter()
        .filter(|p| !matches!(p.kind(), "claim" | "claim_entry"))
        .cloned()
        .collect();
    f.uploads.proofs = vec![upload(f.claim_proof.clone())];
    refused(
        f.run_with(&no_claim),
        ErrorCode::Conflict,
        "a claim with an attempt",
    );
    // A SETTLED proof: the claim held settled, or as a tombstone, unless the old service
    // may have deleted it by `last_time`.
    let settled = |deadline: Option<u64>| {
        let claim = Claim {
            step: 2,
            settled: true,
            pin: deadline.map_or(Pin::NoDeadline, Pin::At),
            ..Claim::default()
        };
        let view = claim.view(&CLAIM_KEY, START, &|_| true);
        TransitionProof::sign(
            &old_key(),
            &f.id,
            ProofBody::new(
                f.stubs[4].clone(),
                b64(&CLAIM_KEY),
                &ProofState::Claim(view.to_value()),
            ),
        )
        .unwrap()
    };
    f.uploads.proofs = vec![upload(settled(Some(START + DAY)))];
    refused(f.run(), ErrorCode::Conflict, "SETTLED");
    let window = crate::claims::RECONCILIATION_MS;
    f.uploads.proofs = vec![upload(settled(Some(f.now - window)))];
    f.run().unwrap();
    f.uploads.proofs = vec![upload(settled(Some(f.now - window + 1)))];
    refused(f.run(), ErrorCode::Conflict, "SETTLED");
    f.uploads.proofs = vec![upload(settled(None))];
    refused(f.run(), ErrorCode::Conflict, "SETTLED");
    // A record proof of a delete holds with the record absent; of a write it doesn't.
    let deleted = TransitionProof::sign(
        &old_key(),
        &f.id,
        ProofBody::new(
            f.stubs[3].clone(),
            b64(&[3; 32]),
            &ProofState::Record {
                version: RecordVersion::new(1, 4),
                deleted: true,
                revision: record_revision(&f.stubs[3]),
            },
        ),
    )
    .unwrap();
    f.uploads.proofs = vec![upload(deleted)];
    f.run().unwrap();
    let absent = TransitionProof::sign(
        &old_key(),
        &f.id,
        ProofBody::new(
            f.stubs[3].clone(),
            b64(&[3; 32]),
            &ProofState::Record {
                version: RecordVersion::new(1, 4),
                deleted: false,
                revision: record_revision(&f.stubs[3]),
            },
        ),
    )
    .unwrap();
    f.uploads.proofs = vec![upload(absent)];
    refused(f.run(), ErrorCode::Conflict, "a record at a version");
    // The held record is a create at (1, 4): one of its key's earlier deletes, which the
    // old service forgot before the create, holds; a later delete doesn't.
    let key = record_put().key;
    let delete_at = |stub: usize, version: u64| {
        TransitionProof::sign(
            &old_key(),
            &f.id,
            ProofBody::new(
                f.stubs[stub].clone(),
                b64(&key),
                &ProofState::Record {
                    version: RecordVersion::new(1, version),
                    deleted: true,
                    revision: record_revision(&f.stubs[stub]),
                },
            ),
        )
        .unwrap()
    };
    f.uploads.proofs = vec![upload(delete_at(2, 3))];
    f.run().unwrap();
    f.uploads.proofs = vec![upload(delete_at(4, 6))];
    refused(f.run(), ErrorCode::Conflict, "a record at a version");
}

#[test]
fn test_activation_peers_and_floors() {
    let f = fixture();
    let peer_key = IdentityKey::from_secret([40; 32]);
    let peer = IdentityDoc::sign(
        &peer_key,
        IdentityBody::first(
            peer_key.public(),
            [1; 16],
            Inbox::new(OLD, [2; 32]),
            IdentityPolicy::default(),
        ),
    )
    .unwrap();
    let floor = |identity| {
        Part::PeerFloor(PeerFloorPart {
            identity,
            version: 1,
            generation: 1,
            body_hash: [4; 32],
        })
    };
    let mut parts = f.parts.clone();
    parts.push(Part::Peer(PeerPart {
        doc: peer.signed().clone(),
    }));
    parts.push(floor(f.id));
    let import = f.run_with(&sorted(parts)).unwrap();
    assert_eq!(import.peers.len(), 1);
    let mut parts = f.parts.clone();
    parts.push(Part::Peer(PeerPart {
        doc: peer.signed().clone(),
    }));
    parts.push(floor(peer_key.public()));
    refused(
        f.run_with(&sorted(parts)),
        ErrorCode::BadRequest,
        "a peer_floor beside a peer part",
    );
    let mut forged = peer.signed().clone();
    forged.sig = b64(&[0; 64]);
    let mut parts = f.parts.clone();
    parts.push(Part::Peer(PeerPart { doc: forged }));
    refused(f.run_with(&sorted(parts)), ErrorCode::BadSignature, "");
}

fn record_revision(stub: &crate::chain::Stub) -> crate::shared::ApplicationRef {
    let env = stub.open().unwrap();
    crate::shared::ApplicationRef {
        generation: env.generation,
        seq: env.seq,
        item_hash: env.item_hash,
    }
}

#[test]
fn test_record_current_export_checks_the_applied_reference() {
    let f = fixture();
    f.run_with(&f.parts).unwrap();
    let original = TransitionProof::peek(&f.record_proof).unwrap();
    for case in 0..5 {
        let mut body = original.body().clone();
        match case {
            0 => {
                body.state.as_object_mut().unwrap().remove("revision");
            }
            1 => body.state["revision"]["generation"] = json!(9),
            2 => body.state["revision"]["seq"] = json!(99),
            3 => body.state["revision"]["item_hash"] = json!(b64(&[9; 32])),
            _ => body.state["revision"]["extra"] = Value::Null,
        }
        let changed = TransitionProof::sign(&old_key(), &identity().public(), body).unwrap();
        TransitionProof::verify(
            changed.signed(),
            &old_key().verifying_key().to_bytes(),
            &identity().public(),
        )
        .unwrap();
        let parts = f.with(|p| record_mut(p).proof = Some(changed.signed().clone()));
        refused(
            f.run_with(&parts),
            ErrorCode::Conflict,
            "its proof doesn't bind the current application",
        );
    }
}

#[test]
fn test_record_current_export_checks_uploaded_proof_references() {
    let mut f = fixture();
    let original = TransitionProof::verify(
        &f.record_proof,
        &old_key().verifying_key().to_bytes(),
        &f.id,
    )
    .unwrap();
    f.uploads.proofs = vec![UploadedProof {
        app_id: app().app_id_bytes(),
        proof: original.clone(),
    }];
    f.run().unwrap();
    for case in 0..5 {
        let mut body = original.body().clone();
        match case {
            0 => {
                body.state.as_object_mut().unwrap().remove("revision");
            }
            1 => body.state["revision"]["generation"] = json!(9),
            2 => body.state["revision"]["seq"] = json!(99),
            3 => body.state["revision"]["item_hash"] = json!(b64(&[9; 32])),
            _ => body.state["revision"]["extra"] = Value::Null,
        }
        let changed = TransitionProof::sign(&old_key(), &f.id, body).unwrap();
        let proof = TransitionProof::verify(
            changed.signed(),
            &old_key().verifying_key().to_bytes(),
            &f.id,
        )
        .unwrap();
        f.uploads.proofs = vec![UploadedProof {
            app_id: app().app_id_bytes(),
            proof,
        }];
        refused(
            f.run(),
            ErrorCode::Conflict,
            "the record state isn't its application",
        );
    }
}

#[test]
fn test_import_entry_sender_cert_size_cap() {
    use crate::records::MAX_CERT_BODY_BYTES;

    let peer = IdentityKey::from_secret([19; 32]);
    let make_entry = |body_len: usize| -> EntryPart {
        EntryPart {
            seq: 5,
            sender: peer.public(),
            cert: SignedDoc::from_parts(&vec![b' '; body_len], &[0; 64]),
            accepted_at_ms: START,
            invite_code_hash: None,
            envelope: vec![1, 2, 3],
            targets: vec![app().app_id_bytes()],
            result: EntryResult {
                entry_id: [2; 16],
                accepted_at: START,
                directory_version: 1,
            },
            unreadable: false,
            missed: None,
        }
    };

    let build = |entry: EntryPart| {
        let f = fixture();
        let parts = sorted(f.with(|parts| parts.push(Part::Entry(entry))));
        let chunks = pack(&parts, DEFAULT_CHUNK_TARGET).unwrap();
        let manifest = f.resign(|b| {
            b.parts = parts.len() as u64;
            b.bytes = chunks.iter().map(|(r, _)| r.len).sum();
            b.chunks = chunks.iter().map(|(r, _)| r.clone()).collect();
        });
        let verified = Manifest::verify(
            manifest.signed(),
            &old_key().verifying_key().to_bytes(),
            &f.id,
        )
        .unwrap();
        (f, parts, chunks, verified)
    };

    // At the cap: both Part::read / Manifest::read_parts and activate accept it
    // (Dispatch wire 3.1, 10.5).
    let (f, parts, chunks, verified) = build(make_entry(MAX_CERT_BODY_BYTES));
    let bytes: Vec<_> = chunks.iter().map(|(_, data)| data.as_slice()).collect();
    let decoded = verified.read_parts(&bytes).unwrap();
    assert_eq!(decoded, parts);
    f.run_manifest(&verified, &decoded).unwrap();

    // One byte over the cap: refused as a malformed part (400) by both Part::read /
    // Manifest::read_parts and activate (Dispatch wire 3.1, 10.5).
    let (f, parts, chunks, verified) = build(make_entry(MAX_CERT_BODY_BYTES + 1));
    let bytes: Vec<_> = chunks.iter().map(|(_, data)| data.as_slice()).collect();
    let err = verified.read_parts(&bytes).unwrap_err();
    assert_eq!(err.code, ErrorCode::BadRequest);
    assert!(err.reason.contains("body exceeds"), "{err}");
    refused(
        f.run_manifest(&verified, &parts),
        ErrorCode::BadRequest,
        "carries a certificate body over",
    );
}
