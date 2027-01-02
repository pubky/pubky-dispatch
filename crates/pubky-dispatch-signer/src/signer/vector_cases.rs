//! The old signer's cases of the Dispatch vector set (`spec/vectors/`): the hand-over to the
//! phone (`envelopes.json` `signer_handover`), the abort and the version after it, and the
//! wallet's renewal (`documents.json`, `envelopes.json` `reduction_key_bundle`), and the
//! account's erasure (`http.json`).
//!
//! Those vectors are alice's signer at her version 3, under the signer ID her documents name.
//! A signer draws its own ID at random, so this module, alone, writes that signer's records
//! into the store, taken from the records the vector's hand-over seals; every step after that
//! goes through the public API. The new signer's and the restore's cases, which need no such
//! set-up, are in `tests/suite/vectors.rs`.

// Test code reading fixed vector files: a failure is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use pubky_dispatch_client::clock::TestClock;
use pubky_dispatch_client::store::{MemoryStore, StoreHandle};
use pubky_dispatch_client::testing::{Fault, ScriptedDispatch};
use pubky_dispatch_client::transport::{BoxFuture, Header, MockTransport, Response};
use pubky_dispatch_client::{Credentials, DispatchClient, TransportError};
use pubky_dispatch_core::enc::{app_id_decode, unb64, unb64_array};
use pubky_dispatch_core::keys::{AppKeys, HandoverKey, IdentityKey};
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{
    AccountAssociation, AppCert, Enrollment, EnrollmentBody, EnrollmentIntent, IDENTITY_PATH,
    IdentityBody, IdentityDoc, Inbox, Limits, SIGNER_BACKUP_PATH, SignerBackup, SignerHandover,
    SignerRecords, StoredPart,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;
use serde_json::Value;

use super::{AbortOutcome, CertChange, Signer, SignerEnv, UserConfirmed};
use crate::handover_key::tests::MemoryHandoverVault;
use crate::homeserver::Homeserver;
use crate::key::{AddOutcome, IdentityKeyring, IdentitySecret, SecretVault, VaultError};
use crate::protocol::{Protocol, Protocols, ScopeDef};
use crate::state::{self, Newest, Service, SignerState};

/// The vectors' start time, `2026-01-01T00:00:00.000Z` (vectors README, "Times").
pub(super) const VECTOR_START_MS: u64 = 1_767_225_600_000;

pub(super) fn load(name: &str) -> Value {
    let path = format!("{}/../../spec/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_slice(&bytes).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn text<'a>(value: &'a Value, member: &str) -> &'a str {
    value[member]
        .as_str()
        .unwrap_or_else(|| panic!("{member} isn't a string"))
}

/// The account's creation time `http.json`'s enrollment answer names (Dispatch wire 3.7).
fn vector_created() -> u64 {
    let http = load("http.json");
    let answer = http["responses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| text(r, "name").starts_with("signer: enrollment answer"))
        .unwrap();
    let body: Value = serde_json::from_str(text(answer, "body")).unwrap();
    pubky_dispatch_core::time::parse_rfc3339(text(&body, "created")).unwrap()
}

fn hex32(text: &str) -> [u8; 32] {
    hex::decode(text).unwrap().try_into().unwrap()
}

fn named<'a>(list: &'a Value, name: &str) -> &'a Value {
    list.as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap_or_else(|| panic!("no {name}"))
}

pub(super) fn document(name: &str) -> SignedDoc {
    serde_json::from_value(named(&load("documents.json")["documents"], name)["signed"].clone())
        .unwrap()
}

/// The vectors' protocol, read from the spec's files so the tests name none: its name and
/// roots as the files give them (`vector_protocol`); keyed are the scopes the vectors give keys for (scope
/// keys, sub-scope keys, the key bundles' keys and the reduction's removed scope); and the
/// Dispatch permissions of a set of scopes are those of the vector certificate with exactly those
/// scopes.
pub(super) struct VectorScopes {
    name: String,
    roots: Vec<String>,
    keyed: Vec<String>,
    permissions: Vec<(Vec<String>, Vec<Permission>)>,
}

impl VectorScopes {
    pub(super) fn new() -> Self {
        let (name, roots) = super::vector_protocol::vector_protocol(&load("documents.json"));
        let keys = load("keys.json");
        let envelopes = load("envelopes.json");
        let mut keyed: Vec<String> = keys["scope_keys"]
            .as_array()
            .unwrap()
            .iter()
            .chain(keys["sub_scope_keys"]["keys"].as_array().unwrap())
            .map(|k| text(k, "scope").to_owned())
            .collect();
        for member in ["key_bundle", "reduction_key_bundle"] {
            let plaintext: Value =
                serde_json::from_str(text(&envelopes[member], "plaintext_json")).unwrap();
            for key in plaintext["keys"].as_array().unwrap() {
                keyed.push(text(key, "scope").to_owned());
            }
        }
        keyed.push(text(&envelopes["reduction_key_bundle"], "removed_scope").to_owned());
        let permissions = load("documents.json")["documents"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| text(d, "name").contains("certificate"))
            .map(|d| {
                let body: Value = serde_json::from_str(text(d, "body")).unwrap();
                (
                    serde_json::from_value(body["scopes"].clone()).unwrap(),
                    body["permissions"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|p| Permission::from_name(p.as_str().unwrap()).unwrap())
                        .collect(),
                )
            })
            .collect();
        Self {
            name,
            roots,
            keyed,
            permissions,
        }
    }
}

impl Protocol for VectorScopes {
    fn name(&self) -> &str {
        &self.name
    }
    fn scopes(&self) -> Vec<ScopeDef> {
        self.roots
            .iter()
            .map(|root| {
                if self.keyed.contains(root) {
                    ScopeDef::keyed(root)
                } else {
                    ScopeDef::unkeyed(root)
                }
            })
            .collect()
    }
    fn check_scopes(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }
    fn permissions(&self, scopes: &[&str]) -> Vec<Permission> {
        self.permissions
            .iter()
            .find(|(of, _)| of.iter().map(String::as_str).eq(scopes.iter().copied()))
            .map(|(_, permissions)| permissions.clone())
            .unwrap_or_default()
    }
}

pub(super) struct Vault(pub(super) Mutex<Option<[u8; 32]>>);

impl SecretVault for Vault {
    fn load(&self) -> Result<Option<IdentitySecret>, VaultError> {
        Ok(self.0.lock().unwrap().map(IdentitySecret::from_bytes))
    }
    fn add(&self, secret: &IdentitySecret) -> Result<AddOutcome, VaultError> {
        let mut held = self.0.lock().unwrap();
        if held.is_some() {
            return Ok(AddOutcome::Occupied);
        }
        *held = Some(*secret.as_bytes());
        Ok(AddOutcome::Stored)
    }
    fn delete(&self, expected: &IdentitySecret) -> Result<(), VaultError> {
        let mut held = self.0.lock().unwrap();
        if held.as_ref() == Some(expected.as_bytes()) {
            *held = None;
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Files(Mutex<HashMap<String, Vec<u8>>>);

impl Homeserver for Files {
    fn get(&self, path: &str) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        let found = self.0.lock().unwrap().get(path).cloned();
        Box::pin(async move { Ok(found) })
    }
    fn put(&self, path: &str, bytes: Vec<u8>) -> BoxFuture<'_, Result<(), TransportError>> {
        self.0.lock().unwrap().insert(path.to_owned(), bytes);
        Box::pin(async { Ok(()) })
    }
    fn delete(&self, path: &str) -> BoxFuture<'_, Result<(), TransportError>> {
        self.0.lock().unwrap().remove(path);
        Box::pin(async { Ok(()) })
    }
}

/// alice's fixed signer at version 3, built on version 1, with its Dispatch holding both
/// versions and its Homeserver publishing version 3 beside the matching backup.
pub(super) struct OldSigner {
    pub(super) key: IdentityKey,
    pub(super) signer: Signer,
    pub(super) dispatch: Arc<ScriptedDispatch>,
    pub(super) transport: Arc<MockTransport>,
    pub(super) homeserver: Arc<Files>,
    pub(super) clock: Arc<TestClock>,
    phone: [u8; 16],
    /// The hand-over plaintext of the records held at version 3.
    plaintext: Vec<u8>,
}

pub(super) async fn old_signer() -> OldSigner {
    old_signer_answering(None).await
}

/// [`old_signer`], whose Dispatch gives `erasure` as its answer to `POST /erase`, when given.
async fn old_signer_answering(erasure: Option<Response>) -> OldSigner {
    let keys = load("keys.json");
    let identity = named(&keys["identities"], "alice");
    let key = IdentityKey::from_secret(hex32(text(identity, "secret_hex")));
    let alice = key.public();
    let service = keys["service_keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["account"] == text(identity, "pubky_id"))
        .unwrap()
        .clone();
    let v1 = IdentityDoc::verify(
        &document("alice identity.json, first delivery (version 1)"),
        &alice,
    )
    .unwrap();
    let v3 = IdentityDoc::verify(&document("alice identity.json"), &alice).unwrap();
    let envelopes = load("envelopes.json");
    let handover = &envelopes["signer_handover"];
    let plaintext = text(handover, "plaintext_json").as_bytes().to_vec();
    let records: Value = serde_json::from_slice(&plaintext).unwrap();
    let limits = serde_json::from_value::<Limits>(records["limits"].clone()).unwrap();
    let created = vector_created();
    assert!(created <= VECTOR_START_MS);
    // Create the actual account at the vector's original time (Dispatch wire 3.7).
    let clock = Arc::new(TestClock::new(created));
    let dispatch = ScriptedDispatch::unenrolled_at(
        &key,
        hex32(text(&service, "secret_hex")),
        clock.clone(),
        &v3.inbox().url,
    );
    dispatch.set_enroll_limits(limits);
    let client = DispatchClient::new(
        &v3.inbox().url,
        alice,
        Credentials::Signer {
            identity: alice,
            key: Arc::new(key.clone()),
        },
        None,
        dispatch.transport(),
        clock.clone(),
    )
    .unwrap();
    let observation = Box::pin(client.observe_account()).await.unwrap();
    assert_eq!(observation.body().association, AccountAssociation::Absent);
    let enrollment = Enrollment::sign(
        &key,
        EnrollmentBody {
            identity: alice,
            origin: v3.inbox().url.clone(),
            nonce: [7; 16],
            intent: EnrollmentIntent::Create {
                observation: observation.carried().clone(),
            },
            policy: v3.body().policy,
            identity_doc: None,
            revoked_apps: None,
        },
    )
    .unwrap();
    let answer = Box::pin(client.enroll(&enrollment)).await.unwrap();
    assert_eq!(answer.origin, v3.inbox().url);
    assert_eq!(answer.service_key, v3.inbox().service_key);
    assert_eq!(answer.created, created);
    assert_eq!(answer.limits, limits);
    let service = Service {
        origin: answer.origin,
        service_key: answer.service_key,
        limits: answer.limits,
        created: answer.created,
    };
    service.check_document(&v1).unwrap();
    service.check_document(&v3).unwrap();
    clock.set_ms(VECTOR_START_MS);
    dispatch.deliver_identity(&v1).unwrap();
    dispatch.deliver_identity(&v3).unwrap();
    // The phone and the wallet registered with their records: the hand-over's target, and
    // the app renewed, must have.
    for app in ["phone", "wallet"] {
        dispatch
            .app_op(
                &app_keys(&keys, app),
                OpKind::AppPut {
                    record: document(&format!("{app} app record")),
                },
            )
            .unwrap();
    }
    let homeserver = Arc::new(Files::default());
    homeserver
        .put(IDENTITY_PATH, serde_json::to_vec(v3.signed()).unwrap())
        .await
        .unwrap();
    homeserver
        .put(
            SIGNER_BACKUP_PATH,
            serde_json::to_vec(&envelopes["signer_backup"]["backup"]).unwrap(),
        )
        .await
        .unwrap();

    // The records of the signer that signed version 3, as its sealed records list them.
    let mut state = SignerState::new(alice, v3.body().signer);
    state.service = Some(service.clone());
    state.newest = Some(Newest {
        doc: v3.signed().clone(),
        account: Some(service),
        prev: Some(v1.hash()),
        published: true,
        delivered_at: Some(VECTOR_START_MS),
    });
    state.signed_through = v3.version();
    state.revocation.tombstones = records["revoked_apps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| app_id_decode(id.as_str().unwrap()).unwrap())
        .collect();
    state.certs = serde_json::from_value(records["certs"].clone()).unwrap();
    state.bundle_parts =
        serde_json::from_value::<Vec<StoredPart>>(records["bundle_parts"].clone()).unwrap();
    state.clients = serde_json::from_value(records["clients"].clone()).unwrap();
    state.listed_at = v3.body().apps.iter().map(|a| (a.app_id, 0)).collect();
    state.epoch_through = v3.data_epoch();

    let store = Arc::new(MemoryStore::new());
    let transport = match erasure {
        None => dispatch.transport(),
        Some(answer) => {
            let scripted = Arc::clone(&dispatch);
            Arc::new(MockTransport::with_handler(move |request| {
                if request.method == "POST" && request.path_and_query.ends_with("/erase") {
                    Ok(answer.clone())
                } else {
                    scripted.handle(request)
                }
            }))
        }
    };
    let env = SignerEnv {
        store: StoreHandle::inline(store),
        clock: clock.clone(),
        transport: transport.clone(),
        homeserver: homeserver.clone(),
        protocols: Protocols::new(vec![Arc::new(VectorScopes::new())]).unwrap(),
    };
    let mut owned = env
        .store
        .acquire(&state::signer_namespace(&state.identity))
        .await
        .unwrap();
    state::save(&mut owned, &mut state, None).await.unwrap();
    drop(owned);
    let vault = Arc::new(Vault(Mutex::new(Some(key.secret_bytes()))));
    let mut signer = Signer::open(env, IdentityKeyring::open(vault).unwrap())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    assert!(signer.alerts().is_empty(), "{:?}", signer.alerts());
    let phone = app_id_decode(text(handover, "app_id")).unwrap();
    OldSigner {
        key,
        signer,
        dispatch,
        transport,
        homeserver,
        clock: Arc::clone(&clock),
        phone,
        plaintext,
    }
}

/// The same fixed install at a genuinely enrolled account for the size cases
/// (Dispatch account binding 2-3, wire 3.12-3.13).
pub(super) async fn old_signer_at(origin: &str) -> OldSigner {
    assert!(pubky_dispatch_core::records::is_origin(origin));
    let original = Box::pin(old_signer()).await;
    let key = original.key.clone();
    let keys = load("keys.json");
    let service = keys["service_keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|service| service["account"] == key.id())
        .unwrap();
    let clock = Arc::new(TestClock::new(VECTOR_START_MS));
    let dispatch = ScriptedDispatch::unenrolled_at(
        &key,
        hex32(text(service, "secret_hex")),
        clock.clone(),
        origin,
    );
    let transport = dispatch.transport();
    let client = DispatchClient::new(
        origin,
        key.public(),
        Credentials::Signer {
            identity: key.public(),
            key: Arc::new(key.clone()),
        },
        None,
        transport.clone(),
        clock.clone(),
    )
    .unwrap();
    let observation = client.observe_account().await.unwrap();
    assert_eq!(observation.body().association, AccountAssociation::Absent);
    let original_v3 = original.signer.identity_doc().unwrap().unwrap();
    let enrollment = Enrollment::sign(
        &key,
        EnrollmentBody {
            identity: key.public(),
            origin: origin.into(),
            nonce: [7; 16],
            intent: EnrollmentIntent::Create {
                observation: observation.carried().clone(),
            },
            policy: original_v3.body().policy,
            identity_doc: None,
            revoked_apps: None,
        },
    )
    .unwrap();
    let answer = client.enroll(&enrollment).await.unwrap();
    let account = Service {
        origin: origin.into(),
        service_key: answer.service_key,
        created: answer.created,
        limits: answer.limits,
    };
    let resign = |mut body: IdentityBody| {
        body.inbox = Inbox::new(origin, account.service_key);
        let doc = IdentityDoc::sign(&key, body).unwrap();
        account.check_document(&doc).unwrap();
        doc
    };
    let v1 = resign(
        IdentityDoc::verify(
            &document("alice identity.json, first delivery (version 1)"),
            &key.public(),
        )
        .unwrap()
        .body()
        .clone(),
    );
    let v3 = resign(original_v3.body().clone());
    dispatch.deliver_identity(&v1).unwrap();
    dispatch.deliver_identity(&v3).unwrap();
    for app in ["phone", "wallet"] {
        dispatch
            .app_op(
                &app_keys(&keys, app),
                OpKind::AppPut {
                    record: document(&format!("{app} app record")),
                },
            )
            .unwrap();
    }
    let mut state = original.signer.state.clone();
    let issued = original.signer.held_certs().unwrap();
    let records = |prev| {
        SignerRecords::new(
            key.clone(),
            v3.clone(),
            answer.created,
            &state.revocation.tombstones,
            &issued,
            answer.limits,
            &state.bundle_parts,
            prev,
        )
        .unwrap()
        .with_clients(&state.clients)
    };
    let plaintext = records(None).to_json().unwrap().to_vec();
    let backup = SignerBackup::seal(&key, &records(Some(v1.hash()))).unwrap();
    let homeserver = Arc::new(Files::default());
    homeserver
        .put(IDENTITY_PATH, serde_json::to_vec(v3.signed()).unwrap())
        .await
        .unwrap();
    homeserver
        .put(SIGNER_BACKUP_PATH, serde_json::to_vec(&backup).unwrap())
        .await
        .unwrap();
    state.service = Some(account.clone());
    state.newest = Some(Newest {
        doc: v3.signed().clone(),
        account: Some(account),
        prev: Some(v1.hash()),
        published: true,
        delivered_at: Some(VECTOR_START_MS),
    });
    let env = SignerEnv {
        store: StoreHandle::inline(Arc::new(MemoryStore::new())),
        clock: clock.clone(),
        transport: transport.clone(),
        homeserver: homeserver.clone(),
        protocols: Protocols::new(vec![Arc::new(VectorScopes::new())]).unwrap(),
    };
    let mut owned = env
        .store
        .acquire(&state::signer_namespace(&state.identity))
        .await
        .unwrap();
    state::save(&mut owned, &mut state, None).await.unwrap();
    drop(owned);
    let vault = Arc::new(Vault(Mutex::new(Some(key.secret_bytes()))));
    let mut signer = Signer::open(env, IdentityKeyring::open(vault).unwrap())
        .await
        .unwrap();
    signer.resume().await.unwrap();
    assert!(signer.alerts().is_empty(), "{:?}", signer.alerts());
    OldSigner {
        key,
        signer,
        dispatch,
        transport,
        homeserver,
        clock,
        phone: original.phone,
        plaintext,
    }
}

/// The signing and bundle keys of `keys.json`'s app `name`.
pub(super) fn app_keys(keys: &Value, name: &str) -> AppKeys {
    let app = named(&keys["apps"], name);
    AppKeys::from_secrets(
        hex32(text(app, "signing_secret_hex")),
        hex32(text(app, "bundle_secret_hex")),
    )
}

/// The phone's request for the hand-over, `documents.json`'s.
pub(super) fn phone_request() -> SignedDoc {
    let file = load("documents.json");
    let entry = named(
        &file["documents"],
        "phone app request, asking for a hand-over",
    );
    serde_json::from_value(entry["signed"].clone()).unwrap()
}

/// The one-time key that request names.
fn phone_one_time_key() -> HandoverKey {
    let request = &load("documents.json")["handover_request"];
    HandoverKey::from_secret(hex32(text(request, "handover_key_secret_hex")))
}

/// The phone's vault of that key.
pub(super) fn phone_one_time_vault() -> Arc<MemoryHandoverVault> {
    Arc::new(MemoryHandoverVault::holding(&phone_one_time_key()))
}

/// `signer_handover`'s records with `doc` in place of version 3, and `prev`, as a backup's
/// plaintext in JSON bytes: its own `kind` and no `identity_secret` (Dispatch wire 3.13).
fn records_with(plaintext: &[u8], doc: &SignedDoc, prev: [u8; 32]) -> Vec<u8> {
    let handover: Value = serde_json::from_slice(plaintext).unwrap();
    let v3: SignedDoc = serde_json::from_value(handover["identity_doc"].clone()).unwrap();
    let secret = format!(
        ",\"identity_secret\":\"{}\"",
        text(&handover, "identity_secret")
    );
    let mut records = std::str::from_utf8(plaintext)
        .unwrap()
        .replace(
            "\"kind\":\"pubky-dispatch.signer_handover\"",
            "\"kind\":\"pubky-dispatch.signer_backup\"",
        )
        .replace(&secret, "")
        .replace(&v3.body, &doc.body)
        .replace(&v3.sig, &doc.sig);
    assert_eq!(records.pop(), Some('}'));
    records.push_str(&format!(
        ",\"prev\":\"{}\"}}",
        pubky_dispatch_core::enc::b64(&prev)
    ));
    records.into_bytes()
}

/// `envelopes.json` `signer_handover` (Dispatch wire 3.12): the hand-over alice's signer stores
/// for her phone, asked with `documents.json`'s request, holds exactly the vector's records, and
/// opens only with the one-time key; its `PUT /handover` body has `http.json`'s members.
#[tokio::test]
async fn test_vectors_old_signer_hands_over_the_vectors_records() {
    let mut old = old_signer().await;
    old.signer
        .hand_over_to(&phone_request(), UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    let (target, body) = old.dispatch.stored_handover_body().unwrap();
    assert_eq!(target, old.phone);
    let http = load("http.json");
    let request = named(
        &http["requests"],
        "signer: store the hand-over to the phone at the dispatch",
    );
    let vector: Value = serde_json::from_slice(&unb64(text(request, "body_b64")).unwrap()).unwrap();
    let members = |v: &Value| -> Vec<String> { v.as_object().unwrap().keys().cloned().collect() };
    assert_eq!(members(&body), members(&vector));
    assert_eq!(body["app_id"], vector["app_id"]);
    let handover: SignerHandover = serde_json::from_value(body["handover"].clone()).unwrap();
    let keys = load("keys.json");
    let one_time = phone_one_time_key();
    let records = handover
        .open(&old.key.public(), &old.phone, &one_time)
        .unwrap();
    assert!(
        *records.to_json().unwrap() == *old.plaintext,
        "the records the vector hands over"
    );
    let wallet = named(&keys["apps"], "wallet");
    assert!(
        handover
            .open(
                &old.key.public(),
                &app_id_decode(text(wallet, "app_id")).unwrap(),
                &one_time,
            )
            .is_err()
    );
    let bundle_secret = hex32(text(named(&keys["apps"], "phone"), "bundle_secret_hex"));
    assert!(
        handover
            .open(
                &old.key.public(),
                &old.phone,
                &HandoverKey::from_secret(bundle_secret),
            )
            .is_err()
    );
}

/// `documents.json`'s hand-over abort (Dispatch wire 3.12): the abort alice's signer delivers is
/// the vector's version 5, byte for byte, built on version 3; once it has won, the backup
/// holds it, and alice's signer signs again: its next change is `documents.json`'s version 6
/// with a 30-day record age limit, byte for byte.
#[tokio::test]
async fn test_vectors_old_signer_abort_is_the_vectors_version_5() {
    let mut old = old_signer().await;
    old.signer
        .hand_over_to(&phone_request(), UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    let outcome = old
        .signer
        .abort_hand_over(UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    let AbortOutcome::Aborted { .. } = outcome else {
        panic!("the abort wins: {outcome:?}");
    };
    let abort = document("alice identity.json, hand-over abort (version 5)");
    let held = old.dispatch.identity_doc().unwrap();
    assert_eq!(held.signed(), &abort, "the vector's abort");
    let v3 = IdentityDoc::verify(&document("alice identity.json"), &old.key.public()).unwrap();
    let delivery = old
        .transport
        .requests()
        .into_iter()
        .rfind(|r| r.method == "PUT" && r.path_and_query.ends_with("/identity"))
        .unwrap();
    let body: Value = serde_json::from_slice(&delivery.body).unwrap();
    assert_eq!(
        unb64_array::<32>(body["prev"].as_str().unwrap()).unwrap(),
        v3.hash(),
        "built on version 3"
    );
    assert_eq!(old.signer.identity_doc().unwrap().unwrap().signed(), &abort);
    let backup: SignerBackup =
        serde_json::from_slice(&old.homeserver.0.lock().unwrap()[SIGNER_BACKUP_PATH]).unwrap();
    assert_eq!(
        *backup.open(&old.key).unwrap().to_backup_json().unwrap(),
        *records_with(&old.plaintext, &abort, v3.hash()),
        "the vector's records, with the abort built on version 3"
    );
    let six = old
        .signer
        .set_record_max_age(Some(2_592_000))
        .await
        .unwrap();
    assert_eq!(
        six.signed(),
        &document("alice identity.json, record age limit (version 6)")
    );
}

#[tokio::test]
async fn test_replaying_an_abort_keeps_its_publication_and_outcome_until_the_next_version() {
    let mut old = old_signer().await;
    old.signer
        .hand_over_to(&phone_request(), UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    old.signer
        .abort_hand_over(UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    let abort = old.signer.state.newest.clone().unwrap();
    assert!(abort.published);
    old.signer
        .delivered(
            old.signer.service().unwrap(),
            abort.doc,
            abort.prev,
            abort.delivered_at,
        )
        .await
        .unwrap();
    assert!(old.signer.state.newest.as_ref().unwrap().published);
    assert!(old.signer.state.handover.outcome);
    assert!(!old.signer.state.handover.publish_after_backup);
    old.signer
        .set_record_max_age(Some(2_592_000))
        .await
        .unwrap();
    assert!(!old.signer.state.handover.outcome);
}

#[test]
fn test_verified_cutoff_requires_the_original_document_and_its_generation() {
    let doc =
        IdentityDoc::verify_named(&document("alice identity.json, wallet renewal in progress"))
            .unwrap();
    let mut read = super::DispatchRead {
        answer: super::AppsAnswer {
            apps: Vec::new(),
            recovery: None,
            proof_generations: Vec::new(),
            identity: Some(doc.signed().clone()),
            server_time: VECTOR_START_MS,
        },
        device_ms: VECTOR_START_MS + 60_000,
        head_generation: Some(doc.generation()),
    };
    assert_eq!(read.cutoff_for(&doc), Some(VECTOR_START_MS));
    read.head_generation = Some(doc.generation() + 1);
    assert_eq!(read.cutoff_for(&doc), None);
    read.head_generation = Some(doc.generation());
    read.answer.identity = Some(document("alice identity.json, wallet renewal closed"));
    assert_eq!(read.cutoff_for(&doc), None);
}

/// `documents.json`'s wallet renewal (Dispatch spec 3.2; Dispatch wire 3.8 Reductions): alice's
/// signer renews the wallet without `tasks_people_admin`, a scope with keys, and expiring earlier,
/// at 00:02. The Dispatch takes the renewing version at 00:03. The renewed certificate, the
/// renewing version 4 at data epoch 3, and the closing version 5 with `until` 00:08 are the
/// vectors' byte for byte, and the full bundle stored for the wallet holds the keys of
/// `reduction_key_bundle`.
#[tokio::test]
async fn test_vectors_old_signer_renews_the_wallet_as_the_vectors_do() {
    let mut old = old_signer().await;
    let keys = load("keys.json");
    let wallet = app_keys(&keys, "wallet");
    let wallet_id = wallet.app_id_bytes();
    let renewed =
        AppCert::verify(&document("wallet certificate, renewed"), &old.key.public()).unwrap();
    const MINUTE_MS: u64 = 60_000;
    old.clock.set_ms(VECTOR_START_MS + 2 * MINUTE_MS);
    old.dispatch.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let change = CertChange {
        scopes: Some(renewed.scopes().to_vec()),
        expires_at: Some(renewed.expires_at()),
    };
    old.signer.renew(wallet_id, change).await.unwrap_err();
    old.clock.set_ms(VECTOR_START_MS + 3 * MINUTE_MS);
    old.signer.resume().await.unwrap();

    assert!(
        old.signer
            .certificates()
            .unwrap()
            .iter()
            .any(|c| c.signed() == renewed.signed()),
        "the renewed certificate"
    );
    let delivered: Vec<SignedDoc> = old
        .transport
        .requests()
        .into_iter()
        .filter(|r| r.method == "PUT" && r.path_and_query.ends_with("/identity"))
        .map(|r| {
            let body: Value = serde_json::from_slice(&r.body).unwrap();
            serde_json::from_value(body["identity"].clone()).unwrap()
        })
        .collect();
    let renewing = document("alice identity.json, wallet renewal in progress");
    let closed = document("alice identity.json, wallet renewal closed");
    assert!(delivered.contains(&renewing), "the renewing version 4");
    assert_eq!(delivered.last(), Some(&closed), "the closing version 5");
    assert_eq!(old.dispatch.identity_doc().unwrap().signed(), &closed);

    let vector = load("envelopes.json");
    let reduction = &vector["reduction_key_bundle"];
    let parts = old.dispatch.bundle_parts_of(&wallet_id);
    assert_eq!(parts.len(), 1);
    let contents = parts[0]
        .bundle
        .open(&old.key.public(), &wallet_id, &wallet.bundle_secret())
        .unwrap();
    assert_eq!(
        *contents.to_json().unwrap(),
        *text(reduction, "plaintext_json").as_bytes(),
        "the reduction's full bundle"
    );
}

/// `documents.json`'s removal after the wallet's renewal closed (Dispatch wire 3.3): after the
/// closing version 5, alice's signer removes the wallet with `distrust_from` 00:10, and signs
/// the vectors' version 6 at data epoch 4 byte for byte, the wallet's closed `renewed` entry
/// kept.
#[tokio::test]
async fn test_vectors_old_signer_removes_the_wallet_as_the_vectors_do() {
    let mut old = old_signer().await;
    let keys = load("keys.json");
    let wallet_id = app_keys(&keys, "wallet").app_id_bytes();
    let renewed =
        AppCert::verify(&document("wallet certificate, renewed"), &old.key.public()).unwrap();
    const MINUTE_MS: u64 = 60_000;
    old.clock.set_ms(VECTOR_START_MS + 2 * MINUTE_MS);
    old.dispatch.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let change = CertChange {
        scopes: Some(renewed.scopes().to_vec()),
        expires_at: Some(renewed.expires_at()),
    };
    old.signer.renew(wallet_id, change).await.unwrap_err();
    old.clock.set_ms(VECTOR_START_MS + 3 * MINUTE_MS);
    old.signer.resume().await.unwrap();
    let closed = document("alice identity.json, wallet renewal closed");
    assert_eq!(old.dispatch.identity_doc().unwrap().signed(), &closed);

    let distrust_from = VECTOR_START_MS + 10 * MINUTE_MS;
    old.clock.set_ms(distrust_from);
    let removal = old
        .signer
        .revoke(
            wallet_id,
            Some(distrust_from),
            UserConfirmed::shown_and_confirmed(),
        )
        .await
        .unwrap();
    assert!(
        removal
            .body()
            .renewed
            .iter()
            .any(|r| r.app_id == wallet_id && r.until.is_some()),
        "the wallet's closed entry"
    );
    assert_eq!(
        removal.signed(),
        &document("alice identity.json, wallet removed after renewal closed")
    );
}

/// `http.json`'s account erasure naming the `identity.json` it follows, and its answer (Dispatch
/// wire 7.4.16): at the vector's time, the erasure alice's signer sends is the vector's
/// request, its body naming her account's creation time, from her enrollment answer, and the
/// hash of her version 3, its mark, its headers and signature byte for byte; the vector's
/// answer, signed with the service key and carrying no head, confirms it, and the signer then
/// signs nothing more.
#[tokio::test]
async fn test_vectors_old_signer_erases_the_account_as_the_vectors_do() {
    let http = load("http.json");
    let request = http["requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| {
            text(r, "name")
                == "signer: account erasure, naming the account's creation time and the identity.json it follows"
        })
        .unwrap();
    let answer = http["responses"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["request"] == request["name"])
        .unwrap();
    let response = Response {
        status: u16::try_from(answer["status"].as_u64().unwrap()).unwrap(),
        headers: answer["headers"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(name, value)| Header::new(name, value.as_str().unwrap()))
            .collect(),
        body: text(answer, "body").as_bytes().to_vec(),
    };
    let mut old = old_signer_answering(Some(response)).await;
    let timestamp = text(&request["headers"], "dispatch-timestamp");
    old.clock
        .set_ms(pubky_dispatch_core::time::parse_rfc3339(timestamp).unwrap());
    old.signer
        .close_account(UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    let sent = old
        .transport
        .requests()
        .into_iter()
        .find(|r| r.method == "POST" && r.path_and_query.ends_with("/erase"))
        .unwrap();
    assert_eq!(sent.path_and_query, text(request, "path"));
    assert_eq!(sent.body, unb64(text(request, "body_b64")).unwrap());
    for (name, value) in request["headers"].as_object().unwrap() {
        assert_eq!(
            sent.header(name),
            Some(value.as_str().unwrap()),
            "the {name} header"
        );
    }
    assert_eq!(old.signer.status(), super::SignerStatus::Erased);
    assert!(!old.homeserver.0.lock().unwrap().contains_key(IDENTITY_PATH));
}
