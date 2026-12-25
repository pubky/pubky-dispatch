//! Version 0 names only a key the service holds nothing for (Dispatch spec 10.3, Dispatch wire
//! 6.2, 6.3), and a write over a record taken from a recovery upload names it exactly
//! (Dispatch spec 12.6 step 3), on the service and on the scripted Dispatch alike.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use pubky_dispatch_client::app::{App, AppConfig, RecordApplication, RecordContent, RecordTarget};
use pubky_dispatch_client::client::{CheckedResponse, Credentials, DispatchClient};
use pubky_dispatch_client::error::ClientError;
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::testing::TestIdentity;
use pubky_dispatch_client::transport::TimeoutClass;
use pubky_dispatch_core::enc::{b64, pubky_id};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ident::{NamingKey, Policy, collection_id, record_key_from_blinded};
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::ops::{
    Condition, IdInputs, OpKind, OpsRequest, RecordPut, RecordVersion, SignedOp, sign_batch,
};
use pubky_dispatch_core::sealed::SealedValue;
use pubky_dispatch_core::shared::ApplicationRef;
use pubky_dispatch_harness::parties::{
    Asking, NOTES, NOTES_LISTS, NOTES_READER, notes_collection, notes_protocol_with_records,
};
use pubky_dispatch_harness::{Backend, World};
use pubky_dispatch_signer::{Signer, UserConfirmed};
use serde_json::{Value, json};

const ORIGIN: &str = "https://dispatch.example";
const RECOVERY: &str = "https://recovery.example";
const COLLECTION: &str = "example.items";

/// An app of alice's, with its keys, and a client that signs requests as it.
struct Writer {
    who: TestIdentity,
    keys: AppKeys,
    client: DispatchClient,
    epoch: u64,
    generation: u64,
    app: App,
}

/// alice enrolled at [`ORIGIN`], with her signer.
async fn enrolled(world: &World) -> (TestIdentity, Signer) {
    let who = world.identity("alice").unwrap();
    world.add_dispatch(ORIGIN, &[&who]).await.unwrap();
    let mut signer = Box::pin(Signer::create(
        world
            .signer_env(&who, Arc::new(MemoryStore::new()))
            .unwrap(),
        world.keyring(&who).unwrap(),
        ORIGIN,
    ))
    .await
    .unwrap();
    Box::pin(signer.resume()).await.unwrap();
    (who, signer)
}

/// The app `name` of alice, approved by `signer`, at `origin`.
async fn joined(
    world: &World,
    who: &TestIdentity,
    signer: &mut Signer,
    name: &str,
    origin: &str,
) -> Writer {
    joined_with_scopes(world, who, signer, name, origin, &[NOTES]).await
}

async fn joined_with_scopes(
    world: &World,
    who: &TestIdentity,
    signer: &mut Signer,
    name: &str,
    origin: &str,
    scopes: &[&str],
) -> Writer {
    let asking = Asking::for_scopes(world.app_keys(who, name).unwrap(), scopes).unwrap();
    let checked = signer
        .review(asking.request.signed(), &asking.auth)
        .unwrap();
    let approved = Box::pin(signer.approve(checked)).await.unwrap();
    signer.claim_delivered(&approved.request).await.unwrap();
    let mut app = Box::pin(App::join(
        world.app_env(Arc::new(MemoryStore::new())),
        notes_protocol_with_records(),
        AppConfig::default(),
        asking.join_request(who.public(), &approved).unwrap(),
    ))
    .await
    .unwrap();
    Box::pin(app.receive(None)).await.unwrap();
    let client = client_at(world, who, &asking.keys, &app, origin);
    Writer {
        who: world.identity("alice").unwrap(),
        keys: asking.keys,
        client,
        epoch: app.data_epoch(),
        generation: app.own_identity().generation(),
        app,
    }
}

fn client_at(
    world: &World,
    who: &TestIdentity,
    keys: &AppKeys,
    app: &App,
    origin: &str,
) -> DispatchClient {
    DispatchClient::new(
        origin,
        who.public(),
        Credentials::App {
            identity: who.public(),
            keys: keys.clone(),
            cert: app.cert().clone(),
        },
        Some(app.own_identity().inbox().service_key),
        world.transport(),
        world.clock().clone(),
    )
    .unwrap()
}

impl Writer {
    fn put(&self, natural: &[u8], expected: RecordVersion, value: &[u8]) -> RecordPut {
        self.put_at(natural, expected, value, Policy::new(NOTES, &[NOTES]))
    }

    fn put_at(
        &self,
        natural: &[u8],
        expected: RecordVersion,
        value: &[u8],
        policy: Policy,
    ) -> RecordPut {
        let identity = self.who.key();
        let naming = NamingKey::from_root(&identity.dispatch_root());
        let collection = collection_id(&identity.public(), &naming, COLLECTION);
        let blinded_key = naming.record_blind(&collection, natural);
        let key = record_key_from_blinded(&collection, &blinded_key, &policy.hash().unwrap());
        RecordPut {
            key,
            collection,
            policy,
            expected_version: expected,
            value_sealed: SealedValue::seal(
                &identity.scope_key(self.epoch, NOTES),
                &self.who.public(),
                self.epoch,
                NOTES,
                &key,
                value,
            )
            .unwrap(),
            id_inputs: IdInputs { blinded_key },
        }
    }

    async fn post(
        &self,
        id: u8,
        conditions: Vec<Condition>,
        put: RecordPut,
    ) -> Result<CheckedResponse, ClientError> {
        let ops = sign_batch(
            &self.keys,
            &self.who.public(),
            Some(self.keys.app_id_bytes()),
            self.generation,
            [id; 16],
            vec![(conditions, OpKind::RecordPut(put))],
        )
        .unwrap();
        let path = format!("/v1/{}/ops", pubky_id(&self.who.public()));
        let request = self
            .client
            .sign_request(
                "POST",
                &path,
                OpsRequest::new(&ops, None).to_json(),
                None,
                TimeoutClass::Bulk,
            )
            .unwrap();
        self.client.send(request).await
    }

    async fn get(&self, key: &[u8; 32]) -> Value {
        let path = format!("/v1/{}/records/{}", pubky_id(&self.who.public()), b64(key));
        let answer = self
            .client
            .send(
                self.client
                    .sign_request("GET", &path, Vec::new(), None, TimeoutClass::Bulk)
                    .unwrap(),
            )
            .await
            .unwrap();
        serde_json::from_slice(&answer.body).unwrap()
    }

    /// Write `value` at `natural` on `expected`, which must apply; the record's view after.
    async fn write(&self, id: u8, natural: &[u8], expected: RecordVersion, value: &[u8]) -> Value {
        let put = self.put(natural, expected, value);
        let key = put.key;
        self.post(id, Vec::new(), put).await.unwrap();
        self.get(&key).await
    }
}

fn version(view: &Value) -> RecordVersion {
    RecordVersion::new(
        view["generation"].as_u64().unwrap(),
        view["version"].as_u64().unwrap(),
    )
}

fn revision(view: &Value) -> ApplicationRef {
    ApplicationRef::parse(&serde_json::to_vec(&view["revision"]).unwrap()).unwrap()
}

fn conflict(result: Result<CheckedResponse, ClientError>) -> Value {
    match result {
        Err(ClientError::Dispatch {
            status: 409,
            current,
            ..
        }) => current,
        other => panic!("expected 409 conflict, got {other:?}"),
    }
}

/// A create at a key whose delete the service keeps is refused with that delete as current;
/// a write naming the delete applies. A write or a `record_current` naming a key the
/// service never held shows version 0, with no view. Without the rule the create applies
/// over the delete.
async fn create_against_a_retained_delete(world: &World) {
    let (who, mut signer) = enrolled(world).await;
    let w = joined(world, &who, &mut signer, "wallet", ORIGIN).await;
    let created = w.write(1, b"kept", RecordVersion::NONE, b"{}").await;
    let deleted = w.write(2, b"kept", version(&created), b"").await;
    assert_eq!(deleted["deleted"], true);
    let create = w.put(b"kept", RecordVersion::NONE, b"{\"n\":1}");
    let key = create.key;
    let current = conflict(w.post(3, Vec::new(), create).await);
    assert_eq!(current["record"]["version"], deleted["version"]);
    assert_eq!(current["record_view"], deleted);
    let named = w.write(4, b"kept", version(&deleted), b"{\"n\":1}").await;
    assert_eq!(named["deleted"], false);
    assert!(version(&named) > version(&deleted));
    // Nothing held: version 0 is current, to name the absence.
    let never = w.put(b"never", RecordVersion::new(w.generation, 3), b"{}");
    let never_key = never.key;
    assert_eq!(
        conflict(w.post(5, Vec::new(), never).await),
        json!({
            "record": {"key": b64(&never_key), "generation": 0, "version": 0},
            "record_view": null,
        })
    );
    assert_ne!(never_key, key);
    // A `record_current` there fails with version 0 current too.
    let named = Condition::RecordCurrent {
        key: never_key,
        revision: revision(&deleted),
        deleted: true,
    };
    let guarded = w.put(b"other", RecordVersion::NONE, b"{}");
    assert_eq!(
        conflict(w.post(6, vec![named], guarded).await),
        json!({"record_version": {"key": b64(&never_key), "generation": 0, "version": 0}})
    );
}

/// A delete at v, a put-back naming v, and a third writer's create at `{0, 0}`: the create
/// is refused and the put-back applies; without the rule the create applies first and the
/// put-back fails. Two creates racing at a fresh key: one wins, the other sees its write.
async fn creates_race_at_zero(world: &World) {
    let (who, mut signer) = enrolled(world).await;
    let w = joined(world, &who, &mut signer, "wallet", ORIGIN).await;
    let created = w.write(1, b"race", RecordVersion::NONE, b"{}").await;
    let deleted = w.write(2, b"race", version(&created), b"").await;
    let put_back = w.put(b"race", version(&deleted), b"{\"back\":true}");
    let third = w.put(b"race", RecordVersion::NONE, b"{\"third\":true}");
    let key = put_back.key;
    conflict(w.post(3, Vec::new(), third).await);
    w.post(4, Vec::new(), put_back).await.unwrap();
    let held = w.get(&key).await;
    assert!(version(&held) > version(&deleted));
    assert_eq!(held["deleted"], false);

    let left = w.put(b"fresh", RecordVersion::NONE, b"{\"left\":true}");
    let right = w.put(b"fresh", RecordVersion::NONE, b"{\"right\":true}");
    let fresh = left.key;
    let (a, b) = tokio::join!(w.post(5, Vec::new(), left), w.post(6, Vec::new(), right));
    let lost = match (a, b) {
        (Ok(_), lost) | (lost, Ok(_)) => conflict(lost),
        other => panic!("one create must win: {other:?}"),
    };
    let won = w.get(&fresh).await;
    assert_eq!(lost["record"]["version"], won["version"]);
    assert_eq!(lost["record_view"], won);
}

/// A put-back prepared for one delete, D1, misses a later one, D2: naming D1 it is refused
/// with D2 as current, and so is one built on `{0, 0}`, which without the rule would apply
/// over D2.
async fn put_back_for_one_delete_misses_another(world: &World) {
    let (who, mut signer) = enrolled(world).await;
    let w = joined(world, &who, &mut signer, "wallet", ORIGIN).await;
    let created = w.write(1, b"twice", RecordVersion::NONE, b"{}").await;
    let first = w.write(2, b"twice", version(&created), b"").await;
    let put_back = w.put(b"twice", version(&first), b"{\"back\":1}");
    let key = put_back.key;
    let again = w.write(3, b"twice", version(&first), b"{\"n\":2}").await;
    let second = w.write(4, b"twice", version(&again), b"").await;
    let current = conflict(w.post(5, Vec::new(), put_back).await);
    assert_eq!(current["record"]["version"], second["version"]);
    assert_eq!(current["record_view"], second);
    let zero = w.put(b"twice", RecordVersion::NONE, b"{\"back\":1}");
    assert_eq!(conflict(w.post(6, Vec::new(), zero).await), current);
    assert_eq!(w.get(&key).await, second);
}

/// The phone reads its unproved upload B before the wallet supplies A's receipt.
/// A becomes current at the same version. The phone's write naming B must conflict,
/// then its retry names A's exact application and succeeds.
async fn two_uploads_at_one_version(world: &World) {
    let (who, mut signer) = enrolled(world).await;
    let mut wallet = joined(world, &who, &mut signer, "wallet", ORIGIN).await;
    let mut phone = joined(world, &who, &mut signer, "phone", ORIGIN).await;
    let target = RecordTarget::new(notes_collection(), b"shared");
    let key = wallet.app.record_key(&target).unwrap();
    wallet
        .app
        .put_record(&target, br#"{"n":1}"#, Vec::new())
        .await
        .unwrap();
    let a = wallet
        .app
        .put_record(&target, br#"{"n":2}"#, Vec::new())
        .await
        .unwrap();
    let held = wallet.app.shared_record(&key).await.unwrap().unwrap();
    assert!(!held.different_write_at_held_version);
    let a_view = wallet.get(&key).await;
    let a_op = SignedOp::peek(&serde_json::from_value(a_view["op"].clone()).unwrap()).unwrap();
    // B: the phone's operation on the same base as A, so one version with it at N.
    let mut b_body = a_op.body().clone();
    b_body.batch.id = [70; 16];
    b_body.app_id = Some(phone.keys.app_id_bytes());
    let OpKind::RecordPut(b_put) = &mut b_body.kind else {
        panic!("a record write")
    };
    b_put.expected_version = RecordVersion::new(a.version.generation, a.version.version - 1);
    let b_op = SignedOp::sign(&phone.keys, b_body).unwrap();
    let lost = wallet.app.own_identity().signed().clone();

    world.lose_dispatch(ORIGIN);
    world.add_dispatch(RECOVERY, &[&who]).await.unwrap();
    Box::pin(signer.declare_provider_loss(RECOVERY, UserConfirmed::shown_and_confirmed()))
        .await
        .unwrap();
    Box::pin(signer.end_staged_admission()).await.unwrap();
    Box::pin(phone.app.refresh_identity()).await.unwrap();
    Box::pin(phone.app.follow_provider()).await.unwrap();
    phone.client = client_at(world, &who, &phone.keys, &phone.app, RECOVERY);
    let path = format!("/v1/{}/recovery/upload", pubky_id(&who.public()));
    let upload = json!({
        "lost_identity": lost,
        "records": [{"op": b_op.signed(), "cert": phone.app.cert().signed()}],
    });
    let request = phone
        .client
        .sign_request(
            "POST",
            &path,
            serde_json::to_vec(&upload).unwrap(),
            None,
            TimeoutClass::Bulk,
        )
        .unwrap();
    phone.client.send(request).await.unwrap();
    let before = phone.get(&key).await;
    assert_eq!(version(&before), a.version);
    assert_eq!(revision(&before).item_hash, b_op.item_hash().unwrap());
    let displayed = phone
        .app
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(displayed.application, revision(&before));
    assert_eq!(displayed.installed_version, a.version);
    assert!(!displayed.record.different_write_at_held_version);

    Box::pin(wallet.app.refresh_identity()).await.unwrap();
    Box::pin(wallet.app.follow_provider()).await.unwrap();
    wallet.client = client_at(world, &who, &wallet.keys, &wallet.app, RECOVERY);
    let at_n = wallet.get(&key).await;
    assert_eq!(version(&at_n), version(&before));
    assert_eq!(revision(&at_n).item_hash, a_op.item_hash().unwrap());
    assert_eq!(at_n["divergent"], true);

    let first = phone
        .app
        .put_record(&target, br#"{"n":3}"#, Vec::new())
        .await;
    assert_eq!(
        first.as_ref().err().and_then(|e| e.code()),
        Some(ErrorCode::Conflict),
        "naming B over A: {first:?}"
    );
    let held = phone.app.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(held.version, a.version);
    assert!(held.different_write_at_held_version);
    assert_eq!(phone.get(&key).await, at_n);
    phone
        .app
        .put_record(&target, br#"{"n":3}"#, Vec::new())
        .await
        .unwrap();
    let held = phone.app.shared_record(&key).await.unwrap().unwrap();
    assert!(!held.different_write_at_held_version);
    let written = phone.get(&key).await;
    assert_eq!(written["divergent"], false);
    let op = SignedOp::peek(&serde_json::from_value(written["op"].clone()).unwrap()).unwrap();
    assert!(op.body().conditions.contains(&Condition::RecordCurrent {
        key,
        revision: revision(&at_n),
        deleted: false,
    }));
    let OpKind::RecordPut(put) = &op.body().kind else {
        panic!("a record write")
    };
    assert_eq!(put.expected_version, a.version);
}

async fn recovered_record(world: &World) -> (Writer, RecordTarget, RecordApplication) {
    let (who, mut signer) = enrolled(world).await;
    let mut writer = joined(world, &who, &mut signer, "writer", ORIGIN).await;
    let target = RecordTarget::new(notes_collection(), b"shared");
    let created = writer.app.put_record(&target, b"0", vec![]).await.unwrap();
    let bound = RecordVersion::new(created.version.generation, created.version.version + 1);
    let other = RecordTarget::new(notes_collection(), b"other");
    writer.app.put_record(&other, b"0", vec![]).await.unwrap();
    let original = writer.app.put_record(&target, b"1", vec![]).await.unwrap();
    assert!(original.authenticated && original.version > bound);

    let third = "https://third.example";
    for (previous, next) in [(ORIGIN, RECOVERY), (RECOVERY, third)] {
        world.lose_dispatch(previous);
        world.add_dispatch(next, &[&who]).await.unwrap();
        world.advance_ms(1_000);
        Box::pin(signer.declare_provider_loss(next, UserConfirmed::shown_and_confirmed()))
            .await
            .unwrap();
        Box::pin(signer.end_staged_admission()).await.unwrap();
        Box::pin(writer.app.refresh_identity()).await.unwrap();
        Box::pin(writer.app.follow_provider()).await.unwrap();
        Box::pin(writer.app.receive_and_look_up(None))
            .await
            .unwrap();
        if next == RECOVERY {
            let first = writer
                .app
                .read_record_application(&target)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(first.installed_version, original.version);
            assert_eq!(first.application.generation, 2);
        }
    }
    writer.client = client_at(world, &who, &writer.keys, &writer.app, third);
    writer.generation = writer.app.own_identity().generation();
    writer.epoch = writer.app.data_epoch();
    let current = writer
        .app
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.installed_version, bound);
    assert_eq!(current.application.generation, 3);
    assert_eq!(current.record.version, original.version);
    assert!(current.record.authenticated);
    (writer, target, current)
}

async fn put_after_two_losses(world: &World) {
    let (mut writer, target, current) = Box::pin(recovered_record(world)).await;
    let guard = Condition::RecordVersion {
        key: current.record.key,
        version: current.installed_version,
    };
    let written = writer
        .app
        .put_record(&target, b"42", vec![guard])
        .await
        .unwrap();
    assert_eq!(written.content.value(), Some(b"42".as_slice()));
    assert_eq!(written.version.generation, 3);
    let view = writer.get(&written.key).await;
    let op = SignedOp::peek(&serde_json::from_value(view["op"].clone()).unwrap()).unwrap();
    let OpKind::RecordPut(put) = &op.body().kind else {
        panic!("expected a record write");
    };
    assert_eq!(put.expected_version, current.installed_version);
    assert!(op.body().conditions.contains(&Condition::RecordCurrent {
        key: written.key,
        revision: current.application,
        deleted: false,
    }));
}

async fn delete_after_two_losses(world: &World) {
    let (mut writer, target, _) = Box::pin(recovered_record(world)).await;
    let deleted = writer.app.delete_record(&target, vec![]).await.unwrap();
    assert_eq!(deleted.content, RecordContent::Deleted);
    assert_eq!(deleted.version.generation, 3);
}

// Both backends check the service rule with raw requests. The service must reject
// the wrong version even when the request names the current application.
async fn wrong_version_after_two_losses(world: &World) {
    let (writer, target, current) = Box::pin(recovered_record(world)).await;
    let key = current.record.key;
    let before = writer.get(&key).await;
    let named = Condition::RecordCurrent {
        key,
        revision: current.application,
        deleted: false,
    };
    let wrong = RecordVersion::new(
        current.record.version.generation,
        current.record.version.version + 1,
    );
    for (id, version) in [(1, current.record.version), (2, wrong)] {
        let put = writer.put(&target.natural_key, version, b"42");
        let refused = conflict(writer.post(id, vec![named], put).await);
        assert_eq!(refused["record_view"], before);
    }

    let put = writer.put(&target.natural_key, current.installed_version, b"42");
    let guard = Condition::RecordVersion {
        key,
        version: wrong,
    };
    let refused = conflict(writer.post(3, vec![named, guard], put).await);
    assert_eq!(
        refused["record_version"]["version"],
        current.installed_version.version
    );
    assert_eq!(writer.get(&key).await, before);
}

async fn record_create_scope(world: &World) {
    let (who, mut signer) = enrolled(world).await;
    let creator = Box::pin(joined_with_scopes(
        world,
        &who,
        &mut signer,
        "creator",
        ORIGIN,
        &[NOTES, NOTES_LISTS],
    ))
    .await;
    let mut editor = Box::pin(joined_with_scopes(
        world,
        &who,
        &mut signer,
        "editor",
        ORIGIN,
        &[NOTES, NOTES_READER],
    ))
    .await;
    let policy = Policy::new(NOTES, &[NOTES_READER])
        .with_create_scope(NOTES_LISTS)
        .permanent(None);
    let put = |writer: &Writer, expected, value: &[u8]| {
        writer.put_at(b"roles", expected, value, policy.clone())
    };
    let create = put(&creator, RecordVersion::NONE, b"{}");
    let key = create.key;
    let denied = editor
        .post(1, vec![], put(&editor, RecordVersion::NONE, b"{}"))
        .await;
    assert!(matches!(
        denied,
        Err(ClientError::Dispatch { status: 403, .. })
    ));
    creator.post(2, vec![], create).await.unwrap();
    let original = creator.get(&key).await;
    let base = version(&original);
    let denied = creator.post(3, vec![], put(&creator, base, b"{}")).await;
    assert!(matches!(
        denied,
        Err(ClientError::Dispatch { status: 403, .. })
    ));
    assert_eq!(editor.get(&key).await, original);
    editor
        .post(4, vec![], put(&editor, base, br#"{"done":true}"#))
        .await
        .unwrap();
    let updated = creator.get(&key).await;
    assert!(version(&updated) > base);
    assert_eq!(updated["key"], original["key"]);
    let deleted = editor
        .post(5, vec![], put(&editor, version(&updated), b""))
        .await;
    assert!(matches!(
        deleted,
        Err(ClientError::Dispatch { status: 400, .. })
    ));
    assert_eq!(creator.get(&key).await, updated);

    let closer = Box::pin(joined_with_scopes(
        world,
        &who,
        &mut signer,
        "closer",
        ORIGIN,
        &[NOTES, NOTES_LISTS, NOTES_READER],
    ))
    .await;
    let scoped = Policy::new(NOTES, &[NOTES_READER])
        .with_create_scope(NOTES_LISTS)
        .with_delete_scope(NOTES_LISTS);
    let at =
        |writer: &Writer, base, value: &[u8]| writer.put_at(b"scoped", base, value, scoped.clone());
    let zero_delete = at(&creator, RecordVersion::NONE, b"");
    assert!(matches!(
        creator.post(6, vec![], zero_delete).await,
        Err(ClientError::Dispatch { status: 400, .. })
    ));
    let create = at(&creator, RecordVersion::NONE, b"{}");
    let scoped_key = create.key;
    creator.post(7, vec![], create).await.unwrap();
    let ver = version(&closer.get(&scoped_key).await);
    for (id, writer) in [(8, &creator), (11, &editor)] {
        assert!(matches!(
            writer.post(id, vec![], at(writer, ver, b"")).await,
            Err(ClientError::Dispatch { status: 403, .. })
        ));
    }
    closer.post(9, vec![], at(&closer, ver, b"")).await.unwrap();
    assert_eq!(closer.get(&scoped_key).await["deleted"], true);
    // Permanence precedes the editor scope even for the creator.
    assert!(matches!(
        creator
            .post(10, vec![], put(&creator, version(&updated), b""))
            .await,
        Err(ClientError::Dispatch { status: 400, .. })
    ));

    // Carry only the current signed successor and its writer certificate to each service.
    let mut kept = updated;
    for (old_origin, next_origin) in [(ORIGIN, RECOVERY), (RECOVERY, "https://second.example")] {
        world.lose_dispatch(old_origin);
        world.add_dispatch(next_origin, &[&who]).await.unwrap();
        Box::pin(signer.declare_provider_loss(next_origin, UserConfirmed::shown_and_confirmed()))
            .await
            .unwrap();
        Box::pin(signer.end_staged_admission()).await.unwrap();
        Box::pin(editor.app.refresh_identity()).await.unwrap();
        Box::pin(editor.app.follow_provider()).await.unwrap();
        editor.client = client_at(world, &who, &editor.keys, &editor.app, next_origin);
        let upload = json!({"records": [{"op": kept["op"], "cert": kept["cert"]}]});
        let request = editor
            .client
            .sign_request(
                "POST",
                &format!("/v1/{}/recovery/upload", pubky_id(&who.public())),
                serde_json::to_vec(&upload).unwrap(),
                None,
                TimeoutClass::Bulk,
            )
            .unwrap();
        let answer = editor.client.send(request).await.unwrap();
        let body: Value = serde_json::from_slice(&answer.body).unwrap();
        assert_eq!(body["result"]["records"], json!([b64(&key)]));
        assert_eq!(body["result"]["unverified"], 0);
        let recovered = editor.get(&key).await;
        assert_eq!(recovered["op"], kept["op"]);
        assert_eq!(recovered["cert"], kept["cert"]);
        kept = recovered;
    }
}

/// An app that holds a policy's write scope without its read scope writes nothing at it: no
/// create, update or delete (Dispatch spec 10.3).
async fn record_write_needs_the_read_scope(world: &World) {
    let (who, mut signer) = enrolled(world).await;
    let blind = Box::pin(joined_with_scopes(
        world,
        &who,
        &mut signer,
        "blind",
        ORIGIN,
        &[NOTES_READER],
    ))
    .await;
    let editor = Box::pin(joined_with_scopes(
        world,
        &who,
        &mut signer,
        "editor",
        ORIGIN,
        &[NOTES, NOTES_READER],
    ))
    .await;
    let mut base = RecordVersion::NONE;
    for (id, value) in [(1, &b"{}"[..]), (3, br#"{"done":true}"#), (5, b"")] {
        let put = |writer: &Writer| {
            writer.put_at(b"item", base, value, Policy::new(NOTES, &[NOTES_READER]))
        };
        assert!(matches!(
            blind.post(id, vec![], put(&blind)).await,
            Err(ClientError::Dispatch {
                status: 403,
                code: ErrorCode::PermissionMissing,
                ..
            })
        ));
        let put = put(&editor);
        let key = put.key;
        editor.post(id + 1, vec![], put).await.unwrap();
        let written = editor.get(&key).await;
        assert_eq!(written["deleted"], value.is_empty());
        base = version(&written);
    }
}

macro_rules! backend_test {
    ($name:ident, $backend:expr, $flow:ident) => {
        #[tokio::test]
        async fn $name() {
            let Some(world) = World::start($backend).unwrap() else {
                return;
            };
            Box::pin($flow(&world)).await;
            world.close().await.unwrap();
        }
    };
}

backend_test!(
    test_strict_zero_create_against_a_retained_delete_service,
    Backend::Service,
    create_against_a_retained_delete
);
backend_test!(
    test_strict_zero_create_against_a_retained_delete_scripted,
    Backend::Scripted,
    create_against_a_retained_delete
);
backend_test!(
    test_strict_zero_creates_race_at_zero_service,
    Backend::Service,
    creates_race_at_zero
);
backend_test!(
    test_strict_zero_creates_race_at_zero_scripted,
    Backend::Scripted,
    creates_race_at_zero
);
backend_test!(
    test_strict_zero_put_back_for_one_delete_misses_another_service,
    Backend::Service,
    put_back_for_one_delete_misses_another
);
backend_test!(
    test_strict_zero_put_back_for_one_delete_misses_another_scripted,
    Backend::Scripted,
    put_back_for_one_delete_misses_another
);
backend_test!(
    test_strict_zero_two_uploads_at_one_version_service,
    Backend::Service,
    two_uploads_at_one_version
);
backend_test!(
    test_strict_zero_two_uploads_at_one_version_scripted,
    Backend::Scripted,
    two_uploads_at_one_version
);
backend_test!(
    test_recovery_write_base_put_after_two_losses_scripted,
    Backend::Scripted,
    put_after_two_losses
);
backend_test!(
    test_recovery_write_base_put_after_two_losses_service,
    Backend::Service,
    put_after_two_losses
);
backend_test!(
    test_recovery_write_base_delete_after_two_losses_scripted,
    Backend::Scripted,
    delete_after_two_losses
);
backend_test!(
    test_recovery_write_base_delete_after_two_losses_service,
    Backend::Service,
    delete_after_two_losses
);
backend_test!(
    test_recovery_write_base_wrong_version_after_two_losses_scripted,
    Backend::Scripted,
    wrong_version_after_two_losses
);
backend_test!(
    test_recovery_write_base_wrong_version_after_two_losses_service,
    Backend::Service,
    wrong_version_after_two_losses
);
backend_test!(
    test_record_create_scope_service,
    Backend::Service,
    record_create_scope
);
backend_test!(
    test_record_create_scope_scripted,
    Backend::Scripted,
    record_create_scope
);
backend_test!(
    test_record_write_needs_the_read_scope_service,
    Backend::Service,
    record_write_needs_the_read_scope
);
backend_test!(
    test_record_write_needs_the_read_scope_scripted,
    Backend::Scripted,
    record_write_needs_the_read_scope
);
