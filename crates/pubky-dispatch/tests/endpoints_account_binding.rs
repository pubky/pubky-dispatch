//! Public account discovery, enrollment intents and creation-bound signer calls.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use pubky_dispatch::{
    http::{DispatchRequest, DispatchResponse, Handler},
    marks::{MarkRead, MarkStore},
    store::FoundAccount,
    time::{Clock, TimeSample},
};
use pubky_dispatch_core::{
    enc::{b64, unb64_array},
    http::{self, RequestHeaders, RequestTarget, header},
    keys::IdentityKey,
    records::{
        AccountAssociation, AccountObservationBody, CarriedAccountObservation, Enrollment,
        EnrollmentBody, EnrollmentIntent, IdentityPolicy,
    },
    sig::SignedDoc,
    time::{parse_rfc3339, rfc3339, rfc3339_seconds},
};
use serde_json::{Value, json};
use sqlx::Connection;
use support::{ORIGIN, Replay};

const NOW: u64 = 1_767_225_600_000;

fn key() -> IdentityKey {
    IdentityKey::from_secret(support::hex32(
        &support::alice(&support::vectors("keys.json"))["secret_hex"],
    ))
}

async fn alice_account(replay: &Replay) -> Option<FoundAccount> {
    replay.db.store().lookup(&key().id()).await.unwrap()
}

fn path(suffix: &str) -> String {
    format!("/v1/{}/{suffix}", key().id())
}

fn signed(
    method: &str,
    path: &str,
    body: Vec<u8>,
    created: Option<u64>,
    at: u64,
) -> DispatchRequest {
    let headers = RequestHeaders {
        timestamp: rfc3339_seconds(at),
        identity: key().id(),
        created: created.map(rfc3339),
        ..RequestHeaders::default()
    };
    let signature = b64(&http::sign_request(
        &key(),
        &RequestTarget {
            method,
            path_and_query: path,
            body: &body,
            origin: ORIGIN,
        },
        &headers,
    ));
    let mut fields = vec![
        (header::IDENTITY, headers.identity.as_str()),
        (header::TIMESTAMP, headers.timestamp.as_str()),
        (header::SIGNATURE, signature.as_str()),
    ];
    if let Some(created) = headers.created.as_deref() {
        fields.push((header::CREATED, created));
    }
    support::request(method, path, &fields, body)
}

fn value(answer: &DispatchResponse) -> Value {
    serde_json::from_slice(&answer.body).unwrap()
}

fn status(answer: &DispatchResponse, expected: u16) {
    assert_eq!(
        answer.status,
        expected,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
}

fn status_code(answer: &DispatchResponse, expected: u16, code: &str) {
    status(answer, expected);
    assert_eq!(
        value(answer)["code"],
        code,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
}

async fn discover(replay: &Replay, at: u64) -> CarriedAccountObservation {
    replay.clock.set_wall_ms(at);
    let request = signed("GET", &path("account"), vec![], None, at);
    let headers = request.signed_headers();
    let request_timestamp = headers.text(header::TIMESTAMP).unwrap().to_string();
    let request_signature = unb64_array(headers.text(header::SIGNATURE).unwrap()).unwrap();
    let answer = replay.service.handle(request).await;
    status(&answer, 200);
    assert!(support::header_text(&answer, header::HEAD).is_none());
    let carried = CarriedAccountObservation {
        body: answer.body.to_vec(),
        sig: unb64_array(support::header_text(&answer, header::SERVICE_SIGNATURE).unwrap())
            .unwrap(),
        request_timestamp,
        request_signature,
    };
    let observation = carried.verify(&key().public(), ORIGIN).unwrap();
    assert_eq!(
        support::header_text(&answer, header::SERVER_TIME),
        Some(rfc3339(observation.body().observed_at).as_str())
    );
    carried
}

fn make_enrollment(intent: EnrollmentIntent, nonce: u8) -> Enrollment {
    Enrollment::sign(
        &key(),
        EnrollmentBody {
            identity: key().public(),
            origin: ORIGIN.into(),
            nonce: [nonce; 16],
            intent,
            policy: IdentityPolicy::default(),
            identity_doc: None,
            revoked_apps: None,
        },
    )
    .unwrap()
}

fn enrollment_request(enrollment: &Enrollment, at: u64) -> DispatchRequest {
    signed(
        "POST",
        "/v1/enroll",
        serde_json::to_vec(&json!({"enrollment": enrollment.signed()})).unwrap(),
        enrollment.body().intent.created(),
        at,
    )
}

async fn create(replay: &Replay, at: u64, nonce: u8) -> (Enrollment, u64) {
    let observation = discover(replay, at).await;
    assert_eq!(
        AccountObservationBody::from_json(&observation.body)
            .unwrap()
            .created,
        None
    );
    let enrollment = make_enrollment(EnrollmentIntent::Create { observation }, nonce);
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, at))
        .await;
    status(&answer, 200);
    let created = parse_rfc3339(value(&answer)["created"].as_str().unwrap()).unwrap();
    (enrollment, created)
}

async fn trusted_replay() -> Option<Replay> {
    let replay = support::replay_with_time(pubky_dispatch::limits::Limits::default(), true).await?;
    replay.clock.set_wall_ms(NOW);
    replay.time.note(
        TimeSample {
            utc_ms: NOW,
            uncertainty_ms: 0,
        },
        replay.clock.monotonic_ms(),
    );
    assert!(replay.time.read().trusted);
    Some(replay)
}

#[tokio::test]
async fn test_account_binding_observation_time_and_expiry_boundary() {
    // 1. Expiry uses authenticated elapsed time (monotonic +300s expires even if wall < 300s).
    let Some(replay) = trusted_replay().await else {
        return;
    };
    let observation = discover(&replay, NOW).await;
    let enrollment = make_enrollment(EnrollmentIntent::Create { observation }, 61);
    replay.clock.advance_ms(300_000);
    replay.clock.set_wall_ms(NOW + 299_999);
    let reading = replay.time.read();
    assert!(reading.trusted);
    assert_eq!(reading.base_ms, NOW + 299_999);
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW + 299_999))
        .await;
    status_code(&answer, 409, "conflict");
    assert_eq!(value(&answer)["current"]["binding"], "expired");
    assert!(alice_account(&replay).await.is_none());
    assert_eq!(
        replay.marks.read(&key().id()).await.unwrap(),
        MarkRead::Missing
    );
    replay.db.drop_database().await.unwrap();

    // 2. Valid observation ignores small wall-clock advance past 300s when authenticated time < 300s.
    let Some(replay) = trusted_replay().await else {
        return;
    };
    let observation = discover(&replay, NOW).await;
    let enrollment = make_enrollment(EnrollmentIntent::Create { observation }, 62);
    replay.clock.advance_ms(299_999);
    replay.clock.set_wall_ms(NOW + 300_000);
    assert_eq!(replay.time.read().base_ms, NOW + 300_000);
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW + 300_000))
        .await;
    status(&answer, 200);
    assert_eq!(value(&answer)["created"], rfc3339(NOW + 299_999));
    assert_eq!(
        alice_account(&replay).await.unwrap().created_at_ms,
        NOW + 299_999
    );
    replay.db.drop_database().await.unwrap();

    // 3. Observation uses authenticated sample time, not wall clock.
    let Some(replay) = trusted_replay().await else {
        return;
    };
    replay.clock.set_wall_ms(NOW + 299_999);
    assert_eq!(replay.time.read().base_ms, NOW + 299_999);
    let observation = discover(&replay, NOW + 299_999).await;
    let body = AccountObservationBody::from_json(&observation.body).unwrap();
    assert_eq!(body.observed_at, NOW);
    assert_eq!(body.expires_at, NOW + 300_000);
    assert_eq!(body.created, None);
    let enrollment = make_enrollment(EnrollmentIntent::Create { observation }, 63);
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW + 299_999))
        .await;
    status(&answer, 200);
    assert_eq!(value(&answer)["created"], rfc3339(NOW));
    replay.db.drop_database().await.unwrap();

    // 4. Exact millisecond boundary on fresh creation expiry: 299_999 ok, 300_000/300_001 expired.
    for (age, expected) in [(299_999, 200), (300_000, 409), (300_001, 409)] {
        let Some(replay) = support::replay().await else {
            return;
        };
        let observation = discover(&replay, NOW).await;
        let enrollment = make_enrollment(EnrollmentIntent::Create { observation }, 7);
        replay.clock.set_wall_ms(NOW + age);
        let answer = replay
            .service
            .handle(enrollment_request(&enrollment, NOW + age))
            .await;
        if expected == 409 {
            status_code(&answer, 409, "conflict");
            assert_eq!(value(&answer)["current"]["binding"], "expired");
            assert!(alice_account(&replay).await.is_none());
            assert_eq!(
                replay.marks.read(&key().id()).await.unwrap(),
                MarkRead::Missing
            );
        } else {
            status(&answer, expected);
        }
        replay.db.drop_database().await.unwrap();
    }
}

async fn erase(replay: &Replay, created: u64, identity_hash: Option<&[u8; 32]>, at: u64) {
    replay.clock.set_wall_ms(at);
    let answer = replay
        .service
        .handle(signed(
            "POST",
            &path("erase"),
            http::erase_body(Some(created), identity_hash),
            Some(created),
            at,
        ))
        .await;
    status(&answer, 200);
    assert!(alice_account(replay).await.is_none());
}

#[tokio::test]
async fn test_account_binding_discovery_and_expired_receipt_are_read_only() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (enrollment, created) = create(&replay, NOW, 1).await;
    let before = alice_account(&replay).await.unwrap();
    let mark = replay.marks.read(&key().id()).await.unwrap();
    let observed = discover(&replay, NOW + 1).await;
    assert_eq!(
        AccountObservationBody::from_json(&observed.body)
            .unwrap()
            .created,
        Some(created)
    );
    replay.clock.set_wall_ms(NOW + 300_000);
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW + 300_000))
        .await;
    status(&answer, 200);
    assert_eq!(value(&answer)["created"], rfc3339(created));
    let after = alice_account(&replay).await.unwrap();
    assert_eq!(after.stamped_time_ms, before.stamped_time_ms);
    assert_eq!(after.chain, before.chain);
    assert_eq!(replay.marks.read(&key().id()).await.unwrap(), mark);
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_fresh_enrollment_receipt_verifies_the_initial_exclusions_after_restart() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let observation = discover(&replay, NOW).await;
    let initial = make_enrollment(EnrollmentIntent::Create { observation }, 37);
    let mut body = initial.body().clone();
    let mut revoked = (0..=255).map(|n| [n; 16]).collect::<Vec<_>>();
    revoked.sort_by_key(|id| pubky_dispatch_core::enc::zbase32_encode(id));
    body.revoked_apps = Some(revoked);
    let enrollment = Enrollment::sign(&key(), body).unwrap();
    let original = replay
        .service
        .handle(enrollment_request(&enrollment, NOW))
        .await;
    status(&original, 200);
    let path = replay.key_dir().join("accounts/marks").join(key().id());
    let bytes = std::fs::read(&path).unwrap();
    assert!(bytes.len() <= 4096);
    let record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        record.get("recovery").is_none(),
        "the mark requires verified SQL for this set"
    );
    let reopened = service_with_restored_mark(&replay, &bytes);
    let MarkRead::Mark(mark) = MarkStore::open(replay.key_dir())
        .unwrap()
        .read(&key().id())
        .await
        .unwrap()
    else {
        panic!("fresh mark");
    };
    assert_ne!(
        mark.creation_anchor
            .for_creation(mark.created_at_ms)
            .unwrap(),
        [0; 32]
    );
    assert_eq!((mark.generation, mark.seq, mark.state_version), (0, 0, 0));
    let retry = || enrollment_request(&enrollment, NOW);
    let request = retry();
    let sent = support::Sent::of(&request);
    let matched = reopened.handle(request).await;
    status(&matched, 200);
    assert!(support::signed_with(
        &matched,
        &support::service_public(&replay),
        &sent
    ));
    assert_eq!(matched.body, original.body);

    // Restore the same account and receipt with an incomplete set of exclusions. The
    // original independent mark and creation still match the SQL witness column.
    sql(&replay, "CREATE TABLE saved_exclusion AS SELECT * FROM kept_app_ids ORDER BY app_id LIMIT 1;         DELETE FROM kept_app_ids WHERE app_id IN (SELECT app_id FROM saved_exclusion)").await;
    let request = retry();
    let sent = support::Sent::of(&request);
    let refused = reopened.handle(request).await;
    status_code(&refused, 503, "unavailable");
    assert!(support::signed_with(
        &refused,
        &support::service_public(&replay),
        &sent
    ));
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    sql(
        &replay,
        "INSERT INTO kept_app_ids SELECT * FROM saved_exclusion",
    )
    .await;
    sql(&replay, "CREATE TABLE saved_anchor AS SELECT id, creation_anchor FROM accounts; UPDATE accounts SET creation_anchor = NULL").await;
    status_code(&reopened.handle(retry()).await, 503, "unavailable");
    sql(&replay, "UPDATE accounts SET creation_anchor = saved_anchor.creation_anchor FROM saved_anchor WHERE accounts.id = saved_anchor.id").await;
    assert_eq!(reopened.handle(retry()).await.body, original.body);

    let unproven = pubky_dispatch::marks::AccountMark::zero(mark.key, mark.created_at_ms);
    let without_anchor =
        service_with_restored_mark(&replay, &serde_json::to_vec(&unproven).unwrap());
    status_code(&without_anchor.handle(retry()).await, 503, "unavailable");
    let complete = service_with_restored_mark(&replay, &bytes);
    assert_eq!(complete.handle(retry()).await.body, original.body);
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_first_counted_change_checks_the_actual_opening_contents() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let observation = discover(&replay, NOW).await;
    let mut body = make_enrollment(EnrollmentIntent::Create { observation }, 91)
        .body()
        .clone();
    body.revoked_apps = Some(vec![[9; 16]]);
    let opening = Enrollment::sign(&key(), body).unwrap();
    let answer = replay
        .service
        .handle(enrollment_request(&opening, NOW))
        .await;
    status(&answer, 200);
    sql(
        &replay,
        "CREATE TABLE saved_opening_id AS TABLE kept_app_ids; DELETE FROM kept_app_ids",
    )
    .await;
    let mut txn = replay.db.store().begin(&key().id()).await.unwrap().unwrap();
    txn.next_seq().unwrap();
    txn.commit().await.unwrap();
    // Restoring the original exclusion later cannot give the counted change an origin it
    // did not inherit, even though the original SQL and mark commitments are intact.
    sql(
        &replay,
        "INSERT INTO kept_app_ids SELECT * FROM saved_opening_id",
    )
    .await;
    let request = enrollment_request(&opening, NOW);
    let sent = support::Sent::of(&request);
    let refused = replay.service.handle(request).await;
    status_code(&refused, 503, "unavailable");
    assert!(support::signed_with(
        &refused,
        &support::service_public(&replay),
        &sent
    ));
    assert!(support::header_text(&refused, header::HEAD).is_none());
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_opening_receipt_confirms_committed_creation_after_restart() {
    for overflow in [false, true] {
        check_opening_confirmation(overflow).await;
    }
}

async fn check_opening_confirmation(overflow: bool) {
    let Some(replay) = support::replay().await else {
        return;
    };
    let observation = discover(&replay, NOW).await;
    let mut body = make_enrollment(EnrollmentIntent::Create { observation }, 43)
        .body()
        .clone();
    if overflow {
        let mut apps: Vec<_> = (0..=255).map(|n| [n; 16]).collect();
        apps.sort_by_key(|id| pubky_dispatch_core::enc::zbase32_encode(id));
        body.revoked_apps = Some(apps);
    }
    let opening = Enrollment::sign(&key(), body).unwrap();

    // Hold the creating transaction at COMMIT so the saved bytes come from the
    // service's reservation writer (Dispatch account binding 3).
    sql(
        &replay,
        "CREATE FUNCTION wait_for_opening() RETURNS trigger LANGUAGE plpgsql AS \
        $$ BEGIN PERFORM pg_advisory_xact_lock(792043); RETURN NEW; END $$; \
        CREATE CONSTRAINT TRIGGER wait_for_opening AFTER INSERT ON accounts \
        DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION wait_for_opening()",
    )
    .await;
    let mut conn = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .unwrap();
    let mut gate = conn.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(792043)")
        .execute(&mut *gate)
        .await
        .unwrap();
    let path = replay.key_dir().join("accounts/marks").join(key().id());
    let (original, reserved) = tokio::join!(
        replay.service.handle(enrollment_request(&opening, NOW)),
        async {
            let reserved = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                while !path.exists() {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                std::fs::read(&path).unwrap()
            })
            .await
            .expect("opening reservation");
            gate.commit().await.unwrap();
            reserved
        }
    );
    conn.close().await.unwrap();
    status(&original, 200);
    let completed = std::fs::read(&path).unwrap();
    let mut expected: Value = serde_json::from_slice(&reserved).unwrap();
    assert_eq!(expected.get("recovery").is_none(), overflow);
    let position = if overflow {
        &mut expected
    } else {
        &mut expected["position"]
    };
    let flag = &mut position["creation_anchor"]["bound"]["confirmed"];
    assert_eq!(*flag, false);
    *flag = true.into();
    assert_eq!(
        serde_json::from_slice::<Value>(&completed).unwrap(),
        expected
    );

    let reopened = service_with_restored_mark(&replay, &reserved);
    let request = enrollment_request(&opening, NOW);
    let sent = support::Sent::of(&request);
    let answer = reopened.handle(request).await;
    status(&answer, 200);
    assert_eq!(answer.body, original.body);
    assert!(support::signed_with(
        &answer,
        &support::service_public(&replay),
        &sent
    ));
    assert_eq!(std::fs::read(path).unwrap(), completed);
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_opening_mark_keeps_the_confirmed_limits_and_exclusions() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let observation = discover(&replay, NOW).await;
    let mut body = make_enrollment(EnrollmentIntent::Create { observation }, 48)
        .body()
        .clone();
    let app = [7; 16];
    body.revoked_apps = Some(vec![app]);
    let enrollment = Enrollment::sign(&key(), body).unwrap();
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW))
        .await;
    status(&answer, 200);
    let path = replay.key_dir().join("accounts/marks").join(key().id());
    let read =
        || serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap();
    let record = read();
    let source = &record["recovery"];
    assert_eq!(source["identity"], hex::encode(key().public()));
    assert_eq!(
        source["store_id"],
        hex::encode(replay.marks.identity().await.unwrap())
    );
    assert_eq!(source["limits"], value(&answer)["limits"]);
    assert_eq!(source["prior"], serde_json::Value::Null);
    assert_eq!(source["generation_floor"], 1);
    assert_eq!(source["directory_version"], 0);
    assert_eq!(source["apps_version"], 0);
    assert_eq!(source["had_reachable_apps"], false);
    assert_eq!(
        source["kept"],
        json!([{"app_id": hex::encode(app), "reason":"enrolled",
        "at_ms": NOW, "data_epoch": null, "rotated": false}])
    );
    assert_eq!(source["held"], json!([]));
    assert_eq!(
        record["position"]["creation_anchor"]["bound"]["confirmed"],
        true
    );
    let reopened = MarkStore::open(replay.key_dir()).unwrap();
    reopened
        .raise_floor(&key().id(), NOW, NOW + 200_000)
        .await
        .unwrap();
    assert_eq!(&read()["recovery"], source);
    replay.db.drop_database().await.unwrap();
}

fn existing_with_held(created: u64, nonce: u8, mut apps: Vec<[u8; 16]>) -> Enrollment {
    apps.sort_by_key(|app| pubky_dispatch_core::enc::zbase32_encode(app));
    let mut body = make_enrollment(EnrollmentIntent::Existing { created }, nonce)
        .body()
        .clone();
    body.revoked_apps = Some(apps);
    Enrollment::sign(&key(), body).unwrap()
}

#[tokio::test]
async fn test_existing_enrollment_keeps_accepted_exclusions_at_its_marked_position() {
    let Some(replay) = support::replay().await else {
        return;
    };
    support::replay_chain_through_revoke(&replay).await;
    let created = support::alice_created();
    let at = replay.clock.now_ms();
    let document: SignedDoc = serde_json::from_value(
        support::named(
            &support::vectors("documents.json")["documents"],
            "alice identity.json",
        )["signed"]
            .clone(),
    )
    .unwrap();
    let file = replay.key_dir().join("accounts/marks").join(key().id());
    let read = || std::fs::read(&file).unwrap();
    let held = existing_with_held(created, 86, vec![[11; 16], [13; 16]]);
    let request = enrollment_request(&held, at);
    let sent = support::Sent::of(&request);
    let accepted = replay.service.handle(request).await;
    status(&accepted, 200);
    assert!(support::signed_with(
        &accepted,
        &support::service_public(&replay),
        &sent
    ));
    let complete = read();
    let record: Value = serde_json::from_slice(&complete).unwrap();
    let position: pubky_dispatch::marks::AccountMark =
        serde_json::from_value(record["position"].clone()).unwrap();
    assert!(position.state_version > 0 && position.state_tag != [0; 16]);
    let source = &record["recovery"];
    assert_eq!(
        source["prior"],
        json!({"hash": hex::encode(document.doc_hash().unwrap()), "version": 3})
    );
    assert_eq!(source["generation_floor"], 1);
    assert_eq!(source["limits"], value(&accepted)["limits"]);
    let phone = hex::encode(support::app_id_of("phone"));
    assert!(
        source["kept"]
            .as_array()
            .unwrap()
            .iter()
            .any(|app| { app["app_id"] == phone && app["reason"] == "revoked" })
    );
    assert_eq!(
        source["held"],
        json!([hex::encode([11; 16]), hex::encode([13; 16])])
    );
    let mut txn = replay.db.store().begin(&key().id()).await.unwrap().unwrap();
    let (directory, apps) = txn.directory_versions().await.unwrap();
    assert_eq!(source["directory_version"], directory);
    assert_eq!(source["apps_version"], apps);
    assert!(directory > 0 && apps > 0);
    assert_eq!(source["had_reachable_apps"], true);
    assert_eq!(
        source["kept"],
        serde_json::to_value(txn.kept_entries().await.unwrap()).unwrap()
    );
    txn.commit().await.unwrap();

    let restarted = service_with_restored_mark(&replay, &complete);
    let retried = restarted.handle(enrollment_request(&held, at)).await;
    status(&retried, 200);
    assert_eq!(retried.body, accepted.body);
    assert_eq!(read(), complete);

    let many = existing_with_held(
        created,
        87,
        (0..=255)
            .map(|n| {
                let mut id = [165; 16];
                id[0] = n;
                id
            })
            .collect(),
    );
    let answer = restarted.handle(enrollment_request(&many, at)).await;
    status(&answer, 200);
    let flat = read();
    let marked: pubky_dispatch::marks::AccountMark = serde_json::from_slice(&flat).unwrap();
    assert!(
        marked.state_version > position.state_version && marked.state_tag != position.state_tag
    );
    let reopened = service_with_restored_mark(&replay, &flat);
    let matched = reopened.handle(enrollment_request(&many, at)).await;
    status(&matched, 200);
    assert_eq!(matched.body, answer.body);
    let mut txn = replay.db.store().begin(&key().id()).await.unwrap().unwrap();
    assert_eq!(txn.held_revoked_apps().await.unwrap().len(), 258);
    txn.commit().await.unwrap();
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_recovery_material_follows_ordinary_writes_and_reachable_apps() {
    let Some(replay) = support::replay().await else {
        return;
    };
    support::replay_chain_through_revoke(&replay).await;
    let file = replay.key_dir().join("accounts/marks").join(key().id());
    let read = || serde_json::from_slice::<Value>(&std::fs::read(&file).unwrap()).unwrap();
    let before = read();
    assert_eq!(before["recovery"]["had_reachable_apps"], true);
    let at = replay.clock.now_ms();
    let ordinary = support::app_batch(
        &replay,
        "wallet",
        92,
        vec![pubky_dispatch_core::ops::OpKind::DenyPut { pubky: [7; 32] }],
        at,
    )
    .await;
    status(&ordinary, 200);
    let carried = read();
    assert_eq!(carried["recovery"], before["recovery"]);
    assert_ne!(
        carried["position"]["state_tag"],
        before["position"]["state_tag"]
    );
    let id = support::app_id_of("wallet");
    let revoke = path(&format!(
        "apps/{}/revoke",
        pubky_dispatch_core::enc::zbase32_encode(&id)
    ));
    let request = signed("POST", &revoke, vec![], Some(support::alice_created()), at);
    status(&replay.service.handle(request).await, 200);
    let latest = read();
    assert_eq!(latest["recovery"]["had_reachable_apps"], false);
    assert!(
        latest["recovery"]["kept"]
            .as_array()
            .unwrap()
            .iter()
            .any(|app| { app["app_id"] == hex::encode(id) && app["reason"] == "revoked" })
    );
    assert!(
        latest["recovery"]["apps_version"].as_u64().unwrap()
            > carried["recovery"]["apps_version"].as_u64().unwrap()
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_recovery_material_follows_only_its_own_committed_position() {
    let Some(replay) = support::replay().await else {
        return;
    };
    support::replay_chain_through_revoke(&replay).await;
    let created = support::alice_created();
    let at = replay.clock.now_ms();
    let file = replay.key_dir().join("accounts/marks").join(key().id());
    let read = || serde_json::from_slice::<Value>(&std::fs::read(&file).unwrap()).unwrap();
    for (nonce, later_write) in [(93, false), (94, true)] {
        let first = existing_with_held(created, nonce, vec![[nonce; 16]]);
        let pause = replay.service.pause_next_mark_move();
        let (answer, overtaking) = tokio::join!(
            Box::pin(replay.service.handle(enrollment_request(&first, at))),
            async {
                tokio::time::timeout(std::time::Duration::from_secs(10), pause.reached())
                    .await
                    .unwrap();
                if later_write {
                    let later = existing_with_held(created, 95, vec![[95; 16]]);
                    status(
                        &replay.service.handle(enrollment_request(&later, at)).await,
                        200,
                    );
                } else {
                    status(
                        &replay
                            .service
                            .handle(signed("GET", &path("apps"), vec![], Some(created), at))
                            .await,
                        200,
                    );
                }
                let record = read();
                pause.release();
                record
            }
        );
        status(&answer, 200);
        let final_record = read();
        if later_write {
            assert_eq!(final_record, overtaking);
            assert_eq!(
                final_record["recovery"]["held"],
                json!([
                    hex::encode([93; 16]),
                    hex::encode([94; 16]),
                    hex::encode([95; 16])
                ])
            );
        } else {
            assert!(overtaking.get("recovery").is_none());
            assert_eq!(overtaking, final_record["position"]);
            assert_eq!(
                final_record["recovery"]["held"],
                json!([hex::encode([93; 16])])
            );
        }
    }
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_recovery_mark_tracks_registration_and_held_ids_joining_a_generation() {
    let Some(replay) = support::replay().await else {
        return;
    };
    support::serve_alice(&replay).await;
    let file = replay.key_dir().join("accounts/marks").join(key().id());
    let source = || {
        serde_json::from_slice::<Value>(&std::fs::read(&file).unwrap()).unwrap()["recovery"].clone()
    };
    let staged = source();
    assert_eq!(staged["had_reachable_apps"], false);
    support::replay_batch(&replay, &support::vectors("chain.json"), &[3, 4]).await;
    let reachable = source();
    assert_eq!(reachable["had_reachable_apps"], true);
    assert!(reachable["apps_version"].as_u64().unwrap() > staged["apps_version"].as_u64().unwrap());
    let at = replay.clock.now_ms();
    let retained_id = [19; 16];
    let intent = existing_with_held(support::alice_created(), 96, vec![retained_id]);
    status(
        &replay.service.handle(enrollment_request(&intent, at)).await,
        200,
    );
    let held = source();
    assert_eq!(held["held"], json!([hex::encode(retained_id)]));

    let mut txn = replay.db.store().begin(&key().id()).await.unwrap().unwrap();
    let savepoint = txn.savepoint().await.unwrap();
    txn.hold_revoked_apps(&[[20; 16]]).await.unwrap();
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT retained_recovery_change()")
            .fetch_one(txn.conn())
            .await
            .unwrap()
    );
    txn.rollback_to(savepoint).await.unwrap();
    assert!(
        !sqlx::query_scalar::<_, bool>("SELECT retained_recovery_change()")
            .fetch_one(txn.conn())
            .await
            .unwrap()
    );
    txn.commit().await.unwrap();

    let doc: SignedDoc = serde_json::from_value(
        support::named(
            &support::vectors("documents.json")["documents"],
            "alice identity.json",
        )["signed"]
            .clone(),
    )
    .unwrap();
    let next = support::deliver_next(&replay, &doc, at, |body| {
        body.recovery_from = Some(body.generation);
        body.generation += 1;
    })
    .await;
    let after = source();
    assert_eq!(after["held"], json!([]));
    assert_eq!(after["generation_floor"], 2);
    assert_eq!(
        after["prior"]["hash"],
        hex::encode(next.doc_hash().unwrap())
    );
    assert_eq!(after["had_reachable_apps"], false);
    assert!(after["apps_version"].as_u64().unwrap() > held["apps_version"].as_u64().unwrap());
    assert!(
        after["kept"].as_array().unwrap().iter().any(|app| {
            app["app_id"] == hex::encode(retained_id) && app["reason"] == "enrolled"
        })
    );
    assert!(
        after["kept"]
            .as_array()
            .unwrap()
            .iter()
            .all(|app| app["app_id"] != hex::encode([20; 16]))
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_opening_receipt_descends_from_its_creation_after_recovery() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (opening, created) = create(&replay, NOW, 83).await;
    let original = replay
        .service
        .handle(enrollment_request(&opening, NOW))
        .await;
    status(&original, 200);
    let first: SignedDoc = serde_json::from_value(
        support::named(
            &support::vectors("documents.json")["documents"],
            "alice identity.json, first delivery (version 1)",
        )["signed"]
            .clone(),
    )
    .unwrap();
    let deliver = |doc: SignedDoc, prev| {
        signed(
            "PUT",
            &path("identity"),
            http::IdentityDelivery {
                identity: doc,
                prev,
            }
            .to_json(),
            Some(created),
            NOW,
        )
    };
    status(
        &replay.service.handle(deliver(first.clone(), None)).await,
        200,
    );
    // The next counted document has two saved enrollment answers. Its opening is
    // still the one that created the account.
    let existing = existing_with_held(created, 84, vec![[42; 16]]);
    let enrolled = replay
        .service
        .handle(enrollment_request(&existing, NOW))
        .await;
    status(&enrolled, 200);
    let initial =
        pubky_dispatch_core::records::IdentityDoc::verify(&first, &key().public()).unwrap();
    let mut body = initial.body().clone();
    body.version += 1;
    body.generation += 1;
    body.recovery_from = Some(initial.generation());
    let second = pubky_dispatch_core::records::IdentityDoc::sign(&key(), body).unwrap();
    status(
        &replay
            .service
            .handle(deliver(second.signed().clone(), Some(initial.hash())))
            .await,
        200,
    );
    let mark_path = replay.key_dir().join("accounts/marks").join(key().id());
    let mark_bytes = std::fs::read(mark_path).unwrap();
    let MarkRead::Mark(mark) = MarkStore::open(replay.key_dir())
        .unwrap()
        .read(&key().id())
        .await
        .unwrap()
    else {
        panic!("missing recovery position")
    };
    assert_eq!(mark.generation, 2);
    assert!(mark.state_version > 0 && mark.state_tag != [0; 16]);
    let restored = service_with_restored_mark(&replay, &mark_bytes);
    let retry = || enrollment_request(&opening, NOW);
    let request = retry();
    let sent = support::Sent::of(&request);
    let covered = restored.handle(request).await;
    status(&covered, 200);
    assert!(support::signed_with(
        &covered,
        &support::service_public(&replay),
        &sent
    ));
    assert_eq!(covered.body, original.body);
    let request = enrollment_request(&existing, NOW);
    let sent = support::Sent::of(&request);
    let repeated = restored.handle(request).await;
    status(&repeated, 200);
    assert!(support::signed_with(
        &repeated,
        &support::service_public(&replay),
        &sent
    ));
    assert_eq!(repeated.body, enrolled.body);

    // Keep the count, tag and chain, changing only the retained origin at the covered position.
    sql(&replay,"CREATE TABLE saved_origins AS TABLE state_history; UPDATE state_history SET creation_anchor = NULL").await;
    let request = retry();
    let sent = support::Sent::of(&request);
    let unavailable = restored.handle(request).await;
    status_code(&unavailable, 503, "unavailable");
    assert!(support::signed_with(
        &unavailable,
        &support::service_public(&replay),
        &sent
    ));
    assert!(support::header_text(&unavailable, header::HEAD).is_none());
    sql(&replay,"UPDATE state_history h SET creation_anchor = s.creation_anchor FROM saved_origins s WHERE h.account_id = s.account_id AND h.state_version = s.state_version").await;
    assert_eq!(restored.handle(retry()).await.body, original.body);

    // A counted position also needs the proof for the receipt fields returned today.
    sql(
        &replay,
        "CREATE TABLE saved_material AS SELECT id, opening_material FROM accounts;
                  UPDATE accounts SET opening_material = NULL",
    )
    .await;
    let request = retry();
    let sent = support::Sent::of(&request);
    let unavailable = restored.handle(request).await;
    status_code(&unavailable, 503, "unavailable");
    assert!(support::signed_with(
        &unavailable,
        &support::service_public(&replay),
        &sent
    ));
    assert!(support::header_text(&unavailable, header::HEAD).is_none());
    sql(
        &replay,
        "UPDATE accounts a SET opening_material = m.opening_material
                  FROM saved_material m WHERE a.id = m.id",
    )
    .await;
    assert_eq!(restored.handle(retry()).await.body, original.body);
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_binding_saved_delivery_cannot_activate_recreated_account() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (_, first) = create(&replay, NOW, 2).await;
    let doc: SignedDoc = serde_json::from_value(
        support::named(
            &support::vectors("documents.json")["documents"],
            "alice identity.json, first delivery (version 1)",
        )["signed"]
            .clone(),
    )
    .unwrap();
    let body = http::IdentityDelivery {
        identity: doc.clone(),
        prev: None,
    }
    .to_json();
    let saved = signed("PUT", &path("identity"), body.clone(), Some(first), NOW);
    let saved_headers = saved.signed_headers();
    status(&replay.service.handle(saved).await, 200);
    erase(&replay, first, Some(&doc.doc_hash().unwrap()), NOW + 1000).await;
    let (_, second) = create(&replay, NOW + 2000, 3).await;
    assert!(second > first);
    let before = replay.marks.read(&key().id()).await.unwrap();
    let replayed = signed("PUT", &path("identity"), body.clone(), Some(first), NOW);
    assert_eq!(replayed.signed_headers(), saved_headers);
    assert_eq!(replayed.body.as_ref(), body.as_slice());
    let answer = replay.service.handle(replayed).await;
    status_code(&answer, 409, "conflict");
    assert_eq!(value(&answer)["current"]["created"], rfc3339(second));
    assert!(support::header_text(&answer, header::HEAD).is_none());
    let held = alice_account(&replay).await.unwrap();
    assert!(held.identity_doc.is_none());
    assert!(held.chain.is_none());
    assert_eq!(replay.marks.read(&key().id()).await.unwrap(), before);
    status(
        &replay
            .service
            .handle(signed(
                "PUT",
                &path("identity"),
                body,
                Some(second),
                NOW + 2000,
            ))
            .await,
        200,
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_binding_saved_existing_enrollment_cannot_recreate() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (_, created) = create(&replay, NOW, 4).await;
    let existing = make_enrollment(EnrollmentIntent::Existing { created }, 5);
    let saved = enrollment_request(&existing, NOW);
    let headers = saved.signed_headers();
    let body = saved.body.clone();
    status(&replay.service.handle(saved).await, 200);
    erase(&replay, created, None, NOW + 1000).await;
    let request = enrollment_request(&existing, NOW);
    assert_eq!(request.signed_headers(), headers);
    assert_eq!(request.body, body);
    let answer = replay.service.handle(request).await;
    status_code(&answer, 404, "not_found");
    assert_eq!(value(&answer)["current"]["hosted"], false);
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert!(alice_account(&replay).await.is_none());
    assert_eq!(
        replay.marks.read(&key().id()).await.unwrap(),
        MarkRead::Missing
    );
    let (_, later) = create(&replay, NOW + 2000, 6).await;
    assert!(later > created);
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_binding_future_or_unusable_time_never_creates() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let observation = discover(&replay, NOW).await;
    let enrollment = make_enrollment(EnrollmentIntent::Create { observation }, 8);
    replay.clock.set_wall_ms(NOW - 1);
    status_code(
        &replay
            .service
            .handle(enrollment_request(&enrollment, NOW))
            .await,
        503,
        "unavailable",
    );
    assert!(alice_account(&replay).await.is_none());
    let service = replay.without_trusted_time();
    status_code(
        &service
            .handle(signed("GET", &path("account"), vec![], None, NOW))
            .await,
        503,
        "unavailable",
    );
    status_code(
        &service.handle(enrollment_request(&enrollment, NOW)).await,
        503,
        "unavailable",
    );
    assert_eq!(
        replay.marks.read(&key().id()).await.unwrap(),
        MarkRead::Missing
    );
    replay.clock.set_wall_ms(NOW);
    status(
        &replay
            .service
            .handle(enrollment_request(&enrollment, NOW))
            .await,
        200,
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_binding_replaced_store_rejects_old_authority() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let observation = discover(&replay, NOW).await;
    let old = AccountObservationBody::from_json(&observation.body).unwrap();
    let enrollment = make_enrollment(EnrollmentIntent::Create { observation }, 9);
    let intent_bytes = enrollment.signed().clone();
    std::fs::rename(
        replay.key_dir().join("accounts"),
        replay.key_dir().join("accounts.saved"),
    )
    .unwrap();
    let replacement = MarkStore::open(replay.key_dir()).unwrap();
    assert_ne!(replacement.identity().await.unwrap(), old.store_id);
    status_code(
        &replay
            .service
            .handle(signed("GET", &path("account"), vec![], None, NOW))
            .await,
        503,
        "unavailable",
    );
    let current = discover(&replay, NOW).await;
    assert_ne!(
        AccountObservationBody::from_json(&current.body)
            .unwrap()
            .store_id,
        old.store_id
    );
    let refused = replay
        .service
        .handle(enrollment_request(&enrollment, NOW))
        .await;
    status_code(&refused, 409, "conflict");
    assert_eq!(value(&refused)["current"]["binding"], "changed");
    assert_eq!(enrollment.signed(), &intent_bytes);
    assert!(alice_account(&replay).await.is_none());
    let distinct = make_enrollment(
        EnrollmentIntent::Create {
            observation: current,
        },
        10,
    );
    status(
        &replay
            .service
            .handle(enrollment_request(&distinct, NOW))
            .await,
        200,
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_binding_store_replaced_during_discovery_history_read_returns_503() {
    let Some(replay) = support::replay().await else {
        return;
    };
    support::replay_chain_through_revoke(&replay).await;
    let at = replay.clock.now_ms();
    let initial = discover(&replay, at).await;
    let old = AccountObservationBody::from_json(&initial.body).unwrap();
    let MarkRead::Mark(held) = replay.marks.read(&key().id()).await.unwrap() else {
        panic!("expected a persisted mark for the replayed account");
    };
    assert!(held.state_version > 0);

    let mut lock_conn = replay.fresh_connection().await;
    let mut probe_conn = replay.fresh_connection().await;
    // Pin the tagged `evidence_at` branch: `state_history` holds the mark's exact tag so the
    // missing-tag fallback reread does not run.
    let tagged_row: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT state_tag FROM state_history WHERE account_id = $1 AND state_version = $2",
    )
    .bind(key().id())
    .bind(i64::try_from(held.state_version).unwrap())
    .fetch_optional(&mut probe_conn)
    .await
    .unwrap();
    assert_eq!(tagged_row.as_deref(), Some(held.state_tag.as_slice()));

    sqlx::raw_sql("BEGIN; LOCK TABLE state_history IN ACCESS EXCLUSIVE MODE;")
        .execute(&mut lock_conn)
        .await
        .unwrap();

    let discovery_req = signed("GET", &path("account"), vec![], None, at);
    let discovery = replay.service.handle(discovery_req);
    let swap_while_blocked = async {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        let mut blocked = false;
        while tokio::time::Instant::now() < deadline {
            let waiting: bool = sqlx::query_scalar(
                "SELECT EXISTS (
                    SELECT 1
                    FROM pg_locks l
                    JOIN pg_stat_activity a ON a.pid = l.pid
                    WHERE l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
                      AND l.relation = 'state_history'::regclass
                      AND NOT l.granted
                      AND a.query LIKE '%SELECT state_tag FROM state_history WHERE account_id = a.id%'
                )",
            )
            .fetch_one(&mut probe_conn)
            .await
            .unwrap();
            if waiting {
                blocked = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        if !blocked {
            let _ = sqlx::raw_sql("ROLLBACK").execute(&mut lock_conn).await;
            panic!("timed out waiting for account discovery to block on state_history lock");
        }
        std::fs::rename(
            replay.key_dir().join("accounts"),
            replay.key_dir().join("accounts.saved"),
        )
        .unwrap();
        let replacement = MarkStore::open(replay.key_dir()).unwrap();
        let new_store_id = replacement.identity().await.unwrap();
        assert_ne!(new_store_id, old.store_id);
        sqlx::raw_sql("ROLLBACK")
            .execute(&mut lock_conn)
            .await
            .unwrap();
        new_store_id
    };

    let (answer, new_store_id) = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        tokio::join!(discovery, swap_while_blocked)
    })
    .await
    .expect("timed out waiting for account discovery and mark-store swap");
    lock_conn.close().await.unwrap();
    probe_conn.close().await.unwrap();

    // Replacing the mark store while discovery waited on `state_history` must return 503
    // unavailable without signing an observation for the old store (account binding 2).
    status(&answer, 503);
    assert_eq!(value(&answer)["code"], "unavailable");
    assert!(AccountObservationBody::from_json(&answer.body).is_err());

    // A subsequent discovery reads the replacement store cleanly and reports its store ID.
    let after = discover(&replay, at).await;
    assert_eq!(
        AccountObservationBody::from_json(&after.body)
            .unwrap()
            .store_id,
        new_store_id
    );
    replay.db.drop_database().await.unwrap();
}

async fn sql(replay: &Replay, statement: &str) {
    let mut connection = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .unwrap();
    sqlx::raw_sql(statement)
        .execute(&mut connection)
        .await
        .unwrap();
    connection.close().await.unwrap();
}

// Bring a fresh account near the history limit. Exercise the boundary through the service.
async fn seed_staged_history(replay: &Replay, count: u64) {
    let id = key().id();
    assert_eq!(support::state_version_of(replay, &id).await, 0);
    sql(
        replay,
        &format!(
            "INSERT INTO state_history (account_id, state_version, state_tag)
         SELECT '{id}', n, uuid_send(gen_random_uuid()) FROM generate_series(1, {count}) n;
         UPDATE accounts SET state_version = h.state_version, state_tag = h.state_tag
         FROM state_history h WHERE accounts.id = '{id}' AND h.account_id = accounts.id
         AND h.state_version = {count}"
        ),
    )
    .await;
}

#[tokio::test]
async fn test_staged_account_leaves_room_for_its_first_identity_after_restart() {
    let Some(replay) = trusted_replay().await else {
        return;
    };
    let (_, created) = create(&replay, NOW, 2).await;
    let id = key().id();
    seed_staged_history(&replay, 1022).await;
    let MarkRead::Mark(mark) = replay.marks.read(&id).await.unwrap() else {
        panic!("missing staged mark")
    };
    let existing = |nonce| make_enrollment(EnrollmentIntent::Existing { created }, nonce);
    let accepted = existing(3);
    status(
        &replay
            .service
            .handle(enrollment_request(&accepted, NOW))
            .await,
        200,
    );
    assert_eq!(support::state_version_of(&replay, &id).await, 1023);

    let receipt = existing(4);
    let refused = replay
        .service
        .handle(enrollment_request(&receipt, NOW))
        .await;
    status(&refused, 503);
    assert_eq!(value(&refused)["code"], "unavailable");
    // A signed read whose minute's maintenance is due also leaves the final slot free.
    let read = signed("GET", &path("apps"), vec![], Some(created), NOW);
    let refused = replay.service.handle(read).await;
    status(&refused, 503);
    assert_eq!(value(&refused)["code"], "unavailable");
    assert_eq!(
        replay.marks.read(&id).await.unwrap(),
        MarkRead::Mark(pubky_dispatch::marks::AccountMark {
            time_floor_ms: NOW + pubky_dispatch::marks::TIME_FLOOR_STEP_MS,
            ..mark
        })
    );
    assert_eq!(support::state_version_of(&replay, &id).await, 1023);

    let marks = MarkStore::open(replay.key_dir()).unwrap();
    let restarted = pubky_dispatch::service::Service::new(
        ORIGIN.into(),
        replay.db.service_store(),
        replay.keys.clone(),
        marks.clone(),
        replay.time.clone(),
        pubky_dispatch::limits::Limits::default(),
    );
    let doc = serde_json::from_value(
        support::named(
            &support::vectors("documents.json")["documents"],
            "alice identity.json, first delivery (version 1)",
        )["signed"]
            .clone(),
    )
    .unwrap();
    let body = http::IdentityDelivery {
        identity: doc,
        prev: None,
    }
    .to_json();
    status(
        &restarted
            .handle(signed("PUT", &path("identity"), body, Some(created), NOW))
            .await,
        200,
    );
    let MarkRead::Mark(first) = marks.read(&id).await.unwrap() else {
        panic!("missing first head")
    };
    assert!(first.seq > 0);
    assert_eq!(first.state_version, 1024);
    let mut connection = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .unwrap();
    let retained = async |connection: &mut sqlx::PgConnection| -> (i64, i64, i64) {
        sqlx::query_as("SELECT count(*), min(state_version), max(state_version) FROM state_history WHERE account_id = $1")
            .bind(&id).fetch_one(connection).await.unwrap()
    };
    assert_eq!(retained(&mut connection).await, (1024, 1, 1024));
    status(
        &restarted.handle(enrollment_request(&receipt, NOW)).await,
        200,
    );
    assert_eq!(retained(&mut connection).await, (2, 1024, 1025));
    connection.close().await.unwrap();
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_binding_corrupt_mark_observation_requires_a_readable_account() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (_, created) = create(&replay, NOW, 51).await;
    let before = alice_account(&replay).await.unwrap();
    let mark = replay
        .key_dir()
        .join("accounts")
        .join("marks")
        .join(key().id());
    std::fs::write(&mark, b"not a mark").unwrap();
    assert_eq!(
        replay.marks.read(&key().id()).await.unwrap(),
        MarkRead::NotAMark
    );
    let carried = discover(&replay, NOW).await;
    assert_eq!(
        AccountObservationBody::from_json(&carried.body)
            .unwrap()
            .created,
        Some(created)
    );
    let after = alice_account(&replay).await.unwrap();
    assert_eq!(
        (after.stamped_time_ms, after.chain),
        (before.stamped_time_ms, before.chain)
    );
    assert_eq!(std::fs::read(&mark).unwrap(), b"not a mark");

    // Losing the account leaves no readable creation or proof of absence.
    sql(&replay, "DELETE FROM accounts").await;
    let answer = replay
        .service
        .handle(signed("GET", &path("account"), vec![], None, NOW))
        .await;
    status(&answer, 503);
    assert_eq!(value(&answer)["code"], "unavailable");
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert!(alice_account(&replay).await.is_none());
    assert_eq!(std::fs::read(&mark).unwrap(), b"not a mark");
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_binding_zero_mark_requires_distinct_takeover() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let observation = discover(&replay, NOW).await;
    let original = make_enrollment(EnrollmentIntent::Create { observation }, 11);
    sql(&replay, "CREATE FUNCTION refuse_creation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$; CREATE CONSTRAINT TRIGGER refuse_creation AFTER INSERT ON accounts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refuse_creation()").await;
    status_code(
        &replay
            .service
            .handle(enrollment_request(&original, NOW))
            .await,
        503,
        "unavailable",
    );
    assert!(alice_account(&replay).await.is_none());
    let MarkRead::Mark(before) = replay.marks.read(&key().id()).await.unwrap() else {
        panic!("the mark preceded insertion")
    };
    assert_eq!((before.generation, before.seq), (0, 0));
    sql(&replay, "DROP TRIGGER refuse_creation ON accounts").await;
    let repeated = replay
        .service
        .handle(enrollment_request(&original, NOW))
        .await;
    status_code(&repeated, 409, "conflict");
    assert_eq!(value(&repeated)["current"]["binding"], "changed");
    assert!(alice_account(&replay).await.is_none());
    let observation = discover(&replay, NOW).await;
    assert_eq!(
        AccountObservationBody::from_json(&observation.body)
            .unwrap()
            .created,
        Some(before.created_at_ms)
    );
    let takeover = make_enrollment(
        EnrollmentIntent::Takeover {
            created: before.created_at_ms,
            observation,
        },
        12,
    );
    replay.clock.set_wall_ms(NOW + 1);
    let answer = replay
        .service
        .handle(enrollment_request(&takeover, NOW + 1))
        .await;
    status(&answer, 200);
    let created = parse_rfc3339(value(&answer)["created"].as_str().unwrap()).unwrap();
    assert!(created > before.created_at_ms);
    let MarkRead::Mark(after) = replay.marks.read(&key().id()).await.unwrap() else {
        panic!("taken mark")
    };
    assert_eq!(
        (after.generation, after.seq, after.chain_hash),
        (before.generation, before.seq, before.chain_hash)
    );
    replay.clock.set_wall_ms(NOW + 300_000);
    let retried = replay
        .service
        .handle(enrollment_request(&takeover, NOW + 300_000))
        .await;
    status(&retried, 200);
    assert_eq!(value(&retried)["created"], rfc3339(created));
    assert_eq!(
        replay.marks.read(&key().id()).await.unwrap(),
        MarkRead::Mark(after)
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_binding_surviving_account_keeps_lost_mark_and_rejects_old_receipt() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (original, created) = create(&replay, NOW, 13).await;
    let before = alice_account(&replay).await.unwrap();
    std::fs::rename(
        replay.key_dir().join("accounts"),
        replay.key_dir().join("accounts.saved"),
    )
    .unwrap();
    let replacement = MarkStore::open(replay.key_dir()).unwrap();
    status_code(
        &replay
            .service
            .handle(signed("GET", &path("account"), vec![], None, NOW))
            .await,
        503,
        "unavailable",
    );
    let carried = discover(&replay, NOW).await;
    let observed = AccountObservationBody::from_json(&carried.body).unwrap();
    assert_eq!(observed.created, Some(created));
    assert_eq!(observed.store_id, replacement.identity().await.unwrap());
    let refused = replay
        .service
        .handle(enrollment_request(&original, NOW))
        .await;
    status_code(&refused, 409, "conflict");
    assert_eq!(value(&refused)["current"]["binding"], "changed");
    let notice = replay
        .service
        .handle(signed("GET", &path("apps"), vec![], Some(created), NOW))
        .await;
    status_code(&notice, 503, "recovery_required");
    assert_eq!(value(&notice)["current"]["reason"], "mark_lost");
    let wrong = replay
        .service
        .handle(signed("GET", &path("apps"), vec![], Some(created - 1), NOW))
        .await;
    status_code(&wrong, 409, "conflict");
    assert_eq!(value(&wrong)["current"]["created"], rfc3339(created));
    let restarted = replay.restarted_with(pubky_dispatch::limits::Limits::default());
    let answer = restarted
        .handle(signed("GET", &path("account"), vec![], None, NOW))
        .await;
    status(&answer, 200);
    assert_eq!(
        AccountObservationBody::from_json(&answer.body)
            .unwrap()
            .created,
        Some(created)
    );
    let after = alice_account(&replay).await.unwrap();
    assert_eq!(
        (after.stamped_time_ms, after.chain),
        (before.stamped_time_ms, before.chain)
    );
    assert_eq!(
        replay.marks.read(&key().id()).await.unwrap(),
        MarkRead::Missing
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_binding_discovery_does_not_resolve_erasure() {
    use pubky_dispatch::service::ErasureOutcome;
    for outcome in [
        ErasureOutcome::Unresolved,
        ErasureOutcome::UnresolvedAbsent,
        ErasureOutcome::Committed,
        ErasureOutcome::Rejected,
    ] {
        let Some(replay) = support::replay().await else {
            return;
        };
        let (_, created) = create(&replay, NOW, 14).await;
        replay.service.erasure_faults().next(outcome);
        let erasure = signed(
            "POST",
            &path("erase"),
            http::erase_body(Some(created), None),
            Some(created),
            NOW,
        );
        status_code(&replay.service.handle(erasure).await, 503, "unavailable");
        let attempt = pending_bytes(&replay).unwrap();
        let mark = replay.marks.read(&key().id()).await.unwrap();
        let present = alice_account(&replay).await.is_some();
        let response = replay
            .service
            .handle(signed("GET", &path("account"), vec![], None, NOW))
            .await;
        status_code(&response, 503, "unavailable");
        assert!(support::header_text(&response, header::HEAD).is_none());
        assert_eq!(pending_bytes(&replay), Some(attempt));
        assert_eq!(replay.marks.read(&key().id()).await.unwrap(), mark);
        assert_eq!(alice_account(&replay).await.is_some(), present);
        assert_eq!(replay.marks.erasure(&key().id()).await.unwrap(), None);
        replay.db.drop_database().await.unwrap();
    }
}

#[tokio::test]
async fn test_account_binding_header_and_erasure_body_refuse_before_state_changes() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (_, created) = create(&replay, NOW, 15).await;
    let before = alice_account(&replay).await.unwrap();
    replay.clock.set_wall_ms(NOW + 1000);
    let missing = replay
        .service
        .handle(signed("GET", &path("apps"), vec![], None, NOW + 1000))
        .await;
    status_code(&missing, 400, "bad_request");
    let disagreement = replay
        .service
        .handle(signed(
            "POST",
            &path("erase"),
            http::erase_body(Some(created - 1), None),
            Some(created),
            NOW + 1000,
        ))
        .await;
    status_code(&disagreement, 400, "bad_request");
    let discovery = replay
        .service
        .handle(signed(
            "GET",
            &path("account"),
            vec![],
            Some(created),
            NOW + 1000,
        ))
        .await;
    status_code(&discovery, 400, "bad_request");
    assert!(pending_bytes(&replay).is_none());
    let after = alice_account(&replay).await.unwrap();
    assert_eq!(after.stamped_time_ms, before.stamped_time_ms);
    erase(&replay, created, None, NOW + 1000).await;
    replay.db.drop_database().await.unwrap();
}

fn pending_bytes(replay: &Replay) -> Option<Vec<u8>> {
    match std::fs::read(
        replay
            .key_dir()
            .join("accounts/erasure-attempts")
            .join(key().id()),
    ) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("cannot read pending erasure: {error}"),
    }
}

async fn mark_only_conflict(activate: bool) {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (_, created) = create(&replay, NOW, 81).await;
    if activate {
        let doc: SignedDoc = serde_json::from_value(
            support::named(
                &support::vectors("documents.json")["documents"],
                "alice identity.json, first delivery (version 1)",
            )["signed"]
                .clone(),
        )
        .unwrap();
        let body = http::IdentityDelivery {
            identity: doc,
            prev: None,
        }
        .to_json();
        status(
            &replay
                .service
                .handle(signed("PUT", &path("identity"), body, Some(created), NOW))
                .await,
            200,
        );
    }
    sql(&replay, "DELETE FROM accounts").await;
    let mark = replay.marks.read(&key().id()).await.unwrap();
    replay.clock.set_wall_ms(NOW + 1000);
    let answer = replay
        .service
        .handle(signed(
            "GET",
            &path("apps"),
            vec![],
            Some(created - 1),
            NOW + 1000,
        ))
        .await;
    status_code(&answer, 409, "conflict");
    assert_eq!(
        value(&answer)["current"],
        json!({"created": rfc3339(created)})
    );
    assert_eq!(
        support::header_text(&answer, header::SERVER_TIME),
        Some(rfc3339(NOW + 1000).as_str())
    );
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert!(alice_account(&replay).await.is_none());
    assert_eq!(replay.marks.read(&key().id()).await.unwrap(), mark);
    let matching = replay
        .service
        .handle(signed(
            "GET",
            &path("apps"),
            vec![],
            Some(created),
            NOW + 1000,
        ))
        .await;
    status(&matching, if activate { 503 } else { 404 });
    assert_eq!(
        value(&matching)["code"],
        if activate {
            "recovery_required"
        } else {
            "not_found"
        }
    );
    assert_eq!(replay.marks.read(&key().id()).await.unwrap(), mark);
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_binding_mark_only_creation_conflict_precedence() {
    for activate in [false, true] {
        mark_only_conflict(activate).await;
    }
}

#[tokio::test]
async fn test_account_binding_creation_conflict_uses_current_time_without_stamping() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (_, created) = create(&replay, NOW, 82).await;
    sql(
        &replay,
        "UPDATE accounts SET stamped_time_ms = stamped_time_ms + 10000",
    )
    .await;
    let before = alice_account(&replay).await.unwrap();
    let mark = replay.marks.read(&key().id()).await.unwrap();
    replay.clock.set_wall_ms(NOW + 1000);
    let answer = replay
        .service
        .handle(signed(
            "GET",
            &path("apps"),
            vec![],
            Some(created - 1),
            NOW + 1000,
        ))
        .await;
    status_code(&answer, 409, "conflict");
    assert_eq!(
        support::header_text(&answer, header::SERVER_TIME),
        Some(rfc3339(NOW + 1000).as_str())
    );
    assert!(support::header_text(&answer, header::HEAD).is_none());
    let after = alice_account(&replay).await.unwrap();
    assert_eq!(after.stamped_time_ms, before.stamped_time_ms);
    assert_eq!(after.chain, before.chain);
    assert_eq!(replay.marks.read(&key().id()).await.unwrap(), mark);
    replay.db.drop_database().await.unwrap();
}

async fn observe_directional_account(sql_created: u64, expected: AccountAssociation) {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (_, mark_created) = create(&replay, NOW, 71).await;
    sql(
        &replay,
        &format!("UPDATE accounts SET created_at_ms = {sql_created}"),
    )
    .await;
    let before = alice_account(&replay).await;
    let mark = replay.marks.read(&key().id()).await.unwrap();
    let observation = discover(&replay, NOW + 2000).await;
    let checked = observation.verify(&key().public(), ORIGIN).unwrap();
    assert_eq!(
        (checked.body().association, checked.body().created),
        (expected, Some(sql_created.max(mark_created)))
    );
    assert_eq!(alice_account(&replay).await, before);
    assert_eq!(replay.marks.read(&key().id()).await.unwrap(), mark);
    let selected = checked.enrollment_intent().unwrap();
    assert!(matches!(
        (expected, selected),
        (
            AccountAssociation::Account,
            EnrollmentIntent::Existing { .. }
        ) | (AccountAssociation::Mark, EnrollmentIntent::Takeover { .. })
    ));
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_discovery_directional_sql_selects_without_effects() {
    for (sql_created, expected) in [
        (NOW - 1000, AccountAssociation::Mark),
        (NOW + 1000, AccountAssociation::Account),
    ] {
        observe_directional_account(sql_created, expected).await;
    }
}

#[tokio::test]
async fn test_account_discovery_covered_older_sql_refuses_without_cleanup() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (_, first) = create(&replay, NOW, 72).await;
    erase(&replay, first, None, NOW + 1000).await;
    let (_, current) = create(&replay, NOW + 2000, 73).await;
    assert!(current > first);
    sql(
        &replay,
        &format!("UPDATE accounts SET created_at_ms = {first}"),
    )
    .await;
    let before = alice_account(&replay).await;
    let mark = replay.marks.read(&key().id()).await.unwrap();
    let erased = replay.marks.erasure(&key().id()).await.unwrap();
    let answer = replay
        .service
        .handle(signed("GET", &path("account"), vec![], None, NOW + 2000))
        .await;
    status(&answer, 503);
    assert_eq!(value(&answer)["code"], "unavailable");
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert_eq!(alice_account(&replay).await, before);
    assert_eq!(replay.marks.read(&key().id()).await.unwrap(), mark);
    assert_eq!(replay.marks.erasure(&key().id()).await.unwrap(), erased);
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_discovery_covered_older_mark_refuses_without_cleanup() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (_, first) = create(&replay, NOW, 74).await;
    let mark_path = replay
        .key_dir()
        .join("accounts")
        .join("marks")
        .join(key().id());
    let old_mark = std::fs::read(&mark_path).unwrap();
    erase(&replay, first, None, NOW + 1000).await;
    let (_, current) = create(&replay, NOW + 2000, 75).await;
    assert!(current > first);
    std::fs::write(&mark_path, &old_mark).unwrap();
    let reopened = MarkStore::open(replay.key_dir()).unwrap();
    assert!(
        matches!(reopened.read(&key().id()).await.unwrap(), MarkRead::Mark(mark) if mark.created_at_ms == first)
    );
    let service = pubky_dispatch::service::Service::new(
        ORIGIN.into(),
        replay.db.service_store(),
        replay.keys.clone(),
        reopened.clone(),
        replay.time.clone(),
        pubky_dispatch::limits::Limits::default(),
    );
    let before = alice_account(&replay).await;
    let erased = replay.marks.erasure(&key().id()).await.unwrap();
    let answer = service
        .handle(signed("GET", &path("account"), vec![], None, NOW + 2000))
        .await;
    status(&answer, 503);
    assert_eq!(value(&answer)["code"], "unavailable");
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert_eq!(alice_account(&replay).await, before);
    assert_eq!(std::fs::read(&mark_path).unwrap(), old_mark);
    assert_eq!(replay.marks.erasure(&key().id()).await.unwrap(), erased);
    replay.db.drop_database().await.unwrap();
}

async fn staged_lifetimes() -> Option<(Replay, Enrollment, u64, u64, Vec<u8>)> {
    let replay = support::replay().await?;
    let (_, first) = create(&replay, NOW, 81).await;
    let mark_path = replay
        .key_dir()
        .join("accounts")
        .join("marks")
        .join(key().id());
    let first_mark = std::fs::read(mark_path).unwrap();
    sql(
        &replay,
        "CREATE TABLE prior_account AS TABLE accounts; DELETE FROM accounts",
    )
    .await;
    let observation = discover(&replay, NOW + 1000).await;
    assert_eq!(
        AccountObservationBody::from_json(&observation.body)
            .unwrap()
            .association,
        AccountAssociation::Mark
    );
    let takeover = make_enrollment(
        EnrollmentIntent::Takeover {
            created: first,
            observation,
        },
        82,
    );
    let answer = replay
        .service
        .handle(enrollment_request(&takeover, NOW + 1000))
        .await;
    status(&answer, 200);
    let current = parse_rfc3339(value(&answer)["created"].as_str().unwrap()).unwrap();
    assert!(current > first);
    Some((replay, takeover, first, current, first_mark))
}

fn service_with_restored_mark(replay: &Replay, bytes: &[u8]) -> pubky_dispatch::service::Service {
    let mark_path = replay
        .key_dir()
        .join("accounts")
        .join("marks")
        .join(key().id());
    std::fs::write(mark_path, bytes).unwrap();
    pubky_dispatch::service::Service::new(
        ORIGIN.into(),
        replay.db.service_store(),
        replay.keys.clone(),
        MarkStore::open(replay.key_dir()).unwrap(),
        replay.time.clone(),
        pubky_dispatch::limits::Limits::default(),
    )
}

#[tokio::test]
async fn test_account_association_existing_does_not_apply_to_superseded_sql() {
    let Some((replay, _, first, current, _)) = staged_lifetimes().await else {
        return;
    };
    sql(
        &replay,
        "DELETE FROM accounts; INSERT INTO accounts SELECT * FROM prior_account",
    )
    .await;
    let before = alice_account(&replay).await.unwrap();
    assert_eq!(before.created_at_ms, first);
    let mark = replay.marks.read(&key().id()).await.unwrap();
    assert!(matches!(mark, MarkRead::Mark(mark) if mark.created_at_ms == current));
    let enrollment = make_enrollment(EnrollmentIntent::Existing { created: current }, 83);
    replay.clock.set_wall_ms(NOW + 2000);
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW + 2000))
        .await;
    status_code(&answer, 404, "not_found");
    assert_eq!(value(&answer)["current"]["hosted"], false);
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert_eq!(alice_account(&replay).await, Some(before));
    assert_eq!(replay.marks.read(&key().id()).await.unwrap(), mark);
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_association_newer_sql_binds_ordinary_requests() {
    let Some((replay, _, first, current, first_mark)) = staged_lifetimes().await else {
        return;
    };
    let service = service_with_restored_mark(&replay, &first_mark);
    let reopened = MarkStore::open(replay.key_dir()).unwrap();
    assert!(
        matches!(reopened.read(&key().id()).await.unwrap(), MarkRead::Mark(mark) if mark.created_at_ms == first)
    );
    let before = alice_account(&replay).await.unwrap();
    assert_eq!(before.created_at_ms, current);
    replay.clock.set_wall_ms(NOW + 2000);
    let answer = service
        .handle(signed(
            "GET",
            &path("apps"),
            vec![],
            Some(current),
            NOW + 2000,
        ))
        .await;
    status_code(&answer, 503, "recovery_required");
    assert_eq!(value(&answer)["current"]["reason"], "mark_lost");
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert_eq!(alice_account(&replay).await, Some(before));
    assert_eq!(
        std::fs::read(
            replay
                .key_dir()
                .join("accounts")
                .join("marks")
                .join(key().id())
        )
        .unwrap(),
        first_mark
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_association_newer_sql_keeps_its_exact_receipt() {
    let Some((replay, takeover, first, current, first_mark)) = staged_lifetimes().await else {
        return;
    };
    let service = service_with_restored_mark(&replay, &first_mark);
    let reopened = MarkStore::open(replay.key_dir()).unwrap();
    assert!(
        matches!(reopened.read(&key().id()).await.unwrap(), MarkRead::Mark(mark) if mark.created_at_ms == first)
    );
    let before = alice_account(&replay).await.unwrap();
    assert_eq!(before.created_at_ms, current);
    replay.clock.set_wall_ms(NOW + 600_000);
    let answer = service
        .handle(enrollment_request(&takeover, NOW + 600_000))
        .await;
    status(&answer, 200);
    assert_eq!(value(&answer)["created"], rfc3339(current));
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert_eq!(alice_account(&replay).await, Some(before));
    assert_eq!(
        std::fs::read(
            replay
                .key_dir()
                .join("accounts")
                .join("marks")
                .join(key().id())
        )
        .unwrap(),
        first_mark
    );
    replay.db.drop_database().await.unwrap();
}

async fn retained_lifetimes()
-> Option<(Replay, pubky_dispatch_core::records::IdentityDoc, u64, u64)> {
    retained_lifetimes_with_mark(false).await
}

async fn retained_lifetimes_with_mark(
    activate_mark: bool,
) -> Option<(Replay, pubky_dispatch_core::records::IdentityDoc, u64, u64)> {
    use pubky_dispatch_core::records::{IdentityBody, IdentityDoc, Inbox};
    let replay = support::replay().await?;
    let observation = discover(&replay, NOW).await;
    let service_key = observation
        .verify(&key().public(), ORIGIN)
        .unwrap()
        .body()
        .service_key;
    let mut body = IdentityBody::first(
        key().public(),
        [12; 16],
        Inbox::new(ORIGIN, service_key),
        IdentityPolicy::default(),
    );
    body.version = 8;
    body.generation = 8;
    body.recovery_from = Some(7);
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: [41; 16],
        distrust_from: NOW - 2000,
    });
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: [44; 16],
        distrust_from: NOW - 1000,
    });
    let doc = IdentityDoc::sign(&key(), body).unwrap();
    let mut initial = make_enrollment(EnrollmentIntent::Create { observation }, 91)
        .body()
        .clone();
    initial.identity_doc = Some(doc.signed().clone());
    initial.revoked_apps = Some(vec![[41; 16]]);
    let initial = Enrollment::sign(&key(), initial).unwrap();
    let answer = replay
        .service
        .handle(enrollment_request(&initial, NOW))
        .await;
    status(&answer, 200);
    let first = parse_rfc3339(value(&answer)["created"].as_str().unwrap()).unwrap();
    replay.clock.set_wall_ms(NOW + 2000);
    let mut existing = make_enrollment(EnrollmentIntent::Existing { created: first }, 92)
        .body()
        .clone();
    existing.revoked_apps = Some(vec![[42; 16]]);
    let existing = Enrollment::sign(&key(), existing).unwrap();
    status(
        &replay
            .service
            .handle(enrollment_request(&existing, NOW + 2000))
            .await,
        200,
    );
    let original = alice_account(&replay).await.unwrap();
    assert_eq!(original.identity_doc.as_ref(), Some(doc.signed()));
    assert_eq!(
        (original.generation, original.stamped_time_ms),
        (8, NOW + 2000)
    );
    sql(&replay, "CREATE TABLE prior_account AS TABLE accounts; CREATE TABLE prior_kept AS TABLE kept_app_ids; CREATE TABLE prior_held AS TABLE held_revoked_apps; CREATE TABLE prior_receipts AS TABLE enrollment_answers; DELETE FROM accounts").await;
    let observation = discover(&replay, NOW + 3000).await;
    let takeover = make_enrollment(
        EnrollmentIntent::Takeover {
            created: first,
            observation,
        },
        93,
    );
    let answer = replay
        .service
        .handle(enrollment_request(&takeover, NOW + 3000))
        .await;
    status(&answer, 200);
    let current = parse_rfc3339(value(&answer)["created"].as_str().unwrap()).unwrap();
    assert!(current > first);
    if activate_mark {
        let first_doc = IdentityDoc::sign(
            &key(),
            IdentityBody::first(
                key().public(),
                [13; 16],
                Inbox::new(ORIGIN, service_key),
                IdentityPolicy::default(),
            ),
        )
        .unwrap();
        status(
            &replay
                .service
                .handle(delivered(&first_doc, current, NOW + 3000))
                .await,
            200,
        );
    }
    sql(&replay, "DELETE FROM accounts; INSERT INTO accounts SELECT * FROM prior_account; INSERT INTO kept_app_ids SELECT * FROM prior_kept; INSERT INTO held_revoked_apps SELECT * FROM prior_held; INSERT INTO enrollment_answers OVERRIDING SYSTEM VALUE SELECT * FROM prior_receipts").await;
    Some((replay, doc, first, current))
}

#[tokio::test]
async fn test_account_takeover_replaces_older_sql_with_recovery_requirement() {
    let Some((replay, doc, first, current)) = retained_lifetimes().await else {
        return;
    };
    let before = alice_account(&replay).await.unwrap();
    assert_eq!(before.created_at_ms, first);
    let MarkRead::Mark(mark) = replay.marks.read(&key().id()).await.unwrap() else {
        panic!("readable mark");
    };
    assert_eq!(
        (mark.created_at_ms, mark.generation, mark.seq),
        (current, 0, 0)
    );
    let observation = discover(&replay, NOW + 4000).await;
    let enrollment = make_enrollment(
        EnrollmentIntent::Takeover {
            created: current,
            observation,
        },
        91,
    );
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW + 4000))
        .await;
    status(&answer, 200);
    let created = parse_rfc3339(value(&answer)["created"].as_str().unwrap()).unwrap();
    assert!(created > current);
    assert!(support::header_text(&answer, header::HEAD).is_none());
    let held = alice_account(&replay).await.unwrap();
    assert_eq!(held.created_at_ms, created);
    assert_eq!(held.generation, 8);
    assert_eq!(held.identity_doc.as_ref(), Some(doc.signed()));
    assert!(held.stamped_time_ms >= before.stamped_time_ms);
    assert!(held.chain.is_none());
    let mut connection = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .unwrap();
    let requirement: String = sqlx::query_scalar("SELECT activation_requirement FROM accounts")
        .fetch_one(&mut connection)
        .await
        .unwrap();
    assert_eq!(requirement, "recovery");
    let receipts: i64 = sqlx::query_scalar("SELECT count(*) FROM enrollment_answers")
        .fetch_one(&mut connection)
        .await
        .unwrap();
    assert_eq!(receipts, 1);
    let proof: Option<Vec<u8>> = sqlx::query_scalar("SELECT identity_proof FROM accounts")
        .fetch_one(&mut connection)
        .await
        .unwrap();
    assert!(proof.is_none());
    let excluded: Vec<Vec<u8>> =
        sqlx::query_scalar("SELECT app_id FROM kept_app_ids ORDER BY app_id")
            .fetch_all(&mut connection)
            .await
            .unwrap();
    assert_eq!(excluded, vec![vec![41; 16], vec![42; 16], vec![44; 16]]);
    let metadata: Vec<(String, Option<i64>)> =
        sqlx::query_as("SELECT reason, at_ms FROM kept_app_ids ORDER BY app_id")
            .fetch_all(&mut connection)
            .await
            .unwrap();
    assert_eq!(
        metadata,
        vec![
            ("enrolled".into(), Some(NOW as i64)),
            ("enrolled".into(), Some(created as i64)),
            ("document".into(), None)
        ]
    );
    connection.close().await.unwrap();
    let answer = replay
        .service
        .handle(signed(
            "GET",
            &path("apps"),
            vec![],
            Some(created),
            NOW + 4000,
        ))
        .await;
    status_code(&answer, 503, "recovery_required");
    assert!(support::header_text(&answer, header::HEAD).is_none());
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_association_create_refuses_superseded_sql_with_binding_conflict() {
    let Some(replay) = support::replay().await else {
        return;
    };
    let (initial, first) = create(&replay, NOW, 91).await;
    let distinct_create = make_enrollment(initial.body().intent.clone(), 92);
    sql(
        &replay,
        "CREATE TABLE prior_account AS TABLE accounts; DELETE FROM accounts",
    )
    .await;
    let observation = discover(&replay, NOW + 1000).await;
    assert_eq!(
        AccountObservationBody::from_json(&observation.body)
            .unwrap()
            .association,
        AccountAssociation::Mark
    );
    let takeover = make_enrollment(
        EnrollmentIntent::Takeover {
            created: first,
            observation,
        },
        93,
    );
    let answer = replay
        .service
        .handle(enrollment_request(&takeover, NOW + 1000))
        .await;
    status(&answer, 200);
    let current = parse_rfc3339(value(&answer)["created"].as_str().unwrap()).unwrap();
    assert!(current > first);
    sql(
        &replay,
        "DELETE FROM accounts; INSERT INTO accounts SELECT * FROM prior_account",
    )
    .await;
    assert_eq!(alice_account(&replay).await.unwrap().created_at_ms, first);
    assert!(
        matches!(replay.marks.read(&key().id()).await.unwrap(), MarkRead::Mark(mark) if mark.created_at_ms == current && mark.generation == 0 && mark.seq == 0)
    );
    replay.clock.set_wall_ms(NOW + 2000);
    let answer = replay
        .service
        .handle(enrollment_request(&distinct_create, NOW + 2000))
        .await;
    status_code(&answer, 409, "conflict");
    assert_eq!(value(&answer)["current"], json!({"binding": "changed"}));
    replay.db.drop_database().await.unwrap();
}

async fn replacement_account() -> Option<(Replay, pubky_dispatch_core::records::IdentityDoc, u64)> {
    let (replay, doc, _, marked) = retained_lifetimes().await?;
    let observation = discover(&replay, NOW + 4000).await;
    let enrollment = make_enrollment(
        EnrollmentIntent::Takeover {
            created: marked,
            observation,
        },
        94,
    );
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW + 4000))
        .await;
    status(&answer, 200);
    let created = parse_rfc3339(value(&answer)["created"].as_str().unwrap()).unwrap();
    Some((replay, doc, created))
}

fn delivered(
    doc: &pubky_dispatch_core::records::IdentityDoc,
    created: u64,
    at: u64,
) -> DispatchRequest {
    let body = http::IdentityDelivery {
        identity: doc.signed().clone(),
        prev: None,
    }
    .to_json();
    signed("PUT", &path("identity"), body, Some(created), at)
}

#[tokio::test]
async fn test_account_activation_requirement_survives_restart_and_receipt_eviction() {
    let Some((replay, doc, created)) = replacement_account().await else {
        return;
    };
    sql(&replay, "DELETE FROM enrollment_answers").await;
    let reopened = pubky_dispatch::service::Service::new(
        ORIGIN.into(),
        replay.db.service_store(),
        replay.keys.clone(),
        MarkStore::open(replay.key_dir()).unwrap(),
        replay.time.clone(),
        pubky_dispatch::limits::Limits::default(),
    );
    let before = alice_account(&replay).await.unwrap();
    let retry = reopened.handle(delivered(&doc, created, NOW + 4000)).await;
    status(&retry, 503);
    assert_eq!(value(&retry)["code"], "recovery_required");
    assert!(support::header_text(&retry, header::HEAD).is_none());
    for (method, route) in [
        ("GET", "apps"),
        ("POST", "recovery/upload"),
        ("POST", "import"),
        ("POST", "import/activate"),
        ("POST", "unfreeze"),
    ] {
        let answer = reopened
            .handle(signed(
                method,
                &path(route),
                b"{}".to_vec(),
                Some(created),
                NOW + 4000,
            ))
            .await;
        status(&answer, 503);
        assert_eq!(value(&answer)["code"], "recovery_required");
        assert!(support::header_text(&answer, header::HEAD).is_none());
    }
    assert_eq!(alice_account(&replay).await, Some(before));
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_activation_requires_higher_version_and_generation() {
    use pubky_dispatch_core::records::{AccountActivation, IdentityDoc};
    let Some((replay, doc, created)) = replacement_account().await else {
        return;
    };
    // This account's ordinary requests cannot cover its mark. Only its authorized
    // higher-generation delivery can use the final slot.
    seed_staged_history(&replay, 1023).await;
    let before = alice_account(&replay).await.unwrap();
    let mut body = doc.body().clone();
    body.generation = 9;
    body.recovery_from = Some(8);
    let same_version = IdentityDoc::sign(&key(), body.clone()).unwrap();
    let answer = replay
        .service
        .handle(delivered(&same_version, created, NOW + 4000))
        .await;
    status(&answer, 409);
    assert_eq!(value(&answer)["code"], "stale_identity");
    assert_eq!(alice_account(&replay).await, Some(before.clone()));
    body.version = 9;
    body.generation = 8;
    body.recovery_from = Some(7);
    let same_generation = IdentityDoc::sign(&key(), body.clone()).unwrap();
    let answer = replay
        .service
        .handle(delivered(&same_generation, created, NOW + 4000))
        .await;
    status(&answer, 503);
    assert_eq!(value(&answer)["code"], "recovery_required");
    assert_eq!(alice_account(&replay).await, Some(before));
    body.generation = 9;
    body.recovery_from = Some(8);
    let higher = IdentityDoc::sign(&key(), body).unwrap();
    let answer = replay
        .service
        .handle(delivered(&higher, created, NOW + 4000))
        .await;
    status(&answer, 200);
    assert!(support::header_text(&answer, header::HEAD).is_some());
    let after = alice_account(&replay).await.unwrap();
    assert_eq!(after.state_version, 1024);
    assert_eq!(after.activation, AccountActivation::Ordinary);
    assert_eq!(after.generation, 9);
    assert!(after.chain.is_some());
    assert_eq!(after.identity_doc.as_ref(), Some(higher.signed()));
    status(
        &replay
            .service
            .handle(signed(
                "GET",
                &path("apps"),
                vec![],
                Some(created),
                NOW + 4000,
            ))
            .await,
        200,
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_association_newer_sql_recovery_replaces_exact_older_mark() {
    use pubky_dispatch_core::records::{IdentityBody, IdentityDoc, Inbox};
    let Some((replay, _, first, current, first_mark)) = staged_lifetimes().await else {
        return;
    };
    let observation = discover(&replay, NOW + 2000).await;
    let service_key = observation
        .verify(&key().public(), ORIGIN)
        .unwrap()
        .body()
        .service_key;
    let service = service_with_restored_mark(&replay, &first_mark);
    let before = MarkStore::open(replay.key_dir())
        .unwrap()
        .read(&key().id())
        .await
        .unwrap();
    assert!(matches!(before, MarkRead::Mark(mark) if mark.created_at_ms == first));
    let mut body = IdentityBody::first(
        key().public(),
        [12; 16],
        Inbox::new(ORIGIN, service_key),
        IdentityPolicy::default(),
    );
    body.version = 2;
    body.generation = 2;
    body.recovery_from = Some(1);
    let doc = IdentityDoc::sign(&key(), body).unwrap();
    let answer = service.handle(delivered(&doc, current, NOW + 2000)).await;
    status(&answer, 200);
    assert!(support::header_text(&answer, header::HEAD).is_some());
    let MarkRead::Mark(mark) = MarkStore::open(replay.key_dir())
        .unwrap()
        .read(&key().id())
        .await
        .unwrap()
    else {
        panic!("readable mark");
    };
    assert_eq!((mark.created_at_ms, mark.generation), (current, 2));
    status(
        &service
            .handle(signed(
                "GET",
                &path("apps"),
                vec![],
                Some(current),
                NOW + 2000,
            ))
            .await,
        200,
    );
    replay.db.drop_database().await.unwrap();
}

async fn marked_lifetime_with_older_sql() -> Option<(Replay, u64, u64)> {
    let (replay, retained, older, current) = retained_lifetimes_with_mark(true).await?;
    let row = alice_account(&replay).await.unwrap();
    assert_eq!(row.created_at_ms, older);
    assert_eq!(row.identity_doc.as_ref(), Some(retained.signed()));
    assert!(
        matches!(replay.marks.read(&key().id()).await.unwrap(), MarkRead::Mark(mark) if mark.created_at_ms == current && mark.generation == 1)
    );
    Some((replay, older, current))
}

#[tokio::test]
async fn test_account_association_erasure_deletes_physical_older_sql() {
    let Some((replay, _, current)) = marked_lifetime_with_older_sql().await else {
        return;
    };
    let answer = replay
        .service
        .handle(signed(
            "POST",
            &path("erase"),
            http::erase_body(Some(current), None),
            Some(current),
            NOW + 3000,
        ))
        .await;
    status(&answer, 200);
    assert_eq!(value(&answer)["erased"], true);
    assert!(alice_account(&replay).await.is_none());
    assert_eq!(
        replay.marks.read(&key().id()).await.unwrap(),
        MarkRead::Missing
    );
    assert!(replay.marks.erasure(&key().id()).await.unwrap().is_some());
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_association_erasure_preserves_older_sql_on_delete_failure() {
    let Some((replay, _, current)) = marked_lifetime_with_older_sql().await else {
        return;
    };
    let before = alice_account(&replay).await;
    let marked = replay.marks.read(&key().id()).await.unwrap();
    sql(&replay, "CREATE FUNCTION reject_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'delete unavailable'; END $$; CREATE TRIGGER reject_delete BEFORE DELETE ON accounts FOR EACH ROW EXECUTE FUNCTION reject_delete()").await;
    let request = || {
        signed(
            "POST",
            &path("erase"),
            http::erase_body(Some(current), None),
            Some(current),
            NOW + 3000,
        )
    };
    let answer = replay.service.handle(request()).await;
    status_code(&answer, 503, "unavailable");
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert_eq!(alice_account(&replay).await, before);
    assert_eq!(replay.marks.read(&key().id()).await.unwrap(), marked);
    assert!(replay.marks.erasure(&key().id()).await.unwrap().is_none());
    sql(&replay, "DROP TRIGGER reject_delete ON accounts").await;
    status(&replay.service.handle(request()).await, 200);
    assert!(alice_account(&replay).await.is_none());
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_enrollment_removed_app_stays_excluded_after_recovery() {
    use pubky_dispatch_core::records::{IdentityBody, IdentityDoc, Inbox, ListedApp, RemovedApp};
    let Some(replay) = support::replay().await else {
        return;
    };
    let observation = discover(&replay, NOW).await;
    let service_key = observation
        .verify(&key().public(), ORIGIN)
        .unwrap()
        .body()
        .service_key;
    let mut body = IdentityBody::first(
        key().public(),
        [12; 16],
        Inbox::new(ORIGIN, service_key),
        IdentityPolicy::default(),
    );
    body.removed.push(RemovedApp {
        app_id: [44; 16],
        distrust_from: NOW - 1000,
    });
    let initial = IdentityDoc::sign(&key(), body.clone()).unwrap();
    let mut enrollment = make_enrollment(EnrollmentIntent::Create { observation }, 95)
        .body()
        .clone();
    enrollment.identity_doc = Some(initial.signed().clone());
    let enrollment = Enrollment::sign(&key(), enrollment).unwrap();
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW))
        .await;
    status(&answer, 200);
    let created = parse_rfc3339(value(&answer)["created"].as_str().unwrap()).unwrap();
    body.version = 2;
    body.generation = 2;
    body.recovery_from = Some(1);
    body.removed.clear();
    let recovered = IdentityDoc::sign(&key(), body.clone()).unwrap();
    let delivery = http::IdentityDelivery {
        identity: recovered.signed().clone(),
        prev: Some(initial.hash()),
    };
    status(
        &replay
            .service
            .handle(signed(
                "PUT",
                &path("identity"),
                delivery.to_json(),
                Some(created),
                NOW,
            ))
            .await,
        200,
    );
    body.version = 3;
    body.apps.push(ListedApp {
        app_id: [44; 16],
        cert: [45; 32],
    });
    let relisted = IdentityDoc::sign(&key(), body).unwrap();
    let delivery = http::IdentityDelivery {
        identity: relisted.signed().clone(),
        prev: Some(recovered.hash()),
    };
    let before = alice_account(&replay).await;
    sql(&replay, "DELETE FROM enrollment_answers").await;
    let reopened = pubky_dispatch::service::Service::new(
        ORIGIN.into(),
        replay.db.service_store(),
        replay.keys.clone(),
        MarkStore::open(replay.key_dir()).unwrap(),
        replay.time.clone(),
        pubky_dispatch::limits::Limits::default(),
    );
    let answer = reopened
        .handle(signed(
            "PUT",
            &path("identity"),
            delivery.to_json(),
            Some(created),
            NOW,
        ))
        .await;
    status(&answer, 400);
    assert_eq!(value(&answer)["code"], "bad_request");
    // The refusal commits only its stamp: the reopened run's first, at the mark's time
    // floor (Dispatch wire 7.3, "Time base").
    let floor = match replay.marks.read(&key().id()).await.unwrap() {
        MarkRead::Mark(mark) => mark.time_floor_ms,
        other => panic!("no mark: {other:?}"),
    };
    assert_eq!(
        alice_account(&replay).await,
        before.map(|before| FoundAccount {
            stamped_time_ms: floor,
            stamped_by: reopened.run().id(),
            ..before
        })
    );
    let apps = reopened
        .handle(signed("GET", &path("apps"), vec![], Some(created), NOW))
        .await;
    status(&apps, 200);
    let value = value(&apps);
    let app = value["apps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|app| app["app_id"] == pubky_dispatch_core::enc::zbase32_encode(&[44; 16]))
        .unwrap();
    assert_eq!(app["current"], false);
    assert!(app["revoked_at"].is_null());
    assert!(app["departed_at"].is_null());
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_takeover_failed_commit_keeps_older_sql() {
    let Some((replay, _, first, marked)) = retained_lifetimes().await else {
        return;
    };
    let before = alice_account(&replay).await;
    let observation = discover(&replay, NOW + 4000).await;
    let enrollment = make_enrollment(
        EnrollmentIntent::Takeover {
            created: marked,
            observation,
        },
        96,
    );
    sql(&replay, "CREATE FUNCTION reject_creation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'creation unavailable'; END $$; CREATE CONSTRAINT TRIGGER reject_creation AFTER INSERT ON accounts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_creation()").await;
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW + 4000))
        .await;
    status_code(&answer, 503, "unavailable");
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert_eq!(alice_account(&replay).await, before);
    let MarkRead::Mark(mark) = replay.marks.read(&key().id()).await.unwrap() else {
        panic!("readable mark");
    };
    assert_eq!(mark.created_at_ms, NOW + 4000);
    assert!(mark.created_at_ms > marked && marked > first);
    sql(&replay, "DROP TRIGGER reject_creation ON accounts").await;
    let retry = replay
        .service
        .handle(enrollment_request(&enrollment, NOW + 4000))
        .await;
    status_code(&retry, 409, "conflict");
    assert_eq!(value(&retry)["current"], json!({"binding":"changed"}));
    assert_eq!(alice_account(&replay).await, before);
    let observation = discover(&replay, NOW + 5000).await;
    let distinct = make_enrollment(
        EnrollmentIntent::Takeover {
            created: mark.created_at_ms,
            observation,
        },
        97,
    );
    status(
        &replay
            .service
            .handle(enrollment_request(&distinct, NOW + 5000))
            .await,
        200,
    );
    assert_eq!(
        alice_account(&replay).await.unwrap().activation,
        pubky_dispatch_core::records::AccountActivation::Recovery
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_activation_failed_recovery_commit_keeps_requirement() {
    use pubky_dispatch_core::records::{AccountActivation, IdentityDoc};
    let Some((replay, doc, created)) = replacement_account().await else {
        return;
    };
    let before = alice_account(&replay).await;
    let marked = replay.marks.read(&key().id()).await.unwrap();
    let mut body = doc.body().clone();
    body.version = 9;
    body.generation = 9;
    body.recovery_from = Some(8);
    let recovered = IdentityDoc::sign(&key(), body).unwrap();
    sql(&replay, "CREATE FUNCTION reject_recovery() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.activation_requirement = 'ordinary' THEN RAISE EXCEPTION 'recovery unavailable'; END IF; RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER reject_recovery AFTER UPDATE ON accounts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_recovery()").await;
    let answer = replay
        .service
        .handle(delivered(&recovered, created, NOW + 4000))
        .await;
    status_code(&answer, 503, "unavailable");
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert_eq!(alice_account(&replay).await, before);
    assert_eq!(replay.marks.read(&key().id()).await.unwrap(), marked);
    sql(&replay, "DROP TRIGGER reject_recovery ON accounts").await;
    status(
        &replay
            .service
            .handle(delivered(&recovered, created, NOW + 4000))
            .await,
        200,
    );
    assert_eq!(
        alice_account(&replay).await.unwrap().activation,
        AccountActivation::Ordinary
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_takeover_committed_without_answer_retries_after_restart() {
    let Some((replay, doc, _, marked)) = retained_lifetimes().await else {
        return;
    };
    let observation = discover(&replay, NOW + 4000).await;
    let enrollment = make_enrollment(
        EnrollmentIntent::Takeover {
            created: marked,
            observation,
        },
        111,
    );
    let request = enrollment_request(&enrollment, NOW + 4000);
    let exact_body = request.body.clone();
    let exact_headers = request.headers.clone();
    drop(replay.service.handle(request).await);
    let committed = alice_account(&replay).await.unwrap();
    assert!(committed.created_at_ms > marked, "replacement committed");
    assert_eq!(
        committed.activation,
        pubky_dispatch_core::records::AccountActivation::Recovery
    );
    assert_eq!(committed.identity_doc.as_ref(), Some(doc.signed()));
    let mark = replay.marks.read(&key().id()).await.unwrap();
    assert!(matches!(mark, MarkRead::Mark(mark) if mark.created_at_ms == committed.created_at_ms));
    let mut connection = sqlx::PgConnection::connect_with(replay.db.options())
        .await
        .unwrap();
    let receipts: Vec<Value> = sqlx::query_scalar("SELECT to_jsonb(e) FROM enrollment_answers e")
        .fetch_all(&mut connection)
        .await
        .unwrap();
    assert_eq!(receipts.len(), 1, "committed exact enrollment receipt");
    let restarted = replay.restarted_with(pubky_dispatch::limits::Limits::default());
    let retry = enrollment_request(&enrollment, NOW + 4000);
    assert_eq!(retry.body, exact_body);
    assert_eq!(retry.headers, exact_headers);
    let answer = restarted.handle(retry).await;
    status(&answer, 200);
    assert_eq!(value(&answer)["created"], rfc3339(committed.created_at_ms));
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert_eq!(alice_account(&replay).await, Some(committed));
    assert_eq!(replay.marks.read(&key().id()).await.unwrap(), mark);
    let after: Vec<Value> = sqlx::query_scalar("SELECT to_jsonb(e) FROM enrollment_answers e")
        .fetch_all(&mut connection)
        .await
        .unwrap();
    assert_eq!(after, receipts);
    connection.close().await.unwrap();
    replay.db.drop_database().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn test_account_recovery_committed_before_older_mark_write_failure() {
    use pubky_dispatch_core::records::{IdentityBody, IdentityDoc, Inbox};
    use std::os::unix::fs::PermissionsExt;
    let Some((replay, _, first, current, first_mark)) = staged_lifetimes().await else {
        return;
    };
    let service_key = discover(&replay, NOW + 2000)
        .await
        .verify(&key().public(), ORIGIN)
        .unwrap()
        .body()
        .service_key;
    let service = service_with_restored_mark(&replay, &first_mark);
    let marks = MarkStore::open(replay.key_dir()).unwrap();
    let old_mark = marks.read(&key().id()).await.unwrap();
    assert!(matches!(old_mark, MarkRead::Mark(mark) if mark.created_at_ms == first));
    let mut body = IdentityBody::first(
        key().public(),
        [12; 16],
        Inbox::new(ORIGIN, service_key),
        IdentityPolicy::default(),
    );
    body.version = 2;
    body.generation = 2;
    body.recovery_from = Some(1);
    let doc = IdentityDoc::sign(&key(), body.clone()).unwrap();
    let pause = service.pause_next_mark_move();
    let directory = replay.key_dir().join("accounts").join("marks");
    let permissions = std::fs::metadata(&directory).unwrap().permissions();
    let (answer, committed) = tokio::join!(
        Box::pin(service.handle(delivered(&doc, current, NOW + 2000))),
        async {
            tokio::time::timeout(std::time::Duration::from_secs(10), pause.reached())
                .await
                .unwrap();
            let committed = alice_account(&replay).await.unwrap();
            assert_eq!(committed.created_at_ms, current);
            assert_eq!(
                committed.generation, 2,
                "recovery SQL is durable before mark replacement"
            );
            assert_eq!(committed.identity_doc.as_ref(), Some(doc.signed()));
            assert!(committed.chain.is_some());
            assert_eq!(marks.read(&key().id()).await.unwrap(), old_mark);
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
            pause.release();
            committed
        }
    );
    std::fs::set_permissions(&directory, permissions).unwrap();
    status(&answer, 503);
    assert_eq!(value(&answer)["code"], "unavailable");
    assert!(support::header_text(&answer, header::HEAD).is_none());
    assert_eq!(alice_account(&replay).await, Some(committed));
    assert_eq!(marks.read(&key().id()).await.unwrap(), old_mark);
    let ordinary = service
        .handle(signed(
            "GET",
            &path("apps"),
            vec![],
            Some(current),
            NOW + 2000,
        ))
        .await;
    status(&ordinary, 503);
    assert_eq!(value(&ordinary)["code"], "recovery_required");
    assert_eq!(value(&ordinary)["current"]["reason"], "mark_lost");
    assert!(support::header_text(&ordinary, header::HEAD).is_none());
    body.version = 3;
    body.generation = 3;
    body.recovery_from = Some(2);
    let next = IdentityDoc::sign(&key(), body).unwrap();
    let recovered = service.handle(delivered(&next, current, NOW + 2000)).await;
    status(&recovered, 200);
    assert!(support::header_text(&recovered, header::HEAD).is_some());
    assert!(
        matches!(MarkStore::open(replay.key_dir()).unwrap().read(&key().id()).await.unwrap(), MarkRead::Mark(mark) if mark.created_at_ms == current && mark.generation == 3)
    );
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_takeover_retried_after_a_key_change_moves_the_mark_to_the_new_key() {
    // A takeover committed, its answer lost; the operator changes the service key; the same
    // enrollment again is answered with the new key, which the signer pins. The account
    // requires recovery activation, and its mark's key signs every later answer there, so
    // the mark takes the new key too (Dispatch wire 3.7, 7.3 Tables 2 and 3).
    let Some((mut replay, _, _, marked)) = retained_lifetimes().await else {
        return;
    };
    let observation = discover(&replay, NOW + 4000).await;
    let enrollment = make_enrollment(
        EnrollmentIntent::Takeover {
            created: marked,
            observation,
        },
        112,
    );
    drop(
        replay
            .service
            .handle(enrollment_request(&enrollment, NOW + 4000))
            .await,
    );
    let committed = alice_account(&replay).await.unwrap();
    assert_eq!(
        committed.activation,
        pubky_dispatch_core::records::AccountActivation::Recovery
    );
    let incoming = replay.change_service_key(pubky_dispatch::limits::Limits::default());
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW + 4000))
        .await;
    status(&answer, 200);
    assert_eq!(
        value(&answer)["service_key"],
        json!(pubky_dispatch_core::enc::b64(&incoming))
    );
    let MarkRead::Mark(mark) = replay.marks.read(&key().id()).await.unwrap() else {
        panic!("readable mark");
    };
    assert_eq!(mark.created_at_ms, committed.created_at_ms);
    assert_eq!(mark.key, incoming);
    replay.db.drop_database().await.unwrap();
}

/// An account requiring recovery activation, created by a takeover, beside an older
/// unassociated mark restored from before it, on the service key the takeover replaced:
/// the replay, the takeover, the older mark's bytes and creation, and the account's.
async fn recovery_beside_an_older_mark_after_a_key_change()
-> Option<(Replay, Enrollment, Vec<u8>, u64, u64)> {
    let (mut replay, _, _, marked) = retained_lifetimes().await?;
    let mark_path = replay
        .key_dir()
        .join("accounts")
        .join("marks")
        .join(key().id());
    let older_mark = std::fs::read(&mark_path).unwrap();
    let observation = discover(&replay, NOW + 4000).await;
    let takeover = make_enrollment(
        EnrollmentIntent::Takeover {
            created: marked,
            observation,
        },
        113,
    );
    let answer = replay
        .service
        .handle(enrollment_request(&takeover, NOW + 4000))
        .await;
    status(&answer, 200);
    let current = parse_rfc3339(value(&answer)["created"].as_str().unwrap()).unwrap();
    assert!(current > marked);
    let committed = alice_account(&replay).await.unwrap();
    assert_eq!(
        (committed.created_at_ms, committed.activation),
        (
            current,
            pubky_dispatch_core::records::AccountActivation::Recovery
        )
    );
    std::fs::write(&mark_path, &older_mark).unwrap();
    replay.marks = MarkStore::open(replay.key_dir()).unwrap();
    replay.change_service_key(pubky_dispatch::limits::Limits::default());
    let MarkRead::Mark(mark) = replay.marks.read(&key().id()).await.unwrap() else {
        panic!("readable mark");
    };
    assert_eq!(mark.created_at_ms, marked);
    Some((replay, takeover, older_mark, marked, current))
}

/// The mark's file still holds `older_mark`, its key included, and reads with its creation.
async fn older_mark_unchanged(replay: &Replay, older_mark: &[u8], older: u64) {
    let mark_path = replay
        .key_dir()
        .join("accounts")
        .join("marks")
        .join(key().id());
    let MarkRead::Mark(mark) = MarkStore::open(replay.key_dir())
        .unwrap()
        .read(&key().id())
        .await
        .unwrap()
    else {
        panic!("readable mark");
    };
    assert_eq!(mark.created_at_ms, older);
    assert_eq!(std::fs::read(mark_path).unwrap(), older_mark);
}

#[tokio::test]
async fn test_account_recovery_enrollment_after_a_key_change_leaves_an_older_mark() {
    // Dispatch account binding 3.2, Dispatch wire 7.3 Table 3: an enrollment at the newer
    // account never sets the older unassociated mark's key.
    let Some((replay, _, older_mark, older, current)) =
        recovery_beside_an_older_mark_after_a_key_change().await
    else {
        return;
    };
    let enrollment = make_enrollment(EnrollmentIntent::Existing { created: current }, 114);
    replay.clock.set_wall_ms(NOW + 5000);
    let answer = replay
        .service
        .handle(enrollment_request(&enrollment, NOW + 5000))
        .await;
    status(&answer, 200);
    assert_eq!(value(&answer)["created"], rfc3339(current));
    assert!(support::header_text(&answer, header::HEAD).is_none());
    older_mark_unchanged(&replay, &older_mark, older).await;
    replay.db.drop_database().await.unwrap();
}

#[tokio::test]
async fn test_account_recovery_takeover_retry_after_a_key_change_leaves_an_older_mark() {
    // Dispatch account binding 3.2, Dispatch wire 7.3 Table 3: a receipt retry at the newer
    // account never sets the older unassociated mark's key.
    let Some((replay, takeover, older_mark, older, current)) =
        recovery_beside_an_older_mark_after_a_key_change().await
    else {
        return;
    };
    replay.clock.set_wall_ms(NOW + 5000);
    let answer = replay
        .service
        .handle(enrollment_request(&takeover, NOW + 5000))
        .await;
    status(&answer, 200);
    assert_eq!(value(&answer)["created"], rfc3339(current));
    assert!(support::header_text(&answer, header::HEAD).is_none());
    older_mark_unchanged(&replay, &older_mark, older).await;
    replay.db.drop_database().await.unwrap();
}
