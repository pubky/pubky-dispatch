//! The scripted Dispatch's reads and forgotten deletes, as the service answers.

use super::*;

#[tokio::test]
async fn test_scripted_qualifying_child_bypasses_corrupt_parent() {
    Box::pin(scripted_corrupt_parent(true)).await;
}

#[tokio::test]
async fn test_scripted_corrupt_parent_refuses_only_its_item() {
    Box::pin(scripted_corrupt_parent(false)).await;
}

async fn scripted_corrupt_parent(prove_child: bool) {
    use crate::client::answers::{RecoveryUpload, UploadedOp};
    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;
    let target = s.target("shared");
    let key = writer
        .put_record(&target, &value(&["one"]), vec![])
        .await
        .unwrap()
        .key;
    let original = writer.client.record(&key).await.unwrap().view;
    let op = writer
        .record_op(&target, Some(&value(&["one", "competing"])), vec![])
        .await
        .unwrap();
    let competing = writer.sign_ops(vec![op], None).unwrap();
    put_items(&mut writer, &target, &["one", "two"]).await;
    let child = writer.client.record(&key).await.unwrap().view;
    let other_key = writer
        .put_record(&s.target("other"), &value(&["three"]), vec![])
        .await
        .unwrap()
        .key;
    let other = writer.client.record(&other_key).await.unwrap().view;
    let lost = s.w.dispatch.identity_doc().unwrap().signed().clone();
    lose_service(&s, 1);
    reader.refresh_identity().await.unwrap();
    reader.follow_provider().await.unwrap();
    let mut repeat = UploadedOp {
        op: child.op.clone(),
        cert: child.cert,
        proof: None,
    };
    let mut upload = RecoveryUpload {
        lost_identity: Some(lost),
        records: vec![
            UploadedOp {
                op: original.op,
                cert: original.cert,
                proof: original.proof,
            },
            repeat.clone(),
        ],
        ..RecoveryUpload::default()
    };
    reader.client.recovery_upload(&upload, false).await.unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        let parent = held.parent_copy.as_mut().unwrap();
        if prove_child {
            parent.cert.sig.clear();
        } else {
            held.proved_parent = Some([89; 32]);
        }
    }
    if prove_child {
        repeat.proof = child.proof;
    } else {
        repeat.op = competing.ops()[0].signed().clone();
    }
    upload.records = vec![
        repeat,
        UploadedOp {
            op: other.op.clone(),
            cert: other.cert,
            proof: None,
        },
    ];
    let changes = reader
        .client
        .recovery_upload(&upload, false)
        .await
        .unwrap()
        .result
        .unwrap();
    assert_eq!(changes.unverified, u64::from(!prove_child));
    assert_eq!(
        reader.client.record(&other_key).await.unwrap().view.op,
        other.op
    );
    let held = s.w.dispatch.record(&key).unwrap();
    assert_eq!(held.op, child.op);
    assert!(changes.divergent.is_empty());
    assert_eq!(held.uploaded, Some(prove_child));
    assert!(held.parent_copy.is_none());
}

// -------------------------------------------------------------------------------------
// The scripted Dispatch's record and claim reads, as the service answers them
// (`crates/pubky-dispatch/src/service/records.rs`, `claims.rs`; Dispatch wire 7.4.8, 7.4.9)

/// A `GET` of `rest` at alice's scripted Dispatch from her app `app`, `None` for the signer:
/// the status, the error code, and whether the answer carries the head.
fn scripted_get(s: &Setup, app: Option<[u8; 16]>, rest: &str) -> (u16, Value, bool) {
    let (status, body, head) = scripted_answer(s, app, rest);
    (status, body["code"].clone(), head)
}

/// The body of a `GET` of `rest` that the scripted Dispatch answers `200`.
fn scripted_page(s: &Setup, app: Option<[u8; 16]>, rest: &str) -> Value {
    let (status, body, _) = scripted_answer(s, app, rest);
    assert_eq!(status, 200, "{body}");
    body
}

/// A `GET` of `rest` at alice's scripted Dispatch: the status, the body and whether the answer
/// carries the head.
fn scripted_answer(s: &Setup, app: Option<[u8; 16]>, rest: &str) -> (u16, Value, bool) {
    use crate::transport::Header;
    use pubky_dispatch_core::http::{self, RequestHeaders, RequestTarget, header};

    let path = format!("/v1/{}/{rest}", s.w.alice.id());
    let mut headers = vec![crate::transport::Header::new(
        pubky_dispatch_core::http::header::IDENTITY,
        &s.w.alice.id(),
    )];
    if let Some(app) = app {
        headers.push(crate::transport::Header::new(
            pubky_dispatch_core::http::header::APP,
            &pubky_dispatch_core::enc::zbase32_encode(&app),
        ));
    } else {
        let created = pubky_dispatch_core::time::rfc3339(s.w.dispatch.created());
        let fields = RequestHeaders {
            identity: s.w.alice.id(),
            timestamp: pubky_dispatch_core::time::rfc3339_seconds(s.w.clock.now_ms()),
            created: Some(created.clone()),
            ..RequestHeaders::default()
        };
        let signature = http::sign_request(
            &s.w.alice,
            &RequestTarget {
                method: "GET",
                path_and_query: &path,
                body: &[],
                origin: ORIGIN,
            },
            &fields,
        );
        headers.extend([
            Header::new(header::TIMESTAMP, &fields.timestamp),
            Header::new(header::CREATED, &created),
            Header::new(
                header::SIGNATURE,
                &pubky_dispatch_core::enc::b64(&signature),
            ),
        ]);
    }
    let response =
        s.w.dispatch
            .handle(&crate::transport::Request {
                method: "GET".into(),
                origin: ORIGIN.into(),
                path_and_query: path,
                headers,
                body: Vec::new(),
                timeout: crate::transport::TimeoutClass::Bulk,
            })
            .unwrap();
    let head = response
        .header(pubky_dispatch_core::http::header::HEAD)
        .is_some();
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    (response.status, body, head)
}

fn items_id(s: &Setup) -> String {
    pubky_dispatch_core::enc::b64(&items().id(&s.w.alice.public(), &s.w.alice.naming_key()))
}

#[tokio::test]
async fn test_scripted_records_by_key_needs_the_read_scope() {
    let s = Setup::new();
    let wallet = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    let key = phone_record(&s, &mut phone).await;
    let rest = format!("records/{key}");
    assert_eq!(
        scripted_get(&s, Some(phone.app_id()), &rest),
        (200, Value::Null, true)
    );
    // Refused with the head, as at the service.
    assert_eq!(
        scripted_get(&s, Some(wallet.app_id()), &rest),
        (403, json!("permission_missing"), true)
    );
}

#[tokio::test]
async fn test_scripted_records_signer_reads_none_and_an_app_without_a_record_is_refused_first() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let key = phone_record(&s, &mut phone).await;
    let by_key = format!("records/{key}");
    let list = format!("records?collection={}", items_id(&s));
    // The query is read before the caller: a parameter given twice is 400, the signer's
    // included.
    assert_eq!(
        scripted_get(&s, None, &format!("{list}&limit=1&limit=2")),
        (400, json!("bad_request"), true)
    );
    // The signer reads no records.
    for rest in [&by_key, &list] {
        assert_eq!(
            scripted_get(&s, None, rest),
            (403, json!("permission_missing"), true),
            "{rest}"
        );
    }
    // An own app the Dispatch holds no record for has no key its request verifies with: it
    // meets the first-call refusal at both reads, before the lock, so without the head, as
    // at the service (Dispatch wire 7.1, 7.2; `verify_own_app`). The phone's list shows the
    // record.
    let unknown = Some(app_keys("unknown").app_id_bytes());
    for rest in [&by_key, &list] {
        assert_eq!(
            scripted_get(&s, unknown, rest),
            (403, json!("not_current"), false),
            "{rest}"
        );
    }
    // A query given twice is the endpoint's to refuse, after that refusal.
    assert_eq!(
        scripted_get(&s, unknown, &format!("{list}&limit=1&limit=2")),
        (403, json!("not_current"), false)
    );
    let shown = scripted_page(&s, Some(phone.app_id()), &list)["records"]
        .as_array()
        .map(Vec::len);
    assert_eq!(shown, Some(1));
}

#[tokio::test]
async fn test_scripted_records_query_and_key_are_read_as_the_service_reads_them() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let key = phone_record(&s, &mut phone).await;
    let me = Some(phone.app_id());
    let id = items_id(&s);
    let refused = [
        "records".to_owned(),
        "records?after=AAAA".to_owned(),
        "records?collection=AAAA".to_owned(),
        format!("records?collection={id}&after=AAAA"),
        format!("records?collection={id}&after={key}="),
        format!("records?collection={id}&limit=+5"),
        format!("records?collection={id}&limit=0"),
        format!("records?collection={id}&limit=1001"),
        "records/AAAA".to_owned(),
        format!("records/{key}="),
        format!("records?collection={id}&collection={id}"),
        format!("records?collection={id}&limit=%zz"),
    ];
    for rest in &refused {
        assert_eq!(
            scripted_get(&s, me, rest),
            (400, json!("bad_request"), true),
            "{rest}"
        );
    }
    // Percent-decoded, as at the service.
    let escaped = id.replace('-', "%2D").replace('_', "%5F");
    for rest in [
        format!("records?collection={id}&limit=5"),
        format!("records?collection={id}&after={key}"),
        format!("records?collection={escaped}&limit=%35"),
    ] {
        assert_eq!(scripted_get(&s, me, &rest).0, 200, "{rest}");
    }
}

#[tokio::test]
async fn test_scripted_claims_query_is_read_as_the_service_reads_it() {
    let s = Setup::new();
    let phone = s.join("phone").await;
    let me = Some(phone.app_id());
    let key = pubky_dispatch_core::enc::b64(&CLAIM);
    for rest in [
        "claims?after=AAAA".to_owned(),
        format!("claims?after={key}="),
        "claims?limit=+5".to_owned(),
        "claims?limit=0".to_owned(),
        "claims?limit=1001".to_owned(),
        "claims?limit=5&limit=5".to_owned(),
        "claims?limit=%zz".to_owned(),
    ] {
        let refused = (400, json!("bad_request"), true);
        assert_eq!(scripted_get(&s, me, &rest), refused, "{rest}");
    }
    for rest in ["claims".to_owned(), format!("claims?after={key}&limit=%35")] {
        let page = scripted_page(&s, me, &rest);
        assert_eq!((&page["claims"], &page["next"]), (&json!([]), &json!(null)));
    }
}

#[tokio::test]
async fn test_scripted_records_list_after_compares_the_key_text() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let first = phone_record(&s, &mut phone).await;
    let target = s.target("n2");
    put_items(&mut phone, &target, &["b"]).await;
    let id = items().id(&s.w.alice.public(), &s.w.alice.naming_key());
    let all = phone.client.records(&id, None, None).await.unwrap();
    let keys: Vec<String> = all
        .records
        .iter()
        .map(|view| pubky_dispatch_core::enc::b64(&view.key))
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "by the key text, in ASCII order");
    // Exclusive: after the first key, only the second.
    let after = pubky_dispatch_core::enc::unb64_array::<32>(&keys[0]).unwrap();
    let page = phone.client.records(&id, Some(&after), None).await.unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(pubky_dispatch_core::enc::b64(&page.records[0].key), keys[1]);
    assert!(keys.contains(&first));
}

#[tokio::test]
async fn test_scripted_claims_read_needs_claims_read() {
    let s = Setup::new();
    let reader = s.join("phone").await;
    let tablet = s.join_with("tablet", &[Permission::ReplyAdd]).await;
    let claim = pubky_dispatch_core::enc::b64(&[9u8; 32]);
    let rest = format!("claims/{claim}");
    assert_eq!(
        scripted_get(&s, Some(reader.app_id()), &rest),
        (404, json!("not_found"), true)
    );
    assert_eq!(
        scripted_get(&s, Some(reader.app_id()), "claims/AAAA"),
        (400, json!("bad_request"), true)
    );
    // Without `claims.read`, and the signer, refused before the key is read.
    for app in [Some(tablet.app_id()), None] {
        for rest in [rest.as_str(), "claims/AAAA"] {
            assert_eq!(
                scripted_get(&s, app, rest),
                (403, json!("permission_missing"), true),
                "{app:?} {rest}"
            );
        }
    }
}

/// The peer Dispatch's `409 identity_needed` carries `known_version` beside `current`, as the
/// service's does (Dispatch wire 7.1, 7.6).
#[tokio::test]
async fn test_scripted_peer_identity_needed_carries_known_version() {
    let s = Setup::new();
    let wallet = s.join("wallet").await;
    let request = crate::transport::Request {
        method: "POST".into(),
        origin: PEER_ORIGIN.into(),
        path_and_query: format!("/v1/{}/inbox?apps_version=0", s.w.bob.id()),
        headers: vec![
            crate::transport::Header::new(
                pubky_dispatch_core::http::header::IDENTITY,
                &s.w.alice.id(),
            ),
            crate::transport::Header::new(
                pubky_dispatch_core::http::header::APP,
                &pubky_dispatch_core::enc::zbase32_encode(&wallet.app_id()),
            ),
        ],
        body: Vec::new(),
        timeout: crate::transport::TimeoutClass::Bulk,
    };
    let response = s.peer.transport().send(request).await.unwrap();
    assert_eq!(response.status, 409);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body["code"], json!("identity_needed"));
    assert_eq!(body["current"], json!({ "version": null }));
    assert_eq!(
        body.as_object().unwrap().get("known_version"),
        Some(&Value::Null)
    );
}

/// The feed's query, as the service reads it: decoded, a parameter given twice refused, and
/// `limit` and `wait` digits only in their ranges; the signer is refused first.
#[tokio::test]
async fn test_scripted_feed_query_is_read_as_the_service_reads_it() {
    let s = Setup::new();
    let phone = s.join("phone").await;
    let me = Some(phone.app_id());
    for rest in [
        "feed?after=1:0&after=1:1",
        "feed?limit=%zz",
        "feed?limit=+5",
        "feed?limit=0&wait=1",
        "feed?limit=501",
        "feed?wait=26",
        "feed?wait=+1",
    ] {
        assert_eq!(
            scripted_get(&s, me, rest),
            (400, json!("bad_request"), true),
            "{rest}"
        );
    }
    for rest in [
        "feed?limit=%35",
        "feed?limit=0",
        "feed?limit=500",
        "feed?after=1%3A0&wait=0",
    ] {
        assert_eq!(scripted_get(&s, me, rest).0, 200, "{rest}");
    }
    assert_eq!(
        scripted_get(&s, None, "feed?limit=1&limit=2"),
        (403, json!("permission_missing"), true)
    );
}

/// A page with no items, as the service answers it (Dispatch wire 7.4.4): no item, `next`
/// where the page starts, `more` when anything follows, the head and the cursor of any page,
/// and the reader's lagging mark kept.
#[tokio::test]
async fn test_scripted_feed_page_with_no_items_ends_where_it_starts() {
    let s = Setup::new();
    let phone = s.join("phone").await;
    let me = Some(phone.app_id());
    let generation = s.w.dispatch.lock().tip.generation;
    let last = s.w.dispatch.seq();
    let full = scripted_page(&s, me, "feed");
    s.w.dispatch
        .lock()
        .apps
        .get_mut(&phone.app_id())
        .unwrap()
        .lagging = true;
    let page = scripted_page(&s, me, "feed?limit=0");
    assert_eq!(page["items"], json!([]));
    assert_eq!(
        (
            page["next"].clone(),
            page["scanned_through"].clone(),
            page["more"].clone()
        ),
        (json!(format!("{generation}:0")), json!(0), json!(true))
    );
    assert_eq!(
        (page["head"].clone(), page["cursor"].clone()),
        (full["head"].clone(), full["cursor"].clone())
    );
    let page = scripted_page(&s, me, &format!("feed?after={generation}:{last}&limit=0"));
    assert_eq!(
        (
            page["items"].clone(),
            page["next"].clone(),
            page["more"].clone()
        ),
        (
            json!([]),
            json!(format!("{generation}:{last}")),
            json!(false)
        )
    );
    assert!(
        s.w.dispatch.app(&phone.app_id()).lagging,
        "a page with no items keeps the mark"
    );
}

/// A feed read of `rest` by own app `app` at alice's Dispatch, as the holding transport takes
/// it.
fn feed_read(s: &Setup, app: [u8; 16], rest: &str) -> crate::transport::Request {
    crate::transport::Request {
        method: "GET".into(),
        origin: ORIGIN.into(),
        path_and_query: format!("/v1/{}/{rest}", s.w.alice.id()),
        headers: vec![
            crate::transport::Header::new(
                pubky_dispatch_core::http::header::IDENTITY,
                &s.w.alice.id(),
            ),
            crate::transport::Header::new(
                pubky_dispatch_core::http::header::APP,
                &pubky_dispatch_core::enc::zbase32_encode(&app),
            ),
        ],
        body: Vec::new(),
        timeout: crate::transport::TimeoutClass::Bulk,
    }
}

/// `limit=0` with `wait` at the holding transport, as at the service: `400` from the query,
/// before the read is admitted, so the app's lagging mark stays (Dispatch wire 7.4.4).
#[tokio::test]
async fn test_scripted_feed_page_with_no_items_and_a_wait_keeps_the_lagging_mark() {
    let s = Setup::new();
    let phone = s.join("phone").await;
    let app = phone.app_id();
    let transport = s.w.dispatch.holding_transport();
    s.w.dispatch.lock().apps.get_mut(&app).unwrap().lagging = true;
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        transport.send(feed_read(&s, app, "feed?limit=0&wait=5")),
    )
    .await
    .expect("answered")
    .unwrap();
    assert_eq!(answer.status, 400);
    assert!(
        s.w.dispatch.app(&app).lagging,
        "a refused read ends no mark"
    );
}

/// `limit=0` with `wait` and nothing to show at the holding transport, as at the service:
/// `400` at once, never held (Dispatch wire 7.4.4).
#[tokio::test]
async fn test_scripted_feed_page_with_no_items_and_a_wait_is_never_held() {
    let s = Setup::new();
    let phone = s.join("phone").await;
    let app = phone.app_id();
    let generation = s.w.dispatch.lock().tip.generation;
    let last = s.w.dispatch.seq();
    let transport = s.w.dispatch.holding_transport();
    let rest = format!("feed?after={generation}:{last}&limit=0&wait=5");
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        transport.send(feed_read(&s, app, &rest)),
    )
    .await
    .expect("answered at once, not held")
    .unwrap();
    assert_eq!(answer.status, 400);
    assert_eq!(s.w.dispatch.held_reads(), 0);
}

/// The peer Dispatch reads an append's query first: decoded, a parameter given twice and a
/// missing `apps_version` refused, before admission and the listing.
#[tokio::test]
async fn test_scripted_peer_append_query_is_read_first() {
    let s = Setup::new();
    let wallet = s.join("wallet").await;
    for query in ["apps_version=0&apps_version=0", "apps_version=%zz", ""] {
        let request = crate::transport::Request {
            method: "POST".into(),
            origin: PEER_ORIGIN.into(),
            path_and_query: format!("/v1/{}/inbox?{query}", s.w.bob.id()),
            headers: vec![
                crate::transport::Header::new(
                    pubky_dispatch_core::http::header::IDENTITY,
                    &s.w.alice.id(),
                ),
                crate::transport::Header::new(
                    pubky_dispatch_core::http::header::APP,
                    &pubky_dispatch_core::enc::zbase32_encode(&wallet.app_id()),
                ),
            ],
            body: Vec::new(),
            timeout: crate::transport::TimeoutClass::Bulk,
        };
        let response = s.peer.transport().send(request).await.unwrap();
        assert_eq!(response.status, 400, "{query}");
    }
}

/// A refused first write that is a delete is followed as a delete: once the service forgets
/// it, the app's write creates the record instead of naming it for good (Dispatch spec 8.2,
/// 10.3).
#[tokio::test]
async fn test_records_refused_first_delete_is_written_over_after_a_forget() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    s.protocol.refuses_deletes.store(true, SeqCst);
    let mut phone = s.join("phone").await;
    let read = phone.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(&read, RecordRead::Kept { record: Some(held), reason: KeptReason::Refused }
            if held.flagged && held.content == RecordContent::Unreadable(Unopened::Refused)),
        "{read:?}"
    );
    s.protocol.refuses_deletes.store(false, SeqCst);
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    let written = put_over_a_forgotten_delete(&mut phone, &target, &value(&["b"])).await;
    assert_eq!(ids(written.content.value()), ["b"]);
}

#[tokio::test]
async fn test_scripted_records_deleted_key_is_forgotten_once_every_reader_passed() {
    // As at the service (Dispatch spec 10.3): once every current app's cursor is past the
    // delete, the key is forgotten, its read is `404`, and a create at it starts afresh,
    // after the write naming the delete is refused.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    assert!(held_at_dispatch(&s, &key), "the phone hasn't passed it");
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key));
    let rest = format!("records/{}", pubky_dispatch_core::enc::b64(&key));
    assert_eq!(
        scripted_get(&s, Some(phone.app_id()), &rest),
        (404, json!("not_found"), true)
    );
    put_over_a_forgotten_delete(&mut wallet, &target, &value(&["b"])).await;
    read_on(&mut phone).await;
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["b"]);
}

#[tokio::test]
async fn test_scripted_records_deleted_key_waits_for_a_lagging_app_too() {
    // As at the service: a lagging app holds the key, with a `missed` item to pass or not,
    // since a listing doesn't show a key the Dispatch forgot; once it reads past the delete,
    // the key goes.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    s.w.dispatch
        .lock()
        .apps
        .get_mut(&phone.app_id())
        .unwrap()
        .lagging = true;
    read_on(&mut wallet).await;
    assert!(held_at_dispatch(&s, &key), "lagging, nothing to pass");
    let now = s.w.clock.now_ms();
    s.w.dispatch.push_missed(1, now, now);
    read_on(&mut wallet).await;
    assert!(held_at_dispatch(&s, &key), "lagging, a missed item ahead");
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key));
}

#[tokio::test]
async fn test_scripted_records_deleted_key_a_divergent_upload_names_is_kept() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    s.w.dispatch
        .lock()
        .shared
        .divergent
        .insert(key, vec![[1; 32].into()]);
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(held_at_dispatch(&s, &key));
}

#[tokio::test]
async fn test_scripted_records_create_after_a_forget_is_taken_only_at_its_newer_version() {
    // The wallet holds the phone's record at version N. The phone deletes it; once both
    // have read past the delete the key is forgotten, and the phone creates it again,
    // keeping what the wallet saw (the sample protocol refuses a write that drops a seen
    // item). The wallet takes the new create, whose version is past every one the key had.
    // A Dispatch that then shows the old write at N again, current past the newer one, gets
    // nothing taken: both versions are authenticated, so it is the Dispatch's rollback, and the
    // wallet raises the alarm and keeps the newer write (Dispatch spec 10.1, 10.3, 8.2).
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    let key = phone.record_key(&target).unwrap();
    read_on(&mut wallet).await;
    let old = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(old.content.value()), vec!["a"]);
    let old_write =
        s.w.dispatch
            .lock()
            .shared
            .records
            .get(&key)
            .cloned()
            .unwrap();
    phone.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut phone).await;
    assert!(
        held_at_dispatch(&s, &key),
        "the wallet hasn't read the delete"
    );
    read_on(&mut wallet).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    put_over_a_forgotten_delete(&mut phone, &target, &value(&["a", "b"])).await;
    read_on(&mut wallet).await;
    let new = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(new.content.value()), vec!["a", "b"]);
    assert!(
        new.version > old.version,
        "{:?} after {:?}",
        new.version,
        old.version
    );
    // The old write shown again, as a Dispatch replaying it would.
    s.w.dispatch.lock().shared.records.insert(key, old_write);
    let listed = wallet.list_collection(&items()).await;
    assert!(
        matches!(listed, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{listed:?}"
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a", "b"]);
    assert_eq!(held.version, new.version);
}

#[tokio::test]
async fn test_scripted_records_create_after_a_forget_is_refused_where_the_mark_rules_it_out() {
    // As above, but the create after the forget drops an item the wallet saw: newer as it
    // is, the protocol's regression check refuses it against the wallet's seen mark, which
    // neither the delete nor the forget clears, and the wallet keeps the delete it held.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut phone, &target, &["a"]).await;
    let key = phone.record_key(&target).unwrap();
    read_on(&mut wallet).await;
    phone.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut phone).await;
    assert!(
        held_at_dispatch(&s, &key),
        "the wallet hasn't read the delete"
    );
    read_on(&mut wallet).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    put_over_a_forgotten_delete(&mut phone, &target, &value(&["b"])).await;
    read_on(&mut wallet).await;
    // The wallet keeps the delete it read, not the create.
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(held.content, RecordContent::Deleted);
}

/// A request of `method` to `rest` at alice's scripted Dispatch from her app `app`, as it
/// arrives: the status, the code, whether it carries the head, and its `Dispatch-Server-Time`.
fn scripted_call(
    s: &Setup,
    app: [u8; 16],
    method: &str,
    rest: &str,
) -> (u16, Value, bool, Option<String>) {
    // A `GET` takes no body (Dispatch wire 7.1 Body caps).
    let body = if method == "GET" {
        Vec::new()
    } else {
        b"{}".to_vec()
    };
    scripted_request(s, app, method, rest, body)
}

/// As [`scripted_call`], a `POST` with `body`.
fn scripted_post(
    s: &Setup,
    app: [u8; 16],
    rest: &str,
    body: Vec<u8>,
) -> (u16, Value, bool, Option<String>) {
    scripted_request(s, app, "POST", rest, body)
}

fn scripted_request(
    s: &Setup,
    app: [u8; 16],
    method: &str,
    rest: &str,
    body: Vec<u8>,
) -> (u16, Value, bool, Option<String>) {
    use pubky_dispatch_core::http::header;
    let response =
        s.w.dispatch
            .handle(&crate::transport::Request {
                method: method.into(),
                origin: ORIGIN.into(),
                path_and_query: format!("/v1/{}/{rest}", s.w.alice.id()),
                headers: vec![
                    crate::transport::Header::new(header::IDENTITY, &s.w.alice.id()),
                    crate::transport::Header::new(
                        header::APP,
                        &pubky_dispatch_core::enc::zbase32_encode(&app),
                    ),
                ],
                body,
                timeout: crate::transport::TimeoutClass::Bulk,
            })
            .unwrap();
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    (
        response.status,
        body["code"].clone(),
        response.header(header::HEAD).is_some(),
        response.header(header::SERVER_TIME).map(str::to_owned),
    )
}

/// Dispatch wire 7.1 "`Dispatch-Head` on refusals", 7.2: every first call of an own app the
/// Dispatch holds no record for but a batch is refused alike, whatever the route, before the
/// account's lock, as the service does (`verify_own_app`).
#[tokio::test]
async fn test_scripted_first_call_without_a_record_is_refused_alike_at_every_route() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let committed = s.w.dispatch.lock().stamped_ms;
    s.w.clock.advance_ms(61_000);
    // At the last time stamped, since the refusal commits nothing (Dispatch wire 7.1
    // Timestamp).
    let service_time = pubky_dispatch_core::time::rfc3339(committed);
    let unknown = app_keys("unknown").app_id_bytes();
    let claim = pubky_dispatch_core::enc::b64(&[7; 32]);
    for (method, rest) in [
        ("GET", "feed".to_owned()),
        ("GET", "allow".to_owned()),
        ("GET", format!("claims/{claim}")),
        ("GET", "claims".to_owned()),
        ("POST", "recovery/upload".to_owned()),
        ("GET", "directory".to_owned()),
        ("GET", "apps".to_owned()),
        ("PUT", "identity".to_owned()),
    ] {
        assert_eq!(
            scripted_call(&s, unknown, method, &rest),
            (403, json!("not_current"), false, Some(service_time.clone())),
            "{method} {rest}"
        );
    }
    // Not seen, and nothing stamped.
    assert_eq!(s.w.dispatch.app(&unknown).last_seen, None);
    assert_eq!(s.w.dispatch.lock().stamped_ms, committed);
    // A batch that doesn't parse goes on to the batch's checks; one that parses without
    // the app's `app.put` is refused alike (Dispatch wire 7.2).
    let (status, code, _, _) = scripted_call(&s, unknown, "POST", "ops");
    assert_ne!((status, code), (403, json!("not_current")));
    let cursor_only = crate::client::Batch::cursor_only(pubky_dispatch_core::ops::Position {
        generation: 1,
        seq: 1,
    });
    let stamped = pubky_dispatch_core::time::rfc3339(s.w.dispatch.lock().stamped_ms);
    assert_eq!(
        scripted_post(&s, unknown, "ops", cursor_only.body().to_vec()),
        (403, json!("not_current"), false, Some(stamped))
    );
    // An app the Dispatch holds a record for goes on to the route.
    let (status, _, head, _) = scripted_call(&s, phone.app_id(), "GET", "allow");
    assert_eq!((status, head), (200, true));
    // Authentication comes before the staged answer (Dispatch wire 7.3 steps 5 and 7): at a
    // staged account the unrecorded app is refused alike, the phone answered `503 staged`.
    s.w.dispatch.lock().staged = true;
    for rest in ["feed", "recovery/upload"] {
        let (status, code, head, _) = scripted_call(
            &s,
            unknown,
            if rest == "feed" { "GET" } else { "POST" },
            rest,
        );
        assert_eq!(
            (status, code, head),
            (403, json!("not_current"), false),
            "{rest}"
        );
    }
    let (status, code, head, _) = scripted_call(&s, phone.app_id(), "GET", "feed");
    assert_eq!((status, code, head), (503, json!("staged"), true));
    // An account the Dispatch doesn't hold is found missing first (Dispatch wire 7.3 step 2).
    s.w.dispatch.lock().not_hosted_unpinned = true;
    let (status, code, head, _) = scripted_call(&s, unknown, "GET", "feed");
    assert_eq!((status, code, head), (404, json!("not_found"), false));
}

#[tokio::test]
async fn test_scripted_records_condition_zero_names_only_an_absent_key() {
    // As at the service (Dispatch wire 6.3): a `record_version` condition of `{0, 0}` holds
    // only where the Dispatch holds nothing; a live record and a kept delete both fail it,
    // and the delete holds by its own version, which the app's condition names.
    use pubky_dispatch_core::ops::Condition;
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    let fenced = |version: RecordVersion, pubky: u8| {
        OpBatch::new().op_if(
            OpKind::DenyPut { pubky: [pubky; 32] },
            vec![Condition::RecordVersion { key, version }],
        )
    };
    wallet
        .submit_batch(fenced(RecordVersion::NONE, 7))
        .await
        .unwrap();
    put_items(&mut wallet, &target, &["a"]).await;
    assert!(
        wallet
            .submit_batch(fenced(RecordVersion::NONE, 9))
            .await
            .is_err(),
        "live"
    );
    let deleted = wallet.delete_record(&target, vec![]).await.unwrap();
    assert!(
        wallet
            .submit_batch(fenced(RecordVersion::NONE, 8))
            .await
            .is_err(),
        "a kept delete"
    );
    assert_eq!(
        wallet.record_condition(&key).await.unwrap(),
        Condition::RecordVersion {
            key,
            version: deleted.version
        }
    );
    wallet
        .submit_batch(fenced(deleted.version, 6))
        .await
        .unwrap();
}

#[tokio::test]
async fn test_scripted_records_deleted_key_taken_from_an_upload_is_kept() {
    // As at the service: a delete taken from a recovery upload has no chain item here to
    // stand for it, so its key stays, every reader past it or not.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .uploaded = Some(true);
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(held_at_dispatch(&s, &key));
}

#[tokio::test]
async fn test_scripted_records_deleted_key_doesnt_wait_for_a_revoked_app() {
    // As at the service: a revoked or departed app no longer reads or uploads, so the keys
    // it hadn't passed go once every other listed app has.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    assert!(held_at_dispatch(&s, &key), "the phone hasn't passed it");
    s.w.dispatch
        .lock()
        .apps
        .get_mut(&phone.app_id())
        .unwrap()
        .departed = true;
    // The Dispatch judges at a cursor move: the wallet's next write gives it one.
    put_items(&mut wallet, &s.target("n2"), &["b"]).await;
    read_on(&mut wallet).await;
    assert!(!held_at_dispatch(&s, &key));
}

#[tokio::test]
async fn test_scripted_records_refused_delete_is_written_over_after_a_forget() {
    // The signer removes the wallet, distrusted from an hour ago, while the Dispatch still
    // takes its delete: the phone refuses the delete and follows its version, so its next
    // write builds on it and puts back what it trusts (Dispatch spec 8.2). The phone is the
    // only app the Dispatch waits for, so once it reads past the delete the key may be
    // forgotten; the phone's write must still be taken.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    read_on(&mut phone).await;
    let me = wallet.app_id();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.apps.retain(|app| app.app_id != me);
                body.removed.push(RemovedApp {
                    app_id: me,
                    distrust_from: START - HOUR,
                })
            })
            .unwrap();
    wallet.delete_record(&target, vec![]).await.unwrap();
    assert!(matches!(
        phone.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer { .. }
    ));
    s.w.dispatch.deliver_identity(&doc).unwrap();
    read_on(&mut phone).await;
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(held.flagged);
    assert!(
        !held.not_taken,
        "a write naming its writer is flagged instead"
    );
    // Its write names the delete; once the Dispatch forgot it, that write is refused with
    // nothing current, and the next one creates the record.
    let forgotten = !held_at_dispatch(&s, &key);
    let mut written = phone.put_record(&target, &value(&["a"]), vec![]).await;
    if forgotten {
        assert_eq!(
            written.as_ref().err().and_then(AppError::code),
            Some(ErrorCode::Conflict),
            "{written:?}"
        );
        written = phone.put_record(&target, &value(&["a"]), vec![]).await;
    }
    assert!(written.is_ok(), "forgotten: {forgotten}; {written:?}");
}

#[tokio::test]
async fn test_scripted_records_delete_flagged_as_a_regression_is_written_over_after_a_forget() {
    // A delete the protocol finds goes back on what the phone has seen: the phone keeps the
    // record and follows the delete's version, so its next write names that delete. Once
    // both readers have passed it and the Dispatch forgot the key, that write is refused with
    // nothing current, and the phone's next write creates the record.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    read_on(&mut phone).await;
    s.protocol.deletes_regress.store(true, SeqCst);
    wallet.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut phone).await;
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(held.flagged);
    read_on(&mut wallet).await;
    assert!(
        !held_at_dispatch(&s, &key),
        "both readers passed the delete"
    );
    let refused = phone.put_record(&target, &value(&["a"]), vec![]).await;
    assert_eq!(
        refused.as_ref().err().and_then(AppError::code),
        Some(ErrorCode::Conflict),
        "{refused:?}"
    );
    let written = phone.put_record(&target, &value(&["a"]), vec![]).await;
    assert!(written.is_ok(), "{written:?}");
    assert_eq!(
        ids(written.unwrap().content.value()),
        vec!["a"],
        "the phone put back what it trusts"
    );
}

#[tokio::test]
async fn test_scripted_records_deleted_key_waits_for_a_listed_app_not_registered() {
    // As at the service: an app the held `identity.json` lists that hasn't registered here
    // yet holds every key, so the readers that have passed the delete free nothing.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let _later = s.approve(&app_keys("later"), &ALL_PERMISSIONS);
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(
        held_at_dispatch(&s, &key),
        "the listed app hasn't registered"
    );
}

#[tokio::test]
async fn test_scripted_records_deleted_key_doesnt_wait_for_a_kept_app_id() {
    // As at the service: an App ID kept for good (revoked) isn't waited for, though the held
    // `identity.json` still lists it.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    assert!(held_at_dispatch(&s, &key), "the phone hasn't passed it");
    s.w.dispatch.lock().kept_app_ids.push(phone.app_id());
    put_items(&mut wallet, &s.target("n2"), &["b"]).await;
    read_on(&mut wallet).await;
    assert!(!held_at_dispatch(&s, &key));
}

#[tokio::test]
async fn test_scripted_records_condition_on_a_forgotten_delete_is_refused_once() {
    use pubky_dispatch_core::ops::Condition;
    // The app's condition on a record it holds as deleted names the delete, which holds
    // while the Dispatch keeps it (Dispatch wire 6.3, spec 10.3). Once the Dispatch forgets the
    // key the condition fails with `{0, 0}` current: the app takes the key as absent, so
    // the protocol's next condition holds, with no refusal for good.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    let fenced = |condition: Condition, pubky: u8| {
        OpBatch::new().op_if(OpKind::DenyPut { pubky: [pubky; 32] }, vec![condition])
    };
    let condition = wallet.record_condition(&key).await.unwrap();
    let Condition::RecordVersion { version, .. } = condition else {
        panic!("{condition:?}")
    };
    assert!(!version.is_none(), "the delete is named by its version");
    wallet.submit_batch(fenced(condition, 8)).await.unwrap();
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    let refused = wallet.submit_batch(fenced(condition, 9)).await;
    assert_eq!(
        refused.as_ref().err().and_then(AppError::code),
        Some(ErrorCode::Conflict),
        "{refused:?}"
    );
    let absent = wallet.record_condition(&key).await.unwrap();
    assert_eq!(
        absent,
        Condition::RecordVersion {
            key,
            version: RecordVersion::NONE
        }
    );
    wallet.submit_batch(fenced(absent, 10)).await.unwrap();
}

#[tokio::test]
async fn test_records_read_finding_a_delete_forgotten_lets_the_next_write_create() {
    // A read answered `404` over a held delete takes the key as forgotten, so the next
    // write creates the record at once rather than naming the delete and being refused
    // (Dispatch spec 10.3).
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    wallet.read_record(&target).await.unwrap();
    let created = wallet.put_record(&target, &value(&["b"]), vec![]).await;
    assert!(created.is_ok(), "{created:?}");
}

/// The key was absent both before the create and after the service forgot its delete.
/// Only the latter head covers the application's intervening observations.
#[tokio::test]
async fn test_records_hosted_absence_covers_the_write_the_wallet_follows() {
    Box::pin(async {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let target = s.target("shared");
        let before = s.w.dispatch.seq();
        assert!(matches!(
            wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Kept {
                record: None,
                reason: KeptReason::NotFound
            }
        ));
        let first = wallet
            .put_record(&target, &value(&["a"]), vec![])
            .await
            .unwrap();
        phone.read_record(&target).await.unwrap();
        phone.delete_record(&target, vec![]).await.unwrap();
        s.protocol.refuses_deletes.store(true, SeqCst);
        read_on(&mut wallet).await;
        read_on(&mut phone).await;
        assert!(!held_at_dispatch(&s, &first.key));
        let held = wallet.shared_record(&first.key).await.unwrap().unwrap();
        assert_eq!(held.content, first.content);
        assert!(held.flagged);

        // The hosted absence at the earlier genuine chain head predates this key's
        // creation. It cannot describe the currently followed write or clear it.
        s.w.dispatch.fail_next(Fault::Head {
            path: "/records/".into(),
            at: Some(before),
            forked: false,
        });
        assert_eq!(
            wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Kept {
                record: Some(held.clone()),
                reason: KeptReason::Inconclusive
            }
        );
        let id = wallet.app_id();
        drop(wallet);
        let mut wallet = s.load(id).await.unwrap();
        assert_eq!(wallet.shared_record(&first.key).await.unwrap(), Some(held));

        // Both readers passed the actual delete. The current hosted answer now covers
        // it, and an ordinary new write uses the absent base.
        assert!(matches!(
            wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Kept {
                reason: KeptReason::NotFound,
                ..
            }
        ));
        let written = wallet
            .put_record(&target, &value(&["a", "b"]), vec![])
            .await
            .unwrap();
        assert_eq!(ids(written.content.value()), ["a", "b"]);
    })
    .await;
}

#[tokio::test]
async fn test_records_not_hosted_read_over_a_held_delete_marks_nothing_gone() {
    // The `404` saying the Dispatch doesn't host the identity says nothing of the record
    // (Dispatch spec 12.7 step 5): over a held delete the Dispatch still keeps, the next write
    // names that delete, as before the read, rather than creating at `{0, 0}`.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    assert!(held_at_dispatch(&s, &key), "kept");
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: pubky_dispatch_core::http::not_hosted_current(),
    });
    let read = wallet.read_record_fresh(&target).await;
    assert!(
        matches!(
            read,
            Ok(RecordRead::Kept {
                reason: KeptReason::Unreachable(_),
                ..
            })
        ),
        "{read:?}"
    );
    let written = wallet.put_record(&target, &value(&["b"]), vec![]).await;
    assert!(written.is_ok(), "{written:?}");
    // A `404` at an account the Dispatch hosts does mark the delete gone: the next write
    // creates, and the Dispatch, which still keeps the delete, refuses it.
    wallet.delete_record(&target, vec![]).await.unwrap();
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: serde_json::Value::Null,
    });
    wallet.read_record_fresh(&target).await.unwrap();
    let refused = wallet.put_record(&target, &value(&["c"]), vec![]).await;
    assert_eq!(
        refused.as_ref().err().and_then(AppError::code),
        Some(ErrorCode::Conflict),
        "{refused:?}"
    );
}

#[tokio::test]
async fn test_records_write_followed_after_a_forgotten_delete_is_named() {
    // The wallet's delete is forgotten, and a read marks it so. The phone then creates the
    // record without what the wallet saw, which the wallet follows rather than takes
    // (Dispatch spec 8.2): the next write names that create, not the absence before it.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    wallet.read_record(&target).await.unwrap();
    let created = put_over_a_forgotten_delete(&mut phone, &target, &value(&["p"])).await;
    read_on(&mut wallet).await;
    assert!(wallet.shared_record(&key).await.unwrap().unwrap().flagged);
    let written = wallet
        .put_record(&target, &value(&["a", "w"]), vec![])
        .await;
    assert!(written.is_ok(), "{written:?}");
    let at_dispatch =
        s.w.dispatch
            .lock()
            .shared
            .records
            .get(&key)
            .cloned()
            .unwrap();
    assert!(at_dispatch.state.version > created.version);
}

#[tokio::test]
async fn test_records_view_of_the_held_delete_after_a_404_is_named() {
    // A `404` marks the held delete forgotten; a later view shows the Dispatch holding that
    // very delete, as a new service does once the delete is uploaded to it (Dispatch spec
    // 12.6). The mark goes, and the next write names the delete.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    s.w.dispatch.fail_next(Fault::Error {
        path: format!("records/{}", pubky_dispatch_core::enc::b64(&key)),
        code: ErrorCode::NotFound,
        current: json!(null),
    });
    wallet.read_record(&target).await.unwrap();
    wallet.read_record(&target).await.unwrap();
    let written = wallet.put_record(&target, &value(&["b"]), vec![]).await;
    assert!(written.is_ok(), "{written:?}");
}

#[tokio::test]
async fn test_records_update_returns_the_conflict_when_a_delete_lands() {
    // A try built on nothing, on a value or on an earlier delete never turns into a create
    // over a delete that came since: the call returns the conflict, and `change` isn't asked
    // again (Dispatch spec 10.3).
    let live = RecordContent::Value(value(&["a"]));
    for start in [None, Some(live), Some(RecordContent::Deleted)] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let target = s.target("n1");
        let key = wallet.record_key(&target).unwrap();
        if start.is_some() {
            let written = wallet.put_record(&target, &value(&["a"]), vec![]).await;
            written.unwrap();
        }
        if start == Some(RecordContent::Deleted) {
            wallet.delete_record(&target, vec![]).await.unwrap();
        }
        let held = wallet.shared_record(&key).await.unwrap();
        assert_eq!(held.map(|held| held.content), start);
        read_on(&mut phone).await;
        let written = phone.put_record(&target, &value(&["a", "c"]), vec![]).await;
        written.unwrap();
        phone.delete_record(&target, vec![]).await.unwrap();
        let mut asked = Vec::new();
        let updated = wallet
            .update_record(&target, vec![], |current| {
                asked.push(current.map(<[u8]>::to_vec));
                Some(value(&["a", "b"]))
            })
            .await;
        assert_eq!(
            updated.as_ref().err().and_then(AppError::code),
            Some(ErrorCode::Conflict),
            "{start:?}: {updated:?}"
        );
        let built_on = match &start {
            Some(RecordContent::Value(value)) => Some(value.clone()),
            _ => None,
        };
        assert_eq!(asked, vec![built_on], "asked once, on {start:?}");
        let held = wallet.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(held.content, RecordContent::Deleted, "{start:?}");
    }
}

#[tokio::test]
async fn test_scripted_records_current_condition_on_a_forgotten_delete_shows_zero() {
    // A `record_current` naming a delete the Dispatch forgot fails with version 0 current
    // (Dispatch wire 6.3): the app takes the key as absent, so its next condition holds.
    use pubky_dispatch_core::ops::Condition;
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    // The held delete named exactly, as over a write not read since a provider loss.
    let held = wallet
        .records()
        .held_for(&key, None)
        .await
        .unwrap()
        .unwrap();
    let named = held.condition(&key, Some(u64::MAX));
    assert!(
        matches!(named, Condition::RecordCurrent { deleted: true, .. }),
        "{named:?}"
    );
    let fenced = |condition: Condition, pubky: u8| {
        OpBatch::new().op_if(OpKind::DenyPut { pubky: [pubky; 32] }, vec![condition])
    };
    let refused = wallet.submit_batch(fenced(named, 9)).await;
    let Err(AppError::Dispatch(crate::error::ClientError::Dispatch { current, .. })) = &refused
    else {
        panic!("{refused:?}")
    };
    assert_eq!(
        current["record_version"],
        json!({"key": pubky_dispatch_core::enc::b64(&key), "generation": 0, "version": 0})
    );
    let absent = wallet.record_condition(&key).await.unwrap();
    assert_eq!(
        absent,
        Condition::RecordVersion {
            key,
            version: RecordVersion::NONE
        }
    );
    wallet.submit_batch(fenced(absent, 10)).await.unwrap();
}
