//! Documents a later version may write (Dispatch wire 1.1).

use super::*;
use pubky_dispatch_core::Error;
use pubky_dispatch_core::chain::{ChainEnvelope, ServiceTransition, item_hash};
use pubky_dispatch_core::enc::hash;
use pubky_dispatch_core::http::{ErrorCode, IdentityDelivery};
use pubky_dispatch_core::labels::sig;
use pubky_dispatch_core::records::{Admission, KeyBundleContents};
use pubky_dispatch_core::sealed::{RecordValue, SealedValue};

#[test]
fn test_identity_admission_keeps_the_signed_bytes() {
    let key = IdentityKey::from_secret(ACCOUNT_SECRET);
    let original: SignedDoc = serde_json::from_value(identity_value()).unwrap();
    let text = String::from_utf8(original.body_bytes().unwrap()).unwrap();
    for (mode, known) in [
        (r"peer\u005flist", true),
        ("everyone", false),
        (r"n\u0065w", false),
    ] {
        let bytes = text.replace("peer_list", mode).into_bytes();
        let signed = key.sign_doc(sig::IDENTITY, &[], bytes.clone());
        let doc = IdentityDoc::verify(&signed, &account()).unwrap();
        assert_eq!(doc.body().policy.admission, Admission::PeerList);
        assert_eq!(&signed.peek::<IdentityBody>().unwrap(), doc.body());
        assert_eq!(doc.body_hash(), hash(&bytes));
        assert_eq!(doc.hash(), signed.doc_hash().unwrap());
        let delivery = IdentityDelivery {
            identity: doc.signed().clone(),
            prev: None,
        };
        let sent = IdentityDelivery::parse(&delivery.to_json()).unwrap();
        assert_eq!(sent.identity, signed);
        assert_eq!(IdentityDoc::verify_named(&sent.identity).unwrap(), doc);
        if known {
            assert_eq!(doc.next_base().unwrap(), *doc.body());
        } else {
            assert!(matches!(doc.next_base(), Err(Error::LaterVersion(_))));
        }
    }
}

#[test]
fn test_directory_extensions_and_wrong_document_kinds() {
    let key = IdentityKey::from_secret(ACCOUNT_SECRET);
    let keys = AppKeys::from_secrets([8; 32], [9; 32]);
    let (cert, record, receive_key) = verifying_entry(8, 1);
    let record: SignedDoc = serde_json::from_value(record).unwrap();
    let mut body: Value = record.peek().unwrap();
    body["accepts"] = json!(["tasks.assignment", "tasks-later.note"]);
    let directory = |body: &Value| {
        let signed = keys.sign_doc(sig::APP_RECORD, &[], serde_json::to_vec(body).unwrap());
        let value = json!({
            "identity": identity_value(), "directory_version": 1, "apps_version": 1,
            "later": true, "apps": [{
                "app_id": keys.app_id(), "record": signed, "receive_key": receive_key,
                "later": {"enabled": true}
            }]
        });
        Directory::read(Obj::of(&value, "directory").unwrap(), &account(), None)
            .unwrap()
            .0
    };
    let read = directory(&body);
    assert!(read.skipped.is_empty());
    assert!(read.apps[0].record.accepts("tasks.assignment"));
    assert!(read.apps[0].record.accepts("tasks-later.note"));
    assert!(read.apps[0].receive_key.is_some());

    // A signed record of another kind or with a certificate of another kind
    // invalidates just this entry (Dispatch wire 3.1, 3.2, 7.4.10).
    for part in ["record", "cert"] {
        let mut changed = body.clone();
        if part == "record" {
            changed["kind"] = json!("later");
        } else {
            let mut other: Value = cert.signed().peek().unwrap();
            other["kind"] = json!("later");
            let signed = key.sign_doc(sig::APP_CERT, &[], serde_json::to_vec(&other).unwrap());
            changed["cert"] = json!(signed);
        }
        let read = directory(&changed);
        assert!(read.apps.is_empty());
        assert_eq!(read.skipped, [cert.app_id()]);
    }
}

#[test]
fn test_key_bundle_ignores_members_of_a_scope_key() {
    let key = IdentityKey::from_secret(ACCOUNT_SECRET);
    let (cert, _, _) = verifying_entry(8, 1);
    let bundle = KeyBundleContents::derive(&key, &cert, 1, 1, &|_| true).unwrap();
    let mut value: Value = serde_json::from_slice(&bundle.to_json().unwrap()).unwrap();
    value["keys"][0]["later"] = json!(true);
    let bytes = serde_json::to_vec(&value).unwrap();
    assert_eq!(KeyBundleContents::parse(&bytes).unwrap(), bundle);
}

fn service_stub(item: &SignedDoc) -> Stub {
    let tip = ChainTip {
        generation: 1,
        seq: 0,
        chain_hash: ZERO_HASH,
    };
    let hash = item_hash(ItemType::Service, &item.doc_bytes().unwrap());
    tip.append(1, AT, ItemType::Service, hash, None).unwrap().0
}

#[test]
fn test_feed_extensions_and_chain_item_types() {
    let item = ServiceTransition::Admission { at: AT }
        .sign(&SigningKey::from_bytes(&[5; 32]), &account())
        .unwrap();
    let stub = service_stub(&item);
    let mut page = json!({
        "items": [
            {"type": "chain", "seq": 1, "stub": stub.to_value(), "item_type": "service",
             "item": item},
            {"type": "missed", "seq": 2, "entries": 1}
        ],
        "next": "1:9", "scanned_through": 9, "more": false, "cursor": 0, "head": head_value()
    });
    let read = |v: &Value| FeedPage::read(Obj::of(v, "feed")?, &account(), AT, [5; 32]);
    let expected = read(&page).unwrap();
    for path in ["", "/head", "/items/0", "/items/0/stub", "/items/1"] {
        page.pointer_mut(path).unwrap()["later"] = json!(true);
        assert_eq!(read(&page).unwrap(), expected);
    }
    page["items"][0]["item_type"] = json!("later");
    assert!(read(&page).is_err());

    let mut envelope: Value = serde_json::from_slice(&stub.envelope).unwrap();
    envelope["later"] = json!(true);
    let parse = |v: &Value| ChainEnvelope::parse(&serde_json::to_vec(v).unwrap());
    assert_eq!(parse(&envelope).unwrap(), stub.open().unwrap());
    envelope["item_type"] = json!("later");
    assert!(parse(&envelope).is_err());
}

#[test]
fn test_claim_view_ignores_unknown_members() {
    let key = IdentityKey::from_secret(ACCOUNT_SECRET);
    let clock = std::sync::Arc::new(crate::clock::TestClock::new(AT));
    let dispatch = crate::testing::ScriptedDispatch::new(&key, [5; 32], clock);
    let claim = [1; 32];
    dispatch.open_attempt(claim, [2; 16], [3; 16]).unwrap();
    let view = dispatch.claim(&claim).unwrap().view(&claim, AT, &|_| true);
    let mut answer = json!({"claim": view.to_value(), "entries": []});
    for path in ["", "/claim", "/claim/attempts/0"] {
        answer.pointer_mut(path).unwrap()["later"] = json!([1, 2]);
        let read = ClaimAnswer::read(Obj::of(&answer, "claim").unwrap()).unwrap();
        assert_eq!(read.claim, view);
    }
}

#[test]
fn test_record_view_ignores_unknown_members() {
    let read = |v: &Value| SharedRecordView::read(Obj::of(v, "record").unwrap()).unwrap();
    let mut view = record_view();
    let expected = read(&view);
    for path in ["", "/revision"] {
        view.pointer_mut(path).unwrap()["later"] = json!(true);
        assert_eq!(read(&view), expected);
    }
}

#[test]
fn test_record_value_keeps_unknown_members() {
    let key = IdentityKey::from_secret(ACCOUNT_SECRET).scope_key(1, "tasks");
    let record = [3; 32];
    for later in [Value::Null, json!({"nested": [1, 2]})] {
        let bytes = serde_json::to_vec(&json!({"title": "read", "later": later})).unwrap();
        let value = SealedValue::seal(&key, &account(), 1, "tasks", &record, &bytes).unwrap();
        assert_eq!(
            value.open(&key, &account(), &record).unwrap(),
            RecordValue::Json(bytes)
        );
    }
}

#[test]
fn test_transition_and_proof_ignore_unknown_members() {
    let key = SigningKey::from_bytes(&[5; 32]);
    let public = key.verifying_key().to_bytes();
    let transition = ServiceTransition::Leave {
        app_id: [2; 16],
        at: AT,
    };
    let mut value = transition.to_value();
    value["later"] = json!(true);
    let sign = |label, v: &Value| {
        SignedDoc::sign_bytes(&key, label, &[&account()], serde_json::to_vec(v).unwrap())
    };
    let item = sign(sig::SERVICE_OP, &value);
    assert_eq!(
        ServiceTransition::verify(&item, &public, &account()).unwrap(),
        transition
    );
    let proof = json!({
        "chain": service_stub(&item).to_value(), "object": transition.proof_object(),
        "state": value, "later": true
    });
    let signed = sign(sig::PROOF, &proof);
    let read = TransitionProof::verify(&signed, &public, &account()).unwrap();
    assert_eq!(read.body().state, value);
}

#[test]
fn test_error_answer_ignores_unknown_members() {
    let body = br#"{"code":"rate_limited","message":"wait","retry_after":7,"later":true}"#;
    assert!(matches!(
        crate::client::parse_error(429, body, false),
        ClientError::Dispatch {
            code: ErrorCode::RateLimited,
            retry_after: Some(7),
            ..
        }
    ));
}
