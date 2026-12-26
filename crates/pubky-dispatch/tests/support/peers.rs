//! Shared requests and peer documents for the two peers endpoint suites.

use super::*;
use pubky_dispatch_core::{
    admission::PeerReason,
    keys::IdentityKey,
    ops::OpKind,
    records::{IdentityBody, IdentityDoc, IdentityPolicy, Inbox, RemovedApp},
};

pub fn identity(name: &str) -> Value {
    vectors("keys.json")["identities"]
        .as_array()
        .expect("identities")
        .iter()
        .find(|identity| identity["name"] == name)
        .cloned()
        .expect("identity")
}

/// `doc` as a `PUT /peers` body.
pub fn delivery(doc: &SignedDoc) -> Vec<u8> {
    serde_json::to_vec(doc).expect("body")
}

/// `name`'s document `base` with `change` applied, signed by `name`'s identity key.
pub fn changed(name: &str, base: &SignedDoc, change: impl FnOnce(&mut IdentityBody)) -> SignedDoc {
    let mut body: IdentityBody =
        serde_json::from_slice(&base.body_bytes().expect("body")).expect("identity body");
    change(&mut body);
    let key = IdentityKey::from_secret(hex32(&identity(name)["secret_hex"]));
    IdentityDoc::sign(&key, body)
        .expect("sign")
        .signed()
        .clone()
}

/// Bob's version 2, removing his shop at the given time.
pub fn shop_removed(bob_v1: &SignedDoc, at: &str) -> SignedDoc {
    changed("bob", bob_v1, |body| {
        let app = body.apps.remove(0);
        body.removed.push(RemovedApp {
            app_id: app.app_id,
            distrust_from: ms(at),
        });
        body.version = 2;
    })
}

pub async fn keep_peer(replay: &Replay, pubky: [u8; 32], add: bool, batch: u8, at: &str) {
    let op = if add {
        OpKind::AllowPut {
            pubky,
            reason: PeerReason::Kept,
        }
    } else {
        OpKind::AllowDelete {
            pubky,
            reason: PeerReason::Kept,
        }
    };
    wallet_op_at(replay, op, batch, at).await;
}

pub fn alice_path() -> String {
    format!(
        "/v1/{}/peers",
        identity("alice")["pubky_id"].as_str().expect("id")
    )
}

pub async fn from_wallet(replay: &Replay, doc: &SignedDoc, at: &str) -> DispatchResponse {
    let keys = vectors("keys.json");
    let request = app_request(
        app(&keys, "wallet"),
        "PUT",
        &alice_path(),
        delivery(doc),
        ms(at),
    );
    replay.service.handle(request).await
}

pub async fn from_shop(
    replay: &Replay,
    doc: &SignedDoc,
    code: Option<&str>,
    at: &str,
) -> DispatchResponse {
    let request = other_request(
        "shop",
        ORIGIN,
        "PUT",
        &alice_path(),
        delivery(doc),
        code,
        ms(at),
    );
    replay.service.handle(request).await
}

/// A first document of a new identity from `seed`, signed by it.
pub fn stranger_doc(seed: u8) -> ([u8; 32], SignedDoc) {
    let key = IdentityKey::from_secret([seed; 32]);
    let body = IdentityBody::first(
        key.public(),
        [seed; 16],
        Inbox {
            url: "https://inbox.other.example".into(),
            service_key: [seed; 32],
        },
        IdentityPolicy::default(),
    );
    (
        key.public(),
        IdentityDoc::sign(&key, body)
            .expect("sign")
            .signed()
            .clone(),
    )
}
