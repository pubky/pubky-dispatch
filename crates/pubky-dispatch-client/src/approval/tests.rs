//! In-memory messages only. The host verifies the claim before committing a receipt.

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::ready;
use std::sync::Arc;

use pubky_dispatch_core::records::{
    AppRequest, AppRequestBody, Approval, AuthRequest, ListedApp, app_record_path,
};

use super::*;
use crate::clock::TestClock;
use crate::testing::{
    AppSpec, ProtocolSpec, START_MS, Seeds, TestHomeserver, TestIdentity, TestSigner, issue_cert,
};

fn inbox(secret: [u8; 32]) -> Inbox {
    Inbox::new(Url::parse("https://relay.example/inbox").unwrap(), secret).unwrap()
}

fn signed() -> (AuthRequest, [u8; 32], Vec<u8>) {
    let signer = TestSigner::new(
        TestIdentity::new(&Seeds::default(), "alice"),
        Arc::new(TestClock::new(START_MS)),
        Arc::new(TestHomeserver::new()),
        ProtocolSpec::default(),
    );
    let id = signer.identity();
    let keys = id.app_keys("phone");
    let app = AppSpec::new(&["tasks"]);
    let auth = AuthRequest {
        client_id: "tasks.example".into(),
        client_key: [4; 32],
        caps: format!("{}:rw", app_record_path(&keys.app_id_bytes())),
        secret: [8; 32],
    };
    let cert = issue_cert(id.key(), &keys, &app, START_MS).unwrap();
    let req = AppRequest::sign(&keys, AppRequestBody::new(&keys, app.scopes, &auth)).unwrap();
    let doc = signer
        .next_doc(|b| {
            b.apps.push(ListedApp {
                app_id: cert.app_id(),
                cert: cert.hash(),
            })
        })
        .unwrap();
    let approval = Approval::issue(id.key(), &req, cert, doc, &|_| true).unwrap();
    let claim = ApprovalClaim::sign(id.key(), &auth, &approval).unwrap();
    (auth, id.public(), claim.plaintext())
}

#[test]
fn test_approval_inbox_capacity_and_address() {
    assert_eq!(check_capacity(PART, 2), Ok(()));
    assert_eq!(check_capacity(PART + 1, 3), Err(Error::Capacity));
    assert_eq!(check_capacity(98 * PART, 100), Ok(()));
    assert_eq!(check_capacity(98 * PART + 1, 100), Err(Error::Capacity));
    assert_eq!(check_capacity(MAX_BYTES, 514), Ok(()));
    assert_eq!(check_capacity(MAX_BYTES + 1, 514), Err(Error::InvalidClaim));
    for endpoint in [
        "ftp://relay.example/inbox",
        "https://user@relay.example/inbox",
        "https://relay.example/link",
        "https://relay.example/inbox?x",
        "https://relay.example/inbox//",
    ] {
        assert!(matches!(
            Inbox::new(Url::parse(endpoint).unwrap(), [0; 32]),
            Err(Error::InvalidInbox)
        ));
    }
}

#[tokio::test]
async fn test_approval_signed_bytes_and_receipt() {
    let (auth, identity, claim) = signed();
    let inbox = inbox(auth.secret);
    let body = inbox.seal(&claim).unwrap();
    assert_eq!(inbox.open_saved(&body).unwrap(), claim);
    let index = Index::new(&body).unwrap();
    let root = inbox.channel().unwrap();
    let messages = RefCell::new(HashMap::new());
    inbox
        .upload(&body, |url, bytes| {
            assert!(bytes.len() <= PART);
            if url == root {
                assert_eq!(messages.borrow().len(), index.count());
            }
            assert!(messages.borrow_mut().insert(url, bytes).is_none());
            ready(Ok(()))
        })
        .await
        .unwrap();
    let mut messages = messages.into_inner();
    let delivery = inbox
        .receive(|url, limit| {
            let bytes = messages.get(&url).unwrap();
            assert!(bytes.len() <= limit);
            ready(Ok(Some(bytes.clone())))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(delivery.claim, claim);
    ApprovalClaim::from_plaintext(&delivery.claim)
        .unwrap()
        .verify(&identity, &auth)
        .unwrap();

    let saved = serde_json::to_vec(&delivery.receipt).unwrap();
    let mut incomplete = serde_json::to_value(&delivery.receipt).unwrap();
    incomplete.as_object_mut().unwrap().remove("index");
    assert!(serde_json::from_value::<Receipt>(incomplete).is_err());
    let mut receipt: Receipt = serde_json::from_slice(&saved).unwrap();
    let deleted = RefCell::new(Vec::new());
    inbox
        .cleanup(&mut receipt, |url| {
            deleted.borrow_mut().push(url);
            ready(Ok(()))
        })
        .await
        .unwrap();
    let deleted = deleted.into_inner();
    assert_eq!(deleted.last(), Some(&root));
    assert_eq!(deleted.len(), messages.len());
    for url in deleted {
        assert!(messages.remove(&url).is_some());
    }
}

#[tokio::test]
async fn test_approval_single_message_and_mismatched_receipt() {
    let a = inbox([1; 32]);
    let b = inbox([2; 32]);
    let claim = vec![7; PART - 40];
    let body = a.seal(&claim).unwrap();
    assert_eq!(body.len(), PART);
    let posted = RefCell::new(None);
    a.upload(&body, |url, bytes| {
        assert_eq!(url, a.channel().unwrap());
        assert_eq!(bytes, body);
        assert!(posted.replace(Some(bytes)).is_none());
        ready(Ok(()))
    })
    .await
    .unwrap();
    let mut received = a
        .receive(|_, _| ready(Ok(posted.take())))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.claim, claim);
    assert!(received.receipt.index.is_none());
    serde_json::from_value::<Receipt>(serde_json::to_value(&received.receipt).unwrap()).unwrap();
    let no_delete = |_| ready(Err(Error::Unavailable));
    assert_eq!(
        b.cleanup(&mut received.receipt, no_delete).await,
        Err(Error::InvalidMessage)
    );
    received.receipt.next = 1;
    assert_eq!(
        a.cleanup(&mut received.receipt, no_delete).await,
        Err(Error::InvalidMessage)
    );
    assert_eq!(a.seal(&[0; 64]), Err(Error::InvalidClaim));
}

#[tokio::test]
async fn test_approval_piece_length_digest_and_missing_piece() {
    let inbox = inbox([7; 32]);
    let sealed = inbox.seal(&[1; PART]).unwrap();
    let index = Index::new(&sealed).unwrap();
    let first = index.piece(&inbox, 0).unwrap();
    let root = inbox.channel().unwrap();
    let failed = inbox
        .upload(&sealed, |url, _| {
            assert_ne!(url, root);
            ready(if url == first {
                Ok(())
            } else {
                Err(Error::Unavailable)
            })
        })
        .await;
    assert_eq!(failed, Err(Error::Unavailable));
    for tail in [None, Some(vec![0; 39]), Some(vec![0; 40])] {
        let result = inbox
            .collect(
                &|url, _| {
                    ready(Ok(if url == first {
                        Some(sealed[..PART].to_vec())
                    } else {
                        tail.clone()
                    }))
                },
                &index,
            )
            .await;
        if tail.is_none() {
            assert_eq!(result, Ok(None));
        } else {
            assert_eq!(result, Err(Error::InvalidMessage));
        }
    }
    let restored = inbox
        .collect(
            &|url, _| {
                let bytes = if url == first {
                    &sealed[..PART]
                } else {
                    &sealed[PART..]
                };
                ready(Ok(Some(bytes.to_vec())))
            },
            &index,
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restored, vec![1; PART]);
}

#[tokio::test]
async fn test_approval_cleanup_persists_progress_on_throttle() {
    let inbox = inbox([8; 32]);
    let index = Index::new(&vec![1; PART * PARALLEL + 1]).unwrap();
    let last = index.piece(&inbox, PARALLEL).unwrap();
    let mut receipt = Receipt {
        channel: fingerprint(&inbox.channel().unwrap()),
        index: Some(index),
        next: 0,
    };
    let err = inbox
        .cleanup(&mut receipt, |url| {
            ready(if url == last {
                Err(Error::Server {
                    status: 429,
                    retry_after: Some(Duration::from_secs(25)),
                })
            } else {
                Ok(())
            })
        })
        .await
        .unwrap_err();
    assert_eq!(err.backoff(), Some(Duration::from_secs(25)));
    assert_eq!(receipt.next, PARALLEL);
    let mut restored: Receipt =
        serde_json::from_slice(&serde_json::to_vec(&receipt).unwrap()).unwrap();
    let deleted = RefCell::new(Vec::new());
    inbox
        .cleanup(&mut restored, |url| {
            deleted.borrow_mut().push(url);
            ready(Ok(()))
        })
        .await
        .unwrap();
    assert_eq!(deleted.into_inner(), [last, inbox.channel().unwrap()]);
    assert_eq!(delete_budget(98), Duration::from_secs(39));
}
