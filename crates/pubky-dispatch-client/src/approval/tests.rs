//! Messages in memory, then the public calls over a loopback relay. The host verifies the
//! claim before committing a receipt.

mod relay;

use std::cell::RefCell;
use std::collections::HashMap;
use std::future::ready;
use std::sync::Arc;
use std::time::Instant;

use inbox_http::Client;
use pubky_dispatch_core::records::{
    AppRequest, AppRequestBody, Approval, AuthRequest, ListedApp, app_record_path,
};

use relay::{Answer, Relay};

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

/// Long enough that only a relay that never answers reaches it.
const WAIT: Duration = Duration::from_secs(30);

pub(super) fn client() -> Client {
    // A workspace build gives this client TLS, which needs a provider even for plain HTTP.
    let _ = rustls::crypto::ring::default_provider().install_default();
    let none = inbox_http::redirect::Policy::none();
    Client::builder().redirect(none).build().unwrap()
}

/// Posts `claim` as the signer does.
async fn deliver(relay: &Relay, secret: [u8; 32], claim: &[u8]) {
    let inbox = relay.inbox(secret);
    let sealed = inbox.seal(claim).unwrap();
    inbox
        .post_sealed(&client(), &sealed, 100, || WAIT)
        .await
        .unwrap();
}

/// Reads the delivered claim and returns its receipt.
async fn receipt(relay: &Relay, secret: [u8; 32]) -> Receipt {
    let read = relay.inbox(secret).read(&client(), WAIT).await;
    read.unwrap().unwrap().receipt
}

fn refused(status: u16) -> Error {
    Error::Server {
        status,
        retry_after: None,
    }
}

#[tokio::test]
async fn test_approval_relay_round_trip_with_restored_receipt() {
    let (auth, identity, signed) = signed();
    for (claim, split) in [(signed, true), (vec![7; PART - 40], false)] {
        let relay = Relay::start();
        deliver(&relay, auth.secret, &claim).await;
        let mut posted = relay.paths("POST");
        assert_eq!(posted.len() > 1, split);

        let inbox = relay.inbox(auth.secret);
        let delivery = inbox.read(&client(), WAIT).await.unwrap().unwrap();
        assert_eq!(delivery.claim, claim);
        if split {
            ApprovalClaim::from_plaintext(&delivery.claim)
                .unwrap()
                .verify(&identity, &auth)
                .unwrap();
        }
        assert_eq!(relay.kept(), posted.len());
        let saved = serde_json::to_vec(&delivery.receipt).unwrap();
        drop((inbox, delivery));

        let mut restored: Receipt = serde_json::from_slice(&saved).unwrap();
        let inbox = relay.inbox(auth.secret);
        inbox.acknowledge(&client(), &mut restored).await.unwrap();
        assert_eq!(relay.kept(), 0);
        // The signer posts the root last. Pieces travel in parallel, in any order.
        let mut deleted = relay.paths("DELETE");
        assert_eq!(deleted.pop(), posted.pop());
        posted.sort();
        deleted.sort();
        assert_eq!(deleted, posted);
    }
}

#[tokio::test]
async fn test_approval_relay_delete_of_a_missing_message_is_done() {
    let (auth, _, claim) = signed();
    let relay = Relay::start();
    deliver(&relay, auth.secret, &claim).await;
    let mut receipt = receipt(&relay, auth.secret).await;
    let inbox = relay.inbox(auth.secret);

    relay.answer(Answer::Status(404, String::new()));
    let done = inbox.acknowledge(&client(), &mut receipt).await;
    assert_eq!(done, Ok(()));
    assert_eq!(relay.paths("DELETE").len(), relay.paths("POST").len());

    relay.answer(Answer::Status(500, String::new()));
    let failed = inbox.acknowledge(&client(), &mut receipt).await;
    assert_eq!(failed, Err(refused(500)));
}

#[tokio::test]
async fn test_approval_relay_read_pending_and_missing() {
    let relay = Relay::start();
    let inbox = relay.inbox([1; 32]);
    relay.answer(Answer::Status(408, String::new()));
    assert!(inbox.read(&client(), WAIT).await.unwrap().is_none());
    relay.answer(Answer::Status(404, String::new()));
    let missing = inbox.read(&client(), WAIT).await;
    assert_eq!(missing.err(), Some(refused(404)));
    assert_eq!(relay.paths("GET").len(), 2);
}

#[tokio::test]
async fn test_approval_relay_redirect_is_never_followed() {
    let secret = [2; 32];
    let claim = vec![7; 110];
    for status in [302, 307] {
        // The target keeps the same message, so it would answer a followed redirect.
        let (relay, target) = (Relay::start(), Relay::start());
        deliver(&relay, secret, &claim).await;
        deliver(&target, secret, &claim).await;
        let mut receipt = receipt(&relay, secret).await;
        let path = relay.paths("POST").remove(0);
        assert_eq!(target.paths("POST"), [path.as_str()]);
        relay.answer(Answer::Status(
            status,
            format!("location: {}{path}\r\n", target.origin),
        ));

        let inbox = relay.inbox(secret);
        let read = inbox.read(&client(), WAIT).await;
        assert_eq!(read.err(), Some(refused(status)));
        let deleted = inbox.acknowledge(&client(), &mut receipt).await;
        assert_eq!(deleted, Err(refused(status)));
        assert!(target.paths("GET").is_empty());
        assert!(target.paths("DELETE").is_empty());
    }
}

/// Sends every request to `origin`, as a host that resolves the relay itself does.
struct Resolving {
    client: Client,
    origin: Url,
}

impl InboxHttp for Resolving {
    async fn request(
        &self,
        method: inbox_http::Method,
        mut url: Url,
    ) -> Result<inbox_http::RequestBuilder, Error> {
        url.set_host(self.origin.host_str()).unwrap();
        url.set_port(self.origin.port()).unwrap();
        Ok(self.client.request(method, url))
    }
}

#[tokio::test]
async fn test_approval_relay_answer_must_come_from_the_prepared_destination() {
    let secret = [6; 32];
    let claim = vec![7; 110];
    let (relay, target) = (Relay::start(), Relay::start());
    deliver(&relay, secret, &claim).await;
    deliver(&target, secret, &claim).await;
    let path = relay.paths("POST").remove(0);
    // The sign-in names another host and port than the ones that answer.
    let inbox = Inbox::new(Url::parse("http://relay.example/inbox").unwrap(), secret).unwrap();
    let origin = Url::parse(&relay.origin).unwrap();
    let host = Resolving {
        client: client(),
        origin: origin.clone(),
    };
    let mut delivery = inbox.read(&host, WAIT).await.unwrap().unwrap();
    assert_eq!(delivery.claim, claim);

    // This client breaks the rule and follows redirects. The target's answer is refused.
    let following = Resolving {
        client: Client::new(),
        origin,
    };
    relay.answer(Answer::Status(
        307,
        format!("location: {}{path}\r\n", target.origin),
    ));
    let read = inbox.read(&following, WAIT).await;
    assert_eq!(read.err(), Some(Error::Unavailable));
    assert_eq!(target.paths("GET"), [path.as_str()]);
    let receipt = &mut delivery.receipt;
    let deleted = inbox.acknowledge(&following, receipt).await;
    assert_eq!(deleted, Err(Error::Unavailable));

    relay.answer(Answer::Retained);
    inbox.acknowledge(&host, receipt).await.unwrap();
    assert_eq!(relay.kept(), 0);
}

#[tokio::test]
async fn test_approval_relay_chunked_body_limit() {
    let relay = Relay::start();
    let inbox = relay.inbox([3; 32]);
    let claim = vec![7; PART - 40];
    let mut body = inbox.seal(&claim).unwrap();
    assert_eq!(body.len(), PART);
    relay.answer(Answer::Chunked {
        body: body.clone(),
        ended: true,
    });
    let delivery = inbox.read(&client(), WAIT).await.unwrap().unwrap();
    assert_eq!(delivery.claim, claim);

    // The read stops at the limit without waiting for the end of the body.
    body.push(0);
    relay.answer(Answer::Chunked { body, ended: false });
    let read = inbox.read(&client(), WAIT).await;
    assert_eq!(read.err(), Some(Error::Oversized { limit: PART }));
}

#[tokio::test]
async fn test_approval_relay_throttle_backoff() {
    let secret = [4; 32];
    let relay = Relay::start();
    deliver(&relay, secret, &[7; 110]).await;
    let mut receipt = receipt(&relay, secret).await;
    let inbox = relay.inbox(secret);
    for (header, seconds) in [("retry-after: 7\r\n", 7), ("", 1)] {
        relay.answer(Answer::Status(429, header.into()));
        let backoff = Some(Duration::from_secs(seconds));
        let read = inbox.read(&client(), WAIT).await.err().unwrap();
        assert_eq!(read.backoff(), backoff);
        let deleted = inbox.acknowledge(&client(), &mut receipt).await;
        assert_eq!(deleted.unwrap_err().backoff(), backoff);
    }
    relay.answer(Answer::Retained);
    inbox.acknowledge(&client(), &mut receipt).await.unwrap();
    assert_eq!(relay.kept(), 0);
}

#[tokio::test]
async fn test_approval_relay_silence_is_pending_at_the_deadline() {
    let (auth, _, claim) = signed();
    let relay = Relay::start();
    deliver(&relay, auth.secret, &claim).await;
    let inbox = relay.inbox(auth.secret);
    relay.answer(Answer::Silent);
    let wait = Duration::from_secs(1);
    let start = Instant::now();
    assert!(inbox.read(&client(), wait).await.unwrap().is_none());
    assert!(start.elapsed() >= wait);
    assert_eq!(relay.paths("GET").len(), 1);

    relay.answer(Answer::Retained);
    let delivery = inbox.read(&client(), WAIT).await.unwrap().unwrap();
    assert_eq!(delivery.claim, claim);
    assert!(relay.paths("DELETE").is_empty());
    assert_eq!(relay.kept(), relay.paths("POST").len());
}
