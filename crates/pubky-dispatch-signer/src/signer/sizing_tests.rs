//! Size budgeting, cap-edge, and recovery tests built on the vector signer fixture
//! (Dispatch spec 12.2, 12.5, 12.6, 12.8; Dispatch wire 3.3, 3.7, 3.8, 3.12, 3.13, 7.1).
//!
//! Expensive deterministic fixtures (the pre-signed wallet certificates, the valid domain
//! origin table, and the edge-sizing parameters) are cached once via [`OnceLock`] and found
//! by binary search rather than linear scans.

// Test code reading fixed vector files: a failure is a test failure.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex, OnceLock};

use pubky_dispatch_client::store::{MemoryStore, StoreHandle};
use pubky_dispatch_client::testing::Fault;
use pubky_dispatch_core::http::{
    self, BodyField, ReceivedHeaders, ReceivedRequest, RequestHeaders, RequestTarget, ResponseParts,
};
use pubky_dispatch_core::keys::IdentityKey;
use pubky_dispatch_core::records::{
    ACCOUNT_OBSERVATION_VALIDITY_MS, AccountAssociation, AccountObservationBody, AppCert,
    CarriedAccountObservation, EnrollmentIntent, IdentityBody, IdentityDoc,
    MAX_ACCOUNT_OBSERVATION_BYTES, MAX_CARRIED_ACCOUNT_OBSERVATION_BYTES,
    MAX_ENROLLMENT_INTENT_BYTES, RenewedCert,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;

use super::vector_cases::{
    OldSigner, VECTOR_START_MS, Vault, VectorScopes, app_keys, document, load, old_signer,
    old_signer_at, phone_one_time_vault, phone_request,
};
use super::{CertChange, Signer, SignerEnv, UserConfirmed};
use crate::alert::Alert;
use crate::error::{Refusal, SignerError, SizedBody};
use crate::protocol::Protocols;

const MAX_CACHED_CERTS: u32 = 1_700;

/// Pre-signed earlier wallet certificates (`(signed_doc, cert_hash)`), computed once and
/// reused across every sizing test so tests never repeat tens of thousands of Ed25519
/// signings.
fn wallet_certs(key: &IdentityKey) -> &'static [(SignedDoc, [u8; 32])] {
    static CERTS: OnceLock<Vec<(SignedDoc, [u8; 32])>> = OnceLock::new();
    CERTS.get_or_init(|| {
        let listed = AppCert::verify(&document("wallet certificate"), &key.public()).unwrap();
        (0..MAX_CACHED_CERTS)
            .map(|n| {
                let mut earlier = listed.body().clone();
                earlier.issued_at -= u64::from(n) + 1;
                let cert = AppCert::issue(key, earlier).unwrap();
                (cert.signed().clone(), cert.hash())
            })
            .collect()
    })
}

/// Push `entries` genuinely issued earlier wallet certificates into `old`'s state and return
/// their `RenewedCert` entries with `until`.
fn push_wallet_renewed(old: &mut OldSigner, entries: u32, until: Option<u64>) -> Vec<RenewedCert> {
    let certs = wallet_certs(&old.key);
    assert!(entries as usize <= certs.len());
    let wallet = old.signer.identity_doc().unwrap().unwrap().body().apps[0].app_id;
    certs
        .iter()
        .take(entries as usize)
        .map(|(signed, hash)| {
            old.signer.state.certs.push(signed.clone());
            RenewedCert {
                app_id: wallet,
                cert: *hash,
                until,
            }
        })
        .collect()
}

/// alice's version 3 as version 4, with `entries` `renewed` entries of the wallet, closed
/// at `until` or open, held by the Dispatch and taken by the old signer as delivered. Each entry
/// names a certificate the signer issued and holds, as a hand-over carries them all (wire
/// 3.12).
async fn with_renewed(old: &mut OldSigner, entries: u32, until: Option<u64>) -> IdentityDoc {
    let v3 = old.signer.identity_doc().unwrap().unwrap();
    assert_eq!(v3.version(), 3);
    let mut body = v3.body().clone();
    body.version = 4;
    body.renewed = push_wallet_renewed(old, entries, until);
    let large = IdentityDoc::sign(&old.key, body).unwrap();
    old.dispatch.deliver_identity(&large).unwrap();
    old.signer
        .delivered(
            old.signer.service().unwrap(),
            large.signed().clone(),
            Some(v3.hash()),
            None,
        )
        .await
        .unwrap();
    large
}

fn near_limit(signer: &Signer) -> bool {
    signer
        .alerts()
        .iter()
        .any(|alert| matches!(alert, Alert::IdentityNearLimit { .. }))
}

async fn receive_on_phone(old: &OldSigner, phone: &super::ReceivingApp) -> Signer {
    let env = SignerEnv {
        store: StoreHandle::inline(Arc::new(MemoryStore::new())),
        clock: old.clock.clone(),
        transport: old.transport.clone(),
        homeserver: old.homeserver.clone(),
        protocols: Protocols::new(vec![Arc::new(VectorScopes::new())]).unwrap(),
    };
    Signer::receive_hand_over(
        env,
        phone,
        phone_one_time_vault(),
        Arc::new(Vault(Mutex::new(None))),
    )
    .await
    .unwrap()
}

async fn deliver_padded_v5(old: &mut OldSigner, entries: u32) -> IdentityDoc {
    let large = with_renewed(old, entries, Some(VECTOR_START_MS)).await;
    let mut body = large.body().clone();
    body.version = 5;
    let five = IdentityDoc::sign(&old.key, body).unwrap();
    old.dispatch.deliver_identity(&five).unwrap();
    old.signer
        .delivered(
            old.signer.service().unwrap(),
            five.signed().clone(),
            Some(large.hash()),
            None,
        )
        .await
        .unwrap();
    five
}

/// The measure of `body`, priced conservatively with full `prev` and `MAX_INT` counters,
/// that comes nearest its cap, as the signer judges it (Dispatch wire 3.3, 3.7).
fn binding(
    signer: &Signer,
    body: &pubky_dispatch_core::records::IdentityBody,
    _prev: Option<[u8; 32]>,
) -> super::Measure {
    let priced = super::priced_for_removal(body);
    super::measures(&signer.state, &priced, Some([0; 32]))
        .unwrap()
        .into_iter()
        .max_by(|a, b| (a.bytes * b.limit).cmp(&(b.bytes * a.limit)))
        .unwrap()
}

/// How many closed `renewed` entries alice's version 3 can take with the body that binds,
/// a move's enrollment, at least `margin` bytes under its cap, found by binary search.
fn entries_near_the_cap(signer: &Signer, margin: usize) -> u32 {
    let v3 = signer.identity_doc().unwrap().unwrap();
    assert_eq!(v3.version(), 3);
    let fits = |entries: u32| {
        let mut body = v3.body().clone();
        body.version = 6;
        body.renewed = (0..entries)
            .map(|n| {
                let mut cert = [0u8; 32];
                cert[..4].copy_from_slice(&n.to_be_bytes());
                RenewedCert {
                    app_id: body.apps[0].app_id,
                    cert,
                    until: Some(VECTOR_START_MS),
                }
            })
            .collect();
        let measure = binding(signer, &body, Some(v3.hash()));
        assert_eq!(measure.body, SizedBody::Enrollment);
        measure.bytes + margin <= measure.limit
    };
    let (mut low, mut high) = (0u32, 2_000u32);
    while low < high {
        let mid = (low + high).div_ceil(2);
        if fits(mid) {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    assert!(fits(low));
    low
}

/// One valid canonical origin for each permitted domain length (Dispatch wire 3.3, 7.1).
fn size_origin(domain_len: usize) -> String {
    use pubky_dispatch_core::net::{MAX_DOMAIN_LABEL_LEN, MAX_DOMAIN_LEN, MAX_ORIGIN_LEN};
    assert!((1..=MAX_DOMAIN_LEN).contains(&domain_len));
    let count = (domain_len + 1).div_ceil(MAX_DOMAIN_LABEL_LEN + 1);
    let mut remaining = domain_len - (count - 1);
    let mut labels = Vec::new();
    for left in (1..=count).rev() {
        let len = (remaining - (left - 1)).min(MAX_DOMAIN_LABEL_LEN);
        labels.push("a".repeat(len));
        remaining -= len;
    }
    let host = labels.join(".");
    assert_eq!(host.len(), domain_len);
    let origin = format!("https://{host}:65535");
    assert!(origin.len() <= MAX_ORIGIN_LEN);
    assert!(pubky_dispatch_core::records::is_origin(&origin));
    origin
}

fn all_origins() -> &'static [String] {
    static ORIGINS: OnceLock<Vec<String>> = OnceLock::new();
    ORIGINS.get_or_init(|| {
        (1..=pubky_dispatch_core::net::MAX_DOMAIN_LEN)
            .map(size_origin)
            .collect()
    })
}

/// Select the count and original origin using the actual body/envelope serializers.
/// The selected account and issued history are constructed before the action under test.
fn size_parameters(old: &OldSigner, future: &IdentityBody, lo: usize, hi: usize) -> (u32, String) {
    assert!(lo <= hi);
    static CENTER: OnceLock<u32> = OnceLock::new();
    let center = *CENTER.get_or_init(|| entries_near_the_cap(&old.signer, 400));
    let origins = all_origins();
    for entries in center.saturating_sub(4)..=(center + 4).min(1_999) {
        let mut body = future.clone();
        let app_id = body.apps[0].app_id;
        body.renewed.extend((0..entries).map(|n| {
            let mut cert = [0; 32];
            cert[..4].copy_from_slice(&n.to_be_bytes());
            RenewedCert {
                app_id,
                cert,
                until: Some(VECTOR_START_MS),
            }
        }));
        let mut measure = |origin: &str| {
            body.inbox.url = origin.into();
            let measured = binding(&old.signer, &body, Some([0; 32]));
            assert_eq!(measured.body, SizedBody::Enrollment);
            measured
        };
        let at = origins.partition_point(|origin| {
            let measured = measure(origin);
            measured.bytes + hi < measured.limit
        });
        if let Some(origin) = origins.get(at) {
            let measured = measure(origin);
            if measured.bytes + lo <= measured.limit && measured.bytes + hi >= measured.limit {
                return (entries, origin.clone());
            }
        }
    }
    panic!("a renewal count and valid original origin within the byte window")
}

/// Cached `(entries, origin)` for `prepare_age_change` across common byte windows.
fn cached_age_parameters(old: &OldSigner, lo: usize, hi: usize) -> (u32, String) {
    let compute = || {
        let mut future = old.signer.identity_doc().unwrap().unwrap().body().clone();
        future.version = 6;
        future.record_max_age = Some(60);
        future.renewed.clear();
        size_parameters(old, &future, lo, hi)
    };
    match (lo, hi) {
        (16, 20) => {
            static PARAMS: OnceLock<(u32, String)> = OnceLock::new();
            PARAMS.get_or_init(compute).clone()
        }
        (16, 30) => {
            static PARAMS: OnceLock<(u32, String)> = OnceLock::new();
            PARAMS.get_or_init(compute).clone()
        }
        _ => compute(),
    }
}

/// Pad version 5 so the proposed age change in version 6 lands `lo..=hi` bytes under the cap.
async fn prepare_age_change(old: &mut OldSigner, lo: usize, hi: usize) -> super::Measure {
    let (entries, origin) = cached_age_parameters(old, lo, hi);
    *old = Box::pin(old_signer_at(&origin)).await;
    let five = deliver_padded_v5(old, entries).await;
    let mut six = five.body().clone();
    six.version = 6;
    six.record_max_age = Some(60);
    binding(&old.signer, &six, Some(five.hash()))
}

/// A maximum-size, authenticated takeover intent (Dispatch account binding 2.1).
pub(super) fn maximum_move_intent(key: &IdentityKey, origin: &str) -> EnrollmentIntent {
    let service = IdentityKey::from_secret([7; 32]);
    let created = VECTOR_START_MS - 500;
    let mut body = AccountObservationBody {
        identity: key.public(),
        origin: origin.into(),
        service_key: service.public(),
        store_id: [9; 16],
        association: AccountAssociation::Mark,
        created: Some(created),
        erased_at: Some(VECTOR_START_MS - 1_000),
        observed_at: VECTOR_START_MS,
        expires_at: VECTOR_START_MS + ACCOUNT_OBSERVATION_VALIDITY_MS,
    }
    .to_json()
    .unwrap();
    assert!(body.len() <= MAX_ACCOUNT_OBSERVATION_BYTES);
    body.resize(MAX_ACCOUNT_OBSERVATION_BYTES, b' ');
    let path = format!("/v1/{}/account", key.id());
    let headers = RequestHeaders {
        timestamp: pubky_dispatch_core::time::rfc3339_seconds(VECTOR_START_MS),
        identity: key.id(),
        app: None,
        cert: None,
        invite_code: None,
        created: None,
    };
    let request_signature = http::sign_request(
        key,
        &RequestTarget {
            method: "GET",
            path_and_query: &path,
            body: &[],
            origin,
        },
        &headers,
    );
    let signature = pubky_dispatch_core::enc::b64(&request_signature);
    let received = ReceivedHeaders::of([
        (http::header::IDENTITY, headers.identity.as_bytes()),
        (http::header::TIMESTAMP, headers.timestamp.as_bytes()),
        (http::header::SIGNATURE, signature.as_bytes()),
    ]);
    let sig = http::sign_response(
        &service,
        &ResponseParts {
            status: 200,
            request: ReceivedRequest {
                method: "GET",
                path_and_query: &path,
                body: BodyField::read(&[]),
                origin,
                headers: &received,
            },
            server_time: &pubky_dispatch_core::time::rfc3339(VECTOR_START_MS),
            head: None,
            body: &body,
        },
    );
    let observation = CarriedAccountObservation {
        body,
        sig,
        request_timestamp: headers.timestamp,
        request_signature,
    };
    observation.verify(&key.public(), origin).unwrap();
    assert_eq!(
        serde_json::to_vec(&observation).unwrap().len(),
        MAX_CARRIED_ACCOUNT_OBSERVATION_BYTES
    );
    let intent = EnrollmentIntent::Takeover {
        created,
        observation,
    };
    assert_eq!(
        serde_json::to_vec(&intent).unwrap().len(),
        MAX_ENROLLMENT_INTENT_BYTES
    );
    intent
}

/// The body a real move sends for `doc`, built as `DispatchClient::enroll` builds it, at the
/// longest origin a Dispatch may have, naming every App ID the records revoked and `doc`'s
/// `removed`: its length.
fn real_move_request(old: &OldSigner, doc: &IdentityDoc) -> usize {
    let host = format!(
        "{}.{}.{}.{}",
        "a".repeat(63),
        "b".repeat(63),
        "c".repeat(63),
        "d".repeat(61)
    );
    assert_eq!(host.len(), pubky_dispatch_core::net::MAX_DOMAIN_LEN);
    let origin = format!("https://{host}:65535");
    assert_eq!(origin.len(), pubky_dispatch_core::net::MAX_ORIGIN_LEN);
    assert!(pubky_dispatch_core::records::is_origin(&origin));
    let mut revoked = old.signer.state.revocation.tombstones.clone();
    revoked.extend(doc.body().removed.iter().map(|r| r.app_id));
    let enrollment = pubky_dispatch_core::records::Enrollment::sign(
        &old.key,
        pubky_dispatch_core::records::EnrollmentBody {
            identity: old.key.public(),
            intent: maximum_move_intent(&old.key, &origin),
            origin,
            nonce: [7; 16],
            policy: doc.body().policy,
            identity_doc: Some(doc.signed().clone()),
            revoked_apps: Some(revoked),
        },
    )
    .unwrap();
    enrollment.to_request_json().unwrap().len()
}

/// The enrollment measure for `body` built on `prev`.
fn enrollment_measure(
    old: &OldSigner,
    body: &pubky_dispatch_core::records::IdentityBody,
    prev: [u8; 32],
) -> super::Measure {
    super::measures(&old.signer.state, body, Some(prev))
        .unwrap()
        .into_iter()
        .find(|m| m.body == SizedBody::Enrollment)
        .unwrap()
}

/// alice at version 5, padded so that the signer's own version 6 (`record_max_age`) lands
/// `lo..=hi` bytes under the enrollment cap, then version 6 signed by the signer. Returns
/// version 6 and the cap.
async fn at_the_edge(old: &mut OldSigner, lo: usize, hi: usize) -> (IdentityDoc, usize) {
    let measure = prepare_age_change(old, lo, hi).await;
    assert_eq!(measure.body, SizedBody::Enrollment);
    assert!(measure.bytes + lo <= measure.limit && measure.bytes + hi >= measure.limit);
    let six = old.signer.set_record_max_age(Some(60)).await.unwrap();
    (six, super::enrollment_limit().unwrap())
}

/// alice padded so that a reduction of the wallet, as the signer measures its renewing
/// version (one more entry, closed, at the next epoch), lands 16 to 20 bytes under the
/// enrollment cap. Returns the wallet and the reduction to ask for.
async fn reduction_at_the_edge(old: &mut OldSigner) -> ([u8; 16], CertChange) {
    let alice = old.key.public();
    let renewed = AppCert::verify(&document("wallet certificate, renewed"), &alice).unwrap();
    let keys = load("keys.json");
    let wallet = app_keys(&keys, "wallet").app_id_bytes();
    let renewing = |body: &IdentityBody| {
        let mut body = body.clone();
        body.version = 6;
        body.renewed.push(RenewedCert {
            app_id: wallet,
            cert: body.apps[0].cert,
            until: Some(0),
        });
        body.apps[0].cert = renewed.hash();
        body.data_epoch += 1;
        body
    };
    static REDUCTION_PARAMS: OnceLock<(u32, String)> = OnceLock::new();
    let (entries, origin) = REDUCTION_PARAMS
        .get_or_init(|| {
            let mut baseline = old.signer.identity_doc().unwrap().unwrap().body().clone();
            baseline.renewed.clear();
            size_parameters(old, &renewing(&baseline), 16, 20)
        })
        .clone();
    *old = Box::pin(old_signer_at(&origin)).await;
    let five = deliver_padded_v5(old, entries).await;
    let measure = binding(&old.signer, &renewing(five.body()), Some(five.hash()));
    assert_eq!(measure.body, SizedBody::Enrollment);
    assert!(measure.bytes + 16 <= measure.limit && measure.bytes + 20 >= measure.limit);
    old.clock.set_ms(VECTOR_START_MS + 2 * 60_000);
    let change = CertChange {
        scopes: Some(renewed.scopes().to_vec()),
        expires_at: Some(renewed.expires_at()),
    };
    (wallet, change)
}

/// The size check on a delivered version (Dispatch wire 3.7, 7.1): alice's version 3 with about
/// 1,200 `renewed` entries passes three quarters of the cap a delivery and a move's enrollment
/// share, and the user is told; a smaller version after it clears the alert.
#[tokio::test]
async fn test_sizing_old_signer_tells_of_an_identity_near_the_limit() {
    let mut old = old_signer().await;
    let v3 = IdentityDoc::verify(&document("alice identity.json"), &old.key.public()).unwrap();
    let mut body = v3.body().clone();
    body.version = 4;
    let app_id = body.apps[0].app_id;
    body.renewed = (0..1_200u32)
        .map(|n| {
            let mut cert = [0u8; 32];
            cert[..4].copy_from_slice(&n.to_be_bytes());
            RenewedCert {
                app_id,
                cert,
                until: Some(VECTOR_START_MS),
            }
        })
        .collect();
    let large = IdentityDoc::sign(&old.key, body).unwrap();
    old.signer
        .delivered(
            old.signer.service().unwrap(),
            large.signed().clone(),
            Some(v3.hash()),
            None,
        )
        .await
        .unwrap();
    assert!(near_limit(&old.signer), "{:?}", old.signer.alerts());
    let mut small = v3.body().clone();
    small.version = 5;
    let small = IdentityDoc::sign(&old.key, small).unwrap();
    old.signer
        .delivered(
            old.signer.service().unwrap(),
            small.signed().clone(),
            Some(large.hash()),
            None,
        )
        .await
        .unwrap();
    assert!(!near_limit(&old.signer));
}

/// About 900 `renewed` entries: a delivery carrying the version stays under three quarters of
/// the cap, but a move's enrollment, which carries it encoded twice, is past it, and the user
/// is told (Dispatch wire 3.7, 7.1).
#[tokio::test]
async fn test_sizing_old_signer_measures_the_enrollment_form_too() {
    let mut old = old_signer().await;
    let v3 = IdentityDoc::verify(&document("alice identity.json"), &old.key.public()).unwrap();
    let large = with_renewed(&mut old, 900, Some(VECTOR_START_MS)).await;
    let delivery = pubky_dispatch_core::http::IdentityDelivery {
        identity: large.signed().clone(),
        prev: Some(v3.hash()),
    };
    let limit = super::identity_limit().unwrap();
    assert!(
        delivery.to_json().len() * 4 <= limit * 3,
        "the delivery alone is under"
    );
    assert!(near_limit(&old.signer));
}

/// An identity over the size a delivery may carry: a change that keeps it there is refused
/// before anything is signed, and so is the automatic renewal, which the run skips with the
/// near-limit alert. A revocation keeps as many closed entries as fit and goes through
/// (Dispatch wire 7.1, 3.3).
#[tokio::test]
async fn test_sizing_old_signer_signs_nothing_over_the_cap_but_a_removal() {
    let mut old = old_signer().await;
    let parent = with_renewed(&mut old, 1_560, Some(VECTOR_START_MS)).await;
    let puts = |old: &OldSigner| {
        old.transport
            .requests()
            .iter()
            .filter(|r| r.method == "PUT" && r.path_and_query.ends_with("/identity"))
            .count()
    };
    let sent = puts(&old);
    let refused = old.signer.set_record_max_age(Some(60)).await.unwrap_err();
    assert!(
        matches!(
            refused,
            SignerError::Refused(Refusal::IdentityTooLarge { .. })
        ),
        "{refused:?}"
    );
    // Past half the certificates' lifetimes: a renewal is refused, so the run renews nothing,
    // and says why.
    old.clock.set_ms(VECTOR_START_MS + 200 * 86_400_000);
    let keys = load("keys.json");
    let phone = app_keys(&keys, "phone").app_id_bytes();
    let refused = old
        .signer
        .renew(phone, CertChange::default())
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            SignerError::Refused(Refusal::IdentityTooLarge { .. })
        ),
        "{refused:?}"
    );
    old.signer.run_due().await.unwrap();
    assert_eq!(puts(&old), sent);
    let warning = old
        .signer
        .alert_occurrences()
        .into_iter()
        .find(|held| matches!(held.alert, Alert::IdentityNearLimit { .. }))
        .unwrap();
    old.signer.clear_alert(&warning).await.unwrap();
    assert!(!near_limit(&old.signer));

    let wallet = app_keys(&keys, "wallet").app_id_bytes();
    let removed = old
        .signer
        .revoke(wallet, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    let kept = &removed.body().renewed;
    let before = &parent.body().renewed;
    assert!(!kept.is_empty() && kept.len() < before.len());
    // All closures have the same until and App ID. The lowest decoded hashes go first.
    let mut by_cert = before.clone();
    by_cert.sort_unstable_by_key(|r| r.cert);
    let dropped = before.len() - kept.len();
    let expected: Vec<_> = before
        .iter()
        .copied()
        .filter(|r| r.cert >= by_cert[dropped].cert)
        .collect();
    assert_eq!(kept, &expected);
    let measurements =
        |body| super::measures(&old.signer.state, body, Some(parent.hash())).unwrap();
    let fits = |m: &super::Measure| m.bytes <= m.limit;
    let sized = measurements(removed.body());
    assert_eq!(sized.len(), 2);
    assert!(sized.iter().all(fits));
    let mut one_more = removed.body().clone();
    one_more.renewed.push(by_cert[dropped - 1]);
    assert!(!measurements(&one_more).iter().all(fits));
    assert!(puts(&old) > sent);
    assert_eq!(
        old.dispatch.identity_doc().unwrap().signed(),
        removed.signed()
    );
    assert!(near_limit(&old.signer));
}

/// A removal cannot discard the renewal history of a listed app (Dispatch wire 3.3). When only
/// a future move's enrollment exceeds the cap (the removal's own delivery fits), the removal
/// still goes through, keeps the listed app's history, and raises `IdentityNearLimit`; when
/// even the removal's own delivery exceeds the cap (as on a document filled by a non-compliant
/// signer), the removal is refused with `SizedBody::Delivery`.
#[tokio::test]
async fn test_removal_refuses_when_only_listed_history_exceeds_cap() {
    let keys = load("keys.json");
    let phone = app_keys(&keys, "phone").app_id_bytes();

    // 1,300 closed entries of `wallet`: delivery fits, future move's enrollment exceeds cap.
    // Revoking `phone` succeeds without discarding `wallet`'s listed history and raises the
    // near-limit alert; subsequent growth is still refused.
    let mut old = old_signer().await;
    let before = with_renewed(&mut old, 1_300, Some(VECTOR_START_MS)).await;
    let removed = old
        .signer
        .revoke(phone, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert_eq!(removed.body().renewed, before.body().renewed);
    assert!(removed.listed_cert(&phone).is_none());
    assert!(near_limit(&old.signer));
    assert!(matches!(
        old.signer.set_record_max_age(Some(60)).await,
        Err(SignerError::Refused(Refusal::IdentityTooLarge {
            body: SizedBody::Enrollment,
            ..
        }))
    ));

    // 1,560 closed entries of `wallet`: even the removal's own delivery exceeds 256 KiB.
    // The signer still cannot discard `wallet`'s listed history and refuses on Delivery.
    let mut over = old_signer().await;
    let before_over = with_renewed(&mut over, 1_560, Some(VECTOR_START_MS)).await;
    let refused = over
        .signer
        .revoke(phone, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(matches!(
        refused,
        SignerError::Refused(Refusal::IdentityTooLarge {
            body: SizedBody::Delivery,
            ..
        })
    ));
    assert_eq!(
        over.dispatch.identity_doc().unwrap().signed(),
        before_over.signed()
    );
    assert!(near_limit(&over.signer));
}

/// A new signer taking over an identity near the size a delivery may carry is told at its
/// take-over, not only at its own next delivery (Dispatch wire 3.7, 3.12, 7.1).
#[tokio::test]
async fn test_sizing_new_signer_is_told_of_a_large_identity_at_its_take_over() {
    let mut old = old_signer().await;
    with_renewed(&mut old, 1_200, Some(VECTOR_START_MS)).await;
    old.signer
        .hand_over_to(&phone_request(), UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    let keys = load("keys.json");
    let alice = old.key.public();
    let v3 = IdentityDoc::verify(&document("alice identity.json"), &alice).unwrap();
    let phone = super::ReceivingApp {
        keys: app_keys(&keys, "phone"),
        cert: AppCert::verify(&document("phone certificate"), &alice).unwrap(),
        origin: v3.inbox().url.clone(),
        service_key: v3.inbox().service_key,
    };
    let new = receive_on_phone(&old, &phone).await;
    assert!(near_limit(&new));
}

/// Open `renewed` entries under the cap that their closings would take over it: a change is
/// refused, since a closing owed past the cap could never be delivered and would stop every
/// later step; the revocation of their app goes through (Dispatch wire 3.3, 3.8, 7.1).
#[tokio::test]
async fn test_sizing_old_signer_counts_the_closings_its_open_renewals_owe() {
    let mut old = old_signer().await;
    let v3 = IdentityDoc::verify(&document("alice identity.json"), &old.key.public()).unwrap();
    let large = with_renewed(&mut old, 1_700, None).await;
    let delivery = pubky_dispatch_core::http::IdentityDelivery {
        identity: large.signed().clone(),
        prev: Some(v3.hash()),
    };
    let limit = super::identity_limit().unwrap();
    assert!(delivery.to_json().len() < limit, "the open entries fit");
    let refused = old.signer.set_record_max_age(Some(60)).await.unwrap_err();
    assert!(
        matches!(
            refused,
            SignerError::Refused(Refusal::IdentityTooLarge { .. })
        ),
        "{refused:?}"
    );
    let keys = load("keys.json");
    let wallet = app_keys(&keys, "wallet").app_id_bytes();
    let removed = old
        .signer
        .revoke(wallet, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert!(removed.body().renewed.is_empty());
}

/// A version whose delivery would land within the headroom kept under the cap is refused,
/// not only one over it: a later version adds a digit or two, and its closing must still be
/// deliverable (Dispatch wire 7.1).
#[tokio::test]
async fn test_sizing_old_signer_keeps_headroom_under_the_cap() {
    let mut old = old_signer().await;
    let measure = prepare_age_change(&mut old, 0, 7).await;
    assert_eq!(measure.body, SizedBody::Enrollment);
    assert!(measure.bytes <= measure.limit && measure.bytes + 8 > measure.limit);
    let refused = old.signer.set_record_max_age(Some(60)).await.unwrap_err();
    assert!(
        matches!(
            refused,
            SignerError::Refused(Refusal::IdentityTooLarge {
                body: SizedBody::Enrollment,
                bytes,
                limit,
            }) if bytes <= limit
        ),
        "{refused:?}"
    );
}

/// A reduction's renewing version signed within the cap's headroom of the cap: its closing,
/// which only closes what is signed already, may use the headroom, and is delivered, not
/// refused; refused, it would block every signing step (Dispatch wire 3.8, 7.1).
#[tokio::test]
async fn test_sizing_old_signer_closes_a_reduction_within_the_headroom() {
    let mut old = old_signer().await;
    let alice = old.key.public();
    let renewed = AppCert::verify(&document("wallet certificate, renewed"), &alice).unwrap();
    let renewing = IdentityDoc::verify(
        &document("alice identity.json, wallet renewal in progress"),
        &alice,
    )
    .unwrap();
    let mut closing = renewing.body().clone();
    closing.version += 1;
    for entry in &mut closing.renewed {
        entry.until.get_or_insert(VECTOR_START_MS);
    }
    let (entries, origin) = size_parameters(&old, &closing, 0, 7);
    old = Box::pin(old_signer_at(&origin)).await;
    old.signer.state.certs.push(renewed.signed().clone());
    let v3 = old.signer.identity_doc().unwrap().unwrap();
    let filler = push_wallet_renewed(&mut old, entries, Some(VECTOR_START_MS));
    let mut body = renewing.body().clone();
    body.inbox = v3.inbox().clone();
    body.renewed.extend(filler);
    let four = IdentityDoc::sign(&old.key, body).unwrap();
    let mut closing = four.body().clone();
    closing.version += 1;
    for entry in &mut closing.renewed {
        entry.until.get_or_insert(VECTOR_START_MS);
    }
    let measure = binding(&old.signer, &closing, Some(four.hash()));
    assert_eq!(measure.body, SizedBody::Enrollment);
    assert!(measure.bytes <= measure.limit && measure.bytes + 8 > measure.limit);
    old.dispatch.deliver_identity(&four).unwrap();
    old.signer
        .delivered(
            old.signer.service().unwrap(),
            four.signed().clone(),
            Some(v3.hash()),
            Some(VECTOR_START_MS),
        )
        .await
        .unwrap();
    assert!(!old.signer.owed().unwrap().is_empty(), "a closing is owed");
    old.signer.resume().await.unwrap();
    assert!(
        old.signer.owed().unwrap().is_empty(),
        "the closing was delivered"
    );
    let closed = old.signer.identity_doc().unwrap().unwrap();
    assert_eq!(closed.version(), 5);
    // The closed version still fits every body, its delivery and a move's enrollment.
    for measure in super::measures(&old.signer.state, closed.body(), Some(four.hash())).unwrap() {
        assert!(measure.bytes <= measure.limit, "{measure:?}");
    }
}

/// At the edge, revoking an app with no `renewed` entries goes through: its App ID was in the
/// measure already, as a listed app's, so its removal shrinks every body (Dispatch wire 3.7,
/// 7.1, spec 12.2).
#[tokio::test]
async fn test_sizing_old_signer_revokes_an_app_without_renewals_at_the_edge() {
    let mut old = old_signer().await;
    let (six, _) = at_the_edge(&mut old, 16, 30).await;
    let keys = load("keys.json");
    let phone = app_keys(&keys, "phone").app_id_bytes();
    assert!(six.body().renewed.iter().all(|r| r.app_id != phone));
    let removed = old
        .signer
        .revoke(phone, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert!(removed.listed_cert(&phone).is_none());
    old.signer.set_record_max_age(Some(61)).await.unwrap();
}

/// A reduction signed at the edge closes, and both the renewing version and its closing still
/// fit a real move (Dispatch wire 3.7, 3.8, 7.1).
#[tokio::test]
async fn test_sizing_old_signer_closes_and_moves_a_reduction_at_the_edge() {
    let mut old = old_signer().await;
    let (wallet, change) = reduction_at_the_edge(&mut old).await;
    let six = old.signer.renew(wallet, change).await.unwrap();
    let limit = super::enrollment_limit().unwrap();
    assert!(real_move_request(&old, &six) <= limit);
    old.clock.set_ms(VECTOR_START_MS + 3 * 60_000);
    old.signer.resume().await.unwrap();
    old.signer.run_due().await.unwrap();
    assert!(old.signer.owed().unwrap().is_empty(), "nothing owed");
    let closed = old.signer.identity_doc().unwrap().unwrap();
    assert!(closed.body().renewed.iter().all(|r| r.until.is_some()));
    assert!(real_move_request(&old, &closed) <= limit);
}

/// A reduction signed at the edge whose renewing delivery failed, then a revocation of an app
/// without renewals while the closing is owed: the closing still fits, and the revocation
/// completes after it, nothing wedged (Dispatch wire 3.8, 7.1, spec 12.2).
#[tokio::test]
async fn test_sizing_old_signer_revokes_while_a_closing_is_owed_at_the_edge() {
    let mut old = old_signer().await;
    let (wallet, change) = reduction_at_the_edge(&mut old).await;
    let keys = load("keys.json");
    let phone = app_keys(&keys, "phone").app_id_bytes();
    old.dispatch.fail_next(Fault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    old.signer.renew(wallet, change).await.unwrap_err();
    old.signer
        .revoke(phone, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    old.clock.set_ms(VECTOR_START_MS + 3 * 60_000);
    old.signer.resume().await.unwrap();
    old.signer.run_due().await.unwrap();
    assert!(
        old.signer.owed().unwrap().is_empty(),
        "the closing was delivered"
    );
    let newest = old.signer.identity_doc().unwrap().unwrap();
    assert!(
        newest.listed_cert(&phone).is_none(),
        "the revocation completed"
    );
    let limit = super::enrollment_limit().unwrap();
    assert!(real_move_request(&old, &newest) <= limit);
}

/// Whether the size-edge continuity check restores in place or hands over to a new signer.
#[derive(Clone, Copy, Debug)]
enum EdgeTransfer {
    RestoreInPlace,
    TakeOver,
}

/// At the edge, both a restore in place and a take-over after the Dispatch shows a listed app
/// revoked keep that App ID (counted in the measure already as a listed app's) and sign and
/// deliver the next version within the cap (Dispatch wire 3.12, 3.13, 7.1).
#[tokio::test]
async fn test_sizing_restore_and_take_over_at_the_edge_after_a_revocation_at_the_dispatch() {
    let keys = load("keys.json");
    let wallet = app_keys(&keys, "wallet").app_id_bytes();
    for mode in [EdgeTransfer::RestoreInPlace, EdgeTransfer::TakeOver] {
        let mut old = old_signer().await;
        let (six, limit) = at_the_edge(&mut old, 16, 20).await;
        old.dispatch.revoke(wallet).unwrap();
        match mode {
            EdgeTransfer::RestoreInPlace => {
                let restored = old
                    .signer
                    .restore(UserConfirmed::shown_and_confirmed())
                    .await
                    .unwrap();
                assert!(old.signer.state.revocation.tombstones.contains(&wallet));
                assert!(real_move_request(&old, &restored) <= limit);
            }
            EdgeTransfer::TakeOver => {
                old.signer
                    .hand_over_to(&phone_request(), UserConfirmed::shown_and_confirmed())
                    .await
                    .unwrap();
                let alice = old.key.public();
                let account = old.signer.service().unwrap();
                let phone = super::ReceivingApp {
                    keys: app_keys(&keys, "phone"),
                    cert: AppCert::verify(&document("phone certificate"), &alice).unwrap(),
                    origin: six.inbox().url.clone(),
                    service_key: account.service_key,
                };
                let new = receive_on_phone(&old, &phone).await;
                assert!(new.state.revocation.tombstones.contains(&wallet));
                let taken = new.identity_doc().unwrap().unwrap();
                assert_eq!(old.dispatch.identity_doc().unwrap().hash(), taken.hash());
                for measure in super::measures(&new.state, taken.body(), None).unwrap() {
                    assert!(measure.bytes <= measure.limit, "{measure:?}");
                }
            }
        }
    }
}

/// App IDs no version of alice's ever listed, which a faulty or hostile Dispatch shows revoked.
const NEVER_LISTED: [[u8; 16]; 3] = [[0x41; 16], [0x42; 16], [0x43; 16]];

/// At the edge, both a restore in place and a take-over while the Dispatch shows revoked App
/// IDs no version listed ignore those unknown removals so records don't grow and the next
/// version is signed and delivered (Dispatch wire 3.12, 3.13, 7.1, 7.4.12).
#[tokio::test]
async fn test_sizing_restore_and_take_over_at_the_edge_ignoring_removals_of_apps_never_listed() {
    let keys = load("keys.json");
    for mode in [EdgeTransfer::RestoreInPlace, EdgeTransfer::TakeOver] {
        let mut old = old_signer().await;
        let (six, limit) = at_the_edge(&mut old, 16, 20).await;
        match mode {
            EdgeTransfer::RestoreInPlace => {
                for app in NEVER_LISTED {
                    old.dispatch.revoke(app).unwrap();
                }
                let restored = old
                    .signer
                    .restore(UserConfirmed::shown_and_confirmed())
                    .await
                    .unwrap();
                assert!(
                    NEVER_LISTED.iter().all(|app| !old
                        .signer
                        .state
                        .revocation
                        .tombstones
                        .contains(app))
                );
                assert!(real_move_request(&old, &restored) <= limit);
                old.signer.set_record_max_age(Some(61)).await.unwrap();
            }
            EdgeTransfer::TakeOver => {
                old.signer
                    .hand_over_to(&phone_request(), UserConfirmed::shown_and_confirmed())
                    .await
                    .unwrap();
                for app in NEVER_LISTED {
                    old.dispatch.revoke(app).unwrap();
                }
                let alice = old.key.public();
                let account = old.signer.service().unwrap();
                let phone = super::ReceivingApp {
                    keys: app_keys(&keys, "phone"),
                    cert: AppCert::verify(&document("phone certificate"), &alice).unwrap(),
                    origin: six.inbox().url.clone(),
                    service_key: account.service_key,
                };
                let new = receive_on_phone(&old, &phone).await;
                assert!(
                    NEVER_LISTED
                        .iter()
                        .all(|app| !new.state.revocation.tombstones.contains(app))
                );
                let taken = new.identity_doc().unwrap().unwrap();
                assert_eq!(old.dispatch.identity_doc().unwrap().hash(), taken.hash());
            }
        }
    }
}

/// alice rotated her key in place before the loss: her version 4, at generation 2, names
/// generation 1's key in `service_keys`. Her service then loses everything, and she recovers
/// there: the version leaves out every generation at or below `recovery_from`, so nothing
/// resolves a lost generation's key (Dispatch wire 3.3, spec 12.6 step 1).
#[tokio::test]
async fn test_recovery_old_signer_recovers_without_the_lost_generations_service_keys() {
    let mut old = old_signer().await;
    let v3 = IdentityDoc::verify(&document("alice identity.json"), &old.key.public()).unwrap();
    let mut body = v3.body().clone();
    body.version = 4;
    body.generation = 2;
    body.service_keys
        .push(pubky_dispatch_core::records::ServiceKeyEntry {
            generation: 1,
            key: [0x11; 32],
        });
    let rotated = IdentityDoc::sign(&old.key, body).unwrap();
    old.dispatch.deliver_identity(&rotated).unwrap();
    old.signer
        .delivered(
            old.signer.service().unwrap(),
            rotated.signed().clone(),
            Some(v3.hash()),
            None,
        )
        .await
        .unwrap();
    let origin = old.signer.service().unwrap().origin;
    old.dispatch.lose_identity();
    // At the scripted Dispatch's own origin, which its enrollment names.
    let recovered = old
        .signer
        .declare_provider_loss(&origin, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.generation(), 3);
    assert_eq!(recovered.body().recovery_from, Some(2));
    assert!(recovered.body().service_keys.is_empty());
    assert_eq!(
        old.dispatch.identity_doc().unwrap().hash(),
        recovered.hash()
    );
}

/// A listed app whose certificate this install doesn't hold may hold `lists.manage`, so the
/// recovery leaves the staged admission for its upload, failing closed (Dispatch spec 12.6
/// step 2). The backup's seal refuses such a version before any delivery (Dispatch wire
/// 3.12), so the rule is held here on its own.
#[tokio::test]
async fn test_recovery_old_signer_counts_an_unknown_certificate_as_managing_lists() {
    let mut old = old_signer().await;
    let v3 = IdentityDoc::verify(&document("alice identity.json"), &old.key.public()).unwrap();
    let mut body = v3.body().clone();
    let held = old.signer.held_certs().unwrap();
    body.apps.retain(|listed| {
        held.iter()
            .find(|cert| cert.hash() == listed.cert)
            .is_some_and(|cert| !cert.has_permission(Permission::ListsManage))
    });
    assert!(!body.apps.is_empty(), "an app without lists.manage");
    let without = IdentityDoc::sign(&old.key, body).unwrap();
    assert!(!old.signer.listed_may_manage_lists(&without).unwrap());
    old.signer.state.certs.clear();
    assert!(old.signer.listed_may_manage_lists(&without).unwrap());
}

/// A recovery whose version, naming a longer origin, the cap can't take is refused before
/// its enrollment is sent: nothing at the service, and the user may declare it at another
/// origin (Dispatch spec 12.6 step 1, wire 7.1).
#[tokio::test]
async fn test_sizing_old_signer_refuses_a_recovery_over_the_cap_before_enrolling() {
    let mut old = old_signer().await;
    with_renewed(&mut old, 1_560, Some(VECTOR_START_MS)).await;
    old.dispatch.lose_identity();
    let sent = old.transport.requests().len();
    let long = format!("https://{}.example", "a".repeat(200));
    let refused = old
        .signer
        .declare_provider_loss(&long, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            SignerError::Refused(Refusal::IdentityTooLarge { .. })
        ),
        "{refused:?}"
    );
    assert_eq!(old.transport.requests().len(), sent, "nothing sent");
    assert!(old.signer.flow.is_none());
    assert!(!old.signer.state.recovery.recovering);
}

/// An identity with 1,385 removed apps recovering at a valid 261-byte origin: its own loss
/// enrollment (~55.9 KiB) and its conservatively priced delivery (~154.3 KiB) fit their 256 KiB
/// caps, while a projected cooperative move's enrollment exceeds 256 KiB. Provider-loss recovery
/// is judged only by its own requests, so it succeeds, raises `IdentityNearLimit`, refuses
/// subsequent growth, allows removals and purges, and allows growth again once purges restore
/// move room (Dispatch spec 12.5, 12.6, 19 question 26; Dispatch wire 3.3, 3.7).
#[tokio::test]
async fn test_provider_loss_with_1385_removed_apps_and_261_byte_origin() {
    // Valid 261-byte origin: "https://" (8) + 247-char domain + ":65535" (6) = 261 bytes.
    let origin_261 = size_origin(247);
    assert_eq!(origin_261.len(), 261);
    let mut old = Box::pin(old_signer_at(&origin_261)).await;
    let v3 = old.signer.identity_doc().unwrap().unwrap();
    let keys = load("keys.json");
    let phone = app_keys(&keys, "phone").app_id_bytes();
    let mut body = v3.body().clone();
    body.version = 4;
    // Keep only `phone` listed and populate 1,385 removed apps (with matching tombstones).
    body.apps.retain(|a| a.app_id == phone);
    body.removed.clear();
    body.renewed.clear();
    old.signer.state.revocation.tombstones.clear();
    for n in 0..1_385u128 {
        let app_id = (10_000 + n).to_be_bytes();
        body.removed.push(pubky_dispatch_core::records::RemovedApp {
            app_id,
            distrust_from: VECTOR_START_MS,
        });
        old.signer.state.revocation.tombstones.push(app_id);
    }
    let v4 = IdentityDoc::sign(&old.key, body).unwrap();
    old.dispatch.deliver_identity(&v4).unwrap();
    old.signer
        .delivered(
            old.signer.service().unwrap(),
            v4.signed().clone(),
            Some(v3.hash()),
            None,
        )
        .await
        .unwrap();

    // Check the exact three sizes before declaring loss.
    let mut recovery_preview = v4.body().clone();
    recovery_preview.version = 5;
    recovery_preview.generation = 2;
    recovery_preview.recovery_from = Some(1);
    recovery_preview.inbox.url = origin_261.clone();
    let loss_enroll = super::loss_enrollment_measure(&old.signer.state, &recovery_preview)
        .unwrap()
        .unwrap();
    let priced_delivery =
        super::delivery_measure(&super::priced_for_removal(&recovery_preview), Some([0; 32]))
            .unwrap()
            .unwrap();
    let move_enroll = super::move_enrollment_measure(
        &old.signer.state,
        &super::priced_for_removal(&recovery_preview),
    )
    .unwrap()
    .unwrap();
    assert!(loss_enroll.bytes < 60_000 && loss_enroll.bytes <= loss_enroll.limit);
    assert!(
        priced_delivery.bytes < 160_000
            && priced_delivery.bytes + super::CAP_HEADROOM <= priced_delivery.limit
    );
    assert!(
        move_enroll.bytes > move_enroll.limit,
        "projected move enrollment must exceed cap: {} vs {}",
        move_enroll.bytes,
        move_enroll.limit
    );

    // Lose the account and recover at the 261-byte origin.
    old.dispatch.lose_identity();
    let recovered = old
        .signer
        .declare_provider_loss(&origin_261, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert_eq!(recovered.generation(), 2);
    assert_eq!(recovered.inbox().url, origin_261);
    assert!(near_limit(&old.signer));

    // Growing changes are refused while projected move enrollment exceeds the cap.
    assert!(matches!(
        old.signer.set_record_max_age(Some(60)).await,
        Err(SignerError::Refused(Refusal::IdentityTooLarge {
            body: SizedBody::Enrollment,
            ..
        }))
    ));

    // Removing a listed app still succeeds (never refused for a future move's enrollment).
    let removed = old
        .signer
        .revoke(phone, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert!(removed.listed_cert(&phone).is_none());
    assert!(near_limit(&old.signer));

    // Purging a removed app succeeds even while over the move cap.
    let first_removed = old.signer.identity_doc().unwrap().unwrap().body().removed[0].app_id;
    let after_one_purge = old.signer.purge_removed(first_removed).await.unwrap();
    assert_eq!(after_one_purge.body().removed.len(), 1_385);

    // Once enough removed entries are purged so `SizeCheck::Growing` fits again, growing
    // changes succeed. Binary search for the smallest length that is still over `Growing`,
    // then purge that last excess entry through the API.
    let current = old.signer.identity_doc().unwrap().unwrap();
    let total = current.body().removed.len();
    let (mut low, mut high) = (1usize, total);
    while low < high {
        let mid = low.midpoint(high);
        let mut candidate = current.body().clone();
        candidate.version += 1;
        candidate.removed.truncate(mid);
        if super::Signer::over_limit(&old.signer.state, &candidate, super::SizeCheck::Growing)
            .unwrap()
            .is_some()
        {
            high = mid;
        } else {
            low = mid + 1;
        }
    }
    let mut trimmed = current.body().clone();
    trimmed.version += 1;
    trimmed.removed.truncate(low);
    assert!(
        super::Signer::over_limit(&old.signer.state, &trimmed, super::SizeCheck::Growing)
            .unwrap()
            .is_some()
    );
    let trimmed_doc = IdentityDoc::sign(&old.key, trimmed).unwrap();
    old.dispatch.deliver_identity(&trimmed_doc).unwrap();
    old.signer
        .delivered(
            old.signer.service().unwrap(),
            trimmed_doc.signed().clone(),
            Some(current.hash()),
            None,
        )
        .await
        .unwrap();
    let last_excess = trimmed_doc.body().removed.last().unwrap().app_id;
    old.signer.purge_removed(last_excess).await.unwrap();
    let grown = old.signer.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(grown.body().record_max_age, Some(60));
}

/// Hand-over and take-over size rules (Dispatch spec 12.8; Dispatch wire 3.3, 3.7):
/// - The sending signer refuses to seal a hand-over when the document lacks removal room.
/// - The receiving signer always takes a handed-over document (even one over the move cap),
///   measures it, raises `IdentityNearLimit`, refuses growth until room exists, and still
///   allows removals.
#[tokio::test]
async fn test_hand_over_checks_removal_room_and_take_over_accepts_and_refuses_growth() {
    // 1. Sending signer refuses when delivery lacks removal room (1,560 entries > 256 KiB).
    let mut over = old_signer().await;
    with_renewed(&mut over, 1_560, Some(VECTOR_START_MS)).await;
    let sent = over.transport.requests().len();
    let refused = over
        .signer
        .hand_over_to(&phone_request(), UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            SignerError::Refused(Refusal::IdentityTooLarge {
                body: SizedBody::Delivery,
                ..
            })
        ),
        "{refused:?}"
    );
    assert!(
        over.transport
            .requests()
            .iter()
            .skip(sent)
            .all(|r| !(r.method == "PUT" && r.path_and_query.ends_with("/handover"))),
        "no hand-over offer sealed or stored"
    );
    assert!(over.signer.flow.is_none());

    // 2. Document leaves removal room (~223 KiB delivery) while over the move cap (1,300
    // entries of `wallet`). Sending signer seals it; receiving signer always accepts, raises
    // `IdentityNearLimit`, refuses growth, and allows removal.
    let mut old = old_signer().await;
    with_renewed(&mut old, 1_300, Some(VECTOR_START_MS)).await;
    old.signer
        .hand_over_to(&phone_request(), UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    let keys = load("keys.json");
    let alice = old.key.public();
    let v3 = IdentityDoc::verify(&document("alice identity.json"), &alice).unwrap();
    let phone = super::ReceivingApp {
        keys: app_keys(&keys, "phone"),
        cert: AppCert::verify(&document("phone certificate"), &alice).unwrap(),
        origin: v3.inbox().url.clone(),
        service_key: v3.inbox().service_key,
    };
    let mut new = receive_on_phone(&old, &phone).await;
    assert!(near_limit(&new));
    assert!(matches!(
        new.set_record_max_age(Some(60)).await,
        Err(SignerError::Refused(Refusal::IdentityTooLarge {
            body: SizedBody::Enrollment,
            ..
        }))
    ));
    let wallet = app_keys(&keys, "wallet").app_id_bytes();
    let removed = new
        .revoke(wallet, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert!(removed.listed_cert(&wallet).is_none());
    // Dropping `wallet`'s closed entries restored move room, so growth succeeds now.
    let grown = new.set_record_max_age(Some(60)).await.unwrap();
    assert_eq!(grown.body().record_max_age, Some(60));
}

/// Renewal closing and in-place restore succeed even while a future move's enrollment exceeds
/// its cap, as long as conservatively priced delivery leaves removal room (Dispatch spec 19
/// question 26; Dispatch wire 3.3, 3.8, 3.13).
#[tokio::test]
async fn test_closing_and_restore_succeed_when_move_enrollment_over_cap() {
    let mut old = old_signer().await;
    let alice = old.key.public();
    let renewed = AppCert::verify(&document("wallet certificate, renewed"), &alice).unwrap();
    let renewing = IdentityDoc::verify(
        &document("alice identity.json, wallet renewal in progress"),
        &alice,
    )
    .unwrap();
    old.signer.state.certs.push(renewed.signed().clone());
    // 1,300 closed entries: delivery (~223 KiB) leaves removal room, move enrollment (> 290 KiB)
    // exceeds 256 KiB.
    let filler = push_wallet_renewed(&mut old, 1_300, Some(VECTOR_START_MS));
    let v3 = old.signer.identity_doc().unwrap().unwrap();
    let mut body = renewing.body().clone();
    body.inbox = v3.inbox().clone();
    body.renewed.extend(filler);
    let four = IdentityDoc::sign(&old.key, body).unwrap();
    old.dispatch.deliver_identity(&four).unwrap();
    old.signer
        .delivered(
            old.signer.service().unwrap(),
            four.signed().clone(),
            Some(v3.hash()),
            Some(VECTOR_START_MS),
        )
        .await
        .unwrap();
    assert!(matches!(
        super::Signer::over_limit(&old.signer.state, four.body(), super::SizeCheck::Growing)
            .unwrap(),
        Some(super::Measure {
            body: SizedBody::Enrollment,
            ..
        })
    ));
    assert!(!old.signer.owed().unwrap().is_empty());

    // Closing the reduction succeeds without being blocked by the move enrollment cap.
    old.signer.resume().await.unwrap();
    assert!(old.signer.owed().unwrap().is_empty());
    let closed = old.signer.identity_doc().unwrap().unwrap();
    assert_eq!(closed.version(), 5);

    // Restoring in place also succeeds while over the move enrollment cap.
    let restored = old
        .signer
        .restore(UserConfirmed::shown_and_confirmed())
        .await
        .unwrap();
    assert_eq!(restored.version(), 6);
    assert!(near_limit(&old.signer));
}

/// The signer's move-enrollment measure matches the real `POST /enroll` body tightly at the
/// cap edge (Dispatch wire 2.2, 3.7, 7.1).
#[tokio::test]
async fn test_vectors_old_signer_measures_a_real_move_at_the_edge() {
    let mut old = old_signer().await;
    let (six, limit) = at_the_edge(&mut old, 16, 20).await;
    let prev = old.signer.state.newest.as_ref().unwrap().prev.unwrap();
    let measured = enrollment_measure(&old, six.body(), prev);
    let real = real_move_request(&old, &six);
    // Each listed App ID, in `revoked_apps`: a 26-character text, quoted, and its comma, 29
    // bytes of the enrollment's JSON, which travels base64url-encoded (wire 2.2).
    let listed = six
        .body()
        .apps
        .iter()
        .filter(|app| !old.signer.state.revocation.tombstones.contains(&app.app_id))
        .count();
    assert!(measured.bytes >= real);
    assert!((measured.bytes - real).abs_diff(listed * 29 * 4 / 3) <= 2);
    assert!(real + 16 <= limit);
}

/// Provider-loss recovery refuses before enrolling when its own `POST /enroll` body exceeds
/// the cap even without `identity_doc` (Dispatch spec 12.6 step 1, wire 3.7, 7.1).
#[tokio::test]
async fn test_provider_loss_refuses_when_own_loss_enrollment_exceeds_cap() {
    let mut old = old_signer().await;
    // Each tombstone adds 29 bytes to enrollment JSON (~38.7 bytes base64url): 7,000 exceeds
    // 256 KiB even without `identity_doc`.
    for n in 0..7_000u128 {
        old.signer
            .state
            .revocation
            .tombstones
            .push((50_000 + n).to_be_bytes());
    }
    old.dispatch.lose_identity();
    let sent = old.transport.requests().len();
    let refused = old
        .signer
        .declare_provider_loss(
            "https://replacement.example",
            UserConfirmed::shown_and_confirmed(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            refused,
            SignerError::Refused(Refusal::IdentityTooLarge {
                body: SizedBody::Enrollment,
                ..
            })
        ),
        "{refused:?}"
    );
    assert_eq!(old.transport.requests().len(), sent, "nothing sent");
    assert!(old.signer.flow.is_none());
    assert!(!old.signer.state.recovery.recovering);
}
