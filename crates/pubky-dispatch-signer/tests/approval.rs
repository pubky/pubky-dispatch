//! Approving an app against the scripted Dispatch (Dispatch spec 3.2, 12.1; Dispatch wire 3.9,
//! 3.10): the review's checks, the certificate and the version that lists it, and the
//! companion claim as the app reads it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

#[path = "../examples/approve_app.rs"]
mod host_example;

use common::*;
use pubky_dispatch_client::testing::Fault as DispatchFault;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::records::AppRequestStep;
use pubky_dispatch_core::records::{
    AppRequest, Approval, ApprovalClaim, app_backup_path, app_record_path,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_signer::{Protocols, Refusal, Signer, SignerError, UserConfirmed};

fn refusal(error: SignerError) -> Refusal {
    match error {
        SignerError::Refused(refusal) => refusal,
        other => panic!("not a refusal: {other:?}"),
    }
}

#[derive(Default)]
struct HostApprovals {
    record: std::cell::RefCell<Option<([u8; 32], host_example::SavedApproval)>>,
    interrupt_save: std::cell::Cell<bool>,
    interrupt_remove: std::cell::Cell<bool>,
}

impl host_example::ApprovalStore for HostApprovals {
    fn read(
        &self,
        hash: &[u8; 32],
    ) -> host_example::HostResult<Option<host_example::SavedApproval>> {
        Ok(self
            .record
            .borrow()
            .as_ref()
            .filter(|(key, _)| key == hash)
            .map(|(_, approval)| approval.clone()))
    }

    fn save(
        &self,
        hash: &[u8; 32],
        record: host_example::SavedApproval,
    ) -> host_example::HostResult<()> {
        let mut record = record;
        if let host_example::SavedApproval::Confirmed { consent, .. } = &mut record {
            *consent = serde_json::from_slice(&serde_json::to_vec(consent)?)?;
        }
        *self.record.borrow_mut() = Some((*hash, record));
        if self.interrupt_save.replace(false) {
            return Err("host stopped after saving the user's choice".into());
        }
        Ok(())
    }

    fn remove(&self, hash: &[u8; 32]) -> host_example::HostResult<()> {
        if self.interrupt_remove.replace(false) {
            return Err("host stopped before removing the record".into());
        }
        assert!(
            self.record
                .borrow()
                .as_ref()
                .is_some_and(|(key, _)| key == hash)
        );
        self.record.borrow_mut().take();
        Ok(())
    }
}

#[tokio::test]
async fn test_approval_host_example_respects_consent_and_finishes_on_reopen() {
    let world = World::new();
    let (mut signer, signer_store) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    let hash = AppRequest::verify(&app.request).unwrap().hash();
    let record_cap = format!("{}:rw", app_record_path(&app.keys.app_id_bytes()));
    let host = HostApprovals {
        interrupt_remove: true.into(),
        ..Default::default()
    };
    let mut selected = signer.review(&app.request, &app.auth).unwrap();
    selected.decline(&[TAGS_PATH]).unwrap();
    let expected_consent = selected.consent();
    let delivered_claim = std::cell::RefCell::new(Vec::new());
    for confirmed in [false, true] {
        let claim_sent = std::cell::Cell::new(false);
        let grant_sent = std::cell::Cell::new(false);
        let result = Box::pin(host_example::approve_app(
            &mut signer,
            &host,
            &app.request,
            &app.auth,
            async |review| {
                assert_eq!(review.request_hash(), hash);
                assert_eq!(review.asked_caps, app.auth.caps);
                review.decline(&[TAGS_PATH])?;
                Ok(confirmed)
            },
            async |auth, bytes| {
                assert!(confirmed);
                assert!(matches!(&*host.record.borrow(), Some((key, host_example::SavedApproval::Confirmed { request, auth: saved, consent })) if key == &hash && request == &app.request && saved == auth && **consent == expected_consent));
                let claim = ApprovalClaim::from_plaintext(bytes)?;
                claim.verify(&world.key.public(), auth)?;
                delivered_claim.replace(bytes.to_vec());
                claim_sent.set(true);
                Ok(())
            },
            async |_, caps| {
                assert!(claim_sent.get());
                assert_eq!(caps, record_cap);
                grant_sent.set(true);
                Ok(())
            },
        )).await;
        if confirmed {
            assert_eq!(
                result.unwrap_err().to_string(),
                "host stopped before removing the record"
            );
        } else {
            assert_eq!(result.unwrap(), None);
            assert!(host.record.borrow().is_none());
        }
        assert_eq!(claim_sent.get(), confirmed);
        assert_eq!(grant_sent.get(), confirmed);
        assert!(signer.approved(&hash).unwrap().is_none());
        assert_eq!(signer.apps().unwrap().len(), usize::from(confirmed));
    }
    assert!(
        matches!(&*host.record.borrow(), Some((key, host_example::SavedApproval::GrantComplete)) if *key == hash)
    );
    let doc = signer.identity_doc().unwrap().unwrap();
    let app_id = app.keys.app_id_bytes();
    let cert = doc.listed_cert(&app_id).unwrap();
    let delivered = pubky_dispatch_signer::ApprovedRequest {
        request: hash,
        app_id,
        caps: record_cap,
        claim: delivered_claim.into_inner(),
    };
    assert_eq!(world.join(&app, &delivered).hash(), cert);
    drop(signer);

    let mut reopened =
        pubky_dispatch_signer::Signer::open(world.env(signer_store), world.keyring())
            .await
            .unwrap();
    assert!(reopened.approved(&hash).unwrap().is_none());
    Box::pin(host_example::resume_approval(
        &mut reopened,
        &host,
        &hash,
        async |_, _| panic!("sent the companion claim twice"),
        async |_, _| panic!("approved the grant twice"),
    ))
    .await
    .unwrap();
    let resumed = reopened.identity_doc().unwrap().unwrap();
    assert_eq!(resumed.listed_cert(&app_id), Some(cert));
    assert_eq!(resumed.signed(), doc.signed());
    assert!(host.record.borrow().is_none());
}

#[tokio::test]
async fn test_approval_host_rechecks_confirmed_terms_before_issuing_on_restart() {
    use std::sync::Arc;

    for changed in [false, true] {
        let world = World::new();
        let (initial, store) = world.enrolled().await;
        drop(initial);
        let protocols = |right| Protocols::new(vec![Arc::new(NotesGiving(vec![right]))]).unwrap();
        let mut signer = Signer::open(
            world.env_with(store.clone(), protocols(Permission::ListsRead)),
            world.keyring(),
        )
        .await
        .unwrap();
        let app = App::new(&["notes"], None, [9; 32]);
        let hash = AppRequest::verify(&app.request).unwrap().hash();
        let reviewed = signer.review(&app.request, &app.auth).unwrap();
        let original = signer.identity_doc().unwrap().unwrap();
        let host = HostApprovals {
            interrupt_save: true.into(),
            ..Default::default()
        };
        let interrupted = Box::pin(host_example::approve_app(
            &mut signer,
            &host,
            &app.request,
            &app.auth,
            async |review| {
                assert_eq!(review.permissions, [Permission::ListsRead]);
                Ok(true)
            },
            async |_, _| panic!("sent an uncommitted claim"),
            async |_, _| panic!("sent an uncommitted grant"),
        ))
        .await
        .unwrap_err();
        assert_eq!(
            interrupted.to_string(),
            "host stopped after saving the user's choice"
        );
        assert!(signer.approved(&hash).unwrap().is_none());
        drop(signer);
        let right = if changed {
            Permission::ReplyAdd
        } else {
            Permission::ListsRead
        };
        let mut signer = Signer::open(world.env_with(store, protocols(right)), world.keyring())
            .await
            .unwrap();
        if changed {
            let first = world.transport.requests().len();
            assert_eq!(
                Box::pin(signer.approve(reviewed)).await.unwrap_err(),
                Refusal::ApprovalChanged.into()
            );
            let failure = Box::pin(host_example::resume_approval(
                &mut signer,
                &host,
                &hash,
                async |_, _| panic!("delivered before fresh consent"),
                async |_, _| panic!("granted before fresh consent"),
            ))
            .await
            .unwrap_err();
            assert_eq!(
                failure.downcast_ref::<SignerError>(),
                Some(&Refusal::ApprovalChanged.into())
            );
            assert!(host.record.borrow().is_none());
            assert_eq!(
                signer.identity_doc().unwrap().unwrap().signed(),
                original.signed()
            );
            assert!(signer.approved(&hash).unwrap().is_none());
            assert!(
                world.transport.requests()[first..]
                    .iter()
                    .all(|r| r.method == "GET")
            );
        }
        let claim = std::cell::RefCell::new(Vec::new());
        let result = Box::pin(host_example::approve_app(
            &mut signer,
            &host,
            &app.request,
            &app.auth,
            async |review| {
                assert!(changed, "unchanged consent was requested again");
                assert_eq!(review.permissions, [right]);
                Ok(true)
            },
            async |_, bytes| {
                claim.replace(bytes.to_vec());
                Ok(())
            },
            async |_, caps| {
                assert_eq!(caps, app.auth.caps);
                Ok(())
            },
        ))
        .await
        .unwrap();
        assert_eq!(result, Some(hash));
        let delivered = pubky_dispatch_signer::ApprovedRequest {
            request: hash,
            app_id: app.keys.app_id_bytes(),
            caps: app.auth.caps.clone(),
            claim: claim.into_inner(),
        };
        assert_eq!(world.join(&app, &delivered).permissions(), [right]);
    }
}

#[tokio::test]
async fn test_approval_host_redelivers_the_issued_claim_after_a_permission_change() {
    use std::sync::Arc;

    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let hash = AppRequest::verify(&app.request).unwrap().hash();
    let host = HostApprovals::default();
    Box::pin(host_example::approve_app(
        &mut signer,
        &host,
        &app.request,
        &app.auth,
        async |review| {
            assert_eq!(review.permissions, [Permission::ClaimsRead]);
            Ok(true)
        },
        async |_, _| Err("relay is unavailable".into()),
        async |_, _| panic!("grant preceded relay"),
    ))
    .await
    .unwrap_err();
    let issued = signer.approved(&hash).unwrap().unwrap();
    let document = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let protocols =
        Protocols::new(vec![Arc::new(NotesGiving(vec![Permission::ReplyAdd]))]).unwrap();
    let mut signer = Signer::open(world.env_with(store, protocols), world.keyring())
        .await
        .unwrap();
    Box::pin(host_example::resume_approval(
        &mut signer,
        &host,
        &hash,
        async |_, claim| {
            assert_eq!(claim, issued.claim);
            Ok(())
        },
        async |_, caps| {
            assert_eq!(caps, issued.caps);
            Ok(())
        },
    ))
    .await
    .unwrap();
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        document.signed()
    );
    assert_eq!(
        world.join(&app, &issued).permissions(),
        [Permission::ClaimsRead]
    );
    assert!(signer.approved(&hash).unwrap().is_none());
    assert!(host.record.borrow().is_none());
}

/// The notes protocol with the tag scope's keys and its grant path's purpose chosen by the
/// test, so a reopened signer can show other terms for the same request.
struct NotesShown {
    tags_keyed: bool,
    purpose: &'static str,
}

impl pubky_dispatch_signer::Protocol for NotesShown {
    fn name(&self) -> &str {
        "notes"
    }
    fn scopes(&self) -> Vec<pubky_dispatch_signer::ScopeDef> {
        vec![
            pubky_dispatch_signer::ScopeDef::keyed("notes"),
            pubky_dispatch_signer::ScopeDef {
                name: "notes_tags".into(),
                has_keys: self.tags_keyed,
            },
        ]
    }
    fn check_scopes(&self, _: &[&str]) -> Result<(), String> {
        Ok(())
    }
    fn permissions(&self, scopes: &[&str]) -> Vec<Permission> {
        if scopes.contains(&"notes") {
            vec![Permission::ClaimsRead]
        } else {
            Vec::new()
        }
    }
    fn grant_paths(&self, _: &[u8; 16], scopes: &[&str]) -> Vec<pubky_dispatch_signer::GrantPath> {
        if scopes.contains(&"notes_tags") {
            vec![pubky_dispatch_signer::GrantPath {
                path: TAGS_PATH.into(),
                purpose: self.purpose.into(),
            }]
        } else {
            Vec::new()
        }
    }
}

#[tokio::test]
async fn test_approval_refuses_a_review_whose_keys_or_purposes_changed() {
    // Whether a scope has Shared Data Keys and what a grant path is for are shown to the user;
    // a protocol update that changes either between the review and `approve` signs nothing
    // (Dispatch spec 12.1 step 1).
    use std::sync::Arc;

    const PURPOSE: &str = "the public tag list";
    let shown = |tags_keyed, purpose| {
        Protocols::new(vec![Arc::new(NotesShown {
            tags_keyed,
            purpose,
        })])
        .unwrap()
    };
    for (before, after) in [
        (shown(false, PURPOSE), shown(true, PURPOSE)),
        (shown(false, PURPOSE), shown(false, "the tag list, shared")),
    ] {
        let world = World::new();
        let (initial, store) = world.enrolled().await;
        drop(initial);
        let signer = Signer::open(world.env_with(store.clone(), before), world.keyring())
            .await
            .unwrap();
        let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
        let review = signer.review(&app.request, &app.auth).unwrap();
        let original = signer.identity_doc().unwrap().unwrap();
        drop(signer);
        let mut signer = Signer::open(world.env_with(store, after), world.keyring())
            .await
            .unwrap();
        let first = world.transport.requests().len();
        let hash = review.request_hash();
        assert_eq!(
            Box::pin(signer.approve(review)).await.unwrap_err(),
            Refusal::ApprovalChanged.into()
        );
        assert_eq!(
            signer.identity_doc().unwrap().unwrap().signed(),
            original.signed()
        );
        assert!(signer.approved(&hash).unwrap().is_none());
        assert!(
            world.transport.requests()[first..]
                .iter()
                .all(|r| r.method == "GET")
        );
    }
}

#[tokio::test]
async fn test_approval_consent_applies_only_to_its_identity_and_request() {
    // A saved consent names the identity and the request it was given for: applied to a
    // review of another request, or carrying another identity, it is refused.
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    let first = App::new(&["notes"], None, [9; 32]);
    let second = App::new(&["notes"], None, [10; 32]);
    let consent = signer
        .review(&first.request, &first.auth)
        .unwrap()
        .consent();
    let other = signer.review(&second.request, &second.auth).unwrap();
    assert_eq!(
        consent.apply_to(other).unwrap_err(),
        Refusal::ApprovalChanged.into()
    );
    let mut value = serde_json::to_value(&consent).unwrap();
    value["identity"] = serde_json::to_value([7u8; 32]).unwrap();
    let elsewhere: pubky_dispatch_signer::ApprovalConsent = serde_json::from_value(value).unwrap();
    let review = signer.review(&first.request, &first.auth).unwrap();
    assert_eq!(
        elsewhere.apply_to(review.clone()).unwrap_err(),
        Refusal::ApprovalChanged.into()
    );
    assert!(consent.apply_to(review).is_ok());
}

#[tokio::test]
async fn test_approval_review_fields_edited_for_display_change_nothing() {
    // A host may sort or translate what it shows: the consent is the review's own copy, so the
    // saved choice still applies to a fresh review.
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    let mut review = signer.review(&app.request, &app.auth).unwrap();
    let before = review.consent();
    review.scopes.reverse();
    review.grant_paths[0].purpose = Some("la liste publique".into());
    review.renews = !review.renews;
    review.decline(&[TAGS_PATH]).unwrap();
    let consent = review.consent();
    assert_ne!(consent, before, "the decline is kept");
    let fresh = signer.review(&app.request, &app.auth).unwrap();
    assert_eq!(consent.apply_to(fresh).unwrap().declined(), [TAGS_PATH]);
}

#[tokio::test]
async fn test_approval_shows_and_grants_each_peer_permission_independently() {
    use std::sync::Arc;

    for permission in [
        Permission::ListsRead,
        Permission::ListsManage,
        Permission::ReplyAdd,
    ] {
        let world = World::new();
        let (original, store) = world.enrolled().await;
        drop(original);
        let protocols = Protocols::new(vec![Arc::new(NotesGiving(vec![permission]))]).unwrap();
        let mut signer = Signer::open(world.env_with(store, protocols), world.keyring())
            .await
            .unwrap();
        let app = App::new(&["notes"], None, [9; 32]);
        let review = signer.review(&app.request, &app.auth).unwrap();
        assert_eq!(review.permissions, [permission]);
        let approved = signer.approve(review).await.unwrap();
        let cert = world.join(&app, &approved);
        assert_eq!(cert.permissions(), [permission]);
        signer.claim_delivered(&approved.request).await.unwrap();
    }
}

#[tokio::test]
async fn test_approval_lists_the_app_and_the_app_reads_its_claim() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    assert_eq!(review.app_id, app.keys.app_id_bytes());
    // The permissions are the protocol's table for the scopes, in the fixed order.
    assert_eq!(
        review.permissions,
        [Permission::ClaimsRead, Permission::ListsRead]
    );
    assert_eq!(review.keyed, ["notes"]);
    assert_eq!(review.grant_paths.len(), 1);
    assert_eq!(review.grant_paths[0].path, TAGS_PATH);

    let approved = signer.approve(review).await.unwrap();
    assert_eq!(approved.app_id, app.keys.app_id_bytes());
    assert_eq!(approved.caps, app.auth.caps);
    // The version listing the certificate is delivered, published and backed up.
    let doc = signer.identity_doc().unwrap().unwrap();
    assert_eq!(doc.version(), 2);
    let cert_hash = doc.listed_cert(&app.keys.app_id_bytes()).unwrap();
    assert_eq!(
        world.dispatch.identity_doc().unwrap().signed(),
        doc.signed()
    );
    assert_eq!(world.published().unwrap().signed(), doc.signed());
    let records = world.backup();
    assert_eq!(records.identity_doc().signed(), doc.signed());
    assert!(records.certs().iter().any(|c| c.hash() == cert_hash));

    // The app checks the claim and reads the approval, opening its key bundle (Dispatch wire
    // 3.10).
    let identity = world.key.public();
    let claim = ApprovalClaim::from_plaintext(&approved.claim).unwrap();
    let json = claim.verify(&identity, &app.auth).unwrap();
    let request = AppRequest::verify(&app.request).unwrap();
    let has_keys = |scope: &str| scope == "notes";
    let read = Approval::read(
        json,
        &request,
        &identity,
        &app.keys.bundle_secret(),
        &has_keys,
    )
    .unwrap();
    assert_eq!(read.cert.hash(), cert_hash);
    assert_eq!(read.cert.scopes(), ["notes", "notes_tags"]);
    assert_eq!(
        read.cert.permissions(),
        [Permission::ClaimsRead, Permission::ListsRead]
    );
    assert_eq!(read.identity.signed(), doc.signed());
    assert_eq!(read.naming_key, world.key.naming_key());
    assert_eq!(
        read.keys.get(1, "notes"),
        Some(world.key.scope_key(1, "notes"))
    );
    assert_eq!(read.keys.get(1, "notes_tags"), None);

    // The host reports it delivered: the claim is dropped.
    assert!(signer.approved(&approved.request).unwrap().is_some());
    signer.claim_delivered(&approved.request).await.unwrap();
    assert!(signer.approved(&approved.request).unwrap().is_none());
}

#[tokio::test]
async fn test_approval_of_a_listed_app_with_its_keys_renews_its_certificate() {
    // The app asks again with the keys it is listed with, now for fewer scopes: approving it
    // renews its certificate with them (Dispatch wire 3.9 step 5, 3.8), and the approval that
    // answers it holds the renewed certificate and the renewing version.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "notes_tags"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let first = signer
        .identity_doc()
        .unwrap()
        .unwrap()
        .listed_cert(&id)
        .unwrap();
    let again = App::new(&["notes"], None, [10; 32]);
    let review = signer.review(&again.request, &again.auth).unwrap();
    assert!(review.renews);
    assert_eq!(review.app_id, id);
    let approved = signer.approve(review).await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    let renewed = newest.listed_cert(&id).unwrap();
    assert_ne!(renewed, first);
    assert!(
        newest
            .body()
            .renewed
            .iter()
            .any(|r| r.app_id == id && r.cert == first)
    );
    // Stored at the Dispatch with its full bundle, as every renewal is.
    assert_eq!(world.dispatch.app(&id).renewed.unwrap().hash(), renewed);

    let identity = world.key.public();
    let claim = ApprovalClaim::from_plaintext(&approved.claim).unwrap();
    let json = claim.verify(&identity, &again.auth).unwrap();
    let request = AppRequest::verify(&again.request).unwrap();
    let read = Approval::read(
        json,
        &request,
        &identity,
        &app.keys.bundle_secret(),
        &|scope: &str| scope == "notes",
    )
    .unwrap();
    assert_eq!(read.cert.hash(), renewed);
    assert_eq!(read.cert.scopes(), ["notes"]);
    assert!(read.identity.listed_cert(&id) == Some(renewed));
    assert_eq!(
        read.keys.get(1, "notes"),
        Some(world.key.scope_key(1, "notes"))
    );
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_completed_renewal_approval_replay_requires_new_consent() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let renewal = App::with_keys(app.keys, &["notes"], None, [10; 32]);
    let review = signer.review(&renewal.request, &renewal.auth).unwrap();
    let consent: pubky_dispatch_signer::ApprovalConsent =
        serde_json::from_slice(&serde_json::to_vec(&review.consent()).unwrap()).unwrap();
    let review = consent
        .apply_to(signer.review(&renewal.request, &renewal.auth).unwrap())
        .unwrap();
    let issued = signer.approve(review.clone()).await.unwrap();
    let document = signer.identity_doc().unwrap().unwrap();
    let certificates = signer.certificates().unwrap();

    let repeated = signer.approve(review.clone()).await.unwrap();
    assert_eq!(repeated, issued);
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        document.signed()
    );
    assert_eq!(signer.certificates().unwrap(), certificates);
    assert_eq!(
        signer.approved(&issued.request).unwrap(),
        Some(issued.clone())
    );

    signer.claim_delivered(&issued.request).await.unwrap();
    assert!(signer.approved(&issued.request).unwrap().is_none());
    let completed = signer.identity_doc().unwrap().unwrap();
    let certificate = completed.listed_cert(&id).unwrap();
    assert_eq!(
        signer.approve(review).await.unwrap_err(),
        Refusal::ApprovalChanged.into()
    );
    let after_replay = signer.identity_doc().unwrap().unwrap();
    assert_eq!(after_replay.signed(), completed.signed());
    assert_eq!(after_replay.listed_cert(&id), Some(certificate));
    assert_eq!(signer.certificates().unwrap(), certificates);
    assert!(signer.approved(&issued.request).unwrap().is_none());

    let fresh = signer.review(&renewal.request, &renewal.auth).unwrap();
    assert_eq!(
        consent.apply_to(fresh.clone()).unwrap_err(),
        Refusal::ApprovalChanged.into()
    );
    // A consent without the listed certificate it renews doesn't read.
    let mut legacy = serde_json::to_value(&consent).unwrap();
    legacy.as_object_mut().unwrap().remove("listed_cert");
    assert!(serde_json::from_value::<pubky_dispatch_signer::ApprovalConsent>(legacy).is_err());
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        completed.signed()
    );
    assert_eq!(signer.certificates().unwrap(), certificates);
    assert!(signer.approved(&issued.request).unwrap().is_none());

    let fresh = signer.review(&renewal.request, &renewal.auth).unwrap();
    let renewed = signer.approve(fresh).await.unwrap();
    let current = signer.identity_doc().unwrap().unwrap();
    let current_certificate = current.listed_cert(&id).unwrap();
    assert_ne!(current_certificate, certificate);
    assert_eq!(renewed.request, issued.request);
    assert_ne!(renewed.claim, issued.claim);
    assert_eq!(
        signer.approved(&issued.request).unwrap(),
        Some(renewed.clone())
    );
    let claim = ApprovalClaim::from_plaintext(&renewed.claim).unwrap();
    let json = claim.verify(&world.key.public(), &renewal.auth).unwrap();
    let request = AppRequest::verify(&renewal.request).unwrap();
    let read = Approval::read(
        json,
        &request,
        &world.key.public(),
        &renewal.keys.bundle_secret(),
        &|scope: &str| scope == "notes",
    )
    .unwrap();
    assert_eq!(read.cert.hash(), current_certificate);
    assert_eq!(read.identity.signed(), current.signed());
}

#[tokio::test]
async fn test_approval_consent_of_a_first_approval_writes_no_listed_cert_as_null() {
    // A first approval renews no certificate: its consent writes that as `null`, so every
    // member is present and the consent reads back in a format that doesn't name them; one
    // without the member doesn't read.
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    assert!(!review.renews);
    let consent = review.consent();
    let json = serde_json::to_value(&consent).unwrap();
    assert_eq!(json.get("listed_cert"), Some(&serde_json::Value::Null));
    let read: pubky_dispatch_signer::ApprovalConsent =
        serde_json::from_value(json.clone()).unwrap();
    assert_eq!(read, consent);
    let mut without = json;
    without.as_object_mut().unwrap().remove("listed_cert");
    assert!(serde_json::from_value::<pubky_dispatch_signer::ApprovalConsent>(without).is_err());
}

#[tokio::test]
async fn test_approval_resumed_after_the_user_reduced_the_scopes_keeps_them_reduced() {
    // A renewing approval adds a scope, but its claim never reached the app. The user then
    // takes that scope away, and the host restarts and resumes the saved approval: the
    // certificate it would renew was replaced, so the saved choice no longer applies, and
    // the scope stays removed (Dispatch spec 12.1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    let wider = App::with_keys(app.keys, &["notes", "notes_tags"], None, [10; 32]);
    let hash = AppRequest::verify(&wider.request).unwrap().hash();
    let host = HostApprovals::default();
    Box::pin(host_example::approve_app(
        &mut signer,
        &host,
        &wider.request,
        &wider.auth,
        async |review| {
            assert!(review.renews);
            Ok(true)
        },
        async |_, _| Err("relay is unavailable".into()),
        async |_, _| panic!("grant preceded relay"),
    ))
    .await
    .unwrap_err();
    assert!(signer.approved(&hash).unwrap().is_some());
    let scopes_of = |signer: &Signer| {
        let listed = signer
            .identity_doc()
            .unwrap()
            .unwrap()
            .listed_cert(&id)
            .unwrap();
        signer
            .certificates()
            .unwrap()
            .into_iter()
            .find(|cert| cert.hash() == listed)
            .unwrap()
            .scopes()
            .to_vec()
    };
    assert_eq!(scopes_of(&signer), ["notes", "notes_tags"]);
    signer
        .renew(
            id,
            pubky_dispatch_signer::CertChange {
                scopes: Some(vec!["notes".into()]),
                expires_at: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(scopes_of(&signer), ["notes"]);
    let reduced = signer.identity_doc().unwrap().unwrap();
    drop(signer);
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    let error = Box::pin(host_example::resume_approval(
        &mut signer,
        &host,
        &hash,
        async |_, _| panic!("no claim for the saved choice"),
        async |_, _| panic!("no grant for the saved choice"),
    ))
    .await
    .unwrap_err();
    assert_eq!(
        error.downcast_ref::<SignerError>(),
        Some(&SignerError::Refused(Refusal::ApprovalChanged))
    );
    assert!(host.record.borrow().is_none());
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        reduced.signed()
    );
    assert_eq!(scopes_of(&signer), ["notes"]);
    assert!(signer.approved(&hash).unwrap().is_none());
}

#[tokio::test]
async fn test_approval_renewing_a_listed_app_holds_its_claim_until_published() {
    // The renewing version couldn't be published: the claim was committed with it, and is
    // released only once a later run has published it, as for every approval.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let again = App::new(&["notes"], None, [10; 32]);
    let review = signer.review(&again.request, &again.auth).unwrap();
    let request = review.request_hash();
    *world.homeserver.failing_puts.lock().unwrap() = true;
    let error = signer.approve(review).await.unwrap_err();
    assert!(matches!(error, SignerError::Homeserver(_)), "{error:?}");
    assert!(signer.approved(&request).unwrap().is_none());
    *world.homeserver.failing_puts.lock().unwrap() = false;
    signer.resume().await.unwrap();
    let approved = signer.approved(&request).unwrap().unwrap();
    let claim = ApprovalClaim::from_plaintext(&approved.claim).unwrap();
    claim.verify(&world.key.public(), &again.auth).unwrap();
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_approval_of_a_listed_app_with_other_keys_is_refused() {
    // The same signing key, so the same App ID, with another bundle key: a listed App ID is
    // never given other keys (Dispatch wire 3.9 step 5).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let other = App::with_keys(
        AppKeys::from_secrets([3; 32], [44; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    assert_eq!(other.keys.app_id_bytes(), app.keys.app_id_bytes());
    let error = signer.review(&other.request, &other.auth).unwrap_err();
    assert!(matches!(
        refusal(error),
        Refusal::AppRequest {
            step: AppRequestStep::ListedKeys,
            ..
        }
    ),);
}

#[tokio::test]
async fn test_approval_of_a_listed_app_that_never_joined_isnt_renewed() {
    // The app was approved but never delivered its record, so the Dispatch can't take a
    // renewed certificate for it (Dispatch wire 6.2): the approval is refused, and nothing is
    // signed.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    signer.approve(review).await.unwrap();
    let again = App::new(&["notes"], None, [10; 32]);
    let review = signer.review(&again.request, &again.auth).unwrap();
    assert!(review.renews);
    let sent = world.sent_docs().len();
    assert_eq!(
        refusal(signer.approve(review).await.unwrap_err()),
        Refusal::NotJoined
    );
    assert_eq!(world.sent_docs().len(), sent);
}

#[tokio::test]
async fn test_review_refuses_a_scope_no_protocol_owns() {
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    let app = App::new(&["notes", "photos"], None, [9; 32]);
    let error = signer.review(&app.request, &app.auth).unwrap_err();
    assert_eq!(
        refusal(error),
        Refusal::UnknownScopes {
            scopes: vec!["photos".into()]
        }
    );
}

#[tokio::test]
async fn test_review_refuses_a_request_that_doesnt_verify() {
    // Another app's signature over this app's request: the request doesn't verify, which
    // is the first check (Dispatch wire 3.9 step 1).
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let other = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [9; 32],
    );
    let mut forged = app.request.clone();
    forged.sig = other.request.sig;
    let error = signer.review(&forged, &app.auth).unwrap_err();
    assert!(matches!(
        refusal(error),
        Refusal::AppRequest {
            step: AppRequestStep::Request,
            ..
        }
    ));
    signer.review(&app.request, &app.auth).unwrap();
}

#[tokio::test]
async fn test_review_refuses_capabilities_an_app_cant_have() {
    // From an app that signed them without the check of its own side (Dispatch wire 3.9 step
    // 3). Whether or not a protocol the signer knows adds the path makes no difference.
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    let id = AppKeys::from_secrets([3; 32], [4; 32]).app_id_bytes();
    let other = AppKeys::from_secrets([5; 32], [6; 32]).app_id_bytes();
    let record = format!("{}:rw", app_record_path(&id));
    for caps in [
        format!("{TAGS_PATH}:rw"),
        format!("{}:r", app_record_path(&id)),
        format!("{record},{TAGS_PATH}:w"),
        format!("{record},{TAGS_PATH}:rw,{TAGS_PATH}:r"),
        format!("{record},{TAGS_PATH}:rw,/pub/:r"),
        format!("{record},/pub/pubky-dispatch/v1/identity.json:rw"),
        format!("{record},/pub/pubky-dispatch/v1/identity.json:r"),
        format!("{record},/priv/pubky-dispatch/v1/signer-backup.json:r"),
        format!("{record},{}:rw", app_record_path(&other)),
        format!("{record},{}:r", app_backup_path(&other)),
        format!("{record},/pub/pubky-dispatch/v1/apps/:r"),
        format!("{record},/priv/pubky-dispatch/:r"),
        format!("{record},/priv/pubky-dispatch:rw"),
        format!("{record},/priv/:r"),
        format!("{record},/:r"),
        format!("{record},/pub/sample/../pubky-dispatch/v1/identity.json:rw"),
    ] {
        for scopes in [&["notes"][..], &["notes", "notes_tags"]] {
            let app = App::unchecked(scopes, caps.clone(), [9; 32]);
            let error = signer.review(&app.request, &app.auth).unwrap_err();
            assert!(
                matches!(
                    refusal(error),
                    Refusal::AppRequest {
                        step: AppRequestStep::Capabilities,
                        ..
                    }
                ),
                "{caps}"
            );
        }
    }
}

#[tokio::test]
async fn test_review_refuses_a_request_bound_to_another_auth_request() {
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let mut other = app.auth.clone();
    other.secret = [10; 32];
    let error = signer.review(&app.request, &other).unwrap_err();
    assert!(matches!(
        refusal(error),
        Refusal::AppRequest {
            step: AppRequestStep::AuthBinding,
            ..
        }
    ),);
}

#[tokio::test]
async fn test_review_needs_a_first_version() {
    let world = World::new();
    let signer = pubky_dispatch_signer::Signer::create(
        world.env(std::sync::Arc::new(
            pubky_dispatch_client::store::MemoryStore::new(),
        )),
        world.keyring(),
        pubky_dispatch_client::testing::DISPATCH_ORIGIN,
    )
    .await
    .unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let error = signer.review(&app.request, &app.auth).unwrap_err();
    assert_eq!(refusal(error), Refusal::NotSetUp);
}

#[tokio::test]
async fn test_approval_claim_waits_for_its_delivery() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = review.request_hash();
    *world.homeserver.failing_puts.lock().unwrap() = true;
    let error = signer.approve(review).await.unwrap_err();
    assert!(matches!(error, SignerError::Homeserver(_)), "{error:?}");
    // Not delivered, so not released.
    assert!(signer.approved(&request).unwrap().is_none());
    assert_eq!(world.dispatch.identity_doc().unwrap().version(), 1);
    *world.homeserver.failing_puts.lock().unwrap() = false;
    signer.resume().await.unwrap();
    let approved = signer.approved(&request).unwrap().unwrap();
    let claim = ApprovalClaim::from_plaintext(&approved.claim).unwrap();
    claim.verify(&world.key.public(), &app.auth).unwrap();
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_holds_claim_while_held_back_and_released() {
    // A claim held back and a released one are both held, so a host resuming an approval
    // tells them from a request with no claim (Dispatch wire 3.10.1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = review.request_hash();
    *world.homeserver.failing_puts.lock().unwrap() = true;
    signer.approve(review).await.unwrap_err();
    assert!(signer.approved(&request).unwrap().is_none());
    assert!(signer.holds_claim(&request).unwrap());
    drop(signer);
    let mut signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    assert!(signer.holds_claim(&request).unwrap());
    *world.homeserver.failing_puts.lock().unwrap() = false;
    signer.resume().await.unwrap();
    assert!(signer.approved(&request).unwrap().is_some());
    assert!(signer.holds_claim(&request).unwrap());
}

#[tokio::test]
async fn test_holds_claim_released_again_unchanged_after_a_hold() {
    // A released claim is withheld while an alarm about the Dispatch is held, and still held;
    // once the alarm is cleared and a delivery confirms the Dispatch, the signer releases
    // exactly the same claim again (Dispatch wire 3.10.1).
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let released = signer.approve(review).await.unwrap();
    world.dispatch.deliver_identity(&first).unwrap();
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    let SignerError::Alarm(alert) = error else {
        panic!("{error:?}")
    };
    assert!(signer.approved(&released.request).unwrap().is_none());
    assert!(signer.holds_claim(&released.request).unwrap());
    signer
        .clear_alert(&occurrence(&signer, &alert))
        .await
        .unwrap();
    assert_eq!(
        signer.approved(&released.request).unwrap().as_ref(),
        Some(&released)
    );
}

#[tokio::test]
async fn test_holds_claim_none_unknown_or_delivered() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = review.request_hash();
    assert!(!signer.holds_claim(&request).unwrap());
    assert!(!signer.holds_claim(&[0; 32]).unwrap());
    signer.approve(review).await.unwrap();
    assert!(signer.holds_claim(&request).unwrap());
    signer.claim_delivered(&request).await.unwrap();
    assert!(!signer.holds_claim(&request).unwrap());
    assert!(signer.approved(&request).unwrap().is_none());
}

#[tokio::test]
async fn test_approval_claim_of_a_refused_delivery_is_never_released() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    world.dispatch.deliver_identity(&first).unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = review.request_hash();
    let error = signer.approve(review).await.unwrap_err();
    assert!(matches!(error, SignerError::Alarm(_)), "{error:?}");
    assert!(signer.approved(&request).unwrap().is_none());
}

#[tokio::test]
async fn test_review_refuses_a_grant_that_covers_identity_json() {
    // Only the covers check refuses this: the reason names it (Dispatch wire 3.9 step 3).
    let world = World::new();
    let (signer, _) = world.enrolled().await;
    let record = format!(
        "{}:rw",
        app_record_path(&AppKeys::from_secrets([3; 32], [4; 32]).app_id_bytes())
    );
    for covering in [
        "/pub/pubky-dispatch/",
        "/pub/",
        "/priv/pubky-dispatch/",
        "/priv/",
        "/priv/pubky-dispatch/v1/signer-backup.json",
    ] {
        let app = App::unchecked(&["notes"], format!("{record},{covering}:rw"), [9; 32]);
        let error = signer.review(&app.request, &app.auth).unwrap_err();
        assert!(
            matches!(refusal(error), Refusal::AppRequest { step: AppRequestStep::Capabilities, reason: ref why } if why.contains("covers")),
            "{covering}"
        );
    }
}

#[tokio::test]
async fn test_review_refuses_an_app_id_the_newest_version_lists_as_removed() {
    // Wire 3.9 step 4. The revocations PR writes the signer's own tombstones; here the
    // newest version, adopted from the Dispatch, another install's, lists the app in `removed`.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let newest = signer.identity_doc().unwrap().unwrap();
    let mut body = newest.body().clone();
    body.version += 1;
    body.signer = [7; 16];
    body.removed.push(pubky_dispatch_core::records::RemovedApp {
        app_id: app.keys.app_id_bytes(),
        distrust_from: START_MS,
    });
    let removing = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.deliver_identity(&removing).unwrap();
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert_eq!(error, SignerError::NotNamed { install: [7; 16] });
    let error = signer.review(&app.request, &app.auth).unwrap_err();
    assert!(matches!(
        refusal(error),
        Refusal::AppRequest {
            step: AppRequestStep::RemovedApp,
            ..
        }
    ),);
}

#[tokio::test]
async fn test_review_refuses_an_app_past_the_app_limit() {
    // Wire 3.9 step 6, at the limit the Dispatch announced at enrollment.
    let world = World::new();
    world
        .dispatch
        .set_enroll_limits(pubky_dispatch_core::records::Limits {
            app_limit: 1,
            ..Default::default()
        });
    let (mut signer, _) = world.enrolled().await;
    let first = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&first.request, &first.auth).unwrap();
    signer.approve(review).await.unwrap();
    let second = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    let error = signer.review(&second.request, &second.auth).unwrap_err();
    assert!(matches!(
        refusal(error),
        Refusal::AppRequest {
            step: AppRequestStep::AppLimit,
            ..
        }
    ),);
}

#[tokio::test]
async fn test_approval_claim_waits_for_the_publish_and_for_alarms() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = review.request_hash();
    // Delivered, but the publish fails: no claim yet (Dispatch wire 3.9).
    *world.homeserver.failing_path.lock().unwrap() =
        Some(pubky_dispatch_core::records::IDENTITY_PATH.into());
    let error = signer.approve(review).await.unwrap_err();
    assert!(matches!(error, SignerError::Homeserver(_)), "{error:?}");
    assert_eq!(world.dispatch.identity_doc().unwrap().version(), 2);
    assert!(signer.approved(&request).unwrap().is_none());
    *world.homeserver.failing_path.lock().unwrap() = None;
    signer.resume().await.unwrap();
    assert!(signer.approved(&request).unwrap().is_some());
    // The Dispatch rolls back: the alarm holds the claim back until the user clears it.
    world.dispatch.deliver_identity(&first).unwrap();
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    let SignerError::Alarm(alert) = error else {
        panic!("{error:?}")
    };
    assert!(signer.approved(&request).unwrap().is_none());
    // Clearing it delivers the newest version again; the Dispatch, back at version 1, takes it,
    // and only then is the claim released.
    signer
        .clear_alert(&occurrence(&signer, &alert))
        .await
        .unwrap();
    let at_dispatch = world.dispatch.identity_doc().unwrap();
    assert_eq!(at_dispatch.version(), 2);
    assert!(at_dispatch.listed_cert(&app.keys.app_id_bytes()).is_some());
    assert!(signer.approved(&request).unwrap().is_some());
    world.assert_no_version_sent_twice();
}

#[tokio::test]
async fn test_approval_clearing_an_alarm_the_dispatch_still_shows_keeps_the_claim_held() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let approved = signer.approve(review).await.unwrap();
    // The Dispatch holds another version 2: equivocation.
    let mut body = first.body().clone();
    body.version = 2;
    body.record_max_age = Some(60);
    let forked = pubky_dispatch_core::records::IdentityDoc::sign(&world.key, body).unwrap();
    world.dispatch.deliver_identity(&forked).unwrap();
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    let SignerError::Alarm(alert) = error else {
        panic!("{error:?}")
    };
    // Clearing it delivers version 2 again, which the Dispatch refuses: the alarm comes back.
    let error = signer
        .clear_alert(&occurrence(&signer, &alert))
        .await
        .unwrap_err();
    assert_eq!(error, SignerError::Alarm(alert));
    assert!(signer.approved(&approved.request).unwrap().is_none());
}

#[tokio::test]
async fn test_approval_after_an_old_alarm_waits_for_the_alert_to_be_cleared() {
    // The Dispatch went back and is put back as it was: nothing is signed while the alert is
    // held. Once the user clears it, the re-delivery confirms the Dispatch, and the approval and
    // its claim go through.
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let first = signer.identity_doc().unwrap().unwrap();
    signer.set_record_max_age(Some(86_400)).await.unwrap();
    world.dispatch.deliver_identity(&first).unwrap();
    let SignerError::Alarm(alert) = signer.set_record_max_age(Some(3_600)).await.unwrap_err()
    else {
        panic!("no alarm")
    };
    let second = signer.identity_doc().unwrap().unwrap();
    world.dispatch.deliver_identity(&second).unwrap();
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let sent = world.sent_docs().len();
    assert_eq!(
        signer.approve(review.clone()).await.unwrap_err(),
        SignerError::Alarm(alert.clone())
    );
    assert_eq!(world.sent_docs().len(), sent);
    signer
        .clear_alert(&occurrence(&signer, &alert))
        .await
        .unwrap();
    let approved = signer.approve(review).await.unwrap();
    assert_eq!(signer.approved(&approved.request).unwrap(), Some(approved));
}

#[tokio::test]
async fn test_approval_withholds_claim_before_revocation_reaches_the_dispatch() {
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let terms = signer.review(&app.request, &app.auth).unwrap();
    let issued = signer.approve(terms.clone()).await.unwrap();
    let listing = world.published().unwrap();

    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/revoke".into(),
        after: 0,
    });
    let error = signer
        .revoke(issued.app_id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(matches!(error, SignerError::Dispatch(_)), "{error:?}");
    assert!(!world.dispatch.app(&issued.app_id).departed);
    assert_eq!(world.published().unwrap().signed(), listing.signed());
    assert!(signer.approved(&issued.request).unwrap().is_none());
    assert!(matches!(
        refusal(signer.approve(terms).await.unwrap_err()),
        Refusal::AppRequest {
            step: AppRequestStep::RemovedApp,
            ..
        }
    ));
}

#[tokio::test]
async fn test_approval_withholds_renewal_claim_after_removal_delivery_fails() {
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let renewal = App::with_keys(app.keys, &["notes"], None, [10; 32]);
    let terms = signer.review(&renewal.request, &renewal.auth).unwrap();
    let issued = signer.approve(terms).await.unwrap();
    let listing = world.published().unwrap();

    world.dispatch.fail_next(DispatchFault::Unreachable {
        path: "/identity".into(),
        after: 0,
    });
    let error = signer
        .revoke(issued.app_id, None, UserConfirmed::shown_and_confirmed())
        .await
        .unwrap_err();
    assert!(matches!(error, SignerError::Dispatch(_)), "{error:?}");
    assert!(world.dispatch.app(&issued.app_id).departed);
    assert_eq!(world.published().unwrap().signed(), listing.signed());
    drop(signer);

    let reopened = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    assert!(reopened.approved(&issued.request).unwrap().is_none());
}

/// Neither `signer` nor the records in `store`, opened again, release or hold a claim for
/// `request`, and the stored claim list is empty.
async fn holds_no_claim(
    world: &World,
    signer: Signer,
    store: std::sync::Arc<pubky_dispatch_client::store::MemoryStore>,
    request: &[u8; 32],
) {
    use pubky_dispatch_client::store::StateStore;
    use pubky_dispatch_signer::state::signer_namespace;
    assert!(signer.approved(request).unwrap().is_none());
    assert!(!signer.holds_claim(request).unwrap());
    drop(signer);
    let ns = signer_namespace(&world.key.public());
    let stored: serde_json::Value =
        serde_json::from_slice(&store.get(&ns, b"state").unwrap().unwrap()).unwrap();
    assert_eq!(stored["claims"], serde_json::json!([]));
    let signer = Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    assert!(signer.approved(request).unwrap().is_none());
    assert!(!signer.holds_claim(request).unwrap());
}

#[tokio::test]
async fn test_approval_claim_is_dropped_once_another_install_signs() {
    // Another install's newer version, still listing the app: this install never signs or
    // releases again in these records, so it holds no claim either (Dispatch spec 4.3;
    // Dispatch wire 3.10.1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let approved = signer.approve(review).await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    let theirs = world.other_install_version(&newest, [7; 16]);
    assert!(theirs.listed_cert(&approved.app_id).is_some());
    world.dispatch.deliver_identity(&theirs).unwrap();
    assert_eq!(
        signer.set_record_max_age(Some(86_400)).await.unwrap_err(),
        SignerError::NotNamed { install: [7; 16] }
    );
    holds_no_claim(&world, signer, store, &approved.request).await;
}

#[tokio::test]
async fn test_approval_claim_is_dropped_once_another_installs_backup_takes_over() {
    // Another install's backup at the next version, not delivered: this install stops with
    // its own newest version kept, which still lists the app, and holds no claim (Dispatch
    // spec 4.3; Dispatch wire 3.10.1, 3.13).
    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::records::{SIGNER_BACKUP_PATH, SignerBackup, SignerRecords};
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let approved = signer.approve(review).await.unwrap();
    let newest = signer.identity_doc().unwrap().unwrap();
    let theirs = world.other_install_version(&newest, [7; 16]);
    let held = world.backup();
    let records = SignerRecords::new(
        IdentityKey::from_secret(world.key.secret_bytes()),
        theirs,
        held.account_created(),
        held.revoked_apps(),
        held.certs(),
        *held.limits(),
        held.bundle_parts(),
        Some(newest.hash()),
    )
    .unwrap();
    let backup = SignerBackup::seal(&world.key, &records).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, serde_json::to_vec(&backup).unwrap());
    assert_eq!(
        signer.set_record_max_age(Some(86_400)).await.unwrap_err(),
        SignerError::NotNamed { install: [7; 16] }
    );
    assert_eq!(
        signer.identity_doc().unwrap().unwrap().signed(),
        newest.signed()
    );
    holds_no_claim(&world, signer, store, &approved.request).await;
}

#[tokio::test]
async fn test_approval_claim_is_dropped_once_the_records_are_behind() {
    // A newer version of this install's own: nothing is signed or released in these records
    // until a restore replaces them, without their claims, so none is held (Dispatch spec
    // 4.3, 12.8; Dispatch wire 3.10.1).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let approved = signer.approve(review).await.unwrap();
    assert!(signer.approved(&approved.request).unwrap().is_some());
    // The Dispatch then shows a newer version of this install's own.
    let newest = signer.identity_doc().unwrap().unwrap();
    world
        .dispatch
        .deliver_identity(&world.other_install_version(&newest, signer.install_id()))
        .unwrap();
    let error = signer.set_record_max_age(Some(86_400)).await.unwrap_err();
    assert!(
        matches!(error, SignerError::Refused(Refusal::RecordsBehind { .. })),
        "{error:?}"
    );
    holds_no_claim(&world, signer, store, &approved.request).await;
}

#[tokio::test]
async fn test_approval_a_refused_delivery_leaves_no_certificate() {
    use pubky_dispatch_core::http::ErrorCode;
    let world = World::new();
    let (mut signer, _) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    world.dispatch.fail_next(DispatchFault::Error {
        path: "/identity".into(),
        code: ErrorCode::BadRequest,
        current: serde_json::Value::Null,
    });
    let review = signer.review(&app.request, &app.auth).unwrap();
    signer.approve(review).await.unwrap_err();
    assert!(signer.certificates().unwrap().is_empty());
    // Approving the same request again holds one certificate for the App ID.
    let review = signer.review(&app.request, &app.auth).unwrap();
    signer.approve(review).await.unwrap();
    let id = app.keys.app_id_bytes();
    let held = signer.certificates().unwrap();
    assert_eq!(held.iter().filter(|c| c.app_id() == id).count(), 1);
}

#[tokio::test]
async fn test_approval_a_reopened_signer_releases_the_same_claim_bytes() {
    // The bytes `approve` returned are the bytes a reopened signer gives: signed once, never
    // again (the approval seals its bundle with fresh randomness, so a second signing would
    // differ).
    let world = World::new();
    let (mut signer, store) = world.enrolled().await;
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let request = review.request_hash();
    let before = signer.approve(review).await.unwrap();
    drop(signer);
    let mut reopened = pubky_dispatch_signer::Signer::open(world.env(store), world.keyring())
        .await
        .unwrap();
    reopened.resume().await.unwrap();
    let first = reopened.approved(&request).unwrap().unwrap();
    assert_eq!(first.claim, before.claim);
    ApprovalClaim::from_plaintext(&first.claim)
        .unwrap()
        .verify(&world.key.public(), &app.auth)
        .unwrap();
}

#[tokio::test]
async fn test_approval_clock_check_isnt_widened_by_a_slow_backup_read() {
    // The device clock is 5.5 minutes behind the Dispatch, the tolerance 5. The copy check
    // reads `GET /apps`, then the signer backup, which takes 60 s here. The clock check
    // compares the Dispatch's time with the device clock when that answer came, not after the
    // backup read: refused (Dispatch spec 10.1).
    use pubky_dispatch_client::clock::TestClock;
    use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;
    use std::sync::Arc;
    let world = World::new();
    let (signer, store) = world.enrolled().await;
    drop(signer);
    let device = Arc::new(TestClock::new(START_MS - 330_000));
    let mut env = world.env(store);
    env.clock = device.clone();
    let mut signer = pubky_dispatch_signer::Signer::open(env, world.keyring())
        .await
        .unwrap();
    let dispatch_clock = Arc::clone(&world.clock);
    let device_clock = Arc::clone(&device);
    *world.homeserver.after_get.lock().unwrap() = Some((
        SIGNER_BACKUP_PATH.to_owned(),
        1,
        Box::new(move || {
            dispatch_clock.advance_ms(60_000);
            device_clock.advance_ms(60_000);
        }),
    ));
    let app = App::new(&["notes"], None, [9; 32]);
    let review = signer.review(&app.request, &app.auth).unwrap();
    let error = signer.approve(review).await.unwrap_err();
    assert!(
        matches!(error, SignerError::Refused(Refusal::ClockOff { .. })),
        "{error:?}"
    );
}
