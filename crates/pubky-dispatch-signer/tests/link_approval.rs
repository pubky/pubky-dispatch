//! Approvals by a sign-in link: each step is saved before its effect, and a signer that
//! stopped anywhere finishes or ends them (Dispatch wire 3.10.1).

#![cfg(feature = "approval-inbox")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;
#[path = "common/relay.rs"]
mod relay;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use common::{App, FlakyStore, NotesGiving, TAGS_PATH, World};
use pubky_dispatch_client::StoreError;
use pubky_dispatch_client::approval::ApprovalLink;
use pubky_dispatch_client::store::StateStore;
use pubky_dispatch_client::testing::Fault;
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::records::{AppRequestStep, IDENTITY_PATH};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_signer::{
    ApprovalOutcome, ApprovedRequest, GrantOutcome, Protocols, Refusal, ResumedApproval, Signer,
    SignerError, UserConfirmed,
};
use relay::{Answer, Host, Relay};

const HOUR_MS: u64 = 60 * 60 * 1000;

/// An enrolled signer, an app that asks it for a sign-in, and the host between them.
struct Rig {
    world: World,
    store: Arc<FlakyStore>,
    relay: Arc<Relay>,
    host: Host,
    app: App,
    link: String,
}

impl Rig {
    async fn new() -> (Self, Signer) {
        Self::with(App::new(&["notes", "notes_tags"], None, [9; 32])).await
    }

    async fn with(app: App) -> (Self, Signer) {
        let world = World::new();
        let (signer, store) = world.enrolled().await;
        drop(signer);
        let relay = Relay::start();
        let rig = Self {
            store: FlakyStore::new(store),
            host: Host::new(),
            link: relay.link(&app, Some(&world.key.id())),
            world,
            relay,
            app,
        };
        let signer = rig.open().await;
        (rig, signer)
    }

    async fn open(&self) -> Signer {
        Signer::open(self.world.env(self.store.clone()), self.world.keyring())
            .await
            .unwrap()
    }

    /// Everything that failed works again, and the signer starts from what it saved.
    async fn restart(&self, signer: Signer) -> Signer {
        drop(signer);
        self.store.fail_after(None);
        self.world.homeserver.failing_path.lock().unwrap().take();
        *self.relay.posts.lock().unwrap() = Answer::Stored;
        *self.host.offline.lock().unwrap() = false;
        self.host.answer(|| Some(GrantOutcome::Done));
        self.open().await
    }

    /// The next version isn't delivered.
    fn no_delivery(&self) {
        self.world.dispatch.fail_next(Fault::Unreachable {
            path: "/identity".into(),
            after: 0,
        });
    }

    /// No version is published.
    fn no_publication(&self) {
        *self.world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.into());
    }

    fn relay_answers(&self, answer: Answer) {
        *self.relay.posts.lock().unwrap() = answer;
    }

    /// The user accepts the link. `None` when the host stopped while it made the grant.
    async fn approve(&self, signer: &mut Signer) -> Option<Result<ApprovalOutcome, SignerError>> {
        let review = signer.review_link(&self.link).unwrap();
        tokio::select! {
            result = signer.approve_link(review, &self.host) => Some(result),
            () = self.host.stuck.notified() => None,
        }
    }

    async fn resume(&self, signer: &mut Signer) -> Vec<ApprovalOutcome> {
        let resumed = signer.resume_approvals(&self.host).await.unwrap();
        resumed.due.unwrap();
        resumed.approvals.iter().map(|a| a.outcome).collect()
    }

    /// The step saved for each approval, and the number of claims held.
    fn saved(&self) -> (Vec<String>, usize) {
        let ns = pubky_dispatch_signer::state::signer_namespace(&self.world.key.public());
        let bytes = self.store.get(&ns, b"state").unwrap().unwrap();
        let state: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let step = |approval: &serde_json::Value| match &approval["step"] {
            serde_json::Value::String(step) => step.clone(),
            step => step.as_object().unwrap().keys().next().unwrap().clone(),
        };
        let approvals = state["approvals"].as_array().unwrap().iter().map(step);
        (
            approvals.collect(),
            state["claims"].as_array().unwrap().len(),
        )
    }

    /// The certificates listed for the app in every version sent: one for each approval made.
    fn certificates(&self) -> usize {
        self.world.assert_no_version_sent_twice();
        let app = self.app.keys.app_id_bytes();
        let sent = self.world.sent_docs();
        let certs: BTreeSet<_> = sent.iter().filter_map(|d| d.listed_cert(&app)).collect();
        certs.len()
    }

    /// The app reads its claim from the relay and joins with it. However often it was posted,
    /// it was one box: its pieces' channels are named by its digest.
    async fn joins(&self) {
        let link = ApprovalLink::parse(&self.link).unwrap();
        let read = link.inbox().read(&self.host, Duration::from_secs(5)).await;
        let approved = ApprovedRequest {
            request: link.request().hash(),
            app_id: self.app.keys.app_id_bytes(),
            caps: self.app.auth.caps.clone(),
            claim: read.unwrap().unwrap().claim,
        };
        self.world.join(&self.app, &approved);
        let pieces = (approved.claim.len() + 40).div_ceil(2048);
        assert!(pieces > 1, "the claim fits a single message");
        let log = self.relay.log.lock().unwrap();
        let posts = log.iter().filter(|(method, ..)| method == "POST");
        let channels: BTreeSet<_> = posts.map(|(_, channel, _)| channel).collect();
        assert_eq!(channels.len(), pieces + 1);
    }
}

#[tokio::test]
async fn test_link_approval_delivers_the_claim_then_grants_once() {
    let (rig, mut signer) = Rig::new().await;
    let mut review = signer.review_link(&rig.link).unwrap();
    review.decline(&[TAGS_PATH]).unwrap();
    let relay = Arc::clone(&rig.relay);
    rig.host.answer(move || {
        assert!(relay.count("POST") > 0);
        Some(GrantOutcome::Done)
    });
    let outcome = signer.approve_link(review, &rig.host).await.unwrap();
    assert_eq!(outcome, ApprovalOutcome::Completed);
    let caps = rig.app.auth.caps.split(',').next().unwrap().to_owned();
    assert_eq!(*rig.host.grants.lock().unwrap(), [(rig.link.clone(), caps)]);
    rig.joins().await;
    assert_eq!(rig.saved(), (vec!["Granted".to_owned()], 0));

    // The same link again, here and after a restart, repeats nothing.
    let mut signer = rig.restart(signer).await;
    let posts = rig.relay.count("POST");
    assert_eq!(rig.resume(&mut signer).await, []);
    assert_eq!(
        rig.approve(&mut signer).await.unwrap().unwrap(),
        ApprovalOutcome::Completed
    );
    assert_eq!((rig.certificates(), rig.host.granted()), (1, 1));
    assert_eq!(rig.relay.count("POST"), posts);
}

/// The signer stops at each of its commits in turn: every save, with the effects before it
/// made and none after it.
#[tokio::test]
async fn test_link_approval_stopped_at_each_commit_is_finished_once() {
    let mut seen = Vec::new();
    for commits in 0.. {
        let (rig, mut signer) = Rig::new().await;
        rig.store.fail_after(Some(commits));
        let result = rig.approve(&mut signer).await.unwrap();
        if let Ok(outcome) = result {
            assert_eq!(outcome, ApprovalOutcome::Completed);
            break;
        }
        assert_eq!(result.unwrap_err(), StoreError::Unavailable.into());
        let (steps, claims) = rig.saved();
        let step = steps.first().cloned().unwrap_or_default();
        let granted = rig.host.granted();
        // Only the grant itself comes after the attempt is saved.
        assert_eq!(granted, usize::from(step == "Attempted"));

        let mut signer = rig.restart(signer).await;
        let outcomes = rig.resume(&mut signer).await;
        let (expected, certificates, grants) = match step.as_str() {
            "" => (vec![], 0, 0),
            "Attempted" => (vec![ApprovalOutcome::Unconfirmed], 1, 1),
            _ => (vec![ApprovalOutcome::Completed], 1, 1),
        };
        assert_eq!(outcomes, expected, "after {commits} commits, at {step}");
        assert_eq!(rig.certificates(), certificates);
        assert_eq!(rig.host.granted(), grants);
        if certificates == 1 {
            rig.joins().await;
        }
        // Another start repeats nothing.
        let posts = rig.relay.count("POST");
        let mut signer = rig.restart(signer).await;
        rig.resume(&mut signer).await;
        assert_eq!(rig.certificates(), certificates);
        assert_eq!(
            (rig.host.granted(), rig.relay.count("POST")),
            (grants, posts)
        );
        if seen.last() != Some(&(step.clone(), claims)) {
            seen.push((step, claims));
        }
    }
    let at = |step: &str, claims| (step.to_owned(), claims);
    let steps = [
        at("", 0),
        at("Confirmed", 0),
        at("Confirmed", 1),
        at("Sealed", 1),
        at("Attempted", 0),
    ];
    assert_eq!(seen, steps);
}

/// A stop in one effect, and what the next start makes of it.
struct Stop {
    name: &'static str,
    arrange: fn(&Rig),
    /// The step saved when it stopped, and the grants asked for until then.
    step: &'static str,
    granted: usize,
    resumed: ApprovalOutcome,
    /// The grants asked for in all.
    grants: usize,
}

const STOPS: [Stop; 10] = [
    Stop {
        name: "the version isn't delivered",
        arrange: |rig| rig.no_delivery(),
        step: "Confirmed",
        granted: 0,
        resumed: ApprovalOutcome::Completed,
        grants: 1,
    },
    Stop {
        name: "the version is delivered, its answer lost",
        arrange: |rig| {
            rig.world.dispatch.fail_next(Fault::LoseAnswer {
                path: "/identity".into(),
            });
        },
        step: "Confirmed",
        granted: 0,
        resumed: ApprovalOutcome::Completed,
        grants: 1,
    },
    Stop {
        name: "the version is delivered, not published",
        arrange: |rig| rig.no_publication(),
        step: "Confirmed",
        granted: 0,
        resumed: ApprovalOutcome::Completed,
        grants: 1,
    },
    Stop {
        name: "the relay can't be reached",
        arrange: |rig| *rig.host.offline.lock().unwrap() = true,
        step: "Sealed",
        granted: 0,
        resumed: ApprovalOutcome::Completed,
        grants: 1,
    },
    Stop {
        name: "the relay has a problem",
        arrange: |rig| rig.relay_answers(Answer::Refused(500, None)),
        step: "Sealed",
        granted: 0,
        resumed: ApprovalOutcome::Completed,
        grants: 1,
    },
    Stop {
        name: "the relay's answer is lost",
        arrange: |rig| rig.relay_answers(Answer::Lost),
        step: "Sealed",
        granted: 0,
        resumed: ApprovalOutcome::Completed,
        grants: 1,
    },
    Stop {
        name: "the grant isn't sent",
        arrange: |rig| rig.host.answer(|| Some(GrantOutcome::NotSent)),
        step: "Sealed",
        granted: 1,
        resumed: ApprovalOutcome::Completed,
        grants: 2,
    },
    Stop {
        name: "the grant isn't sent, and that isn't saved",
        arrange: |rig| {
            let store = Arc::clone(&rig.store);
            rig.host.answer(move || {
                store.fail_after(Some(0));
                Some(GrantOutcome::NotSent)
            });
        },
        step: "Attempted",
        granted: 1,
        resumed: ApprovalOutcome::Unconfirmed,
        grants: 1,
    },
    Stop {
        name: "the grant's outcome is unknown",
        arrange: |rig| rig.host.answer(|| Some(GrantOutcome::Unknown)),
        step: "Attempted",
        granted: 1,
        resumed: ApprovalOutcome::Unconfirmed,
        grants: 1,
    },
    Stop {
        name: "the host stops while it grants",
        arrange: |rig| rig.host.answer(|| None),
        step: "Attempted",
        granted: 1,
        resumed: ApprovalOutcome::Unconfirmed,
        grants: 1,
    },
];

/// The signer stops because an effect fails, or because its answer is lost.
#[tokio::test]
async fn test_link_approval_stopped_in_each_effect_is_finished_once() {
    for stop in STOPS {
        let name = stop.name;
        let (rig, mut signer) = Rig::new().await;
        (stop.arrange)(&rig);
        let attempted = stop.step == "Attempted";
        match rig.approve(&mut signer).await {
            Some(Ok(outcome)) if attempted => {
                assert_eq!(outcome, ApprovalOutcome::Unconfirmed, "{name}");
            }
            Some(Ok(outcome)) => assert_eq!(outcome, ApprovalOutcome::Pending, "{name}"),
            Some(Err(error)) => assert_eq!(error, StoreError::Unavailable.into(), "{name}"),
            None => assert!(attempted, "{name}"),
        }
        let saved = (vec![stop.step.to_owned()], usize::from(!attempted));
        assert_eq!(rig.saved(), saved, "{name}");
        assert_eq!(rig.host.granted(), stop.granted, "{name}");

        let mut signer = rig.restart(signer).await;
        assert_eq!(rig.resume(&mut signer).await, [stop.resumed], "{name}");
        // The same link says how it ended too.
        let again = rig.approve(&mut signer).await.unwrap().unwrap();
        assert_eq!(again, stop.resumed, "{name}");
        assert_eq!(rig.certificates(), 1, "{name}");
        assert_eq!(rig.host.granted(), stop.grants, "{name}");
        rig.joins().await;
    }
}

#[tokio::test]
async fn test_link_approval_ends_with_the_app_it_was_for() {
    // Stopped before the claim was sealed, then once it may be on the relay.
    for sealed in [false, true] {
        let (rig, mut signer) = Rig::new().await;
        if sealed {
            rig.relay_answers(Answer::Lost);
        } else {
            rig.no_publication();
        }
        assert_eq!(
            rig.approve(&mut signer).await.unwrap().unwrap(),
            ApprovalOutcome::Pending
        );
        let mut signer = rig.restart(signer).await;
        signer.resume().await.unwrap();
        let posts = rig.relay.count("POST");
        assert_eq!(posts > 0, sealed);
        let app_id = rig.app.keys.app_id_bytes();
        signer
            .revoke(app_id, None, UserConfirmed::shown_and_confirmed())
            .await
            .unwrap();
        let resumed = signer.resume_approvals(&rig.host).await.unwrap();
        assert_eq!(
            resumed.approvals,
            [ResumedApproval {
                app_id,
                outcome: ApprovalOutcome::Dropped,
            }]
        );
        resumed.due.unwrap();
        assert_eq!(rig.saved(), (vec![], 0));
        assert_eq!((rig.relay.count("POST"), rig.host.granted()), (posts, 0));
        // What the interrupted delivery left on the relay is deleted.
        assert!(rig.relay.messages.lock().unwrap().is_empty());
        assert!(matches!(
            signer.review_link(&rig.link),
            Err(SignerError::Refused(Refusal::AppRequest {
                step: AppRequestStep::RemovedApp,
                ..
            }))
        ));
    }
}

#[tokio::test]
async fn test_link_approval_lapses_an_hour_after_the_yes() {
    type Arrange = fn(&Rig);
    let dropped = Some(ApprovalOutcome::Dropped);
    let unconfirmed = Some(ApprovalOutcome::Unconfirmed);
    let cases: [(Arrange, &str, Option<ApprovalOutcome>); 4] = [
        (|rig| rig.no_delivery(), "Confirmed", dropped),
        (|rig| rig.relay_answers(Answer::Lost), "Sealed", dropped),
        (
            |rig| rig.host.answer(|| Some(GrantOutcome::Unknown)),
            "Attempted",
            unconfirmed,
        ),
        (|_| {}, "Granted", None),
    ];
    for (arrange, step, reported) in cases {
        let (rig, mut signer) = Rig::new().await;
        arrange(&rig);
        rig.approve(&mut signer).await.unwrap().unwrap();
        assert_eq!(rig.saved().0, [step]);
        let mut signer = rig.restart(signer).await;
        let (posts, grants) = (rig.relay.count("POST"), rig.host.granted());
        rig.world.clock.advance_ms(HOUR_MS);
        let outcomes = rig.resume(&mut signer).await;
        assert_eq!(outcomes, Vec::from_iter(reported), "{step}");
        assert_eq!(rig.saved().0, [""; 0], "{step}");
        assert_eq!(rig.relay.count("POST"), posts, "{step}");
        assert_eq!(rig.host.granted(), grants, "{step}");
        assert_eq!(rig.resume(&mut signer).await, [], "{step}");
    }
}

#[tokio::test]
async fn test_link_approval_accepted_again_continues_with_the_new_consent() {
    let (rig, mut signer) = Rig::new().await;
    *rig.host.offline.lock().unwrap() = true;
    rig.approve(&mut signer).await.unwrap().unwrap();
    // Most of the hour goes by, and the user accepts the link again, with less.
    let mut signer = rig.restart(signer).await;
    rig.world.clock.advance_ms(HOUR_MS - 60_000);
    *rig.host.offline.lock().unwrap() = true;
    let mut review = signer.review_link(&rig.link).unwrap();
    review.decline(&[TAGS_PATH]).unwrap();
    assert_eq!(
        signer.approve_link(review, &rig.host).await.unwrap(),
        ApprovalOutcome::Pending
    );
    assert_eq!(rig.saved(), (vec!["Sealed".to_owned()], 1));
    let mut signer = rig.restart(signer).await;
    rig.world.clock.advance_ms(HOUR_MS - 60_000);
    assert_eq!(rig.resume(&mut signer).await, [ApprovalOutcome::Completed]);
    assert_eq!(rig.certificates(), 1);
    let grants = rig.host.grants.lock().unwrap().clone();
    let caps = rig.app.auth.caps.split(',').next().unwrap().to_owned();
    assert_eq!(grants, [(rig.link.clone(), caps)]);
    rig.joins().await;
}

#[tokio::test]
async fn test_link_approvals_of_two_apps_finish_apart() {
    let (rig, mut signer) = Rig::new().await;
    let other = App::with_keys(
        AppKeys::from_secrets([5; 32], [6; 32]),
        &["notes"],
        None,
        [10; 32],
    );
    let other_link = rig.relay.link(&other, None);
    *rig.host.offline.lock().unwrap() = true;
    rig.approve(&mut signer).await.unwrap().unwrap();
    // The second one stops before its version is delivered.
    rig.no_delivery();
    let review = signer.review_link(&other_link).unwrap();
    assert_eq!(
        signer.approve_link(review, &rig.host).await.unwrap(),
        ApprovalOutcome::Pending
    );
    let steps = ["Sealed".to_owned(), "Confirmed".to_owned()];
    assert_eq!(rig.saved(), (steps.to_vec(), 2));

    // The first grant's outcome is unknown, which is nothing to the second.
    let mut signer = rig.restart(signer).await;
    let first = std::sync::atomic::AtomicBool::new(true);
    rig.host.answer(move || {
        let first = first.swap(false, std::sync::atomic::Ordering::Relaxed);
        Some(if first {
            GrantOutcome::Unknown
        } else {
            GrantOutcome::Done
        })
    });
    assert_eq!(
        rig.resume(&mut signer).await,
        [ApprovalOutcome::Unconfirmed, ApprovalOutcome::Completed]
    );
    let links: Vec<_> = rig
        .host
        .grants
        .lock()
        .unwrap()
        .iter()
        .map(|g| g.0.clone())
        .collect();
    assert_eq!(links, [rig.link.clone(), other_link]);
    assert_eq!(signer.apps().unwrap().len(), 2);
    rig.world.assert_no_version_sent_twice();
    assert_eq!(
        rig.resume(&mut signer).await,
        [ApprovalOutcome::Unconfirmed]
    );
    assert_eq!(rig.host.granted(), 2);
}

#[tokio::test]
async fn test_link_approvals_do_nothing_on_an_install_that_is_not_the_signer() {
    let (rig, mut signer) = Rig::new().await;
    *rig.host.offline.lock().unwrap() = true;
    rig.approve(&mut signer).await.unwrap().unwrap();
    let review = signer.review_link(&rig.link).unwrap();
    // Another install takes over, which this one learns from its next read.
    let doc = signer.identity_doc().unwrap().unwrap();
    let other = [7; 16];
    let taken = rig.world.other_install_version(&doc, other);
    rig.world.dispatch.deliver_identity(&taken).unwrap();
    rig.world
        .homeserver
        .set(IDENTITY_PATH, serde_json::to_vec(taken.signed()).unwrap());
    let mut signer = rig.restart(signer).await;
    let not_named = SignerError::NotNamed { install: other };
    let learned = signer.resume_approvals(&rig.host).await;
    assert_eq!(learned.unwrap_err(), not_named);
    assert_eq!(rig.saved(), (vec![], 0));

    // From then on it asks nobody and writes nothing.
    let requests = rig.world.transport.requests().len();
    let gets = rig.world.homeserver.gets.lock().unwrap().len();
    rig.store.fail_after(Some(0));
    let resumed = signer.resume_approvals(&rig.host).await;
    assert_eq!(resumed.unwrap_err(), not_named);
    let approved = signer.approve_link(review, &rig.host).await;
    assert_eq!(approved.unwrap_err(), not_named);
    assert_eq!(rig.world.transport.requests().len(), requests);
    assert_eq!(rig.world.homeserver.gets.lock().unwrap().len(), gets);
    assert_eq!((rig.relay.count("POST"), rig.host.granted()), (0, 0));
}

#[tokio::test]
async fn test_link_approval_follows_the_relay() {
    // Refused for good: the approval ends, and the pieces it may have left are deleted.
    let (rig, mut signer) = Rig::new().await;
    rig.relay_answers(Answer::Refused(413, None));
    assert_eq!(
        rig.approve(&mut signer).await.unwrap().unwrap(),
        ApprovalOutcome::Dropped
    );
    assert!(rig.relay.count("DELETE") > 0);
    assert!(rig.saved().0.is_empty());
    let mut signer = rig.restart(signer).await;
    assert_eq!(rig.resume(&mut signer).await, []);
    assert_eq!(rig.host.granted(), 0);

    // Busy: no other POST before the time it gave, not even after a restart.
    let (rig, mut signer) = Rig::new().await;
    rig.relay_answers(Answer::Refused(429, Some(120)));
    assert_eq!(
        rig.approve(&mut signer).await.unwrap().unwrap(),
        ApprovalOutcome::Pending
    );
    let mut signer = rig.restart(signer).await;
    let posts = rig.relay.count("POST");
    rig.world.clock.advance_ms(119_000);
    assert_eq!(rig.resume(&mut signer).await, [ApprovalOutcome::Pending]);
    assert_eq!(rig.relay.count("POST"), posts);
    rig.world.clock.advance_ms(1_000);
    assert_eq!(rig.resume(&mut signer).await, [ApprovalOutcome::Completed]);
}

#[tokio::test]
async fn test_link_approval_ends_when_its_terms_change() {
    let (rig, mut signer) = Rig::with(App::new(&["notes"], None, [9; 32])).await;
    // The yes is saved, and nothing is signed.
    rig.store.fail_after(Some(1));
    rig.approve(&mut signer).await.unwrap().unwrap_err();
    assert_eq!(rig.saved(), (vec!["Confirmed".to_owned()], 0));
    drop(signer);
    rig.store.fail_after(None);
    let protocols = Protocols::new(vec![Arc::new(NotesGiving(vec![Permission::ReplyAdd]))]);
    let env = rig.world.env_with(rig.store.clone(), protocols.unwrap());
    let mut signer = Signer::open(env, rig.world.keyring()).await.unwrap();
    assert_eq!(rig.resume(&mut signer).await, [ApprovalOutcome::Dropped]);
    assert_eq!(rig.saved(), (vec![], 0));
    assert_eq!((rig.certificates(), rig.relay.count("POST")), (0, 0));
}

#[tokio::test]
async fn test_link_approval_refuses_a_link_it_cannot_answer() {
    let (rig, mut signer) = Rig::new().await;
    let other = pubky_dispatch_core::keys::IdentityKey::from_secret([12; 32]);
    let foreign = rig.relay.link(&rig.app, Some(&other.id()));
    let cut = rig.link.replace("&secret=", "&other=");
    let moved = format!(
        "{}&x-pubky-dispatch-origin=https://dispatch.example:8443",
        rig.link
    );
    for link in [foreign, cut, moved] {
        let refused = signer.review_link(&link).unwrap_err();
        assert!(matches!(
            refused,
            SignerError::Refused(Refusal::AppRequest {
                step: AppRequestStep::Request,
                ..
            })
        ));
        // The error quotes nothing of the link.
        assert!(!format!("{refused:?} {refused}").contains("secret"));
    }
    // A review that didn't come from a link has none to answer.
    let review = signer.review(&rig.app.request, &rig.app.auth).unwrap();
    assert!(matches!(
        signer.approve_link(review, &rig.host).await,
        Err(SignerError::Refused(Refusal::AppRequest { .. }))
    ));
    assert_eq!(rig.saved(), (vec![], 0));
    // A link that names no identity is for whichever the user picks.
    let open = rig.relay.link(&rig.app, None);
    signer.review_link(&open).unwrap();
}
