//! What ends the equivocation of another identity (Dispatch spec 11 "Equivocating senders"): a
//! later version of its `identity.json`. Messages then go both ways again, and those that waited
//! are judged by that document. Until then the app looks for it as often as it looks up anybody.

use futures_util::FutureExt;
use pubky_dispatch_core::records::{IdentityBody, IdentityDoc};

use super::feed_wait::{Setup, queue_to, received};
use super::*;
use crate::app::directory::CopySource;
use crate::app::{
    AppError, AppEvent, DEFAULT_PARK_AFTER_MS, DOC_CACHE_MS, MAX_WAIT_SECONDS, Refusal, Woken,
};

/// Bob publishes `change` of his document, at the same version unless it changes that.
fn publish(s: &Setup, change: impl FnOnce(&mut IdentityBody)) {
    let mut bob = s.peer.lock();
    change(&mut bob.body);
    bob.publish().unwrap();
}

/// Another body of his document at the version it has.
fn other_body(body: &mut IdentityBody) {
    body.policy.connect_requests.push = !body.policy.connect_requests.push;
}

/// How often `events` tell that bob equivocated.
fn told(s: &Setup, events: &[AppEvent]) -> usize {
    let bob = s.w.bob.public();
    let of_bob = |e: &&AppEvent| matches!(e, AppEvent::PeerEquivocation { identity, .. } if *identity == bob);
    events.iter().filter(of_bob).count()
}

/// Alice's app, which holds a copy of bob's document and then saw another body at its version,
/// with a message of hers to him queued and one of his waiting: its position, and what the app
/// told.
async fn contradicted(s: &Setup) -> (App, u64) {
    let mut app = s.join("wallet").await;
    let bob = s.w.bob.public();
    app.know(&bob).await;
    queue_to(s, &mut app, &[bob]).await;
    s.w.clock.advance_ms(DOC_CACHE_MS);
    publish(s, other_body);
    let waiting = s.note(app.app_id());
    let report = app.receive_and_look_up(None).await.unwrap();
    assert!(received(&report.events).is_empty());
    assert_eq!(told(s, &report.events), 1, "{:?}", report.events);
    assert!(app.has_equivocated(&bob).await.unwrap());
    app.flush_outbox().await.unwrap();
    assert!(s.peer.received().is_empty());
    (app, waiting)
}

/// Bob's signer puts his account right with a later version, of the same generation or the next
/// one. Whether his message still waits on the feed or is stored locally by then, and whichever
/// call finds the document, his message is processed and alice's goes, and so do later ones.
#[tokio::test]
async fn test_equivocation_ends_with_a_later_version() {
    for (next_generation, is_stored, by_send) in [
        (false, false, false),
        (false, false, true),
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        let case = format!("{next_generation} {is_stored} {by_send}");
        let s = Setup::new(false);
        let bob = s.w.bob.public();
        let (mut app, waiting) = contradicted(&s).await;
        if is_stored {
            s.w.clock.advance_ms(DEFAULT_PARK_AFTER_MS);
            let report = app.receive_and_look_up(None).await.unwrap();
            assert!(received(&report.events).is_empty(), "{case}");
            assert_eq!(app.state.feed.parked().len(), 1, "{case}");
        }
        publish(&s, |body| {
            body.version += 1;
            body.generation += u64::from(next_generation);
        });
        s.w.clock.advance_ms(DOC_CACHE_MS);
        if by_send {
            app.flush_outbox().await.unwrap();
            assert_eq!(s.peer.received().len(), 1, "{case}");
        }
        let report = app.receive_and_look_up(None).await.unwrap();
        assert_eq!(received(&report.events), [waiting], "{case}");
        assert!(!app.has_equivocated(&bob).await.unwrap(), "{case}");
        app.flush_outbox().await.unwrap();
        assert_eq!(s.peer.received().len(), 1, "{case}");

        let next = s.note(app.app_id());
        let report = app.receive_and_look_up(None).await.unwrap();
        assert_eq!(received(&report.events), [next], "{case}");
        queue_to(&s, &mut app, &[bob]).await;
        app.flush_outbox().await.unwrap();
        assert_eq!(s.peer.received().len(), 2, "{case}");
    }
}

/// Bob's message waits on the feed, and his document isn't due to be read. A look-up the user
/// makes finds the later version: the wait for the feed ends at once, one taken after it too, and
/// the next read has his message.
#[tokio::test]
async fn test_equivocation_ended_by_a_look_up_ends_the_wait() {
    let s = Setup::new(true);
    let bob = s.w.bob.public();
    let (mut app, waiting) = contradicted(&s).await;
    let report = app.receive(None).await.unwrap();
    assert!(received(&report.events).is_empty());
    assert_eq!(report.senders_awaited, 0);
    let mut wait = Box::pin(app.feed_wait(MAX_WAIT_SECONDS).wait());
    assert_eq!(wait.as_mut().now_or_never(), None);
    publish(&s, |body| body.version += 1);
    app.peer_identity(&bob, true).await.unwrap();
    assert_eq!(wait.now_or_never(), Some(Woken::Ready));
    let later = app.feed_wait(MAX_WAIT_SECONDS).wait();
    assert_eq!(later.now_or_never(), Some(Woken::Ready));
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [waiting], "{:?}", report.events);
}

/// While it stands, whatever bob's Homeserver shows of that version, no call reads his document
/// within 10 minutes of the last read, and then one read serves them all. The user isn't told
/// again.
#[tokio::test]
async fn test_equivocation_is_looked_into_as_any_document_is_read() {
    for shows_the_one_held in [false, true] {
        let s = Setup::new(false);
        let bob = s.w.bob.public();
        let (mut app, _) = contradicted(&s).await;
        if shows_the_one_held {
            publish(&s, other_body);
        }
        let reads = s.reads_of(&bob);
        app.take_events();
        for round in 0..4 {
            for call in 0..3 {
                s.w.clock.advance_ms(1_000);
                s.note(app.app_id());
                let report = app.receive_and_look_up(None).await.unwrap();
                assert!(received(&report.events).is_empty());
                assert_eq!(told(&s, &report.events), 0);
                assert_eq!(report.senders_awaited, 0);
                app.flush_outbox().await.unwrap();
                let refused = app.identity_of(&bob, false).await.unwrap_err();
                assert!(matches!(refused, AppError::Refused(Refusal::NotNow(_))));
                app.directory_of(&bob, None).await.unwrap_err();
                assert_eq!(s.reads_of(&bob), reads + round, "{round} {call}");
            }
            assert_eq!(told(&s, &app.take_events()), 0);
            s.w.clock.advance_ms(DOC_CACHE_MS);
        }
        // Nor does the copy held stand in for one that can't be read.
        s.w.homeserver.set_down(true);
        app.peer_identity(&bob, false).await.unwrap_err();
        let begun = app.begin_identity_lookup(&bob, false).await.unwrap();
        let answer = begun.ask.expect("a read").ask().await;
        app.continue_identity_lookup(answer).await.unwrap_err();
        assert!(s.peer.received().is_empty());
        assert!(app.has_equivocated(&bob).await.unwrap());
    }
}

/// Bob's servers show two bodies of one version, and one that lags behind still shows them once
/// alice's app holds a later version. Whether it saw the other body before or only then, that
/// is an older copy: nothing is told, and messages go. Two bodies at the version held count.
#[tokio::test]
async fn test_equivocation_counts_only_at_the_version_held() {
    for seen_before in [true, false] {
        let s = Setup::new(false);
        let bob = s.w.bob.public();
        let mut app = if seen_before {
            contradicted(&s).await.0
        } else {
            let mut app = s.join("wallet").await;
            app.know(&bob).await;
            publish(&s, other_body);
            app
        };
        let lagging = s.w.homeserver.identity_doc(&bob).unwrap();
        publish(&s, |body| body.version += 1);
        s.w.clock.advance_ms(DOC_CACHE_MS);
        let newest = app.peer_identity(&bob, false).await.unwrap();
        app.take_events();

        s.w.homeserver.publish(&lagging).unwrap();
        app.know(&bob).await;
        assert_eq!(told(&s, &app.take_events()), 0, "{seen_before}");
        let held = app.peer_identity(&bob, false).await.unwrap();
        assert_eq!(held.version(), newest.version(), "{seen_before}");
        // What waited first, from the page the app kept of the feed.
        app.receive_and_look_up(None).await.unwrap();
        let next = s.note(app.app_id());
        let report = app.receive_and_look_up(None).await.unwrap();
        assert_eq!(received(&report.events), [next], "{seen_before}");

        publish(&s, other_body);
        app.know(&bob).await;
        assert_eq!(told(&s, &app.take_events()), 1, "{seen_before}");
        app.peer_identity(&bob, false).await.unwrap_err();
    }
}

/// Bob's two bodies at one version are of different generations, as after a provider loss.
/// Whichever alice's app saw first, a later version of the earlier generation would lead back to
/// the Dispatch he left, and ends nothing. One of the later generation does.
#[tokio::test]
async fn test_equivocation_ends_at_no_lower_generation_than_either_body() {
    for [first, second] in [[1, 2], [2, 1]] {
        let s = Setup::new(false);
        let bob = s.w.bob.public();
        let mut app = s.join("wallet").await;
        for (version, generation, equivocates) in [
            (2, first, false),
            (2, second, true),
            (3, 1, true),
            (3, 2, false),
        ] {
            publish(&s, |body| {
                body.version = version;
                body.generation = generation;
            });
            s.w.clock.advance_ms(DOC_CACHE_MS);
            let held = app.peer_identity(&bob, false).await;
            let case = format!("{first} {version} {generation}");
            assert_eq!(held.is_err(), equivocates, "{case}");
            assert_eq!(app.has_equivocated(&bob).await.unwrap(), equivocates);
        }
        assert_eq!(told(&s, &app.take_events()), 1);
        let held = app.peer_identity(&bob, false).await.unwrap();
        assert_eq!((held.version(), held.generation()), (3, 2));
    }
}

/// Right after a read of bob's document, a directory shows the body of a later generation at its
/// version. That is no reason to ask his Homeserver again: it is asked once the read is 10
/// minutes old, as for anybody, also if it lags behind and shows an earlier version by then.
#[tokio::test]
async fn test_equivocation_shown_by_a_directory_asks_no_sooner() {
    let s = Setup::new(false);
    let bob = s.w.bob.public();
    let mut app = s.join("wallet").await;
    let signed = |version, generation| {
        let mut body = s.peer.lock().body.clone();
        (body.version, body.generation) = (version, generation);
        IdentityDoc::sign(&s.w.bob, body).unwrap()
    };
    s.w.homeserver.publish(&signed(4, 2)).unwrap();
    app.know(&bob).await;
    let shown = app.observe_peer_copy(&bob, signed(4, 3), CopySource::Directory);
    assert!(shown.await.unwrap().is_none());
    s.w.homeserver.publish(&signed(3, 2)).unwrap();
    let reads = s.reads_of(&bob);
    for _ in 0..3 {
        s.w.clock.advance_ms(1_000);
        s.note(app.app_id());
        let report = app.receive_and_look_up(None).await.unwrap();
        assert!(received(&report.events).is_empty());
        app.peer_identity(&bob, false).await.unwrap_err();
        assert_eq!(s.reads_of(&bob), reads);
    }
    s.w.clock.advance_ms(DOC_CACHE_MS);
    app.peer_identity(&bob, false).await.unwrap_err();
    assert_eq!(s.reads_of(&bob), reads + 1);
}
