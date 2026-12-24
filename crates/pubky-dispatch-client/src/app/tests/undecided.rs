//! Whether a message of one sender waits undecided ([`App::has_undecided_from`]): an entry
//! the cursor stays before that isn't processed, or one stored locally because its sender
//! couldn't be checked (Dispatch spec 8.2).

use super::moves::has;
use super::sender_document::{note_under, publish_renewal};
use super::unverified::peer;
use super::*;
use crate::app::state::{HeldEntry, key};
use crate::app::{AppEvent, ParkReason};

/// Bob's note to a new app, read while no Homeserver can be reached.
async fn app_with_bobs_note_held(w: &World) -> (App, u64) {
    let mut app = w.join_knowing_nobody("wallet").await;
    w.homeserver.set_down(true);
    let (seq, _) = w.note(app.app_id(), "waits");
    let report = app.receive_known(None).await.unwrap();
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::Held { seq: s } if *s == seq)
    ));
    (app, seq)
}

/// The same note once the bounded wait passed: stored locally, the cursor past it.
async fn app_with_bobs_note_stored(w: &World) -> (App, u64) {
    let (mut app, seq) = app_with_bobs_note_held(w).await;
    w.clock.advance_ms(World::config().park_after_ms + 1);
    app.receive_known(None).await.unwrap();
    assert_eq!(app.stored_at(seq).unwrap().reason, ParkReason::Unverifiable);
    assert!(app.state.held.is_empty());
    (app, seq)
}

#[tokio::test]
async fn test_undecided_held_entry_counts_for_its_sender_until_processed() {
    let w = World::new();
    let bob = w.bob.public();
    let (mut app, seq) = app_with_bobs_note_held(&w).await;
    assert!(app.has_undecided_from(&bob).await.unwrap());
    let other = peer(&w, "other").identity.public();
    assert!(!app.has_undecided_from(&other).await.unwrap());
    assert!(!app.has_undecided_from(&w.alice.public()).await.unwrap());

    // The answer is the store's, not only this run's, and reading it asks nothing.
    let me = app.app_id();
    drop(app);
    let mut app = w.load(me).await;
    let reads = w.homeserver.identity_reads(&bob);
    assert!(app.has_undecided_from(&bob).await.unwrap());
    assert_eq!(w.homeserver.identity_reads(&bob), reads);

    w.homeserver.set_down(false);
    let report = app.receive_known(None).await.unwrap();
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::MessageReceived { seq: s, .. } if *s == seq)
    ));
    assert!(!app.has_undecided_from(&bob).await.unwrap());
}

/// An entry processed past another sender's held one keeps its observation, and counts for
/// nobody.
#[tokio::test]
async fn test_undecided_entry_processed_ahead_of_the_cursor_doesnt_count() {
    let w = World::new();
    let mut app = w.join("wallet").await;
    // Her `identity.json` is nowhere to be read.
    let carol = peer(&w, "carol");
    let (held, _) = w
        .dispatch
        .send(
            &carol.identity,
            &carol.keys,
            &carol.cert,
            "sample.note",
            json!({ "text": "waits" }),
            &[app.app_id()],
        )
        .unwrap();
    let (ahead, _) = w.note(app.app_id(), "goes on");
    app.receive(None).await.unwrap();
    assert!(app.cursor().seq < held);
    assert!(app.state.held.contains_key(&ahead));
    assert!(app.state.seen.contains(&ahead));
    let carol = carol.identity.public();
    let bob = w.bob.public();
    assert!(app.has_undecided_from(&carol).await.unwrap());
    assert!(!app.has_undecided_from(&bob).await.unwrap());
    let me = app.app_id();
    drop(app);
    let mut app = w.load(me).await;
    assert!(app.has_undecided_from(&carol).await.unwrap());
    assert!(!app.has_undecided_from(&bob).await.unwrap());
}

/// An entry kept without its sender reads as before, and counts for no identity.
#[tokio::test]
async fn test_undecided_entry_without_its_sender_counts_for_nobody() {
    let w = World::new();
    let bob = w.bob.public();
    let (mut app, seq) = app_with_bobs_note_held(&w).await;
    let kept = HeldEntry {
        sender: None,
        reason: None,
        ..app.state.held[&seq]
    };
    let json = serde_json::to_value(kept).unwrap();
    assert!(json.get("sender").is_none(), "{json}");
    assert!(json.get("reason").is_none(), "{json}");
    assert_eq!(serde_json::from_value::<HeldEntry>(json).unwrap(), kept);
    let mut tx = app.tx().unwrap();
    tx.put(&key::held(seq), &kept).unwrap();
    app.commit(tx).await.unwrap();
    let me = app.app_id();
    drop(app);

    let mut app = w.load(me).await;
    assert_eq!(app.state.held[&seq], kept);
    assert!(!app.has_undecided_from(&bob).await.unwrap());
    w.homeserver.set_down(false);
    app.receive_known(None).await.unwrap();
    assert!(app.cursor().seq >= seq);
}

/// A stored entry whose sender couldn't be checked counts until the read that finds the
/// sender again, which applies it.
#[tokio::test]
async fn test_undecided_stored_entry_counts_until_its_sender_is_checked() {
    let w = World::new();
    let bob = w.bob.public();
    let (mut app, seq) = app_with_bobs_note_stored(&w).await;
    assert!(app.has_undecided_from(&bob).await.unwrap());
    let other = peer(&w, "other").identity.public();
    assert!(!app.has_undecided_from(&other).await.unwrap());
    let me = app.app_id();
    drop(app);
    let mut app = w.load(me).await;
    app.receive_known(None).await.unwrap();
    assert!(app.has_undecided_from(&bob).await.unwrap());

    w.homeserver.set_down(false);
    let report = app.receive_known(None).await.unwrap();
    assert!(has(
        &report.events,
        |e| matches!(e, AppEvent::MessageReceived { seq: s, .. } if *s == seq)
    ));
    assert!(app.stored_at(seq).is_none());
    assert!(!app.has_undecided_from(&bob).await.unwrap());
}

/// The same, where the sender's document no longer lists the app that signed: the read that
/// finds it drops the entry.
#[tokio::test]
async fn test_undecided_stored_entry_counts_until_it_is_dropped() {
    let w = World::new();
    let bob = w.bob.public();
    let mut app = w.join_knowing_nobody("wallet").await;
    let unlisted = cert_for(&w.bob, &w.bob_keys, w.clock.now_ms(), &["sample-a"]);
    w.homeserver.set_down(true);
    let seq = note_under(&w, &w.bob_cert, app.app_id(), "waits");
    app.receive_known(None).await.unwrap();
    w.clock.advance_ms(World::config().park_after_ms + 1);
    app.receive_known(None).await.unwrap();
    assert!(app.has_undecided_from(&bob).await.unwrap());

    publish_renewal(&w, &unlisted);
    w.homeserver.set_down(false);
    app.receive_known(None).await.unwrap();
    assert!(app.stored_at(seq).is_none());
    assert!(w.protocol.received.lock().unwrap().is_empty());
    assert!(!app.has_undecided_from(&bob).await.unwrap());
}

/// An entry stored for another reason had its sender checked: it doesn't count.
#[tokio::test]
async fn test_undecided_entry_stored_for_another_reason_doesnt_count() {
    let w = World::new();
    let bob = w.bob.public();
    let (mut app, seq) = app_with_bobs_note_stored(&w).await;
    let id = app.stored_id_at(seq).unwrap();
    for reason in [
        ParkReason::Quota,
        ParkReason::Refused,
        ParkReason::AwaitingAdmission,
        ParkReason::AwaitingKey { data_epoch: 2 },
        ParkReason::ProtocolDeferred,
    ] {
        app.state.parked.get_mut(&id).unwrap().reason = reason;
        assert!(!app.has_undecided_from(&bob).await.unwrap(), "{reason:?}");
    }
}
