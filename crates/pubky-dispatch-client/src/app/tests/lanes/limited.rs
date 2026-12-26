//! What waits after a counterparty's Dispatch refused a message for a rate and named a time to
//! wait (Dispatch wire 7.6, 9.4).

use super::*;
use crate::app::Woken;
use crate::testing::rate_limited;

/// A joined app and a contact it has written to, whose Dispatch takes `limit` messages with
/// `notify` a minute, from a new minute on.
async fn limited_contact(limit: u64) -> (Setup, App, Arc<MemoryStore>, Contact) {
    let s = Setup::new(false);
    let store = Arc::new(MemoryStore::new());
    let mut app = s.join_on("wallet", Arc::clone(&store) as _).await;
    let contact = Contact::new(&s, "carol");
    app.send(note_to(contact.pubky, "first")).await.unwrap();
    contact.dispatch.lock().notify_per_min = Some(limit);
    s.w.clock.advance_ms(60_000 - s.w.clock.now_ms() % 60_000);
    (s, app, store, contact)
}

/// Queue `count` messages to `to`, each to be sent by the app itself.
async fn send_apart(s: &Setup, app: &mut App, to: [u8; 32], count: usize) -> Vec<String> {
    let ids = queue_to(s, app, &vec![to; count]).await;
    for id in &ids {
        app.flush_message_apart(id).await.unwrap();
    }
    ids
}

/// How many appends `contact`'s Dispatch refused.
fn refused(contact: &Contact) -> usize {
    contact.asked("POST inbox") - contact.dispatch.received().len()
}

/// The loop of a host whose feed is quiet, for `ms`: it waits, reads when it is told to, and
/// sends what is due. It never flushes.
async fn wait_and_read(s: &Setup, app: &mut App, ms: u64) {
    let until = s.w.clock.now_ms() + ms;
    while s.w.clock.now_ms() < until {
        let wait = app.feed_wait(25);
        s.w.clock.advance_ms(25_000);
        if wait.wait().await != Woken::Quiet {
            app.receive(None).await.unwrap();
        }
        drive(app).await;
    }
}

/// 100 messages to a contact whose Dispatch takes 20 a minute, with a flush every 5 seconds and
/// the app loaded again in the middle: each arrives once, in order, and only the one that finds
/// the limit reached is refused each minute. A message to somebody else goes at once meanwhile.
#[tokio::test]
async fn test_limited_messages_arrive_once_and_in_order() {
    let (s, mut app, store, contact) = limited_contact(20).await;
    let mut ids = contact.dispatch.received();
    ids.extend(send_apart(&s, &mut app, contact.pubky, 100).await);
    let mut before = refused(&contact);
    for minute in 0..5 {
        for _ in 0..12 {
            app.flush_outbox_apart().await.unwrap();
            drive(&mut app).await;
            s.w.clock.advance_ms(5_000);
        }
        if minute == 1 {
            let (_, sent) = app.send(note_to_bob(&s, "hello")).await.unwrap();
            assert!(matches!(sent, Delivery::Accepted { .. }), "{sent:?}");
            drop(app);
            (app, _) = s.load_latent(Arc::clone(&store) as _).await;
        }
        let now = refused(&contact);
        assert!(now - before <= 1, "minute {minute}: {}", now - before);
        before = now;
        s.w.clock
            .advance_ms((60_000 - s.w.clock.now_ms() % 60_000) % 60_000);
    }
    assert_eq!(contact.dispatch.received(), ids);
}

/// What waited goes without a flush or a new message, on a feed where nothing happens.
#[tokio::test]
async fn test_limited_messages_go_by_themselves() {
    let (s, mut app, _, contact) = limited_contact(2).await;
    let mut ids = contact.dispatch.received();
    ids.extend(send_apart(&s, &mut app, contact.pubky, 5).await);
    drive(&mut app).await;
    assert_eq!(contact.dispatch.received().len(), 3);
    // Nobody who waits for the messages being sent waits for them.
    assert!(app.messages_to_send().is_empty());
    app.receive(None).await.unwrap();
    drive(&mut app).await;
    assert_eq!(refused(&contact), 1);
    wait_and_read(&s, &mut app, 180_000).await;
    assert_eq!(contact.dispatch.received(), ids);
    assert!(refused(&contact) <= 3, "{}", refused(&contact));
}

/// A message without `notify` counts against a higher limit, so it goes meanwhile. Once one of
/// those is refused too, all wait, until the next refusal is one with `notify` again.
#[tokio::test]
async fn test_limited_messages_without_notify_go_until_one_is_refused() {
    let (s, mut app, _, contact) = limited_contact(1).await;
    let mut taken = contact.dispatch.received();
    let ids = send_apart(&s, &mut app, contact.pubky, 3).await;
    drive(&mut app).await;
    let quiet = |text| {
        s.w.clock.advance_ms(1);
        let mut note = note_to(contact.pubky, text);
        note.notify = false;
        note
    };
    let goes = app.queue(quiet("goes")).await.unwrap();
    app.flush_outbox_apart().await.unwrap();
    drive(&mut app).await;
    taken.extend([ids[0].clone(), goes]);
    assert_eq!(contact.dispatch.received(), taken);
    assert_eq!(refused(&contact), 1);

    let refusal = ("inbox".to_owned(), rate_limited(30));
    contact.dispatch.lock().faults.push_back(refusal);
    let is_refused = app.queue(quiet("is refused")).await.unwrap();
    let waits = app.queue(quiet("waits")).await.unwrap();
    // One with `notify` that the user sends says nothing about the others.
    let of_the_user = app.queue(note_to(contact.pubky, "now")).await.unwrap();
    for sends in [false, true, false] {
        if sends {
            app.flush_message(&of_the_user).await.unwrap();
        }
        app.flush_outbox_apart().await.unwrap();
        drive(&mut app).await;
    }
    assert_eq!(contact.dispatch.received(), taken);
    assert_eq!(refused(&contact), 3);

    s.w.clock.advance_ms(60_000);
    app.flush_outbox_apart().await.unwrap();
    drive(&mut app).await;
    taken.extend([ids[1].clone(), is_refused, waits]);
    assert_eq!(contact.dispatch.received(), taken);
    assert_eq!(refused(&contact), 4);
}

/// What the user sends is tried once meanwhile. The others go on waiting, and then go by
/// themselves, without a flush.
#[tokio::test]
async fn test_limited_message_of_the_user_is_tried_once() {
    let (s, mut app, _, contact) = limited_contact(1).await;
    let ids = send_apart(&s, &mut app, contact.pubky, 3).await;
    drive(&mut app).await;
    assert_eq!(refused(&contact), 1);
    app.flush_message_at_once(&ids[2]).await.unwrap();
    drive(&mut app).await;
    assert_eq!(refused(&contact), 2);
    assert_eq!(tries(&app, &ids[1..]).await, [1, 1]);
    wait_and_read(&s, &mut app, 180_000).await;
    assert_eq!(contact.dispatch.received()[1..], ids);
}

/// The wait is for the Dispatch that asked for it: a contact that moved gets its messages at the
/// new one at once.
#[tokio::test]
async fn test_limited_messages_go_to_another_dispatch() {
    let (s, mut app, _, contact) = limited_contact(1).await;
    let ids = send_apart(&s, &mut app, contact.pubky, 3).await;
    drive(&mut app).await;
    let new = Contact::at(&s, "carol", "https://new.example");
    s.w.clock.advance_ms(1_000);
    app.know(&new.pubky).await;
    app.flush_outbox_apart().await.unwrap();
    drive(&mut app).await;
    assert_eq!(new.dispatch.received(), ids[1..]);
}

/// The app's own Dispatch limits what goes to the user's other apps the same way. That it gave no
/// answer once meanwhile doesn't stop them after the wait.
#[tokio::test]
async fn test_limited_messages_to_the_own_apps_wait() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let _phone = s.join("phone").await;
    s.w.dispatch.fail_next(Fault::Error {
        path: "inbox".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    let ids = send_apart(&s, &mut app, s.w.alice.public(), 2).await;
    drive(&mut app).await;
    app.flush_outbox_apart().await.unwrap();
    drive(&mut app).await;
    assert_eq!(tries(&app, &ids).await, [1, 0]);

    // The reply grant of a first message.
    let (path, after) = ("/ops".to_owned(), 0);
    s.w.dispatch.fail_next(Fault::Unreachable { path, after });
    let (_, sent) = app.send(note_to_bob(&s, "hello")).await.unwrap();
    assert!(matches!(sent, Delivery::Queued { .. }), "{sent:?}");
    s.w.clock
        .advance_ms(crate::testing::SCRIPTED_RETRY_AFTER_S * 1000);
    app.receive(None).await.unwrap();
    drive(&mut app).await;
    for id in &ids {
        let went = app.delivery(id).await.unwrap();
        assert!(matches!(went, Some(Delivery::Accepted { .. })), "{went:?}");
    }
}
