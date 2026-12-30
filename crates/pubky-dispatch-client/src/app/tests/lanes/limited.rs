//! The messages to a recipient whose Dispatch answered `429 rate_limited` with a time to wait
//! (Dispatch spec 11, wire 7.6).

use pubky_dispatch_core::records::DAY_MS;

use super::*;
use crate::app::Woken;
use crate::testing::rate_limited;

/// A joined app and a contact it has written to, whose Dispatch takes `limit` messages with
/// `notify` a minute, from a new minute on.
async fn limited_contact(limit: u64) -> (Setup, App, Arc<FaultStore>, Contact) {
    let s = Setup::new(false);
    let store = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()),
        StoreFault::None,
    ));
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

/// Whether the app gave `msg_id` up and told its protocol.
async fn is_given_up(app: &mut App, msg_id: &str) -> bool {
    let told = app.take_events().into_iter().any(|event| match event {
        AppEvent::DeliveryUnknown { msg_id: id, .. } => id == msg_id,
        _ => false,
    });
    told && app.outbox_delivery(msg_id).await.unwrap().is_none()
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

/// What waited goes without a flush or a new message, on a feed where nothing happens. A message
/// to somebody else that is only queued doesn't go with it.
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
    let queued = app.queue(note_to_bob(&s, "not yet")).await.unwrap();
    wait_and_read(&s, &mut app, 180_000).await;
    assert_eq!(contact.dispatch.received(), ids);
    assert!(refused(&contact) <= 3, "{}", refused(&contact));
    assert_eq!(tries(&app, &[queued]).await, [0]);
}

/// The wait ends with the first flush or read after it, and not while messages are being sent: so
/// a new message doesn't go before those that waited. One without `notify` waits with the others.
#[tokio::test]
async fn test_limited_wait_that_passes_during_a_flush_keeps_the_order() {
    let (s, mut app, _, contact) = limited_contact(1).await;
    let mut ids = contact.dispatch.received();
    ids.extend(send_apart(&s, &mut app, contact.pubky, 2).await);
    drive(&mut app).await;
    assert_eq!(contact.dispatch.received(), ids[..2]);
    s.w.clock.advance_ms(59_999);
    app.flush_outbox_apart().await.unwrap();
    s.w.clock.advance_ms(1_000);
    let mut quiet = note_to(contact.pubky, "quiet");
    quiet.notify = false;
    ids.push(app.queue(quiet).await.unwrap());
    app.flush_message_apart(&ids[3]).await.unwrap();
    drive(&mut app).await;
    assert_eq!(contact.dispatch.received(), ids[..2]);
    app.receive(None).await.unwrap();
    drive(&mut app).await;
    assert_eq!(contact.dispatch.received(), ids);
}

/// The refusal of a message taken back while it was out holds for the others all the same.
#[tokio::test]
async fn test_limited_wait_outlasts_its_message() {
    let (s, mut app, _, contact) = limited_contact(0).await;
    let ids = send_apart(&s, &mut app, contact.pubky, 3).await;
    let (work, ask) = lane_after(&mut app, &contact.pubky, 0).await;
    app.withdraw_message("sample", &ids[0]).await.unwrap();
    finish(&mut app, &work, ask).await;
    assert_eq!(refused(&contact), 1);
    assert!(app.work_due().is_empty());
}

/// The wait counts whichever request of a message the contact's Dispatch refused. The first flush
/// after it sends what waited.
#[tokio::test]
async fn test_limited_wait_counts_for_each_request() {
    for route in ["peers", "directory"] {
        let s = Setup::new(false);
        let mut app = s.join("wallet").await;
        let contact = Contact::new(&s, "carol");
        let refusal = (route.to_owned(), rate_limited(60));
        contact.dispatch.lock().faults.push_back(refusal);
        let ids = send_apart(&s, &mut app, contact.pubky, 2).await;
        drive(&mut app).await;
        app.flush_outbox_apart().await.unwrap();
        drive(&mut app).await;
        assert!(contact.dispatch.received().is_empty(), "{route}");
        s.w.clock.advance_ms(60_000);
        app.flush_outbox_apart().await.unwrap();
        drive(&mut app).await;
        assert_eq!(contact.dispatch.received(), ids, "{route}");
    }
}

/// The own `identity.json` owed to the contact waits as the messages do: one that comes while the
/// user sends a message meanwhile, and one that met the limit itself, with nothing else to send.
/// Then it goes without a flush.
#[tokio::test]
async fn test_limited_own_identity_waits_too() {
    for (route, asked) in [("inbox", 1), ("peers", 2)] {
        let (s, mut app, _, contact) = limited_contact(20).await;
        let refusal = (route.to_owned(), rate_limited(60));
        contact.dispatch.lock().faults.push_back(refusal);
        if route == "inbox" {
            send_apart(&s, &mut app, contact.pubky, 1).await;
            drive(&mut app).await;
            let ids = queue_to(&s, &mut app, &[contact.pubky]).await;
            app.flush_message_at_once(&ids[0]).await.unwrap();
            let (work, ask) = lane_after(&mut app, &contact.pubky, 0).await;
            s.remove_an_app(&mut app).await;
            finish(&mut app, &work, ask).await;
            assert_eq!(contact.dispatch.received()[1..], ids);
        } else {
            s.remove_an_app(&mut app).await;
            app.flush_outbox_apart().await.unwrap();
            drive(&mut app).await;
        }
        assert_eq!(contact.asked("PUT peers"), asked, "{route}");
        app.flush_outbox_apart().await.unwrap();
        assert!(app.work_due().is_empty(), "{route}");
        s.w.clock.advance_ms(60_000);
        app.receive(None).await.unwrap();
        drive(&mut app).await;
        assert_eq!(contact.asked("PUT peers"), asked + 1, "{route}");
        let copy = contact.dispatch.peer_copy(&s.w.alice.public()).unwrap();
        assert_eq!(copy.version(), app.own_identity().version(), "{route}");
    }
}

/// Zero seconds are no wait: a message a call sends right after goes.
#[tokio::test]
async fn test_limited_for_no_time_waits_for_nothing() {
    let (s, mut app, _, contact) = limited_contact(20).await;
    let refusal = ("inbox".to_owned(), rate_limited(0));
    contact.dispatch.lock().faults.push_back(refusal);
    let ids = send_apart(&s, &mut app, contact.pubky, 1).await;
    drive(&mut app).await;
    assert_eq!(refused(&contact), 1);
    app.flush_message_apart(&ids[0]).await.unwrap();
    drive(&mut app).await;
    assert_eq!(contact.dispatch.received()[1..], ids);
}

/// Neither the flush that finds the limit reached nor the next one looks at each message that
/// waits.
#[tokio::test]
async fn test_limited_messages_are_not_read_one_by_one() {
    let mut reads = Vec::new();
    for waiting in [2, 100] {
        let (s, mut app, store, contact) = limited_contact(0).await;
        queue_to(&s, &mut app, &vec![contact.pubky; waiting]).await;
        for _ in 0..2 {
            let before = store.gets();
            app.flush_outbox_apart().await.unwrap();
            drive(&mut app).await;
            assert!(app.messages_to_send().is_empty());
            reads.push(store.gets() - before);
        }
        assert_eq!(refused(&contact), 1);
    }
    assert_eq!(reads[..2], reads[2..]);
}

/// The time of a message runs on while its contact waits: a held one that is past it is given up
/// at the next flush, and its protocol is told.
#[tokio::test]
async fn test_limited_message_past_its_deadline_is_given_up() {
    let (s, mut app, _, contact) = limited_contact(20).await;
    let old = app.sign_message(note_to(contact.pubky, "old")).unwrap();
    s.w.clock.advance_ms(30 * DAY_MS - 1_800_000);
    let old = app
        .queue_stored(old.plaintext(), ReplyGrantOnRelease::IfOwed, true)
        .await
        .unwrap();
    app.hold_message("sample", &old).await.unwrap();
    let refusal = ("inbox".to_owned(), rate_limited(3_600));
    contact.dispatch.lock().faults.push_back(refusal);
    send_apart(&s, &mut app, contact.pubky, 1).await;
    drive(&mut app).await;
    assert_eq!(refused(&contact), 1);
    s.w.clock.advance_ms(3_000_000);
    app.take_events();
    app.flush_outbox_apart().await.unwrap();
    drive(&mut app).await;
    assert!(is_given_up(&mut app, &old).await);
    assert_eq!(refused(&contact), 1);
}

/// It is given up also when another message of the same flush finds the limit reached.
#[tokio::test]
async fn test_limited_flush_gives_up_an_expired_message_first() {
    let (s, mut app, _, contact) = limited_contact(0).await;
    let old = app.sign_message(note_to(contact.pubky, "old")).unwrap();
    s.w.clock.advance_ms(30 * DAY_MS - 1_800_000);
    queue_to(&s, &mut app, &[contact.pubky]).await;
    s.w.clock.advance_ms(1);
    let old = app
        .queue_stored(old.plaintext(), ReplyGrantOnRelease::IfOwed, true)
        .await
        .unwrap();
    s.w.clock.advance_ms(1_800_000);
    app.flush_outbox_apart().await.unwrap();
    drive(&mut app).await;
    assert!(is_given_up(&mut app, &old).await);
    assert_eq!(refused(&contact), 1);
}

/// A flush that fails before it noted what is due ends no wait: the next read still sends what
/// waited.
#[tokio::test]
async fn test_limited_messages_go_after_a_flush_that_failed() {
    let (s, mut app, store, contact) = limited_contact(1).await;
    let ids = send_apart(&s, &mut app, contact.pubky, 2).await;
    let other = Contact::new(&s, "dave");
    let refusal = ("inbox".to_owned(), rate_limited(3_600));
    other.dispatch.lock().faults.push_back(refusal);
    send_apart(&s, &mut app, other.pubky, 1).await;
    drive(&mut app).await;
    assert_eq!((refused(&contact), refused(&other)), (1, 1));
    s.w.clock.advance_ms(60_000);
    // The copy of the other contact's document can't be read for a moment.
    let ns = crate::store::client_namespace(&app.app_id());
    let key = crate::app::state::key::ident_doc(&other.pubky);
    let held = store.get(&ns, key.as_bytes()).unwrap().unwrap();
    let put = |value: &[u8]| {
        let mut batch = crate::store::WriteBatch::new();
        let key = key.as_bytes().to_vec();
        batch.put(&ns, key, value.to_vec()).unwrap();
        store.commit(batch).unwrap();
    };
    put(b"unreadable");
    let failed = app.flush_outbox_apart().await.unwrap_err();
    assert!(matches!(failed, AppError::Store(_)), "{failed:?}");
    put(&held);
    app.receive(None).await.unwrap();
    drive(&mut app).await;
    assert_eq!(contact.dispatch.received()[1..], ids);
}

/// What the user sends is tried once meanwhile, and nothing else with it. The others go on
/// waiting, and then go by themselves, without a flush.
#[tokio::test]
async fn test_limited_message_of_the_user_is_tried_once() {
    let (s, mut app, _, contact) = limited_contact(1).await;
    let ids = send_apart(&s, &mut app, contact.pubky, 4).await;
    drive(&mut app).await;
    assert_eq!(refused(&contact), 1);
    app.flush_message_apart(&ids[3]).await.unwrap();
    app.flush_message_at_once(&ids[2]).await.unwrap();
    drive(&mut app).await;
    assert_eq!(refused(&contact), 2);
    assert_eq!(tries(&app, &ids[1..]).await, [1, 1, 0]);
    wait_and_read(&s, &mut app, 240_000).await;
    assert_eq!(contact.dispatch.received()[1..], ids);
}

/// A message that its protocol held back in a step and that is put first again goes as it was
/// sent: one of the user's is tried meanwhile, another waits.
#[tokio::test]
async fn test_limited_message_put_first_again_goes_as_it_was_sent() {
    for at_once in [false, true] {
        let (s, mut app, _, contact) = limited_contact(1).await;
        send_apart(&s, &mut app, contact.pubky, 2).await;
        drive(&mut app).await;
        assert_eq!(refused(&contact), 1);
        let id = queue_to(&s, &mut app, &[contact.pubky]).await.remove(0);
        if at_once {
            app.flush_message_at_once(&id).await.unwrap();
        } else {
            app.flush_message_apart(&id).await.unwrap();
        }
        let work = app.work_due().remove(0);
        s.protocol.holds_back.store(true, Ordering::SeqCst);
        assert!(app.peer_step(&work, None).await.unwrap().is_none());
        s.protocol.holds_back.store(false, Ordering::SeqCst);
        app.flush_message_first(&id).await.unwrap();
        drive(&mut app).await;
        assert_eq!(refused(&contact), 1 + usize::from(at_once));
        assert_eq!(tries(&app, &[id]).await, [u64::from(at_once)]);
    }
}

/// The wait is for the Dispatch that asked for it: a contact that moved gets its messages at the
/// new one at once, until that one asks for a wait too.
#[tokio::test]
async fn test_limited_messages_go_to_another_dispatch() {
    let (s, mut app, _, contact) = limited_contact(1).await;
    let ids = send_apart(&s, &mut app, contact.pubky, 5).await;
    drive(&mut app).await;
    let new = Contact::at(&s, "carol", "https://new.example");
    new.dispatch.lock().notify_per_min = Some(2);
    s.w.clock.advance_ms(1_000);
    app.know(&new.pubky).await;
    for _ in 0..3 {
        app.flush_outbox_apart().await.unwrap();
        drive(&mut app).await;
    }
    assert_eq!(new.dispatch.received(), ids[1..3]);
    assert_eq!((refused(&contact), refused(&new)), (1, 1));
}

/// The read that ends a wait begins as a flush does: what the own Dispatch left unanswered
/// meanwhile, here for somebody else, is asked again. Else a message that owes its reply grant
/// would stay.
#[tokio::test]
async fn test_limited_messages_ask_the_own_dispatch_again() {
    let s = Setup::new(false);
    let mut app = s.join("wallet").await;
    let contact = Contact::new(&s, "carol");
    let refusal = ("directory".to_owned(), rate_limited(60));
    contact.dispatch.lock().faults.push_back(refusal);
    let mut first = note_to(contact.pubky, "it adds no reply grant");
    first.kind = "sample.resend".into();
    let first = app.queue(first).await.unwrap();
    app.flush_message_apart(&first).await.unwrap();
    drive(&mut app).await;
    let ids = send_apart(&s, &mut app, contact.pubky, 1).await;
    drive(&mut app).await;
    assert_eq!(grants_to(&s, &contact.pubky), 0);
    let (path, after) = ("/ops".to_owned(), 0);
    s.w.dispatch.fail_next(Fault::Unreachable { path, after });
    let (_, sent) = app.send(note_to_bob(&s, "hello")).await.unwrap();
    assert!(matches!(sent, Delivery::Queued { .. }), "{sent:?}");
    s.w.clock.advance_ms(60_000);
    app.receive(None).await.unwrap();
    drive(&mut app).await;
    assert_eq!(contact.dispatch.received(), ids);
}
