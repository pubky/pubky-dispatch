//! Whose turn it is ([`crate::app::turns`]): however many contacts answered before and are silent
//! now, the others get their turn by the clock, long before a request to a silent server ends, and
//! nothing is sent twice or out of order for it.

use super::*;
use crate::app::tests::peers::Sender;
use crate::app::turns::{READ_LIMIT_MS, TURN_MS};

/// How far the clock goes on each time nothing more happens at its time.
const TICK_MS: u64 = 100;

/// The longest a request to a Dispatch takes here.
const LIMIT_MS: u64 = 40_000;

/// The longest that new work waits for the end of its turn when `others` came before it: in each
/// turn half of the places get to others.
fn new_work_ms(others: usize) -> u64 {
    let turns = (2 * (others + 1)).div_ceil(PEERS_ASKED_AT_ONCE);
    u64::try_from(turns).unwrap() * (TURN_MS + TICK_MS)
}

/// The same for later work, whose turns are at most twice as long as a request takes, or a little
/// less, and which has the other half of the places for itself.
fn later_work_ms(others: usize) -> u64 {
    let turns = (2 * (others + 1)).div_ceil(PEERS_ASKED_AT_ONCE);
    u64::try_from(turns).unwrap() * (32 * TURN_MS + TICK_MS)
}

/// An app that wrote to bob and to `silent` others, all of them longer ago than their documents
/// stay fresh.
async fn known_contacts(silent: usize) -> (Setup, App, Arc<Latent>, Vec<Contact>) {
    let s = Setup::new(false);
    s.router.set_clock(&s.w.clock);
    s.router.set_limit_ms(LIMIT_MS);
    let (mut app, latent) = latent_app(&s).await;
    let contacts: Vec<Contact> = (0..silent)
        .map(|n| Contact::new(&s, &format!("contact-{n}")))
        .collect();
    let mut to = to(&contacts);
    to.push(s.w.bob.public());
    queue_to(&s, &mut app, &to).await;
    app.flush_outbox().await.unwrap();
    assert!(app.messages_to_send().is_empty());
    for contact in &contacts {
        *contact.silent.counted.lock().unwrap() = Some(Arc::clone(&latent));
    }
    s.w.clock.advance_ms(DOC_CACHE_MS);
    app.receive(None).await.unwrap();
    assert!(app.knows(&s.w.bob.public()).await.unwrap());
    (s, app, latent, contacts)
}

fn to(contacts: &[Contact]) -> Vec<[u8; 32]> {
    contacts.iter().map(|contact| contact.pubky).collect()
}

/// Ask what is due while the clock goes on, until `done`. Returns how long that took.
async fn drive_until(s: &Setup, app: &mut App, done: impl Fn() -> bool) -> u64 {
    let took_ms = drive_or_end(s, app, &done).await;
    assert!(done(), "nothing is due any more");
    took_ms
}

/// The same, or until nothing is due any more.
async fn drive_or_end(s: &Setup, app: &mut App, done: impl Fn() -> bool) -> u64 {
    let began_ms = s.w.clock.now_ms();
    let took_ms = || s.w.clock.now_ms() - began_ms;
    let app = &tokio::sync::Mutex::new(app);
    let driving = pin!(drive_peers(|turn| async move {
        turn.run(&mut **app.lock().await).await
    }));
    let ticking = pin!(async {
        loop {
            for _ in 0..100 {
                if done() {
                    return;
                }
                tokio::task::yield_now().await;
            }
            assert!(took_ms() < 3_600_000, "it never comes");
            s.w.clock.advance_ms(TICK_MS);
        }
    });
    if let Either::Left((ended, _)) = select(driving, ticking).await {
        ended.unwrap();
    }
    took_ms()
}

/// All places are taken by contacts who answered before and now never answer, as many as there are
/// places, one more, or several times as many. A message to somebody who does answer comes last,
/// and so does the look-up of a contact who writes. Both get their turn while not one of the
/// others' requests ended by itself, and there are never more of these than places. One whose
/// Homeserver alone is silent has its message in its second turn, by the document held.
#[tokio::test]
async fn test_turns_silent_servers_hold_up_nobody_else() {
    for (count, part) in [
        (PEERS_ASKED_AT_ONCE, "inbox"),
        (PEERS_ASKED_AT_ONCE + 1, "inbox"),
        (3 * PEERS_ASKED_AT_ONCE, "inbox"),
        (PEERS_ASKED_AT_ONCE + 1, "identity.json"),
    ] {
        for looks_up in [false, true] {
            let case = format!("{count} leave {part} unanswered, looks up: {looks_up}");
            let (s, mut app, latent, silent) = known_contacts(count).await;
            for contact in &silent {
                contact.silence(&latent, part);
            }
            queue_to(&s, &mut app, &to(&silent)).await;
            app.flush_outbox_apart().await.unwrap();
            let bob = s.w.bob.public();
            let took_ms = if looks_up {
                let seq = s.note(app.app_id());
                assert_eq!(app.receive(None).await.unwrap().senders_awaited, 1);
                let reads = s.reads_of(&bob);
                let took_ms = drive_until(&s, &mut app, || s.reads_of(&bob) > reads).await;
                let report = app.receive_and_look_up(None).await.unwrap();
                assert_eq!(received(&report.events), [seq], "{case}");
                took_ms
            } else {
                let id = app.queue(note_to_bob(&s, "last")).await.unwrap();
                app.flush_message_apart(&id).await.unwrap();
                drive_until(&s, &mut app, || s.peer.received().contains(&id)).await
            };
            assert!(took_ms <= new_work_ms(count), "{case}: {took_ms} ms");
            assert!(
                count > PEERS_ASKED_AT_ONCE + 1 || took_ms < 10_000,
                "{case}: {took_ms} ms"
            );
            let (_, most) = *latent.under_way.lock().unwrap();
            assert!(most <= PEERS_ASKED_AT_ONCE, "{case}: {most} at once");
            for contact in &silent {
                let received = contact.dispatch.received();
                let more = usize::from(part == "identity.json");
                assert!(received.len() <= 1 + more, "{case}: {received:?}");
            }
        }
    }
}

/// More people than there are places write, and their servers never answer the look-up of their
/// document. A contact who writes last is looked up after their first turn, and a message goes at
/// that time too: nobody knows these people, so they are later work from the start.
#[tokio::test]
async fn test_turns_silent_strangers_hold_up_no_contact() {
    let (s, mut app, latent, _) = known_contacts(0).await;
    let me = app.app_id();
    let strangers: Vec<Sender> = (0..PEERS_ASKED_AT_ONCE + 8)
        .map(|n| Sender::new(&s.w, &format!("stranger {n}")))
        .collect();
    *latent.silent.lock().unwrap() = strangers.iter().map(Sender::pubky).collect();
    for stranger in &strangers {
        stranger.note(&s.w, me);
    }
    let carol = Contact::new(&s, "carol");
    let id = queue_to(&s, &mut app, &[carol.pubky]).await;
    s.note(me);
    while app.receive(None).await.unwrap().more {}
    assert!(app.senders_awaited() > PEERS_ASKED_AT_ONCE);
    app.flush_outbox_apart().await.unwrap();
    let reads = s.reads_of(&s.w.bob.public());
    let done = || s.reads_of(&s.w.bob.public()) > reads && carol.dispatch.received() == id;
    let took_ms = drive_until(&s, &mut app, done).await;
    assert!(took_ms <= TURN_MS + TICK_MS, "{took_ms} ms");
    let (_, most) = *latent.under_way.lock().unwrap();
    assert!(most <= PEERS_ASKED_AT_ONCE, "{most} at once");
}

/// A Homeserver that takes 9 seconds, while many others never answer: a first turn is too short
/// for it, and the next read has all the time it needs, once its turn comes at one of the places
/// for whole reads.
#[tokio::test]
async fn test_turns_slow_homeserver_gets_a_whole_read() {
    let (s, mut app, latent, _) = known_contacts(0).await;
    let count = PEERS_ASKED_AT_ONCE + 8;
    let strangers: Vec<Sender> = (0..count)
        .map(|n| Sender::new(&s.w, &format!("stranger {n}")))
        .collect();
    *latent.silent.lock().unwrap() = strangers.iter().map(Sender::pubky).collect();
    for stranger in &strangers {
        stranger.note(&s.w, app.app_id());
    }
    while app.receive(None).await.unwrap().more {}
    let carol = Contact::new(&s, "carol");
    latent.slow_ms.lock().unwrap().insert(carol.pubky, 9_000);

    let app = &tokio::sync::Mutex::new(&mut app);
    let drive = || drive_peers(|turn| async move { turn.run(&mut **app.lock().await).await });
    let writing = pin!(async {
        while latent.under_way.lock().unwrap().0 < PEERS_ASKED_AT_ONCE {
            tokio::task::yield_now().await;
        }
        let id = {
            let app = &mut **app.lock().await;
            let id = queue_to(&s, app, &[carol.pubky]).await;
            app.flush_message_apart(&id[0]).await.unwrap();
            id
        };
        let began_ms = s.w.clock.now_ms();
        let ticking = pin!(async {
            while carol.dispatch.received() != id {
                for _ in 0..100 {
                    tokio::task::yield_now().await;
                }
                s.w.clock.advance_ms(TICK_MS);
            }
            s.w.clock.now_ms() - began_ms
        });
        match select(pin!(drive()), ticking).await {
            Either::Left((_, ticking)) => ticking.await,
            Either::Right((took_ms, _)) => took_ms,
        }
    });
    let took_ms = match select(pin!(drive()), writing).await {
        Either::Left((_, writing)) => writing.await,
        Either::Right((took_ms, _)) => took_ms,
    };
    let whole_reads = (2 * (count + 1)).div_ceil(PEERS_ASKED_AT_ONCE) + 1;
    let whole_reads = u64::try_from(whole_reads).unwrap();
    let bound_ms = TURN_MS + TICK_MS + whole_reads * (READ_LIMIT_MS + TICK_MS);
    assert!(took_ms <= bound_ms, "{took_ms} ms");
    assert_eq!(s.reads_of(&carol.pubky), 2);
}

/// A whole read takes longer than a turn, while new work waits: the turn is over with it, so the
/// recipient's Dispatch isn't asked for something that is given up at once, but in the next one.
#[tokio::test]
async fn test_turns_whole_read_ends_a_turn_that_others_wait_for() {
    let (s, mut app, latent, silent) = known_contacts(4 * PEERS_ASKED_AT_ONCE).await;
    let carol = Contact::new(&s, "carol");
    latent.slow_ms.lock().unwrap().insert(carol.pubky, 9_000);
    carol.silent.slow_ms.store(TICK_MS, Ordering::SeqCst);
    let id = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.flush_message_apart(&id[0]).await.unwrap();
    for contact in &silent {
        contact.silence(&latent, "inbox");
    }
    queue_to(&s, &mut app, &to(&silent)).await;
    app.flush_outbox_apart().await.unwrap();
    drive_until(&s, &mut app, || carol.dispatch.received() == id).await;
    assert_eq!(s.reads_of(&carol.pubky), 1);
    let paths = carol.silent.paths.lock().unwrap();
    let once: BTreeSet<&String> = paths.iter().collect();
    assert_eq!(once.len(), paths.len(), "{paths:?}");
}

/// A Dispatch took the message, and its answer never came: the lane gives its place to others. The
/// message stays the next one of its contact, also before one sent by itself meanwhile, and the
/// contact has each once, in order.
#[tokio::test]
async fn test_turns_message_whose_try_gave_way_goes_first_and_once() {
    for takes in [false, true] {
        let (s, mut app, latent, silent) = known_contacts(PEERS_ASKED_AT_ONCE).await;
        for contact in &silent {
            contact.silence(&latent, "inbox");
        }
        let carol = &silent[0];
        carol.silent.takes.store(takes, Ordering::SeqCst);
        let mut ids = carol.dispatch.received();
        ids.extend(queue_to(&s, &mut app, &[carol.pubky; 3]).await);
        queue_to(&s, &mut app, &to(&silent[1..])).await;
        app.flush_outbox_apart().await.unwrap();
        let last = app.queue(note_to_bob(&s, "last")).await.unwrap();
        app.flush_message_apart(&last).await.unwrap();
        drive_until(&s, &mut app, || s.peer.received().contains(&last)).await;
        assert_eq!(carol.dispatch.received().len(), 1 + usize::from(takes));

        app.flush_message_apart(&ids[2]).await.unwrap();
        for contact in &silent {
            contact.answer(&latent);
        }
        drive(&mut app).await;
        assert_eq!(carol.dispatch.received(), ids);
        for contact in &silent[1..] {
            assert_eq!(contact.dispatch.received().len(), 2);
        }
        assert!(app.messages_to_send().is_empty());
    }
}

/// A message that uses up an invite code is never given up for others while its request is out:
/// they wait for another's place. A second try might find the code used.
#[tokio::test]
async fn test_turns_invite_code_is_asked_for_once() {
    let (s, mut app, latent, silent) = known_contacts(PEERS_ASKED_AT_ONCE).await;
    let dave = Contact::new(&s, "dave");
    dave.dispatch.admit_only(Some(&[]));
    dave.dispatch.add_invite_code(INVITE_CODE, 1);
    dave.silence(&latent, "inbox");
    dave.silent.takes.store(true, Ordering::SeqCst);
    for contact in &silent {
        contact.silence(&latent, "inbox");
    }
    let mut note = note_to(dave.pubky, "hello");
    note.invite_code = Some(INVITE_CODE.into());
    let id = app.queue(note).await.unwrap();
    app.flush_message_apart(&id).await.unwrap();
    queue_to(&s, &mut app, &to(&silent)).await;
    app.flush_outbox_apart().await.unwrap();
    let began_ms = s.w.clock.now_ms();
    let later = || s.w.clock.now_ms() - began_ms > LIMIT_MS;
    drive_until(&s, &mut app, later).await;
    assert_eq!(dave.asked("POST inbox"), 1);
    assert!(silent.iter().any(|contact| {
        let paths = contact.silent.paths.lock().unwrap();
        paths.iter().filter(|path| path.ends_with("/inbox")).count() > 2
    }));
}

/// Many contacts at one Dispatch that never answers have half of the places, so the others don't
/// even wait. A contact whose lane found that out only by its document, and gave its place back,
/// comes before one who came later and whose document was held.
#[tokio::test]
async fn test_turns_one_server_has_half_of_the_places() {
    const MANY: &str = "https://many.example";
    let s = Setup::new(false);
    s.router.set_clock(&s.w.clock);
    let (mut app, latent) = latent_app(&s).await;
    let half = PEERS_ASKED_AT_ONCE / 2;
    let many: Vec<Contact> = (0..half + 2)
        .map(|n| Contact::at(&s, &format!("many-{n}"), MANY))
        .collect();
    // All of them are at the one routed last.
    let server = &many[half + 1];
    server.silence(&latent, "peers");
    for (n, contact) in many.iter().enumerate() {
        if n != half {
            app.know(&contact.pubky).await;
        }
    }
    queue_to(&s, &mut app, &to(&many)).await;
    app.flush_outbox_apart().await.unwrap();
    let last = app.queue(note_to_bob(&s, "last")).await.unwrap();
    app.flush_message_apart(&last).await.unwrap();
    let took_ms = drive_until(&s, &mut app, || s.peer.received().contains(&last)).await;
    assert_eq!(took_ms, 0, "half of the places are free");
    let asked = || server.silent.paths.lock().unwrap().len();
    assert_eq!(asked(), half);

    let of = |contact: &Contact| {
        let id = pubky_dispatch_core::enc::pubky_id(&contact.pubky);
        let paths = server.silent.paths.lock().unwrap();
        paths.iter().position(|path| path.contains(&id))
    };
    let last = &many[half + 1];
    drive_until(&s, &mut app, || of(last).is_some()).await;
    assert!(of(&many[half]).is_some_and(|at| Some(at) < of(last)));
}

/// A contact who answers, but slowly, and needs more requests for a first message than one turn
/// has time for: its Dispatch wants the timestamp corrected and the own `identity.json` once more.
/// With all places taken and others waiting it still gets its message, in its second turn.
#[tokio::test]
async fn test_turns_slow_first_message_arrives() {
    let count = 2 * PEERS_ASKED_AT_ONCE;
    let (s, mut app, latent, silent) = known_contacts(count).await;
    for contact in &silent {
        contact.silence(&latent, "inbox");
    }
    queue_to(&s, &mut app, &to(&silent)).await;
    app.flush_outbox_apart().await.unwrap();
    let carol = Contact::new(&s, "carol");
    carol.silent.slow_ms.store(900, Ordering::SeqCst);
    carol.refuse_time(&s, "peers");
    let needed = ErrorCode::IdentityNeeded;
    carol.dispatch.fail_next("inbox", needed, json!(null));
    let id = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.flush_message_apart(&id[0]).await.unwrap();
    let took_ms = drive_until(&s, &mut app, || carol.dispatch.received() == id).await;
    let bound_ms = new_work_ms(count) + later_work_ms(count);
    assert!(took_ms <= bound_ms, "{took_ms} ms");
    assert!(took_ms > TURN_MS, "one turn was enough: {took_ms} ms");
    assert_eq!(s.reads_of(&carol.pubky), 1);
}

/// A first message that takes longer than a turn, as its servers are slow, keeps its place while
/// only later work waits, which has its half: a whole read counts for later work, but only while
/// it is out.
#[tokio::test]
async fn test_turns_slow_first_message_keeps_its_place_before_later_work() {
    let (s, mut app, latent, silent) = known_contacts(2 * PEERS_ASKED_AT_ONCE).await;
    for contact in &silent {
        contact.silence(&latent, "inbox");
    }
    queue_to(&s, &mut app, &to(&silent)).await;
    app.flush_outbox_apart().await.unwrap();
    let began_ms = s.w.clock.now_ms();
    let had_turns = || s.w.clock.now_ms() > began_ms + 4 * TURN_MS;
    drive_until(&s, &mut app, had_turns).await;
    let carol = Contact::new(&s, "carol");
    latent.slow_ms.lock().unwrap().insert(carol.pubky, 1_500);
    carol.silent.slow_ms.store(900, Ordering::SeqCst);
    let id = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.flush_message_apart(&id[0]).await.unwrap();
    let took_ms = drive_until(&s, &mut app, || carol.dispatch.received() == id).await;
    // Its Homeserver answers once and its Dispatch three times.
    let try_ms = 1_500 + 3 * 900;
    assert!(took_ms <= TURN_MS + TICK_MS + try_ms, "{took_ms} ms");
    let paths = carol.silent.paths.lock().unwrap();
    let appends = paths.iter().filter(|path| path.ends_with("/inbox"));
    assert_eq!(appends.count(), 1);
}

/// A contact whose Homeserver answers and whose Dispatch never does, while others always wait:
/// its first turn brings an answer, but not the one it was for, so it is later work with longer
/// turns, until a request had all the time it gets. Then its Dispatch is known as silent.
#[tokio::test]
async fn test_turns_dead_dispatch_is_found_out_while_others_wait() {
    let count = PEERS_ASKED_AT_ONCE + 8;
    let (s, mut app, latent, silent) = known_contacts(count).await;
    let carol = Contact::new(&s, "carol");
    carol.silence(&latent, "peers");
    carol.silent.limit_ms.store(LIMIT_MS, Ordering::SeqCst);
    let id = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.flush_outbox_apart().await.unwrap();
    for contact in &silent {
        contact.silence(&latent, "inbox");
    }
    queue_to(&s, &mut app, &to(&silent)).await;
    app.flush_outbox_apart().await.unwrap();
    let found_out = || carol.silent.timed_out.load(Ordering::SeqCst) == 1;
    let took_ms = drive_until(&s, &mut app, found_out).await;
    // Turns of 2 s, 4 s, and so on up to 64 s.
    let turns = carol.silent.paths.lock().unwrap().len();
    assert_eq!(turns, 6);
    assert!(
        took_ms <= new_work_ms(0) + 5 * later_work_ms(count),
        "{took_ms} ms"
    );
    let then_ms = s.w.clock.now_ms();
    drive_until(&s, &mut app, || s.w.clock.now_ms() > then_ms).await;
    assert!(!app.messages_to_send().contains(&id[0]), "its try ended");
}

/// Turns shorter than a request takes mean more requests to a server that never answers. While
/// the app flushes and receives each minute, and more such servers are due than there are places,
/// each is asked at most twice a minute for a look-up, once for a first turn and once for a whole
/// read, and at most three times for a message, as its turns get longer. Without turns it would
/// be once for each.
#[tokio::test]
async fn test_turns_silent_servers_are_not_asked_much_more_often() {
    const MINUTES: usize = 10;
    let count = PEERS_ASKED_AT_ONCE + 8;
    let (s, mut app, latent, silent) = known_contacts(count).await;
    let strangers: Vec<Sender> = (0..count)
        .map(|n| Sender::new(&s.w, &format!("stranger {n}")))
        .collect();
    *latent.silent.lock().unwrap() = strangers.iter().map(Sender::pubky).collect();
    for stranger in &strangers {
        stranger.note(&s.w, app.app_id());
    }
    for contact in &silent {
        contact.silence(&latent, "inbox");
        contact.silent.limit_ms.store(LIMIT_MS, Ordering::SeqCst);
        contact.silent.paths.lock().unwrap().clear();
    }
    queue_to(&s, &mut app, &to(&silent)).await;
    for _ in 0..MINUTES {
        let ends_ms = s.w.clock.now_ms() + 60_000;
        app.flush_outbox_apart().await.unwrap();
        while app.receive(None).await.unwrap().more {}
        drive_or_end(&s, &mut app, || s.w.clock.now_ms() >= ends_ms).await;
        s.w.clock.set_ms(ends_ms.max(s.w.clock.now_ms()));
    }
    for contact in &silent {
        let asked = contact.silent.paths.lock().unwrap().len();
        assert!((1..=3 * MINUTES).contains(&asked), "a message: {asked}");
    }
    for stranger in &strangers {
        let asked = usize::try_from(s.reads_of(&stranger.pubky())).unwrap();
        assert!((1..=2 * MINUTES).contains(&asked), "a look-up: {asked}");
    }
}
