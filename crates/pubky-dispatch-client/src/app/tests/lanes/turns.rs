//! Whose turn it is ([`crate::app::turns`]): however many contacts answered before and are silent
//! now, the others get their turn by the clock, long before a request to a silent server ends, and
//! nothing is sent twice or out of order for it.

use std::cell::Cell;

use super::*;
use crate::app::OutboxReport;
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

/// `count` people nobody knows, whose Homeservers never answer.
fn silent_senders(s: &Setup, latent: &Latent, count: usize) -> Vec<Sender> {
    let senders: Vec<Sender> = (0..count)
        .map(|n| Sender::new(&s.w, &format!("sender {n}")))
        .collect();
    let mut silent = latent.silent.lock().unwrap();
    silent.extend(senders.iter().map(Sender::pubky));
    senders
}

/// Each of `senders` writes, and the app reads that.
async fn write_all(s: &Setup, app: &mut App, senders: &[Sender]) {
    for sender in senders {
        sender.note(&s.w, app.app_id());
    }
    while app.receive(None).await.unwrap().more {}
}

/// Ask what is due while the clock goes on, until `done`. Returns how long that took.
async fn drive_until(s: &Setup, app: &mut App, done: impl Fn() -> bool) -> u64 {
    let took_ms = drive_or_end(s, app, &done).await;
    assert!(done(), "nothing is due any more");
    took_ms
}

/// The same, or until nothing is due any more.
async fn drive_or_end(s: &Setup, app: &mut App, done: impl Fn() -> bool) -> u64 {
    drive_and_flush(s, app, u64::MAX, done).await
}

/// The same, while the app also flushes once `every_ms`.
async fn drive_and_flush(s: &Setup, app: &mut App, every_ms: u64, done: impl Fn() -> bool) -> u64 {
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
            if took_ms() % every_ms == 0 {
                app.lock().await.flush_outbox_apart().await.unwrap();
            }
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
    let strangers = silent_senders(&s, &latent, PEERS_ASKED_AT_ONCE + 8);
    let carol = Contact::new(&s, "carol");
    let id = queue_to(&s, &mut app, &[carol.pubky]).await;
    write_all(&s, &mut app, &strangers).await;
    s.note(app.app_id());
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
/// for whole reads: behind those whose first turn ended before its own, however many of the
/// others wait since before that.
#[tokio::test]
async fn test_turns_slow_homeserver_gets_a_whole_read() {
    let (s, mut app, latent, _) = known_contacts(0).await;
    write_all(
        &s,
        &mut app,
        &silent_senders(&s, &latent, 3 * PEERS_ASKED_AT_ONCE),
    )
    .await;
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
    // Its first turn, then those under way before, those cut before it, and its own.
    let bound_ms = 2 * (TURN_MS + TICK_MS) + 3 * (READ_LIMIT_MS + TICK_MS);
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

/// Messages with an invite code to more people than there are places, whose servers never answer
/// the append, or only to refuse its timestamp: half of the places are for requests that nobody
/// can give up, so a message to somebody else, who comes last, goes within a first turn. The other
/// half of the invited have their turn once the first ones' requests ended, and none is asked more
/// often than it takes.
#[tokio::test]
async fn test_turns_appends_with_invite_codes_have_half_of_the_places() {
    for refuses_time in [false, true] {
        let (s, mut app, latent, _) = known_contacts(0).await;
        let invited: Vec<Contact> = (0..PEERS_ASKED_AT_ONCE)
            .map(|n| Contact::new(&s, &format!("invited-{n}")))
            .collect();
        for contact in &invited {
            if refuses_time {
                contact.refuse_time(&s, "inbox");
                contact.silent.answers_one.store(true, Ordering::SeqCst);
            }
            contact.silence(&latent, "inbox");
            contact.silent.limit_ms.store(LIMIT_MS, Ordering::SeqCst);
            let mut note = note_to(contact.pubky, "hello");
            note.invite_code = Some(INVITE_CODE.into());
            app.queue(note).await.unwrap();
        }
        let last = app.queue(note_to_bob(&s, "last")).await.unwrap();
        app.flush_outbox_apart().await.unwrap();
        let appends = |contact: &Contact| {
            let paths = contact.silent.paths.lock().unwrap();
            paths.iter().filter(|path| path.ends_with("/inbox")).count()
        };
        let asked = || invited.iter().map(appends).collect::<Vec<_>>();
        let began_ms = s.w.clock.now_ms();
        let (sent_ms, most) = (Cell::new(None), Cell::new(0));
        let times = 1 + usize::from(refuses_time);
        let took_ms = drive_until(&s, &mut app, || {
            let now = s.w.clock.now_ms() - began_ms;
            if sent_ms.get().is_none() && s.peer.received().contains(&last) {
                sent_ms.set(Some(now));
            }
            if now < LIMIT_MS {
                most.set(asked().iter().sum());
            }
            asked().iter().all(|asked| *asked >= times)
        })
        .await;
        let sent_ms = sent_ms.get();
        assert!(
            sent_ms.is_some_and(|ms| ms <= TURN_MS + TICK_MS),
            "{sent_ms:?}"
        );
        assert_eq!(most.get(), times * PEERS_ASKED_AT_ONCE / 2);
        assert!(took_ms <= LIMIT_MS + 2 * TICK_MS, "{took_ms} ms");
        assert_eq!(asked(), [times; PEERS_ASKED_AT_ONCE]);
    }
}

/// More people than there are places write or are to be sent to, and their servers never answer.
/// The call that sends the messages while it holds the app looks up nobody, so none of the
/// writers stands before a message, nor a recipient before the look-up in the call that does
/// that. Nothing of it is left once the host dropped such a call.
#[tokio::test]
async fn test_turns_call_that_holds_the_app_gives_places_to_its_own_work() {
    let (s, mut app, latent, _) = known_contacts(0).await;
    let bob = s.w.bob.public();
    let senders = silent_senders(&s, &latent, PEERS_ASKED_AT_ONCE);
    for sender in &senders {
        app.keep_peer(&sender.pubky()).await.unwrap();
    }
    write_all(&s, &mut app, &senders).await;
    let id = app.queue(note_to_bob(&s, "one")).await.unwrap();
    let report = app.flush_outbox().now_or_never().expect("nobody waits");
    assert_eq!(report.unwrap().done, [id]);

    let (s, mut app, latent, silent) = known_contacts(PEERS_ASKED_AT_ONCE).await;
    for contact in &silent {
        contact.silence(&latent, "identity.json");
    }
    queue_to(&s, &mut app, &to(&silent)).await;
    let seq = s.note(app.app_id());
    app.receive(None).await.unwrap();
    assert!(app.flush_outbox().now_or_never().is_none());
    assert!(app.work_due().iter().any(PeerWork::looks_up));
    app.flush_outbox_apart().await.unwrap();
    let report = app.receive_and_look_up(None).now_or_never();
    let report = report.expect("nobody waits").unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert!(app.knows(&bob).await.unwrap());
}

/// What the user sends while others have all places goes at once, and has the time it needs for
/// each request, though others wait: strangers who had a turn already, or contacts who had none,
/// twice as many as there are places. Those contacts are new work as well, so one of them would
/// have this place after a turn.
#[tokio::test]
async fn test_turns_message_at_once_has_the_time_it_needs() {
    for strangers in [true, false] {
        let others = 2 * PEERS_ASKED_AT_ONCE;
        let known = if strangers { 0 } else { others };
        let (s, mut app, latent, silent) = known_contacts(known).await;
        if strangers {
            let senders = silent_senders(&s, &latent, others);
            write_all(&s, &mut app, &senders).await;
        }
        for contact in &silent {
            contact.silence(&latent, "inbox");
        }
        queue_to(&s, &mut app, &to(&silent)).await;
        app.flush_outbox_apart().await.unwrap();
        if strangers {
            let began_ms = s.w.clock.now_ms();
            let had_turn = || s.w.clock.now_ms() > began_ms + TURN_MS;
            drive_until(&s, &mut app, had_turn).await;
        }
        let carol = Contact::new(&s, "carol");
        latent.slow_ms.lock().unwrap().insert(carol.pubky, 3_000);
        carol.silent.slow_ms.store(3_000, Ordering::SeqCst);
        let id = queue_to(&s, &mut app, &[carol.pubky]).await;
        app.flush_message_at_once(&id[0]).await.unwrap();
        let took_ms = drive_until(&s, &mut app, || carol.dispatch.received() == id).await;
        assert!(took_ms <= 4 * (3_000 + TICK_MS), "{took_ms} ms");
        assert_eq!(s.reads_of(&carol.pubky), 1);
        assert_eq!(carol.silent.paths.lock().unwrap().len(), 3);
    }
}

/// Whether bob has `msg_id`, which he is to have before a request to a silent server ends.
fn in_time(s: &Setup, msg_id: &str) -> impl Fn() -> bool {
    let began_ms = s.w.clock.now_ms();
    move || {
        let took_ms = s.w.clock.now_ms() - began_ms;
        assert!(took_ms < LIMIT_MS, "it never comes");
        s.peer.received().iter().any(|id| id == msg_id)
    }
}

/// What the user sends goes at once, and nothing else goes by that. Older messages to the same
/// people, as many as there are places, go in turns once it is done, and give way to somebody
/// else.
#[tokio::test]
async fn test_turns_message_at_once_leaves_no_precedence() {
    let (s, mut app, latent, silent) = known_contacts(PEERS_ASKED_AT_ONCE).await;
    queue_to(&s, &mut app, &to(&silent)).await;
    app.flush_outbox_apart().await.unwrap();
    for contact in &silent {
        contact.silence(&latent, "inbox");
        contact.silent.answers_one.store(true, Ordering::SeqCst);
        let id = queue_to(&s, &mut app, &[contact.pubky]).await;
        app.flush_message_at_once(&id[0]).await.unwrap();
    }
    let last = app.queue(note_to_bob(&s, "last")).await.unwrap();
    app.flush_message_apart(&last).await.unwrap();
    let took_ms = drive_until(&s, &mut app, in_time(&s, &last)).await;
    assert!(took_ms <= 2 * (TURN_MS + TICK_MS), "{took_ms} ms");
    assert!(
        silent
            .iter()
            .all(|contact| contact.dispatch.received().len() == 2)
    );
}

/// The same when a call sent the message with the app held, to people who share a Dispatch: the
/// older ones have half of the places as ever.
#[tokio::test]
async fn test_turns_message_sent_by_a_call_leaves_no_precedence() {
    const MANY: &str = "https://many.example";
    let (s, mut app, latent, _) = known_contacts(0).await;
    let many: Vec<Contact> = (0..PEERS_ASKED_AT_ONCE)
        .map(|n| Contact::at(&s, &format!("many-{n}"), MANY))
        .collect();
    let server = many.last().unwrap();
    for contact in &many {
        app.know(&contact.pubky).await;
    }
    queue_to(&s, &mut app, &to(&many)).await;
    app.flush_outbox_apart().await.unwrap();
    *server.silent.fails.lock().unwrap() = Some("peers");
    for contact in &many {
        app.send(note_to(contact.pubky, "now")).await.unwrap();
    }
    *server.silent.fails.lock().unwrap() = None;
    server.silence(&latent, "peers");
    server.silent.paths.lock().unwrap().clear();
    let last = app.queue(note_to_bob(&s, "last")).await.unwrap();
    app.flush_message_apart(&last).await.unwrap();
    let took_ms = drive_until(&s, &mut app, in_time(&s, &last)).await;
    assert_eq!(took_ms, 0, "half of the places are free");
    let asked = server.silent.paths.lock().unwrap().len();
    assert_eq!(asked, PEERS_ASKED_AT_ONCE / 2);
}

/// A contact gives no answer to what the user sends. The older message to it isn't tried in the
/// same lane, which would take as long again, and stays for the next flush.
#[tokio::test]
async fn test_turns_message_at_once_without_an_answer_is_the_only_one_tried() {
    let (s, mut app, _, contacts) = known_contacts(1).await;
    let contact = &contacts[0];
    queue_to(&s, &mut app, &[contact.pubky]).await;
    app.flush_outbox_apart().await.unwrap();
    let id = queue_to(&s, &mut app, &[contact.pubky]).await;
    app.flush_message_at_once(&id[0]).await.unwrap();
    *contact.silent.fails.lock().unwrap() = Some("inbox");
    contact.silent.paths.lock().unwrap().clear();
    drive_or_end(&s, &mut app, || false).await;
    assert_eq!(app.queued_messages("sample").await.unwrap().len(), 2);
    let paths = contact.silent.paths.lock().unwrap();
    let appends = paths.iter().filter(|path| path.ends_with("/inbox"));
    assert_eq!(appends.count(), 1);
}

/// All places are taken, and a contact who writes is to have one after a first turn. A call that
/// sends with the app held, and has nothing to send, comes in between: the place is given up all
/// the same.
#[tokio::test]
async fn test_turns_call_that_holds_the_app_keeps_nobody_from_giving_way() {
    let (s, mut app, latent, silent) = known_contacts(PEERS_ASKED_AT_ONCE).await;
    for contact in &silent {
        contact.silence(&latent, "inbox");
    }
    queue_to(&s, &mut app, &to(&silent)).await;
    app.flush_outbox_apart().await.unwrap();
    let app = &tokio::sync::Mutex::new(&mut app);
    let drive = || drive_peers(|turn| async move { turn.run(&mut **app.lock().await).await });
    let bob = s.w.bob.public();
    let reads = s.reads_of(&bob);
    let writing = pin!(async {
        let appends = |contact: &Contact| {
            let paths = contact.silent.paths.lock().unwrap();
            paths.iter().any(|path| path.ends_with("/inbox"))
        };
        while !silent.iter().all(appends) {
            tokio::task::yield_now().await;
        }
        s.note(app.lock().await.app_id());
        let report = app.lock().await.receive(None).await.unwrap();
        assert_eq!(report.senders_awaited, 1);
        drive().await.unwrap();
        app.lock().await.flush_outbox().await.unwrap();
        let began_ms = s.w.clock.now_ms();
        while s.reads_of(&bob) == reads {
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            s.w.clock.advance_ms(TICK_MS);
            assert!(s.w.clock.now_ms() - began_ms < LIMIT_MS, "it never comes");
        }
        s.w.clock.now_ms() - began_ms
    });
    let took_ms = match select(pin!(drive()), writing).await {
        Either::Left((_, writing)) => writing.await,
        Either::Right((took_ms, _)) => took_ms,
    };
    assert!(took_ms <= TURN_MS + 2 * TICK_MS, "{took_ms} ms");
}

/// The report of a flush that holds the app, which ends before a request to a silent server would.
async fn flush_in_time(s: &Setup, app: &mut App) -> OutboxReport {
    let began_ms = s.w.clock.now_ms();
    let ticking = pin!(async {
        while s.w.clock.now_ms() - began_ms < LIMIT_MS {
            for _ in 0..100 {
                tokio::task::yield_now().await;
            }
            s.w.clock.advance_ms(TICK_MS);
        }
    });
    let sending = pin!(app.flush_outbox());
    let Either::Left((report, _)) = select(sending, ticking).await else {
        panic!("the call never ends");
    };
    report.unwrap()
}

/// The Dispatch of `contact` says from now on that it doesn't host the contact.
fn not_hosted(contact: &Contact) {
    for route in ["peers", "inbox"].repeat(100) {
        let gone = pubky_dispatch_core::http::not_hosted_current();
        let refused = ErrorCode::NotFound;
        contact.dispatch.fail_next(route, refused, gone);
    }
}

/// Whether a refusal of `msg_id`, which is still queued, counted.
async fn refusal_counted(app: &App, msg_id: &str) -> bool {
    match app.delivery(msg_id).await.unwrap() {
        Some(Delivery::Queued {
            undeliverable_since_ms,
            ..
        }) => undeliverable_since_ms.is_some(),
        other => panic!("{other:?}"),
    }
}

/// The Dispatch of a contact says, at once or after a turn, that it doesn't host the contact, whose
/// Homeserver takes longer than a turn too. Another driver has all places for whole reads, and
/// their answers wait for the app, which a call that sends holds. The read that is to confirm the
/// refusal waits for such a place, so the call ends without it, and the refusal counts in a later
/// call.
#[tokio::test]
async fn test_turns_read_that_confirms_a_refusal_waits_for_a_whole_one() {
    for slow_ms in [3_000, 0] {
        let (s, mut app, latent, _) = known_contacts(0).await;
        let carol = Contact::new(&s, "carol");
        app.know(&carol.pubky).await;
        latent.slow_ms.lock().unwrap().insert(carol.pubky, 3_000);
        carol.silent.slow_ms.store(slow_ms, Ordering::SeqCst);
        not_hosted(&carol);
        let senders = silent_senders(&s, &latent, PEERS_ASKED_AT_ONCE / 2);
        write_all(&s, &mut app, &senders).await;
        latent.silent.lock().unwrap().clear();
        let mut answers = Vec::new();
        for work in app.work_due() {
            let ask = app.peer_step(&work, None).await.unwrap().unwrap();
            answers.push(ask.ask().await);
        }
        assert_eq!(answers.len(), PEERS_ASKED_AT_ONCE / 2);
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        for whole in [false, true] {
            if whole {
                answers.clear();
            }
            assert_eq!(flush_in_time(&s, &mut app).await.queued, ids);
            assert_eq!(s.reads_of(&carol.pubky), 1 + u64::from(whole));
            assert_eq!(refusal_counted(&app, &ids[0]).await, whole);
        }
        assert_eq!(carol.silent.paths.lock().unwrap().len(), 1);
    }
}

/// The Dispatch of a contact says that it doesn't host the contact, or that the contact moved, and
/// so does the next one, which a newer document names. A call that sends with the app held has two turns for
/// that, one for each of the answers. Another turn for the second comes with the next call.
#[tokio::test]
async fn test_turns_call_takes_two_for_a_document_in_doubt() {
    for (moved, one_message) in [(false, true), (false, false), (true, true), (true, false)] {
        let case = format!("moved {moved}, one message {one_message}");
        let (s, mut app, _, _) = known_contacts(0).await;
        let carol = Contact::new(&s, "carol");
        app.know(&carol.pubky).await;
        let next = Contact::at(&s, "carol", "https://next.example");
        for at in [&carol, &next] {
            if moved {
                for _ in 0..100 {
                    let refused = ErrorCode::Moved;
                    at.dispatch.fail_next("inbox", refused, json!(null));
                }
            } else {
                not_hosted(at);
            }
        }
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        for again in [false, true] {
            let turns = app.places.turns();
            if one_message {
                app.flush_message(&ids[0]).await.unwrap();
            } else {
                app.flush_outbox().await.unwrap();
            }
            assert_eq!(app.places.turns() - turns, 2, "{case}, again {again}");
            let counted = refusal_counted(&app, &ids[0]).await;
            assert_eq!(counted, again && !moved, "{case}, again {again}");
            s.w.clock.advance_ms(crate::app::SENDER_REREAD_MS);
        }
    }
}

/// Older first messages to people without a document have all places for whole reads at first. A
/// contact whose document is no longer fresh comes last, and is asked by that one, as its own read
/// is cut short. Its Dispatch says that it doesn't host the contact: that counts in the same
/// flush, as the read that confirms it has a whole place once the others are done.
#[tokio::test]
async fn test_turns_refusal_counts_though_the_first_read_was_cut_short() {
    let (s, mut app, latent, contacts) = known_contacts(1).await;
    let carol = &contacts[0];
    not_hosted(carol);
    carol.silent.slow_ms.store(1_000, Ordering::SeqCst);
    let nobody = |n| identity(&format!("nobody {n}")).public();
    let mut to: Vec<_> = (0..PEERS_ASKED_AT_ONCE / 2).map(nobody).collect();
    let reads_ms = to.iter().map(|pubky| (*pubky, 2_500));
    let reads_ms = reads_ms.chain([(carol.pubky, 3_000)]);
    latent.slow_ms.lock().unwrap().extend(reads_ms);
    to.push(carol.pubky);
    let reads = s.reads_of(&carol.pubky);
    let ids = queue_to(&s, &mut app, &to).await;
    assert_eq!(flush_in_time(&s, &mut app).await.queued.len(), ids.len());
    assert_eq!(s.reads_of(&carol.pubky), reads + 2);
    assert!(refusal_counted(&app, ids.last().unwrap()).await);
}

/// A contact's Dispatch says that it doesn't host the contact, whose Homeserver takes longer than a
/// turn, and others wait for the place all the time. What the read shows counts all the same: the
/// refusal, or a newer document, by which the message goes.
#[tokio::test]
async fn test_turns_document_in_doubt_is_read_once_though_others_wait() {
    for moved in [false, true] {
        let (s, mut app, latent, silent) = known_contacts(4 * PEERS_ASKED_AT_ONCE).await;
        for contact in &silent {
            contact.silence(&latent, "inbox");
        }
        let carol = Contact::new(&s, "carol");
        app.know(&carol.pubky).await;
        latent.slow_ms.lock().unwrap().insert(carol.pubky, 3_000);
        not_hosted(&carol);
        let next = moved.then(|| Contact::at(&s, "carol", "https://next.example"));
        if let Some(next) = &next {
            next.silent.slow_ms.store(500, Ordering::SeqCst);
        }
        let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
        queue_to(&s, &mut app, &to(&silent)).await;
        app.flush_outbox_apart().await.unwrap();
        let began_ms = s.w.clock.now_ms();
        let is_over = || s.w.clock.now_ms() > began_ms + 10 * TURN_MS;
        drive_until(&s, &mut app, is_over).await;
        assert_eq!(s.reads_of(&carol.pubky), 2, "{moved}");
        assert_eq!(carol.silent.paths.lock().unwrap().len(), 1, "{moved}");
        match next {
            Some(next) => assert_eq!(next.dispatch.received(), ids),
            None => assert!(refusal_counted(&app, &ids[0]).await),
        }
    }
}

/// Another driver has all places but one, for people whose Homeservers never answer, and one more
/// person who writes waits. A call that sends with the app held has the last place, for first
/// messages to two people whose Dispatches take longer than a turn for each answer. Nobody else
/// can start before the call ended, so none of its requests is given up, and the second comes
/// once the first has its message.
#[tokio::test]
async fn test_turns_call_that_holds_the_app_gives_up_none_of_its_requests() {
    const ANSWER_MS: u64 = 3_000;
    let (s, mut app, latent, _) = known_contacts(0).await;
    let contacts = ["first", "second"].map(|name| Contact::new(&s, name));
    let senders = silent_senders(&s, &latent, PEERS_ASKED_AT_ONCE - 1);
    for sender in &senders {
        app.keep_peer(&sender.pubky()).await.unwrap();
    }
    write_all(&s, &mut app, &senders).await;
    let asked = |contact: &Contact| contact.silent.paths.lock().unwrap().len();
    let app = &tokio::sync::Mutex::new(&mut app);
    let calling = pin!(async {
        while !app.lock().await.work_due().is_empty() {
            tokio::task::yield_now().await;
        }
        let mut app = app.lock().await;
        s.note(app.app_id());
        assert_eq!(
            app.receive(None).await.unwrap().senders_awaited,
            PEERS_ASKED_AT_ONCE
        );
        for contact in &contacts {
            contact.silent.slow_ms.store(ANSWER_MS, Ordering::SeqCst);
        }
        let ids = queue_to(&s, &mut app, &to(&contacts)).await;
        let began_ms = s.w.clock.now_ms();
        let took_ms = || s.w.clock.now_ms() - began_ms;
        let ticking = pin!(async {
            while took_ms() < LIMIT_MS {
                for _ in 0..100 {
                    tokio::task::yield_now().await;
                }
                let first_has_it = contacts[0].dispatch.received().len() == 1;
                assert!(first_has_it || asked(&contacts[1]) == 0, "it gave way");
                s.w.clock.advance_ms(TICK_MS);
            }
        });
        let sending = pin!(app.flush_outbox());
        let Either::Left((report, _)) = select(sending, ticking).await else {
            panic!("the call never ends");
        };
        assert_eq!(report.unwrap().done, ids);
        took_ms()
    });
    let driving = pin!(drive_peers(|turn| async move {
        turn.run(&mut **app.lock().await).await
    }));
    let Either::Right((took_ms, _)) = select(driving, calling).await else {
        panic!("the Homeservers gave no answer");
    };
    let asked = asked(&contacts[0]) + asked(&contacts[1]);
    assert!(asked > 2, "each is asked more than once");
    assert_eq!(took_ms, u64::try_from(asked).unwrap() * ANSWER_MS);
    assert!(
        contacts
            .iter()
            .all(|contact| contact.dispatch.received().len() == 1)
    );
}

/// Several messages with invite codes to each of as many people as have places for requests that
/// nobody can give up. One more, who came before or after them, hears only then where to send its
/// own. It goes once the first of the others is answered, and not after all of theirs, also if the
/// store can't take the directory. A Dispatch that always wants the own `identity.json` once more
/// is asked no more often than without the others.
#[tokio::test]
async fn test_turns_append_with_an_invite_code_goes_between_those_of_others() {
    const ANSWER_MS: u64 = 8_000;
    for (case, comes_first) in [
        ("", true),
        ("", false),
        ("a large directory", true),
        ("a large directory", false),
        ("always refused", true),
    ] {
        let s = Setup::new(false);
        s.router.set_clock(&s.w.clock);
        let inner = Arc::new(MemoryStore::new());
        let store = Arc::new(FaultStore::new(inner, StoreFault::None));
        let (mut app, latent) = s
            .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        let carol = Contact::new(&s, "carol");
        if case == "a large directory" {
            let id = pubky_dispatch_core::enc::pubky_id(&carol.pubky);
            store.refuse_puts_as_too_large_over(Some(format!("dir/{id}").as_bytes()), 512);
        }
        if case == "always refused" {
            for _ in 0..100 {
                let needed = ErrorCode::IdentityNeeded;
                carol.dispatch.fail_next("inbox", needed, json!(null));
            }
        }
        carol.silence(&latent, "directory");
        let invited: Vec<Contact> = (0..PEERS_ASKED_AT_ONCE / 2)
            .map(|n| Contact::new(&s, &format!("invited-{n}")))
            .collect();
        for contact in &invited {
            contact.silence(&latent, "inbox");
        }
        let mut order: Vec<&Contact> = invited.iter().flat_map(|contact| [contact; 4]).collect();
        order.insert(if comes_first { 0 } else { order.len() }, &carol);
        let mut ids = Vec::new();
        for contact in order {
            let mut note = note_to(contact.pubky, "hello");
            note.invite_code = Some(INVITE_CODE.into());
            s.w.clock.advance_ms(1);
            ids.push(app.queue(note).await.unwrap());
        }
        let id = ids.remove(if comes_first { 0 } else { ids.len() - 1 });
        app.flush_outbox_apart().await.unwrap();
        let is_out = |contact: &Contact| {
            let paths = contact.silent.paths.lock().unwrap();
            paths.iter().any(|path| path.ends_with("/inbox"))
        };
        let (all_out_ms, sent_ms) = (Cell::new(None), Cell::new(None));
        drive_until(&s, &mut app, || {
            let now = s.w.clock.now_ms();
            if all_out_ms.get().is_none() && invited.iter().all(is_out) {
                all_out_ms.set(Some(now));
                carol.answer(&latent);
                for contact in &invited {
                    contact.silent.slow_ms.store(ANSWER_MS, Ordering::SeqCst);
                    contact.answer(&latent);
                }
            }
            if sent_ms.get().is_none() && carol.dispatch.received().contains(&id) {
                sent_ms.set(Some(now));
            }
            let mut taken = invited.iter().map(|contact| contact.asked("POST inbox"));
            taken.all(|taken| taken == 4)
        })
        .await;
        let received = invited
            .iter()
            .flat_map(|contact| contact.dispatch.received());
        assert_eq!(received.collect::<Vec<_>>(), ids);
        if case == "always refused" {
            assert_eq!(carol.asked("POST inbox"), 2);
            continue;
        }
        let waited_ms = sent_ms.get().unwrap() - all_out_ms.get().unwrap();
        assert!(
            waited_ms <= ANSWER_MS + TICK_MS,
            "{case}, comes first: {comes_first}, {waited_ms} ms"
        );
        let held = app.cached_directory(&carol.pubky).await.unwrap().unwrap();
        assert_eq!(held.apps.is_empty(), case == "a large directory");
    }
}

/// The document of as many people nobody knows as whole reads have places is being read, and none
/// of them answers.
async fn whole_reads_out(
    s: &Setup,
    app: &mut App,
    latent: &Latent,
) -> Vec<BoxFuture<'static, StepAnswer>> {
    let senders = silent_senders(s, latent, PEERS_ASKED_AT_ONCE / 2);
    write_all(s, app, &senders).await;
    let mut out = Vec::new();
    for work in app.work_due() {
        let ask = app.peer_step(&work, None).await.unwrap().expect("a read");
        let mut read: BoxFuture<'static, StepAnswer> = Box::pin(ask.ask());
        assert!(read.as_mut().now_or_never().is_none());
        out.push(read);
    }
    assert_eq!(out.len(), PEERS_ASKED_AT_ONCE / 2);
    out
}

/// The directory of a contact with two apps is read for a message, which then waits for a place to
/// use up its invite code. One of the apps changes its receive key meanwhile, and the host learns
/// of that, by a read asked for before that of the message or after it. The message goes to both
/// apps all the same, whether the store can take the directory or not.
#[tokio::test]
async fn test_turns_directory_learnt_of_meanwhile_counts() {
    for (too_large, asked_before) in [(false, false), (false, true), (true, false), (true, true)] {
        let s = Setup::new(false);
        s.router.set_clock(&s.w.clock);
        let inner = Arc::new(MemoryStore::new());
        let store = Arc::new(FaultStore::new(inner, StoreFault::None));
        let (mut app, latent) = s
            .join_latent(Arc::clone(&store) as Arc<dyn StateStore>)
            .await;
        if too_large {
            store.refuse_puts_as_too_large_over(Some(b"dir/"), 512);
        }
        let carol = Contact::new(&s, "carol");
        let spec = AppSpec::new(&["sample-a"]);
        let added = carol
            .dispatch
            .add_app("till", &spec, &["sample.note"], true);
        added.unwrap();
        app.know(&carol.pubky).await;
        let out = whole_reads_out(&s, &mut app, &latent).await;
        let mut note = note_to(carol.pubky, "hello");
        note.invite_code = Some(INVITE_CODE.into());
        let id = app.queue(note).await.unwrap();
        app.flush_outbox_apart().await.unwrap();
        let (work, ask) = lane_after(&mut app, &carol.pubky, 1).await;
        let before = app.ask_peer_directory(&carol.pubky).await.unwrap();
        let answer = ask.ask().await;
        assert_eq!(carol.asked("GET directory"), 1);
        assert!(app.peer_step(&work, Some(answer)).await.unwrap().is_none());
        carol.dispatch.rotate(0).unwrap();
        let learnt = if asked_before {
            before.ask().await
        } else {
            directory_of(&mut app, &carol).await
        };
        app.take_peer_directory(learnt).await.unwrap();
        assert!(!app.work_due().contains(&work));
        drop(out);
        let ask = app
            .peer_step(&work, None)
            .await
            .unwrap()
            .expect("a request");
        finish(&mut app, &work, ask).await;
        let case = format!("too large {too_large}, asked before {asked_before}");
        assert_eq!(carol.dispatch.received(), [id], "{case}");
        let envelopes = carol.dispatch.envelopes();
        let sealed = pubky_dispatch_core::envelope::parse_header(&envelopes[0]).unwrap();
        assert_eq!(sealed.kids().count(), 2, "{case}");
    }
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
    let strangers = silent_senders(&s, &latent, count);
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

/// The servers of twice as many contacts as there are places gave no answer last time, and all of
/// them are due again. They are later work then, so a message and the look-up of a contact who
/// writes wait for one turn at most.
#[tokio::test]
async fn test_turns_contacts_silent_last_time_are_later_work() {
    let count = 2 * PEERS_ASKED_AT_ONCE;
    let (s, mut app, _, silent) = known_contacts(count).await;
    fail_all(&s, &mut app, &silent).await;
    let last = app.queue(note_to_bob(&s, "last")).await.unwrap();
    app.flush_message_apart(&last).await.unwrap();
    let took_ms = drive_until(&s, &mut app, || s.peer.received().contains(&last)).await;
    assert!(took_ms <= TURN_MS + TICK_MS, "a message: {took_ms} ms");

    let (s, mut app, latent, _) = known_contacts(0).await;
    let senders = silent_senders(&s, &latent, count);
    for sender in &senders {
        app.keep_peer(&sender.pubky()).await.unwrap();
    }
    write_all(&s, &mut app, &senders).await;
    drive_or_end(&s, &mut app, || false).await;
    s.w.clock.advance_ms(SENDER_REREAD_MS);
    while app.receive(None).await.unwrap().more {}
    assert_eq!(app.senders_awaited(), count);
    let bob = s.w.bob.public();
    s.note(app.app_id());
    app.receive(None).await.unwrap();
    let reads = s.reads_of(&bob);
    let took_ms = drive_until(&s, &mut app, || s.reads_of(&bob) > reads).await;
    assert!(took_ms <= TURN_MS + TICK_MS, "a look-up: {took_ms} ms");
}

/// Every one of `contacts` gives no answer to a message, and is silent from then on, with
/// that message due again.
async fn fail_all(s: &Setup, app: &mut App, contacts: &[Contact]) {
    for contact in contacts {
        *contact.silent.fails.lock().unwrap() = Some("inbox");
    }
    queue_to(s, app, &to(contacts)).await;
    app.flush_outbox().await.unwrap();
    for contact in contacts {
        *contact.silent.route.lock().unwrap() = Some("inbox");
        *contact.silent.fails.lock().unwrap() = None;
    }
    app.flush_outbox_apart().await.unwrap();
}

/// Many contacts gave no answer last time, and one of them is back, the last one by its key. The
/// app flushes again and again, long before each of them had its turn: nobody loses their number
/// in the line for it, and nobody comes first for their key.
#[tokio::test]
async fn test_turns_contact_that_is_back_has_its_turn_whatever_its_key() {
    for count in [40, 3 * PEERS_ASKED_AT_ONCE] {
        let (s, mut app, _, mut contacts) = known_contacts(count + 1).await;
        contacts.sort_unstable_by_key(|contact| contact.pubky);
        fail_all(&s, &mut app, &contacts).await;
        let back = contacts.last().unwrap();
        *back.silent.route.lock().unwrap() = None;
        let received = || back.dispatch.received().len() == 2;
        let took_ms = drive_and_flush(&s, &mut app, TURN_MS / 2, received).await;
        assert!(received());
        // The first turn of everybody, as nobody else waits.
        let turns = u64::try_from((count + 1).div_ceil(PEERS_ASKED_AT_ONCE)).unwrap();
        assert!(took_ms <= turns * (TURN_MS + TICK_MS), "{took_ms} ms");
    }
}

/// A Homeserver that never answers, of a contact whose document the app holds, while others
/// always wait: the read is cut once, and the next turn sends the message by that document.
#[tokio::test]
async fn test_turns_document_held_stands_for_a_read_cut_short() {
    let count = 3 * PEERS_ASKED_AT_ONCE;
    let (s, mut app, latent, contacts) = known_contacts(count).await;
    // So many first reads that this one has no place for a whole read.
    let before = PEERS_ASKED_AT_ONCE / 2 + 8;
    let carol = &contacts[before];
    for contact in &contacts {
        contact.silence(&latent, "inbox");
    }
    carol.answer(&latent);
    latent.silent.lock().unwrap().insert(carol.pubky);
    let reads = s.reads_of(&carol.pubky);
    for contact in &contacts {
        let id = queue_to(&s, &mut app, &[contact.pubky]).await;
        app.flush_message_apart(&id[0]).await.unwrap();
    }
    let received = || carol.dispatch.received().len() == 2;
    let took_ms = drive_until(&s, &mut app, received).await;
    assert!(took_ms >= TURN_MS, "it was no turn too short: {took_ms} ms");
    assert!(
        took_ms <= new_work_ms(before) + later_work_ms(before),
        "{took_ms} ms"
    );
    assert_eq!(s.reads_of(&carol.pubky) - reads, 1);
}

/// A contact showed two documents of one version, so the one held doesn't count, and published a
/// later one since. Its Homeserver takes 3 seconds, and more people without a document than there
/// are places for whole reads come before it: its first read is cut short, and the next one is
/// whole, so the message goes by the later document.
#[tokio::test]
async fn test_turns_read_cut_short_of_a_contact_seen_equivocating_is_made_again() {
    let (s, mut app, latent, _) = known_contacts(0).await;
    let carol = Contact::new(&s, "carol");
    app.know(&carol.pubky).await;
    contradict(&s, &mut app, "carol").await;
    carol.next_doc(|_| {});
    s.w.clock.advance_ms(DOC_CACHE_MS);
    let nobody = |n| identity(&format!("nobody {n}")).public();
    let mut to: Vec<_> = (0..PEERS_ASKED_AT_ONCE / 2 + 8).map(nobody).collect();
    latent.silent.lock().unwrap().extend(&to);
    latent.slow_ms.lock().unwrap().insert(carol.pubky, 3_000);
    to.push(carol.pubky);
    let ids = queue_to(&s, &mut app, &to).await;
    for id in &ids {
        app.flush_message_apart(id).await.unwrap();
    }
    let reads = s.reads_of(&carol.pubky);
    let received = || carol.dispatch.received() == ids[ids.len() - 1..];
    let took_ms = drive_until(&s, &mut app, received).await;
    let bound_ms = TURN_MS + 2 * (READ_LIMIT_MS + TICK_MS);
    assert!(took_ms <= bound_ms, "{took_ms} ms");
    assert_eq!(s.reads_of(&carol.pubky) - reads, 2);
}

/// A Homeserver that takes 9 seconds, before a crowd whose Homeservers never answer: its first
/// read is cut short, and it has the next place for a whole one. None of theirs cut short later
/// comes before it, whether the crowd is to be sent to or looked up.
#[tokio::test]
async fn test_turns_read_cut_short_has_the_next_place_for_a_whole_one() {
    let (before, count) = (PEERS_ASKED_AT_ONCE / 2 + 8, 5 * PEERS_ASKED_AT_ONCE);
    for looks_up in [false, true] {
        let (s, mut app, latent, _) = known_contacts(0).await;
        let carol = Contact::new(&s, "carol");
        latent.slow_ms.lock().unwrap().insert(carol.pubky, 9_000);
        let id = queue_to(&s, &mut app, &[carol.pubky]).await;
        if looks_up {
            let senders = silent_senders(&s, &latent, count);
            for sender in &senders {
                app.keep_peer(&sender.pubky()).await.unwrap();
            }
            write_all(&s, &mut app, &senders[..before]).await;
            app.flush_message_apart(&id[0]).await.unwrap();
            write_all(&s, &mut app, &senders[before..]).await;
        } else {
            let others: Vec<Contact> = (0..count)
                .map(|n| Contact::new(&s, &format!("other-{n}")))
                .collect();
            for contact in &others {
                contact.silence(&latent, "identity.json");
            }
            let ids = queue_to(&s, &mut app, &to(&others)).await;
            for id in ids[..before].iter().chain(&id).chain(&ids[before..]) {
                app.flush_message_apart(id).await.unwrap();
            }
        }
        let took_ms = drive_until(&s, &mut app, || carol.dispatch.received() == id).await;
        let bound_ms = TURN_MS + 2 * (READ_LIMIT_MS + TICK_MS);
        assert!(took_ms <= bound_ms, "looks up {looks_up}: {took_ms} ms");
        assert_eq!(s.reads_of(&carol.pubky), 2, "looks up: {looks_up}");
    }
}

/// The same for the look-up of a contact who writes: its second read is a whole one.
#[tokio::test]
async fn test_turns_look_up_cut_short_has_a_whole_read_next() {
    let (before, count) = (PEERS_ASKED_AT_ONCE / 2 + 8, 5 * PEERS_ASKED_AT_ONCE);
    let (s, mut app, latent, _) = known_contacts(0).await;
    let bob = s.w.bob.public();
    latent.slow_ms.lock().unwrap().insert(bob, 9_000);
    let senders = silent_senders(&s, &latent, count);
    for sender in &senders {
        app.keep_peer(&sender.pubky()).await.unwrap();
    }
    write_all(&s, &mut app, &senders[..before]).await;
    let seq = s.note(app.app_id());
    write_all(&s, &mut app, &senders[before..]).await;
    let reads = s.reads_of(&bob);
    let began_ms = s.w.clock.now_ms();
    let next_ms = began_ms + TURN_MS + 2 * (READ_LIMIT_MS + TICK_MS);
    drive_until(&s, &mut app, || s.w.clock.now_ms() >= next_ms).await;
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert_eq!(s.reads_of(&bob) - reads, 2);
}

/// The same while a message waits for the contact, whose Dispatch never answers. The read for that
/// message is cut short too, and the message goes by the document held. This says nothing about the
/// look-up, which has its whole read, so the app reads what the contact wrote.
#[tokio::test]
async fn test_turns_read_cut_short_for_a_message_ends_no_look_up() {
    let (before, count) = (PEERS_ASKED_AT_ONCE / 2 + 8, 5 * PEERS_ASKED_AT_ONCE);
    let (s, mut app, latent, _) = known_contacts(0).await;
    let bob = s.w.bob.public();
    latent.slow_ms.lock().unwrap().insert(bob, 9_000);
    let silent = Silent::new(s.peer.transport(), &s.w.clock);
    *silent.route.lock().unwrap() = Some("inbox");
    s.router.add(PEER_ORIGIN, Arc::new(silent));
    let senders = silent_senders(&s, &latent, count);
    for sender in &senders {
        app.keep_peer(&sender.pubky()).await.unwrap();
    }
    write_all(&s, &mut app, &senders[..before]).await;
    let id = queue_to(&s, &mut app, &[bob]).await;
    app.flush_message_apart(&id[0]).await.unwrap();
    let seq = s.note(app.app_id());
    write_all(&s, &mut app, &senders[before..]).await;
    let reads = s.reads_of(&bob);
    // The look-up has its first turn after that of the message, and so waits for more others.
    let next_ms = s.w.clock.now_ms() + 2 * TURN_MS + 3 * (READ_LIMIT_MS + TICK_MS);
    drive_until(&s, &mut app, || s.w.clock.now_ms() >= next_ms).await;
    assert!(app.messages_to_send().contains(&id[0]));
    let report = app.receive(None).await.unwrap();
    assert_eq!(received(&report.events), [seq]);
    assert_eq!(s.reads_of(&bob) - reads, 3);
}

/// A contact who answers at once, but not as fast as two messages need, has one of them in its
/// first turn. It is new work again by that, so the other goes behind the new work that waits,
/// and not behind all those who gave no answer last time.
#[tokio::test]
async fn test_turns_contact_that_took_a_message_is_new_work_again() {
    let later = 3 * PEERS_ASKED_AT_ONCE;
    let (s, mut app, latent, contacts) = known_contacts(later + PEERS_ASKED_AT_ONCE).await;
    let (silent_before, silent_now) = contacts.split_at(later);
    fail_all(&s, &mut app, silent_before).await;
    let carol = Contact::new(&s, "carol");
    carol.silent.slow_ms.store(600, Ordering::SeqCst);
    let ids = queue_to(&s, &mut app, &[carol.pubky; 2]).await;
    for id in &ids {
        app.flush_message_apart(id).await.unwrap();
    }
    for contact in silent_now {
        contact.silence(&latent, "inbox");
        let id = queue_to(&s, &mut app, &[contact.pubky]).await;
        app.flush_message_apart(&id[0]).await.unwrap();
    }
    let took_ms = drive_until(&s, &mut app, || carol.dispatch.received() == ids).await;
    assert!(took_ms > TURN_MS, "one turn was enough: {took_ms} ms");
    let bound_ms = 4 * (TURN_MS + TICK_MS);
    assert!(took_ms <= bound_ms, "{took_ms} ms");
}

/// Somebody's document is read for a first turn, and then the user acts on them, or a turn has time
/// for a whole read: neither shares the read that ends with the first turn. A whole one is shared,
/// also after a short turn took part in it.
#[tokio::test]
async fn test_turns_whole_read_shares_no_short_one() {
    for in_turn in [false, true] {
        let (s, mut app, latent, _) = known_contacts(0).await;
        let bob = s.w.bob.public();
        latent.slow_ms.lock().unwrap().insert(bob, 9_000);
        let reads = s.reads_of(&bob);
        let mut short = pin!(app.ask_identity(&bob, Some(TURN_MS)).ask());
        assert!(short.as_mut().now_or_never().is_none());
        let whole = if in_turn {
            app.ask_identity(&bob, Some(READ_LIMIT_MS))
        } else {
            let lookup = app.begin_identity_lookup(&bob, false).await.unwrap();
            lookup.ask.expect("a read")
        };
        let mut whole = pin!(whole.ask());
        assert!(whole.as_mut().now_or_never().is_none());
        let _in_short_turn = app.ask_identity(&bob, Some(TURN_MS));
        let shared = app.ask_identity(&bob, None);
        s.w.clock.advance_ms(TURN_MS);
        assert!(short.await.identity().unwrap().cut);
        s.w.clock.advance_ms(9_000 - TURN_MS);
        assert!(whole.await.identity().unwrap().copy.is_some());
        assert!(shared.ask().await.identity().unwrap().copy.is_some());
        assert_eq!(s.reads_of(&bob) - reads, 2, "{in_turn}");
    }
}

/// The user acts on a sender who is being looked up for a first turn, and leaves again at once:
/// that look-up is still out, so it isn't made a second time.
#[tokio::test]
async fn test_turns_sender_being_looked_up_is_not_asked_twice() {
    let (s, mut app, latent, _) = known_contacts(0).await;
    let bob = s.w.bob.public();
    let _out = whole_reads_out(&s, &mut app, &latent).await;
    latent.silent.lock().unwrap().insert(bob);
    s.note(app.app_id());
    app.receive(None).await.unwrap();
    let work = app.work_due().remove(0);
    assert_eq!(work.contact(), bob);
    let ask = app.peer_step(&work, None).await.unwrap().expect("a read");
    let mut out = pin!(ask.ask());
    assert!(out.as_mut().now_or_never().is_none());
    drop(app.begin_identity_lookup(&bob, false).await.unwrap());
    assert_eq!(app.work_due(), []);
}

/// A contact that moved has its document read again, and the host drops that read. The next turn
/// makes it again, so the message goes to the new address without another flush.
#[tokio::test]
async fn test_turns_dropped_read_of_a_document_in_doubt_is_made_again() {
    let (s, mut app, _, _) = known_contacts(0).await;
    let carol = Contact::new(&s, "carol");
    app.know(&carol.pubky).await;
    not_hosted(&carol);
    let next = Contact::at(&s, "carol", "https://next.example");
    let ids = queue_to(&s, &mut app, &[carol.pubky]).await;
    app.flush_outbox_apart().await.unwrap();
    let (work, ask) = lane_after(&mut app, &carol.pubky, 0).await;
    let answer = ask.ask().await;
    let reads = s.reads_of(&carol.pubky);
    drop(next_ask(&mut app, &work, answer).await.expect("the read"));
    drive(&mut app).await;
    assert_eq!(s.reads_of(&carol.pubky) - reads, 1);
    assert_eq!(next.dispatch.received(), ids);
}

/// Dropping a pending `drive_held` future mid-flight (for either lanes or senders) runs
/// `Held::drop` to clear `places.only`, immediately unlocking opposite-kind work and restoring
/// give-way fairness.
#[tokio::test]
async fn test_drive_held_cancellation_releases_only_and_restores_fairness() {
    use crate::app::peer::WorkKind;

    // 1. Cancel `drive_held(WorkKind::Lane)` via `flush_outbox()` while silent lanes are parked
    // and healthy sender work for Bob waits: dropping the future clears `places.only` and lets
    // Bob's sender lookup start and finish promptly.
    {
        let (s, mut app, latent, silent) = known_contacts(4).await;
        for contact in &silent {
            contact.silence(&latent, "inbox");
        }
        queue_to(&s, &mut app, &to(&silent)).await;
        let bob = s.w.bob.public();
        let seq = s.note(app.app_id());
        assert_eq!(app.receive(None).await.unwrap().senders_awaited, 1);
        let bob_reads = s.reads_of(&bob);

        {
            let mut held = pin!(app.flush_outbox());
            let parked = pin!(async {
                for _ in 0..1_024 {
                    if silent.iter().all(|contact| {
                        contact
                            .silent
                            .paths
                            .lock()
                            .unwrap()
                            .iter()
                            .filter(|path| path.rsplit('/').next() == Some("inbox"))
                            .count()
                            >= 2
                    }) {
                        return;
                    }
                    tokio::task::yield_now().await;
                }
                panic!("held lane driver never parked silent inbox requests");
            });
            assert!(matches!(
                select(held.as_mut(), parked).await,
                Either::Right(_)
            ));
            // With 60 free places, Bob stayed unasked only because `places.only == Some(Lane)`.
            assert_eq!(s.reads_of(&bob), bob_reads);
        }

        assert_eq!(app.places.only(), None);
        assert!(app.work_due().iter().any(|work| work.contact() == bob));
        let took_ms = drive_until(&s, &mut app, || s.reads_of(&bob) > bob_reads).await;
        assert!(took_ms <= TURN_MS + TICK_MS, "{took_ms} ms");
        assert_eq!(received(&app.receive(None).await.unwrap().events), [seq]);
    }

    // 2. Symmetrically cancel `drive_held(WorkKind::Sender)` while `PEERS_ASKED_AT_ONCE` silent
    // strangers fill all places and a healthy lane message to Bob waits: dropping the future
    // clears `places.only`, unlocks Bob's lane immediately, and give-way fairness delivers it.
    {
        let (s, mut app, latent, _) = known_contacts(0).await;
        let strangers = silent_senders(&s, &latent, PEERS_ASKED_AT_ONCE);
        write_all(&s, &mut app, &strangers).await;
        let bob = s.w.bob.public();
        let bob_id = app
            .queue(note_to_bob(&s, "after-sender-cancel"))
            .await
            .unwrap();
        app.flush_message_apart(&bob_id).await.unwrap();

        {
            let mut held = pin!(app.drive_held(WorkKind::Sender));
            let parked = pin!(async {
                for _ in 0..1_024 {
                    if latent.under_way.lock().unwrap().0 >= PEERS_ASKED_AT_ONCE {
                        return;
                    }
                    tokio::task::yield_now().await;
                }
                panic!("held sender driver never parked silent sender lookups");
            });
            assert!(matches!(
                select(held.as_mut(), parked).await,
                Either::Right(_)
            ));
            assert!(!s.peer.received().contains(&bob_id));
        }

        assert_eq!(app.places.only(), None);
        assert!(app.work_due().iter().any(|work| work.contact() == bob));
        let took_ms = drive_until(&s, &mut app, || s.peer.received().contains(&bob_id)).await;
        assert!(took_ms <= TURN_MS + TICK_MS, "{took_ms} ms");
    }
}
