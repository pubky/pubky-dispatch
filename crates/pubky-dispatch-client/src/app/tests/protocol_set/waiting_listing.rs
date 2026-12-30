//! A listing of the collections that waits for a scope key made for a renewed certificate. The
//! app looks for the renewal further on in its feed, and takes the entries it looked through
//! later, in their order (Dispatch wire 3.8 step 3, spec 8.2).

use pubky_dispatch_core::chain::{ChainTip, SignedHead};
use pubky_dispatch_core::ops::{KeyBundlePut, SignedOp};
use pubky_dispatch_core::records::{DAY_MS, RemovedApp, seal_bundle_parts};
use pubky_dispatch_core::sig::SignedDoc;

use super::super::shared_flows::list_renewal;
use super::*;
use crate::app::{Alarm, AppConfig, DOC_CACHE_MS, FEED_PAGES_PER_READ, ReceiveReport};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::transport::MockTransport;

const DENIED: [u8; 32] = [7; 32];

/// What the signer does while the app is closed: the data epoch rises to 2, and the app's
/// certificate is renewed, unless a variant says otherwise.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Signer {
    RisesThenRenews,
    RenewsThenRises,
    /// One renewal that takes `chat` away, which rises the epoch too (Dispatch spec 3.2).
    Reduces,
    /// As [`Self::RisesThenRenews`], for an app without `lists.read`, which the renewal adds.
    AddsLists,
    /// The renewal alone: the listing waits for the certificate, which the service lists by.
    Renews,
    /// The app reads the document that rises the epoch, but not its keys in time: the renewal's
    /// parts replace them, and the signer stops before it delivers the document that lists it.
    StopsRenewing,
}

/// An app of `tasks` and `chat` that was closed for a while.
struct Closed {
    p: Pair,
    transport: Arc<MockTransport>,
    me: [u8; 16],
    backup: AppBackup,
    renewed: AppCert,
    /// The `seq` of the item that owes the listing, if any, and of each `tasks` message sent
    /// while the app was closed.
    told: Vec<u64>,
}

/// Pages of three items, so that a few messages fill more than one.
fn config() -> AppConfig {
    AppConfig {
        page_size: 3,
        ..World::config()
    }
}

/// [`config`], a call's time spent from its start: a read asks for one page.
fn short() -> AppConfig {
    AppConfig {
        call_budget_ms: 0,
        ..config()
    }
}

/// `tasks` names a collection, and so does `chat` when `chat_lists`.
fn listing_pair(chat_lists: bool) -> Pair {
    let chat = if chat_lists {
        vec![scoped("chat.items", "chat")]
    } else {
        Vec::new()
    };
    Pair::with(
        Named {
            collections: vec![scoped("tasks.items", "tasks")],
            ..named("tasks")
        },
        Named {
            collections: chat,
            ..named("chat")
        },
    )
}

/// The signer stores the keys of `cert`'s app for a range of data epochs.
fn store_parts(p: &Pair, cert: &AppCert, first: u64, last: u64) {
    let keyed = |scope: &str| ["tasks", "chat"].contains(&scope);
    for part in seal_bundle_parts(&p.w.alice, cert, first, last, &keyed).unwrap() {
        p.w.dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: cert.app_id(),
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
}

impl Closed {
    /// The app read once and closed. A `missed` item owes a listing when `missed`. The signer's
    /// first step comes after `waiting` messages with a block among them, and the second after
    /// as many messages again.
    async fn new(p: Pair, signer: Signer, missed: bool, waiting: usize) -> Self {
        let lists: &[Permission] = match signer {
            Signer::AddsLists => &[],
            _ => &[Permission::ListsRead],
        };
        let request = p.approve("wallet", lists);
        let mut app = App::join(p.env(), p.set(), config(), request)
            .await
            .unwrap();
        let (me, cert) = (app.app_id(), app.cert().clone());
        app.receive_known(None).await.unwrap();
        let backup = app.backup().await.unwrap();
        drop(app);
        let mut told = Vec::new();
        if missed {
            let now = p.w.clock.now_ms();
            told.push(p.w.dispatch.push_missed(1, now, now));
        }
        let blocker = p.w.other_app("blocker", &[Permission::ListsManage]);
        let wait = |told: &mut Vec<u64>| {
            told.extend((0..waiting).map(|_| p.send(me, "tasks.item")));
        };
        let store = |cert: &AppCert, first: u64, last: u64| store_parts(&p, cert, first, last);
        let rise = |cert: &AppCert| {
            store(cert, 2, 2);
            p.w.next_doc(|body| body.data_epoch = 2);
        };
        let renew = |scopes: &[&str], epoch: u64| {
            p.w.clock.advance_ms(1_000);
            let permissions: &[Permission] = match signer {
                Signer::AddsLists => &[Permission::ListsRead, Permission::ReplyAdd],
                _ => cert.permissions(),
            };
            let spec = AppSpec::new(scopes).with_permissions(permissions);
            let now = p.w.clock.now_ms();
            let renewed = issue_cert(&p.w.alice, &app_keys("wallet"), &spec, now).unwrap();
            p.w.dispatch
                .signer_op(OpKind::CertPut {
                    target_app_id: me,
                    cert: renewed.signed().clone(),
                })
                .unwrap();
            store(&renewed, 1, epoch);
            if signer != Signer::StopsRenewing {
                p.w.next_doc(|body| {
                    body.data_epoch = epoch;
                    list_renewal(body, &cert, &renewed, None);
                });
            }
            renewed
        };
        wait(&mut told);
        if waiting > 0 {
            let deny = OpKind::DenyPut { pubky: DENIED };
            p.w.dispatch.app_op(&blocker, deny).unwrap();
        }
        let both = ["tasks", "chat"];
        let renewed = match signer {
            Signer::RisesThenRenews | Signer::AddsLists => {
                rise(&cert);
                wait(&mut told);
                renew(&both, 2)
            }
            Signer::RenewsThenRises => {
                let renewed = renew(&both, 1);
                wait(&mut told);
                rise(&renewed);
                renewed
            }
            Signer::Reduces => renew(&["tasks"], 2),
            Signer::Renews => renew(&both, 1),
            Signer::StopsRenewing => {
                rise(&cert);
                p.w.dispatch.fail_next(Fault::Unreachable {
                    path: "/keys".into(),
                    after: 0,
                });
                let app = App::load(p.env(), p.set(), config(), me).await;
                app.unwrap().refresh_identity().await.unwrap_err();
                wait(&mut told);
                renew(&both, 2)
            }
        };
        let transport = p.w.dispatch.transport();
        Self {
            p,
            transport,
            me,
            backup,
            renewed,
            told,
        }
    }

    async fn load(&self, config: AppConfig) -> App {
        self.load_on(Arc::clone(&self.p.store) as Arc<dyn StateStore>, config)
            .await
    }

    async fn load_on(&self, store: Arc<dyn StateStore>, config: AppConfig) -> App {
        let transport = Arc::clone(&self.transport) as Arc<dyn crate::transport::Transport>;
        let env = self.p.w.signer.env_with(store, transport);
        App::load(env, self.p.set(), config, self.me).await.unwrap()
    }

    /// Read until the app holds the renewed certificate and owes no listing, and a read leaves
    /// nothing for the next. No read asks for more pages than one may, whoever asks.
    async fn settle(&self, app: &mut App, case: &str) -> Vec<AppEvent> {
        let mut events = Vec::new();
        for _ in 0..20 {
            let from = self.sent();
            let report = app.receive_known(None).await.unwrap();
            let pages = self.pages(from);
            assert!(
                pages.len() <= FEED_PAGES_PER_READ as usize,
                "{case}: {pages:?}"
            );
            events.extend(report.events);
            let renewed = app.cert().hash() == self.renewed.hash();
            if renewed && !report.more && !app.listing_owed().await.unwrap() {
                return events;
            }
        }
        panic!("{case}: {events:?}");
    }

    /// The app holds the renewed certificate and epoch 2's keys, and took every item it was
    /// closed for once and in order, then `after`, sent now.
    async fn check_current(&self, app: &mut App, case: &str) {
        let after = self.p.send(self.me, "tasks.item");
        while app.receive_known(None).await.unwrap().more {}
        assert_eq!(app.cert().hash(), self.renewed.hash(), "{case}");
        assert_eq!(app.keys_through(), 2, "{case}");
        let mut told = self.told.clone();
        told.push(after);
        assert_eq!(*self.p.tasks.taken.lock().unwrap(), told, "{case}");
        assert!(app.cursor().seq >= after, "{case}");
        assert!(!app.listing_owed().await.unwrap(), "{case}");
    }

    /// The `after` of each feed page asked for since request `from`.
    fn pages(&self, from: usize) -> Vec<String> {
        let requests = self.transport.requests();
        requests[from..]
            .iter()
            .filter_map(|request| {
                let (path, query) = request.path_and_query.split_once('?')?;
                path.ends_with("/feed").then(|| {
                    let after = query.split('&').find(|part| part.starts_with("after="));
                    after.unwrap_or_default().to_owned()
                })
            })
            .collect()
    }

    /// A head at `seq` that no chain item of the service has.
    fn head(&self, seq: u64) -> SignedHead {
        let inner = self.p.w.dispatch.lock();
        let tip = ChainTip {
            seq,
            chain_hash: [0x55; 32],
            ..inner.tip
        };
        SignedHead::sign(&inner.service, &inner.identity.public(), &tip)
    }

    fn sent(&self) -> usize {
        self.transport.requests().len()
    }
}

fn waits(report: &ReceiveReport) -> bool {
    let waits = |event: &AppEvent| matches!(event, AppEvent::ListingWaitsForKey);
    report.events.iter().any(waits)
}

/// An app restored from a backup older than a renewal and an epoch rise, with nothing else in
/// its feed: its first read knows both from the directory, and the listing it owes waits for
/// the key before any page of the feed.
#[tokio::test]
async fn test_waiting_listing_after_a_restore_finds_the_renewal() {
    for signer in [Signer::RisesThenRenews, Signer::RenewsThenRises] {
        let case = format!("{signer:?}");
        let c = Closed::new(listing_pair(true), signer, false, 0).await;
        let mut app = App::restore(c.p.fresh_env(), c.p.set(), config(), &c.backup)
            .await
            .unwrap();
        let report = app.receive_known(None).await.unwrap();
        assert!(!waits(&report), "{case}: {report:?}");
        c.check_current(&mut app, &case).await;
    }
}

/// An app that owes a listing for a `missed` item, the renewal more than a read's pages on.
/// A block before the renewal holds every protocol until the listing is made, also `chat`
/// where it lists nothing (Dispatch spec 8.3).
#[tokio::test]
async fn test_waiting_listing_finds_the_renewal_past_the_page() {
    for (signer, chat_lists) in [
        (Signer::RisesThenRenews, true),
        (Signer::RenewsThenRises, true),
        (Signer::RisesThenRenews, false),
    ] {
        let case = format!("{signer:?}, chat lists {chat_lists}");
        let c = Closed::new(listing_pair(chat_lists), signer, true, 9).await;
        let mut app = c.load(config()).await;
        c.settle(&mut app, &case).await;
        c.check_current(&mut app, &case).await;
        // Both protocols took the `missed` item and the block once too.
        assert_eq!(*c.p.chat.missed.lock().unwrap(), c.told[..1], "{case}");
        for protocol in [&c.p.tasks, &c.p.chat] {
            assert_eq!(*protocol.denies.lock().unwrap(), [DENIED], "{case}");
        }
    }
}

/// The renewal takes a scope away: the service cut off the app's receive keys, so nobody can
/// send to it, and takes a new one only under the renewed certificate (Dispatch wire 6.2). The
/// app takes that one, no read fails on the refused key, and messages reach it again.
#[tokio::test]
async fn test_waiting_listing_past_a_reduction_receives_again() {
    let c = Closed::new(listing_pair(true), Signer::Reduces, true, 5).await;
    let refused = c.p.w.dispatch.send(
        &c.p.w.bob,
        &c.p.w.bob_keys,
        &c.p.w.bob_cert,
        "tasks.item",
        json!({}),
        &[c.me],
    );
    assert!(refused.is_err());
    let mut app = c.load(config()).await;
    c.settle(&mut app, "reduced").await;
    c.check_current(&mut app, "reduced").await;
}

/// A renewal a protocol refuses is looked for once in [`DOC_CACHE_MS`], not at every read, also
/// by reads whose time is spent before the look ends, and at once after a load, where an
/// updated app may accept it.
#[tokio::test]
async fn test_waiting_listing_looks_for_a_refused_renewal_at_intervals() {
    for config in [config(), short()] {
        let case = format!("budget {}", config.call_budget_ms);
        let c = Closed::new(listing_pair(true), Signer::RisesThenRenews, true, 5).await;
        let mut app = c.load(config.clone()).await;
        *c.p.tasks.refuse_cert.lock().unwrap() = true;
        // This read reaches the `missed` item, which owes the listing from then on.
        app.receive_known(None).await.unwrap();
        let mut pages = Vec::new();
        for wait in [1_000, 1_000, DOC_CACHE_MS, 1_000] {
            c.p.w.clock.advance_ms(wait);
            let from = c.sent();
            let mut reads = 0;
            let last = loop {
                let report = app.receive_known(None).await.unwrap();
                reads += 1;
                assert!(reads < 20, "{case}");
                if !report.more {
                    break report;
                }
            };
            assert!(waits(&last), "{case}: {last:?}");
            pages.push(c.pages(from).len());
        }
        assert!(pages[0] > 1 && pages[2] > 1, "{case}: {pages:?}");
        assert_eq!((pages[1], pages[3]), (0, 0), "{case}: {pages:?}");
        assert!(c.p.tasks.taken.lock().unwrap().len() <= 1, "{case}");
        drop(app);
        *c.p.tasks.refuse_cert.lock().unwrap() = false;
        let mut app = c.load(config).await;
        c.check_current(&mut app, &case).await;
    }
}

/// The parts are for a renewal that the app's `identity.json` doesn't list, or go past the epoch
/// after its own, and nothing the app reads brings a newer one while the listing waits. It asks
/// for one once in [`DOC_CACHE_MS`], at the next read again if it got no answer, and goes on from
/// there (Dispatch wire 3.5 "Reading").
#[tokio::test]
async fn test_waiting_listing_asks_for_the_document_its_key_parts_are_made_for() {
    for renews in [true, false] {
        let case = format!("renews {renews}");
        let c = Closed::new(listing_pair(true), Signer::StopsRenewing, true, 5).await;
        let mut app = c.load(config()).await;
        // This read reaches the `missed` item, which owes the listing from then on.
        app.receive_known(None).await.unwrap();
        let former = app.cert().clone();
        let mut asked = Vec::new();
        c.p.w.dispatch.fail_next(Fault::Unreachable {
            path: "/directory".into(),
            after: 0,
        });
        for (read, wait) in [1_000, 1_000, 1_000, DOC_CACHE_MS, 1_000]
            .into_iter()
            .enumerate()
        {
            c.p.w.clock.advance_ms(wait);
            let from = c.sent();
            match app.receive_known(None).await {
                Err(error) => assert!(read == 0 && error.refused_or_failed(), "{case}: {error}"),
                Ok(report) => {
                    assert!(read > 0 && waits(&report), "{case}: {report:?}");
                    assert!(!report.more, "{case}: {report:?}");
                }
            }
            let requests = c.transport.requests();
            let directory = |path: &str| path.split('?').next().unwrap().ends_with("/directory");
            let requests = requests[from..].iter();
            asked.push(requests.filter(|r| directory(&r.path_and_query)).count());
        }
        assert_eq!(asked, [1, 1, 0, 1, 0], "{case}");
        c.p.w.clock.advance_ms(DOC_CACHE_MS);
        if renews {
            c.p.w
                .next_doc(|body| list_renewal(body, &former, &c.renewed, None));
            c.settle(&mut app, &case).await;
            c.check_current(&mut app, &case).await;
        } else {
            // The full bundle the app asked for, two epochs later.
            store_parts(&c.p, &former, 1, 4);
            c.p.w.next_doc(|body| body.data_epoch = 4);
            read(&mut app, 4).await;
            assert_eq!(app.keys_through(), 4, "{case}");
            assert_eq!(*c.p.tasks.taken.lock().unwrap(), c.told, "{case}");
        }
    }
}

/// The signer prepares a move while the listing waits. The walk doesn't come to the page that
/// shows the freeze, and an app that writes nothing meanwhile gets no `410 moved`: the look notes
/// it (Dispatch spec 12.5 step 2). Shown again by the service the app moved to, it moves nothing,
/// and no other read is asked for because of it.
#[tokio::test]
async fn test_waiting_listing_notes_a_freeze_the_look_shows() {
    use super::super::providers::{NEXT, Router, freeze_for, next_key, publish_at};
    for signer in [Signer::Renews, Signer::RisesThenRenews] {
        let c = Closed::new(listing_pair(true), signer, true, 9).await;
        let router = Router::of(&c.p.w);
        let store = Arc::clone(&c.p.store) as Arc<dyn StateStore>;
        let env = router.env(&c.p.w, store);
        let mut app = App::load(env, c.p.set(), short(), c.me).await.unwrap();
        read(&mut app, 2).await;
        let key = next_key();
        let freeze = freeze_for(&c.p.w, &key, 2);
        c.p.w.dispatch.freeze(&freeze).unwrap();
        let next = c.p.w.dispatch.import_into(key.to_bytes());
        router.add(NEXT, &next);
        let report = app.receive_known(None).await.unwrap();
        assert!(report.events.contains(&AppEvent::Moved), "{report:?}");
        assert!(report.more, "{report:?}");
        if signer == Signer::Renews {
            // The service refuses the listing itself, so each read asks for another until it is made.
            continue;
        }

        let inbox = freeze.next().clone();
        publish_at(&c.p.w, &next, inbox, 2, None);
        next.fail_next(Fault::Unreachable {
            path: "/feed".into(),
            after: 0,
        });
        app.receive_known(None).await.unwrap_err();
        assert_eq!(app.state.meta.generation, 2);
        assert_ne!(app.cert().hash(), c.renewed.hash());
        next.lock().frozen = Some(freeze.signed().clone());
        let report = app.receive_known(None).await.unwrap();
        assert!(!report.events.contains(&AppEvent::Moved), "{report:?}");
        assert!(!report.more, "{report:?}");
    }
}

/// The look goes on where a read's time or a failed request stopped it, page by page, and
/// hands nothing over meanwhile. A read that can't store the certificate it found fails, and
/// doesn't ask to be made again at once.
#[tokio::test]
async fn test_waiting_listing_goes_on_looking_at_the_next_read() {
    let c = Closed::new(listing_pair(true), Signer::RisesThenRenews, true, 9).await;
    let store = Arc::new(FaultStore::new(
        Arc::clone(&c.p.store) as Arc<dyn StateStore>,
        StoreFault::None,
    ));
    let mut app = c
        .load_on(Arc::clone(&store) as Arc<dyn StateStore>, short())
        .await;
    app.receive_known(None).await.unwrap();
    let (cursor, taken) = (app.cursor(), c.p.tasks.taken.lock().unwrap().clone());
    let from = c.sent();
    store.fail_put_once(crate::app::state::key::CERT.as_bytes());
    let (mut reads, mut failed) = (0, 0);
    while app.cert().hash() != c.renewed.hash() {
        assert_eq!(app.cursor(), cursor);
        assert_eq!(*c.p.tasks.taken.lock().unwrap(), taken);
        if reads == 2 {
            c.p.w.dispatch.fail_next(Fault::Unreachable {
                path: "/feed".into(),
                after: 0,
            });
        }
        match app.receive_known(None).await {
            Ok(report) => assert!(report.more && reads != 2),
            Err(_) => failed += 1,
        }
        reads += 1;
        assert!(reads < 20);
    }
    let pages = c.pages(from);
    let mut once = pages.clone();
    once.dedup();
    // Only the page that failed, and the one whose certificate wasn't stored, were asked for
    // twice.
    assert!(once.len() > 5, "{pages:?}");
    assert_eq!((failed, once.len() + 2), (2, pages.len()), "{pages:?}");
    c.check_current(&mut app, "short reads").await;
}

/// A search that an earlier build kept names no last chain item: the look begins again at the
/// cursor, and what it finds past it raises no alarm.
#[tokio::test]
async fn test_waiting_listing_begins_again_without_the_last_item_it_verified() {
    let c = Closed::new(listing_pair(true), Signer::RisesThenRenews, true, 9).await;
    let mut app = c.load(short()).await;
    read(&mut app, 6).await;
    let key = "record_reader_renewal";
    let mut kept: Value = app.reader().get(key).await.unwrap().unwrap();
    // The look passed a chain item that the walk didn't.
    let walked = app.state.chain.as_ref().unwrap().verified_seq();
    assert!(kept["verified"]["seq"].as_u64().unwrap() > walked);
    kept.as_object_mut().unwrap().remove("verified").unwrap();
    let mut tx = app.tx().unwrap();
    tx.put(key, &kept).unwrap();
    app.commit(tx).await.unwrap();
    drop(app);
    let mut app = c.load(config()).await;
    c.settle(&mut app, "begun again").await;
    c.check_current(&mut app, "begun again").await;
}

/// The look leaves the walk where it was: an app closed in the middle of it takes what came
/// before and after, with no alarm. Where the service dropped the stubs behind a checkpoint
/// meanwhile, before or after the last item the look verified, the walk still finds the gap,
/// which owes the protocols the deny list (Dispatch spec 8.3).
#[tokio::test]
async fn test_waiting_listing_leaves_the_walk_its_gap() {
    for (dropped, looked) in [(false, 4), (true, 1), (true, 4)] {
        let case = format!("stubs dropped {dropped}, pages looked at {looked}");
        let c = Closed::new(listing_pair(true), Signer::RisesThenRenews, true, 5).await;
        let mut app = c.load(short()).await;
        read(&mut app, 1 + looked).await;
        assert_ne!(app.cert().hash(), c.renewed.hash(), "{case}");
        // The join's own reading of the deny list is told as one too.
        let joined = c.p.chat.gaps.lock().unwrap().len();
        let kept: Value = app
            .reader()
            .get("record_reader_renewal")
            .await
            .unwrap()
            .unwrap();
        let verified = kept["verified"]["seq"].as_u64().unwrap();
        let cursor = app.cursor().seq;
        drop(app);
        if dropped {
            // Old enough, everything up to the block goes.
            c.p.w.clock.advance_ms(31 * DAY_MS);
            let mut inner = c.p.w.dispatch.lock();
            let block = c.told[5] + 1;
            let tip = *inner.tips.iter().find(|tip| tip.seq == block).unwrap();
            assert!(cursor < block, "{case}");
            assert_eq!(verified >= block, looked == 4, "{case}");
            let owner = inner.identity.public();
            inner.checkpoint = Some(SignedHead::sign(&inner.service, &owner, &tip));
            inner.dropped_through = block;
        }
        let late = c.p.w.other_app("late", &[Permission::ListsManage]);
        let deny = OpKind::DenyPut { pubky: [8; 32] };
        c.p.w.dispatch.app_op(&late, deny).unwrap();
        let mut told = c.told.clone();
        told.push(c.p.send(c.me, "tasks.item"));
        let mut app = c.load(config()).await;
        let events = c.settle(&mut app, &case).await;
        assert_eq!(app.alarm(), None, "{case}");
        let unverified = |event: &AppEvent| matches!(event, AppEvent::ContinuityUnverified { .. });
        assert_eq!(events.iter().any(unverified), dropped, "{case}: {events:?}");
        for protocol in [&c.p.tasks, &c.p.chat] {
            let gaps = protocol.gaps.lock().unwrap().clone();
            let expected = joined + usize::from(dropped);
            assert_eq!(gaps.len(), expected, "{case}: {gaps:?}");
            assert!(gaps.iter().all(|(_, list_read)| *list_read), "{case}");
        }
        assert_eq!(*c.p.tasks.taken.lock().unwrap(), told, "{case}");
    }
}

/// The look reads pages before the end of the walk's last one, which the walk may take again
/// from memory: a later head inside that one still counts against it (Dispatch wire 7.4.4).
#[tokio::test]
async fn test_waiting_listing_leaves_the_reach_of_the_walks_page() {
    let c = Closed::new(listing_pair(true), Signer::RisesThenRenews, true, 9).await;
    let last = c.p.send(c.me, "tasks.item");
    let one_page = AppConfig {
        call_budget_ms: 0,
        ..World::config()
    };
    let mut app = c.load(one_page).await;
    // The page reaches past the last chain item. The read stops at its `missed` item.
    app.receive_known(None).await.unwrap();
    app.config = config();
    let from = c.sent();
    app.receive_known(None).await.unwrap();
    assert_eq!(c.pages(from).len(), FEED_PAGES_PER_READ as usize);
    assert_ne!(app.cert().hash(), c.renewed.hash());
    let reads = app.client.own_reads.clone().unwrap();
    let before = reads.contradictions();
    reads.note_head(&c.head(last));
    assert_eq!(reads.contradictions(), before + 1);
}

/// A page the look reads that shows another history than the app knows, or an operation other
/// than its stub names, is a rollback, as on the walk, and the certificate on it isn't taken
/// (Dispatch spec 10.1, wire 7.4.4).
#[tokio::test]
async fn test_waiting_listing_raises_a_rollback_the_look_shows() {
    for (restored, forked) in [(false, true), (false, false), (true, true), (true, false)] {
        let case = format!("restored {restored}, forked {forked}");
        let c = Closed::new(listing_pair(true), Signer::Reduces, true, 5).await;
        // One page of the look shows everything.
        let mut app = if restored {
            App::restore(c.p.fresh_env(), c.p.set(), World::config(), &c.backup)
                .await
                .unwrap()
        } else {
            c.load(short()).await.receive_known(None).await.unwrap();
            c.load(World::config()).await
        };
        let (member, value) = if forked {
            let forked = c.head(c.p.w.dispatch.tip_seq());
            ("head", forked.to_value())
        } else {
            // The renewal and the operation after it change places.
            let mut items = c.p.w.dispatch.shown(c.me);
            items.retain(|item| item["seq"].as_u64().unwrap() > app.cursor().seq);
            let renews = |item: &Value| {
                let signed = serde_json::from_value::<SignedDoc>(item["item"].clone());
                signed.is_ok_and(|signed| {
                    SignedOp::peek(&signed)
                        .is_ok_and(|op| matches!(op.body().kind, OpKind::CertPut { .. }))
                })
            };
            let at = items.iter().position(renews).unwrap();
            assert_eq!(items[at + 1]["item_type"], "op");
            let (renewal, next) = (items[at]["item"].take(), items[at + 1]["item"].take());
            (items[at]["item"], items[at + 1]["item"]) = (next, renewal);
            ("items", json!(items))
        };
        c.p.w.dispatch.fail_next(Fault::Replace {
            path: "/feed".into(),
            member: member.into(),
            value,
        });
        let read = app.receive_known(None).await;
        assert!(
            matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))),
            "{case}: {read:?}"
        );
        assert_ne!(app.cert().hash(), c.renewed.hash(), "{case}");
    }
}

/// The service's clock goes on from one answer of the look to the next: wherever the app stops,
/// the time it kept is no earlier than the one before, or it would miss a service set back
/// (Dispatch spec 10.1).
#[tokio::test]
async fn test_waiting_listing_never_takes_the_service_time_back() {
    for restored in [false, true] {
        let mut kept = 0;
        for commits in 1.. {
            let mut c = Closed::new(listing_pair(true), Signer::Reduces, true, 5).await;
            let (dispatch, clock) = (Arc::clone(&c.p.w.dispatch), Arc::clone(&c.p.w.clock));
            c.transport = Arc::new(MockTransport::with_handler(move |request| {
                clock.advance_ms(1_000);
                dispatch.handle(request)
            }));
            let inner: Arc<dyn StateStore> = if restored {
                let inner = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
                let env = c.p.w.env_on(Arc::clone(&inner));
                let app = App::restore(env, c.p.set(), config(), &c.backup).await;
                drop(app.unwrap());
                inner
            } else {
                Arc::clone(&c.p.store) as Arc<dyn StateStore>
            };
            // Loading commits too.
            let store = Arc::new(FaultStore::new(
                Arc::clone(&inner),
                StoreFault::StopAfter(commits + 5),
            ));
            let mut app = c
                .load_on(Arc::clone(&store) as Arc<dyn StateStore>, config())
                .await;
            for _ in 0..10 {
                let read = app.receive_known(None).await;
                if read.is_err() || app.cert().hash() == c.renewed.hash() {
                    break;
                }
            }
            let taken = app.cert().hash() == c.renewed.hash() && !store.stopped();
            drop(app);
            let app = c.load_on(inner, config()).await;
            let time = app.highest_service_time().unwrap();
            assert!(time >= kept, "restored {restored}, commits {commits}");
            kept = time;
            if taken {
                break;
            }
        }
    }
}

/// The renewal adds `lists.read`. The app passed the block as a stub, so the protocols are told
/// of a gap in the deny list, with the list, before any message (Dispatch spec 8.3).
#[tokio::test]
async fn test_waiting_listing_tells_the_deny_gap_a_renewal_owes_first() {
    let c = Closed::new(listing_pair(true), Signer::AddsLists, true, 5).await;
    let mut app = c.load(config()).await;
    c.settle(&mut app, "adds lists.read").await;
    c.check_current(&mut app, "adds lists.read").await;
    for protocol in [&c.p.tasks, &c.p.chat] {
        let gaps = protocol.gaps.lock().unwrap().clone();
        assert!(
            matches!(gaps[..], [(at, true)] if at < c.told[1]),
            "{gaps:?}, messages from {}",
            c.told[1]
        );
    }
}

/// The look's directory read is the first to show that the app was removed: the read stops there
/// and asks for no page, also where `chat`, which lists nothing, could go on, and for no key of
/// the epoch that began with the removal (Dispatch spec 12.2).
#[tokio::test]
async fn test_waiting_listing_stops_where_the_look_finds_the_app_removed() {
    let c = Closed::new(listing_pair(false), Signer::RisesThenRenews, true, 9).await;
    let mut app = c.load(short()).await;
    // The first read reaches the `missed` item, which owes the listing from then on, and the
    // second begins the look.
    read(&mut app, 2).await;
    assert_ne!(app.cert().hash(), c.renewed.hash());
    let cursor = app.cursor();
    let mut body = c.p.w.dispatch.identity_doc().unwrap().body().clone();
    body.version += 1;
    body.apps.retain(|listed| listed.app_id != c.me);
    body.removed.push(RemovedApp {
        app_id: c.me,
        distrust_from: START,
    });
    body.data_epoch += 1;
    let removed = IdentityDoc::sign(&c.p.w.alice, body).unwrap();
    c.p.w.dispatch.fail_next(Fault::Replace {
        path: "/directory".into(),
        member: "identity".into(),
        value: serde_json::to_value(removed.signed()).unwrap(),
    });
    let from = c.sent();
    let report = app.receive_known(None).await.unwrap();
    assert!(report.stopped, "{report:?}");
    assert!(report.events.contains(&AppEvent::Removed), "{report:?}");
    let requests = c.transport.requests();
    let last = &requests[from..].last().unwrap().path_and_query;
    assert!(last.contains("/directory"), "nothing after it: {last}");
    assert!(c.pages(from).is_empty());
    assert_eq!(app.cursor(), cursor);
}
