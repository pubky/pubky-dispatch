//! A listing of the collections that waits for a scope key made for a renewed certificate. The
//! app looks for the renewal further on in its feed, and takes the entries it looked through
//! later, in their order (Dispatch wire 3.8 step 3, spec 8.2).

use pubky_dispatch_core::ops::KeyBundlePut;
use pubky_dispatch_core::records::{RemovedApp, seal_bundle_parts};

use super::super::shared_flows::list_renewal;
use super::*;
use crate::app::{AppConfig, DOC_CACHE_MS, ReceiveReport};
use crate::transport::MockTransport;

const DENIED: [u8; 32] = [7; 32];

/// What the signer does while the app is closed: the data epoch rises to 2, and the app's
/// certificate is renewed.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Signer {
    RisesThenRenews,
    RenewsThenRises,
    /// One renewal that takes `chat` away, which rises the epoch too (Dispatch spec 3.2).
    Reduces,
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

impl Closed {
    /// The app read once and closed. A `missed` item owes a listing when `missed`. The signer's
    /// first step comes after `waiting` messages with a block among them, and the second after
    /// as many messages again.
    async fn new(p: Pair, signer: Signer, missed: bool, waiting: usize) -> Self {
        let request = p.approve("wallet", &[Permission::ListsRead]);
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
        let store = |cert: &AppCert, first: u64, last: u64| {
            let keyed = |scope: &str| ["tasks", "chat"].contains(&scope);
            for part in seal_bundle_parts(&p.w.alice, cert, first, last, &keyed).unwrap() {
                p.w.dispatch
                    .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                        target_app_id: me,
                        bundle: part.bundle,
                        first_epoch: part.first_epoch,
                        last_epoch: part.last_epoch,
                    }))
                    .unwrap();
            }
        };
        let rise = |cert: &AppCert| {
            store(cert, 2, 2);
            p.w.next_doc(|body| body.data_epoch = 2);
        };
        let renew = |scopes: &[&str], epoch: u64| {
            p.w.clock.advance_ms(1_000);
            let spec = AppSpec::new(scopes).with_permissions(cert.permissions());
            let now = p.w.clock.now_ms();
            let renewed = issue_cert(&p.w.alice, &app_keys("wallet"), &spec, now).unwrap();
            p.w.dispatch
                .signer_op(OpKind::CertPut {
                    target_app_id: me,
                    cert: renewed.signed().clone(),
                })
                .unwrap();
            store(&renewed, 1, epoch);
            p.w.next_doc(|body| {
                body.data_epoch = epoch;
                list_renewal(body, &cert, &renewed, None);
            });
            renewed
        };
        wait(&mut told);
        if waiting > 0 {
            let deny = OpKind::DenyPut { pubky: DENIED };
            p.w.dispatch.app_op(&blocker, deny).unwrap();
        }
        let both = ["tasks", "chat"];
        let renewed = match signer {
            Signer::RisesThenRenews => {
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
        let store = Arc::clone(&self.p.store) as Arc<dyn StateStore>;
        let transport = Arc::clone(&self.transport) as Arc<dyn crate::transport::Transport>;
        let env = self.p.w.signer.env_with(store, transport);
        App::load(env, self.p.set(), config, self.me).await.unwrap()
    }

    /// The app holds the renewed certificate and epoch 2's keys, and took every item it was
    /// closed for once and in order, then `after`, sent now.
    async fn check_current(&self, app: &mut App, case: &str) {
        let after = self.p.send(self.me, "tasks.item");
        app.receive_known(None).await.unwrap();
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

/// An app that owes a listing for a `missed` item, the renewal more than a page further on.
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
        let c = Closed::new(listing_pair(chat_lists), signer, true, 5).await;
        let mut app = c.load(config()).await;
        let mut reads = 0;
        while app.receive_known(None).await.unwrap().more || app.cert().hash() != c.renewed.hash() {
            reads += 1;
            assert!(reads < 10, "{case}");
        }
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
    let mut reads = 0;
    while app.receive_known(None).await.unwrap().more || app.cert().hash() != c.renewed.hash() {
        reads += 1;
        assert!(reads < 10);
    }
    c.check_current(&mut app, "reduced").await;
}

/// A renewal a protocol refuses is looked for once in [`DOC_CACHE_MS`], not at every read, and
/// at once after a load, where an updated app may accept it.
#[tokio::test]
async fn test_waiting_listing_looks_for_a_refused_renewal_at_intervals() {
    let c = Closed::new(listing_pair(true), Signer::RisesThenRenews, true, 5).await;
    let mut app = c.load(config()).await;
    *c.p.tasks.refuse_cert.lock().unwrap() = true;
    // This read reaches the `missed` item, which owes the listing from then on.
    app.receive_known(None).await.unwrap();
    let mut pages = Vec::new();
    for wait in [1_000, 1_000, DOC_CACHE_MS, 1_000] {
        c.p.w.clock.advance_ms(wait);
        let from = c.sent();
        let report = app.receive_known(None).await.unwrap();
        assert!(waits(&report), "{report:?}");
        pages.push(c.pages(from).len());
    }
    assert!(pages[0] > 1 && pages[2] > 1, "{pages:?}");
    assert_eq!((pages[1], pages[3]), (0, 0), "{pages:?}");
    assert!(c.p.tasks.taken.lock().unwrap().len() <= 1);
    drop(app);
    *c.p.tasks.refuse_cert.lock().unwrap() = false;
    let mut app = c.load(config()).await;
    app.receive_known(None).await.unwrap();
    c.check_current(&mut app, "accepted").await;
}

/// The look goes on where a read's time or a failed request stopped it, page by page, and
/// hands nothing over meanwhile.
#[tokio::test]
async fn test_waiting_listing_goes_on_looking_at_the_next_read() {
    let c = Closed::new(listing_pair(true), Signer::RisesThenRenews, true, 9).await;
    let mut app = c.load(short()).await;
    app.receive_known(None).await.unwrap();
    let (cursor, taken) = (app.cursor(), c.p.tasks.taken.lock().unwrap().clone());
    let from = c.sent();
    let mut reads = 0;
    while app.cert().hash() != c.renewed.hash() {
        assert_eq!(app.cursor(), cursor);
        assert_eq!(*c.p.tasks.taken.lock().unwrap(), taken);
        let fails = reads == 2;
        if fails {
            c.p.w.dispatch.fail_next(Fault::Unreachable {
                path: "/feed".into(),
                after: 0,
            });
        }
        assert_eq!(app.receive_known(None).await.is_err(), fails);
        reads += 1;
        assert!(reads < 20);
    }
    let pages = c.pages(from);
    let mut once = pages.clone();
    once.dedup();
    // Only the page that failed was asked for twice.
    assert!(once.len() > 5, "{pages:?}");
    assert_eq!(once.len() + 1, pages.len(), "{pages:?}");
    while app.receive_known(None).await.unwrap().more {}
    c.check_current(&mut app, "short reads").await;
}

/// The look's directory read is the first to show that the app was removed: the read stops there
/// and asks for no page, also where `chat`, which lists nothing, could go on.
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
    assert!(c.pages(from).is_empty());
    assert_eq!(app.cursor(), cursor);
}
