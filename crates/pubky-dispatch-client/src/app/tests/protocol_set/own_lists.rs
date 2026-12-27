//! The gap of the app's own list read, told from that read's answer (Dispatch spec 8.3).

use super::*;
use crate::app::admission::LISTS_AT;
use crate::app::claims::STUB_SEEN;
use crate::app::feed::DENY_GAP;
use crate::store::{Fault as StoreFault, FaultStore};
use crate::transport::{MockTransport, Transport};

const X: [u8; 32] = [47; 32];
const Y: [u8; 32] = [48; 32];

/// `tasks` and `chat` on an app whose requests are recorded, its feed read to the end, and
/// another own app that denied [`X`].
struct OwnRead {
    pair: Pair,
    transport: Arc<MockTransport>,
    app: App,
    manager: App,
}

impl OwnRead {
    async fn new() -> Self {
        let kept = |name| Named {
            keep_gap: true,
            ..named(name)
        };
        let pair = Pair::with(kept("tasks"), kept("chat"));
        let transport = pair.w.dispatch.transport();
        let mut app = App::join(
            Self::env(&pair, &transport),
            pair.set(),
            World::config(),
            pair.approve("wallet", &[Permission::ListsRead, Permission::ListsManage]),
        )
        .await
        .unwrap();
        let mut manager = manager(&pair).await;
        manager.deny(&X).await.unwrap();
        read(&mut app, 2).await;
        let case = Self {
            pair,
            transport,
            app,
            manager,
        };
        assert_eq!(case.told(), [1, 1], "the join's gap");
        case
    }

    fn env(pair: &Pair, transport: &Arc<MockTransport>) -> AppEnv {
        pair.w.signer.env_with(
            Arc::clone(&pair.store) as Arc<dyn StateStore>,
            Arc::clone(transport) as Arc<dyn Transport>,
        )
    }

    /// How many `GET /allow` the app sent.
    fn lists_read(&self) -> usize {
        self.transport
            .requests()
            .iter()
            .filter(|r| r.method == "GET" && r.path_and_query.ends_with("/allow"))
            .count()
    }

    /// How many gaps `tasks` and `chat` took.
    fn told(&self) -> [usize; 2] {
        [&self.pair.tasks, &self.pair.chat].map(|p| p.gaps.lock().unwrap().len())
    }

    async fn note_gap(&mut self) {
        let cursor = self.app.cursor();
        let mut tx = self.app.tx().unwrap();
        self.app
            .note_deny_gap(cursor.generation, cursor.seq, &mut tx)
            .await
            .unwrap();
        self.app.commit(tx).await.unwrap();
    }

    /// No gap is owed, and the last one gave both protocols `denied`, which the copy holds too.
    async fn assert_told(&self, denied: &[[u8; 32]]) {
        let reader = self.app.reader();
        assert!(!reader.exists(DENY_GAP).await.unwrap());
        assert!(reader.exists(LISTS_AT).await.unwrap());
        for name in ["tasks", "chat"] {
            let bytes = self.app.protocol_get(name, b"gap").await.unwrap().unwrap();
            let gap: (bool, Vec<[u8; 32]>) = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(gap, (true, denied.to_vec()), "{name}");
        }
        assert_eq!(self.app.lists_copy().await.unwrap().deny, denied);
    }
}

#[tokio::test]
async fn test_own_list_read_gap_is_told_without_another_request() {
    let mut c = Box::pin(OwnRead::new()).await;
    let before = c.lists_read();
    c.app.allow_list().await.unwrap();
    assert_eq!(c.told(), [1, 1], "a read tells the gap, not the call");
    read(&mut c.app, 1).await;
    assert_eq!(c.lists_read(), before + 1);
    assert_eq!(c.told(), [2, 2]);
    c.assert_told(&[X]).await;
    // The copy is complete: neither a later read nor one after a load owes a refresh.
    read(&mut c.app, 1).await;
    c.app = App::load(
        OwnRead::env(&c.pair, &c.transport),
        c.pair.set(),
        World::config(),
        c.app.app_id(),
    )
    .await
    .unwrap();
    read(&mut c.app, 1).await;
    assert_eq!(c.lists_read(), before + 1);
    assert_eq!(c.told(), [2, 2]);
}

#[tokio::test]
async fn test_own_list_read_change_after_it_is_told_after_the_gap() {
    // A change the app hasn't seen yet when it tells the gap: the feed shows it next.
    let mut c = Box::pin(OwnRead::new()).await;
    let before = c.lists_read();
    c.app.allow_list().await.unwrap();
    c.manager.deny(&Y).await.unwrap();
    read(&mut c.app, 1).await;
    assert_eq!(c.lists_read(), before + 1);
    assert_eq!(c.told(), [2, 2]);
    for protocol in [&c.pair.tasks, &c.pair.chat] {
        assert_eq!(protocol.denies.lock().unwrap().last(), Some(&Y));
    }
    assert_eq!(c.app.lists_copy().await.unwrap().deny, [X, Y]);
}

#[tokio::test]
async fn test_own_list_read_app_loaded_again_reads_the_lists_again() {
    let mut c = Box::pin(OwnRead::new()).await;
    let before = c.lists_read();
    c.app.allow_list().await.unwrap();
    c.manager.deny(&Y).await.unwrap();
    c.app = App::load(
        OwnRead::env(&c.pair, &c.transport),
        c.pair.set(),
        World::config(),
        c.app.app_id(),
    )
    .await
    .unwrap();
    read(&mut c.app, 1).await;
    assert_eq!(c.lists_read(), before + 2);
    c.assert_told(&[X, Y]).await;
}

#[tokio::test]
async fn test_own_list_read_app_reloaded_after_a_failed_save_reads_the_lists_again() {
    for fails in [true, false] {
        let mut c = Box::pin(OwnRead::new()).await;
        let store = Arc::new(FaultStore::new(c.pair.store.clone(), StoreFault::None));
        let env = c.pair.w.signer.env_with(
            Arc::clone(&store) as Arc<dyn StateStore>,
            Arc::clone(&c.transport) as Arc<dyn Transport>,
        );
        c.app = App::load(env, c.pair.set(), World::config(), c.app.app_id())
            .await
            .unwrap();
        read(&mut c.app, 1).await;
        let before = c.lists_read();
        c.app.allow_list().await.unwrap();
        if fails {
            store.fail_put_once(STUB_SEEN.as_bytes());
        }
        let mut tx = c.app.tx().unwrap();
        tx.put(STUB_SEEN, &()).unwrap();
        assert_eq!(c.app.commit(tx).await.is_err(), fails);
        assert_eq!(c.app.needs_reload(), fails);
        read(&mut c.app, 1).await;
        assert_eq!(c.lists_read(), before + 1 + usize::from(fails));
        c.assert_told(&[X]).await;
    }
}

#[tokio::test]
async fn test_own_list_read_another_gap_reads_the_lists_again() {
    // Noted since the app's read, or owed before it.
    for since in [true, false] {
        let mut c = Box::pin(OwnRead::new()).await;
        let before = c.lists_read();
        if !since {
            c.note_gap().await;
        }
        c.app.allow_list().await.unwrap();
        c.manager.deny(&Y).await.unwrap();
        if since {
            c.note_gap().await;
        }
        read(&mut c.app, 1).await;
        assert_eq!(c.lists_read(), before + 2, "since: {since}");
        c.assert_told(&[X, Y]).await;
    }
}

#[tokio::test]
async fn test_own_list_read_deny_list_change_since_reads_the_lists_again() {
    for deny in [true, false] {
        let mut c = Box::pin(OwnRead::new()).await;
        let before = c.lists_read();
        c.app.allow_list().await.unwrap();
        let denied = if deny {
            c.app.deny(&Y).await.unwrap();
            vec![X, Y]
        } else {
            c.app.undeny(&X).await.unwrap();
            Vec::new()
        };
        read(&mut c.app, 1).await;
        assert_eq!(c.lists_read(), before + 2, "deny: {deny}");
        c.assert_told(&denied).await;
    }
}

#[tokio::test]
async fn test_own_list_read_at_an_earlier_head_reads_the_lists_again() {
    // An answer from before a change the feed showed already, or with no head to tell by.
    for earlier in [true, false] {
        let mut c = Box::pin(OwnRead::new()).await;
        let before = c.lists_read();
        c.pair.w.dispatch.fail_next(Fault::Head {
            path: "/allow".into(),
            at: earlier.then(|| c.pair.w.dispatch.tip_seq() - 1),
            forked: false,
        });
        c.app.allow_list().await.unwrap();
        read(&mut c.app, 1).await;
        assert_eq!(c.lists_read(), before + 2, "earlier: {earlier}");
        c.assert_told(&[X]).await;
    }
}

#[tokio::test]
async fn test_own_list_read_from_before_an_own_change_reads_the_lists_again() {
    // The service took the app's change, which the feed hasn't shown yet, and answers the
    // list read with its lists and its head from before it.
    for deny in [true, false] {
        let mut c = Box::pin(OwnRead::new()).await;
        let before = c.lists_read();
        let dispatch = Arc::clone(&c.pair.w.dispatch);
        let earlier = dispatch.tip_seq();
        let denied = if deny {
            c.app.deny(&Y).await.unwrap();
            vec![X, Y]
        } else {
            c.app.undeny(&X).await.unwrap();
            Vec::new()
        };
        let now = std::mem::replace(&mut dispatch.lock().shared.deny, [X].into());
        dispatch.fail_next(Fault::Head {
            path: "/allow".into(),
            at: Some(earlier),
            forked: false,
        });
        let (list, head) = c.app.allow_list_with_head().await.unwrap();
        assert_eq!((list.deny, head.unwrap().seq), (vec![X], earlier));
        dispatch.lock().shared.deny = now;
        read(&mut c.app, 1).await;
        assert_eq!(c.lists_read(), before + 2, "deny: {deny}");
        c.assert_told(&denied).await;
    }
}

#[tokio::test]
async fn test_own_list_read_gap_waits_for_a_call_one_protocol_owes() {
    let mut c = Box::pin(OwnRead::new()).await;
    // `chat` fails the call at the read that meets it, and once more after the app's read.
    *c.pair.chat.failing_missed.lock().unwrap() = 2;
    let now = c.pair.w.clock.now_ms();
    let seq = c.pair.w.dispatch.push_missed(1, now, now);
    read(&mut c.app, 1).await;
    assert_eq!(*c.pair.tasks.missed.lock().unwrap(), [seq]);
    let before = c.lists_read();
    c.app.allow_list().await.unwrap();
    read(&mut c.app, 1).await;
    assert!(c.pair.chat.missed.lock().unwrap().is_empty());
    assert_eq!(c.told(), [1, 1], "the gap waits for the call");
    read(&mut c.app, 1).await;
    assert_eq!(*c.pair.chat.missed.lock().unwrap(), [seq]);
    assert_eq!(c.told(), [2, 2]);
    assert_eq!(c.lists_read(), before + 1);
    c.assert_told(&[X]).await;
}

#[tokio::test]
async fn test_own_list_read_gap_one_protocol_fails_reads_the_lists_again() {
    let mut c = Box::pin(OwnRead::new()).await;
    let before = c.lists_read();
    c.app.allow_list().await.unwrap();
    *c.pair.chat.failing_gap.lock().unwrap() = 1;
    assert!(c.app.receive_known(None).await.unwrap().stopped);
    assert_eq!(c.told(), [2, 1]);
    assert_eq!(c.lists_read(), before + 1);
    c.manager.deny(&Y).await.unwrap();
    read(&mut c.app, 1).await;
    assert_eq!(c.told(), [3, 2]);
    assert_eq!(c.lists_read(), before + 2);
    c.assert_told(&[X, Y]).await;
}
