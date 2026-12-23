//! Which retained copies of its messages an app checks, and when: those of the messages a
//! call is about at that call, every one where the store is loaded, backed up or restored.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use super::*;
use crate::error::StoreError;
use crate::store::{AcquireOutcome, CommitOutcome, KeyValue, StoreOwner, WriteBatch};

/// Counts the rows a store returns.
struct RowCount {
    inner: MemoryStore,
    rows: AtomicUsize,
}

impl StateStore for RowCount {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let value = self.inner.get(ns, key)?;
        self.rows.fetch_add(usize::from(value.is_some()), SeqCst);
        Ok(value)
    }
    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<KeyValue>, StoreError> {
        let page = self.inner.scan(ns, prefix, after, limit)?;
        self.rows.fetch_add(page.len(), SeqCst);
        Ok(page)
    }
    fn commit(&self, batch: WriteBatch) -> Result<(), StoreError> {
        self.inner.commit(batch)
    }
    fn acquire(&self, ns: &str, owner: StoreOwner) -> Result<AcquireOutcome, StoreError> {
        self.inner.acquire(ns, owner)
    }
    fn commit_if(
        &self,
        ns: &str,
        owner: StoreOwner,
        batch: WriteBatch,
    ) -> Result<CommitOutcome, StoreError> {
        self.inner.commit_if(ns, owner, batch)
    }
}

fn assert_corrupt<T: std::fmt::Debug>(result: Result<T, AppError>, case: &str) {
    assert!(
        matches!(result, Err(AppError::Store(StoreError::Corrupt))),
        "{case}: {result:?}"
    );
}

async fn send_accepted(wallet: &mut App, to: &TestSigner, text: &str) -> String {
    let (msg_id, delivery) = wallet.send(Pair::note(to, text)).await.unwrap();
    assert!(
        matches!(delivery, Delivery::Accepted { .. }),
        "{delivery:?}"
    );
    msg_id
}

/// Change the kind the stored copy `key` names, so it no longer says what was signed.
async fn damage(wallet: &mut App, key: &str) {
    let mut copy: Value = wallet.reader().get(key).await.unwrap().unwrap();
    copy["kind"] = json!("other.note");
    let mut tx = wallet.tx().unwrap();
    tx.put(key, &copy).unwrap();
    wallet.commit(tx).await.unwrap();
}

#[tokio::test]
async fn test_outbox_reads_do_not_grow_with_the_sent_messages() {
    Box::pin(async {
        let p = Pair::new();
        let protocol = ApiProtocol::new(Mode::Plain);
        let store = Arc::new(RowCount {
            inner: MemoryStore::new(),
            rows: AtomicUsize::new(0),
        });
        let mut wallet = p
            .join_on(&p.alice, "wallet", protocol.clone(), store.clone())
            .await;
        let mut shop = p.join(&p.bob, "shop", &protocol).await;
        shop.invite(&p.alice.identity().public()).await.unwrap();
        let mut read = Vec::new();
        let mut sent = 0usize;
        for size in [5usize, 40] {
            while sent < size {
                send_accepted(&mut wallet, &p.bob, "earlier").await;
                sent += 1;
            }
            wallet.receive(None).await.unwrap();
            store.rows.store(0, SeqCst);
            wallet.receive(None).await.unwrap();
            let idle = store.rows.swap(0, SeqCst);
            send_accepted(&mut wallet, &p.bob, "measured").await;
            sent += 1;
            let send = store.rows.swap(0, SeqCst);
            let kept = wallet.reader().scan_raw("sent/").await.unwrap().len();
            assert_eq!(kept, sent, "every message sent is kept");
            read.push((idle, send));
        }
        assert_eq!(read[0], read[1], "rows read by an idle receive and a send");
    })
    .await;
}

/// Damage to one message's sent copy leaves calls about other messages alone, and a load, a
/// backup and a restore find it.
#[tokio::test]
async fn test_outbox_damaged_sent_copy_is_found_at_load_backup_and_restore() {
    Box::pin(async {
        let p = Pair::new();
        let protocol = ApiProtocol::new(Mode::Plain);
        let store = Arc::new(MemoryStore::new());
        let mut wallet = p
            .join_on(&p.alice, "wallet", protocol.clone(), store.clone())
            .await;
        let mut shop = p.join(&p.bob, "shop", &protocol).await;
        shop.invite(&p.alice.identity().public()).await.unwrap();
        let damaged = send_accepted(&mut wallet, &p.bob, "damaged").await;
        let backup = wallet.backup().await.unwrap();
        let key = format!("sent/{damaged}");
        damage(&mut wallet, &key).await;

        let other = send_accepted(&mut wallet, &p.bob, "other").await;
        wallet.receive(None).await.unwrap();
        wallet.flush_outbox().await.unwrap();

        assert_corrupt(wallet.backup().await, "backup");
        let app_id = wallet.app_id();
        drop(wallet);
        let loaded = App::load(
            p.env(&p.alice, store.clone()),
            protocol.clone(),
            config(),
            app_id,
        )
        .await;
        assert_corrupt(loaded, "load");

        // A restore onto the same store never takes the damaged copy over.
        let restored = App::restore(p.env(&p.alice, store), protocol, config(), &backup)
            .await
            .unwrap();
        assert!(!restored.reader().exists(&key).await.unwrap());
        assert!(matches!(
            restored.delivery(&other).await.unwrap(),
            Some(Delivery::Accepted { .. })
        ));
    })
    .await;
}

#[tokio::test]
async fn test_outbox_damaged_copy_is_refused_by_every_call_about_its_message() {
    Box::pin(async {
        for sent in [false, true] {
            let p = Pair::new();
            let protocol = ApiProtocol::new(Mode::Plain);
            let mut wallet = p.join(&p.alice, "wallet", &protocol).await;
            let signed = wallet.sign_message(Pair::note(&p.bob, "damaged")).unwrap();
            let msg_id = signed.msg_id().to_owned();
            wallet.queue_signed(signed.clone()).await.unwrap();
            let key = if sent {
                let mut shop = p.join(&p.bob, "shop", &protocol).await;
                shop.invite(&p.alice.identity().public()).await.unwrap();
                wallet.flush_message(&msg_id).await.unwrap();
                format!("sent/{msg_id}")
            } else {
                format!("out/{msg_id}")
            };
            damage(&mut wallet, &key).await;
            let before = wallet.reader().scan_raw("").await.unwrap();
            let appends = p.bob.dispatch().entries_from(&p.alice.identity().public());

            assert_corrupt(wallet.delivery(&msg_id).await, &key);
            assert_corrupt(wallet.resend(&msg_id).await, &key);
            assert_corrupt(wallet.queue_signed(signed.clone()).await, &key);
            assert_corrupt(wallet.queue_stored(signed.plaintext()).await, &key);
            assert_corrupt(
                wallet
                    .queue_signed_with("sample", signed.clone(), &[])
                    .await,
                &key,
            );
            assert_corrupt(wallet.hold_message("sample", &msg_id).await, &key);
            assert_corrupt(wallet.withdraw_message("sample", &msg_id).await, &key);
            let batch = OpBatch::new()
                .op(OpKind::AllowPut {
                    pubky: [9; 32],
                    reason: pubky_dispatch_core::admission::PeerReason::Reply,
                })
                .queue(signed.clone());
            assert_corrupt(wallet.submit_batch(batch).await.map(|_| ()), &key);

            assert_eq!(wallet.reader().scan_raw("").await.unwrap(), before, "{key}");
            assert_eq!(
                p.bob.dispatch().entries_from(&p.alice.identity().public()),
                appends,
                "{key}"
            );
        }
    })
    .await;
}

/// A call about everything the app still has to send checks each queued message with its
/// sent copy, whichever message is damaged.
#[tokio::test]
async fn test_outbox_damaged_copy_is_refused_by_every_call_about_the_queue() {
    Box::pin(async {
        for sent in [false, true] {
            let p = Pair::new();
            let protocol = ApiProtocol::new(Mode::Plain);
            let mut wallet = p.join(&p.alice, "wallet", &protocol).await;
            let mut shop = p.join(&p.bob, "shop", &protocol).await;
            shop.invite(&p.alice.identity().public()).await.unwrap();
            let msg_id = send_accepted(&mut wallet, &p.bob, "damaged").await;
            // Asked for again and not delivered: in the outbox beside its sent copy.
            p.bob.dispatch().fail_next(Fault::Unreachable {
                path: "inbox".into(),
                after: 0,
            });
            assert!(matches!(
                wallet.resend(&msg_id).await.unwrap(),
                Delivery::Queued { .. }
            ));
            p.bob.dispatch().lock().faults.clear();
            let key = format!("{}/{msg_id}", if sent { "sent" } else { "out" });
            damage(&mut wallet, &key).await;
            let before = wallet.reader().scan_raw("").await.unwrap();
            let appends = p.bob.dispatch().entries_from(&p.alice.identity().public());

            assert_corrupt(wallet.queued_messages("sample").await, &key);
            assert_corrupt(wallet.held_messages("sample").await, &key);
            assert_corrupt(wallet.restore_held_messages("sample").await, &key);
            assert_corrupt(wallet.flush_outbox().await, &key);
            let carol = p.carol.identity().public();
            assert_corrupt(wallet.withdraw_queued(&carol).await, &key);

            assert_eq!(wallet.reader().scan_raw("").await.unwrap(), before, "{key}");
            assert_eq!(
                p.bob.dispatch().entries_from(&p.alice.identity().public()),
                appends,
                "{key}"
            );
        }
    })
    .await;
}
