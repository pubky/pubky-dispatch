//! Which retained copies of its messages an app checks, and when: those of the messages a
//! call is about at that call, every one where the store is loaded, backed up or restored.

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use super::*;
use crate::error::StoreError;
use crate::store::{AcquireOutcome, CommitOutcome, KeyValue, StoreOwner, WriteBatch};

/// Counts the reads a store serves and the rows it returns.
#[derive(Default)]
struct RowCount {
    inner: MemoryStore,
    rows: AtomicUsize,
    gets: AtomicUsize,
    scans: AtomicUsize,
    sent_rows: AtomicUsize,
    queued_rows: AtomicUsize,
}

impl StateStore for RowCount {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.gets.fetch_add(1, SeqCst);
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
        self.scans.fetch_add(1, SeqCst);
        let page = self.inner.scan(ns, prefix, after, limit)?;
        if prefix == b"sent/" {
            self.sent_rows.fetch_add(page.len(), SeqCst);
        } else if prefix == b"out/" {
            self.queued_rows.fetch_add(page.len(), SeqCst);
        }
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

/// The layered backup checks retained copies once, then selects the queued messages
/// within its byte budget (Dispatch spec 11 and 12.4).
#[tokio::test]
async fn test_layered_backup_checks_retained_copies_once() {
    let p = Pair::new();
    let protocol = ApiProtocol::new(Mode::Plain);
    let store = Arc::new(RowCount::default());
    let mut wallet = p
        .join_on(&p.alice, "wallet", protocol.clone(), store.clone())
        .await;
    let mut shop = p.join(&p.bob, "shop", &protocol).await;
    shop.invite(&p.alice.identity().public()).await.unwrap();
    send_accepted(&mut wallet, &p.bob, "sent").await;
    let held = wallet.queue(Pair::note(&p.bob, "held")).await.unwrap();
    assert!(wallet.hold_message("sample", &held).await.unwrap());
    p.clock.advance_ms(1);
    wallet.queue(Pair::note(&p.bob, "waiting")).await.unwrap();
    let before = wallet.queued_messages("sample").await.unwrap();
    assert_eq!(before.len(), 2);

    store.sent_rows.store(0, SeqCst);
    store.queued_rows.store(0, SeqCst);
    let backup = wallet.backup_layered().await.unwrap();
    assert!(store.sent_rows.load(SeqCst) <= 1);
    assert!(store.queued_rows.load(SeqCst) <= 2 * before.len());
    assert!(backup.outbox_left_out.is_empty());

    let restored = restored_wallet(&p, &protocol, &backup).await;
    let after = restored.queued_messages("sample").await.unwrap();
    assert_eq!(after.len(), before.len());
    for (old, new) in before.iter().zip(&after) {
        assert_eq!(new.msg_id, old.msg_id);
        assert_eq!(new.hash, old.hash);
        assert_eq!(new.held, old.msg_id == held);
        assert_eq!(new.restore_held, old.msg_id != held);
    }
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
async fn test_sent_message_reads_only_its_copy() {
    let p = Pair::new();
    let protocol = ApiProtocol::new(Mode::Plain);
    let store = Arc::new(RowCount::default());
    let mut wallet = p
        .join_on(&p.alice, "wallet", protocol.clone(), store.clone())
        .await;
    let mut shop = p.join(&p.bob, "shop", &protocol).await;
    shop.invite(&p.alice.identity().public()).await.unwrap();
    let id = send_accepted(&mut wallet, &p.bob, "kept").await;
    let bob = p.bob.identity().public();
    let kept = wallet
        .sent_to(&bob, 0, u64::MAX)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let other = send_accepted(&mut wallet, &p.bob, "other").await;
    damage(&mut wallet, &format!("sent/{other}")).await;

    store.gets.store(0, SeqCst);
    store.scans.store(0, SeqCst);
    assert_eq!(wallet.sent_message(&id).await.unwrap(), Some(kept));
    assert_eq!(store.gets.swap(0, SeqCst), 1);
    assert_eq!(wallet.sent_message("unknown").await.unwrap(), None);
    assert_eq!(store.gets.load(SeqCst), 1);
    assert_eq!(store.scans.load(SeqCst), 0);
    assert_corrupt(wallet.sent_message(&other).await, "damaged sent copy");

    let copy: Value = wallet
        .reader()
        .get(&format!("sent/{id}"))
        .await
        .unwrap()
        .unwrap();
    let mut tx = wallet.tx().unwrap();
    tx.put(&format!("sent/{other}"), &copy).unwrap();
    wallet.commit(tx).await.unwrap();
    assert_corrupt(wallet.sent_message(&other).await, "wrong message ID");
}

#[tokio::test]
async fn test_sent_message_keeps_acceptances_across_a_resend() {
    let p = Pair::new();
    let protocol = ApiProtocol::new(Mode::Plain);
    let mut wallet = p.join(&p.alice, "wallet", &protocol).await;
    let mut shop = p.join(&p.bob, "shop", &protocol).await;
    shop.invite(&p.alice.identity().public()).await.unwrap();
    let id = send_accepted(&mut wallet, &p.bob, "again").await;
    let mut sent = wallet.sent_message(&id).await.unwrap().unwrap();
    assert!(sent.resent_at_ms.is_empty());
    wallet.queue_again(&id).await.unwrap();
    assert!(matches!(
        wallet.delivery(&id).await.unwrap(),
        Some(Delivery::Queued { .. })
    ));
    assert_eq!(wallet.sent_message(&id).await.unwrap().unwrap(), sent);

    p.clock.advance_ms(1000);
    wallet.flush_message(&id).await.unwrap();
    sent.resent_at_ms.push(p.clock.now_ms());
    assert_eq!(wallet.sent_message(&id).await.unwrap(), Some(sent));
}

#[tokio::test]
async fn test_outbox_reads_do_not_grow_with_the_sent_messages() {
    Box::pin(async {
        let p = Pair::new();
        let protocol = ApiProtocol::new(Mode::Plain);
        let store = Arc::new(RowCount::default());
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

/// A message sent by itself costs the same however many others wait, to the same recipient too.
#[tokio::test]
async fn test_single_send_reads_do_not_grow_with_the_outbox() {
    Box::pin(async {
        let p = Pair::new();
        let protocol = ApiProtocol::new(Mode::Plain);
        let store = Arc::new(RowCount::default());
        let mut wallet = p
            .join_on(&p.alice, "wallet", protocol.clone(), store.clone())
            .await;
        let mut shop = p.join(&p.bob, "shop", &protocol).await;
        shop.invite(&p.alice.identity().public()).await.unwrap();
        send_accepted(&mut wallet, &p.bob, "first").await;
        let mut read = Vec::new();
        for waiting in [0usize, 40] {
            for _ in 0..waiting {
                wallet.queue(Pair::note(&p.bob, "waits")).await.unwrap();
            }
            store.rows.store(0, SeqCst);
            send_accepted(&mut wallet, &p.bob, "measured").await;
            read.push(store.rows.swap(0, SeqCst));
        }
        assert_eq!(read[0], read[1], "rows read by a send");
    })
    .await;
}

/// A flush goes over what is past its 30 days, of the sent messages and of the kept batches that
/// ended, and reads no more for what is younger, however much there is.
#[tokio::test]
async fn test_flush_reads_do_not_grow_with_what_is_retained() {
    use crate::app::send::SENT_RETENTION_MS;
    use crate::app::state::{SCAN_PAGE, key::num};

    const INDEXES: [&str; 2] = ["sentt/", "kbt/"];

    async fn rows(wallet: &App, prefix: &str) -> usize {
        wallet.reader().scan_raw(prefix).await.unwrap().len()
    }

    let p = Pair::new();
    let protocol = ApiProtocol::new(Mode::Plain);
    let store = Arc::new(RowCount::default());
    let mut wallet = p.join_on(&p.alice, "wallet", protocol, store.clone()).await;
    let page = SCAN_PAGE as usize;
    let cutoff = p.clock.now_ms() - SENT_RETENTION_MS;
    let id = |n: usize| pubky_dispatch_core::enc::b64(&(n as u128).to_be_bytes());

    let mut read = Vec::new();
    let mut young = 0;
    for size in [1, 3 * page] {
        let mut tx = wallet.tx().unwrap();
        while young < size {
            young += 1;
            for index in INDEXES {
                let at = num(cutoff + young as u64);
                tx.put(&format!("{index}{at}/{}", id(young)), &()).unwrap();
            }
        }
        wallet.commit(tx).await.unwrap();
        store.rows.store(0, SeqCst);
        wallet.flush_outbox().await.unwrap();
        read.push(store.rows.swap(0, SeqCst));
    }
    assert_eq!(read[0], read[1], "rows read by a flush");

    let mut tx = wallet.tx().unwrap();
    for old in 0..=2 * page {
        let id = id(3 * page + 1 + old);
        tx.put(&format!("sent/{id}"), &()).unwrap();
        for index in INDEXES {
            let at = num(cutoff - old as u64);
            tx.put(&format!("{index}{at}/{id}"), &()).unwrap();
        }
    }
    wallet.commit(tx).await.unwrap();
    wallet.flush_outbox().await.unwrap();
    for index in INDEXES {
        assert_eq!(rows(&wallet, index).await, young, "{index}");
        let first = wallet.reader().scan_raw(index).await.unwrap().remove(0).0;
        assert!(first.starts_with(&num(cutoff + 1)), "{index}");
    }
    assert_eq!(rows(&wallet, "sent/").await, 0);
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
        assert_corrupt(wallet.backup_layered().await, "layered backup");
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
            assert_corrupt(wallet.queue_again(&msg_id).await, &key);
            assert_corrupt(wallet.outbox_delivery(&msg_id).await, &key);
            assert_corrupt(wallet.queue_signed(signed.clone()).await, &key);
            assert_corrupt(
                wallet
                    .queue_stored(signed.plaintext(), ReplyGrantOnRelease::IfOwed, true)
                    .await,
                &key,
            );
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
/// sent copy, whichever message is damaged. A flush apart checks the sent copy once it is the
/// message's turn: it stops the messages to that recipient alone.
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
            // Whose Dispatches lack the own `identity.json` is noted then.
            wallet.flush_outbox_apart().await.unwrap();
            let key = format!("{}/{msg_id}", if sent { "sent" } else { "out" });
            damage(&mut wallet, &key).await;
            let before = wallet.reader().scan_raw("").await.unwrap();
            let appends = p.bob.dispatch().entries_from(&p.alice.identity().public());

            assert_corrupt(wallet.queued_messages("sample").await, &key);
            assert_corrupt(wallet.held_messages("sample").await, &key);
            assert_corrupt(wallet.restore_held_messages("sample").await, &key);
            assert_corrupt(wallet.flush_outbox().await, &key);
            if sent {
                wallet.flush_outbox_apart().await.unwrap();
                let work = wallet.work_due().remove(0);
                assert_corrupt(wallet.peer_step(&work, None).await.map(drop), &key);
                assert!(wallet.work_due().is_empty());
            } else {
                assert_corrupt(wallet.flush_outbox_apart().await, &key);
            }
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

/// What is wrong with the copies of the later of two sent messages.
#[derive(Clone, Copy, Debug)]
enum Wrong {
    /// Its sent copy doesn't say what was signed.
    Sent,
    /// Its sent copy names another recipient, so it isn't among those sent again.
    OtherRecipient,
    /// Its outbox copy disagrees with its sent copy.
    Outbox,
    /// The copy a kept batch queues disagrees with its sent copy.
    KeptBatch,
}

#[tokio::test]
async fn test_resend_after_a_loss_queues_nothing_before_a_damaged_sent_copy() {
    Box::pin(resend_after_a_loss_with(Wrong::Sent)).await;
}

#[tokio::test]
async fn test_resend_after_a_loss_queues_nothing_before_a_damaged_copy_of_another_recipient() {
    Box::pin(resend_after_a_loss_with(Wrong::OtherRecipient)).await;
}

#[tokio::test]
async fn test_resend_after_a_loss_queues_nothing_before_a_copy_the_outbox_disagrees_with() {
    Box::pin(resend_after_a_loss_with(Wrong::Outbox)).await;
}

#[tokio::test]
async fn test_resend_after_a_loss_queues_nothing_before_a_copy_a_kept_batch_disagrees_with() {
    Box::pin(resend_after_a_loss_with(Wrong::KeptBatch)).await;
}

/// A kept batch that queues `signed`, changed to disagree with every other copy, by its key. The
/// store holds it no more: what it queued is in the outbox.
async fn wrong_kept_batch(p: &Pair, wallet: &mut App, signed: &SignedMessage) -> (String, Value) {
    kept_with(p, wallet, signed).await;
    let (id, _) = wallet.kept_batches().await.unwrap().pop().unwrap();
    let key = format!("opq/{}", pubky_dispatch_core::enc::b64(&id));
    let mut pending: Value = wallet.reader().get(&key).await.unwrap().unwrap();
    pending["queued"][0]["origin"] = json!("Reconstructed");
    wallet.receive(None).await.unwrap();
    (key, pending)
}

#[tokio::test]
async fn test_outbox_delivery_refuses_a_copy_a_kept_batch_disagrees_with() {
    let p = Pair::new();
    let protocol = ApiProtocol::new(Mode::Plain);
    let mut wallet = p.join(&p.alice, "wallet", &protocol).await;
    let signed = wallet.sign_message(Pair::note(&p.bob, "one")).unwrap();
    let (key, kept) = wrong_kept_batch(&p, &mut wallet, &signed).await;
    let owed = wallet.outbox_delivery(signed.msg_id()).await.unwrap();
    assert!(owed.is_some());
    let mut tx = wallet.tx().unwrap();
    tx.put(&key, &kept).unwrap();
    wallet.commit(tx).await.unwrap();
    assert_corrupt(wallet.outbox_delivery(signed.msg_id()).await, &key);
}

/// A re-send after a provider loss checks every copy it is about before its first write: a
/// good message before the wrong one isn't queued.
async fn resend_after_a_loss_with(wrong: Wrong) {
    let p = Pair::new();
    let protocol = ApiProtocol::new(Mode::Plain);
    let mut wallet = p.join(&p.alice, "wallet", &protocol).await;
    let mut shop = p.join(&p.bob, "shop", &protocol).await;
    shop.invite(&p.alice.identity().public()).await.unwrap();
    let mut signed =
        ["one", "two"].map(|text| wallet.sign_message(Pair::note(&p.bob, text)).unwrap());
    signed.sort_by(|a, b| a.msg_id().cmp(b.msg_id()));
    let last = signed[1].msg_id().to_owned();
    let mut kept = None;
    if matches!(wrong, Wrong::KeptBatch) {
        kept = Some(wrong_kept_batch(&p, &mut wallet, &signed[1]).await);
    }
    for message in &signed {
        wallet.queue_signed(message.clone()).await.unwrap();
        assert!(matches!(
            wallet.flush_message(message.msg_id()).await.unwrap(),
            Some(Delivery::Accepted { .. })
        ));
    }
    let (key, value) = match wrong {
        Wrong::Sent | Wrong::OtherRecipient => {
            let key = format!("sent/{last}");
            let mut sent: Value = wallet.reader().get(&key).await.unwrap().unwrap();
            if matches!(wrong, Wrong::Sent) {
                sent["kind"] = json!("other.note");
            } else {
                sent["to"] = json!(pubky_dispatch_core::enc::b64(&p.carol.identity().public()));
            }
            (key, sent)
        }
        Wrong::Outbox => {
            p.bob.dispatch().fail_next(Fault::Unreachable {
                path: "inbox".into(),
                after: 0,
            });
            wallet.resend(&last).await.unwrap();
            p.bob.dispatch().lock().faults.clear();
            let key = format!("out/{last}");
            let mut item: Value = wallet.reader().get(&key).await.unwrap().unwrap();
            item["origin"] = json!("Reconstructed");
            (key, item)
        }
        Wrong::KeptBatch => kept.unwrap(),
    };
    let mut tx = wallet.tx().unwrap();
    tx.put(&key, &value).unwrap();
    wallet.commit(tx).await.unwrap();
    wallet.take_events();
    let before = wallet.reader().scan_raw("").await.unwrap();

    let result = wallet.resend_since(&p.bob.identity().public(), 0).await;

    let case = format!("{wrong:?}");
    assert_corrupt(result, &case);
    assert_eq!(
        wallet.reader().scan_raw("").await.unwrap(),
        before,
        "{case}"
    );
    assert!(wallet.take_events().is_empty(), "{case}");
}

#[tokio::test]
async fn test_resend_after_a_loss_queues_every_message_and_tells_it_once() {
    Box::pin(async {
        let p = Pair::new();
        let protocol = ApiProtocol::new(Mode::Plain);
        let mut wallet = p.join(&p.alice, "wallet", &protocol).await;
        let mut shop = p.join(&p.bob, "shop", &protocol).await;
        shop.invite(&p.alice.identity().public()).await.unwrap();
        let mut sent = Vec::new();
        for text in ["one", "two", "three"] {
            sent.push(send_accepted(&mut wallet, &p.bob, text).await);
        }
        sent.sort();
        // Bob loses his provider and recovers at another, his kept peers with him.
        const RECOVERED: &str = "https://bob-recovered.example";
        let recovered = ScriptedDispatch::recovering(
            p.bob.identity().key(),
            [9; 32],
            Arc::clone(&p.clock),
            2,
            1,
        )
        .unwrap();
        p.router.add_dispatch(RECOVERED, &recovered);
        let doc = p
            .bob
            .sign_next(|body| {
                body.generation = 2;
                body.inbox = Inbox::new(RECOVERED, recovered.service_key());
                body.recovery_from = Some(1);
            })
            .unwrap();
        recovered.deliver_identity(&doc).unwrap();
        recovered
            .lock()
            .shared
            .keep_peer(p.alice.identity().public());
        p.clock.advance_ms(DOC_CACHE_MS + MINUTE);
        wallet.take_events();

        let mut told = Vec::new();
        for text in ["four", "five"] {
            wallet.send(Pair::note(&p.bob, text)).await.unwrap();
            told.extend(wallet.take_events().into_iter().filter_map(|e| match e {
                AppEvent::ResendAfterLoss { identity, messages } => Some((identity, messages)),
                _ => None,
            }));
        }
        assert_eq!(told, [(p.bob.identity().public(), 3)]);
        let mut again: Vec<_> = wallet
            .queued_messages("sample")
            .await
            .unwrap()
            .into_iter()
            .filter(|message| message.resend)
            .map(|message| message.msg_id)
            .collect();
        again.sort();
        assert_eq!(again, sent, "each is queued to go again");
    })
    .await;
}
