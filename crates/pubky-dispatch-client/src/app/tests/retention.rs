//! Apps across the checkpoints the scripted Dispatch signs and the stubs it drops by the
//! service's rule (Dispatch spec 8.3, 10.1; Dispatch wire 7.4.4): an app whose cursor passed them
//! goes on as before, one more than 30 days behind continues only with its continuity
//! unverified, and so does one restored from an older backup.

use super::*;
use crate::app::{AppEvent, OpBatch};
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::{Fault, Retention};

const DAY: u64 = 24 * 60 * 60 * 1000;

/// The service's rule, with a checkpoint once `behind` chain items may go.
fn retention(behind: u64) -> Option<Retention> {
    Some(Retention {
        checkpoint_behind: behind,
        ..Retention::default()
    })
}

/// An app of the account that may change its lists, so it can write chain items.
async fn writer(w: &World, name: &str) -> App {
    let permissions = [Permission::ClaimsRead, Permission::ListsManage];
    let spec = sample_app(&["sample-a"]).with_permissions(&permissions);
    let request = w.signer.approve(&app_keys(name), &spec).unwrap();
    App::join(w.env(), w.protocol.clone(), World::config(), request)
        .await
        .unwrap()
}

/// `n` chain items from `app`, one operation each.
async fn write(app: &mut App, n: u8) {
    for i in 0..n {
        app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [i + 1; 32] }))
            .await
            .unwrap();
    }
}

/// Each app reads a note sent to it, and writes once: the batch carries the cursor move the
/// read deferred, past everything before the note.
async fn read_a_note(w: &World, apps: &mut [&mut App]) {
    for app in apps.iter_mut() {
        w.note(app.app_id(), "past");
        app.receive_known(None).await.unwrap();
        app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [0xee; 32] }))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn test_retention_apps_whose_cursors_passed_go_on_across_a_checkpoint() {
    // Both apps read past five items, the Dispatch checkpoints and drops them, and both go on
    // verifying the chain, neither in reconcile mode.
    let w = World::new();
    w.dispatch.set_retention(retention(3));
    let mut wallet = writer(&w, "wallet").await;
    let mut phone = writer(&w, "phone").await;
    write(&mut wallet, 5).await;
    read_a_note(&w, &mut [&mut wallet, &mut phone]).await;
    write(&mut phone, 1).await;
    let (checkpoint, dropped) = w.dispatch.retained();
    let checkpoint = checkpoint.expect("a checkpoint signed");
    assert!(dropped > 0 && dropped <= checkpoint.seq);
    write(&mut wallet, 2).await;
    wallet.receive(None).await.unwrap();
    phone.receive(None).await.unwrap();
    assert!(!wallet.reconcile_mode() && !phone.reconcile_mode());
}

#[tokio::test]
async fn test_retention_a_cursor_holds_stubs_back_for_30_days() {
    // The phone stops reading: its cursor holds the stubs after it, so nothing is dropped
    // past it, until they are 30 days old. Then they go, and the phone, more than 30 days
    // behind, continues from the checkpoint with its continuity unverified.
    let w = World::new();
    w.dispatch.set_retention(retention(3));
    let mut wallet = writer(&w, "wallet").await;
    let mut phone = writer(&w, "phone").await;
    read_a_note(&w, &mut [&mut wallet, &mut phone]).await;
    let phone_at = w.dispatch.lock().apps[&phone.app_id()].cursor;
    write(&mut wallet, 5).await;
    read_a_note(&w, &mut [&mut wallet]).await;
    write(&mut wallet, 1).await;
    assert!(
        w.dispatch.retained().1 <= phone_at,
        "held by the phone's cursor"
    );
    w.clock.advance_ms(31 * DAY);
    write(&mut wallet, 1).await;
    assert!(
        w.dispatch.retained().1 > phone_at,
        "dropped once 30 days old"
    );
    phone.receive(None).await.unwrap();
    assert!(phone.reconcile_mode());
    assert!(!wallet.reconcile_mode());
}

#[tokio::test]
async fn test_retention_a_retried_batch_is_no_evidence_against_the_service() {
    // The phone's write is applied, its answer lost. 29 days on it asks for the answer again,
    // gets the proof of then, and is offline for its feed. Two days later the service, at
    // its default settings, has let go of the write with 1,000 other items, all of them 30
    // days old: the phone goes on past the gap, with no alarm.
    let w = World::new();
    w.dispatch.set_retention(Some(Retention::default()));
    let mut wallet = writer(&w, "wallet").await;
    let mut phone = writer(&w, "phone").await;
    read_a_note(&w, &mut [&mut wallet, &mut phone]).await;
    phone.receive(None).await.unwrap();
    w.dispatch.fail_next(Fault::LoseAnswer {
        path: "/ops".into(),
    });
    let deny = OpBatch::new().op(OpKind::DenyPut { pubky: [0xaa; 32] });
    assert!(phone.submit_batch(deny).await.is_err());
    let written = w.dispatch.seq();
    for n in 0..150u8 {
        let batch = (0..8).fold(OpBatch::new(), |batch, m| {
            let pubky = [[n; 16], [m; 16]].concat().try_into().unwrap();
            batch.op(OpKind::DenyPut { pubky })
        });
        wallet.submit_batch(batch).await.unwrap();
    }
    w.clock.advance_ms(29 * DAY);
    w.dispatch.fail_next(Fault::Unreachable {
        path: "/feed".into(),
        after: 1,
    });
    assert!(phone.receive(None).await.is_err());
    w.clock.advance_ms(2 * DAY);
    write(&mut wallet, 1).await;
    assert!(
        w.dispatch.retained().1 >= written,
        "the write wasn't dropped"
    );
    phone.receive(None).await.unwrap();
    assert_eq!(phone.alarm(), None);
    assert!(phone.reconcile_mode());
}

#[tokio::test]
async fn test_retention_a_recent_write_behind_a_checkpoint_at_the_head_is_no_rollback() {
    // More than 30 days behind, the phone writes, and the Dispatch then signs its checkpoint
    // at the head: it drops the old stubs, and shows the phone's recent one behind the
    // checkpoint.
    let w = World::new();
    w.dispatch.set_retention(Some(Retention {
        checkpoint_behind: 3,
        at_head: true,
        ..Retention::default()
    }));
    let mut wallet = writer(&w, "wallet").await;
    let mut phone = writer(&w, "phone").await;
    read_a_note(&w, &mut [&mut wallet, &mut phone]).await;
    phone.receive(None).await.unwrap();
    write(&mut wallet, 1).await;
    let old = w.dispatch.seq();
    w.clock.advance_ms(31 * DAY);
    write(&mut phone, 1).await;
    let recent = w.dispatch.seq();
    write(&mut wallet, 5).await;
    let (checkpoint, dropped) = w.dispatch.retained();
    assert!(checkpoint.unwrap().seq >= recent);
    assert_eq!(dropped, old);
    phone.receive(None).await.unwrap();
    assert_eq!(phone.alarm(), None);
    assert!(phone.reconcile_mode());
}

#[tokio::test]
async fn test_retention_a_dropped_item_a_head_names_is_a_rollback_once_known_to_be_recent() {
    // More than 30 days behind, the phone reads claims, whose answers carry the head, but
    // not its feed. The Dispatch then drops everything it can, that head's item with it. An
    // earlier answer, a day before the item, tells the phone the item is recent: a rollback.
    // Without one the item may be 30 days old, for all the phone knows, and gone honestly.
    for answered_before in [true, false] {
        let w = World::new();
        w.dispatch.set_retention(retention(3));
        let mut wallet = writer(&w, "wallet").await;
        let mut phone = writer(&w, "phone").await;
        read_a_note(&w, &mut [&mut wallet, &mut phone]).await;
        phone.receive(None).await.unwrap();
        write(&mut wallet, 1).await;
        w.clock.advance_ms(31 * DAY);
        if answered_before {
            phone.read_claims(&[[7; 32]]).await.unwrap();
        }
        w.clock.advance_ms(DAY);
        write(&mut wallet, 1).await;
        let recent = w.dispatch.seq();
        phone.read_claims(&[[7; 32]]).await.unwrap();
        w.dispatch.set_retention(Some(Retention {
            checkpoint_behind: 1,
            cursor_hold_ms: 0,
            ..Retention::default()
        }));
        write(&mut wallet, 3).await;
        assert!(w.dispatch.retained().1 >= recent, "the item stayed");
        let read = phone.receive(None).await;
        assert_eq!(read.is_err(), answered_before, "{:?}", phone.alarm());
        assert_eq!(phone.alarm().is_some(), answered_before);
        assert_eq!(phone.chain_gap(), !answered_before);
    }
}

#[tokio::test]
async fn test_retention_an_app_restored_from_before_a_checkpoint_continues_unverified() {
    // The wallet's backup is from before five items the Dispatch then checkpoints and drops:
    // restored from it, the wallet continues from the checkpoint with its continuity
    // unverified.
    let w = World::new();
    w.dispatch.set_retention(retention(3));
    let mut wallet = writer(&w, "wallet").await;
    wallet.receive(None).await.unwrap();
    let backup = wallet.backup().await.unwrap();
    write(&mut wallet, 5).await;
    read_a_note(&w, &mut [&mut wallet]).await;
    write(&mut wallet, 1).await;
    assert!(w.dispatch.retained().0.is_some());
    drop(wallet);
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    restored.receive(None).await.unwrap();
    assert!(restored.reconcile_mode());
}

#[tokio::test]
async fn test_retention_a_restored_app_passes_dropped_stubs_over_several_pages() {
    // As above, but the dropped stubs take several pages, which show nothing, and the
    // restored wallet moved its cursor before it read the first: no page of them is evidence.
    let w = World::new();
    w.dispatch.set_retention(retention(3));
    let mut wallet = writer(&w, "wallet").await;
    wallet.receive(None).await.unwrap();
    let backup = wallet.backup().await.unwrap();
    write(&mut wallet, 7).await;
    read_a_note(&w, &mut [&mut wallet]).await;
    write(&mut wallet, 1).await;
    drop(wallet);
    w.dispatch.lock().positions_per_page = 2;
    let mut restored = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    restored.flush_cursor().await.unwrap();
    let pending = restored.state.chain.as_ref().unwrap().restore;
    assert_eq!(pending, Some(crate::app::state::RestorePending::Read));
    let read = restored.receive(None).await;
    assert_eq!(restored.alarm(), None);
    read.unwrap();
    assert!(restored.chain_gap());
}

/// A device's clock eight minutes behind the service's.
struct Behind(Arc<TestClock>);

impl crate::clock::Clock for Behind {
    fn now_ms(&self) -> u64 {
        self.0.now_ms() - 8 * 60 * 1000
    }
}

#[tokio::test]
async fn test_retention_a_devices_clock_behind_the_services_raises_nothing() {
    // The stubs after the phone's position are 30 days old and dropped, by the service's
    // time. By the phone's clock they are eight minutes younger, which decides nothing.
    let w = World::new();
    w.dispatch.set_retention(retention(3));
    let mut wallet = writer(&w, "wallet").await;
    let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
    let mut env = w.env_on(Arc::clone(&store));
    env.clock = Arc::new(Behind(Arc::clone(&w.clock)));
    let request = w
        .signer
        .approve(
            &app_keys("phone"),
            &sample_app(&["sample-a"]).with_permissions(&[Permission::ListsManage]),
        )
        .unwrap();
    let mut phone = App::join(env, w.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let at = w.dispatch.seq();
    write(&mut wallet, 5).await;
    w.clock.advance_ms(30 * DAY + 1_000);
    write(&mut wallet, 1).await;
    assert!(w.dispatch.retained().1 > at, "nothing dropped");
    let read = phone.receive(None).await;
    assert_eq!(phone.alarm(), None);
    read.unwrap();
    assert!(phone.reconcile_mode());
}

#[tokio::test]
async fn test_retention_a_gap_that_isnt_saved_is_told_once_it_is() {
    // The store fails as the phone saves the gap with the listing it owes: the next read
    // meets the gap again, and the host is told of the one that was saved only.
    let w = World::new();
    w.dispatch.set_retention(retention(3));
    let mut wallet = writer(&w, "wallet").await;
    let store = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()),
        StoreFault::None,
    ));
    let request = w.approve(&app_keys("phone"), &["sample-a"]);
    let env = w.env_on(Arc::clone(&store) as Arc<dyn StateStore>);
    let mut phone = App::join(env, w.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    write(&mut wallet, 5).await;
    w.clock.advance_ms(31 * DAY);
    write(&mut wallet, 1).await;
    store.fail_put_once(b"list_due");
    phone.receive(None).await.unwrap_err();
    let mut events = Vec::new();
    for _ in 0..3 {
        events.extend(phone.receive(None).await.unwrap().events);
    }
    let told = |event: &&AppEvent| matches!(event, AppEvent::ContinuityUnverified { .. });
    assert_eq!(events.iter().filter(told).count(), 1, "{events:?}");
}

/// Without this the host could tell the user twice that items may be missing, for the one gap
/// in a frozen service's chain: once for a gap the store never saved (Dispatch spec 8.3,
/// 12.5 step 3).
#[tokio::test]
async fn test_retention_a_gap_at_a_frozen_service_that_isnt_saved_is_told_once_it_is() {
    use super::providers::{NEXT, Router, freeze_for, next_key};
    let w = World::new();
    w.dispatch.set_retention(retention(3));
    let router = Router::of(&w);
    let mut wallet = writer(&w, "wallet").await;
    let store = Arc::new(FaultStore::new(
        Arc::new(MemoryStore::new()),
        StoreFault::None,
    ));
    let request = w.approve(&app_keys("phone"), &["sample-a"]);
    let env = router.env(&w, Arc::clone(&store) as Arc<dyn StateStore>);
    let mut phone = App::join(env, w.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    write(&mut wallet, 5).await;
    w.clock.advance_ms(31 * DAY);
    write(&mut wallet, 1).await;
    let key = next_key();
    w.dispatch.freeze(&freeze_for(&w, &key, 2)).unwrap();
    router.add(NEXT, &w.dispatch.import_into(key.to_bytes()));
    // The page that shows the freeze ends short of the checkpoint: the gap is met in the
    // read of the frozen service's feed to its end.
    w.dispatch.lock().positions_per_page = 2;
    store.fail_put_once(b"list_due");
    phone.receive(None).await.unwrap_err();
    let mut events = Vec::new();
    for _ in 0..3 {
        events.extend(phone.receive(None).await.unwrap().events);
    }
    assert!(phone.chain_gap());
    assert_eq!(phone.cursor().generation, 1, "read at the frozen service");
    let told = |event: &&AppEvent| matches!(event, AppEvent::ContinuityUnverified { .. });
    assert_eq!(events.iter().filter(told).count(), 1, "{events:?}");
}

/// The `seq`s of the batch of three operations in the Dispatch's chain.
fn batch_of_three(w: &World) -> Vec<u64> {
    w.dispatch
        .lock()
        .items
        .iter()
        .filter_map(|item| match item {
            crate::testing::Item::Chain { seq, stub, .. } => {
                let envelope =
                    pubky_dispatch_core::chain::ChainEnvelope::parse(&stub.envelope).ok()?;
                envelope.batch.filter(|b| b.count == 3).map(|_| *seq)
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn test_retention_never_cuts_inside_a_batch() {
    // A batch of three operations, and a sweep that looks at two stubs a request: the
    // checkpoint and the drop stop before the batch, then after it, never inside.
    let w = World::new();
    w.dispatch.set_retention(Some(Retention {
        checkpoint_behind: 1,
        per_request: 2,
        ..Retention::default()
    }));
    let mut wallet = writer(&w, "wallet").await;
    write(&mut wallet, 1).await;
    wallet
        .submit_batch(
            OpBatch::new()
                .op(OpKind::DenyPut { pubky: [7; 32] })
                .op(OpKind::DenyPut { pubky: [8; 32] })
                .op(OpKind::DenyPut { pubky: [9; 32] }),
        )
        .await
        .unwrap();
    read_a_note(&w, &mut [&mut wallet]).await;
    let batch = batch_of_three(&w);
    assert_eq!(batch.len(), 3);
    let inside = |seq: u64| seq >= batch[0] && seq < batch[2];
    for _ in 0..4 {
        wallet.receive(None).await.unwrap();
        let (checkpoint, dropped) = w.dispatch.retained();
        let at = checkpoint.map_or(0, |c| c.seq);
        assert!(!inside(at), "checkpoint at {at}");
        assert!(!inside(dropped), "dropped through {dropped}");
    }
}

#[tokio::test]
async fn test_retention_drops_nothing_past_the_latest_checkpoint() {
    // A checkpoint is signed once three items may go; two more go after it, too few for the
    // next: nothing is dropped past the first.
    let w = World::new();
    w.dispatch.set_retention(retention(3));
    let mut wallet = writer(&w, "wallet").await;
    write(&mut wallet, 3).await;
    read_a_note(&w, &mut [&mut wallet]).await;
    wallet.receive(None).await.unwrap();
    let first = w.dispatch.retained().0.expect("a checkpoint signed");
    w.note(wallet.app_id(), "one more");
    wallet.receive(None).await.unwrap();
    wallet
        .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [0xdd; 32] }))
        .await
        .unwrap();
    wallet.receive(None).await.unwrap();
    let (checkpoint, dropped) = w.dispatch.retained();
    let checkpoint = checkpoint.unwrap();
    assert!(
        dropped <= checkpoint.seq,
        "dropped {dropped} past {}",
        checkpoint.seq
    );
    assert_eq!(checkpoint.seq, first.seq, "no new checkpoint for two items");
}

/// 1,001 chain items from another own app of the account, 31 days old by the next request.
fn a_month_of_items(w: &World) {
    let other = w.other_app("other", &[Permission::ListsManage]);
    for i in 0..1_001u32 {
        let mut pubky = [0; 32];
        pubky[..4].copy_from_slice(&i.to_be_bytes());
        w.dispatch
            .app_op(&other, OpKind::DenyPut { pubky })
            .unwrap();
    }
    w.clock.advance_ms(31 * DAY);
}

#[tokio::test]
async fn test_retention_by_default_follows_the_services_thresholds() {
    // Over 1,000 items, 31 days old: the Dispatch checkpoints by its defaults.
    let w = World::new();
    let mut wallet = writer(&w, "wallet").await;
    a_month_of_items(&w);
    wallet.receive(None).await.unwrap();
    let (checkpoint, dropped) = w.dispatch.retained();
    assert!(checkpoint.is_some() && dropped > 0);
}

#[tokio::test]
async fn test_retention_turned_off_keeps_every_stub() {
    let w = World::new();
    w.dispatch.set_retention(None);
    let mut wallet = writer(&w, "wallet").await;
    a_month_of_items(&w);
    wallet.receive(None).await.unwrap();
    assert_eq!(w.dispatch.retained(), (None, 0));
}

#[tokio::test]
async fn test_retention_an_app_yet_to_move_its_cursor_holds_every_stub() {
    // The phone joins after the wallet's first items and never moves its cursor: what went
    // before it joined stays gone, and nothing more goes inside 30 days, as at the service,
    // which keeps no registration `seq`; once 30 days old, the rest go.
    let w = World::new();
    w.dispatch.set_retention(retention(2));
    let mut wallet = writer(&w, "wallet").await;
    write(&mut wallet, 3).await;
    read_a_note(&w, &mut [&mut wallet]).await;
    write(&mut wallet, 1).await;
    let before = w.dispatch.retained().1;
    w.clock.advance_ms(1_000);
    let phone = writer(&w, "phone").await;
    write(&mut wallet, 3).await;
    read_a_note(&w, &mut [&mut wallet]).await;
    write(&mut wallet, 1).await;
    assert_eq!(w.dispatch.retained().1, before, "held by the phone");
    w.clock.advance_ms(31 * DAY);
    write(&mut wallet, 1).await;
    assert!(w.dispatch.retained().1 > before, "30 days old");
    drop(phone);
}

#[tokio::test]
async fn test_retention_drops_a_bounded_number_at_one_request() {
    // Five items may go, and a request drops at most two of them: the rest go at the next
    // requests.
    let w = World::new();
    w.dispatch.set_retention(Some(Retention {
        checkpoint_behind: 1,
        per_request: 2,
        ..Retention::default()
    }));
    let mut wallet = writer(&w, "wallet").await;
    write(&mut wallet, 5).await;
    read_a_note(&w, &mut [&mut wallet]).await;
    let before = w.dispatch.retained().1;
    wallet.receive(None).await.unwrap();
    let after = w.dispatch.retained().1;
    let between = w
        .dispatch
        .lock()
        .items
        .iter()
        .filter(|item| {
            matches!(item, crate::testing::Item::Chain { seq, .. } if *seq > before && *seq <= after)
        })
        .count();
    assert!(between <= 2, "{between} dropped at one request");
}

#[tokio::test]
async fn test_retention_stops_while_the_account_is_frozen() {
    // Frozen for a move, the Dispatch drops nothing and signs no checkpoint, so an export
    // carries every stub kept at the freeze.
    let w = World::new();
    w.dispatch.set_retention(retention(2));
    let mut wallet = writer(&w, "wallet").await;
    write(&mut wallet, 4).await;
    read_a_note(&w, &mut [&mut wallet]).await;
    let kept = w.dispatch.retained();
    w.dispatch.lock().frozen = Some(pubky_dispatch_core::sig::SignedDoc::from_parts(
        b"{}", &[0; 64],
    ));
    w.clock.advance_ms(31 * DAY);
    let _ = wallet.receive(None).await;
    assert_eq!(w.dispatch.retained(), kept);
}

#[tokio::test]
async fn test_retention_a_page_without_the_checkpoint_is_a_rollback() {
    // The phone stops reading; 31 days on, the stubs after it are dropped behind a
    // checkpoint. A Dispatch whose pages drop the stubs and leave the checkpoint out shows
    // the phone a broken chain: it raises a rollback, where with the checkpoint it
    // reconciles.
    let w = World::new();
    w.dispatch.set_retention(retention(3));
    let mut wallet = writer(&w, "wallet").await;
    let mut phone = writer(&w, "phone").await;
    read_a_note(&w, &mut [&mut wallet, &mut phone]).await;
    let phone_at = w.dispatch.lock().apps[&phone.app_id()].cursor;
    write(&mut wallet, 5).await;
    read_a_note(&w, &mut [&mut wallet]).await;
    write(&mut wallet, 1).await;
    w.clock.advance_ms(31 * DAY);
    write(&mut wallet, 1).await;
    assert!(
        w.dispatch.retained().1 > phone_at,
        "dropped once 30 days old"
    );
    w.dispatch.set_retention(None);
    w.dispatch.lock().checkpoint = None;
    let read = phone.receive(None).await;
    assert!(read.is_err(), "the read fails");
    assert!(
        matches!(phone.alarm(), Some(crate::app::Alarm::Rollback { .. })),
        "{:?}",
        phone.alarm()
    );
}

/// The `seq`s of the Dispatch's chain items, oldest first.
fn chain_seqs(w: &World) -> Vec<u64> {
    w.dispatch
        .lock()
        .items
        .iter()
        .filter_map(|item| match item {
            crate::testing::Item::Chain { seq, .. } => Some(*seq),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn test_retention_never_drops_the_head() {
    // The wallet's cursor stands at the head, every stub passed: the checkpoint and the
    // drop stop short of the head, as at the service.
    let w = World::new();
    w.dispatch.set_retention(retention(1));
    let mut wallet = writer(&w, "wallet").await;
    write(&mut wallet, 3).await;
    wallet.receive(None).await.unwrap();
    wallet.flush_cursor().await.unwrap();
    let head = w.dispatch.lock().tip.seq;
    assert_eq!(w.dispatch.lock().apps[&wallet.app_id()].cursor, head);
    wallet.receive(None).await.unwrap();
    let (checkpoint, dropped) = w.dispatch.retained();
    let at = checkpoint.expect("a checkpoint").seq;
    assert!(
        at < head && dropped < head,
        "the head {head} stays: {at}, {dropped}"
    );
}

#[tokio::test]
async fn test_retention_a_look_that_ends_inside_a_batch_still_signs() {
    // The sweep looks at as many stubs as a checkpoint waits for, and the last it looks at
    // is inside a batch of three: the stubs that may go are counted before the batch edge,
    // so the checkpoint goes at the item before the batch, as at the service. Counted only
    // at batch ends, they would stay short at every request.
    let w = World::new();
    let mut wallet = writer(&w, "wallet").await;
    write(&mut wallet, 1).await;
    wallet
        .submit_batch(
            OpBatch::new()
                .op(OpKind::DenyPut { pubky: [7; 32] })
                .op(OpKind::DenyPut { pubky: [8; 32] })
                .op(OpKind::DenyPut { pubky: [9; 32] }),
        )
        .await
        .unwrap();
    write(&mut wallet, 2).await;
    wallet.receive(None).await.unwrap();
    wallet.flush_cursor().await.unwrap();
    let seqs = chain_seqs(&w);
    let batch = batch_of_three(&w);
    let first = seqs.iter().position(|seq| *seq == batch[0]).unwrap();
    // The look ends at the batch's second item.
    let look = first + 2;
    w.dispatch.set_retention(Some(Retention {
        checkpoint_behind: u64::try_from(look).unwrap(),
        per_request: look,
        ..Retention::default()
    }));
    wallet.receive(None).await.unwrap();
    let (checkpoint, dropped) = w.dispatch.retained();
    assert_eq!(checkpoint.map(|c| c.seq), Some(seqs[first - 1]));
    assert_eq!(dropped, seqs[first - 1]);
}

/// Two devices of the wallet sharing its cursor: `a` joined, `b` its second device from
/// `a`'s backup, with `b`'s own cursor move read since, so it holds evidence as any app
/// does. `b` then stops, and `a` reads and writes on until the stubs after `b`'s position
/// are dropped behind a checkpoint, under 30 days old, which `a`'s cursor passed. `b` is
/// a device of an app whose devices share the cursor when `multi_device`.
async fn device_left_behind(multi_device: bool) -> (World, App, App) {
    let w = World::new();
    w.dispatch.set_retention(retention(3));
    let mut a = writer(&w, "wallet").await;
    a.set_multi_device(true).await.unwrap();
    read_a_note(&w, &mut [&mut a]).await;
    let backup = a.backup().await.unwrap();
    let mut b = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    b.close_reconcile().await.unwrap();
    b.set_multi_device(multi_device).await.unwrap();
    read_a_note(&w, &mut [&mut b]).await;
    a.take_device_keys(b.device_keys()).await.unwrap();
    b.receive_known(None).await.unwrap();
    let b_at = w.dispatch.lock().apps[&b.app_id()].cursor;
    write(&mut a, 5).await;
    read_a_note(&w, &mut [&mut a]).await;
    write(&mut a, 1).await;
    let (checkpoint, dropped) = w.dispatch.retained();
    assert!(
        checkpoint.is_some() && dropped > b_at,
        "dropped past b's position"
    );
    (w, a, b)
}

#[tokio::test]
async fn test_retention_a_device_behind_its_apps_shared_cursor_reconciles() {
    // The other device moved the shared cursor past the stubs, so their absence is no
    // evidence: the device behind continues from the checkpoint in reconcile mode, raises
    // no rollback, and catches up once reconciled (Dispatch wire 7.4.4).
    let (w, mut a, mut b) = device_left_behind(true).await;
    b.receive_known(None).await.unwrap();
    assert_eq!(b.alarm(), None);
    assert!(b.reconcile_mode());
    b.end_reconcile_all().await.unwrap();
    write(&mut a, 2).await;
    b.receive_known(None).await.unwrap();
    assert_eq!(b.alarm(), None);
    assert_eq!(
        b.cursor().seq,
        w.dispatch.lock().tip.seq,
        "caught up to the head"
    );
    assert!(!a.reconcile_mode());
    a.receive_known(None).await.unwrap();
    assert_eq!(a.alarm(), None);
}

#[tokio::test]
async fn test_retention_a_single_device_app_behind_dropped_stubs_still_raises_a_rollback() {
    // The same position for an app on one device: its cursor is its own, so the service
    // rule keeps the stubs from its position while they are under 30 days old, and their
    // absence is a rollback (Dispatch wire 7.4.4).
    let (_w, _a, mut b) = device_left_behind(false).await;
    assert!(b.receive_known(None).await.is_err());
    assert!(
        matches!(b.alarm(), Some(crate::app::Alarm::Rollback { .. })),
        "{:?}",
        b.alarm()
    );
}

/// As [`device_left_behind`], with `b` more than 30 days behind but holding a mark: its
/// own write 31 days on, whose stub `a`'s cursor then passes and the Dispatch drops behind a
/// checkpoint. The seq of that write.
async fn device_with_a_held_mark(multi_device: bool) -> (World, App, App, u64) {
    let w = World::new();
    w.dispatch.set_retention(retention(3));
    let mut a = writer(&w, "wallet").await;
    a.set_multi_device(true).await.unwrap();
    read_a_note(&w, &mut [&mut a]).await;
    let backup = a.backup().await.unwrap();
    let mut b = App::restore(
        w.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        w.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    b.close_reconcile().await.unwrap();
    b.set_multi_device(multi_device).await.unwrap();
    read_a_note(&w, &mut [&mut b]).await;
    b.receive_known(None).await.unwrap();
    w.clock.advance_ms(31 * DAY);
    write(&mut b, 1).await;
    let held = w.dispatch.lock().tip.seq;
    write(&mut a, 5).await;
    read_a_note(&w, &mut [&mut a]).await;
    write(&mut a, 1).await;
    let (checkpoint, dropped) = w.dispatch.retained();
    assert!(
        checkpoint.is_some() && dropped >= held,
        "the held mark's stub dropped"
    );
    (w, a, b, held)
}

#[tokio::test]
async fn test_retention_a_device_holding_a_mark_behind_its_shared_cursor_reconciles() {
    // Its own write's stub is gone, but another device moved the shared cursor past it:
    // no evidence, so the device continues from the checkpoint in reconcile mode (Dispatch
    // wire 7.4.4).
    let (_w, _a, mut b, _) = device_with_a_held_mark(true).await;
    b.receive_known(None).await.unwrap();
    assert_eq!(b.alarm(), None);
    assert!(b.reconcile_mode());
}

#[tokio::test]
async fn test_retention_a_single_device_app_holding_a_mark_raises_a_rollback() {
    // On one device the cursor is its own, so the stub of its recent write stays behind
    // the cursor: its absence is a rollback (Dispatch wire 7.4.4).
    let (_w, _a, mut b, _) = device_with_a_held_mark(false).await;
    assert!(b.receive_known(None).await.is_err());
    assert!(
        matches!(b.alarm(), Some(crate::app::Alarm::Rollback { .. })),
        "{:?}",
        b.alarm()
    );
}
